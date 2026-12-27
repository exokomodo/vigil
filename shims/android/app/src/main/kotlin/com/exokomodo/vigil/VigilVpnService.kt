// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Android Always-On Lockdown `VpnService`.
// Reads raw IPv4/IPv6 TUN packets, extracts L4 UDP/TCP payload + endpoint metadata,
// delegates 100% of DNS, SNI, QUIC, `lists.blk`, and anti-bypass decisions to Rust
// (`VigilNative`), writes DNS answers back to TUN (`VigilDnsForwarder`), carries TCP connections and other UDP (`VigilRelay`),
// and reports tamper/bypass telemetry without duplicating policy logic in Kotlin.

package com.exokomodo.vigil

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import java.io.Closeable
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Seconds in which repeats of a report are counted instead of sent. */
private const val REPORT_INTERVAL_SECS = 60L

/**
 * Bounds how often each kind of report is sent, without losing count.
 *
 * The first occurrence of a key is sent at once. Those that follow within [REPORT_INTERVAL_SECS] are
 * counted, and one report gives their number and the last detail when the interval ends. Each key
 * therefore causes at most one report per interval, and nothing goes uncounted while the process
 * runs.
 */
internal class VigilReportLimiter<C, K : Any>(
    /** Runs a task when the interval ends. Only a test replaces it. */
    private val whenIntervalEnds: (() -> Unit) -> Unit = newTimer(),
    private val send: (context: C, key: K, count: Int, lastDetail: String) -> Unit,
) {
    private class Pending(var count: Int = 0, var lastDetail: String = "")

    /** What has not been sent yet, for each key whose interval is running. */
    private val pending = HashMap<K, Pending>()

    fun report(context: C, key: K, detail: String) {
        synchronized(pending) {
            val running = pending[key]
            if (running != null) {
                running.count += 1
                running.lastDetail = detail
                return
            }
            pending[key] = Pending()
        }
        deliver(context, key, count = 1, detail)
    }

    /** Start the interval in which repeats are only counted, then send one report. */
    private fun deliver(context: C, key: K, count: Int, lastDetail: String) {
        whenIntervalEnds { endInterval(context, key) }
        send(context, key, count, lastDetail)
    }

    private fun endInterval(context: C, key: K) {
        val counted = synchronized(pending) {
            val counted = pending.remove(key)?.takeIf { it.count > 0 } ?: return
            pending[key] = Pending()
            counted
        }
        deliver(context, key, counted.count, counted.lastDetail)
    }

    private companion object {
        fun newTimer(): (() -> Unit) -> Unit {
            val timer = Executors.newSingleThreadScheduledExecutor { task ->
                Thread(task, "vigil-reports").apply { isDaemon = true }
            }
            return { timer.schedule(it, REPORT_INTERVAL_SECS, TimeUnit.SECONDS) }
        }
    }
}

/**
 * Reports that `vigil-ffi` returned an error and that the traffic it was asked about was dropped.
 * Errors of one operation are rate-bounded by [VigilReportLimiter].
 */
internal object VigilFfiErrorReporter {
    private val limiter = VigilReportLimiter<Context, VigilFfiOperation> { context, operation, errors, message ->
        // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be applied.
        VigilTelemetryBridge.emit(
            context = context,
            kind = "FIREWALL_RULE_TAMPER",
            severity = "HIGH_TAMPER",
            detail = "VigilVpnService dropped ${operation.label} because vigil-ffi returned an error: " +
                "$message (errors since the last report: $errors)",
        )
    }

    fun report(context: Context, operation: VigilFfiOperation, message: String) {
        limiter.report(context.applicationContext, operation, message)
    }
}

/**
 * Reports what Rust flagged along with decisions, such as each name that is blocked because a list is missing.
 * Each finding is rate-bounded by [VigilReportLimiter].
 */
internal object VigilFindingReporter {
    private val limiter = VigilReportLimiter<Context, VigilFinding> { context, finding, count, _ ->
        VigilTelemetryBridge.emit(
            context = context,
            kind = finding.kind,
            severity = finding.severity,
            detail = "${finding.reason} (findings since the last report: $count)",
        )
    }

    fun report(context: Context, finding: VigilFinding) {
        limiter.report(context.applicationContext, finding, finding.reason)
    }
}

/**
 * Reports that IP packets were dropped because the shim could not take their headers apart. This
 * includes protocols other than TCP and UDP, except ICMPv6. Rate-bounded by [VigilReportLimiter]. The last packet
 * is described by its IP version and length only.
 */
internal object VigilUnparsedPacketReporter {
    private val limiter = VigilReportLimiter<Context, Unit> { context, _, packets, lastPacket ->
        // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be applied.
        VigilTelemetryBridge.emit(
            context = context,
            kind = "FIREWALL_RULE_TAMPER",
            severity = "WARN",
            detail = "VigilVpnService dropped packets it could not parse, the last with $lastPacket " +
                "(packets since the last report: $packets)",
        )
    }

    fun report(context: Context, packet: ByteArray) {
        val version = packet.firstOrNull()?.let { "IP version ${(it.toInt() ushr 4) and 0x0F}" }
            ?: "no IP header"
        limiter.report(context.applicationContext, Unit, "$version, ${packet.size} bytes")
    }
}

/**
 * Notes in the system log that DNS queries got no answer. Rate-bounded by [VigilReportLimiter].
 *
 * It is no event. No `TamperEventKind` means "the DNS server does not answer", and each network outage causes this.
 * `dns_proxy_active` tells the server.
 */
internal object VigilUpstreamFailureReporter {
    private val limiter = VigilReportLimiter<Unit, Unit> { _, _, queries, reason ->
        Log.w("VigilDns", "no answer: $reason (queries since the last report: $queries)")
    }

    fun report(reason: String) = limiter.report(Unit, Unit, reason)
}

/**
 * Notes in the system log that the relay refused connections or dropped UDP because of a limit. Rate-bounded by
 * [VigilReportLimiter]. It has numbers only. It is no event, because any app that opens many connections causes it.
 */
internal object VigilRelayLimitReporter {
    private val limiter = VigilReportLimiter<Unit, Unit> { _, _, times, refused ->
        Log.w("VigilRelay", "refused connections: $refused (times since the last report: $times)")
    }

    fun report(refused: String) = limiter.report(Unit, Unit, refused)
}

/** Follows the network that carries the tunnel: the best one with internet that is not a VPN. */
private class VigilUnderlyingNetwork(context: Context) : ConnectivityManager.NetworkCallback(), Closeable {
    private class Path(val network: Network, override val dnsServers: List<InetAddress>) : VigilNetworkPath {
        override fun bind(socket: DatagramSocket) = network.bindSocket(socket)
        override fun bind(socket: Socket) = network.bindSocket(socket)
    }

    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    @Volatile
    private var current: Path? = null

    val path: VigilNetworkPath? get() = current

    init {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivity.registerBestMatchingNetworkCallback(request, this, Handler(Looper.getMainLooper()))
    }

    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
        current = Path(network, properties.dnsServers)
    }

    override fun onLost(network: Network) {
        if (current?.network == network) current = null
    }

    override fun close() {
        connectivity.unregisterNetworkCallback(this)
        current = null
    }
}

class VigilVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    private val missingPolicyReported = AtomicBoolean(false)
    private val decisions = VigilDecisions(
        beginGrantUse = { VigilHeartbeatReceiver.beginGrantUse(this, it) },
        onError = { operation, message -> VigilFfiErrorReporter.report(this, operation, message) },
        onFinding = { VigilFindingReporter.report(this, it) },
    )

    @Volatile
    private var underlying: VigilUnderlyingNetwork? = null

    @Volatile
    private var dns: VigilDnsForwarder? = null

    @Volatile
    private var relay: VigilRelay? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var readerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (ended || VigilHeartbeatReceiver.hasEnded(this)) {
            // Android or the user started it after the release. Without a policy it would block everything.
            stopSelf()
            return START_NOT_STICKY
        }
        live = this
        if (intent?.action == TRY_AGAIN && !carriesTraffic()) {
            // Otherwise a tunnel that is only half there would count as started.
            stopTunTunnel()
        }
        startTunTunnel()
        // So that the server learns at once whether the tunnel is there.
        VigilHeartbeatReceiver.runNow(this)
        return START_STICKY
    }

    override fun onRevoke() {
        VigilTelemetryBridge.emit(
            context = this,
            kind = "VPN_LOCKDOWN_REVOKED",
            severity = "HIGH_TAMPER",
            detail = "Android VpnService permission revoked by user or OS",
        )
        stopTunTunnel()
        VigilFilterNotice.check(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        // Still running here means that the service is ending without a revocation being reported.
        if (running.get()) {
            VigilTelemetryBridge.emit(
                context = this,
                kind = "VPN_LOCKDOWN_REVOKED",
                severity = "HIGH_TAMPER",
                detail = "Android VpnService destroyed while the tunnel was running",
            )
        }
        stopTunTunnel()
        live = null
        VigilFilterNotice.check(this)
        super.onDestroy()
    }

    private fun startTunTunnel() {
        if (!running.compareAndSet(false, true)) {
            return
        }

        val builder = Builder()
            .setSession("Vigil Always-On Filter")
            .setMtu(MTU)
            .addAddress("198.18.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:7669:6769:6c::2", 128)
            .addRoute("::", 0)
            .apply { DNS_SERVERS.forEach { addDnsServer(it) } }
            .setBlocking(true)

        // Exclude Vigil's own control-plane sockets from looping back into the TUN.
        val staysOutside = runCatching { builder.addDisallowedApplication(packageName) }.isSuccess

        val pfd = runCatching { builder.establish() }.getOrNull() ?: run {
            running.set(false)
            VigilTelemetryBridge.emit(
                context = this,
                kind = "VPN_LOCKDOWN_REVOKED",
                severity = "HIGH_TAMPER",
                detail = "Android refused to start the VPN tunnel, so traffic is not filtered",
            )
            return
        }
        tunInterface = pfd
        missingPolicyReported.set(false)
        dnsHealth.reset()
        val network = VigilUnderlyingNetwork(this).also { underlying = it }

        // Otherwise its connections would come back in here.
        if (staysOutside) {
            relay = startRelay(pfd)
        } else {
            VigilFfiErrorReporter.report(this, VigilFfiOperation.RELAY, "Vigil's own traffic goes into the tunnel")
        }
        dns = VigilDnsForwarder(
            decisions,
            ::snapshot,
            network::path,
            dnsHealth,
            VigilUpstreamFailureReporter::report,
            relay = { relay?.id },
        )
        VigilRuntimeState.onChange = { relay?.recheck() }

        readerThread = Thread({ pumpTunPackets(pfd) }, "vigil-tun-reader").apply {
            isDaemon = true
            start()
        }
    }

    /** The relay, or `null` if it cannot start. Then nothing but DNS gets out. */
    private fun startRelay(pfd: ParcelFileDescriptor): VigilRelay? {
        val output = FileOutputStream(pfd.fileDescriptor)
        return try {
            VigilRelay(
                decisions = decisions,
                snapshot = ::snapshot,
                toApps = { packet, length -> output.write(packet, 0, length) },
                onError = { VigilFfiErrorReporter.report(this, VigilFfiOperation.RELAY, it) },
                onLimit = VigilRelayLimitReporter::report,
                mtu = MTU,
                tunnelAddresses = DNS_SERVERS,
            )
        } catch (problem: Exception) {
            val reason = (problem as? VigilRefusal)?.message ?: problem.javaClass.simpleName
            VigilFfiErrorReporter.report(this, VigilFfiOperation.RELAY, reason)
            null
        } catch (problem: LinkageError) {
            VigilFfiErrorReporter.report(this, VigilFfiOperation.RELAY, problem.javaClass.simpleName)
            null
        }
    }

    private fun stopTunTunnel() {
        running.set(false)
        VigilRuntimeState.onChange = {}
        // Before the tunnel goes, because it writes to it.
        synchronized(unnamedOfEndedRelays) {
            relay?.let { ended ->
                unnamedOfEndedRelays.add(unnamedOf(ended))
                ended.close()
            }
            relay = null
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        dns?.close()
        dns = null
        underlying?.close()
        underlying = null
        readerThread?.interrupt()
        readerThread = null
    }

    private fun pumpTunPackets(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32_768)
        // Before the first packet. Otherwise each start would report that there is no policy.
        VigilHeartbeatReceiver.enforceStored(this)

        while (running.get()) {
            val length = runCatching { input.read(buffer) }.getOrDefault(-1)
            if (length <= 0) {
                if (!running.get()) break
                continue
            }
            val packet = buffer.copyOf(length)
            handleOutboundIpPacket(packet, output)
        }
    }

    /** What a decision goes by now, or `null` when the packet has to be dropped. Reports why. */
    private fun snapshot(): VigilRuntimeState.Snapshot? {
        val snap = runCatching { VigilRuntimeState.snapshot() }.getOrElse {
            VigilFfiErrorReporter.report(this, VigilFfiOperation.CLOCK, it.javaClass.simpleName)
            return null
        }
        if (snap == null && missingPolicyReported.compareAndSet(false, true)) {
            // The nearest kind that `TamperEventKind` knows: the filter's rules are not in place.
            VigilTelemetryBridge.emit(
                context = this,
                kind = "FIREWALL_RULE_TAMPER",
                severity = "HIGH_TAMPER",
                detail = "VigilVpnService has no verified policy and is dropping traffic",
            )
        }
        return snap
    }

    private fun handleOutboundIpPacket(packet: ByteArray, tunOut: FileOutputStream) {
        val parsed = parseIpTransport(packet) ?: run {
            // Dropped, fail closed. What Android sends by itself on an ordinary network is no finding.
            if (!isOrdinaryHousekeeping(packet)) VigilUnparsedPacketReporter.report(this, packet)
            return
        }

        // 1. TCP, and UDP such as calls and QUIC -> the relay asks Rust about each connection before it sends anything.
        if (!parsed.isUdp || parsed.dstPort != 53) {
            relay?.packetFromApp(packet)
            return
        }

        // 2. UDP/53 DNS -> Rust decides, and what it allows gets an answer from the network's DNS server.
        val snap = snapshot() ?: return
        if (parsed.payload.isNotEmpty()) {
            dns?.answer(snap, parsed.payload) { answer ->
                val reply = buildUdpReply(parsed, answer)
                reply != null && runCatching { tunOut.write(reply) }.isSuccess
            }
            return
        }

        // 3. An empty packet is no query. It is decided on for the counts and reports. Nothing forwards it.
        decisions.connection(snap, parsed.payload, parsed.dstIp, parsed.dstPort, isUdp = true)
    }

    internal companion object {
        /** Of the tunnel and of the relay's packets. */
        private const val MTU = 1_400

        /**
         * The addresses in the tunnel where [VigilDnsForwarder] answers. Android tries DNS over TLS there by itself, which
         * is no way around the filter.
         */
        private val DNS_SERVERS = listOf("198.18.0.1", "fd00:7669:6769:6c::1")

        private const val TRY_AGAIN = "com.exokomodo.vigil.TRY_AGAIN"

        /** The service that Android runs now, if there is one. */
        @Volatile
        private var live: VigilVpnService? = null

        /** The device is released, so no tunnel starts any more. */
        @Volatile
        private var ended = false

        private val dnsHealth = VigilDnsHealth { SystemClock.elapsedRealtime() }

        /** Whether DNS queries get answers. Asks for that itself if need be, so for a thread that may wait. */
        fun dnsAnswers(): Boolean? = live?.dns?.answers()

        private val unnamedOfEndedRelays = mutableListOf<VigilUnnamedCount>()

        /** What went to a public address that no DNS answer named, since the last call. */
        fun takeUnnamedConnections(): VigilUnnamedCount = synchronized(unnamedOfEndedRelays) {
            live?.relay?.let { unnamedOfEndedRelays.add(unnamedOf(it)) }
            unnamedOfEndedRelays.fold(VigilUnnamedCount(), VigilUnnamedCount::plus).also { unnamedOfEndedRelays.clear() }
        }

        /** 0 if Rust gives an error. The relay's own thread meets the same one and reports it. */
        private fun unnamedOf(relay: VigilRelay): VigilUnnamedCount =
            runCatching(relay::takeUnnamed)
                .onFailure { Log.w("VigilRelay", "connections not counted: ${it.javaClass.simpleName}") }
                .getOrDefault(VigilUnnamedCount())

        /** Whether there is a tunnel and a thread that reads from it. */
        fun isTunnelRunning(): Boolean =
            live?.let { it.running.get() && it.tunInterface != null && it.readerThread?.isAlive == true } == true

        /**
         * Start the service if this process has none and Android is set to keep this VPN on. The lock is not touched,
         * so nothing gets out before the tunnel is there.
         */
        fun startIfMissing(context: Context) {
            if (live != null || !VigilDeviceAdminReceiver.isAlwaysOnVpn(context)) {
                return
            }
            try {
                context.startService(Intent(context, VigilVpnService::class.java))
            } catch (problem: IllegalStateException) {
                // Android does not let an app in the background start one. The next alarm tries again.
                Log.w("VigilClient", "the VPN service was not started: ${problem.javaClass.simpleName}")
            }
        }

        /**
         * Whether allowed traffic can get out through the tunnel, if the phone has a network. DNS needs the policy, and
         * the rest needs the relay too.
         */
        fun carriesTraffic(): Boolean =
            isTunnelRunning() && live?.relay != null && VigilRuntimeState.policy() != null

        /** Start the service again because the user asked for it. For an app that is in front. */
        fun tryAgain(context: Context) {
            context.startService(Intent(context, VigilVpnService::class.java).setAction(TRY_AGAIN))
        }

        /** End the service and its tunnel for good. Only for a device that is released. */
        fun end(context: Context) {
            ended = true
            context.stopService(Intent(context, VigilVpnService::class.java))
            // Android can still be bound to the service, and then it goes on without this.
            Handler(Looper.getMainLooper()).post { live?.stopTunTunnel() }
        }

        /** Whether Android keeps this VPN on and blocks what goes around it. */
        fun isLockedDown(): Boolean = live?.let { it.isAlwaysOn && it.isLockdownEnabled } == true
    }
}
