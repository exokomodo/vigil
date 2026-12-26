// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Android Always-On Lockdown `VpnService`.
// Reads raw IPv4/IPv6 TUN packets, extracts L4 UDP/TCP payload + endpoint metadata,
// delegates 100% of DNS, SNI, QUIC, `lists.blk`, and anti-bypass decisions to Rust
// (`VigilNative`), writes synthetic NXDOMAIN / SafeSearch DNS answers back to TUN,
// and reports tamper/bypass telemetry without duplicating policy logic in Kotlin.

package com.exokomodo.vigil

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Base64
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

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
internal class VigilReportLimiter<K : Any>(
    private val send: (context: Context, key: K, count: Int, lastDetail: String) -> Unit,
) {
    private class Pending(var count: Int = 0, var lastDetail: String = "")

    /** What has not been sent yet, for each key whose interval is running. */
    private val pending = HashMap<K, Pending>()

    private val timer = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "vigil-reports").apply { isDaemon = true }
    }

    fun report(context: Context, key: K, detail: String) {
        synchronized(pending) {
            val running = pending[key]
            if (running != null) {
                running.count += 1
                running.lastDetail = detail
                return
            }
            pending[key] = Pending()
        }
        deliver(context.applicationContext, key, count = 1, detail)
    }

    /** Start the interval in which repeats are only counted, then send one report. */
    private fun deliver(context: Context, key: K, count: Int, lastDetail: String) {
        timer.schedule({ endInterval(context, key) }, REPORT_INTERVAL_SECS, TimeUnit.SECONDS)
        send(context, key, count, lastDetail)
    }

    private fun endInterval(context: Context, key: K) {
        val counted = synchronized(pending) {
            val counted = pending.remove(key)?.takeIf { it.count > 0 } ?: return
            pending[key] = Pending()
            counted
        }
        deliver(context, key, counted.count, counted.lastDetail)
    }
}

/** The calls whose errors make the VPN service drop traffic. */
internal enum class VigilFfiOperation(val label: String) {
    DNS_QUERY("a DNS query"),
    CONNECTION("a connection"),
    CLOCK("a packet"),
}

/**
 * Reports that `vigil-ffi` returned an error and that the traffic it was asked about was dropped.
 * Errors of one operation are rate-bounded by [VigilReportLimiter].
 */
internal object VigilFfiErrorReporter {
    private val limiter = VigilReportLimiter<VigilFfiOperation> { context, operation, errors, message ->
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
        limiter.report(context, operation, message)
    }
}

/**
 * Reports that IP packets were dropped because the shim could not take their headers apart. This
 * includes protocols other than TCP and UDP. Rate-bounded by [VigilReportLimiter]. The last packet
 * is described by its IP version and length only.
 */
internal object VigilUnparsedPacketReporter {
    private val limiter = VigilReportLimiter<Unit> { context, _, packets, lastPacket ->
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
        limiter.report(context, Unit, "$version, ${packet.size} bytes")
    }
}

class VigilVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    private val missingPolicyReported = AtomicBoolean(false)
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var readerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        live = this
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
        super.onDestroy()
    }

    private fun startTunTunnel() {
        if (!running.compareAndSet(false, true)) {
            return
        }

        val builder = Builder()
            .setSession("Vigil Always-On Filter")
            .setMtu(1400)
            .addAddress("198.18.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:7669:6769:6c::2", 128)
            .addRoute("::", 0)
            .addDnsServer("198.18.0.1")
            .setBlocking(true)

        // Exclude Vigil's own control-plane sockets from looping back into the TUN.
        runCatching { builder.addDisallowedApplication(packageName) }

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

        readerThread = Thread({ pumpTunPackets(pfd) }, "vigil-tun-reader").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopTunTunnel() {
        running.set(false)
        runCatching { tunInterface?.close() }
        tunInterface = null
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

    private fun handleOutboundIpPacket(packet: ByteArray, tunOut: FileOutputStream) {
        val snap = runCatching { VigilRuntimeState.snapshot() }.getOrElse {
            VigilFfiErrorReporter.report(this, VigilFfiOperation.CLOCK, it.javaClass.simpleName)
            return
        } ?: run {
            if (missingPolicyReported.compareAndSet(false, true)) {
                // The nearest kind that `TamperEventKind` knows: the filter's rules are not in place.
                VigilTelemetryBridge.emit(
                    context = this,
                    kind = "FIREWALL_RULE_TAMPER",
                    severity = "HIGH_TAMPER",
                    detail = "VigilVpnService has no verified policy and is dropping traffic",
                )
            }
            return
        }
        val parsed = parseIpTransport(packet) ?: run {
            // Dropped, fail closed.
            VigilUnparsedPacketReporter.report(this, packet)
            return
        }

        // 1. UDP/53 DNS -> delegate 100% to `VigilNative.evaluateDnsPacket` (+ `lists.blk`).
        if (parsed.isUdp && parsed.dstPort == 53 && parsed.payload.isNotEmpty()) {
            VigilLiveCounters.count(VigilCounts.DNS_QUERIES)
            val data = evaluate(VigilFfiOperation.DNS_QUERY) {
                VigilNative.evaluateDnsPacket(
                    policyJson = snap.policyJson,
                    packet = parsed.payload,
                    listPath = snap.listPath,
                    trustedNow = snap.trustedNowUnixSecs,
                    clockTampered = snap.clockTampered,
                )
            } ?: return
            reportFinding(data, "dns_bypass_blocked")

            val action = data.optString("action", "block")
            countBlocked(data, VigilCounts.DNS_BLOCKED)
            if (action == "block" || action == "rewrite_safesearch") {
                val replyB64 = data.stringOrNull("response_packet_b64")
                if (!replyB64.isNullOrEmpty()) {
                    // An undecodable reply must not end the reader thread, and the tunnel with it.
                    val dnsReply = runCatching { Base64.decode(replyB64, Base64.DEFAULT) }.getOrNull()
                        ?: return
                    val ipReply = buildIpv4UdpReply(parsed, dnsReply)
                    if (ipReply != null) {
                        runCatching { tunOut.write(ipReply) }
                    }
                }
            }
            return
        }

        // 2. TCP/UDP/443 (TLS SNI / QUIC Initial) & Layer 4 anti-bypass (DoT 853, DoH IPs, VPN ports).
        val data = evaluate(VigilFfiOperation.CONNECTION) {
            VigilNative.evaluateSni(
                policyJson = snap.policyJson,
                payload = if (parsed.payload.isNotEmpty()) parsed.payload else null,
                dstIp = parsed.dstIp,
                dstPort = parsed.dstPort,
                isUdp = parsed.isUdp,
                listPath = snap.listPath,
                trustedNow = snap.trustedNowUnixSecs,
                clockTampered = snap.clockTampered,
            )
        } ?: return
        reportFinding(data, "transport_bypass_blocked")
        countBlocked(data, VigilCounts.SNI_BLOCKED)
    }

    /** Count a [decision] to block under [counter], and as an attempt to get around the filter if Rust says so. */
    private fun countBlocked(decision: JSONObject, counter: String) {
        if (decision.optString("action", "block") != "block") return
        VigilLiveCounters.count(counter)
        if (decision.stringOrNull("tamper_kind")?.startsWith("BYPASS_") == true) {
            VigilLiveCounters.count(VigilCounts.BYPASS_BLOCKED)
        }
    }

    /**
     * Run one FFI call and return its `data`, or `null` when there is no decision.
     *
     * `null` means that the traffic must be dropped. The error has been reported by then.
     */
    private inline fun evaluate(operation: VigilFfiOperation, call: () -> JSONObject): JSONObject? {
        val response = runCatching(call).getOrElse {
            VigilFfiErrorReporter.report(this, operation, it.javaClass.simpleName)
            return null
        }
        val data = response.optJSONObject("data")
        if (!response.optBoolean("ok", false) || data == null) {
            val message = response.stringOrNull("error") ?: "no reason given"
            VigilFfiErrorReporter.report(this, operation, message)
            return null
        }
        return data
    }

    /** Report the event that Rust returned with a decision, if there is one. */
    private fun reportFinding(decision: JSONObject, defaultDetail: String) {
        val tamperKind = decision.stringOrNull("tamper_kind") ?: return
        VigilTelemetryBridge.emit(
            context = this,
            kind = tamperKind,
            severity = decision.stringOrNull("tamper_severity") ?: "HIGH_TAMPER",
            detail = decision.stringOrNull("reason") ?: defaultDetail,
        )
    }

    internal companion object {
        /** The service that Android runs now, if there is one. */
        @Volatile
        private var live: VigilVpnService? = null

        /** Whether there is a tunnel and a thread that reads from it. */
        fun isTunnelRunning(): Boolean =
            live?.let { it.running.get() && it.tunInterface != null && it.readerThread?.isAlive == true } == true

        /** Whether Android keeps this VPN on and blocks what goes around it. */
        fun isLockedDown(): Boolean = live?.let { it.isAlwaysOn && it.isLockdownEnabled } == true
    }

    private data class ParsedIpPacket(
        val version: Int,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val dstIp: String,
        val srcPort: Int,
        val dstPort: Int,
        val isUdp: Boolean,
        val payload: ByteArray,
    )

    private fun parseIpTransport(packet: ByteArray): ParsedIpPacket? {
        if (packet.isEmpty()) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F

        val proto: Int
        val l4Offset: Int
        val srcBytes: ByteArray
        val dstBytes: ByteArray

        when (version) {
            4 -> {
                if (packet.size < 20) return null
                val ihl = (packet[0].toInt() and 0x0F) * 4
                if (ihl < 20 || packet.size < ihl + 8) return null
                proto = packet[9].toInt() and 0xFF
                srcBytes = packet.copyOfRange(12, 16)
                dstBytes = packet.copyOfRange(16, 20)
                l4Offset = ihl
            }
            6 -> {
                if (packet.size < 48) return null
                proto = packet[6].toInt() and 0xFF
                srcBytes = packet.copyOfRange(8, 24)
                dstBytes = packet.copyOfRange(24, 40)
                l4Offset = 40
            }
            else -> return null
        }

        val dstIp = runCatching { InetAddress.getByAddress(dstBytes).hostAddress }.getOrNull()
            ?: return null

        return when (proto) {
            17 -> {
                if (packet.size < l4Offset + 8) return null
                val srcPort = readU16BE(packet, l4Offset)
                val dstPort = readU16BE(packet, l4Offset + 2)
                ParsedIpPacket(
                    version = version,
                    srcIpBytes = srcBytes,
                    dstIpBytes = dstBytes,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    isUdp = true,
                    payload = packet.copyOfRange(l4Offset + 8, packet.size),
                )
            }
            6 -> {
                if (packet.size < l4Offset + 20) return null
                val srcPort = readU16BE(packet, l4Offset)
                val dstPort = readU16BE(packet, l4Offset + 2)
                val dataOffset = ((packet[l4Offset + 12].toInt() ushr 4) and 0x0F) * 4
                if (dataOffset < 20 || packet.size < l4Offset + dataOffset) return null
                ParsedIpPacket(
                    version = version,
                    srcIpBytes = srcBytes,
                    dstIpBytes = dstBytes,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    isUdp = false,
                    payload = packet.copyOfRange(l4Offset + dataOffset, packet.size),
                )
            }
            else -> null
        }
    }

    private fun buildIpv4UdpReply(query: ParsedIpPacket, udpPayload: ByteArray): ByteArray? {
        if (query.version != 4 || query.srcIpBytes.size != 4 || query.dstIpBytes.size != 4) {
            return null
        }
        val udpLen = 8 + udpPayload.size
        val totalLen = 20 + udpLen
        if (totalLen > 65_535) return null

        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64
        out[9] = 17
        System.arraycopy(query.dstIpBytes, 0, out, 12, 4)
        System.arraycopy(query.srcIpBytes, 0, out, 16, 4)

        val csum = ipv4Checksum(out, 20)
        out[10] = ((csum ushr 8) and 0xFF).toByte()
        out[11] = (csum and 0xFF).toByte()

        out[20] = ((query.dstPort ushr 8) and 0xFF).toByte()
        out[21] = (query.dstPort and 0xFF).toByte()
        out[22] = ((query.srcPort ushr 8) and 0xFF).toByte()
        out[23] = (query.srcPort and 0xFF).toByte()
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    private fun ipv4Checksum(buf: ByteArray, headerLen: Int): Int {
        var sum = 0
        var i = 0
        while (i < headerLen) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun readU16BE(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
}
