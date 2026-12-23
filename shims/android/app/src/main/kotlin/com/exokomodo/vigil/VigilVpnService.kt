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
import android.os.SystemClock
import android.util.Base64
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONObject

/**
 * Holds the policy that the VPN service enforces.
 *
 * The only way in is [applySignedPolicy], which has Rust verify the signature against the pinned
 * moderator key. There is no way to supply grants: `vigil-ffi` cannot verify one yet (issue #28).
 */
object VigilRuntimeState {
    data class Snapshot(
        val policyJson: String,
        val listsBlkB64: String?,
        val trustedNowUnixSecs: Long,
        val clockTampered: Boolean,
    )

    private class Applied(val snapshot: Snapshot, val elapsedRealtimeMs: Long)

    private val current = AtomicReference<Applied?>(null)

    /**
     * Verify a moderator-signed policy envelope and enforce it from now on.
     *
     * Returns `false` when it was refused. The refusal is reported and the previous policy stays.
     *
     * [listsBlkB64] is the blocklist that belongs to the policy. When the policy names one and this
     * is `null`, Rust blocks what the policy does not decide by other rules and flags it.
     */
    @Synchronized
    fun applySignedPolicy(
        context: Context,
        envelopeJson: String,
        listsBlkB64: String?,
        trustedNowUnixSecs: Long,
        clockTampered: Boolean,
    ): Boolean {
        // Read first, so that the time spent below counts.
        val elapsedRealtimeMs = SystemClock.elapsedRealtime()
        val moderatorPkB64 = VigilProvisioning.pinnedModeratorPk(context)
            ?: return refuse(context, "no moderator key is pinned")
        val (lastVersion, lastSha256) = VigilProvisioning.lastAppliedPolicy(context)

        val response = runCatching {
            val request = JSONObject()
                .put("envelope", JSONObject(envelopeJson))
                .put("moderator_pk_b64", moderatorPkB64)
                .put("last_applied_version", lastVersion)
                .put("last_applied_sha256", lastSha256)
                .put("trusted_now", trustedNowUnixSecs)
            VigilNative.verifyPolicy(request.toString())
        }.getOrElse { return refuse(context, "it could not be checked (${it.javaClass.simpleName})") }

        if (!response.optBoolean("ok", false)) {
            return refuse(context, response.stringOrNull("error") ?: "no reason given")
        }
        val data = response.optJSONObject("data")
        val policy = data?.optJSONObject("policy")
        val sha256Hex = data?.stringOrNull("payload_sha256_hex").orEmpty()
        if (policy == null || !policy.has("policy_version") || sha256Hex.isEmpty()) {
            return refuse(context, "the answer from vigil-ffi was incomplete")
        }

        // Without a stored version an older policy could be applied after a restart.
        if (!VigilProvisioning.recordAppliedPolicy(context, policy.optLong("policy_version"), sha256Hex)) {
            return refuse(context, "its version could not be stored")
        }
        val snapshot = Snapshot(policy.toString(), listsBlkB64, trustedNowUnixSecs, clockTampered)
        current.set(Applied(snapshot, elapsedRealtimeMs))
        return true
    }

    /**
     * The verified policy, or `null` when there is none. `null` means "block".
     *
     * Trusted time is the time handed over with the policy plus the time since boot that has passed
     * since then. The wall clock has no part in it. `ClockGuard` in `vigil-core` should decide this
     * from both clocks and a server-signed time, but `vigil-ffi` does not expose it yet, so nothing
     * here notices a wall clock that was changed.
     */
    fun snapshot(): Snapshot? {
        val applied = current.get() ?: return null
        val elapsedSecs = (SystemClock.elapsedRealtime() - applied.elapsedRealtimeMs) / 1000L
        return applied.snapshot.copy(
            trustedNowUnixSecs = applied.snapshot.trustedNowUnixSecs + elapsedSecs,
        )
    }

    private fun refuse(context: Context, reason: String): Boolean {
        VigilTelemetryBridge.emit(
            context = context,
            kind = "POLICY_ROLLBACK_ATTEMPT",
            severity = "HIGH_TAMPER",
            detail = "Refused a policy: $reason",
        )
        return false
    }
}

/** Lightweight local queue/hook for forwarding tamper telemetry to the Rust sync worker. */
object VigilTelemetryBridge {
    @Volatile
    var listener: ((kind: String, severity: String, detail: String) -> Unit)? = null

    private data class Event(val unixSecs: Long, val kind: String, val severity: String, val detail: String)

    private class Entry(val key: String, var count: Int)

    /** Entries written during [entriesUnixSecs], so that a repeat in the same second is counted. */
    private val entries = HashMap<Event, Entry>()
    private var entriesUnixSecs = 0L

    /**
     * Store an event, then pass it to [listener].
     *
     * Each event gets a key of its own. Identical events within one second share an entry that counts
     * them, because a blocked app can cause thousands per second and each entry costs a rewrite of
     * the file.
     */
    fun emit(context: Context, kind: String, severity: String, detail: String) {
        store(context, Event(System.currentTimeMillis() / 1000L, kind, severity, detail))
        listener?.invoke(kind, severity, detail)
    }

    @Synchronized
    private fun store(context: Context, event: Event) {
        if (event.unixSecs != entriesUnixSecs) {
            entries.clear()
            entriesUnixSecs = event.unixSecs
        }
        val entry = entries.getOrPut(event) { Entry("event_${event.unixSecs}_${UUID.randomUUID()}", 0) }
        entry.count += 1
        val value = JSONObject()
            .put("ts", event.unixSecs)
            .put("kind", event.kind)
            .put("severity", event.severity)
            .put("detail", event.detail)
            .put("count", entry.count)
        context.getSharedPreferences("vigil_telemetry_queue", Context.MODE_PRIVATE)
            .edit()
            .putString(entry.key, value.toString())
            .apply()
    }
}

class VigilVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    private val missingPolicyReported = AtomicBoolean(false)
    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startTunTunnel()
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
        val snap = VigilRuntimeState.snapshot() ?: run {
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
        val parsed = parseIpTransport(packet) ?: return

        // 1. UDP/53 DNS -> delegate 100% to `VigilNative.evaluateDnsPacket` (+ `lists.blk`).
        if (parsed.isUdp && parsed.dstPort == 53 && parsed.payload.isNotEmpty()) {
            val resp = runCatching {
                VigilNative.evaluateDnsPacket(
                    policyJson = snap.policyJson,
                    packet = parsed.payload,
                    listsBlkB64 = snap.listsBlkB64,
                    trustedNow = snap.trustedNowUnixSecs,
                    clockTampered = snap.clockTampered,
                )
            }.getOrNull() ?: return

            if (!resp.optBoolean("ok", false)) return
            val data = resp.optJSONObject("data") ?: return
            reportFinding(data, "dns_bypass_blocked")

            val action = data.optString("action", "block")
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
        val sniResp = runCatching {
            VigilNative.evaluateSni(
                policyJson = snap.policyJson,
                payload = if (parsed.payload.isNotEmpty()) parsed.payload else null,
                dstIp = parsed.dstIp,
                dstPort = parsed.dstPort,
                isUdp = parsed.isUdp,
                listsBlkB64 = snap.listsBlkB64,
                trustedNow = snap.trustedNowUnixSecs,
                clockTampered = snap.clockTampered,
            )
        }.getOrNull() ?: return

        if (!sniResp.optBoolean("ok", false)) return
        val data = sniResp.optJSONObject("data") ?: return
        reportFinding(data, "transport_bypass_blocked")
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
