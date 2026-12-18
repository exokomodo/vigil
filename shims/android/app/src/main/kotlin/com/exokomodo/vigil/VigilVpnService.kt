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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Shared runtime snapshot holder for verified Rust policy JSON, grants, and `lists.blk`. */
object VigilRuntimeState {
    data class Snapshot(
        val policyJson: String,
        val grantsJson: String = "[]",
        val listsBlkB64: String? = null,
        val trustedNowUnixSecs: Long = System.currentTimeMillis() / 1000L,
        val clockTampered: Boolean = false,
    )

    private val current = AtomicReference<Snapshot?>(null)

    fun update(snapshot: Snapshot) {
        current.set(snapshot)
    }

    fun snapshot(): Snapshot? = current.get()
}

/** Lightweight local queue/hook for forwarding tamper telemetry to the Rust sync worker. */
object VigilTelemetryBridge {
    @Volatile
    var listener: ((kind: String, severity: String, detail: String) -> Unit)? = null

    fun emit(context: Context, kind: String, severity: String, detail: String) {
        listener?.invoke(kind, severity, detail)
        val prefs = context.getSharedPreferences("vigil_telemetry_queue", Context.MODE_PRIVATE)
        val ts = System.currentTimeMillis() / 1000L
        prefs.edit().putString("last_event_$ts", "$severity|$kind|$detail").apply()
    }
}

class VigilVpnService : VpnService() {
    private val running = AtomicBoolean(false)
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

        val pfd = builder.establish() ?: run {
            running.set(false)
            return
        }
        tunInterface = pfd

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
        val snap = VigilRuntimeState.snapshot() ?: return
        val parsed = parseIpTransport(packet) ?: return

        // 1. UDP/53 DNS -> delegate 100% to `VigilNative.evaluateDnsPacket` (+ `lists.blk`).
        if (parsed.isUdp && parsed.dstPort == 53 && parsed.payload.isNotEmpty()) {
            val resp = runCatching {
                VigilNative.evaluateDnsPacket(
                    policyJson = snap.policyJson,
                    grantsJson = snap.grantsJson,
                    packet = parsed.payload,
                    listsBlkB64 = snap.listsBlkB64,
                    trustedNow = snap.trustedNowUnixSecs,
                    clockTampered = snap.clockTampered,
                )
            }.getOrNull() ?: return

            if (!resp.optBoolean("ok", false)) return
            val data = resp.optJSONObject("data") ?: return
            val tamperKind = data.optString("tamper_kind", "")
            if (tamperKind.isNotEmpty()) {
                VigilTelemetryBridge.emit(
                    context = this,
                    kind = tamperKind,
                    severity = data.optString("tamper_severity", "HIGH_TAMPER"),
                    detail = data.optString("reason", "dns_bypass_blocked"),
                )
            }

            val action = data.optString("action", "block")
            if (action == "block" || action == "rewrite_safesearch") {
                val replyB64 = data.optString("response_packet_b64", "")
                if (replyB64.isNotEmpty()) {
                    val dnsReply = Base64.decode(replyB64, Base64.DEFAULT)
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
                grantsJson = snap.grantsJson,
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
        val tamperKind = data.optString("tamper_kind", "")
        if (tamperKind.isNotEmpty()) {
            VigilTelemetryBridge.emit(
                context = this,
                kind = tamperKind,
                severity = data.optString("tamper_severity", "HIGH_TAMPER"),
                detail = data.optString("reason", "transport_bypass_blocked"),
            )
        }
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
