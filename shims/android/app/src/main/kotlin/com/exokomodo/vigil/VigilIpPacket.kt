// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The headers of the packets in the tunnel. Nothing here uses an Android class, so the tests run it.

package com.exokomodo.vigil

import java.net.InetAddress

/** A TCP or UDP packet that an app sent. */
internal class VigilIpPacket(
    val version: Int,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val isUdp: Boolean,
    val payload: ByteArray,
)

/**
 * The headers of [packet], or `null` when they cannot be taken apart or it is neither TCP nor UDP. A fragment gives
 * `null` too, because only the first one has ports. Over IPv6 its next header already says so.
 */
internal fun parseIpTransport(packet: ByteArray): VigilIpPacket? {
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
            if (readU16BE(packet, 6) and MORE_FRAGMENTS_OR_OFFSET != 0) return null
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
            VigilIpPacket(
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
            VigilIpPacket(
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

/**
 * Whether [packet] is one that Android itself sends into the tunnel on an ordinary network. It is dropped like all
 * that [parseIpTransport] cannot take apart, but it is no finding.
 */
internal fun isOrdinaryHousekeeping(packet: ByteArray): Boolean {
    if (packet.isEmpty()) return false
    return when ((packet[0].toInt() ushr 4) and 0x0F) {
        4 -> isIpv4Housekeeping(packet)
        6 -> isIcmpV6(packet)
        else -> false
    }
}

/**
 * Over IPv4 there are two kinds: IGMP, which reports the multicast groups that apps join, and the ICMP message that a
 * UDP answer came for a port that no app has open any more. Any other ICMP, such as a ping, is reported.
 */
private fun isIpv4Housekeeping(packet: ByteArray): Boolean {
    if (packet.size < 20 || readU16BE(packet, 6) and MORE_FRAGMENTS_OR_OFFSET != 0) return false
    val content = (packet[0].toInt() and 0x0F) * 4
    if (content < 20 || packet.size < content + 8) return false
    if (packet[9] == IGMP) return true

    // Behind the ICMP header comes the start of the answer: its IP header and its UDP header.
    val answer = content + 8
    return packet[9] == ICMP && packet[content] == DESTINATION_UNREACHABLE &&
        packet[content + 1] == PORT_UNREACHABLE && packet.size >= answer + 28 &&
        (packet[answer].toInt() ushr 4) and 0x0F == 4 && packet[answer + 9] == UDP
}

/**
 * Whether [packet] is ICMPv6, which each IPv6 network uses to find routers and neighbors. Android sends it into the
 * tunnel all the time. It can come behind a hop-by-hop header, as reports about multicast groups do.
 */
private fun isIcmpV6(packet: ByteArray): Boolean {
    if (packet.size < 48) return false
    val hasOptions = packet[6] == HOP_BY_HOP
    val protocol = if (hasOptions) packet[40] else packet[6]
    val offset = if (hasOptions) 40 + ((packet[41].toInt() and 0xFF) + 1) * 8 else 40
    return protocol == ICMP_V6 && packet.size >= offset + 8
}

/** The IP packet that brings [payload] back to the app that sent [query] over UDP, or `null` if it does not fit in one. */
internal fun buildUdpReply(query: VigilIpPacket, payload: ByteArray): ByteArray? {
    val ipHeader = if (query.version == 4) 20 else 40
    val udpLen = 8 + payload.size
    if (ipHeader + udpLen > 65_535) return null

    val out = ByteArray(ipHeader + udpLen)
    if (query.version == 4) {
        out[0] = 0x45
        writeU16BE(out, 2, out.size)
        out[8] = 64
        out[9] = UDP
        query.dstIpBytes.copyInto(out, 12)
        query.srcIpBytes.copyInto(out, 16)
        writeU16BE(out, 10, internetChecksum(out, 0, ipHeader))
    } else {
        out[0] = 0x60
        writeU16BE(out, 4, udpLen)
        out[6] = UDP
        out[7] = 64
        query.dstIpBytes.copyInto(out, 8)
        query.srcIpBytes.copyInto(out, 24)
    }
    writeU16BE(out, ipHeader, query.dstPort)
    writeU16BE(out, ipHeader + 2, query.srcPort)
    writeU16BE(out, ipHeader + 4, udpLen)
    payload.copyInto(out, ipHeader + 8)

    // Over both addresses, the protocol, the length, and the UDP header and payload. IPv6 requires it.
    val addresses = if (query.version == 4) 12 else 8
    val checksum = internetChecksum(out, addresses, out.size, UDP + udpLen)
    writeU16BE(out, ipHeader + 6, if (checksum == 0) 0xFFFF else checksum)
    return out
}

private const val MORE_FRAGMENTS_OR_OFFSET = 0x3FFF
private const val HOP_BY_HOP: Byte = 0
private const val ICMP: Byte = 1
private const val IGMP: Byte = 2
private const val DESTINATION_UNREACHABLE: Byte = 3
private const val PORT_UNREACHABLE: Byte = 3
private const val UDP: Byte = 17
private const val ICMP_V6: Byte = 58

private fun internetChecksum(buf: ByteArray, from: Int, to: Int, start: Int = 0): Int {
    var sum = start
    for (i in from until to step 2) {
        sum += (buf[i].toInt() and 0xFF) shl 8
        if (i + 1 < to) sum += buf[i + 1].toInt() and 0xFF
    }
    while ((sum ushr 16) != 0) {
        sum = (sum and 0xFFFF) + (sum ushr 16)
    }
    return sum.inv() and 0xFFFF
}

private fun readU16BE(buf: ByteArray, offset: Int): Int =
    ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

private fun writeU16BE(buf: ByteArray, offset: Int, value: Int) {
    buf[offset] = (value ushr 8).toByte()
    buf[offset + 1] = value.toByte()
}
