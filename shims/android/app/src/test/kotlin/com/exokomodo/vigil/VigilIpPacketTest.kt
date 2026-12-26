// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.net.InetAddress
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VigilIpPacketTest {
    private fun address(text: String): ByteArray = InetAddress.getByName(text).address

    private fun query(from: String, to: String): VigilIpPacket {
        val source = address(from)
        return VigilIpPacket(if (source.size == 4) 4 else 6, source, address(to), to, 40_000, 53, true, ByteArray(0))
    }

    /** The sum of all 16-bit words, which is 0xFFFF where a checksum is right. */
    private fun sum(vararg parts: ByteArray): Int {
        var sum = 0
        for (part in parts) {
            val words = ByteBuffer.wrap(if (part.size % 2 == 0) part else part + 0)
            while (words.hasRemaining()) sum += words.short.toInt() and 0xFFFF
        }
        while (sum > 0xFFFF) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum
    }

    @Test
    fun `an answer goes back over IPv4 and IPv6 with checksums that are right`() {
        val pairs = listOf("198.18.0.2" to "198.18.0.1", "fd00:7669:6769:6c::2" to "fd00:7669:6769:6c::1")
        for ((app, server) in pairs) {
            for (size in listOf(1, 2, 511, 1_400, 4_096)) {
                val payload = ByteArray(size) { (it * 7).toByte() }
                val packet = buildUdpReply(query(app, server), payload)!!
                val reply = parseIpTransport(packet)!!
                assertArrayEquals(address(server), reply.srcIpBytes)
                assertArrayEquals(address(app), reply.dstIpBytes)
                assertEquals(53, reply.srcPort)
                assertEquals(40_000, reply.dstPort)
                assertTrue(reply.isUdp)
                assertArrayEquals(payload, reply.payload)

                val header = if (reply.version == 4) 20 else 40
                if (reply.version == 4) assertEquals(0xFFFF, sum(packet.copyOf(header)))
                val udp = packet.copyOfRange(header, packet.size)
                val lengthAndProtocol = ByteBuffer.allocate(6).putInt(udp.size).putShort(17).array()
                assertEquals(0xFFFF, sum(reply.srcIpBytes, reply.dstIpBytes, lengthAndProtocol, udp))
            }
        }
    }

    @Test
    fun `an answer that does not fit in a packet is not sent`() {
        assertNull(buildUdpReply(query("198.18.0.2", "198.18.0.1"), ByteArray(65_508)))
    }

    @Test
    fun `packets that are cut or carry something else are not taken apart`() {
        val whole = buildUdpReply(query("198.18.0.2", "198.18.0.1"), ByteArray(0))!!
        for (size in 0 until whole.size) assertNull(parseIpTransport(whole.copyOf(size)))
        assertNull(parseIpTransport(whole.copyOf().also { it[9] = 1 }))
        assertNull(parseIpTransport(whole.copyOf().also { it[0] = 0x55 }))
    }
}
