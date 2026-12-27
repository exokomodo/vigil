// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.net.InetAddress
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

    /** An IPv6 packet with [next] as its first header, and [content] after the IP header. */
    private fun ipv6(next: Int, vararg content: Int): ByteArray =
        ByteArray(40).also {
            it[0] = 0x60
            it[5] = content.size.toByte()
            it[6] = next.toByte()
        } + content.map(Int::toByte)

    @Test
    fun `the housekeeping of IPv6 is no packet to report`() {
        val routerSolicitation = ipv6(58, 133, 0, 0, 0, 0, 0, 0, 0)
        // As Android sends it: behind a hop-by-hop header with the router alert option.
        val multicastReport = ipv6(0, 58, 0, 5, 2, 0, 0, 1, 0, 143, 0, 0, 0, 0, 0, 0, 0)
        for (packet in listOf(routerSolicitation, multicastReport)) {
            assertNull("nothing forwards it", parseIpTransport(packet))
            assertTrue(isOrdinaryHousekeeping(packet))
            for (size in 0 until packet.size) assertFalse(isOrdinaryHousekeeping(packet.copyOf(size)))
        }
    }

    @Test
    fun `other packets that cannot be taken apart are still reported`() {
        val content = intArrayOf(17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        // UDP behind an extension header, a fragment, and a VPN protocol.
        for (next in listOf(0, 44, 50)) assertFalse(isOrdinaryHousekeeping(ipv6(next, *content)))
        val overIpv4 = buildUdpReply(query("198.18.0.2", "198.18.0.1"), ByteArray(40))!!
        assertFalse(isOrdinaryHousekeeping(overIpv4.also { it[6] = 58 }))
    }

    @Test
    fun `a fragment over IPv4 is not taken for a whole packet`() {
        val whole = buildUdpReply(query("198.18.0.2", "192.0.2.1"), ByteArray(40))!!
        fun withFlags(first: Int, second: Int) = whole.copyOf().also {
            it[6] = first.toByte()
            it[7] = second.toByte()
        }
        assertNotNull("may not be split", parseIpTransport(withFlags(0x40, 0)))
        // The first fragment, one in the middle, and the last one with a small and a large offset.
        for ((first, second) in listOf(0x20 to 0, 0x20 to 0xAB, 0 to 1, 0x1F to 0)) {
            val fragment = withFlags(first, second)
            assertNull(parseIpTransport(fragment))
            assertFalse("it is reported", isOrdinaryHousekeeping(fragment))
        }
    }

    /** What Android sends when [answer] came for a port that no app has open. */
    private fun portUnreachable(answer: ByteArray): ByteArray =
        ByteArray(28).also {
            it[0] = 0x45
            it[9] = 1
            it[20] = 3
            it[21] = 3
        } + answer

    @Test
    fun `an answer to a closed UDP port is no finding`() {
        val late = buildUdpReply(query("198.18.0.2", "192.0.2.1"), ByteArray(0))!!
        val packet = portUnreachable(late)
        assertNull("nothing forwards it", parseIpTransport(packet))
        assertTrue(isOrdinaryHousekeeping(packet))
        for (size in 0 until packet.size) assertFalse(isOrdinaryHousekeeping(packet.copyOf(size)))
    }

    @Test
    fun `other ICMP over IPv4 is still reported`() {
        val late = buildUdpReply(query("198.18.0.2", "192.0.2.1"), ByteArray(0))!!
        val packet = portUnreachable(late)
        // A ping, another reason, an answer that was TCP, a fragment, and a header that is too short.
        for ((at, value) in listOf(20 to 8, 21 to 1, 37 to 6, 6 to 0x20, 0 to 0x44)) {
            assertFalse(isOrdinaryHousekeeping(packet.copyOf().also { it[at] = value.toByte() }))
        }
    }

    @Test
    fun `reports about multicast groups over IPv4 are no finding`() {
        // As Android sends it: with the router alert option.
        val report = ByteArray(40).also {
            it[0] = 0x46
            it[9] = 2
            it[24] = 0x22
        }
        assertNull("nothing forwards it", parseIpTransport(report))
        assertTrue(isOrdinaryHousekeeping(report))
        // Cut, a protocol of a VPN, and a fragment.
        assertFalse(isOrdinaryHousekeeping(report.copyOf(31)))
        assertFalse(isOrdinaryHousekeeping(report.copyOf().also { it[9] = 47 }))
        assertFalse(isOrdinaryHousekeeping(report.copyOf().also { it[6] = 0x20 }))
    }
}
