// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.net.BindException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

private const val NXDOMAIN = 3

/** DNS queries, from an app to a DNS server on this computer and back. Rust is the real library. */
class VigilDnsForwarderTest {
    /** A DNS server. [udp] gives the packets to send back, and [tcp] the answer to a query over TCP. */
    private class DnsServer(
        address: String,
        port: Int = 0,
        val tcp: ((ByteArray) -> ByteArray)? = null,
        val udp: (ByteArray) -> List<ByteArray>,
    ) : Closeable {
        val received = CopyOnWriteArrayList<ByteArray>()
        val address: InetAddress = InetAddress.getByName(address)
        private val listener = ServerSocket(port, 5, this.address)
        val port: Int = listener.localPort
        private val socket = try {
            DatagramSocket(this.port, this.address)
        } catch (e: BindException) {
            listener.close()
            throw e
        }

        init {
            thread(isDaemon = true) { runCatching { while (true) serveUdp() } }
            thread(isDaemon = true) { runCatching { while (true) listener.accept().use(::serveTcp) } }
        }

        private fun serveUdp() {
            val packet = DatagramPacket(ByteArray(5_000), 5_000)
            socket.receive(packet)
            val query = packet.data.copyOf(packet.length)
            received += query
            for (answer in udp(query)) socket.send(DatagramPacket(answer, answer.size, packet.socketAddress))
        }

        private fun serveTcp(client: Socket) {
            val input = DataInputStream(client.getInputStream())
            val query = ByteArray(input.readUnsignedShort()).also(input::readFully)
            val answer = tcp?.invoke(query) ?: return
            val out = client.getOutputStream()
            out.write(byteArrayOf((answer.size ushr 8).toByte(), answer.size.toByte()))
            // In two parts, as TCP may deliver it.
            out.write(answer, 0, answer.size / 2)
            out.flush()
            Thread.sleep(20)
            out.write(answer, answer.size / 2, answer.size - answer.size / 2)
        }

        override fun close() {
            socket.close()
            listener.close()
        }
    }

    private class Path(vararg servers: InetAddress) : VigilNetworkPath {
        override val dnsServers = servers.toList()
        override fun bind(socket: DatagramSocket) = Unit
        override fun bind(socket: Socket) = Unit
    }

    private val ally = TestAlly()
    private val problems = CopyOnWriteArrayList<String>()
    private val findings = CopyOnWriteArrayList<VigilFinding>()
    private val noAnswer = CopyOnWriteArrayList<String>()
    private val replies = LinkedBlockingQueue<ByteArray>()
    private val open = mutableListOf<Closeable>()
    private var ms = 0L
    private val health = VigilDnsHealth { ms }

    @Volatile
    private var path: VigilNetworkPath? = null

    @Before
    fun begin() {
        VigilRuntimeState.clear()
        VigilRuntimeState.monotonicSecs = { 1_000 }
        VigilRuntimeState.wallUnixSecs = { Kat.now }
        VigilRuntimeState.useClock {
            VigilNative.resumeClock(
                JSONObject()
                    .put("high_water_unix_ts", Kat.now)
                    .put("confirmed_unix_ts", Kat.now)
                    .put("monotonic_secs", 1_000)
                    .put("wall_unix_ts", Kat.now)
                    .toString(),
            )
        }
        enforce(1, "denied.test")
        VigilLiveCounters.handOver { }
    }

    @After
    fun end() = open.forEach(Closeable::close)

    private fun enforce(version: Long, deny: String) {
        val pins = VigilPolicyPins(ally.publicKey, Kat.USER_ID, Kat.deviceId, 0, null)
        VigilRuntimeState.enforce(VigilRuntimeState.verify(pins, ally.policy(version, deny = deny), Kat.now), null)
    }

    /**
     * Have [make] choose free ports until it gets all that it needs. A port that is free for TCP, or at one address, can
     * be taken for UDP or at another address.
     */
    private fun <T> onFreePorts(make: () -> T): T {
        repeat(50) {
            try {
                return make()
            } catch (_: BindException) {
                // The next try gets another port.
            }
        }
        return make()
    }

    /** With a [port], that one or a [BindException]. */
    private fun server(
        address: String = "127.0.0.1",
        port: Int = 0,
        tcp: ((ByteArray) -> ByteArray)? = null,
        udp: (ByteArray) -> List<ByteArray>,
    ): DnsServer {
        val make = { DnsServer(address, port, tcp, udp) }
        return (if (port == 0) onFreePorts(make) else make()).also { open += it }
    }

    private fun forwarder(
        port: Int,
        limits: VigilDnsLimits = VigilDnsLimits(deadlineMs = 1_500, perServerMs = 300),
    ): VigilDnsForwarder {
        val decisions = VigilDecisions({ false }, { what, message -> problems += "$what $message" }, { findings += it })
        return VigilDnsForwarder(decisions, VigilRuntimeState::snapshot, { path }, health, { noAnswer += it }, { null }, limits, port)
            .also { open += it }
    }

    private fun VigilDnsForwarder.ask(query: ByteArray) =
        answer(VigilRuntimeState.snapshot()!!, query) { replies.add(it) }

    private fun reply(): ByteArray? = replies.poll(3, TimeUnit.SECONDS)

    private fun waitForNoAnswer(count: Int = 1) {
        val end = System.nanoTime() + 3_000_000_000
        while (noAnswer.size < count && System.nanoTime() < end) Thread.sleep(5)
        assertEquals(count, noAnswer.size)
        assertTrue(replies.isEmpty())
    }

    /** An answer to [query] with records of these types and contents for the name in it. */
    private fun answerTo(query: ByteArray, vararg records: Pair<Int, ByteArray>, flags: Int = 0x8180): ByteArray {
        val head = query.copyOf()
        head[2] = (flags ushr 8).toByte()
        head[3] = flags.toByte()
        head[7] = records.size.toByte()
        return records.fold(head) { message, (type, data) ->
            val size = byteArrayOf((data.size ushr 8).toByte(), data.size.toByte())
            message + byteArrayOf(0xC0.toByte(), 12, 0, type.toByte(), 0, 1, 0, 0, 0, 60) + size + data
        }
    }

    private val address = 1 to byteArrayOf(192.toByte(), 0, 2, 1)

    private fun code(reply: ByteArray?): Int = reply!![3].toInt() and 0x0F

    private fun counted(): Map<String, Any> {
        lateinit var counts: VigilCounts
        VigilLiveCounters.handOver { counts = it }
        return counts.toJson().toMap()
    }

    @Test
    fun `an allowed query gets the answer of the server, over IPv4 and IPv6`() {
        for (host in listOf("127.0.0.1", "::1")) {
            val server = server(host) { listOf(answerTo(it, address)) }
            path = Path(server.address)
            val query = dnsQuery("example.org")
            forwarder(server.port).ask(query)
            assertArrayEquals(answerTo(query, address), reply())
            assertArrayEquals(query, server.received.single())
        }
        val ipv6 = dnsQuery("example.org", type = 28)
        val server = server { listOf(answerTo(it, 28 to ByteArray(16) { 1 })) }
        path = Path(server.address)
        forwarder(server.port).ask(ipv6)
        assertArrayEquals(answerTo(ipv6, 28 to ByteArray(16) { 1 }), reply())
        assertEquals(true, health.answers())
        assertEquals(3L, counted()["dns_queries_total"])
        assertTrue(problems.isEmpty() && noAnswer.isEmpty())
    }

    @Test
    fun `a blocked query gets its answer at once and never leaves the phone`() {
        val server = server { listOf(answerTo(it, address)) }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("denied.test"))
        assertEquals(NXDOMAIN, code(replies.poll()))
        assertTrue(server.received.isEmpty())
        assertEquals(1L, counted()["dns_blocked"])
    }

    @Test
    fun `an answer that leads to a blocked name is blocked and counted once`() {
        val server = server { listOf(answerTo(it, 5 to dnsName("denied.test"))) }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("example.org"))
        assertEquals(NXDOMAIN, code(reply()))
        val counts = counted()
        assertEquals(1L, counts["dns_queries_total"])
        assertEquals(1L, counts["dns_blocked"])
    }

    @Test
    fun `the key for a hidden name is taken out of an answer`() {
        val withKey = byteArrayOf(0, 1, 0, 0, 5, 0, 4, 1, 2, 3, 4)
        val server = server { listOf(answerTo(it, 65 to withKey)) }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("example.org", type = 65))
        assertArrayEquals(byteArrayOf(0, 3, 0, 1, 0), reply()!!.takeLast(5).toByteArray())
    }

    @Test
    fun `a search site gets the address of its safe version`() {
        val server = server { listOf(answerTo(it, address)) }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("www.google.com"))
        val reply = reply()!!
        assertEquals("an alias and an address", 2, reply[7].toInt())
        assertArrayEquals(address.second, reply.takeLast(4).toByteArray())
        assertArrayEquals(dnsQuery("forcesafesearch.google.com"), server.received.single())
    }

    @Test
    fun `packets that do not answer the query are ignored until the right one comes`() {
        val server = server { query ->
            val good = answerTo(query, address)
            val otherId = good.copyOf().also { it[1] = 9 }
            val otherName = answerTo(dnsQuery("other.test"), address)
            listOf(otherId, otherName, query, byteArrayOf(1), good)
        }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("example.org"))
        assertArrayEquals(answerTo(dnsQuery("example.org"), address), reply())
        assertTrue(problems.isEmpty())
    }

    @Test
    fun `an answer from another port or address does not count`() {
        val stranger = DatagramSocket(0, InetAddress.getByName("127.0.0.1")).also { open += it }
        // The server says nothing. The other one learns where the query came from, as somebody on the way could.
        val listening = DatagramSocket(0, InetAddress.getByName("127.0.0.1")).also { open += it }
        thread(isDaemon = true) {
            runCatching {
                while (true) {
                    val packet = DatagramPacket(ByteArray(5_000), 5_000)
                    listening.receive(packet)
                    val answer = answerTo(packet.data.copyOf(packet.length), address)
                    stranger.send(DatagramPacket(answer, answer.size, packet.socketAddress))
                }
            }
        }
        path = Path(listening.localAddress)
        forwarder(listening.localPort).ask(dnsQuery("example.org"))
        waitForNoAnswer()
        assertEquals(false, health.answers())
    }

    @Test
    fun `an answer that was cut is fetched whole over TCP and checked too`() {
        val cut = { query: ByteArray -> listOf(answerTo(query, flags = 0x8380)) }
        val long = Array(80) { 16 to ByteArray(30) { 29 } }
        val whole = server(tcp = { answerTo(it, *long) }, udp = cut)
        path = Path(whole.address)
        forwarder(whole.port).ask(dnsQuery("example.org", type = 16))
        assertArrayEquals(answerTo(dnsQuery("example.org", type = 16), *long), reply())

        val alias = server(tcp = { answerTo(it, 5 to dnsName("denied.test")) }, udp = cut)
        forwarder(alias.port).ask(dnsQuery("example.org"))
        assertEquals(NXDOMAIN, code(reply()))

        val otherId = server(tcp = { query -> answerTo(query, address).also { it[1] = 9 } }, udp = cut)
        forwarder(otherId.port).ask(dnsQuery("example.org"))
        waitForNoAnswer()
    }

    @Test
    fun `a server that does not answer is given up, and the next one is asked`() {
        val (working, silent) = onFreePorts {
            val working = server("127.0.0.2") { listOf(answerTo(it, address)) }
            working to server("127.0.0.1", port = working.port) { emptyList() }
        }
        path = Path(silent.address, working.address)
        forwarder(working.port).ask(dnsQuery("example.org"))
        assertArrayEquals(answerTo(dnsQuery("example.org"), address), reply())
        assertEquals(1, silent.received.size)
    }

    @Test
    fun `no answer means none, in time and noted without the name of the site`() {
        val silent = server { emptyList() }
        path = Path(silent.address)
        val limits = VigilDnsLimits(deadlineMs = 250, perServerMs = 200)
        val began = System.nanoTime()
        forwarder(silent.port, limits).ask(dnsQuery("example.org"))
        waitForNoAnswer()
        assertTrue(System.nanoTime() - began < 1_500_000_000)
        assertFalse(noAnswer.single().contains("example"))
        assertEquals(false, health.answers())
    }

    @Test
    fun `a lookup goes on over the next network when the network changes`() {
        val working = server("127.0.0.2") { listOf(answerTo(it, address)) }
        val gone = object : VigilNetworkPath {
            override val dnsServers = listOf(InetAddress.getByName("127.0.0.1"))
            override fun bind(socket: DatagramSocket) {
                path = Path(working.address)
                throw IOException("the network is gone")
            }
            override fun bind(socket: Socket) = throw IOException("the network is gone")
        }
        path = gone
        forwarder(working.port).ask(dnsQuery("example.org"))
        assertArrayEquals(answerTo(dnsQuery("example.org"), address), reply())
    }

    @Test
    fun `without a network there is no answer, and that says nothing about the filter`() {
        for (nothing in listOf(null, Path())) {
            path = nothing
            forwarder(1).ask(dnsQuery("example.org"))
        }
        waitForNoAnswer(2)
        assertNull(health.answers())
    }

    @Test
    fun `a rule that came while the server was asked counts`() {
        val server = server {
            enforce(2, "example.org")
            listOf(answerTo(it, address))
        }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("example.org"))
        assertEquals(NXDOMAIN, code(reply()))
    }

    @Test
    fun `an answer is dropped when Rust can no longer check it`() {
        val server = server {
            VigilRuntimeState.clear()
            listOf(answerTo(it, address))
        }
        path = Path(server.address)
        forwarder(server.port).ask(dnsQuery("example.org"))
        waitForNoAnswer()
    }

    @Test
    fun `more lookups than the limit are refused and not sent`() {
        val silent = server { emptyList() }
        path = Path(silent.address)
        val forwarder = forwarder(silent.port, VigilDnsLimits(deadlineMs = 1_000, perServerMs = 1_000, underWay = 2))
        repeat(5) { id -> forwarder.ask(dnsQuery("example.org").also { it[1] = id.toByte() }) }
        assertEquals(3, noAnswer.size)
        // One that needs no server still gets its answer.
        forwarder.ask(dnsQuery("denied.test"))
        assertEquals(NXDOMAIN, code(replies.poll()))
        val end = System.nanoTime() + 3_000_000_000
        while (noAnswer.size < 5 && System.nanoTime() < end) Thread.sleep(5)
        assertEquals(setOf<Byte>(0, 1), silent.received.map { it[1] }.toSet())
    }

    @Test
    fun `what is no plain query goes nowhere`() {
        val server = server { listOf(answerTo(it, address)) }
        path = Path(server.address)
        val query = dnsQuery("example.org")
        val forwarder = forwarder(server.port)
        forwarder.ask(answerTo(query, address))
        assertNull(replies.poll(200, TimeUnit.MILLISECONDS))
        assertNull(health.answers())
        forwarder.ask(query.copyOf().also { it[2] = 0x28 })
        val refusal = replies.poll(1, TimeUnit.SECONDS)
        assertEquals("not supported", 4, refusal!![3].toInt() and 0x0F)
        assertTrue(server.received.isEmpty())
    }

    @Test
    fun `when no app asked, a query of our own finds out whether there are answers`() {
        val server = server { listOf(answerTo(it, flags = 0x8183)) }
        path = Path(server.address)
        val forwarder = forwarder(server.port)
        assertEquals(true, forwarder.answers())
        assertEquals("one is enough for a while", true, forwarder.answers())
        val sent = server.received.single()
        assertArrayEquals(dnsQuery("probe.invalid").drop(2).toByteArray(), sent.drop(2).toByteArray())
        assertEquals("only the apps count", 0L, counted()["dns_queries_total"])
        assertTrue(replies.isEmpty() && problems.isEmpty() && findings.isEmpty())
        ms += VigilDnsHealth.RECENT_MS + 1
        assertEquals(true, forwarder.answers())
        assertEquals(2, server.received.size)
    }

    @Test
    fun `a query of our own without an answer is bad health, and without a network it is unknown`() {
        val silent = server { emptyList() }
        val forwarder = forwarder(silent.port)
        assertNull(forwarder.answers())
        path = Path(silent.address)
        assertEquals(false, forwarder.answers())
        assertEquals(0L, counted()["dns_queries_total"])
    }

    @Test
    fun `without a policy there is no query of our own`() {
        val server = server { listOf(answerTo(it, address)) }
        path = Path(server.address)
        val forwarder = forwarder(server.port)
        VigilRuntimeState.stopEnforcing()
        assertNull(forwarder.answers())
        assertTrue(server.received.isEmpty())
    }

    @Test
    fun `a blocked query of our own is an answer that does not count as blocked`() {
        enforce(2, "probe.invalid")
        assertEquals(true, forwarder(1).answers())
        assertEquals(0L, counted()["dns_blocked"])
    }

    @Test
    fun `the health is what happened to the last queries, and unknown when there were none`() {
        assertNull(health.answers())
        health.answered()
        repeat(VigilDnsHealth.FAILURES - 1) { health.failed() }
        assertEquals("a few without an answer are normal", true, health.answers())
        health.failed()
        assertEquals(false, health.answers())
        health.answered()
        assertEquals(true, health.answers())
        ms += VigilDnsHealth.RECENT_MS + 1
        assertNull(health.answers())
        health.failed()
        assertEquals(false, health.answers())
        health.reset()
        assertNull(health.answers())
    }
}
