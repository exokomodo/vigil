// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

private const val MTU = 1_400
private const val SOON_SECS = 20L
private const val FIN = 0x01
private const val SYN = 0x02
private const val RST = 0x04
private const val ACK = 0x10

/** TCP connections and UDP, from an app through Rust to a server on this computer and back. Rust is the real library. */
class VigilRelayTest {
    /** The address of this computer in its network. The relay connects to no loopback address. */
    private val here: InetAddress = DatagramSocket().use {
        // This sends nothing.
        it.connect(InetSocketAddress("192.0.2.1", 9))
        it.localAddress
    }
    private val ally = TestAlly()
    private val problems = CopyOnWriteArrayList<String>()
    private val begun = CopyOnWriteArrayList<String>()
    private val findings = CopyOnWriteArrayList<String>()
    private val trouble = CopyOnWriteArrayList<String>()
    private val toApp = LinkedBlockingQueue<ByteArray>()
    private val open = mutableListOf<Closeable>()
    private var beginGrantUse: (String) -> Boolean = { false }
    private val decisions = VigilDecisions(
        beginGrantUse = { id -> beginGrantUse(id).also { begun += id } },
        onError = { _, message -> problems += message },
        onFinding = { findings += it.kind },
    )
    private lateinit var relay: VigilRelay

    /** What an app does with one connection. The way to the relay loses nothing, so this never sends twice. */
    private inner class App(private val port: Int, private val to: InetAddress = here) {
        private var sequence = 1_000
        private var next = 0
        val received = ByteArrayOutputStream()
        var connected = false
        var ended = false
        var reset = false

        init {
            send(SYN)
            sequence += 1
        }

        fun send(flags: Int, data: ByteArray = ByteArray(0)) {
            relay.packetFromApp(segment(to, port, flags, sequence, next, data))
            sequence += data.size
        }

        /** Take what the relay sends until [done], and acknowledge it. */
        fun until(done: () -> Boolean) {
            while (!done()) {
                val packet = toApp.poll(SOON_SECS, TimeUnit.SECONDS) ?: throw AssertionError("nothing came")
                val tcp = ByteBuffer.wrap(packet, 20, packet.size - 20).slice()
                val flags = tcp.get(13).toInt()
                val data = packet.copyOfRange(20 + ((tcp.get(12).toInt() and 0xF0) shr 2), packet.size)
                reset = reset || flags and RST != 0
                if (reset) continue
                if (flags and SYN != 0) {
                    connected = true
                    next = tcp.getInt(4) + 1
                    send(ACK)
                    continue
                }
                assertEquals("in order", next, tcp.getInt(4))
                received.write(data)
                next += data.size
                if (flags and FIN != 0) {
                    ended = true
                    next += 1
                }
                if (data.isNotEmpty() || flags and FIN != 0) send(ACK)
            }
        }
    }

    private fun segment(
        to: InetAddress,
        port: Int,
        flags: Int,
        sequence: Int,
        acknowledged: Int,
        data: ByteArray,
    ): ByteArray {
        val source = byteArrayOf(198.toByte(), 18, 0, 2)
        val packet = ByteBuffer.allocate(40 + data.size)
        packet.put(0x45).put(0).putShort(packet.capacity().toShort()).putInt(0).put(64).put(6).putShort(0)
        packet.put(source).put(to.address)
        packet.putShort(40_000.toShort()).putShort(port.toShort()).putInt(sequence).putInt(acknowledged)
        packet.put(0x50).put(flags.toByte()).putShort(-1).putInt(0).put(data)
        packet.putShort(10, checksum(packet.array(), 0, 20, 0))
        packet.putShort(36, checksum(packet.array(), 12, packet.capacity(), 6 + 20 + data.size))
        return packet.array()
    }

    private fun checksum(bytes: ByteArray, from: Int, to: Int, start: Int): Short {
        var sum = start
        for (i in from until to) sum += (bytes[i].toInt() and 0xFF) shl (if ((i - from) % 2 == 0) 8 else 0)
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toShort()
    }

    /** A TLS greeting that names [site]. */
    private fun greeting(site: String): ByteArray {
        fun sized(bytes: Int, content: ByteArray) =
            ByteArray(bytes) { (content.size ushr (8 * (bytes - 1 - it))).toByte() } + content
        val name = sized(2, byteArrayOf(0) + sized(2, site.toByteArray()))
        val extensions = sized(2, byteArrayOf(0, 0) + sized(2, name))
        val hello = byteArrayOf(3, 3) + ByteArray(32) + byteArrayOf(0, 0, 2, 0x13, 1, 1, 0) + extensions
        return byteArrayOf(22, 3, 1) + sized(2, byteArrayOf(1) + sized(3, hello))
    }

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
        val pins = VigilPolicyPins(ally.publicKey, Kat.USER_ID, Kat.deviceId, 0, null)
        val policy = ally.policy(1, deny = "denied.test")
        VigilRuntimeState.enforce(VigilRuntimeState.verify(pins, policy, Kat.now), null)
        VigilLiveCounters.handOver { }
        relay = VigilRelay(
            decisions = decisions,
            snapshot = VigilRuntimeState::snapshot,
            toApps = { packet, length -> toApp += packet.copyOf(length) },
            onError = { trouble += it },
            onLimit = { trouble += it },
            mtu = MTU,
            tunnelAddresses = listOf("198.18.0.1", "fd00:7669:6769:6c::1"),
        )
        VigilRuntimeState.onChange = relay::recheck
        open += relay
    }

    @After
    fun end() {
        open.forEach(Closeable::close)
        VigilRuntimeState.onChange = {}
        VigilRuntimeState.clear()
        assertEquals(emptyList<String>(), problems)
        assertEquals(emptyList<String>(), trouble)
    }

    private fun serve(serve: (Socket) -> Unit): Int {
        val listener = ServerSocket(0, 5, here).also { open += it }
        thread(isDaemon = true) { runCatching { while (true) listener.accept().use(serve) } }
        return listener.localPort
    }

    /** How many were counted as blocked since the last call. The count comes just after the reset, so this waits for [expected]. */
    private fun assertBlocked(expected: Long) {
        var blocked = 0L
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(SOON_SECS)
        do {
            Thread.sleep(50)
            VigilLiveCounters.handOver { blocked += it.toJson().getLong(VigilCounts.SNI_BLOCKED) }
        } while (blocked < expected && System.nanoTime() < end)
        assertEquals(expected, blocked)
    }

    private fun greet(site: String) = App(443).also { app ->
        app.until { app.connected }
        app.send(ACK, greeting(site))
    }

    @Test
    fun aLargeAnswerArrivesWhole() {
        val data = ByteArray(3_000_000) { (it * 31 + it / 251).toByte() }
        val port = serve { client ->
            val question = ByteArray(4).also { client.getInputStream().read(it) }
            if (question.decodeToString() == "more") client.getOutputStream().write(data)
        }
        val app = App(port)
        app.until { app.connected }
        app.send(ACK, "more".toByteArray())
        app.until { app.ended }
        assertArrayEquals(data, app.received.toByteArray())
        assertEquals(1L, relay.status().open)
        app.send(FIN or ACK)
        assertBlocked(0)
    }

    @Test
    fun aBlockedSiteGetsAReset() {
        val app = greet("denied.test")
        app.until { app.reset }
        assertBlocked(1)
        assertEquals(0, app.received.size())
    }

    /** The packet in which an app sends [data] over UDP. */
    private fun datagram(port: Int, data: ByteArray): ByteArray {
        val answered = VigilIpPacket(
            version = 4,
            srcIpBytes = here.address,
            dstIpBytes = byteArrayOf(198.toByte(), 18, 0, 2),
            dstIp = "198.18.0.2",
            srcPort = port,
            dstPort = 40_000,
            isUdp = true,
            payload = ByteArray(0),
        )
        return buildUdpReply(answered, data)!!
    }

    @Test
    fun aDatagramReachesTheServerAndItsAnswerTheApp() {
        val server = DatagramSocket(0, here).also { open += it }
        server.soTimeout = TimeUnit.SECONDS.toMillis(SOON_SECS).toInt()
        relay.packetFromApp(datagram(server.localPort, "ping".toByteArray()))
        val received = DatagramPacket(ByteArray(100), 100)
        server.receive(received)
        assertEquals("ping", received.data.decodeToString(0, received.length))
        server.send(DatagramPacket("pong".toByteArray(), 4, received.socketAddress))
        val answer = parseIpTransport(toApp.poll(SOON_SECS, TimeUnit.SECONDS)!!)!!
        assertEquals("pong", answer.payload.decodeToString())
        assertEquals(server.localPort to 40_000, answer.srcPort to answer.dstPort)
        assertEquals(1L, relay.status().openUdp)
        assertBlocked(0)

        // Without a policy, the flow ends.
        VigilRuntimeState.clear()
        VigilRuntimeState.useGrants(emptyList())
        Thread.sleep(500)
        relay.packetFromApp(datagram(server.localPort, "ping".toByteArray()))
        server.soTimeout = 300
        assertThrows(SocketTimeoutException::class.java) { server.receive(received) }
    }

    @Test
    fun androidsOwnDnsOverTlsIsNoFindingAndThatOfAnAppIs() {
        App(853, InetAddress.getByName("198.18.0.1")).run { until { reset } }
        App(853).run { until { reset } }
        assertBlocked(1)
        // DNS over QUIC.
        relay.packetFromApp(datagram(853, "x".toByteArray()))
        assertBlocked(1)
        assertEquals(listOf("BYPASS_DNS_ATTEMPT", "BYPASS_DNS_ATTEMPT"), findings)
    }

    @Test
    fun withoutAPolicyEverythingIsRefused() {
        val connections = AtomicInteger()
        val port = serve { connections.incrementAndGet() }
        VigilRuntimeState.clear()
        val app = App(port)
        app.until { app.reset }
        assertEquals(0, connections.get())
    }

    @Test
    fun anOpenConnectionEndsWhenItIsNoLongerAllowed() {
        val ended = LinkedBlockingQueue<Int>()
        val port = serve { client -> ended += runCatching { client.getInputStream().read() }.getOrDefault(-1) }
        val app = App(port)
        app.until { app.connected }
        VigilRuntimeState.clear()
        VigilRuntimeState.useGrants(emptyList())
        app.until { app.reset }
        assertEquals(-1, ended.poll(SOON_SECS, TimeUnit.SECONDS))
    }

    @Test
    fun aSingleUseGrantOpensASiteOnlyOnceItsUseHasBegun() {
        val envelope = ally.grant("gr_once", singleUse = true)
        val uses = JSONObject()
        val grant = VigilRuntimeState.verifyGrant(envelope, ally.publicKey, Kat.deviceId, uses, Kat.now)
        VigilRuntimeState.useGrantUses(uses)
        VigilRuntimeState.useGrants(listOf(grant))

        greet("denied.test").run { until { reset } }
        assertBlocked(1)
        assertEquals(listOf("gr_once"), begun)

        beginGrantUse = {
            val request = JSONObject()
                .put("envelope", envelope)
                .put("moderator_pk_b64", ally.publicKey)
                .put("device_id", Kat.deviceId)
                .put("grant_uses", uses)
                .put("trusted_now", Kat.now)
                .put("clock_tampered", false)
            val saved = VigilNative.dataOf(VigilNative.beginGrantUse(request.toString()))
            VigilRuntimeState.useGrantUses(saved.getJSONObject("grant_uses"))
            true
        }
        toApp.clear()
        // Nothing listens on port 443 of this computer, so the connection ends, but it was not blocked.
        greet("denied.test").run { until { reset } }
        assertEquals(listOf("gr_once", "gr_once"), begun)
        assertBlocked(0)
    }

    /** What the DNS forwarder does with an answer that gives this computer's address for [site]. */
    private fun lookUp(site: String): String {
        val name = site.split('.').fold(ByteArray(0)) { all, label -> all + label.length.toByte() + label.toByteArray() }
        val question = name + byteArrayOf(0, 0, 1, 0, 1)
        fun header(flags: Int, answers: Byte) = byteArrayOf(0, 7, flags.toByte(), 0, 0, 1, 0, answers, 0, 0, 0, 0)
        val record = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4) + here.address
        return decisions.dnsAnswer(
            VigilRuntimeState.snapshot()!!,
            query = header(1, 0) + question,
            packet = header(0x81, 1) + question + record,
            relay = relay.id,
        )!!.getString("action")
    }

    private fun deny(site: String) {
        val pins = VigilPolicyPins(ally.publicKey, Kat.USER_ID, Kat.deviceId, 1, null)
        VigilRuntimeState.enforce(VigilRuntimeState.verify(pins, ally.policy(2, deny = site), Kat.now), null)
    }

    @Test
    fun aConnectionWithoutANameIsDecidedByTheNamesOfItsAddress() {
        assertEquals("allow", lookUp("later-denied.test"))
        val port = serve { it.getInputStream().read() }
        val before = App(port)
        before.until { before.connected }
        assertEquals(VigilUnnamedCount(), relay.takeUnnamed())
        deny("later-denied.test")
        before.until { before.reset }
        assertBlocked(1)
        val after = App(port)
        after.until { after.reset }
        assertBlocked(1)
    }

    @Test
    fun theNameInTheFirstBytesIsDecidedOnAtOtherPorts() {
        val received = LinkedBlockingQueue<Int>()
        val port = serve { client -> received += runCatching { client.getInputStream().read() }.getOrDefault(-1) }
        val app = App(port)
        app.until { app.connected }
        app.send(ACK, greeting("denied.test"))
        app.until { app.reset }
        assertEquals(-1, received.poll(SOON_SECS, TimeUnit.SECONDS))
        assertBlocked(1)
    }

    @Test
    fun connectionsWithoutANameAreHandedOverOnce() {
        val isPublic = !here.isSiteLocalAddress
        App(serve { it.getInputStream().read() }).run { until { connected } }
        assertEquals(VigilUnnamedCount(if (isPublic) 1 else 0, 0), relay.takeUnnamed())
        assertEquals(VigilUnnamedCount(), relay.takeUnnamed())
    }

    @Test
    fun anErrorInsideIsToldApartFromALimit() {
        val before = VigilRelayStatus(open = 3, overLimit = 1, undecided = 1, restarts = 1)
        val limits = before.copy(overLimit = 3, undecided = 2)
        assertEquals("2 over the limit, 1 without a decision in time", limits.limitsSince(before))
        assertEquals(null, limits.errorsSince(before))
        val restarted = before.copy(open = 0, restarts = 2)
        assertEquals(null, restarted.limitsSince(before))
        assertEquals("the relay restarted after errors inside: 1", restarted.errorsSince(before))
    }

    @Test
    fun closingEndsEverythingAtOnce() {
        val ended = LinkedBlockingQueue<Int>()
        val port = serve { client -> ended += runCatching { client.getInputStream().read() }.getOrDefault(-1) }
        App(port).run { until { connected } }
        val before = System.nanoTime()
        relay.close()
        assertEquals(-1, ended.poll(SOON_SECS, TimeUnit.SECONDS))
        assertTrue(System.nanoTime() - before < TimeUnit.SECONDS.toNanos(5))
        // Nothing gets in or out any more, and nobody fails.
        App(port)
        relay.recheck()
        assertEquals(null, toApp.poll(100, TimeUnit.MILLISECONDS))
    }
}
