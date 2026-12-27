// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Gets answers to DNS queries from the DNS servers of the network. Nothing here uses an Android class, so the
// tests run it. Rust decides what is sent, whether a packet answers it, and what the app gets.

package com.exokomodo.vigil

import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.random.Random
import org.json.JSONObject

/** The network that carries the tunnel, as it is now. */
internal interface VigilNetworkPath {
    /** The DNS servers that the network names, in its order. */
    val dnsServers: List<InetAddress>

    /** Have the socket use this network and go around the tunnel. */
    fun bind(socket: DatagramSocket)
    fun bind(socket: Socket)
}

/** How long a lookup may take, and how many may be under way. */
internal class VigilDnsLimits(
    /** For the whole lookup. Android asks again after 5 seconds. */
    val deadlineMs: Long = 5_000,
    /** For one server. */
    val perServerMs: Long = 2_000,
    val underWay: Int = 64,
)

/**
 * Whether DNS queries get answers, from what happened to the last ones: those of the apps, and those that
 * [VigilDnsForwarder.answers] makes when no app asked.
 */
internal class VigilDnsHealth(private val monotonicMs: () -> Long) {
    private var answeredAt: Long? = null
    private var failedAt: Long? = null
    private var failuresInARow = 0

    /** Forget what an earlier tunnel did. */
    @Synchronized
    fun reset() {
        answeredAt = null
        failedAt = null
        failuresInARow = 0
    }

    /** A query got an answer. "This name is blocked" is one too. */
    @Synchronized
    fun answered() {
        answeredAt = monotonicMs()
        failuresInARow = 0
    }

    @Synchronized
    fun failed() {
        failedAt = monotonicMs()
        failuresInARow += 1
    }

    /**
     * `false` if the last [FAILURES] queries or more got no answer, or if some did not and none did. `null` if there
     * was no query lately, because nothing is known then.
     */
    @Synchronized
    fun answers(): Boolean? {
        val failedLately = failedAt.isRecent()
        return when {
            failedLately && failuresInARow >= FAILURES -> false
            answeredAt.isRecent() -> true
            failedLately -> false
            else -> null
        }
    }

    private fun Long?.isRecent(): Boolean = this != null && monotonicMs() - this <= RECENT_MS

    companion object {
        const val FAILURES = 3

        /** A little more than the longest wait between two alarms while the phone sleeps. */
        const val RECENT_MS = 600_000L
    }
}

/**
 * Answers the DNS queries of the apps.
 *
 * [snapshot] has what a decision goes by, or `null` when nothing may be decided. [path] is asked again for each
 * server, so a lookup goes on over the next network when the network changes. [onNoAnswer] is called for each query
 * that failed, with a reason that names no site, so it has to bound what it sends.
 */
internal class VigilDnsForwarder(
    private val decisions: VigilDecisions,
    private val snapshot: () -> VigilRuntimeState.Snapshot?,
    private val path: () -> VigilNetworkPath?,
    private val health: VigilDnsHealth,
    private val onNoAnswer: (reason: String) -> Unit,
    /** The relay of the same tunnel, or `null` if there is none. */
    private val relay: () -> Long?,
    private val limits: VigilDnsLimits = VigilDnsLimits(),
    private val port: Int = 53,
) : Closeable {
    private val workers = ThreadPoolExecutor(0, limits.underWay, 30, TimeUnit.SECONDS, SynchronousQueue()) { task ->
        Thread(task, "vigil-dns").apply { isDaemon = true }
    }

    /**
     * Decide on [query], and give [reply] the answer if there is one. That can happen later and on another thread.
     * [reply] returns whether the app got it.
     */
    fun answer(now: VigilRuntimeState.Snapshot, query: ByteArray, reply: (ByteArray) -> Boolean) {
        val decision = decisions.dns(now, query) ?: return health.failed()
        val toSend = decision.packet("forward_packet_b64")
        if (toSend == null) {
            // If it is not blocked or refused, it is no query. It gets nothing, and says nothing about the filter.
            if (decision.optString("action") == "block") finish(decision.packet("response_packet_b64"), reply)
            return
        }
        try {
            workers.execute { forward(query, toSend, counted = true, reply) }
        } catch (_: RejectedExecutionException) {
            health.failed()
            onNoAnswer("${limits.underWay} lookups were under way already")
        }
    }

    /**
     * Whether queries get answers. If no app asked lately, it asks for a name that cannot exist, and waits for that.
     * It is `null` without a network or a policy. For a thread that may wait.
     *
     * Android does not let this app send a query into its own tunnel, so this one begins where the tunnel's reader
     * hands over those of the apps. It goes the same way from there on, but no counter has it.
     */
    fun answers(): Boolean? {
        health.answers()?.let { return it }
        // Asked first, because [snapshot] reports it if there is none.
        if (VigilRuntimeState.policy() == null) return null
        val now = snapshot() ?: return null
        val query = Random.nextBytes(2) + PROBE
        val decision = decisions.dns(now, query, counted = false)
        val toSend = decision?.packet("forward_packet_b64")
        if (toSend != null) {
            forward(query, toSend, counted = false) { true }
        } else {
            finish(decision?.packet("response_packet_b64")) { true }
        }
        return health.answers()
    }

    private fun forward(query: ByteArray, toSend: ByteArray, counted: Boolean, reply: (ByteArray) -> Boolean) {
        try {
            finish(lookUp(query, toSend, counted), reply)
        } catch (problem: NoAnswer) {
            if (problem.hasNetwork) health.failed()
            onNoAnswer(problem.reason)
        } catch (problem: Exception) {
            // It would end the app, and the tunnel with it.
            health.failed()
            onNoAnswer(problem.javaClass.simpleName)
        }
    }

    private fun finish(answer: ByteArray?, reply: (ByteArray) -> Boolean) {
        if (answer != null && reply(answer)) health.answered() else health.failed()
    }

    /** [hasNetwork] is false when there is nobody to ask, which says nothing about the filter. */
    private class NoAnswer(val reason: String, val hasNetwork: Boolean = true) : Exception(reason)

    /** Ask one server after the other, each at most twice, until one answers or the time is up. */
    private fun lookUp(query: ByteArray, toSend: ByteArray, counted: Boolean): ByteArray {
        val check = { packet: ByteArray -> check(query, packet, counted) }
        val end = Deadline(limits.deadlineMs)
        var tries = 0
        var lastProblem = "no server"
        while (end.leftMs() > 0) {
            val network = path()
            val servers = network?.dnsServers.orEmpty()
            if (network == null || servers.isEmpty()) {
                throw NoAnswer("the network has no DNS server", hasNetwork = false)
            }
            if (tries >= 2 * servers.size) break
            val server = InetSocketAddress(servers[tries % servers.size], port)
            tries += 1
            val turn = Deadline(minOf(end.leftMs(), limits.perServerMs))
            try {
                return askOverUdp(network, server, toSend, turn, check) ?: askOverTcp(network, server, toSend, end, check)
            } catch (problem: IOException) {
                lastProblem = problem.javaClass.simpleName
            }
        }
        throw NoAnswer("$lastProblem after $tries tries")
    }

    /** The checked answer, or `null` if the server has more to say over TCP. */
    private fun askOverUdp(
        network: VigilNetworkPath,
        server: InetSocketAddress,
        toSend: ByteArray,
        turn: Deadline,
        check: (ByteArray) -> JSONObject,
    ): ByteArray? = DatagramSocket().use { socket ->
        network.bind(socket)
        // From here on, the system drops what comes from another address or port.
        socket.connect(server)
        socket.send(DatagramPacket(toSend, toSend.size))
        receive(socket, turn, check)
    }

    private fun receive(socket: DatagramSocket, turn: Deadline, check: (ByteArray) -> JSONObject): ByteArray? {
        val buffer = ByteArray(MAX_ANSWER_BYTES + 1)
        while (true) {
            socket.soTimeout = turn.timeoutMs()
            val packet = DatagramPacket(buffer, buffer.size)
            socket.receive(packet)
            val checked = check(buffer.copyOf(packet.length))
            when (checked.optString("action")) {
                "ignore" -> continue
                "retry_tcp" -> return null
                else -> return checkedAnswer(checked)
            }
        }
    }

    private fun askOverTcp(
        network: VigilNetworkPath,
        server: InetSocketAddress,
        toSend: ByteArray,
        turn: Deadline,
        check: (ByteArray) -> JSONObject,
    ): ByteArray = Socket().use { socket ->
        network.bind(socket)
        socket.connect(server, turn.timeoutMs())
        socket.getOutputStream().write(byteArrayOf((toSend.size ushr 8).toByte(), toSend.size.toByte()) + toSend)
        val input = DataInputStream(socket.getInputStream())
        fun read(size: Int): ByteArray {
            val bytes = ByteArray(size)
            var done = 0
            while (done < size) {
                socket.soTimeout = turn.timeoutMs()
                val count = input.read(bytes, done, size - done)
                if (count < 0) throw IOException("the server closed the connection")
                done += count
            }
            return bytes
        }
        val length = read(2).let { ((it[0].toInt() and 0xFF) shl 8) or (it[1].toInt() and 0xFF) }
        if (length > MAX_ANSWER_BYTES) throw IOException("the answer is too long")
        checkedAnswer(check(read(length)))
    }

    /** What Rust says about [packet], with the policy, the grants and the time as they are now. */
    private fun check(query: ByteArray, packet: ByteArray, counted: Boolean): JSONObject =
        snapshot()?.let { decisions.dnsAnswer(it, query, packet, relay(), counted) }
            ?: throw NoAnswer("the answer could not be checked")

    /** Only for these actions the packet of Rust is an answer. Anything else is dropped. */
    private fun checkedAnswer(checked: JSONObject): ByteArray =
        checked.packet("response_packet_b64")
            ?.takeIf { checked.optString("action") in setOf("allow", "strip_ech", "block") }
            ?: throw IOException("not an answer")

    override fun close() {
        workers.shutdownNow()
    }

    /** `null` also if it cannot be decoded, which must not end the thread that reads the tunnel. */
    private fun JSONObject.packet(name: String): ByteArray? =
        stringOrNull(name)?.let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() }

    private class Deadline(ms: Long) {
        private val end = System.nanoTime() + ms * 1_000_000

        fun leftMs(): Long = (end - System.nanoTime()) / 1_000_000

        /** For a socket, which takes 0 as "for ever". */
        fun timeoutMs(): Int {
            val left = leftMs()
            if (left <= 0) throw SocketTimeoutException()
            return left.toInt()
        }
    }

    private companion object {
        /** `MAX_DNS_MESSAGE_LEN` in `vigil-core`, which refuses a longer one. */
        const val MAX_ANSWER_BYTES = 4_096

        /**
         * A query for the IPv4 address of `probe.invalid`, after its ID. RFC 2606 keeps `.invalid` free, so no site
         * is asked for, and the name does not tell the network about Vigil.
         */
        val PROBE: ByteArray = byteArrayOf(1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
            listOf("probe", "invalid").flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() } +
            byteArrayOf(0, 0, 1, 0, 1)
    }
}
