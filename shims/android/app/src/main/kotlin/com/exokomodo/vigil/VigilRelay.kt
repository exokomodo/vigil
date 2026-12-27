// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The threads around the relay in Rust. Nothing here uses an Android class, so the tests run it.

package com.exokomodo.vigil

import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Carries the TCP connections and the UDP of the apps to the internet. `vigil-relay` does the work and sends nothing
 * without a yes, which only Rust can give. This hands it the packets and the policy to decide by.
 *
 * Throws [VigilRefusal] if the relay cannot start. Then nothing but DNS gets out.
 */
internal class VigilRelay(
    private val decisions: VigilDecisions,
    /** What a decision goes by now, or `null` when everything has to be refused. */
    private val snapshot: () -> VigilRuntimeState.Snapshot?,
    /** Gives a packet to the apps: the first so many bytes of an array that is used again. */
    private val toApps: (ByteArray, Int) -> Unit,
    /** Is told of an error, after which connections were refused or ended. It can happen often. */
    private val onError: (what: String) -> Unit,
    /** Is told of connections that were refused because of a limit. It can happen often. */
    private val onLimit: (what: String) -> Unit,
    mtu: Int,
    /** Addresses that exist only in the tunnel. Nothing is carried to them, and trying them is no finding. */
    tunnelAddresses: List<String>,
) : Closeable {
    /** The number that Rust knows this relay by. */
    val id = VigilNative.startRelay(mtu, tunnelAddresses)

    private val open = AtomicBoolean(true)
    private var unnamedTaken = VigilUnnamedCount()
    private val writer = worker("vigil-relay-out") { writePackets(ByteArray(mtu)) }

    init {
        worker("vigil-relay-ask", ::answerQuestions)
    }

    /** Hand over a TCP or UDP packet that an app sent. */
    fun packetFromApp(packet: ByteArray) {
        VigilNative.relayPacketFromApp(id, packet)
    }

    /** Have all open connections decided on again, because the policy or a grant changed. */
    fun recheck() {
        if (open.get()) guarded { VigilNative.recheckRelay(id) }
    }

    fun status(): VigilRelayStatus = VigilNative.relayStatus(id)

    /** What went to a public address that no DNS answer named, since the last call. */
    @Synchronized
    fun takeUnnamed(): VigilUnnamedCount {
        val now = status().unnamed
        return (now - unnamedTaken).also { unnamedTaken = now }
    }

    /** End all connections. Nothing is given to the apps after this. */
    override fun close() {
        if (!open.compareAndSet(true, false)) return
        guarded { VigilNative.stopRelay(id) }
        writer.join(CLOSE_MS)
    }

    private fun worker(name: String, work: () -> Unit) = Thread(work, name).apply {
        isDaemon = true
        start()
    }

    private fun writePackets(buffer: ByteArray) {
        while (open.get()) {
            guarded {
                val length = VigilNative.nextRelayPacket(id, buffer, WAIT_MS)
                if (length > 0) toApps(buffer, length)
                check(length >= 0) { "the relay is gone" }
            }
        }
    }

    private fun answerQuestions() {
        var before = VigilRelayStatus()
        while (open.get()) {
            guarded {
                VigilNative.nextRelayQuestion(id, WAIT_MS)?.let(::answer)
                val now = status()
                now.limitsSince(before)?.let(onLimit)
                now.errorsSince(before)?.let(onError)
                before = now
            }
        }
    }

    private fun answer(connection: Long) {
        val now = snapshot()
        if (now == null) {
            VigilNative.refuseRelayed(id, connection)
        } else {
            // `null` means that Rust gave an error, and that refused it.
            decisions.relayed(now, id, connection)
        }
    }

    /** An error must not end a thread, or all connections would hang. After [close], errors are expected. */
    private fun guarded(work: () -> Unit) {
        try {
            work()
        } catch (problem: Exception) {
            if (!open.get()) return
            onError((problem as? VigilRefusal)?.message ?: problem.javaClass.simpleName)
            Thread.sleep(PAUSE_MS)
        }
    }

    private companion object {
        /** How long a thread waits in Rust. [close] ends the wait. */
        const val WAIT_MS = 10_000
        const val PAUSE_MS = 100L
        const val CLOSE_MS = 1_000L
    }
}

/** Numbers of the relay since it started, and the TCP connections [open] and the UDP flows [openUdp] now. */
internal data class VigilRelayStatus(
    val open: Long = 0,
    val openUdp: Long = 0,
    val overLimit: Long = 0,
    val undecided: Long = 0,
    val unnamed: VigilUnnamedCount = VigilUnnamedCount(),
    val restarts: Long = 0,
) {
    /** What was refused because of a limit since [before], or `null`. */
    fun limitsSince(before: VigilRelayStatus): String? = listOf(
        "over the limit" to overLimit - before.overLimit,
        "without a decision in time" to undecided - before.undecided,
    ).filter { (_, count) -> count > 0 }
        .joinToString { (what, count) -> "$count $what" }
        .ifEmpty { null }

    /** The errors inside since [before], each of which ended all connections, or `null`. */
    fun errorsSince(before: VigilRelayStatus): String? =
        (restarts - before.restarts).takeIf { it > 0 }?.let { "the relay restarted after errors inside: $it" }
}
