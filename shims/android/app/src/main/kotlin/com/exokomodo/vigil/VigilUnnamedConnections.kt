// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Connections to addresses that no DNS answer named. The relay counts them, and Rust says once a day what is reported.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the phone.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONObject

/**
 * How many TCP connections and UDP flows there were. Calls between two phones are among the second. [unreadable] is how
 * many TCP connections ended because nobody could read which site they were for.
 */
internal data class VigilUnnamedCount(val connections: Long = 0, val udp: Long = 0, val unreadable: Long = 0) {
    operator fun plus(other: VigilUnnamedCount) =
        VigilUnnamedCount(connections + other.connections, udp + other.udp, unreadable + other.unreadable)
    operator fun minus(other: VigilUnnamedCount) =
        VigilUnnamedCount(connections - other.connections, udp - other.udp, unreadable - other.unreadable)
}

/** Hands the number to Rust before each heartbeat, and keeps in [store] what Rust returns. */
internal class VigilUnnamedConnections(
    private val store: VigilStateStore,
    /** How many there were since the last call. */
    private val take: () -> VigilUnnamedCount,
    /** The trusted time, or `null` while there is no policy. Then no connection gets out either. */
    private val trustedNow: () -> Long?,
    private val events: VigilEventQueue,
    private val log: (String) -> Unit,
) {
    /** Also here, so that a file that cannot be written loses nothing before a restart. */
    private var state: JSONObject? = null

    /** Those that Rust has not added to the state yet. */
    private var waiting = VigilUnnamedCount()

    private var failureReported = false

    fun check() {
        waiting += take()
        try {
            checkOrThrow()
            failureReported = false
        } catch (failure: Exception) {
            report(failure)
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            report(failure)
        }
    }

    private fun checkOrThrow() {
        val now = trustedNow() ?: return
        val request = JSONObject()
            .putOpt("state", state ?: store.load())
            .put("connections", waiting.connections)
            .put("udp", waiting.udp)
            .put("unreadable", waiting.unreadable)
            .put("trusted_now", now)
        val counted = VigilNative.dataOf(VigilNative.countUnnamedConnections(request.toString()))
        // Before the state is saved, because that says that it was reported. Twice is better than never.
        counted.stringOrNull("tamper_kind")?.let { kind ->
            events.add(kind, counted.getString("tamper_severity"), COUNTED, counted.getJSONObject("tamper_metadata"))
        }
        val next = counted.getJSONObject("state")
        val changed = next.toString() != state?.toString()
        state = next
        waiting = VigilUnnamedCount()
        if (changed) {
            try {
                store.save(next)
            } catch (failure: IOException) {
                log("the number of connections was not saved: ${failure.javaClass.simpleName}")
            }
        }
    }

    /** What was counted before is lost, or Rust gave no answer. The number is unknown then, which is not 0. */
    private fun report(failure: Throwable) {
        log("connections were not counted: ${failure.javaClass.simpleName}")
        // The next check begins a new count.
        state = JSONObject()
        if (failureReported) return
        failureReported = true
        events.add("UNNAMED_CONNECTIONS", "INFO", NOT_COUNTED, JSONObject())
    }

    private companion object {
        const val COUNTED = "Connections to internet addresses that no DNS answer named"
        const val NOT_COUNTED = "Connections to internet addresses that no DNS answer named could not be counted"
    }
}
