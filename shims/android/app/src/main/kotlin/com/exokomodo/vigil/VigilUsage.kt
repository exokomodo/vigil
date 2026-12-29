// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Time in apps. Android keeps the events, and Rust says which to read, counts them and decides what is sent.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the phone.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/** What Android knows about the use of apps. */
internal interface VigilUsageSource {
    fun wallMs(): Long

    /** Since boot, sleep included. */
    fun monotonicMs(): Long
    fun bootCount(): Int
    fun utcOffsetMin(): Int

    /** Whether the user lets this app read events. `null` if Android does not say. */
    fun hasAccess(): Boolean?

    /** The events of these [types] as Rust takes them, or `null` if Android gives none. An empty list is an answer. */
    fun events(fromMs: Long, untilMs: Long, types: Set<Int>): JSONArray?
}

/**
 * Hands the events to Rust before each heartbeat and each check of daily budgets, and keeps in [store] what Rust returns.
 *
 * It has a file of its own, because the state of the device must stay readable whatever happens to this one. A failure
 * here never stops a heartbeat. It is reported, and the time is counted once it works again.
 */
internal class VigilUsage(
    private val store: VigilStateStore,
    private val source: VigilUsageSource,
    private val events: VigilEventQueue,
    private val log: (String) -> Unit,
) {
    private class Sent(val usage: JSONObject?, val trustedNow: Long)

    /** What [collect] returned last. */
    private var sent: Sent? = null

    /** The last failure that was reported, until it works again. */
    private var reportedFailure: String? = null

    /**
     * Count the time since the last call. Returns the `usage` for the next heartbeat, or `null` for none.
     *
     * [clockConfirmed] is whether the server has said what time it is since the app started.
     */
    @Synchronized
    fun collect(trustedNow: Long, clockConfirmed: Boolean): JSONObject? {
        sent = null
        return guarded {
            val counted = countAndSave(trustedNow, clockConfirmed)
            val usage = counted.optJSONObject("usage")
            sent = Sent(usage, trustedNow)
            usage
        }
    }

    /**
     * Count the time since the last call for a check of the daily budgets. Returns the state for `vigil_ffi_check_apps`, or
     * `null` if time in apps could not be read. The next heartbeat sends what was counted.
     */
    @Synchronized
    fun measure(trustedNow: Long, clockConfirmed: Boolean): JSONObject? =
        guarded { countAndSave(trustedNow, clockConfirmed).getJSONObject("state") }

    private fun countAndSave(trustedNow: Long, clockConfirmed: Boolean): JSONObject {
        val counted = count(trustedNow, clockConfirmed)
        // Before the state is saved, because that says that it was reported. Twice is better than never.
        counted.stringOrNull("tamper_kind")?.let { kind ->
            events.add(
                kind,
                counted.stringOrNull("tamper_severity") ?: "HIGH_TAMPER",
                "Time in apps is not measured",
                counted.optJSONObject("tamper_metadata"),
            )
        }
        store.save(counted.getJSONObject("state"))
        return counted
    }

    /** Take over the answer that Rust [verified], or `null` when there was none. */
    @Synchronized
    fun settle(verified: JSONObject?) {
        val last = sent ?: return
        sent = null
        guarded {
            val request = JSONObject()
                .put("state", store.load() ?: throw IOException("no usage state"))
                .putOpt("sent", last.usage)
                .put("trusted_now", last.trustedNow)
            if (verified != null) {
                request.put("acknowledged", verified.getBoolean("acknowledged"))
                if (!verified.isNull("usage_schema_version")) {
                    request.put("usage_schema_version", verified.getLong("usage_schema_version"))
                }
            }
            store.save(VigilNative.dataOf(VigilNative.settleUsage(request.toString())).getJSONObject("state"))
        }
    }

    private fun count(trustedNow: Long, clockConfirmed: Boolean): JSONObject {
        val reading = JSONObject()
            .put("wall_ms", source.wallMs())
            .put("monotonic_ms", source.monotonicMs())
            .put("boot_count", source.bootCount())
            .put("utc_offset_min", source.utcOffsetMin())
            .put("trusted_now", trustedNow)
            .put("clock_confirmed", clockConfirmed)
        val request = JSONObject().put("reading", reading)
        val plan = try {
            request.putOpt("state", store.load())
            plan(request)
        } catch (failure: Exception) {
            if (failure !is IOException && failure !is VigilRefusal) throw failure
            // Begin again. Rust has that reported.
            request.remove("state")
            request.put("state_lost", true)
            plan(request)
        }
        val types = plan.getJSONArray("event_types").let { all -> (0 until all.length()).map(all::getInt) }
        request.putOpt("access", source.hasAccess())
        request.putOpt("events", source.events(plan.getLong("events_from_ms"), reading.getLong("wall_ms"), types.toSet()))
        return VigilNative.dataOf(VigilNative.collectUsage(request.toString()))
    }

    private fun plan(request: JSONObject): JSONObject = VigilNative.dataOf(VigilNative.planUsage(request.toString()))

    private fun <T> guarded(step: () -> T): T? =
        try {
            step().also { reportedFailure = null }
        } catch (failure: Exception) {
            report(failure)
            null
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            report(failure)
            null
        }

    /** Without the message, which could quote what is stored. */
    private fun report(failure: Throwable) {
        val name = failure.javaClass.simpleName
        log("time in apps was not measured: $name")
        if (name == reportedFailure) return
        reportedFailure = name
        events.add(
            "USAGE_NOT_MEASURED",
            "WARN",
            "Time in apps is not measured: $name",
            JSONObject().put("problem", "not_readable"),
        )
    }
}
