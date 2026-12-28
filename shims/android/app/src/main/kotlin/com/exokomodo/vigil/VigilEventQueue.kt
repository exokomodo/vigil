// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The events that wait on this phone until the server confirmed that it has them.

package com.exokomodo.vigil

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

/** An event as a heartbeat carries it. It has the same [id] each time it is sent. */
internal class VigilQueuedEvent(
    val key: String,
    val id: String,
    val unixSecs: Long,
    val kind: String,
    val severity: String,
    val detail: String,
    val count: Long,
    /** What Rust wants the event to say besides, for the server to read. */
    val metadata: JSONObject? = null,
)

/** What [VigilEventQueue.nextBatch] chose. */
internal class VigilEventBatch(
    val events: List<VigilQueuedEvent>,
    /** Whether some event has not gone out even after this batch. */
    val moreAfterRefusal: Boolean,
    /** For [VigilEventQueue.keepAfterRefusal]. */
    val orderAfterRefusal: JSONObject,
)

/**
 * Local queue for tamper telemetry. A heartbeat sends it on.
 *
 * The queue holds at most [MAX_ENTRIES] entries. When it is full, an entry of the lowest severity
 * present makes room, so a severe entry is never given up for a milder one. Within that severity it
 * is the oldest entry of the most frequent kind, so many events of one kind do not push out the
 * others. The events that were removed are counted under a `dropped_` key for each severity and kind,
 * and the next batch says how many there were.
 *
 * This class keeps an index of the file, so nothing else may write to it.
 */
internal class VigilEventQueue(
    private val prefs: SharedPreferences,
    private val nowUnixSecs: () -> Long = { System.currentTimeMillis() / 1000L },
) {
    private data class Event(
        val unixSecs: Long,
        val kind: String,
        val severity: String,
        val detail: String,
        /** JSON as text, so that two events can be compared. */
        val metadata: String? = null,
    )

    /** [journaled] says whether [VigilJournal] has it. */
    private class Entry(val event: Event, var count: Long, var journaled: Boolean = false)

    /** Every stored entry by its key, oldest first. */
    private val entries: LinkedHashMap<String, Entry> by lazy { readEntries() }

    /** Keys of the entries written during [currentUnixSecs], so that a repeat in that second is counted. */
    private val currentKeys = HashMap<Event, String>()
    private var currentUnixSecs = 0L

    /** How far the entries went out, as Rust returned it. Not stored: a restart begins with the oldest again. */
    private var order: JSONObject? = null

    /** The places of the entries that left since [order] was returned. */
    private val removed = mutableListOf<Int>()

    /**
     * Store an event.
     *
     * Each event gets a key of its own. Identical events within one second share an entry that counts
     * them, because a blocked app can cause thousands per second and each entry costs a rewrite of
     * the file.
     *
     * A new entry of a severity that is not in [EVICTED_FIRST] is on disk before this returns, so it
     * survives the process being killed. Everything else, a repeat that only raises a count
     * included, is written asynchronously, unless it has to be [onDisk].
     *
     * Returns whether nothing went wrong that is known by then.
     */
    @Synchronized
    fun add(
        kind: String,
        severity: String,
        detail: String,
        metadata: JSONObject? = null,
        onDisk: Boolean = false,
    ): Boolean {
        val event = Event(nowUnixSecs(), kind, severity, detail.take(MAX_DETAIL_CHARS), metadata?.toString())
        if (event.unixSecs != currentUnixSecs) {
            currentKeys.clear()
            currentUnixSecs = event.unixSecs
        }

        var key = currentKeys[event]
        // An entry that was evicted since is not brought back: its events are in the dropped count.
        if (key == null || key !in entries) {
            key = newKey(event)
            currentKeys[event] = key
        }
        val isNew = key !in entries
        val entry = entries.getOrPut(key) { Entry(event, 0) }
        entry.count += 1

        val editor = prefs.edit().putString(key, toJson(entry))
        val dropped = HashMap<String, Long>()
        while (entries.size > MAX_ENTRIES) {
            val evictedKey = keyToEvict()
            val evicted = remove(evictedKey) ?: break
            editor.remove(evictedKey)
            dropped.merge("$DROPPED_PREFIX${evicted.event.severity}_${evicted.event.kind}", evicted.count, Long::plus)
        }
        for ((droppedKey, count) in dropped) {
            editor.putLong(droppedKey, prefs.getLong(droppedKey, 0L) + count)
        }
        if (!onDisk && (!isNew || event.severity in EVICTED_FIRST)) {
            editor.apply()
            return true
        }
        if (editor.commit()) return true
        // Only the log can say so: an event about it would go to the same file.
        Log.e(LOG_TAG, "Could not store a ${event.severity} ${event.kind} event")
        return false
    }

    /**
     * The events for the next heartbeat, which Rust chooses. They stay in the queue until [forget].
     *
     * An entry does not change any more once it was handed out, because the server takes a second
     * event with the same ID and other content for a conflict.
     */
    @Synchronized
    fun nextBatch(): VigilEventBatch {
        currentKeys.clear()
        queueDroppedCounts()
        val chosen = VigilNative.dataOf(
            VigilNative.chooseReports(
                JSONObject()
                    .putOpt("order", order)
                    .put("removed", JSONArray(removed))
                    .put("len", entries.size)
                    .put("room", MAX_BATCH)
                    .toString(),
            ),
        )
        order = chosen.getJSONObject("order")
        removed.clear()
        val keys = entries.keys.toList()
        val places = chosen.getJSONArray("places")
        return VigilEventBatch(
            events = (0 until places.length()).map { queued(keys[places.getInt(it)]) },
            moreAfterRefusal = chosen.getBoolean("more_after_refusal"),
            orderAfterRefusal = chosen.getJSONObject("order_after_refusal"),
        )
    }

    private fun queued(key: String): VigilQueuedEvent {
        val entry = entries.getValue(key)
        // An entry that cannot be read is still one that happened. These are the nearest kind that
        // `TamperEventKind` knows, and its severity.
        val readable = entry.event.kind.isNotEmpty() && entry.event.severity.isNotEmpty()
        return VigilQueuedEvent(
            key = key,
            id = "evt_" + key.substringAfterLast('_').replace("-", ""),
            unixSecs = entry.event.unixSecs,
            kind = if (readable) entry.event.kind else "FIREWALL_RULE_TAMPER",
            severity = if (readable) entry.event.severity else "HIGH_TAMPER",
            detail = if (readable) entry.event.detail else "An event in the queue could not be read",
            count = entry.count,
            metadata = entry.event.metadata?.let { runCatching { JSONObject(it) }.getOrNull() },
        )
    }

    /** The events that the journal does not have, oldest first. As in [nextBatch], they do not change any more. */
    @Synchronized
    fun unjournaled(): List<VigilQueuedEvent> {
        currentKeys.clear()
        return entries.filterValues { !it.journaled }.keys.map(::queued)
    }

    /** Note that the journal has these. If that is lost, it gets them twice, with the same IDs. */
    @Synchronized
    fun markJournaled(events: List<VigilQueuedEvent>) {
        val editor = prefs.edit()
        for (event in events) {
            // Another thread may have added events since, and a full queue removed this one.
            val entry = entries[event.key] ?: continue
            entry.journaled = true
            editor.putString(event.key, toJson(entry))
        }
        editor.apply()
    }

    /** Remove what the server confirmed. If that cannot be saved, it is sent again with the same IDs. */
    @Synchronized
    fun forget(batch: VigilEventBatch) {
        if (batch.events.isEmpty()) return
        val editor = prefs.edit()
        for (event in batch.events) {
            remove(event.key)
            editor.remove(event.key)
        }
        if (!editor.commit()) {
            Log.e(LOG_TAG, "Could not remove events that the server has")
        }
    }

    /** Keep a batch whose answer confirmed nothing because of its time. What never went out goes first then. */
    @Synchronized
    fun keepAfterRefusal(batch: VigilEventBatch) {
        order = batch.orderAfterRefusal
    }

    /** Take an entry out and note its place, which Rust has to know. */
    private fun remove(key: String): Entry? {
        // Before the first batch there is no order to keep up.
        if (order != null) entries.keys.indexOf(key).takeIf { it >= 0 }?.let(removed::add)
        return entries.remove(key)
    }

    @Synchronized
    fun isEmpty(): Boolean = entries.isEmpty()

    /** Turn each count of removed events into an entry, which counts again if it is removed itself. */
    private fun queueDroppedCounts() {
        val counts = prefs.all.filterKeys { it.startsWith(DROPPED_PREFIX) }
        if (counts.isEmpty()) return
        val editor = prefs.edit()
        for ((droppedKey, count) in counts) {
            val name = droppedKey.removePrefix(DROPPED_PREFIX)
            val severity = SEVERITIES.firstOrNull { name.startsWith("${it}_") }
            val event = Event(
                unixSecs = nowUnixSecs(),
                kind = severity?.let { name.removePrefix("${it}_") }.orEmpty(),
                severity = severity.orEmpty(),
                detail = "events_dropped_from_full_queue",
            )
            val entry = Entry(event, count as? Long ?: 1L)
            val key = newKey(event)
            entries[key] = entry
            editor.putString(key, toJson(entry)).remove(droppedKey)
        }
        if (!editor.commit()) {
            Log.e(LOG_TAG, "Could not store how many events were dropped")
        }
    }

    private fun keyToEvict(): String {
        val candidates = EVICTED_FIRST
            .map { severity -> entries.filterValues { it.event.severity == severity } }
            .firstOrNull { it.isNotEmpty() }
            ?: entries
        val perKind = candidates.values.groupingBy { it.event.kind }.eachCount()
        val mostFrequentKind = perKind.maxBy { it.value }.key
        return candidates.entries.first { it.value.event.kind == mostFrequentKind }.key
    }

    private fun readEntries(): LinkedHashMap<String, Entry> {
        val read = prefs.all.filterKeys { it.startsWith(ENTRY_PREFIX) }.map { (key, value) ->
            // An entry that cannot be read keeps its place, as one of unknown severity.
            val json = runCatching { JSONObject(value as String) }.getOrElse { JSONObject() }
            val event = Event(
                unixSecs = json.optLong("ts"),
                kind = json.optString("kind"),
                severity = json.optString("severity"),
                detail = json.optString("detail"),
                metadata = json.stringOrNull("metadata"),
            )
            key to Entry(event, json.optLong("count", 1L), json.optBoolean("journaled"))
        }
        return read.sortedBy { (_, entry) -> entry.event.unixSecs }.toMap(LinkedHashMap())
    }

    private fun newKey(event: Event): String = "$ENTRY_PREFIX${event.unixSecs}_${UUID.randomUUID()}"

    private fun toJson(entry: Entry): String =
        JSONObject()
            .put("ts", entry.event.unixSecs)
            .put("kind", entry.event.kind)
            .put("severity", entry.event.severity)
            .put("detail", entry.event.detail)
            .putOpt("metadata", entry.event.metadata)
            .put("count", entry.count)
            .putOpt("journaled", true.takeIf { entry.journaled })
            .toString()

    companion object {
        private const val ENTRY_PREFIX = "event_"
        private const val DROPPED_PREFIX = "dropped_"
        internal const val MAX_ENTRIES = 500
        private const val MAX_DETAIL_CHARS = 512
        private const val LOG_TAG = "VigilTelemetry"

        /** As many as the Linux daemon puts into one heartbeat. */
        internal const val MAX_BATCH = 250

        /** Severities that make room before all others. One that is not listed counts as severe. */
        private val EVICTED_FIRST = listOf("INFO", "WARN")
        private val SEVERITIES = listOf("INFO", "WARN", "HIGH_TAMPER", "CRITICAL_DEADMAN")
    }
}

/** The one queue of this app. */
object VigilTelemetryBridge {
    private const val PREFS_NAME = "vigil_telemetry_queue"

    @Volatile
    private var queue: VigilEventQueue? = null

    @Synchronized
    internal fun queue(context: Context): VigilEventQueue =
        queue ?: VigilEventQueue(
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        ).also { queue = it }

    /** Delete all events, for a phone on which Vigil has ended. */
    internal fun forget(context: Context) {
        context.deleteSharedPreferences(PREFS_NAME)
    }

    /** Store an event. The next heartbeat sends it. After a release, there is nothing more to report. */
    fun emit(context: Context, kind: String, severity: String, detail: String) {
        if (VigilHeartbeatReceiver.isReleased(context)) return
        queue(context).add(kind, severity, detail)
    }
}
