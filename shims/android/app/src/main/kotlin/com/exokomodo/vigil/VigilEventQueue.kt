// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The events that wait on this phone until the server confirmed that it has them.

package com.exokomodo.vigil

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import java.util.UUID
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
    private data class Event(val unixSecs: Long, val kind: String, val severity: String, val detail: String)

    private class Entry(val event: Event, var count: Long)

    /** Every stored entry by its key, oldest first. */
    private val entries: LinkedHashMap<String, Entry> by lazy { readEntries() }

    /** Keys of the entries written during [currentUnixSecs], so that a repeat in that second is counted. */
    private val currentKeys = HashMap<Event, String>()
    private var currentUnixSecs = 0L

    /**
     * Store an event.
     *
     * Each event gets a key of its own. Identical events within one second share an entry that counts
     * them, because a blocked app can cause thousands per second and each entry costs a rewrite of
     * the file.
     *
     * A new entry of a severity that is not in [EVICTED_FIRST] is on disk before this returns, so it
     * survives the process being killed. Everything else, a repeat that only raises a count
     * included, is written asynchronously.
     */
    @Synchronized
    fun add(kind: String, severity: String, detail: String) {
        val event = Event(nowUnixSecs(), kind, severity, detail.take(MAX_DETAIL_CHARS))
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
            val evicted = entries.remove(evictedKey) ?: break
            editor.remove(evictedKey)
            dropped.merge("$DROPPED_PREFIX${evicted.event.severity}_${evicted.event.kind}", evicted.count, Long::plus)
        }
        for ((droppedKey, count) in dropped) {
            editor.putLong(droppedKey, prefs.getLong(droppedKey, 0L) + count)
        }
        if (!isNew || event.severity in EVICTED_FIRST) {
            editor.apply()
        } else if (!editor.commit()) {
            // Only the log can say so: an event about it would go to the same file.
            Log.e(LOG_TAG, "Could not store a ${event.severity} ${event.kind} event")
        }
    }

    /**
     * The oldest events, for a heartbeat. They stay in the queue until [forget].
     *
     * An entry does not change any more once it was handed out, because the server takes a second
     * event with the same ID and other content for a conflict.
     */
    @Synchronized
    fun nextBatch(): List<VigilQueuedEvent> {
        currentKeys.clear()
        queueDroppedCounts()
        return entries.entries.take(MAX_BATCH).map { (key, entry) ->
            // An entry that cannot be read is still one that happened. These are the nearest kind that
            // `TamperEventKind` knows, and its severity.
            val readable = entry.event.kind.isNotEmpty() && entry.event.severity.isNotEmpty()
            VigilQueuedEvent(
                key = key,
                id = "evt_" + key.substringAfterLast('_').replace("-", ""),
                unixSecs = entry.event.unixSecs,
                kind = if (readable) entry.event.kind else "FIREWALL_RULE_TAMPER",
                severity = if (readable) entry.event.severity else "HIGH_TAMPER",
                detail = if (readable) entry.event.detail else "An event in the queue could not be read",
                count = entry.count,
            )
        }
    }

    /** Remove what the server confirmed. If that cannot be saved, it is sent again with the same IDs. */
    @Synchronized
    fun forget(batch: List<VigilQueuedEvent>) {
        if (batch.isEmpty()) return
        val editor = prefs.edit()
        for (event in batch) {
            entries.remove(event.key)
            editor.remove(event.key)
        }
        if (!editor.commit()) {
            Log.e(LOG_TAG, "Could not remove events that the server has")
        }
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
            )
            key to Entry(event, json.optLong("count", 1L))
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
            .put("count", entry.count)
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

    /** Store an event. The next heartbeat sends it. */
    fun emit(context: Context, kind: String, severity: String, detail: String) {
        queue(context).add(kind, severity, detail)
    }
}
