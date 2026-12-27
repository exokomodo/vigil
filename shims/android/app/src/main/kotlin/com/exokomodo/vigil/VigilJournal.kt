// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The device journal: what the app recorded, signed and chained, until the server has it. Rust makes, links, merges and
// checks the entries. This file has the device key sign them and stores the text.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the phone.

package com.exokomodo.vigil

import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * The journal in [store]. [VigilDeviceClient] writes to it before each heartbeat and sends it after one that counted.
 *
 * A journal that is damaged stays as it is and is not used, because a new one would not follow the entries that the
 * server has. A failure here never stops a heartbeat, and is reported.
 */
internal class VigilJournal(
    private val store: VigilStateStore,
    private val key: VigilDeviceKey,
    private val events: VigilEventQueue,
    private val log: (String) -> Unit,
    private val maxBytes: Long = MAX_BYTES,
) {
    /** The device that the entries name, and the key that they are checked with. */
    class Owner(val deviceId: String, val devicePkB64: String)

    /** The body of a request, with entries that wait. */
    class Upload(val path: String, val body: ByteArray, val lastSeq: Long)

    /** The usage in the last entry with one, so that the same is not written again. Not stored: twice does no harm. */
    private var lastUsage: String? = null

    /** The last failure that was reported, until entries are on disk again. */
    private var reportedFailure: String? = null

    /**
     * Write down the events that are not in the journal yet, the [usage] if it changed, and that the app was running.
     * All of it is on disk when this returns. If that fails, the events wait for the next call. Throws only if the key
     * cannot sign.
     *
     * [eventJson] gives an event the same form as in a heartbeat.
     */
    fun write(
        owner: Owner,
        wallUnixSecs: Long,
        monotonicSecs: Long,
        usage: JSONObject?,
        eventJson: (VigilQueuedEvent) -> JSONObject,
    ) {
        // A part at a time, so that signing many events gets somewhere even if Android ends the app during it.
        for (some in events.unjournaled().chunked(EVENTS_AT_ONCE)) {
            val records = some.map { JSONObject().put("type", "tamper_event").put("event", eventJson(it)) }
            if (!append(owner, wallUnixSecs, records)) return
            events.markJournaled(some)
        }
        val usageText = usage?.toString()
        val sample = usage.takeIf { usageText != lastUsage }
            ?.let { JSONObject().put("type", "usage_sample").put("usage", it) }
        val tick = JSONObject().put("type", "heartbeat_tick").put("monotonic_uptime_sec", monotonicSecs)
        if (!append(owner, wallUnixSecs, listOfNotNull(sample, tick))) return
        lastUsage = usageText ?: lastUsage
        reportedFailure = null
    }

    /** Returns whether entries for these [records] are on disk. */
    private fun append(owner: Owner, wallUnixSecs: Long, records: List<JSONObject>): Boolean {
        val draft = guarded {
            VigilNative.dataOf(
                VigilNative.prepareJournalEntries(
                    request(owner)
                        .put("records", JSONArray(records))
                        .put("ts", wallUnixSecs)
                        .put("max_bytes", maxBytes)
                        .toString(),
                ),
            )
        } ?: return false
        // Not guarded: without the key, the heartbeat fails too, and that is reported.
        val messages = draft.getJSONArray("messages_b64")
        val signatures = (0 until messages.length()).map { place ->
            Base64.getEncoder().encodeToString(key.sign(Base64.getDecoder().decode(messages.getString(place))))
        }
        return guarded {
            save(
                VigilNative.finishJournalEntries(
                    request(owner)
                        .put("draft_json", draft.getString("draft_json"))
                        .put("signatures_b64", JSONArray(signatures))
                        .toString(),
                ),
            )
        } != null
    }

    /** The oldest entries that the server does not have, or `null` if there are none or they cannot be read. */
    fun nextUpload(owner: Owner): Upload? =
        guarded {
            // Saved before they go out, so that Rust does not merge entries that the server may have.
            val upload = save(VigilNative.nextJournalUpload(request(owner).toString())).optJSONObject("upload")
            upload?.let {
                Upload(it.getString("path"), Base64.getDecoder().decode(it.getString("body_b64")), it.getLong("last_seq"))
            }
        }

    /** Remove what the server says in its [answer] that it has. Returns whether that is all of the [upload]. */
    fun settle(owner: Owner, upload: Upload, answer: VigilReply.Answer): Boolean =
        guarded {
            save(
                VigilNative.settleJournalUpload(
                    request(owner)
                        .put("last_seq", upload.lastSeq)
                        .put("status", answer.status)
                        .put("answer", answer.body)
                        .toString(),
                ),
            ).getBoolean("complete")
        } ?: false

    // ponytail: Rust reads and checks the whole text for each step. It is empty while the server answers, and stays near
    // MAX_BYTES otherwise. Give Rust the path of the file if phones are offline for months.
    private fun request(owner: Owner): JSONObject =
        JSONObject()
            .putOpt("journal", store.load()?.getString("journal"))
            .put("device_id", owner.deviceId)
            .put("device_pk_b64", owner.devicePkB64)

    /** The data of an [answer] from Rust, whose journal is on disk when this returns. */
    private fun save(answer: JSONObject): JSONObject {
        val data = VigilNative.dataOf(answer)
        store.save(JSONObject().put("journal", data.getString("journal")))
        return data
    }

    private fun <T> guarded(step: () -> T): T? =
        try {
            step()
        } catch (failure: Exception) {
            // A text of Rust quotes nothing. Another could quote what is stored.
            report((failure as? VigilRefusal)?.message ?: failure.javaClass.simpleName)
            null
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            report(failure.javaClass.simpleName)
            null
        }

    private fun report(problem: String) {
        log("the journal was not used: $problem")
        if (problem == reportedFailure) return
        reportedFailure = problem
        // The nearest kind that `TamperEventKind` knows and a device may send, as for the state of the device.
        events.add("FIREWALL_RULE_TAMPER", "HIGH_TAMPER", "The journal of this phone cannot be used: $problem")
    }

    internal companion object {
        /**
         * Above this, usage that was never sent is merged. Less than on Linux, because the entries after it are signed
         * again, and the key store of a phone takes milliseconds for each.
         */
        const val MAX_BYTES = 256L * 1024

        private const val EVENTS_AT_ONCE = 50
    }
}
