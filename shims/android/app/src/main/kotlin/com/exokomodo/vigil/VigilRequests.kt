// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What the user asks the ally for: sending it, and how it stands. Rust makes each request and says what became of it.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the server.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/** What the screen shows. */
internal class VigilRequestsShown(
    /** The one that the server does not have yet, or may not have. Its reason is not in here. */
    val waiting: VigilWaitingRequest?,
    /** Those that the server listed, newest first, as Rust describes them. `null` if they are not known. */
    val listed: List<JSONObject>?,
    /** Whether the server listed them when it was asked last. */
    val isCurrent: Boolean,
    /** Whether one has reached the server since [VigilRequests.forgetArrival]. One that was dropped has not. */
    val hasArrived: Boolean,
)

internal class VigilWaitingRequest(
    /** `SendResult` of the last try in `vigil-core`, or `null` before the first one and during each. */
    val result: String?,
    /** Whether the phone sends it again by itself. */
    val triesAgain: Boolean,
)

/**
 * Sends what the user asks for, and keeps in [store] only the one request that the server does not have yet.
 *
 * In [answers] it keeps the IDs of the requests whose answer the user waits for, and nothing else about them.
 *
 * Asking opens nothing. Only a grant that Rust verified does, and that comes to the phone with a heartbeat. Neither the
 * reason nor what was asked for goes into an event or the log.
 */
internal class VigilRequests(
    private val store: VigilStateStore,
    private val answers: VigilStateStore,
    /** Send a signed request. `null` if this phone is not enrolled or was released. */
    private val send: (path: String, body: ByteArray?) -> VigilReply?,
    /** Is told once of each request that was answered, as Rust describes it. */
    private val tell: (JSONObject) -> Unit,
    private val log: (String) -> Unit,
) {
    /** Held for as long as something is sent, and never by [ask] and [shown], which the screen calls. */
    private val sending = Any()

    /** Held for each look at the fields below. */
    private val lock = Any()

    /** As on disk. An empty object means that nothing waits. `null` until it was read. */
    private var kept: JSONObject? = null

    /** As the server sent them, without the reasons. In memory only. */
    private var listed: JSONArray? = null
    private var isCurrent = false

    /** As in [answers]. `null` until it was read. */
    private var awaited: List<String>? = null

    /** Whether a try is under way. What is on disk says "no answer" during that time. */
    private var isSending = false

    /** Whether to say that a request reached the server. In memory only. */
    private var hasArrived = false

    /** Whether there is a request that the server does not have yet, and that takes the place of a new one. */
    fun isWaiting(): Boolean = synchronized(lock) { waiting() != null }

    /** Whether the user waits for an answer, so that it is worth to [refresh] without the page. */
    fun isAwaiting(): Boolean = synchronized(lock) { awaited().isNotEmpty() }

    /**
     * Take over what the user asks for. [sendWaiting] sends it.
     *
     * Throws [VigilRefusal] with a code from Rust if it cannot be asked for, and [IOException] if it cannot be saved.
     */
    fun ask(askedFor: JSONObject, secs: Long, reason: String) {
        val request = VigilNative.dataOf(
            VigilNative.prepareAccessRequest(
                JSONObject().put("asked_for", askedFor).put("secs", secs).put("reason", reason).toString(),
            ),
        ).getJSONObject("request")
        synchronized(lock) {
            check(waiting() == null) { "another request waits" }
            keep(JSONObject().put("request", request))
            hasArrived = false
        }
    }

    /**
     * Send what waits. With [byItself], only if the server did not refuse it before.
     *
     * Returns whether the server has it now. Then a heartbeat should follow soon: the answer to it says how often the
     * server wants the next ones, so that the ally's answer does not come to the phone late.
     */
    fun sendWaiting(byItself: Boolean): Boolean = synchronized(sending) {
        val waited = isWaiting()
        trySending(byItself)
        waited && !isWaiting()
    }

    private fun trySending(byItself: Boolean) {
        synchronized(sending) {
            try {
                val waits = synchronized(lock) { waiting() } ?: return
                if (byItself && !waits.optBoolean("try_again", true)) return
                var unknownSince: Long? = null
                if (waits.has(FIRST_TRY)) {
                    val isThere = lookFor(waits)
                    if (isThere == true) return arrive()
                    if (isThere == null) {
                        // It could reach the ally twice. The user can decide to risk that.
                        if (byItself) return
                        unknownSince = waits.getLong(FIRST_TRY)
                    }
                }
                sendOnce(waits, unknownSince)
            } catch (failure: Exception) {
                log("a request was not sent: ${failure.javaClass.simpleName}")
            } catch (failure: LinkageError) {
                log("a request was not sent: ${failure.javaClass.simpleName}")
            }
        }
    }

    /** [unknownSince] is when the first try was of which nobody knows whether it arrived, if there is one. */
    private fun sendOnce(waits: JSONObject, unknownSince: Long?) {
        val request = waits.getJSONObject("request")
        // On disk first. If the app ends before the answer, nobody knows whether it arrived.
        val tried = JSONObject()
            .put("request", request)
            .put(FIRST_TRY, unknownSince ?: now().trustedNow)
            .put("result", NO_ANSWER)
        synchronized(lock) {
            keep(tried)
            isSending = true
        }
        try {
            settle(tried, request, isUnknown = unknownSince != null)
        } finally {
            synchronized(lock) { isSending = false }
        }
    }

    /** [isUnknown] says that an earlier try may have arrived. What became of this one does not change that. */
    private fun settle(tried: JSONObject, request: JSONObject, isUnknown: Boolean) {
        val reply = send(PATH, request.toString().toByteArray()) ?: VigilReply.NotConnected("not enrolled")
        val answer = reply as? VigilReply.Answer
        val settled = VigilNative.dataOf(
            VigilNative.settleAccessRequest(
                JSONObject()
                    .put("connected", reply !is VigilReply.NotConnected)
                    .putOpt("status", answer?.status)
                    .toString(),
            ),
        )
        if (settled.getString("result") != "sent") {
            val next = JSONObject(tried.toString()).put("try_again", settled.getBoolean("try_again"))
            if (!isUnknown) next.put("result", settled.getString("result"))
            if (next.getString("result") != NO_ANSWER) next.remove(FIRST_TRY)
            keep(next)
            return
        }
        arrive()
        val sent = runCatching { withoutReason(JSONObject(answer?.body.orEmpty())) }.getOrNull()
        synchronized(lock) {
            // Shown at once, also if the server cannot be asked right after this.
            if (sent != null) listed = JSONArray(listOf(sent) + (listed?.objects().orEmpty()))
            isCurrent = isCurrent && sent != null
        }
        // In case the server cannot be asked right after this.
        sent?.stringOrNull("id")?.let { await(awaited() + it) }
        refresh()
    }

    /** The server has what waited, so this phone does not keep it any longer. */
    private fun arrive() = synchronized(lock) {
        keep(JSONObject())
        hasArrived = true
    }

    /** The user saw that it arrived, or was not there to wait for it. */
    fun forgetArrival() = synchronized(lock) { hasArrived = false }

    /** Drop the request that the server does not have, if there is one. The reason goes with it. */
    fun discard() {
        synchronized(sending) {
            if (!isWaiting()) return
            try {
                keep(JSONObject())
            } catch (failure: IOException) {
                log("a request was not dropped: ${failure.javaClass.simpleName}")
            }
        }
    }

    /** Vigil has ended on this phone, so there is nothing to send or to wait for. */
    fun end() {
        discard()
        synchronized(sending) { if (isAwaiting()) await(emptyList()) }
    }

    /** Ask the server how the requests of this phone stand, and [tell] of new answers. */
    fun refresh() {
        synchronized(sending) {
            val found = try {
                val answer = send(PATH, null) as? VigilReply.Answer
                answer?.takeIf { it.status == 200 }
                    ?.let { runCatching { JSONObject(it.body).getJSONArray("requests") }.getOrNull() }
            } catch (failure: Exception) {
                log("the requests are not known: ${failure.javaClass.simpleName}")
                null
            }
            synchronized(lock) {
                isCurrent = found != null
                if (found != null) listed = found
            }
            if (found != null) tellAnswers(found)
        }
    }

    private fun tellAnswers(list: JSONArray) {
        try {
            val before = awaited()
            val shown = show(list, null, before)
            val news = shown.getJSONObject("news")
            val answered = news.getJSONArray("answered").strings()
            shown.getJSONArray("requests").objects().filter { it.getString("id") in answered }.forEach(tell)
            // Only now. If the app ends in between, the user is told twice and not never.
            val next = news.getJSONArray("awaited").strings()
            if (next != before) await(next)
        } catch (failure: Exception) {
            log("the user was not told of an answer: ${failure.javaClass.simpleName}")
        }
    }

    /** What is known now. Asks no server. */
    fun shown(): VigilRequestsShown {
        val (waits, list, current) = synchronized(lock) {
            val waits = waiting()?.let {
                VigilWaitingRequest(it.stringOrNull("result").takeUnless { isSending }, it.optBoolean("try_again", true))
            }
            Triple(waits, listed, isCurrent)
        }
        val shown = list?.let {
            try {
                show(it, null).getJSONArray("requests").objects()
            } catch (failure: Exception) {
                log("the requests cannot be shown: ${failure.javaClass.simpleName}")
                null
            }
        }
        return VigilRequestsShown(waits, shown, current && shown != null, synchronized(lock) { hasArrived })
    }

    /** Whether the server has the request that got no answer, or `null` if it does not say. */
    private fun lookFor(waits: JSONObject): Boolean? {
        refresh()
        val list = synchronized(lock) { listed.takeIf { isCurrent } } ?: return null
        val request = waits.getJSONObject("request")
        val unconfirmed = JSONObject()
            .put("requested_scope", request.getString("requested_scope"))
            .put("requested_ttl_s", request.getLong("requested_ttl_s"))
            .put("first_try_at", waits.getLong(FIRST_TRY))
        return show(list, unconfirmed).getBoolean("has_arrived")
    }

    private fun show(list: JSONArray, unconfirmed: JSONObject?, awaited: List<String>? = null): JSONObject {
        val now = now()
        return VigilNative.dataOf(
            VigilNative.showAccessRequests(
                JSONObject()
                    .put("requests", list)
                    .put("grants", JSONArray(now.grantsJson))
                    .putOpt("grant_uses", now.grantUsesJson?.let(::JSONObject))
                    .put("trusted_now", now.trustedNow)
                    .put("clock_tampered", now.clockTampered)
                    .putOpt("unconfirmed", unconfirmed)
                    .putOpt("awaited", awaited?.let(::JSONArray))
                    .toString(),
            ),
        )
    }

    private class Now(
        val grantsJson: String,
        val grantUsesJson: String?,
        val trustedNow: Long,
        val clockTampered: Boolean,
    )

    /** Without a policy there is no trusted time to judge a grant by, so no approval is shown then. */
    private fun now(): Now {
        val snapshot = VigilRuntimeState.snapshot()
            ?: return Now("[]", null, VigilRuntimeState.wallUnixSecs(), clockTampered = true)
        return Now(snapshot.grantsJson, snapshot.grantUsesJson, snapshot.trustedNowUnixSecs, snapshot.clockTampered)
    }

    /** The request on disk that the server does not have, or `null`. */
    private fun waiting(): JSONObject? {
        val saved = kept ?: try {
            store.load() ?: JSONObject()
        } catch (failure: IOException) {
            log("the request that waits cannot be read: ${failure.javaClass.simpleName}")
            // Shown as lost, so that the user can write it again.
            JSONObject().put("result", UNREADABLE).put("try_again", false)
        }.also { kept = it }
        return saved.takeIf { it.length() > 0 }
    }

    private fun keep(next: JSONObject) {
        synchronized(lock) {
            store.save(next)
            kept = next
        }
    }

    private fun awaited(): List<String> = synchronized(lock) {
        awaited ?: try {
            answers.load()?.getJSONArray(AWAITED)?.strings().orEmpty()
        } catch (failure: Exception) {
            // Those that wait are found again when the server is asked. Only an answer from before that is not told.
            log("the requests that wait for an answer cannot be read: ${failure.javaClass.simpleName}")
            emptyList()
        }.also { awaited = it }
    }

    private fun await(ids: List<String>) {
        synchronized(lock) {
            awaited = ids
            try {
                answers.save(JSONObject().put(AWAITED, JSONArray(ids)))
            } catch (failure: IOException) {
                log("the requests that wait for an answer were not saved: ${failure.javaClass.simpleName}")
            }
        }
    }

    private fun withoutReason(record: JSONObject): JSONObject =
        LISTED.fold(JSONObject()) { kept, name -> kept.putOpt(name, record.opt(name)) }

    private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map(::getJSONObject)

    private fun JSONArray.strings(): List<String> = (0 until length()).map(::getString)

    companion object {
        private const val PATH = "/api/v1/access-requests"
        private const val NO_ANSWER = "no_answer"
        private const val AWAITED = "awaited"

        /** Trusted time of the first try that may have arrived. Not there if none can have. */
        private const val FIRST_TRY = "first_try_at"

        /** The file is damaged. Rust does not know this one, because it is about this phone. */
        const val UNREADABLE = "unreadable"

        /** The fields of `ListedRequest` in `vigil-core` that the answer to a new request has. */
        private val LISTED = listOf("id", "requested_scope", "requested_ttl_s", "status", "grant_id", "created_at")
    }
}
