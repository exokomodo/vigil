// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Codes that the ally gives when this phone has no network. Rust makes each challenge, checks each code and says what it
// opens and for how long.
//
// Nothing here uses an Android class directly, so the tests run it with the real Rust library.

package com.exokomodo.vigil

import org.json.JSONArray
import org.json.JSONObject

/** What became of a code. */
internal sealed interface VigilCodeResult {
    /** It was right, and what it opens is open. */
    object Accepted : VigilCodeResult

    /** There were too many wrong ones. No code is checked for [secs] more seconds. */
    class Wait(val secs: Long) : VigilCodeResult

    /** Nothing was opened. [code] is from `vigil_ffi_redeem_offline_code`, or `null` if something else went wrong. */
    class Refused(val code: String?) : VigilCodeResult
}

/**
 * Keeps in the state of the device, under [NAME], the challenge to read out, the tries, and what a code opened.
 *
 * What a code opened is no grant, because no moderator signed it. It never goes among the grants, and [opening] has Rust
 * look at it again after each start of the app.
 */
internal class VigilOfflineCodes(
    /** The state on disk, or `null` if this phone is not enrolled or was released. */
    private val state: () -> JSONObject?,
    /** Save another state and go by it. */
    private val change: ((JSONObject) -> JSONObject) -> Unit,
    /** Held from reading the state to saving the next one. */
    private val stateLock: Any,
    private val sinceBoot: () -> JSONObject,
    private val events: VigilEventQueue,
    private val log: (String) -> Unit,
) {
    /** The challenge to read out to the ally, which stays the same until its code was used. `null` if there is none. */
    fun challenge(): String? =
        attempt("no challenge for an offline code") {
            synchronized(stateLock) {
                val state = state() ?: return null
                val kept = keptIn(state)
                kept.stringOrNull(CHALLENGE)?.let { return it }
                val issued = VigilNative.dataOf(
                    VigilNative.issueOfflineChallenge(
                        JSONObject()
                            .put("device_id", state.getString("device_id"))
                            .put("last_issued_counter", kept.optLong(ISSUED))
                            .toString(),
                    ),
                )
                val challenge = issued.getString("challenge")
                // On disk before anybody sees it, so that no number is used twice.
                keep(kept.put(ISSUED, issued.getLong("issued_counter")).put(CHALLENGE, challenge))
                challenge
            }
        }

    /** Check the [code] that the ally gave for [challenge], and open what it says. */
    fun redeem(code: String): VigilCodeResult =
        try {
            synchronized(stateLock) { redeemNow(code) }
        } catch (refusal: VigilRefusal) {
            log("an offline code opened nothing: ${refusal.code}")
            if (refusal.code in OF_NO_USE) attempt("the challenge stays") { forgetChallenge() }
            VigilCodeResult.Refused(refusal.code)
        } catch (failure: Exception) {
            log("an offline code opened nothing: ${failure.javaClass.simpleName}")
            VigilCodeResult.Refused(null)
        } catch (failure: LinkageError) {
            log("an offline code opened nothing: ${failure.javaClass.simpleName}")
            VigilCodeResult.Refused(null)
        }

    /** The next one gets another number. */
    private fun forgetChallenge() = synchronized(stateLock) {
        state()?.let { state -> keep(keptIn(state).apply { remove(CHALLENGE) }) }
    }

    private fun redeemNow(code: String): VigilCodeResult {
        val state = state() ?: return VigilCodeResult.Refused(null)
        val kept = keptIn(state)
        val challenge = kept.stringOrNull(CHALLENGE) ?: return VigilCodeResult.Refused(null)
        val now = sinceBoot()
        val begun = VigilNative.dataOf(
            VigilNative.beginOfflineTry(
                JSONObject().put(TRIES, kept.optJSONArray(TRIES) ?: JSONArray()).put("since_boot", now).toString(),
            ),
        )
        if (!begun.isNull("wait_secs")) return VigilCodeResult.Wait(begun.getLong("wait_secs"))
        keep(kept.put(TRIES, begun.getJSONArray(TRIES)))

        val redeemed = VigilNative.dataOf(
            VigilNative.redeemOfflineCode(
                JSONObject()
                    .put("device_id", state.getString("device_id"))
                    .put("offline_secret_b64", state.getString("offline_secret_b64"))
                    .put("challenge", challenge)
                    .put("code", code)
                    .put(CONSUMED, kept.optLong(CONSUMED))
                    .put(TRIES, kept.getJSONArray(TRIES))
                    .put("since_boot", now)
                    // Only one that still runs matters, and one that cannot be read must not stand in the way.
                    .putOpt(OPENING, opening()?.getJSONObject(OPENING))
                    .toString(),
            ),
        )
        // First, so that the ally hears of it also if the app ends right after this. Twice is better than never.
        val isQueued = events.add(
            redeemed.getString("tamper_kind"),
            redeemed.getString("tamper_severity"),
            "A code from the ally was used on this phone",
            redeemed.getJSONObject("tamper_metadata"),
            onDisk = true,
        )
        if (!isQueued) return VigilCodeResult.Refused(null)
        kept.remove(CHALLENGE)
        keep(
            kept.put(CONSUMED, redeemed.getLong(CONSUMED))
                .put(TRIES, redeemed.getJSONArray(TRIES))
                .put(OPENING, redeemed.getJSONObject(OPENING)),
        )
        return VigilCodeResult.Accepted
    }

    /** What a code opened and the time, as each decision takes them. `null` if nothing runs, or if that is not known. */
    fun opening(): JSONObject? {
        val opening = state()?.optJSONObject(NAME)?.optJSONObject(OPENING) ?: return null
        val now = JSONObject().put(OPENING, opening).put("since_boot", sinceBoot())
        return now.takeIf { leftSecs(it) != null }
    }

    /** The seconds until what a code opened ends. `null` if nothing runs, or if that is not known. */
    fun leftSecs(): Long? = opening()?.let(::leftSecs)

    private fun leftSecs(opening: JSONObject): Long? =
        attempt("it is not known whether an offline code still counts, so it does not") {
            val shown = VigilNative.dataOf(
                VigilNative.showOfflineOpening(JSONObject().put("offline_opening", opening).toString()),
            )
            if (shown.isNull("left_secs")) null else shown.getLong("left_secs")
        }

    private inline fun <T> attempt(what: String, call: () -> T?): T? =
        try {
            call()
        } catch (failure: Exception) {
            log("$what: ${failure.javaClass.simpleName}")
            null
        } catch (failure: LinkageError) {
            log("$what: ${failure.javaClass.simpleName}")
            null
        }

    /** A copy of what is kept. */
    private fun keptIn(state: JSONObject): JSONObject = JSONObject(state.optJSONObject(NAME)?.toString() ?: "{}")

    private fun keep(next: JSONObject) {
        change { JSONObject(it.toString()).put(NAME, JSONObject(next.toString())) }
    }

    companion object {
        /** The field of the device state. */
        const val NAME = "offline_codes"

        /** Refusals after which no code can be right for the same challenge. */
        private val OF_NO_USE = listOf("used_up", "other_device", "unreadable")
        private const val ISSUED = "issued_counter"
        private const val CONSUMED = "consumed_counter"
        private const val CHALLENGE = "challenge"
        private const val TRIES = "tries"
        private const val OPENING = "opening"
    }
}
