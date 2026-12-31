// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Apps that the policy blocks, at every hour or at some. Rust names those to look at and decides, and Android suspends them.
//
// Nothing here uses an Android class directly, so the tests run it with a stand-in for the phone.

package com.exokomodo.vigil

import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/** As `AppState` in `vigil-core`, which has one more for no answer. */
internal enum class VigilAppState { ABSENT, OPEN, SUSPENDED }

/** As `AppBlockStatus` in `vigil-core`: what the ally sees about the blocked apps. */
internal enum class VigilAppBlockStatus { NO_RULES, IN_PLACE, NOT_BLOCKED, UNKNOWN }

/** What Android knows and does about apps. Each function throws if Android gives no answer. */
internal interface VigilPhoneApps {
    fun state(name: String): VigilAppState

    /** Whether the app came with the phone, or `null` if Android does not show us the app. */
    fun isSystem(name: String): Boolean?

    /** Whether Android runs the app as a persistent system process, or `null` if Android does not show us the app. */
    fun isPersistent(name: String): Boolean?

    /** Every suspended app that Android shows us. */
    fun suspended(): List<String>

    /** The apps with this role, by the names in `PhoneRoles` of `vigil-core`. An empty list is an answer. */
    fun holders(role: String): List<String>

    /** By how many minutes local time is ahead of UTC at [unixSecs]. */
    fun utcOffsetMin(unixSecs: Long): Int

    /** Lifting affects only what this app suspended. An app that Android refuses is no error. */
    fun setSuspended(names: List<String>, suspended: Boolean)
}

/**
 * Has Rust decide which apps to suspend and which to open again, and keeps in [store] which ones Vigil suspended.
 *
 * No name of an app goes into an event or the log.
 */
internal class VigilAppBlocks(
    private val store: VigilStateStore,
    private val phone: VigilPhoneApps,
    private val beginGrantUse: (id: String) -> Boolean,
    private val events: VigilEventQueue,
    /** Counts the time in apps and returns the state of [VigilUsage]. Called only for a policy with limits on use. */
    private val usage: (VigilRuntimeState.Snapshot) -> JSONObject? = { null },
    /** Shows a notice about a limit on use. */
    private val tell: (JSONObject) -> Unit = {},
    /** Has [check] called again after some seconds in which the phone was awake, instead of when it was due. `null` ends that. */
    private val checkBudgetsIn: (Long?) -> Unit = {},
    private val log: (String) -> Unit,
) {
    /** Also here, so that a file that cannot be written does not lead to the same report each time. */
    private var state: JSONObject? = null

    private var failureReported = false

    /** Whether the server reads reports about limits, by its last answer. */
    @Volatile
    var serverReadsLimits = false

    /** By the last check since the app started. For any thread, also while a check runs. */
    @Volatile
    var status = VigilAppBlockStatus.UNKNOWN
        private set

    /** The device is released, so nothing is suspended any more. */
    private var ended = false

    /**
     * Check now. Returns the seconds after which it has to be done again, because blocked hours can begin or end then or
     * what opens an app has ended, or a new day begins. `null` if there is no such time.
     */
    @Synchronized
    fun check(): Long? {
        if (ended) return null
        try {
            val now = VigilRuntimeState.snapshot() ?: return null
            val again = checkBy(now)
            failureReported = false
            return again
        } catch (failure: Exception) {
            report(failure)
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            report(failure)
        }
        // This check may have been the one for the budgets.
        checkBudgetsIn(RETRY_SECS)
        return null
    }

    /**
     * Open every app that Vigil suspended, for good. Only for a device that is released. Throws if Android refuses.
     *
     * It is called for every suspended app, because this app can lift only what it did itself, and the file could be
     * missing.
     */
    @Synchronized
    fun openAll() {
        ended = true
        checkBudgetsIn(null)
        val ours = (state ?: saved())?.optJSONArray("ours")?.strings().orEmpty()
        val names = ours.toSet() + phone.suspended()
        if (names.isNotEmpty()) phone.setSuspended(names.toList(), false)
    }

    /** The apps that Vigil keeps closed now, by the last check. `null` if that is not known. */
    @Synchronized
    fun closed(): List<String>? = (state ?: saved())?.optJSONArray("ours")?.strings()

    private fun checkBy(first: VigilRuntimeState.Snapshot): Long? {
        var before = state ?: saved()
        val list = try {
            namesToCheck(first, before)
        } catch (refusal: VigilRefusal) {
            if (before == null) throw refusal
            // The file can hold JSON that Rust does not take.
            log("the blocked apps cannot be used: ${refusal.javaClass.simpleName}")
            before = null
            namesToCheck(first, null)
        }
        val names = list.getJSONArray("names").strings().toMutableSet()
        // Once, so that each question below is about the same time.
        val measured = if (list.getBoolean("needs_usage")) usage(first) else null
        // Without a state, nobody knows which of these Vigil suspended.
        if (before == null) names += phone.suspended()

        var now = first
        var answer = ask(now, before, names, measured, acted = false)
        // Each use that begins leaves one grant less that could.
        while (true) {
            val id = answer.stringOrNull("grant_to_begin") ?: break
            if (!beginGrantUse(id)) break
            now = VigilRuntimeState.snapshot() ?: break
            answer = ask(now, before, names, measured, acted = false)
        }
        queue(answer)
        val notices = answer.getJSONArray("notices")
        val again = if (answer.isNull("check_budgets_in_secs")) null else answer.getLong("check_budgets_in_secs")
        val suspend = answer.getJSONArray("suspend").strings()
        val open = answer.getJSONArray("open").strings()
        // On disk before anything is suspended, or Vigil could forget that it did it.
        val isSaved = keep(answer.getJSONObject("state"), before)
        if (suspend.isNotEmpty() || open.isNotEmpty()) {
            if (isSaved) act(suspend, true)
            act(open, false)
            val done = state
            answer = ask(now, done, names, measured, acted = true)
            queue(answer)
            keep(answer.getJSONObject("state"), done)
        }
        status = VigilAppBlockStatus.entries.find { it.name.lowercase() == answer.stringOrNull("status") }
            ?: VigilAppBlockStatus.UNKNOWN
        for (at in 0 until notices.length()) attempt("a notice") { tell(notices.getJSONObject(at)) }
        checkBudgetsIn(again)
        return if (answer.isNull("check_again_in_secs")) null else answer.getLong("check_again_in_secs")
    }

    private fun namesToCheck(now: VigilRuntimeState.Snapshot, state: JSONObject?): JSONObject =
        VigilNative.dataOf(
            VigilNative.listAppsToCheck(
                JSONObject().put("policy", JSONObject(now.policyJson)).putOpt("state", state).toString(),
            ),
        )

    private fun ask(
        now: VigilRuntimeState.Snapshot,
        state: JSONObject?,
        names: Set<String>,
        measured: JSONObject?,
        acted: Boolean,
    ): JSONObject =
        VigilNative.dataOf(
            VigilNative.checkApps(
                JSONObject()
                    .put("policy", JSONObject(now.policyJson))
                    .put("grants", JSONArray(now.grantsJson))
                    .putOpt("grant_uses", now.grantUsesJson?.let(::JSONObject))
                    .putOpt("offline_opening", now.offlineOpeningJson?.let(::JSONObject))
                    .put("trusted_now", now.trustedNowUnixSecs)
                    .put("clock_tampered", now.clockTampered)
                    .put("clock_confirmed", now.clockConfirmed)
                    .putOpt("utc_offset_min", attempt("the time zone") { phone.utcOffsetMin(now.trustedNowUnixSecs) })
                    .putOpt("usage", measured)
                    .put("reads_limit_reports", serverReadsLimits)
                    .putOpt("state", state)
                    .put("apps", JSONArray(names.map(::look)))
                    .put("roles", roles())
                    .put("acted", acted)
                    .toString(),
            ),
        )

    private fun look(name: String): JSONObject {
        val state = attempt("an app") { phone.state(name) }
        val app = JSONObject().put("name", name).put("state", state?.name?.lowercase() ?: "unknown")
        if (state != VigilAppState.ABSENT) {
            app.putOpt("system", attempt("the kind of an app") { phone.isSystem(name) })
            app.putOpt("persistent", attempt("whether an app is persistent") { phone.isPersistent(name) })
        }
        return app
    }

    /** A role is left out if Android gives no answer. Rust suspends nothing new then. */
    private fun roles(): JSONObject =
        ROLES.fold(JSONObject()) { roles, role ->
            roles.putOpt(role, attempt(role) { JSONArray(phone.holders(role)) })
        }

    private fun act(names: List<String>, suspended: Boolean) {
        if (names.isEmpty()) return
        attempt(if (suspended) "suspending" else "opening") { phone.setSuspended(names, suspended) }
    }

    private fun <T> attempt(what: String, call: () -> T): T? =
        try {
            call()
        } catch (failure: Exception) {
            log("blocked apps, $what: ${failure.javaClass.simpleName}")
            null
        }

    /** Before the state is saved, because that says that it was reported. Twice is better than never. */
    private fun queue(answer: JSONObject) {
        for ((event, detail) in listOf(answer to DETAIL, answer.optJSONObject("limit_report") to LIMITS_DETAIL)) {
            val kind = event?.stringOrNull("tamper_kind") ?: continue
            events.add(kind, event.getString("tamper_severity"), detail, event.getJSONObject("tamper_metadata"))
        }
    }

    /** Go by [next] from now on. Returns whether it is on disk. */
    private fun keep(next: JSONObject, before: JSONObject?): Boolean {
        state = next
        if (next.toString() == before?.toString()) return true
        return try {
            store.save(next)
            true
        } catch (failure: IOException) {
            log("the blocked apps were not saved: ${failure.javaClass.simpleName}")
            false
        }
    }

    private fun saved(): JSONObject? =
        try {
            store.load()
        } catch (failure: IOException) {
            log("the blocked apps cannot be read: ${failure.javaClass.simpleName}")
            null
        }

    /** Rust gave no answer, or Android did not say what is suspended. So nobody knows whether apps are blocked. */
    private fun report(failure: Throwable) {
        log("blocked apps were not checked: ${failure.javaClass.simpleName}")
        status = VigilAppBlockStatus.UNKNOWN
        if (failureReported) return
        failureReported = true
        val metadata = JSONObject().put("policy_version", VigilRuntimeState.policy()?.version ?: 0L)
        events.add("APP_NOT_BLOCKED", "WARN", DETAIL, metadata)
    }

    private fun JSONArray.strings(): List<String> = (0 until length()).map(::getString)

    private companion object {
        const val DETAIL = "This phone checked the apps that the policy blocks"
        const val LIMITS_DETAIL = "This phone checked whether it can enforce the limits of the policy"
        const val RETRY_SECS = 60L
        val ROLES = listOf("phone", "messages", "launcher", "keyboards", "settings", "accessibility")
    }
}
