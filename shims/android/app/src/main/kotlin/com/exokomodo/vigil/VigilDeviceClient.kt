// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Enrollment and heartbeats. Rust builds and checks every message and says what to store. This file
// asks Android for the facts, has the device key sign, sends, and stores.
//
// Nothing here uses an Android class directly, so the tests run all of it against the real Rust
// library with a stand-in for the server.

package com.exokomodo.vigil

import java.io.File
import java.io.IOException
import java.util.Base64
import java.util.UUID
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** The answer to a request, or the lack of one. */
internal sealed interface VigilReply {
    /** No connection was made, so the server has seen nothing. */
    class NotConnected(val reason: String) : VigilReply

    /** There was a connection, so the server may have acted on the request. */
    class NoAnswer(val reason: String) : VigilReply

    class Answer(val status: Int, val body: String) : VigilReply
}

internal interface VigilTransport {
    /** POST [body], or GET when it is `null`. */
    fun send(serverUrl: String, path: String, headers: Map<String, String>, body: ByteArray?): VigilReply

    /** GET a large file and write it to [into]. The answer has the status and no body. */
    fun download(serverUrl: String, path: String, headers: Map<String, String>, into: File): VigilReply
}

/** The device's Ed25519 key. The private half never leaves the key store. */
internal interface VigilDeviceKey {
    /** Unpadded base64url of the public key, which is made if there is none yet. Only for enrollment. */
    fun createIfMissing(): String

    /** The 64 bytes of the signature. Throws when the key is gone. */
    fun sign(message: ByteArray): ByteArray
}

/** What only Android can undo after a release. [VigilDeviceClient] calls it, and only for one that Rust accepted. */
internal interface VigilPhoneRelease {
    fun isDeviceOwner(): Boolean

    /** End the always-on VPN, take off the locks, and give up Device Owner. Throws if the VPN lock stays. */
    fun giveUpDeviceOwner()

    /** End the tunnel. */
    fun endVpn()

    /** Delete everything that the app stored but its state. */
    fun forget()
}

/** The facts that only Android knows. */
internal interface VigilDeviceFacts {
    /** Seconds since boot, sleep included. */
    fun monotonicSecs(): Long

    /** Tells this start of the phone from all others. Empty if Android does not say. */
    fun boot(): String
    fun wallUnixSecs(): Long
    fun deviceName(): String
    fun osVersion(): String
    fun clientVersion(): String
    fun protectionTier(): String
    fun health(): VigilMeasuredHealth

    /** Wait before another try. */
    fun pause(secs: Long)
}

/**
 * What was measured just before a heartbeat. `null` means that it could not be measured. It is then
 * left out, and the server shows it as unknown.
 */
internal class VigilMeasuredHealth(
    /** Whether the VPN service has a tunnel and reads from it. */
    val tunnelRunning: Boolean?,
    /** Whether Android runs this app as the always-on VPN and blocks what goes around it. */
    val lockedDown: Boolean?,
    /** Whether this app is Device Owner, and which of its locks are in place. */
    val locks: VigilMeasuredLocks?,
    /** Whether DNS queries get answers. */
    val dnsAnswers: Boolean?,
) {
    /** Whether all traffic goes through the filter, and the filter has a policy. */
    fun filters(hasPolicy: Boolean): Boolean? = when {
        tunnelRunning == false || lockedDown == false || !hasPolicy -> false
        tunnelRunning == null || lockedDown == null -> null
        else -> true
    }

    fun toFlags(hasPolicy: Boolean): JSONObject {
        val dns = when {
            tunnelRunning == false || !hasPolicy -> false
            tunnelRunning == null -> null
            else -> dnsAnswers
        }
        return JSONObject()
            .putOpt("network_filter_active", filters(hasPolicy))
            .putOpt("dns_proxy_active", dns)
            .putOpt("device_owner_or_mdm_active", locks?.areAllInPlace)
            .put("local_ai_state", "disabled")
    }
}

/**
 * The device as the server sees it. [run] does everything that is due, one call at a time.
 *
 * [settings] returns what the provisioning QR code delivered, or `null` without one.
 */
internal class VigilDeviceClient(
    private val settings: () -> VigilProvisioningExtras?,
    private val store: VigilStateStore,
    private val key: VigilDeviceKey,
    private val transport: VigilTransport,
    private val facts: VigilDeviceFacts,
    private val events: VigilEventQueue,
    private val lists: VigilLists,
    private val usage: VigilUsage,
    private val journal: VigilJournal,
    private val appBlocks: VigilAppBlocks,
    private val phone: VigilPhoneRelease,
    private val log: (String) -> Unit,
) {
    /**
     * Held while the stored state is read or changed, from reading the old value to saving the new one. Never during
     * a request, because [enforceStored] and [beginGrantUse] wait for it. [run] holds the lock of this object as
     * well, for all it does.
     */
    private val stateLock = Any()

    /**
     * What is on disk, or `null` until it was read or the device enrolled. Set under [stateLock], by [hold].
     */
    @Volatile
    private var saved: JSONObject? = null

    /**
     * A verified policy that waits for its list. Until that is here, the policy in force stays, with its own list.
     * It is not stored: after a restart, the server offers it again.
     */
    private var waiting: VigilVerifiedPolicy? = null

    /** The last policy that was refused, so that each is reported once. */
    private var refusedPolicy: String? = null

    /** Which policy lacks its list, and when that was reported. */
    private var reportedList: Pair<Long, Long>? = null

    /**
     * Which of the counters went out by now, if the clock refused the time of the last answer. The server may have
     * them, so they are not sent again until an answer counts. Not stored: after a restart they are.
     */
    private var countersGone: VigilCounts? = null

    /**
     * Whether the server's last answer said that it reads whether grants for one use were used. One that does not
     * refuses the whole heartbeat, so it is not told until it says so. Not stored: after a restart it is asked first.
     */
    private var serverReadsGrantUses = false

    /** Whether the server's last answer said that it reads reports about denied categories. */
    private var serverReadsCategories = false

    /**
     * The grants whose use could not be begun and saved, until it is. Heartbeats leave them out, because that is not the
     * same as unused. Under [stateLock]. Rust notes them in what is saved with the next heartbeat.
     */
    private val unsavedUses = mutableSetOf<String>()

    /** Whether it was reported that the saved uses, or the list of what to report about them, cannot be read. */
    private var usesUnreadable = false

    /** The codes that the ally gives when the server cannot be reached. */
    val offlineCodes = VigilOfflineCodes(
        state = { saved.takeUnless { released } },
        change = ::change,
        stateLock = stateLock,
        sinceBoot = { JSONObject().put("boot", facts.boot()).put("secs", facts.monotonicSecs()) },
        events = events,
        log = log,
    )

    /** When the last check of the apps wants the next one: blocked hours can begin or end, or what opens an app has ended. */
    private var checkAppsInSecs: Long? = null

    /** Failures since the last good answer. */
    private var failures = 0

    /** The last one of [reportProblem]. */
    private var reportedProblem: String? = null

    /** Whether the state has a release that Rust accepted for the pinned key holders. Set under [stateLock]. */
    @Volatile
    private var released = false

    /** Whether it was reported that the stored policy is refused. */
    private var storedPolicyRefused = false

    /**
     * Enroll if that has not happened yet, then send a heartbeat.
     *
     * Returns the seconds until the next call, or `null` when there is nothing to do because the app
     * was never provisioned, or because Vigil has ended here and the server answered the report of that.
     */
    @Synchronized
    fun run(): Long? =
        try {
            if (saved == null && !start()) {
                null
            } else if (released) {
                // The app was ended in between. What is left to end comes first, as on Linux.
                finishRelease()
            } else {
                takeArrivedList()
                sendHeartbeats()
            }
        } catch (failure: VigilNotYet) {
            log(failure.message)
            retrySecs()
        } catch (refusal: VigilRefusal) {
            if (refusal.tamperKind != null) {
                report(refusal.tamperKind, refusal.tamperSeverity, refusal.message)
            } else {
                reportProblem(refusal.message)
            }
            retrySecs()
        } catch (problem: Exception) {
            // Without its message, which could quote what is stored.
            reportProblem(problem.javaClass.simpleName)
            retrySecs()
        } catch (problem: LinkageError) {
            // `libvigil_ffi.so` is missing or too old.
            reportProblem(problem.javaClass.simpleName)
            retrySecs()
        }

    /** A minute after the first failure, because the network is often not there yet after a boot. Then longer. */
    private fun retrySecs(): Long {
        failures += 1
        val wait = (SHORTEST_WAIT_SECS shl (failures - 1).coerceAtMost(3)).coerceAtMost(LONGEST_RETRY_SECS)
        // Without a connection too, an app has to close in time.
        return minOf(wait, checkAppsInSecs ?: wait).coerceAtLeast(SHORTEST_WAIT_SECS)
    }

    /** Report why the device could not reach its server, once until a heartbeat arrives or the reason changes. */
    private fun reportProblem(problem: String) {
        if (problem == reportedProblem) return
        reportedProblem = problem
        // The nearest kind that `TamperEventKind` knows: the filter's rules cannot be kept up to date.
        report("FIREWALL_RULE_TAMPER", "HIGH_TAMPER", "The device could not report to its server: $problem")
    }

    /** Read the state, or enroll. Returns `false` when the app was never provisioned. */
    private fun start(): Boolean {
        if (!resumeStored()) enroll(settings() ?: return false)
        return true
    }

    /** Take over the stored state, unless that has happened. Returns `false` when there is none. */
    private fun resumeStored(): Boolean =
        synchronized(stateLock) {
            if (saved == null) store.load()?.let(::resume)
            saved != null
        }

    /**
     * Enforce the stored policy after a start of the app, without a connection.
     *
     * [run] does this too, and reports what goes wrong. The VPN service must not have to wait for that, so
     * this does not wait for a request that [run] has under way.
     */
    fun enforceStored() {
        try {
            resumeStored()
        } catch (problem: Exception) {
            log("no stored policy: ${problem.javaClass.simpleName}")
        } catch (problem: LinkageError) {
            log("no stored policy: ${problem.javaClass.simpleName}")
        }
    }

    private fun resume(state: JSONObject) {
        val reading = VigilRuntimeState.useClock {
            VigilNative.resumeClock(
                JSONObject()
                    .put("high_water_unix_ts", state.getLong("high_water_unix_ts"))
                    .put("confirmed_unix_ts", state.getLong("confirmed_unix_ts"))
                    .put("monotonic_secs", facts.monotonicSecs())
                    .put("wall_unix_ts", facts.wallUnixSecs())
                    .toString(),
            )
        }
        released = state.has("release") && savedReleaseCounts(state)
        hold(state)
        reportClock(reading)
        enforceStoredPolicy()
    }

    /**
     * Have Rust check the saved release again, at the time when it was accepted. Nothing goes by the file alone. If it
     * does not count, the device goes on as before, and the server can offer the release again.
     */
    private fun savedReleaseCounts(state: JSONObject): Boolean =
        try {
            val saved = state.getJSONObject("release")
            VigilNative.dataOf(
                VigilNative.verifyRelease(cosigned(state, saved.get("envelope"), saved.getLong("accepted_at"))),
            )
            true
        } catch (problem: Exception) {
            val reason = (problem as? VigilRefusal)?.message ?: problem.javaClass.simpleName
            report("POLICY_ROLLBACK_ATTEMPT", "HIGH_TAMPER", "The saved release does not count: $reason")
            false
        }

    /** Whether a release that Rust accepted is on this device. For any thread. If it is not known, there is none. */
    fun isReleased(): Boolean {
        if (saved == null) enforceStored()
        return released
    }

    /** Whether Vigil has ended on this device after a release. */
    fun hasEnded(): Boolean = isReleased() && saved?.optBoolean("ended") == true

    /** Whether the server knows that it has. */
    fun isEndReported(): Boolean = hasEnded() && saved?.optBoolean("end_reported") == true

    /** Whether the server answered that the report of the release does not count. Vigil has ended all the same. */
    fun isEndNotCounted(): Boolean = hasEnded() && saved?.optBoolean("end_not_counted") == true

    /**
     * When the server last gave an answer that counts, by trusted time. For any thread. `null` if there was none, if the
     * state cannot be read, or until the first heartbeat after an update from a version that did not note it.
     */
    fun lastContactUnixSecs(): Long? {
        if (saved == null) enforceStored()
        return saved?.takeIf { it.has(LAST_CONTACT) }?.getLong(LAST_CONTACT)
    }

    /**
     * Begin the use of the single-use grant with this ID, because it would open what was just blocked. For the
     * thread of the VPN service, which does not wait for a request that [run] has under way.
     *
     * Returns whether the use is on disk and applies. Otherwise the traffic stays blocked.
     */
    fun beginGrantUse(id: String): Boolean =
        try {
            synchronized(stateLock) {
                val grant = VigilRuntimeState.grant(id)
                val now = VigilRuntimeState.snapshot()
                if (grant == null || now == null) return false
                val begun = VigilNative.dataOf(
                    VigilNative.beginGrantUse(
                        JSONObject()
                            .put("envelope", grant.envelope)
                            .put("moderator_pk_b64", state().getString("moderator_pk_b64"))
                            .put("device_id", state().getString("device_id"))
                            .put("grant_uses", state().getJSONObject("grant_uses"))
                            .put("trusted_now", now.trustedNowUnixSecs)
                            .put("clock_tampered", now.clockTampered)
                            .toString(),
                    ),
                )
                change { it.with("grant_uses", begun.getJSONObject("grant_uses")) }
                unsavedUses -= id
            }
            true
        } catch (problem: Exception) {
            log("the use of a grant did not begin: ${problem.javaClass.simpleName}")
            // A refusal with a code is about the grant or the clock, and says that no use began.
            if ((problem as? VigilRefusal)?.code == null && synchronized(stateLock) { unsavedUses.add(id) }) {
                reportUnknownUse("The use of an approval could not be saved, so it opened nothing", problem)
            }
            false
        }

    /**
     * Have Rust say what the next heartbeat reports about the grants for one use, and save which it still has to name.
     *
     * Returns `null` if there is nothing to report or if that is not known. A grant that is left out counts as unknown,
     * and one that is named without a use as not used, so nothing is guessed here.
     */
    private fun reportGrantUses(trustedNow: Long): JSONObject? =
        synchronized(stateLock) {
            val stored = state().opt(USE_REPORTS)
            val report = try {
                VigilNative.dataOf(
                    VigilNative.reportGrantUses(
                        JSONObject()
                            // Without it, Rust takes no grant that began before now for unused.
                            .putOpt(USE_REPORTS, stored)
                            .put("grant_uses", state().getJSONObject("grant_uses"))
                            .put("grants", JSONArray(VigilRuntimeState.grants().map { it.grant }))
                            .put("not_saved", JSONArray(unsavedUses))
                            .put("trusted_now", trustedNow)
                            .toString(),
                    ),
                )
            } catch (problem: Exception) {
                if (!usesUnreadable) reportUnknownUse("It cannot be read whether approvals were used", problem)
                null
            }
            usesUnreadable = report == null
            // Without a list that can be read, the next call begins a new one.
            val next = report?.getJSONObject(USE_REPORTS)
            if (next?.toString() != stored?.toString()) change { JSONObject(it.toString()).put(USE_REPORTS, next) }
            report?.optJSONObject("one_use_grants")
        }

    /** Like [reportProblem], with the nearest kind that `TamperEventKind` knows. It names neither grant nor site. */
    private fun reportUnknownUse(what: String, problem: Exception) {
        report("FIREWALL_RULE_TAMPER", "HIGH_TAMPER", "$what: ${problem.javaClass.simpleName}")
    }

    private fun enroll(extras: VigilProvisioningExtras) {
        val devicePk = key.createIfMissing()
        val prepared = prepareEnrollment(extras, devicePk, facts)
        if (prepared.getBoolean("only_one_holder")) {
            log("only one key holder is pinned, so nobody can release this device until others are added")
        }
        val askedAt = facts.monotonicSecs()
        val reply = transport.send(
            extras.serverUrl,
            prepared.getString("path"),
            emptyMap(),
            decode(prepared.getString("body_b64")),
        )
        val answer = when (reply) {
            is VigilReply.NotConnected -> throw VigilNotYet("not enrolled: ${reply.reason}")
            is VigilReply.NoAnswer -> throw VigilNotYet("not enrolled: ${reply.reason}")
            is VigilReply.Answer -> reply
        }
        if (answer.status !in 200..299) {
            throw VigilRefusal("The server refused the enrollment with status ${answer.status}")
        }
        val enrolled = VigilRuntimeState.useClock {
            VigilNative.verifyEnrollment(
                JSONObject()
                    .put("answer", JSONObject(answer.body))
                    .put("moderator_pk_b64", extras.moderatorPkB64)
                    .put("asked_at_monotonic_secs", askedAt)
                    .put("answered_after_secs", facts.monotonicSecs() - askedAt)
                    .put("wall_unix_ts", facts.wallUnixSecs())
                    .toString(),
            )
        }
        val state = JSONObject()
            .put("server_url", extras.serverUrl)
            .put("moderator_pk_b64", extras.moderatorPkB64)
            .put("holders", prepared.getJSONObject("holders"))
            .put("device_pk_b64", devicePk)
            .put("last_seq", 0L)
            .put("grant_uses", JSONObject())
            .put("counters", VigilCounts().toJson())
            .put(LAST_CONTACT, enrolled.getLong("trusted_now"))
        state.put(USE_REPORTS, enrolled.getJSONObject(USE_REPORTS))
        for (name in listOf("device_id", "user_id", "server_pk_b64", "offline_secret_b64", "device_short_id_hex")) {
            state.put(name, enrolled.getString(name))
        }
        synchronized(stateLock) {
            // The token is used up by now, so this comes before anything else.
            store.save(state.withTimesOf(enrolled))
            hold(state.withTimesOf(enrolled))
            reportClock(enrolled)
            enrolled.optJSONObject("initial_policy")?.let { takePolicy(it, enrolled.getLong("trusted_now")) }
        }
    }

    /** Send heartbeats until nothing waits any more, but not for longer than a broadcast may run. */
    private fun sendHeartbeats(): Long? {
        val beganAt = facts.monotonicSecs()
        while (true) {
            val wait = sendHeartbeat()
            if (released) {
                // First, because a device whose release the server never heard of looks like one that went silent.
                reportEnd()
                return finishRelease()
            }
            if (wait != null) return wait
            if (facts.monotonicSecs() - beganAt >= MAX_RUN_SECS) return SHORTEST_WAIT_SECS
        }
    }

    /** Returns the seconds until the next heartbeat, or `null` when another one should follow at once. */
    private fun sendHeartbeat(): Long? {
        // Before the clocks are read, because it can take seconds, which are no wait for the server.
        val health = facts.health()
        val askedAt = facts.monotonicSecs()
        val wallUnixSecs = facts.wallUnixSecs()
        val reading = VigilRuntimeState.useClock { clock ->
            VigilNative.checkClock(
                JSONObject()
                    .put("clock", clock)
                    .put("monotonic_secs", askedAt)
                    .put("wall_unix_ts", wallUnixSecs)
                    .toString(),
            )
        }
        reportClock(reading)
        enforceStoredPolicy()

        val policy = VigilRuntimeState.policy()
        // These two first, because they can have something to report.
        checkAppsInSecs = appBlocks.check()
        val timeInApps = usage.collect(reading.getLong("trusted_now"), reading.getBoolean("clock_confirmed"))
        val reportedAt = reading.getLong("trusted_now")
        val grantUses = reportGrantUses(reportedAt).takeIf { serverReadsGrantUses }
        val batch = events.nextBatch()
        // On disk before anything goes out, so that the server can tell later that this phone was only offline.
        journal.write(journalOwner(), wallUnixSecs, askedAt, timeInApps, ::eventJson)
        val gone = countersGone ?: VigilCounts()
        // On disk before the heartbeat goes out, so that a failure loses nothing that was counted.
        VigilLiveCounters.handOver { counted ->
            change { it.with("counters", (counters() + counted).toJson()).withTimesOf(reading) }
        }
        val prepared = VigilNative.dataOf(
            VigilNative.prepareHeartbeat(
                JSONObject()
                    .put("last_seq", state().getLong("last_seq"))
                    .put("clock", reading.getJSONObject("clock"))
                    .put("heartbeat", heartbeat(askedAt, wallUnixSecs, policy, health, counters() - gone, batch).putOpt("usage", timeInApps).putOpt("one_use_grants", grantUses))
                    .toString(),
            ),
        )
        val finished = VigilNative.dataOf(
            VigilNative.finishHeartbeat(
                JSONObject()
                    .put("payload_json", prepared.getString("payload_json"))
                    .put("device_pk_b64", state().getString("device_pk_b64"))
                    .put("signature_b64", sign(prepared))
                    .toString(),
            ),
        )
        val path = finished.getString("path")
        val bodyB64 = finished.getString("body_b64")
        val headers = signedHeaders("POST", path, bodyB64, wallUnixSecs)

        // Saved before it is used. If that fails, nothing is sent, because the number could be used twice.
        val seq = prepared.getLong("seq")
        change { it.with("last_seq", seq) }
        val reply = transport.send(state().getString("server_url"), path, headers, decode(bodyB64))
        // One step, so that no use of a grant begins between reading the uses and saving them.
        val answered = synchronized(stateLock) {
            val answered = try {
                verifyAnswer(reply, bodyB64, askedAt, policy, reportedAt.takeIf { grantUses != null })
            } catch (failure: Exception) {
                settle(seq, reply)
                usage.settle(null)
                // The server may have been replaced by one that refuses them.
                serverReadsGrantUses = false
                appBlocks.serverReadsLimits = false
                throw failure
            }
            // Before what Rust remembers of it is saved, so that a crash in between can repeat it and not lose it.
            reportFindings(answered)
            change {
                val next = it.withTimesOf(answered)
                    .put("grant_uses", answered.getJSONObject("grant_uses"))
                    .put("answer_record", answered.getJSONObject("answer_record"))
                    .putOpt(USE_REPORTS, answered.optJSONObject(USE_REPORTS))
                if (answered.getBoolean("acknowledged")) {
                    // The server adds counters up. Those that went out before without an answer that counts go out
                    // once more.
                    next.put("counters", gone.toJson()).put(LAST_CONTACT, answered.getLong("trusted_now"))
                } else {
                    next
                }
            }
            answered
        }
        usage.settle(answered)
        serverReadsGrantUses = answered.getBoolean("reads_grant_uses")
        appBlocks.serverReadsLimits = answered.getBoolean("reads_limit_reports")
        serverReadsCategories = answered.getBoolean("reads_category_reports")
        val acknowledged = answered.getBoolean("acknowledged")
        countersGone = if (acknowledged) null else counters()
        if (!acknowledged) {
            events.keepAfterRefusal(batch)
        } else {
            events.forget(batch)
            reportedProblem = null
            failures = 0
        }
        reportClock(answered)

        // Also after a refused time: a policy has a signature of its own.
        val policyChanged = answered.getBoolean("fetch_policy") && fetchPolicy(answered.getLong("trusted_now"))
        fetchMissingList()
        // Also when there is no newer policy, and each time, because the server hands out only those that run.
        if (answered.getBoolean("fetch_grants")) {
            fetchGrants(answered.getLong("trusted_now"))
            // Now, so that a grant opens an app at once. A report about it goes out with another heartbeat.
            checkAppsInSecs = appBlocks.check()
        }

        // A wrong clock must not hold this back. It is the server's time, or later if that was not accepted, so
        // nothing that is over is taken.
        syncRelease(answered.getLong("high_water_unix_ts"))
        if (released) return SHORTEST_WAIT_SECS
        reportCategories()
        // Not after a refused time, as on Linux.
        if (acknowledged) sendJournal(askedAt)

        val clockWasSettled = !reading.getBoolean("clock_verified") && answered.getBoolean("clock_verified")
        val more = if (acknowledged) clockWasSettled || policyChanged || !events.isEmpty() else batch.moreAfterRefusal
        if (more) return null
        val wait = answered.getLong("next_heartbeat_sec")
        return minOf(wait, checkAppsInSecs ?: wait).coerceAtLeast(SHORTEST_WAIT_SECS)
    }

    /**
     * Have Rust say whether there is something new to report about the denied categories, and queue it. It goes out with
     * the next heartbeat, which follows at once.
     */
    private fun reportCategories() {
        try {
            val now = VigilRuntimeState.snapshot() ?: return
            val found = VigilNative.dataOf(
                VigilNative.checkCategories(
                    JSONObject()
                        .put("policy", JSONObject(now.policyJson))
                        .putOpt("lists_blk_path", now.listPath)
                        .putOpt("reported", state().optJSONObject(CATEGORIES_REPORTED))
                        .put("reads_category_reports", serverReadsCategories)
                        .toString(),
                ),
            )
            val kind = found.stringOrNull("tamper_kind") ?: return
            val report = found.getJSONObject("tamper_metadata")
            // On disk first. Twice is better than never.
            val isQueued = events.add(
                kind,
                found.getString("tamper_severity"),
                "Vigil checked whether the denied categories are blocked",
                report,
                onDisk = true,
            )
            if (isQueued) change { it.with(CATEGORIES_REPORTED, report) }
        } catch (refusal: VigilRefusal) {
            // The console goes on saying that nobody knows.
            log("the denied categories were not checked: ${refusal.code}")
        } catch (failure: LinkageError) {
            // `libvigil_ffi.so` is older than this file.
            log("the denied categories were not checked: ${failure.javaClass.simpleName}")
        }
    }

    private fun journalOwner() = VigilJournal.Owner(state().getString("device_id"), state().getString("device_pk_b64"))

    /** Send the journal, oldest entries first. What does not go out in time, or gets no answer, waits for the next heartbeat. */
    private fun sendJournal(beganAt: Long) {
        do {
            val upload = journal.nextUpload(journalOwner()) ?: return
            val answer = try {
                post(upload.path, upload.body)
            } catch (failure: VigilNotYet) {
                log("could not send the journal: ${failure.message}")
                return
            }
            if (answer.status !in 200..299) log("the server did not take the journal: status ${answer.status}")
        } while (journal.settle(journalOwner(), upload, answer) && facts.monotonicSecs() - beganAt < MAX_RUN_SECS)
    }

    /**
     * Ask the server for the grants of this device, and let those apply that Rust accepts.
     *
     * One that it refuses does not affect the others, and is reported once. Asking also tells the server that the
     * device has them.
     */
    private fun fetchGrants(trustedNow: Long) {
        val reply = transport.send(
            state().getString("server_url"),
            GRANTS_PATH,
            signedHeaders("GET", GRANTS_PATH, "", facts.wallUnixSecs()),
            null,
        )
        val envelopes = (reply as? VigilReply.Answer)
            ?.takeIf { it.status == 200 }
            ?.let { runCatching { JSONObject(it.body).getJSONArray("grants") }.getOrNull() }
        if (envelopes == null) {
            // The next heartbeat says again that there are some. Those that the device has go on until they end.
            log("could not fetch the grants")
            return
        }
        synchronized(stateLock) {
            val reported = reportedBefore("refused_grants")
            val refused = LinkedHashSet<String>()
            val verified = mutableListOf<VigilVerifiedGrant>()
            for (place in 0 until envelopes.length()) {
                try {
                    verified += VigilRuntimeState.verifyGrant(
                        envelope = envelopes.get(place),
                        moderatorPkB64 = state().getString("moderator_pk_b64"),
                        deviceId = state().getString("device_id"),
                        uses = state().getJSONObject("grant_uses"),
                        trustedNowUnixSecs = trustedNow,
                    )
                } catch (refusal: VigilRefusal) {
                    log("a grant does not apply: ${refusal.code}")
                    // One for another device, that is over or that was used is no tampering.
                    if (refusal.tamperKind == null) continue
                    noteRefusal("a grant", refusal, reported, refused)
                }
            }
            if (refused != reported) change { it.with("refused_grants", JSONArray(refused)) }
            VigilRuntimeState.useGrants(verified)
            // Saved now, so that a grant that ends while the app is not running is reported on all the same.
            reportGrantUses(trustedNow)
        }
    }

    /** What was refused last time and is stored under [name], so that nothing is reported twice. */
    private fun reportedBefore(name: String): Set<String> {
        val known = state().optJSONArray(name) ?: return emptySet()
        return (0 until known.length()).mapTo(LinkedHashSet(), known::getString)
    }

    /** Add what was refused to [refused], and report it unless it is among those that were [reported] before. */
    private fun noteRefusal(what: String, refusal: VigilRefusal, reported: Set<String>, refused: MutableSet<String>) {
        // It has the digest of the payload, so it tells one from another.
        val metadata = refusal.tamperMetadata ?: JSONObject().put("error", refusal.message)
        val text = metadata.toString()
        if (!refused.add(text) || text in reported) return
        events.add(
            refusal.tamperKind ?: "POLICY_ROLLBACK_ATTEMPT",
            refusal.tamperSeverity ?: "HIGH_TAMPER",
            "Refused $what: ${refusal.message}",
            metadata,
        )
    }

    /**
     * Tell the server which key holders this device pinned, and ask for a change of them or a release. Rust checks
     * both against the pinned ones. What it refuses is reported once, unless it is only early or late.
     *
     * A release that counts is saved with the time at which it did, before anything ends.
     */
    private fun syncRelease(trustedNow: Long) {
        val reported = reportedBefore("refused_releases")
        val refused = LinkedHashSet<String>()
        for (round in 1..MAX_HOLDER_CHANGES) {
            val answer = askForRelease()
            if (answer == null) {
                // The server may still offer what was refused before.
                refused += reported
                break
            }
            val holders = checkCosigned("a change of the key holders", answer.opt("key_holder_change"), reported, refused) {
                VigilNative.verifyKeyHolderChange(cosigned(state(), it, trustedNow))
            }?.getJSONObject("holders")
            if (holders != null) {
                change { it.with("holders", holders) }
                log("the keys that can release this device changed")
                continue
            }
            val release = checkCosigned("a release", answer.opt("release"), reported, refused) {
                VigilNative.verifyRelease(cosigned(state(), it, trustedNow))
            }
            if (release != null) {
                accept(release.getJSONObject("release"), answer.get("release"), trustedNow)
                return
            }
            break
        }
        if (refused != reported) change { it.with("refused_releases", JSONArray(refused)) }
    }

    /** Save a release that Rust accepted, with all that the final report needs. From here on, the end goes on. */
    private fun accept(release: JSONObject, envelope: Any, trustedNow: Long) {
        val proof = JSONObject()
            .put("envelope", envelope)
            .put("accepted_at", trustedNow)
            .put("release_id", release.getString("release_id"))
            // Made now, so that the server knows a repeat of the report.
            .put("event_id", "evt_" + UUID.randomUUID().toString().replace("-", ""))
        synchronized(stateLock) {
            change { it.with("release", proof) }
            released = true
        }
        log("enough key holders released this device")
    }

    /** Send the final report, and try again a few times, as the Linux daemon does. The end does not depend on it. */
    private fun reportEnd() {
        val beganAt = facts.monotonicSecs()
        for (attempt in 0 until FINAL_REPORT_ATTEMPTS) {
            if (attempt > 0) facts.pause(1L shl (attempt - 1))
            if (sendFinalReport() || facts.monotonicSecs() - beganAt >= MAX_RUN_SECS) return
        }
    }

    /**
     * End what is left, then send the final report if the server does not have it. Each step can be repeated, so this
     * goes on after a restart.
     *
     * Returns the seconds until the next call, or `null` once all is done.
     */
    private fun finishRelease(): Long? {
        if (!state().optBoolean("ended") && !end()) return SHORTEST_WAIT_SECS
        if (!sendFinalReport()) return DEFAULT_INTERVAL_SECS
        // The key and the state stay, and nothing more is sent: each report would alert the ally once more.
        if (state().optBoolean("end_not_counted")) return null
        // Also after a restart, in case the app was ended during this. What stays is only the proof that Vigil has
        // ended here, for the start screen.
        change { state -> KEPT_AFTER_THE_END.fold(JSONObject()) { kept, name -> kept.putOpt(name, state.opt(name)) } }
        phone.forget()
        return null
    }

    /** Open the apps, end the VPN and the locks, and give up Device Owner last. Returns whether all of that is done. */
    private fun end(): Boolean {
        try {
            // Without Device Owner none of these can be done, and all were done before it was given up.
            if (phone.isDeviceOwner()) {
                appBlocks.openAll()
                phone.giveUpDeviceOwner()
            }
            phone.endVpn()
            check(!phone.isDeviceOwner()) { "this app is still Device Owner" }
        } catch (problem: Exception) {
            log("Vigil has not ended yet: ${problem.javaClass.simpleName}: ${problem.message}")
            return false
        }
        change {
            // Without its policy, nothing blocks any more.
            val next = it.with("ended", true)
            next.remove("policy")
            next
        }
        VigilRuntimeState.stopEnforcing()
        log("Vigil has ended on this device")
        return true
    }

    /**
     * Send what still waits, and last that the device was released. Returns whether the server answered that, now or
     * before.
     *
     * It takes nothing more after a release that it counts, so it says "unenrolled" if only its answer was lost. It
     * says so too if it does not count the release. An earlier server does not, and its answer means that it does.
     */
    private fun sendFinalReport(): Boolean {
        if (state().optBoolean("end_reported") || state().optBoolean("end_not_counted")) return true
        var counted = true
        try {
            do {
                val batch = events.nextBatch()
                val isLast = batch.events.size < VigilEventQueue.MAX_BATCH
                val sent = batch.events.map(::eventJson) + if (isLast) listOf(finalEvent()) else emptyList()
                val body = JSONObject().put("events", JSONArray(sent)).toString().toByteArray()
                val reply = post(EVENTS_PATH, body)
                val hasReleased = reply.status == 403 && RELEASED_DEVICE_ANSWER in reply.body
                if (reply.status !in 200..299 && !hasReleased) {
                    throw VigilNotYet("the server answered with status ${reply.status}")
                }
                val answer = runCatching { JSONObject(reply.body) }.getOrNull()
                if (isLast && !hasReleased) counted = answer?.opt("release_counted") != false
                events.forget(batch)
            } while (!isLast && !hasReleased)
        } catch (problem: Exception) {
            log("the server does not know of the release yet: ${problem.javaClass.simpleName}: ${problem.message}")
            return false
        }
        change { it.with(if (counted) "end_reported" else "end_not_counted", true) }
        if (!counted) log("the server did not count the release; the ally has to be told")
        return true
    }

    /** The same as from the Linux daemon. */
    private fun finalEvent(): JSONObject {
        val release = state().getJSONObject("release")
        return JSONObject()
            .put("event_id", release.getString("event_id"))
            .put("ts", release.getLong("accepted_at"))
            .put("severity", "INFO")
            .put("kind", "CLEAN_UNENROLL")
            .put(
                "metadata",
                JSONObject().put("mechanism", "cosigned_release").put("release_id", release.getString("release_id")),
            )
    }

    /** What Rust says about an [entry] of the server, or `null` if there is none or it does not count. */
    private fun checkCosigned(
        what: String,
        entry: Any?,
        reported: Set<String>,
        refused: MutableSet<String>,
        check: (Any) -> JSONObject,
    ): JSONObject? {
        if (entry == null || entry == JSONObject.NULL) return null
        return try {
            VigilNative.dataOf(check(entry))
        } catch (refusal: VigilRefusal) {
            log("$what does not count: ${refusal.message}")
            if (refusal.code != "not_in_force") noteRefusal(what, refusal, reported, refused)
            null
        }
    }

    /** What Rust checks an [entry] of the server against: what the device pinned, as it is in [state]. */
    private fun cosigned(state: JSONObject, entry: Any, trustedNow: Long): String =
        JSONObject()
            .put("envelope", entry)
            .put("holders", state.getJSONObject("holders"))
            .put("device_id", state.getString("device_id"))
            .put("trusted_now", trustedNow)
            .toString()

    /** The answer of the server, or `null`. It is asked again after the next heartbeat. */
    private fun askForRelease(): JSONObject? {
        val reply = try {
            post(RELEASE_PATH, state().getJSONObject("holders").toString().toByteArray())
        } catch (failure: VigilNotYet) {
            log("could not ask for a release: ${failure.message}")
            return null
        }
        val answer = reply.takeIf { it.status == 200 }?.let { runCatching { JSONObject(it.body) }.getOrNull() }
        if (answer == null) {
            log(
                if (reply.status == 404 || reply.status == 405) {
                    "this server is too old to release the device; it has to be updated"
                } else {
                    "could not ask for a release"
                },
            )
        }
        return answer
    }

    /** Send a signed request and get the answer. Throws [VigilNotYet] if there is none. */
    private fun post(path: String, body: ByteArray): VigilReply.Answer {
        val headers = signedHeaders("POST", path, Base64.getEncoder().encodeToString(body), facts.wallUnixSecs())
        return answerOf(transport.send(state().getString("server_url"), path, headers, body))
    }

    /**
     * Send a request that this device signs, or GET when [body] is `null`. For any thread, also while [run] is under way.
     *
     * Returns `null` if this phone is not enrolled or was released.
     */
    fun sendSigned(path: String, body: ByteArray?): VigilReply? {
        if (isReleased() || saved == null) return null
        val bodyB64 = Base64.getEncoder().encodeToString(body ?: ByteArray(0))
        val headers = signedHeaders(if (body == null) "GET" else "POST", path, bodyB64, facts.wallUnixSecs())
        return transport.send(state().getString("server_url"), path, headers, body)
    }

    private fun answerOf(reply: VigilReply): VigilReply.Answer =
        when (reply) {
            is VigilReply.NotConnected -> throw VigilNotYet("no connection: ${reply.reason}")
            is VigilReply.NoAnswer -> throw VigilNotYet("no answer: ${reply.reason}")
            is VigilReply.Answer -> reply
        }

    /** Ask the server for the policy that it says is newer. Returns whether another one is in force now. */
    private fun fetchPolicy(trustedNow: Long): Boolean {
        val reply = transport.send(
            state().getString("server_url"),
            POLICY_PATH,
            signedHeaders("GET", POLICY_PATH, "", facts.wallUnixSecs()),
            null,
        )
        val envelope = (reply as? VigilReply.Answer)
            ?.takeIf { it.status == 200 }
            ?.let { runCatching { JSONObject(it.body) }.getOrNull() }
        if (envelope == null) {
            // The next heartbeat says again which policy is in force, and the server that it has a newer one.
            log("could not fetch the newer policy")
            return false
        }
        return takePolicy(envelope, trustedNow)
    }

    /** Fetch the list that is missing, for the policy that waits or else for the one in force. */
    private fun fetchMissingList() {
        val policy = waiting ?: VigilRuntimeState.policy()?.takeIf { VigilRuntimeState.lacksList() } ?: return
        val digest = policy.listToFetch ?: return
        // It can arrive while heartbeats go out. The next run puts it to use.
        if (lists.pathOf(digest) != null) return
        reportMissingList(policy, digest)
        val path = LIST_PATH + digest
        lists.fetch(
            digest,
            state().getString("server_url"),
            path,
            signedHeaders("GET", path, "", facts.wallUnixSecs()),
        )
    }

    /** Say that a list is missing after the second failure, because the first can be a bad moment, and then daily. */
    private fun reportMissingList(policy: VigilVerifiedPolicy, digest: String) {
        val failure = lists.failure(digest) ?: return
        val now = facts.monotonicSecs()
        val (version, reportedAt) = reportedList ?: (-1L to 0L)
        if (failure.attempts < 2 || (version == policy.version && now - reportedAt < DAY_SECS)) return
        reportedList = policy.version to now
        // As the Linux daemon does.
        report(
            "FIREWALL_RULE_TAMPER",
            "HIGH_TAMPER",
            "blocklist_missing: policy version ${policy.version} has no list (${failure.problem})",
        )
    }

    /** Put to use a list that arrived since the last call. */
    private fun takeArrivedList() {
        val next = waiting
        if (next != null) {
            if (next.listToFetch?.let(lists::pathOf) == null) return
            waiting = null
            // Checked again, because time has passed.
            takePolicy(next.envelope, trustedNow = VigilRuntimeState.snapshot()?.trustedNowUnixSecs)
        } else if (VigilRuntimeState.lacksList()) {
            VigilRuntimeState.policy()?.let(::enforce)
        }
    }

    private fun heartbeat(
        monotonicSecs: Long,
        wallUnixSecs: Long,
        policy: VigilVerifiedPolicy?,
        health: VigilMeasuredHealth,
        counters: VigilCounts,
        batch: VigilEventBatch,
    ): JSONObject =
        JSONObject()
            .put("device_id", state().getString("device_id"))
            .put("device_unix_ts", wallUnixSecs)
            .put("monotonic_uptime_sec", monotonicSecs)
            // The policy that is enforced now, not the one that was stored last.
            .put("active_policy_version", policy?.version ?: 0L)
            .put("active_policy_sha256", policy?.sha256Hex.orEmpty())
            .put("platform", PLATFORM)
            .put("os_version", facts.osVersion())
            .put("client_version", facts.clientVersion())
            .put("protection_tier", facts.protectionTier())
            .put("health_flags", health.toFlags(hasPolicy = policy != null))
            .put("counters_since_last", counters.toJson())
            .put("events", JSONArray(batch.events.map(::eventJson)))

    private fun eventJson(event: VigilQueuedEvent): JSONObject =
        JSONObject()
            .put("event_id", event.id)
            .put("ts", event.unixSecs)
            .put("severity", event.severity)
            .put("kind", event.kind)
            .put(
                "metadata",
                JSONObject((event.metadata ?: JSONObject()).toString())
                    .put("detail", event.detail)
                    .put("count", event.count),
            )

    private fun signedHeaders(
        method: String,
        path: String,
        bodyB64: String,
        wallUnixSecs: Long,
    ): Map<String, String> {
        val request = JSONObject()
            .put("method", method)
            .put("path", path)
            .put("timestamp", wallUnixSecs)
            .put("body_b64", bodyB64)
        val signature = sign(VigilNative.dataOf(VigilNative.prepareDeviceRequest(request.toString())))
        val headers = VigilNative.dataOf(
            VigilNative.finishDeviceRequest(
                request
                    .put("device_id", state().getString("device_id"))
                    .put("device_pk_b64", state().getString("device_pk_b64"))
                    .put("signature_b64", signature)
                    .toString(),
            ),
        ).getJSONObject("headers")
        return headers.keys().asSequence().associateWith { headers.getString(it) }
    }

    /**
     * The data of an answer that the pinned server signed. Everything else is a failed heartbeat.
     *
     * [usesReportedAt] is the trusted time at which the uses of grants in the heartbeat were read, if it has them.
     */
    private fun verifyAnswer(
        reply: VigilReply,
        sentBodyB64: String,
        askedAt: Long,
        policy: VigilVerifiedPolicy?,
        usesReportedAt: Long?,
    ): JSONObject {
        val answer = answerOf(reply)
        if (answer.status != 200) {
            throw VigilNotYet("the server answered with status ${answer.status}")
        }
        val body = try {
            JSONObject(answer.body)
        } catch (_: JSONException) {
            throw VigilNotYet("the answer cannot be read")
        }
        val useReport = usesReportedAt?.let {
            JSONObject().put(USE_REPORTS, state().getJSONObject(USE_REPORTS)).put("trusted_now", it)
        }
        return VigilRuntimeState.useClock { clock ->
            VigilNative.verifyHeartbeatAnswer(
                JSONObject()
                    .put("answer", body)
                    .put("device_id", state().getString("device_id"))
                    .put("server_pk_b64", state().getString("server_pk_b64"))
                    .put("clock", clock)
                    .put("asked_at_monotonic_secs", askedAt)
                    .put("answered_after_secs", facts.monotonicSecs() - askedAt)
                    .put("wall_unix_ts", facts.wallUnixSecs())
                    .put("active_policy_version", policy?.version ?: 0L)
                    .put("heartbeat_interval_sec", policy?.heartbeatIntervalSecs ?: DEFAULT_INTERVAL_SECS)
                    .put("grant_uses", state().getJSONObject("grant_uses"))
                    .put("request_body_b64", sentBodyB64)
                    .put("answer_record", state().optJSONObject("answer_record") ?: JSONObject())
                    .putOpt("use_report", useReport)
                    .toString(),
            )
        }
    }

    /** Have Rust say which number counts as used after a failure. */
    private fun settle(seq: Long, reply: VigilReply) {
        val settled = VigilNative.dataOf(
            VigilNative.settleFailedHeartbeat(
                JSONObject()
                    .put("seq", seq)
                    .put("connected", reply !is VigilReply.NotConnected)
                    .putOpt("status", (reply as? VigilReply.Answer)?.status)
                    .toString(),
            ),
        )
        change { it.with("last_seq", settled.getLong("last_seq")) }
    }

    /** Enforce the stored policy if none is enforced: after a restart, or when it was refused until now. */
    private fun enforceStoredPolicy() {
        if (VigilRuntimeState.policy() != null) return
        val stored = state().optJSONObject("policy") ?: return
        try {
            enforce(VigilRuntimeState.verify(pins(), stored.getJSONObject("envelope"), trustedNowUnixSecs = null))
            storedPolicyRefused = false
        } catch (refusal: VigilRefusal) {
            if (!storedPolicyRefused) reportRefusedPolicy(refusal)
            storedPolicyRefused = true
        }
    }

    /**
     * Have Rust check a policy from the server, then store and enforce it. Returns whether that happened.
     *
     * It waits instead if its list is not here and the policy in force has all it needs. Otherwise every new
     * list would block the whole web until it has arrived.
     */
    private fun takePolicy(envelope: JSONObject, trustedNow: Long?): Boolean {
        val policy = try {
            VigilRuntimeState.verify(pins(), envelope, trustedNow)
        } catch (refusal: VigilRefusal) {
            val text = envelope.toString()
            // A moderator may publish a policy before it begins.
            if (refusal.code == "not_in_force") {
                log(refusal.message)
            } else if (text != refusedPolicy) {
                refusedPolicy = text
                reportRefusedPolicy(refusal)
            }
            return false
        }
        val hasAll = policy.listToFetch == null || lists.pathOf(policy.listToFetch) != null
        if (!hasAll && VigilRuntimeState.policy() != null && !VigilRuntimeState.lacksList()) {
            waiting = policy
            return false
        }
        // Stored first. If that fails, the policy before it stays.
        val stored = JSONObject()
            .put("envelope", envelope)
            .put("version", policy.version)
            .put("sha256_hex", policy.sha256Hex)
        change { it.with("policy", stored) }
        waiting = null
        enforce(policy)
        lists.keepOnly(setOfNotNull(policy.listToFetch))
        return true
    }

    private fun enforce(policy: VigilVerifiedPolicy) {
        VigilRuntimeState.enforce(policy, policy.listToFetch?.let(lists::pathOf))
    }

    /** What a new policy is checked against. The server may not offer an older one than the one that waits. */
    private fun pins(): VigilPolicyPins {
        val stored = state().optJSONObject("policy")
        return VigilPolicyPins(
            moderatorPkB64 = state().getString("moderator_pk_b64"),
            userId = state().getString("user_id"),
            deviceId = state().getString("device_id"),
            lastVersion = waiting?.version ?: stored?.getLong("version") ?: 0L,
            lastSha256Hex = waiting?.sha256Hex ?: stored?.getString("sha256_hex"),
        )
    }

    private fun reportRefusedPolicy(refusal: VigilRefusal) {
        report("POLICY_ROLLBACK_ATTEMPT", "HIGH_TAMPER", "Refused a policy: ${refusal.message}")
    }

    /** Report what Rust found when it looked at the clock. */
    private fun reportClock(reading: JSONObject) {
        reading.stringOrNull("tamper_kind")?.let { kind ->
            report(kind, reading.stringOrNull("tamper_severity"), reading.opt("tamper_metadata").toString())
        }
    }

    /** Report what Rust found in the server's answer, besides its time. */
    private fun reportFindings(answered: JSONObject) {
        val findings = answered.getJSONArray("findings")
        for (place in 0 until findings.length()) reportClock(findings.getJSONObject(place))
    }

    private fun report(kind: String, severity: String?, detail: String) {
        log(detail)
        events.add(kind, severity ?: "HIGH_TAMPER", detail)
    }

    private fun sign(prepared: JSONObject): String =
        Base64.getEncoder().encodeToString(key.sign(decode(prepared.getString("message_b64"))))

    private fun decode(base64: String): ByteArray = Base64.getDecoder().decode(base64)

    /** What the VPN service counted and no answer confirmed. */
    private fun counters(): VigilCounts = VigilCounts.fromJson(state().getJSONObject("counters"))

    private fun state(): JSONObject = saved ?: throw IOException("no state")

    /** Save the state that [edit] makes of the present one, and go by it only then. */
    private fun change(edit: (JSONObject) -> JSONObject) {
        synchronized(stateLock) {
            val next = edit(state())
            store.save(next)
            hold(next)
        }
    }

    /** Go by [state], which is on disk. */
    private fun hold(state: JSONObject) {
        saved = state
        VigilRuntimeState.useGrantUses(state.optJSONObject("grant_uses"))
        VigilRuntimeState.useOfflineOpening(offlineCodes.opening())
    }

    private fun JSONObject.with(name: String, value: Any): JSONObject = JSONObject(toString()).put(name, value)

    private fun JSONObject.withTimesOf(reading: JSONObject): JSONObject =
        with("high_water_unix_ts", reading.getLong("high_water_unix_ts"))
            .put("confirmed_unix_ts", reading.getLong("confirmed_unix_ts"))

    /** Nothing is wrong on this device. It has to try again. */
    private class VigilNotYet(override val message: String) : Exception(message)

    companion object {
        private const val PLATFORM = "android"
        private const val LAST_CONTACT = "last_contact_unix_ts"

        /** The grants for one use that the server still hears about. States from before that do not have it, nor after it could not be read. */
        private const val USE_REPORTS = "use_reports"

        /** The last report about the denied categories, as Rust made it. */
        private const val CATEGORIES_REPORTED = "categories_reported"
        private const val POLICY_PATH = "/api/v1/policy/latest"
        private const val GRANTS_PATH = "/api/v1/grants/active"
        private const val RELEASE_PATH = "/api/v1/release/sync"
        private const val EVENTS_PATH = "/api/v1/events"

        /** No secret and nothing about the user. The first two are the times that every state has. */
        private val KEPT_AFTER_THE_END = listOf(
            "high_water_unix_ts", "confirmed_unix_ts", "device_id", "holders", "release", "ended", "end_reported",
        )

        /** The server's answer to a report from a device whose release it knows, as the Linux daemon reads it. */
        private const val RELEASED_DEVICE_ANSWER = "device is unenrolled"

        /** As on Linux. The waits between them are 1, 2 and 4 seconds. */
        private const val FINAL_REPORT_ATTEMPTS = 4

        /** Most changes of the key holders taken over in one go, as on Linux. The rest follow with the next heartbeat. */
        private const val MAX_HOLDER_CHANGES = 4
        private const val LIST_PATH = "/api/v1/device/category-lists/"
        private const val DAY_SECS = 86_400L

        /** The interval of a policy that sets none, as in `vigil-core`. Used while there is no policy. */
        internal const val DEFAULT_INTERVAL_SECS = 900L

        /** Longest wait after a failure, as on Linux. */
        internal const val LONGEST_RETRY_SECS = 300L

        /** Android starts an app no more often than this from an alarm. */
        internal const val SHORTEST_WAIT_SECS = 60L

        /** Android may end an app whose broadcast takes a minute, and one more request can take half of that. */
        private const val MAX_RUN_SECS = 15L

        /**
         * Have Rust check the keys to pin and build the enrollment. Nothing is sent, so [VigilProvisioning] asks this
         * before it stores anything.
         */
        fun prepareEnrollment(extras: VigilProvisioningExtras, devicePk: String, facts: VigilDeviceFacts): JSONObject =
            VigilNative.dataOf(
                VigilNative.prepareEnrollment(
                    JSONObject()
                        .put("enrollment_token", extras.enrollmentToken)
                        .put("device_name", facts.deviceName())
                        .put("platform", PLATFORM)
                        .put("device_pk_b64", devicePk)
                        .put("protection_tier", facts.protectionTier())
                        .put("moderator_pk_b64", extras.moderatorPkB64)
                        .put("release_holder_pks_b64", JSONArray(extras.holderKeys))
                        .put("release_threshold", extras.threshold)
                        .toString(),
                ),
            )
    }
}
