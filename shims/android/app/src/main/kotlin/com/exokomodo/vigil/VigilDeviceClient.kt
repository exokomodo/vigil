// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Enrollment and heartbeats. Rust builds and checks every message and says what to store. This file
// asks Android for the facts, has the device key sign, sends, and stores.
//
// Nothing here uses an Android class directly, so the tests run all of it against the real Rust
// library with a stand-in for the server.

package com.exokomodo.vigil

import java.io.IOException
import java.util.Base64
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
    fun post(serverUrl: String, path: String, headers: Map<String, String>, body: ByteArray): VigilReply
}

/** The device's Ed25519 key. The private half never leaves the key store. */
internal interface VigilDeviceKey {
    /** Unpadded base64url of the public key, which is made if there is none yet. Only for enrollment. */
    fun createIfMissing(): String

    /** The 64 bytes of the signature. Throws when the key is gone. */
    fun sign(message: ByteArray): ByteArray
}

/** The facts that only Android knows. */
internal interface VigilDeviceFacts {
    /** Seconds since boot, sleep included. */
    fun monotonicSecs(): Long
    fun wallUnixSecs(): Long
    fun deviceName(): String
    fun osVersion(): String
    fun clientVersion(): String
    fun protectionTier(): String
    fun health(): VigilMeasuredHealth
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
    /** Whether this app is Device Owner and each of its locks is in place. */
    val deviceOwnerLocks: Boolean?,
) {
    fun toFlags(hasPolicy: Boolean): JSONObject {
        val filters = when {
            tunnelRunning == false || lockedDown == false || !hasPolicy -> false
            tunnelRunning == null || lockedDown == null -> null
            else -> true
        }
        // Whether a DNS query gets an answer is not measured. Without a filter it certainly gets none from it.
        val dns = if (tunnelRunning == false || !hasPolicy) false else null
        return JSONObject()
            .putOpt("network_filter_active", filters)
            .putOpt("dns_proxy_active", dns)
            .putOpt("device_owner_or_mdm_active", deviceOwnerLocks)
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
    private val log: (String) -> Unit,
) {
    /**
     * Held while the stored state is read or first written, and its policy applied. Never during a request,
     * because [enforceStored] waits for it. [run] holds the lock of this object as well, for all it does.
     */
    private val startLock = Any()

    /**
     * What is on disk, or `null` until it was read or the device enrolled. It is set for the first time under
     * [startLock], and after that only [run] changes it.
     */
    @Volatile
    private var saved: JSONObject? = null

    /** The clock as Rust returned it last. It is never stored: after a restart, `resume_clock` makes a new one. */
    private var clock = JSONObject()

    /** Failures since the last good answer. */
    private var failures = 0

    /** The last one of [reportProblem]. */
    private var reportedProblem: String? = null

    /** Whether it was reported that the stored policy is refused. */
    private var storedPolicyRefused = false

    /**
     * Enroll if that has not happened yet, then send a heartbeat.
     *
     * Returns the seconds until the next call, or `null` when there is nothing to do because the app
     * was never provisioned.
     */
    @Synchronized
    fun run(): Long? =
        try {
            if (saved == null && !start()) null else sendHeartbeats()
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
        return (SHORTEST_WAIT_SECS shl (failures - 1).coerceAtMost(3)).coerceAtMost(LONGEST_RETRY_SECS)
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
        synchronized(startLock) {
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
        val reading = VigilNative.dataOf(
            VigilNative.resumeClock(
                JSONObject()
                    .put("high_water_unix_ts", state.getLong("high_water_unix_ts"))
                    .put("confirmed_unix_ts", state.getLong("confirmed_unix_ts"))
                    .put("monotonic_secs", facts.monotonicSecs())
                    .put("wall_unix_ts", facts.wallUnixSecs())
                    .toString(),
            ),
        )
        saved = state
        takeOver(reading)
        enforceStoredPolicy(reading)
    }

    private fun enroll(extras: VigilProvisioningExtras) {
        val devicePk = key.createIfMissing()
        val prepared = VigilNative.dataOf(
            VigilNative.prepareEnrollment(
                JSONObject()
                    .put("enrollment_token", extras.enrollmentToken)
                    .put("device_name", facts.deviceName())
                    .put("platform", PLATFORM)
                    .put("device_pk_b64", devicePk)
                    .put("protection_tier", facts.protectionTier())
                    .put("moderator_pk_b64", extras.moderatorPkB64)
                    // The QR code names no other holder. Rust accepts no threshold below 2, so nobody can release
                    // the device until the holders were changed.
                    .put("release_holder_pks_b64", JSONArray(listOf(extras.moderatorPkB64)))
                    .put("release_threshold", 2)
                    .toString(),
            ),
        )
        val askedAt = facts.monotonicSecs()
        val reply = transport.post(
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
        val enrolled = VigilNative.dataOf(
            VigilNative.verifyEnrollment(
                JSONObject()
                    .put("answer", JSONObject(answer.body))
                    .put("moderator_pk_b64", extras.moderatorPkB64)
                    .put("asked_at_monotonic_secs", askedAt)
                    .put("answered_after_secs", facts.monotonicSecs() - askedAt)
                    .put("wall_unix_ts", facts.wallUnixSecs())
                    .toString(),
            ),
        )
        val state = JSONObject()
            .put("server_url", extras.serverUrl)
            .put("moderator_pk_b64", extras.moderatorPkB64)
            .put("holders", prepared.getJSONObject("holders"))
            .put("device_pk_b64", devicePk)
            .put("last_seq", 0L)
            .put("grant_uses", JSONObject())
            .put("counters", VigilCounts().toJson())
        for (name in listOf("device_id", "user_id", "server_pk_b64", "offline_secret_b64", "device_short_id_hex")) {
            state.put(name, enrolled.getString(name))
        }
        synchronized(startLock) {
            // The token is used up by now, so this comes before anything else.
            save(state.withTimesOf(enrolled))
            takeOver(enrolled)
            enrolled.optJSONObject("initial_policy")?.let { envelope ->
                applyPolicy(envelope, enrolled)?.let(::reportRefusedPolicy)
            }
        }
    }

    /** Send heartbeats until nothing waits any more, but not for longer than a broadcast may run. */
    private fun sendHeartbeats(): Long {
        val beganAt = facts.monotonicSecs()
        while (true) {
            val wait = sendHeartbeat()
            if (wait != null) return wait
            if (facts.monotonicSecs() - beganAt >= MAX_RUN_SECS) return SHORTEST_WAIT_SECS
        }
    }

    /** Returns the seconds until the next heartbeat, or `null` when another one should follow at once. */
    private fun sendHeartbeat(): Long? {
        val askedAt = facts.monotonicSecs()
        val wallUnixSecs = facts.wallUnixSecs()
        val reading = VigilNative.dataOf(
            VigilNative.checkClock(
                JSONObject()
                    .put("clock", clock)
                    .put("monotonic_secs", askedAt)
                    .put("wall_unix_ts", wallUnixSecs)
                    .toString(),
            ),
        )
        takeOver(reading)
        enforceStoredPolicy(reading)

        val policy = VigilRuntimeState.snapshot()
        val batch = events.nextBatch()
        // On disk before the heartbeat goes out, so that a failure loses nothing that was counted.
        VigilLiveCounters.handOver { counted ->
            val counters = VigilCounts.fromJson(state().getJSONObject("counters")) + counted
            save(state().with("counters", counters.toJson()).withTimesOf(reading))
        }
        val prepared = VigilNative.dataOf(
            VigilNative.prepareHeartbeat(
                JSONObject()
                    .put("last_seq", state().getLong("last_seq"))
                    .put("clock", clock)
                    .put("heartbeat", heartbeat(askedAt, wallUnixSecs, policy, batch))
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
        val headers = signedHeaders(path, bodyB64, wallUnixSecs)

        // Saved before it is used. If that fails, nothing is sent, because the number could be used twice.
        val seq = prepared.getLong("seq")
        save(state().with("last_seq", seq))
        val reply = transport.post(state().getString("server_url"), path, headers, decode(bodyB64))
        val answered = try {
            verifyAnswer(reply, askedAt, policy)
        } catch (failure: Exception) {
            settle(seq, reply)
            throw failure
        }

        val acknowledged = answered.getBoolean("acknowledged")
        var next = state().withTimesOf(answered).with("grant_uses", answered.getJSONObject("grant_uses"))
        if (acknowledged) next = next.with("counters", VigilCounts().toJson())
        save(next)
        if (acknowledged) {
            events.forget(batch)
            reportedProblem = null
            failures = 0
        }
        takeOver(answered)

        val clockWasSettled = !reading.getBoolean("clock_verified") && answered.getBoolean("clock_verified")
        if (acknowledged && (clockWasSettled || !events.isEmpty())) return null
        return answered.getLong("next_heartbeat_sec").coerceAtLeast(SHORTEST_WAIT_SECS)
    }

    private fun heartbeat(
        monotonicSecs: Long,
        wallUnixSecs: Long,
        policy: VigilRuntimeState.Snapshot?,
        batch: List<VigilQueuedEvent>,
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
            .put("health_flags", facts.health().toFlags(hasPolicy = policy != null))
            .put("counters_since_last", state().getJSONObject("counters"))
            .put("events", JSONArray(batch.map(::eventJson)))

    private fun eventJson(event: VigilQueuedEvent): JSONObject =
        JSONObject()
            .put("event_id", event.id)
            .put("ts", event.unixSecs)
            .put("severity", event.severity)
            .put("kind", event.kind)
            .put("metadata", JSONObject().put("detail", event.detail).put("count", event.count))

    private fun signedHeaders(path: String, bodyB64: String, wallUnixSecs: Long): Map<String, String> {
        val request = JSONObject()
            .put("method", "POST")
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

    /** The data of an answer that the pinned server signed. Everything else is a failed heartbeat. */
    private fun verifyAnswer(
        reply: VigilReply,
        askedAt: Long,
        policy: VigilRuntimeState.Snapshot?,
    ): JSONObject {
        val answer = when (reply) {
            is VigilReply.NotConnected -> throw VigilNotYet("no connection: ${reply.reason}")
            is VigilReply.NoAnswer -> throw VigilNotYet("no answer: ${reply.reason}")
            is VigilReply.Answer -> reply
        }
        if (answer.status != 200) {
            throw VigilNotYet("the server answered with status ${answer.status}")
        }
        val body = try {
            JSONObject(answer.body)
        } catch (_: JSONException) {
            throw VigilNotYet("the answer cannot be read")
        }
        return VigilNative.dataOf(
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
                    .toString(),
            ),
        )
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
        save(state().with("last_seq", settled.getLong("last_seq")))
    }

    /** Apply the stored policy if none is enforced: after a restart, or when it was refused until now. */
    private fun enforceStoredPolicy(reading: JSONObject) {
        if (VigilRuntimeState.snapshot() != null) return
        val stored = state().optJSONObject("policy") ?: return
        val refusal = applyPolicy(stored.getJSONObject("envelope"), reading)
        if (refusal != null && !storedPolicyRefused) reportRefusedPolicy(refusal)
        storedPolicyRefused = refusal != null
    }

    private fun reportRefusedPolicy(refusal: String) {
        report("POLICY_ROLLBACK_ATTEMPT", "HIGH_TAMPER", "Refused a policy: $refusal")
    }

    /** Returns why Rust refused the policy, or `null` when it is stored and enforced. */
    private fun applyPolicy(envelope: JSONObject, reading: JSONObject): String? {
        val state = state()
        val stored = state.optJSONObject("policy")
        return VigilRuntimeState.applySignedPolicy(
            pins = VigilPolicyPins(
                moderatorPkB64 = state.getString("moderator_pk_b64"),
                userId = state.getString("user_id"),
                deviceId = state.getString("device_id"),
                lastVersion = stored?.getLong("version") ?: 0L,
                lastSha256Hex = stored?.getString("sha256_hex"),
            ),
            envelope = envelope,
            // Nothing fetches the list yet. If the policy needs one, Rust blocks and flags it.
            listsBlkB64 = null,
            trustedNowUnixSecs = reading.getLong("trusted_now"),
            clockTampered = reading.getBoolean("clock_tampered"),
        ) { version, sha256Hex ->
            val policy = JSONObject()
                .put("envelope", envelope)
                .put("version", version)
                .put("sha256_hex", sha256Hex)
            save(state.with("policy", policy))
        }
    }

    /** Go on with the clock that Rust returned, and report what it found. */
    private fun takeOver(reading: JSONObject) {
        clock = reading.getJSONObject("clock")
        VigilRuntimeState.setTrustedTime(reading.getLong("trusted_now"), reading.getBoolean("clock_tampered"))
        reading.stringOrNull("tamper_kind")?.let { kind ->
            report(kind, reading.stringOrNull("tamper_severity"), reading.opt("tamper_metadata").toString())
        }
    }

    private fun report(kind: String, severity: String?, detail: String) {
        log(detail)
        events.add(kind, severity ?: "HIGH_TAMPER", detail)
    }

    private fun sign(prepared: JSONObject): String =
        Base64.getEncoder().encodeToString(key.sign(decode(prepared.getString("message_b64"))))

    private fun decode(base64: String): ByteArray = Base64.getDecoder().decode(base64)

    private fun state(): JSONObject = saved ?: throw IOException("no state")

    private fun save(state: JSONObject) {
        store.save(state)
        saved = state
    }

    private fun JSONObject.with(name: String, value: Any): JSONObject = JSONObject(toString()).put(name, value)

    private fun JSONObject.withTimesOf(reading: JSONObject): JSONObject =
        with("high_water_unix_ts", reading.getLong("high_water_unix_ts"))
            .put("confirmed_unix_ts", reading.getLong("confirmed_unix_ts"))

    /** Nothing is wrong on this device. It has to try again. */
    private class VigilNotYet(override val message: String) : Exception(message)

    companion object {
        private const val PLATFORM = "android"

        /** The interval of a policy that sets none, as in `vigil-core`. Used while there is no policy. */
        internal const val DEFAULT_INTERVAL_SECS = 900L

        /** Longest wait after a failure, as on Linux. */
        internal const val LONGEST_RETRY_SECS = 300L

        /** Android starts an app no more often than this from an alarm. */
        internal const val SHORTEST_WAIT_SECS = 60L

        /** Android may end an app whose broadcast takes a minute, and one more request can take half of that. */
        private const val MAX_RUN_SECS = 15L
    }
}
