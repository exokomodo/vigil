// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The policy that this app enforces, and what the VPN service counted under it.

package com.exokomodo.vigil

import android.os.SystemClock
import org.json.JSONObject

/** What Rust checks a policy against. All of it was pinned or stored when the device enrolled. */
internal class VigilPolicyPins(
    val moderatorPkB64: String,
    val userId: String,
    val deviceId: String,
    val lastVersion: Long,
    val lastSha256Hex: String?,
)

/**
 * Holds the policy that the VPN service enforces.
 *
 * The only way in is [applySignedPolicy], which has Rust verify the signature against the pinned
 * moderator key. There is no way to supply grants yet.
 */
internal object VigilRuntimeState {
    data class Snapshot(
        val policyJson: String,
        val listsBlkB64: String?,
        val trustedNowUnixSecs: Long,
        val clockTampered: Boolean,
        val version: Long,
        val sha256Hex: String,
        /** The wait between heartbeats that the policy sets. */
        val heartbeatIntervalSecs: Long,
    )

    private class Applied(val snapshot: Snapshot, val elapsedRealtimeMs: Long)

    private var current: Applied? = null

    /** Time since boot, sleep included. Only a test replaces it. */
    internal var elapsedRealtimeMs: () -> Long = SystemClock::elapsedRealtime

    /**
     * Verify a moderator-signed policy envelope and enforce it from now on.
     *
     * Returns why it was refused, or `null` when it is enforced. After a refusal the previous policy
     * stays. The caller reports the refusal.
     *
     * [store] saves the version and digest, without which an older policy could be applied after a
     * restart. If it throws, the policy is not enforced.
     *
     * [listsBlkB64] is the blocklist that belongs to the policy. When the policy names one and this
     * is `null`, Rust blocks what the policy does not decide by other rules and flags it.
     */
    @Synchronized
    fun applySignedPolicy(
        pins: VigilPolicyPins,
        envelope: JSONObject,
        listsBlkB64: String?,
        trustedNowUnixSecs: Long,
        clockTampered: Boolean,
        store: (version: Long, sha256Hex: String) -> Unit,
    ): String? {
        // Read first, so that the time spent below counts.
        val appliedAt = elapsedRealtimeMs()
        val request = JSONObject()
            .put("envelope", envelope)
            .put("moderator_pk_b64", pins.moderatorPkB64)
            .put("user_id", pins.userId)
            .put("device_id", pins.deviceId)
            .put("last_applied_version", pins.lastVersion)
            .put("last_applied_sha256", pins.lastSha256Hex)
            .put("trusted_now", trustedNowUnixSecs)
        val data = try {
            VigilNative.dataOf(VigilNative.verifyPolicy(request.toString()))
        } catch (refusal: VigilRefusal) {
            return refusal.message
        }
        val policy = data.optJSONObject("policy")
        val sha256Hex = data.stringOrNull("payload_sha256_hex").orEmpty()
        val interval = policy?.optJSONObject("enforcement")?.optLong("heartbeat_interval_sec", -1L) ?: -1L
        if (policy == null || !policy.has("policy_version") || sha256Hex.isEmpty() || interval < 0) {
            return "the answer from vigil-ffi was incomplete"
        }
        val version = policy.optLong("policy_version")
        store(version, sha256Hex)
        val snapshot = Snapshot(
            policyJson = policy.toString(),
            listsBlkB64 = listsBlkB64,
            trustedNowUnixSecs = trustedNowUnixSecs,
            clockTampered = clockTampered,
            version = version,
            sha256Hex = sha256Hex,
            heartbeatIntervalSecs = interval,
        )
        current = Applied(snapshot, appliedAt)
        return null
    }

    /** Take over what Rust said about the time just now. */
    @Synchronized
    fun setTrustedTime(trustedNowUnixSecs: Long, clockTampered: Boolean) {
        val applied = current ?: return
        val snapshot = applied.snapshot.copy(
            trustedNowUnixSecs = trustedNowUnixSecs,
            clockTampered = clockTampered,
        )
        current = Applied(snapshot, elapsedRealtimeMs())
    }

    /**
     * The verified policy, or `null` when there is none. `null` means "block".
     *
     * Trusted time is what Rust last said, at the start or at a heartbeat, plus the time since boot
     * that has passed since then. The wall clock has no part in it, so a wall clock that was changed
     * is noticed at the next heartbeat.
     */
    @Synchronized
    fun snapshot(): Snapshot? {
        val applied = current ?: return null
        val elapsedSecs = (elapsedRealtimeMs() - applied.elapsedRealtimeMs) / 1000L
        return applied.snapshot.copy(
            trustedNowUnixSecs = applied.snapshot.trustedNowUnixSecs + elapsedSecs,
        )
    }

    /** Only for tests: as after a restart of the app. */
    @Synchronized
    internal fun clear() {
        current = null
    }
}

/** What the VPN service counted since the last heartbeat, by the names of `TelemetryCounters`. */
internal class VigilCounts(private val counts: Map<String, Long> = emptyMap()) {
    operator fun plus(other: VigilCounts): VigilCounts =
        VigilCounts(NAMES.associateWith { (counts[it] ?: 0L) + (other.counts[it] ?: 0L) })

    fun toJson(): JSONObject =
        NAMES.fold(JSONObject()) { json, name -> json.put(name, counts[name] ?: 0L) }

    companion object {
        const val DNS_QUERIES = "dns_queries_total"
        const val DNS_BLOCKED = "dns_blocked"
        const val SNI_BLOCKED = "sni_blocked"
        const val BYPASS_BLOCKED = "bypass_attempts_blocked"
        private val NAMES = listOf(DNS_QUERIES, DNS_BLOCKED, SNI_BLOCKED, BYPASS_BLOCKED)

        /** Throws when a counter is missing, because that is not the same as 0. */
        fun fromJson(json: JSONObject): VigilCounts = VigilCounts(NAMES.associateWith { json.getLong(it) })
    }
}

/**
 * Counters of the VPN service. They are in memory, so what was counted since the last heartbeat is
 * lost if Android ends the app.
 */
internal object VigilLiveCounters {
    private val counts = HashMap<String, Long>()

    @Synchronized
    fun count(name: String) {
        counts.merge(name, 1L, Long::plus)
    }

    /** Hand over what was counted to [store], and begin again at 0 only if it did not throw. */
    @Synchronized
    fun handOver(store: (VigilCounts) -> Unit) {
        store(VigilCounts(counts.toMap()))
        counts.clear()
    }
}
