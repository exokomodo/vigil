// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The policy that this app enforces, trusted time, and what the VPN service counted.

package com.exokomodo.vigil

import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject

/** What Rust checks a policy against. All of it was pinned or stored when the device enrolled. */
internal class VigilPolicyPins(
    val moderatorPkB64: String,
    val userId: String,
    val deviceId: String,
    val lastVersion: Long,
    val lastSha256Hex: String?,
)

/** A policy that Rust has verified. Only [VigilRuntimeState.verify] makes one. */
internal class VigilVerifiedPolicy(
    val envelope: JSONObject,
    val policyJson: String,
    val version: Long,
    val sha256Hex: String,
    /** The wait between heartbeats that the policy sets. */
    val heartbeatIntervalSecs: Long,
    /** Digest of the list without which the policy cannot be enforced as it is meant, or `null` if it needs none. */
    val listToFetch: String?,
)

/** A grant that Rust has verified. Only [VigilRuntimeState.verifyGrant] makes one. */
internal class VigilVerifiedGrant(
    /** As the server sent it, because Rust checks it again when its use begins. */
    val envelope: Any,
    val grant: JSONObject,
) {
    val id: String get() = grant.getString("grant_id")
}

/**
 * Holds the policy that the VPN service enforces, the grants, and trusted time.
 *
 * A policy has to come from [verify] and a grant from [verifyGrant], which have Rust check the signature against
 * the pinned moderator key.
 */
internal object VigilRuntimeState {
    /** What one decision goes by. */
    class Snapshot(
        val policyJson: String,
        /** The file with the list that the policy names, or `null` if it names none or the file is not here. */
        val listPath: String?,
        val grantsJson: String,
        /** The uses of single-use grants that are saved, or `null` when there is no grant. */
        val grantUsesJson: String?,
        /** What an offline code opened, with the time since the phone started, or `null` if nothing runs. It is no grant. */
        val offlineOpeningJson: String?,
        val trustedNowUnixSecs: Long,
        val clockTampered: Boolean,
        /** Whether the server has said what time it is since the app started. */
        val clockConfirmed: Boolean,
    )

    private class Enforced(val policy: VigilVerifiedPolicy, val listPath: String?)

    private var enforced: Enforced? = null

    /** In memory only. After a restart, the first heartbeat fetches them again. */
    private var grants: List<VigilVerifiedGrant> = emptyList()

    /** As on disk. `null` when they are not known, and then no grant applies. */
    private var grantUses: JSONObject? = null

    /** As [VigilOfflineCodes.opening] gave it. Rust looks at it again for each decision, and says when it is over. */
    private var offlineOpening: JSONObject? = null

    /** Called after each change of the policy, the grants, their uses or what an offline code opened, so that open connections follow it. */
    @Volatile
    var onChange: () -> Unit = {}

    /** The clock as Rust returned it last. It is never stored: after a restart, `resume_clock` makes a new one. */
    private var clock: JSONObject? = null

    /** Seconds since boot, sleep included. Only a test replaces it, and the next one. */
    internal var monotonicSecs: () -> Long = { SystemClock.elapsedRealtime() / 1_000L }
    internal var wallUnixSecs: () -> Long = { System.currentTimeMillis() / 1_000L }

    /**
     * Have Rust look at the clock or set it, and keep the clock that it returns.
     *
     * [call] gets the present clock, or `null` before the first one. All changes go through here, one after
     * the other, so none is lost.
     */
    @Synchronized
    fun useClock(call: (JSONObject?) -> JSONObject): JSONObject {
        val reading = VigilNative.dataOf(call(clock))
        clock = reading.getJSONObject("clock")
        return reading
    }

    /**
     * Have Rust verify a moderator-signed policy envelope. Nothing is enforced yet. Throws [VigilRefusal].
     *
     * [trustedNowUnixSecs] is `null` for the stored policy: one whose validity ended stays in force until the
     * next one, as it does without a restart.
     */
    fun verify(pins: VigilPolicyPins, envelope: JSONObject, trustedNowUnixSecs: Long?): VigilVerifiedPolicy {
        val request = JSONObject()
            .put("envelope", envelope)
            .put("moderator_pk_b64", pins.moderatorPkB64)
            .put("user_id", pins.userId)
            .put("device_id", pins.deviceId)
            .put("last_applied_version", pins.lastVersion)
            .putOpt("last_applied_sha256", pins.lastSha256Hex)
            .putOpt("trusted_now", trustedNowUnixSecs)
        val data = VigilNative.dataOf(VigilNative.verifyPolicy(request.toString()))
        val policy = data.optJSONObject("policy")
        val sha256Hex = data.stringOrNull("payload_sha256_hex").orEmpty()
        val interval = policy?.optJSONObject("enforcement")?.optLong("heartbeat_interval_sec", -1L) ?: -1L
        if (policy == null || !policy.has("policy_version") || sha256Hex.isEmpty() || interval < 0) {
            throw VigilRefusal("the answer from vigil-ffi was incomplete")
        }
        return VigilVerifiedPolicy(
            envelope = envelope,
            policyJson = policy.toString(),
            version = policy.getLong("policy_version"),
            sha256Hex = sha256Hex,
            heartbeatIntervalSecs = interval,
            listToFetch = data.stringOrNull("list_to_fetch"),
        )
    }

    /**
     * Have Rust verify a grant that the server sent, against the [uses] that are saved. Nothing applies yet.
     *
     * Throws [VigilRefusal], also for a grant that is over or used up.
     */
    fun verifyGrant(
        envelope: Any,
        moderatorPkB64: String,
        deviceId: String,
        uses: JSONObject,
        trustedNowUnixSecs: Long,
    ): VigilVerifiedGrant {
        val request = JSONObject()
            .put("envelope", envelope)
            .put("moderator_pk_b64", moderatorPkB64)
            .put("device_id", deviceId)
            .put("grant_uses", uses)
            .put("trusted_now", trustedNowUnixSecs)
        val data = VigilNative.dataOf(VigilNative.verifyGrant(request.toString()))
        return VigilVerifiedGrant(envelope, data.getJSONObject("grant"))
    }

    /** Let [verified] apply from now on, instead of the grants before. */
    @Synchronized
    fun useGrants(verified: List<VigilVerifiedGrant>) {
        grants = verified
        onChange()
    }

    /** Take over the uses that are on disk now. */
    @Synchronized
    fun useGrantUses(saved: JSONObject?) {
        grantUses = saved
        onChange()
    }

    /** Go by what an offline code opened. `null` if nothing runs. No change of the grants touches it. */
    @Synchronized
    fun useOfflineOpening(opening: JSONObject?) {
        if (opening == null && offlineOpening == null) return
        offlineOpening = opening
        onChange()
    }

    /** What an offline code opened, with the time as it is now. */
    private fun offlineOpeningNow(): JSONObject? {
        val given = offlineOpening ?: return null
        // The app does not outlive a restart of the phone, so only the seconds go on.
        val boot = given.getJSONObject("since_boot").getString("boot")
        return JSONObject()
            .put("opening", given.getJSONObject("opening"))
            .put("since_boot", JSONObject().put("boot", boot).put("secs", monotonicSecs()))
    }

    /** The grants that the device has now, also those that are used up since. */
    @Synchronized
    fun grants(): List<VigilVerifiedGrant> = grants

    @Synchronized
    fun grant(id: String): VigilVerifiedGrant? = grants.firstOrNull { it.id == id }

    /**
     * Enforce [policy] from now on. The caller has stored it, or an older one could be applied after a restart.
     *
     * [listPath] is the file with the list that the policy names. Without it, Rust blocks what the policy does
     * not decide by other rules and flags it.
     */
    @Synchronized
    fun enforce(policy: VigilVerifiedPolicy, listPath: String?) {
        enforced = Enforced(policy, listPath)
        onChange()
    }

    /** The policy in force, or `null` when there is none. */
    @Synchronized
    fun policy(): VigilVerifiedPolicy? = enforced?.policy

    /** Whether the policy in force lacks the list that it names. */
    @Synchronized
    fun lacksList(): Boolean = enforced?.let { it.policy.listToFetch != null && it.listPath == null } == true

    /**
     * The verified policy, the grants and the time, for one decision. `null` when there is no policy, which means "block".
     *
     * Rust looks at both clocks each time, so a wall clock that was changed counts at once. Throws when it
     * cannot say what time it is, which means "block" too.
     */
    @Synchronized
    fun snapshot(): Snapshot? {
        val now = enforced ?: return null
        // What it finds is remembered in the clock, and the next heartbeat reports it.
        val reading = useClock { clock ->
            VigilNative.peekClock(
                JSONObject()
                    .put("clock", clock)
                    .put("monotonic_secs", monotonicSecs())
                    .put("wall_unix_ts", wallUnixSecs())
                    .toString(),
            )
        }
        val uses = grantUses?.takeIf { grants.isNotEmpty() }
        return Snapshot(
            policyJson = now.policy.policyJson,
            listPath = now.listPath,
            grantsJson = if (uses == null) "[]" else JSONArray(grants.map { it.grant }).toString(),
            grantUsesJson = uses?.toString(),
            offlineOpeningJson = offlineOpeningNow()?.toString(),
            trustedNowUnixSecs = reading.getLong("trusted_now"),
            clockTampered = reading.getBoolean("clock_tampered"),
            clockConfirmed = reading.getBoolean("clock_confirmed"),
        )
    }

    /** Go by no policy, no grant and no offline code any more, because the device is released and its filter has ended. */
    @Synchronized
    fun stopEnforcing() {
        enforced = null
        grants = emptyList()
        grantUses = null
        offlineOpening = null
    }

    /** Only for tests: as after a restart of the app. */
    @Synchronized
    internal fun clear() {
        stopEnforcing()
        clock = null
    }
}

/** What the VPN service counted since the last heartbeat, by the names of `TelemetryCounters`. */
internal class VigilCounts(private val counts: Map<String, Long> = emptyMap()) {
    operator fun plus(other: VigilCounts): VigilCounts =
        VigilCounts(NAMES.associateWith { (counts[it] ?: 0L) + (other.counts[it] ?: 0L) })

    operator fun minus(other: VigilCounts): VigilCounts =
        VigilCounts(NAMES.associateWith { (counts[it] ?: 0L) - (other.counts[it] ?: 0L) })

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
