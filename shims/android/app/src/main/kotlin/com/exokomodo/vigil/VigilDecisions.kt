// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What the VPN service asks Rust about a packet. Nothing here uses an Android class, so the tests run it.

package com.exokomodo.vigil

import org.json.JSONObject

/** The calls whose errors make the VPN service drop traffic. */
internal enum class VigilFfiOperation(val label: String) {
    DNS_QUERY("a DNS query"),
    DNS_ANSWER("a DNS answer"),
    CONNECTION("a connection"),
    RELAY("connections"),
    CLOCK("a packet"),
}

/** What Rust flagged along with a decision. */
internal data class VigilFinding(val kind: String, val severity: String, val reason: String)

/**
 * Has Rust decide, with the policy and the grants of a snapshot, and counts and reports what it says.
 *
 * [beginGrantUse] begins the use of a single-use grant and returns whether it applies now. [onError] and [onFinding]
 * are called for each packet, so they have to bound what they send.
 */
internal class VigilDecisions(
    private val beginGrantUse: (id: String) -> Boolean,
    private val onError: (VigilFfiOperation, message: String) -> Unit,
    private val onFinding: (VigilFinding) -> Unit,
) {
    /**
     * The decision on a DNS query, or `null` when there is none and the query has to be dropped. One that no app sent
     * is not [counted].
     */
    fun dns(now: VigilRuntimeState.Snapshot, packet: ByteArray, counted: Boolean = true): JSONObject? {
        if (counted) VigilLiveCounters.count(VigilCounts.DNS_QUERIES)
        val counter = VigilCounts.DNS_BLOCKED.takeIf { counted }
        return decide(VigilFfiOperation.DNS_QUERY, now, counter, "dns_bypass_blocked") {
            VigilNative.evaluateDnsPacket(
                policyJson = it.policyJson,
                grantsJson = it.grantsJson,
                grantUsesJson = it.grantUsesJson,
                offlineOpeningJson = it.offlineOpeningJson,
                packet = packet,
                listPath = it.listPath,
                trustedNow = it.trustedNowUnixSecs,
                clockTampered = it.clockTampered,
            )
        }
    }

    /**
     * The decision on a [packet] that a DNS server sent back for [query], or `null` when there is none. The query was
     * counted already, or is not [counted]. The [relay] of the tunnel, if there is one, remembers the addresses that an
     * allowed answer gives.
     */
    fun dnsAnswer(
        now: VigilRuntimeState.Snapshot,
        query: ByteArray,
        packet: ByteArray,
        relay: Long?,
        counted: Boolean = true,
    ): JSONObject? =
        decide(
            VigilFfiOperation.DNS_ANSWER,
            now,
            VigilCounts.DNS_BLOCKED.takeIf { counted },
            "dns_bypass_blocked",
        ) {
            VigilNative.evaluateDnsPacket(
                policyJson = it.policyJson,
                grantsJson = it.grantsJson,
                grantUsesJson = it.grantUsesJson,
                offlineOpeningJson = it.offlineOpeningJson,
                packet = packet,
                query = query,
                relay = relay,
                listPath = it.listPath,
                trustedNow = it.trustedNowUnixSecs,
                clockTampered = it.clockTampered,
            )
        }

    /** The decision on a packet of a connection, or `null` when there is none and the packet has to be dropped. */
    fun connection(
        now: VigilRuntimeState.Snapshot,
        payload: ByteArray,
        dstIp: String,
        dstPort: Int,
        isUdp: Boolean,
    ): JSONObject? =
        decide(VigilFfiOperation.CONNECTION, now, VigilCounts.SNI_BLOCKED, "transport_bypass_blocked") {
            VigilNative.evaluateSni(
                policyJson = it.policyJson,
                grantsJson = it.grantsJson,
                grantUsesJson = it.grantUsesJson,
                offlineOpeningJson = it.offlineOpeningJson,
                payload = payload,
                dstIp = dstIp,
                dstPort = dstPort,
                isUdp = isUdp,
                listPath = it.listPath,
                trustedNow = it.trustedNowUnixSecs,
                clockTampered = it.clockTampered,
            )
        }

    /**
     * The decision on a [connection] of a [relay], which Rust has told the relay already. `null` when it was
     * refused because of an error, or when it ended meanwhile.
     */
    fun relayed(now: VigilRuntimeState.Snapshot, relay: Long, connection: Long): JSONObject? {
        var lastTry = false
        return decide(VigilFfiOperation.CONNECTION, now, VigilCounts.SNI_BLOCKED, "transport_bypass_blocked", true) {
            VigilNative.decideRelayed(it, relay, connection, lastTry).also { lastTry = true }
        }
    }

    /**
     * With [closes], a second call has to follow a `grant_to_begin` even if its use could not be begun. Without a
     * [blockedCounter], nothing is counted.
     */
    private fun decide(
        operation: VigilFfiOperation,
        now: VigilRuntimeState.Snapshot,
        blockedCounter: String?,
        defaultReason: String,
        closes: Boolean = false,
        ask: (VigilRuntimeState.Snapshot) -> JSONObject,
    ): JSONObject? {
        val decision = try {
            val first = VigilNative.dataOf(ask(now))
            val grant = first.stringOrNull("grant_to_begin")
            val again = grant
                ?.takeIf(beginGrantUse)
                ?.let { VigilRuntimeState.snapshot() }
                ?: now.takeIf { closes && grant != null }
            if (again == null) first else VigilNative.dataOf(ask(again))
        } catch (refusal: VigilRefusal) {
            // The app ended the connection before the answer.
            if (refusal.code == "no_question") return null
            onError(operation, refusal.message)
            return null
        } catch (problem: Exception) {
            onError(operation, problem.javaClass.simpleName)
            return null
        } catch (problem: LinkageError) {
            onError(operation, problem.javaClass.simpleName)
            return null
        }
        decision.stringOrNull("tamper_kind")?.let { kind ->
            onFinding(
                VigilFinding(
                    kind,
                    decision.stringOrNull("tamper_severity") ?: "HIGH_TAMPER",
                    decision.stringOrNull("reason") ?: defaultReason,
                ),
            )
        }
        if (blockedCounter != null) countBlocked(decision, blockedCounter)
        return decision
    }

    /** Count a [decision] to block under [counter], and as an attempt to get around the filter if Rust says so. */
    private fun countBlocked(decision: JSONObject, counter: String) {
        if (decision.optString("action", "block") != "block") return
        VigilLiveCounters.count(counter)
        if (decision.stringOrNull("tamper_kind")?.startsWith("BYPASS_") == true) {
            VigilLiveCounters.count(VigilCounts.BYPASS_BLOCKED)
        }
    }
}
