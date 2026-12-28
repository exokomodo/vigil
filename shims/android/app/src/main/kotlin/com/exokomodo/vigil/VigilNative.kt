// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin JNA/C-ABI bridge forwarding 100% of policy verification, DNS/SNI/QUIC
// inspection, `lists.blk` matching, URL filtering, anti-bypass checks, and offline
// break-glass challenge-response verification directly to Rust (`libvigil_ffi.so`).
//
// Zero cryptographic, policy, or protocol logic is duplicated in Kotlin.

package com.exokomodo.vigil

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** Raw C ABI symbol table exported by `crates/vigil-ffi` (`libvigil_ffi.so`). */
private interface VigilFfiLibrary : Library {
    fun vigil_ffi_verify_policy(requestJson: String): Pointer?
    fun vigil_ffi_validate_moderator_key(requestJson: String): Pointer?
    fun vigil_ffi_evaluate_dns_packet(requestJson: String): Pointer?
    fun vigil_ffi_evaluate_sni(requestJson: String): Pointer?
    fun vigil_ffi_evaluate_url(requestJson: String): Pointer?
    fun vigil_ffi_evaluate_blocklist(requestJson: String): Pointer?
    fun vigil_ffi_verify_blocklist_file(requestJson: String): Pointer?
    fun vigil_ffi_check_categories(requestJson: String): Pointer?
    fun vigil_ffi_check_antibypass(requestJson: String): Pointer?
    fun vigil_ffi_issue_offline_challenge(requestJson: String): Pointer?
    fun vigil_ffi_begin_offline_try(requestJson: String): Pointer?
    fun vigil_ffi_redeem_offline_code(requestJson: String): Pointer?
    fun vigil_ffi_show_offline_opening(requestJson: String): Pointer?
    fun vigil_ffi_verify_offline_response(requestJson: String): Pointer?
    fun vigil_ffi_verify_release(requestJson: String): Pointer?
    fun vigil_ffi_verify_key_holder_change(requestJson: String): Pointer?
    fun vigil_ffi_resume_clock(requestJson: String): Pointer?
    fun vigil_ffi_check_clock(requestJson: String): Pointer?
    fun vigil_ffi_peek_clock(requestJson: String): Pointer?
    fun vigil_ffi_prepare_enrollment(requestJson: String): Pointer?
    fun vigil_ffi_verify_enrollment(requestJson: String): Pointer?
    fun vigil_ffi_prepare_device_request(requestJson: String): Pointer?
    fun vigil_ffi_finish_device_request(requestJson: String): Pointer?
    fun vigil_ffi_prepare_heartbeat(requestJson: String): Pointer?
    fun vigil_ffi_finish_heartbeat(requestJson: String): Pointer?
    fun vigil_ffi_settle_failed_heartbeat(requestJson: String): Pointer?
    fun vigil_ffi_verify_heartbeat_answer(requestJson: String): Pointer?
    fun vigil_ffi_choose_reports(requestJson: String): Pointer?
    fun vigil_ffi_plan_android_usage(requestJson: String): Pointer?
    fun vigil_ffi_collect_android_usage(requestJson: String): Pointer?
    fun vigil_ffi_settle_android_usage(requestJson: String): Pointer?
    fun vigil_ffi_prepare_journal_entries(requestJson: String): Pointer?
    fun vigil_ffi_finish_journal_entries(requestJson: String): Pointer?
    fun vigil_ffi_next_journal_upload(requestJson: String): Pointer?
    fun vigil_ffi_settle_journal_upload(requestJson: String): Pointer?
    fun vigil_ffi_check_other_profiles(requestJson: String): Pointer?
    fun vigil_ffi_list_apps_to_check(requestJson: String): Pointer?
    fun vigil_ffi_check_apps(requestJson: String): Pointer?
    fun vigil_ffi_count_unnamed_connections(requestJson: String): Pointer?
    fun vigil_ffi_prepare_access_request(requestJson: String): Pointer?
    fun vigil_ffi_settle_access_request(requestJson: String): Pointer?
    fun vigil_ffi_show_access_requests(requestJson: String): Pointer?
    fun vigil_ffi_verify_grant(requestJson: String): Pointer?
    fun vigil_ffi_begin_grant_use(requestJson: String): Pointer?
    fun vigil_ffi_report_grant_uses(requestJson: String): Pointer?
    fun vigil_ffi_relay_start(requestJson: String): Pointer?
    fun vigil_ffi_relay_next_question(requestJson: String): Pointer?
    fun vigil_ffi_relay_decide(requestJson: String): Pointer?
    fun vigil_ffi_relay_refuse(requestJson: String): Pointer?
    fun vigil_ffi_relay_recheck(requestJson: String): Pointer?
    fun vigil_ffi_relay_status(requestJson: String): Pointer?
    fun vigil_ffi_relay_stop(requestJson: String): Pointer?
    fun vigil_ffi_relay_packet_from_app(relay: Long, packet: ByteArray, length: Int): Int
    fun vigil_ffi_relay_next_packet(relay: Long, buffer: ByteArray, capacity: Int, timeoutMs: Int): Int
    fun vigil_ffi_string_free(ptr: Pointer?)
}

/**
 * The string stored under [name], or `null` when it is absent or JSON `null`.
 *
 * Use this for every optional field that Rust returns. `optString` on Android gives the text "null"
 * for a JSON `null`.
 */
internal fun JSONObject.stringOrNull(name: String): String? =
    if (isNull(name)) null else optString(name)

/** Rust refused a request, or its answer cannot be used. [tamperKind] is there if it has to be reported as such. */
internal class VigilRefusal(
    override val message: String,
    val code: String? = null,
    val tamperKind: String? = null,
    val tamperSeverity: String? = null,
    val tamperMetadata: JSONObject? = null,
) : Exception(message)

/** Thread-safe Kotlin bridge to `libvigil_ffi.so`. */
object VigilNative {
    private val lib: VigilFfiLibrary by lazy {
        Native.load("vigil_ffi", VigilFfiLibrary::class.java)
    }

    /** The `data` of an [answer] from Rust. Throws [VigilRefusal] for an error. */
    internal fun dataOf(answer: JSONObject): JSONObject {
        val data = answer.optJSONObject("data")
        if (answer.optBoolean("ok", false) && data != null) {
            return data
        }
        throw VigilRefusal(
            message = answer.stringOrNull("error") ?: "no reason given",
            code = answer.stringOrNull("code"),
            tamperKind = answer.stringOrNull("tamper_kind"),
            tamperSeverity = answer.stringOrNull("tamper_severity"),
            tamperMetadata = answer.optJSONObject("tamper_metadata"),
        )
    }

    /** Verify a Moderator-signed policy envelope and enforce monotonic anti-rollback. */
    fun verifyPolicy(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_policy(it) }

    /** Check a moderator public key. Pin it only when the answer is `ok`. */
    fun validateModeratorKey(moderatorPkB64: String): JSONObject {
        val req = JSONObject().put("moderator_pk_b64", moderatorPkB64)
        return invokeJson(req.toString()) { lib.vigil_ffi_validate_moderator_key(it) }
    }

    /**
     * Evaluate a raw DNS wire-format query or response packet against policy + optional `lists.blk`.
     *
     * With [query], [packet] is what a DNS server sent back for it, and Rust checks that too.
     */
    fun evaluateDnsPacket(
        policyJson: String,
        grantsJson: String = "[]",
        grantUsesJson: String? = null,
        offlineOpeningJson: String? = null,
        packet: ByteArray,
        query: ByteArray? = null,
        relay: Long? = null,
        listPath: String? = null,
        trustedNow: Long,
        clockTampered: Boolean = false,
    ): JSONObject {
        val req = JSONObject()
            .put("policy", JSONObject(policyJson))
            .put("grants", JSONArray(grantsJson))
            .put("packet_b64", Base64.getEncoder().encodeToString(packet))
            .put("trusted_now", trustedNow)
            .put("clock_tampered", clockTampered)
        req.putOpt("query_b64", query?.let(Base64.getEncoder()::encodeToString))
        req.putOpt("relay", relay)
        req.putOpt("lists_blk_path", listPath)
        req.putOpt("grant_uses", grantUsesJson?.let(::JSONObject))
        req.putOpt("offline_opening", offlineOpeningJson?.let(::JSONObject))
        return invokeJson(req.toString()) { lib.vigil_ffi_evaluate_dns_packet(it) }
    }

    /** Evaluate a TCP TLS ClientHello or UDP QUIC Initial packet + connection tuple. */
    fun evaluateSni(
        policyJson: String,
        grantsJson: String = "[]",
        grantUsesJson: String? = null,
        offlineOpeningJson: String? = null,
        payload: ByteArray? = null,
        hostname: String? = null,
        dstIp: String? = null,
        dstPort: Int = 443,
        isUdp: Boolean = false,
        listPath: String? = null,
        trustedNow: Long,
        clockTampered: Boolean = false,
    ): JSONObject {
        val req = JSONObject()
            .put("policy", JSONObject(policyJson))
            .put("grants", JSONArray(grantsJson))
            .put("dst_port", dstPort)
            .put("is_udp", isUdp)
            .put("trusted_now", trustedNow)
            .put("clock_tampered", clockTampered)
        if (payload != null && payload.isNotEmpty()) {
            req.put("payload_b64", Base64.getEncoder().encodeToString(payload))
        }
        if (!hostname.isNullOrEmpty()) {
            req.put("hostname", hostname)
        }
        if (!dstIp.isNullOrEmpty()) {
            req.put("dst_ip", dstIp)
        }
        req.putOpt("lists_blk_path", listPath)
        req.putOpt("grant_uses", grantUsesJson?.let(::JSONObject))
        req.putOpt("offline_opening", offlineOpeningJson?.let(::JSONObject))
        return invokeJson(req.toString()) { lib.vigil_ffi_evaluate_sni(it) }
    }

    /** Evaluate a domain directly against a compiled binary `lists.blk` artifact. */
    fun evaluateBlocklist(
        listsBlkB64: String,
        domain: String,
        denyCategories: List<String> = emptyList(),
        expectedSha256: String? = null,
    ): JSONObject {
        val req = JSONObject()
            .put("lists_blk_b64", listsBlkB64)
            .put("domain", domain)
            .put("deny_categories", JSONArray(denyCategories))
        if (!expectedSha256.isNullOrEmpty()) {
            req.put("expected_sha256", expectedSha256)
        }
        return invokeJson(req.toString()) { lib.vigil_ffi_evaluate_blocklist(it) }
    }

    /** Check a downloaded list against the digest that the policy names. Keep the file only when the answer is `ok`. */
    fun verifyBlocklistFile(path: String, expectedSha256: String): JSONObject {
        val req = JSONObject().put("path", path).put("expected_sha256", expectedSha256)
        return invokeJson(req.toString()) { lib.vigil_ffi_verify_blocklist_file(it) }
    }

    /** Say which denied categories the list of the policy does not block, if that has to be reported now. */
    fun checkCategories(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_check_categories(it) }

    /** Check an outbound connection tuple against Layer 4 anti-bypass rules. */
    fun checkAntiBypass(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_check_antibypass(it) }

    /** Make the next offline challenge. Save `issued_counter` of the answer before the challenge is shown. */
    fun issueOfflineChallenge(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_issue_offline_challenge(it) }

    /** Count the try of an offline code. Save the answer before the code is checked. */
    fun beginOfflineTry(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_begin_offline_try(it) }

    /** Check an offline code. Save the answer and queue its event before anything opens. */
    fun redeemOfflineCode(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_redeem_offline_code(it) }

    /** Say how long what an offline code opened still lasts. */
    fun showOfflineOpening(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_show_offline_opening(it) }

    /** Verify an offline break-glass challenge-response code against `K_offline`. */
    fun verifyOfflineResponse(
        deviceId: String,
        deviceShortIdHex: String,
        offlineSecretEncoded: String,
        challenge: String,
        responseCode: String,
        lastConsumedCounter: Long,
        nowSecs: Long,
    ): JSONObject {
        val req = JSONObject()
            .put("device_id", deviceId)
            .put("device_short_id_hex", deviceShortIdHex)
            .put("offline_secret_encoded", offlineSecretEncoded)
            .put("challenge", challenge)
            .put("response_code", responseCode)
            .put("last_consumed_counter", lastConsumedCounter)
            .put("now_secs", nowSecs)
        return invokeJson(req.toString()) { lib.vigil_ffi_verify_offline_response(it) }
    }

    /** Check that enough of the pinned key holders signed the release of this device. */
    fun verifyRelease(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_release(it) }

    /** Check that enough of the pinned key holders signed a new set, and return the set to pin. */
    fun verifyKeyHolderChange(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_key_holder_change(it) }

    // Device client. `vigil_ffi.h` lists the fields of each request and answer.

    /** Start trusted time again when the app or the device starts, before anything else about time. */
    fun resumeClock(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_resume_clock(it) }

    /** Look at both clocks just before a heartbeat, and only then. */
    fun checkClock(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_check_clock(it) }

    /** Look at both clocks for a decision that depends on time. */
    fun peekClock(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_peek_clock(it) }

    /** Check the keys to pin and build the enrollment request. Nothing is sent, so the token is not used up. */
    fun prepareEnrollment(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_prepare_enrollment(it) }

    /** Check the server's answer against the pinned moderator key. On an error, pin and save nothing. */
    fun verifyEnrollment(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_enrollment(it) }

    /** Get the bytes that the device key has to sign for a request. Every request after enrollment needs it. */
    fun prepareDeviceRequest(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_prepare_device_request(it) }

    /** Check the signature and get the headers to send. */
    fun finishDeviceRequest(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_finish_device_request(it) }

    /** Number a heartbeat and get the bytes that the device key has to sign for it. */
    fun prepareHeartbeat(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_prepare_heartbeat(it) }

    /** Check the signature and get the body, which then goes out as a signed device request. */
    fun finishHeartbeat(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_finish_heartbeat(it) }

    /** Get the last_seq to save after a heartbeat without a verified answer. */
    fun settleFailedHeartbeat(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_settle_failed_heartbeat(it) }

    /** Check that the pinned server signed the answer for this device, and take over its time. */
    fun verifyHeartbeatAnswer(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_heartbeat_answer(it) }

    /** Get which of the events that wait go into the next heartbeat. */
    fun chooseReports(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_choose_reports(it) }

    /** Get which events to ask Android for. */
    fun planUsage(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_plan_android_usage(it) }

    /** Count the time in apps since the last call, and get the usage for the next heartbeat. */
    fun collectUsage(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_collect_android_usage(it) }

    /** Take over what the answer to a heartbeat says about its usage, or that there was none. */
    fun settleUsage(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_settle_android_usage(it) }

    /** Make entries of the device journal, and get what the device key has to sign for each. */
    fun prepareJournalEntries(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_prepare_journal_entries(it) }

    /** Check the signatures and get the journal with the entries, to save before anything is sent. */
    fun finishJournalEntries(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_finish_journal_entries(it) }

    /** Get the oldest journal entries that the server has not acknowledged. */
    fun nextJournalUpload(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_next_journal_upload(it) }

    /** Take the journal entries out that the server acknowledged. */
    fun settleJournalUpload(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_settle_journal_upload(it) }

    /** Say whether the number of other users and profiles on this phone has to be reported. */
    fun checkOtherProfiles(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_check_other_profiles(it) }

    /** Name the apps that the phone has to look at for [checkApps]. */
    fun listAppsToCheck(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_list_apps_to_check(it) }

    /** Say which apps to suspend and which to open again, and what to report. */
    fun checkApps(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_check_apps(it) }

    /** Add to the number of connections to addresses that no DNS answer named, and say once a day what to report. */
    fun countUnnamedConnections(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_count_unnamed_connections(it) }

    /** Make the body of a request to the ally from what a person asks for. */
    fun prepareAccessRequest(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_prepare_access_request(it) }

    /** Say what a try to send a request came to. */
    fun settleAccessRequest(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_settle_access_request(it) }

    /** Say how things stand with the requests that the server lists. Only a verified grant makes one approved. */
    fun showAccessRequests(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_show_access_requests(it) }

    /** Check that the pinned moderator signed a grant for this device, and that it is not over or used up. */
    fun verifyGrant(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_verify_grant(it) }

    /** Begin the use of a grant, or go on with it. The same checks are made again, and it must be valid now. */
    fun beginGrantUse(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_begin_grant_use(it) }

    /** Say what a heartbeat reports about the grants for one use: whether each was used, and when its use ends. */
    fun reportGrantUses(requestJson: String): JSONObject =
        invokeJson(requestJson) { lib.vigil_ffi_report_grant_uses(it) }

    /**
     * Start a relay for a tunnel with this [mtu], and get its number. [tunnelAddresses] exist only in the tunnel, such as
     * that of its DNS server. Throws [VigilRefusal], as all of these do.
     */
    internal fun startRelay(mtu: Int, tunnelAddresses: List<String>): Long {
        val req = JSONObject().put("mtu", mtu).put("tunnel_addresses", JSONArray(tunnelAddresses))
        return dataOf(invokeJson(req.toString()) { lib.vigil_ffi_relay_start(it) }).getLong("relay")
    }

    /** Wait for a connection that needs a decision, and get its number, or `null` if there was none in time. */
    internal fun nextRelayQuestion(relay: Long, timeoutMs: Int): Long? {
        val req = JSONObject().put("relay", relay).put("timeout_ms", timeoutMs)
        val data = dataOf(invokeJson(req.toString()) { lib.vigil_ffi_relay_next_question(it) })
        return if (data.isNull("connection")) null else data.getLong("connection")
    }

    /**
     * Have Rust decide on a [connection] of a relay and tell the relay. An error refuses the connection.
     *
     * If the answer has a `grant_to_begin`, the connection waits for one more call. It has to come with [lastTry],
     * whether the use of the grant could be begun or not.
     */
    internal fun decideRelayed(
        now: VigilRuntimeState.Snapshot,
        relay: Long,
        connection: Long,
        lastTry: Boolean,
    ): JSONObject {
        val req = JSONObject()
            .put("relay", relay)
            .put("connection", connection)
            .put("last_try", lastTry)
            .put("policy", JSONObject(now.policyJson))
            .put("grants", JSONArray(now.grantsJson))
            .put("trusted_now", now.trustedNowUnixSecs)
            .put("clock_tampered", now.clockTampered)
        req.putOpt("lists_blk_path", now.listPath)
        req.putOpt("grant_uses", now.grantUsesJson?.let(::JSONObject))
        req.putOpt("offline_opening", now.offlineOpeningJson?.let(::JSONObject))
        return invokeJson(req.toString()) { lib.vigil_ffi_relay_decide(it) }
    }

    /** Refuse a [connection] of a relay, because there is no policy to decide by. */
    internal fun refuseRelayed(relay: Long, connection: Long) {
        val req = JSONObject().put("relay", relay).put("connection", connection)
        dataOf(invokeJson(req.toString()) { lib.vigil_ffi_relay_refuse(it) })
    }

    /** Have all connections of a relay decided on again. */
    internal fun recheckRelay(relay: Long) {
        dataOf(invokeJson(ofRelay(relay)) { lib.vigil_ffi_relay_recheck(it) })
    }

    internal fun relayStatus(relay: Long): VigilRelayStatus {
        val data = dataOf(invokeJson(ofRelay(relay)) { lib.vigil_ffi_relay_status(it) })
        return VigilRelayStatus(
            open = data.getLong("open"),
            openUdp = data.getLong("open_udp"),
            overLimit = data.getLong("over_limit"),
            undecided = data.getLong("undecided"),
            unnamed = VigilUnnamedCount(
                data.getLong("unnamed"),
                data.getLong("unnamed_udp"),
                data.getLong("unreadable"),
            ),
            restarts = data.getLong("restarts"),
        )
    }

    /** End a relay and all its connections. */
    internal fun stopRelay(relay: Long) {
        dataOf(invokeJson(ofRelay(relay)) { lib.vigil_ffi_relay_stop(it) })
    }

    private fun ofRelay(relay: Long): String = JSONObject().put("relay", relay).toString()

    /** Hand a packet of an app to a relay. A relay that is gone drops it. */
    internal fun relayPacketFromApp(relay: Long, packet: ByteArray) {
        lib.vigil_ffi_relay_packet_from_app(relay, packet, packet.size)
    }

    /** Wait for a packet for the apps. Returns its length in [buffer], 0 if none came, or less if the relay is gone. */
    internal fun nextRelayPacket(relay: Long, buffer: ByteArray, timeoutMs: Int): Int =
        lib.vigil_ffi_relay_next_packet(relay, buffer, buffer.size, timeoutMs)

    private inline fun invokeJson(requestJson: String, call: (String) -> Pointer?): JSONObject {
        val ptr = call(requestJson)
            ?: throw IllegalStateException("vigil_ffi returned null pointer")
        return try {
            val raw = ptr.getString(0, "UTF-8")
            JSONObject(raw)
        } finally {
            lib.vigil_ffi_string_free(ptr)
        }
    }
}
