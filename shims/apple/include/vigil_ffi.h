/*
 * Vigil C ABI Bridge Header (`vigil_ffi.h`)
 * Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
 *
 * Thin JSON-envelope C ABI delegating 100% of policy, cryptography, DNS/SNI/QUIC
 * inspection, URL keyword evaluation, anti-bypass detection, and offline unlock
 * verification to `vigil-core`.
 *
 * Ownership contract:
 * - All input `request_json` parameters are borrowed NUL-terminated UTF-8 strings.
 * - Every function returns a heap-allocated NUL-terminated UTF-8 JSON envelope:
 *       {"ok":true,"data":{...}}  or  {"ok":false,"error":"..."}
 * - Callers MUST release every non-NULL returned string with `vigil_ffi_string_free`.
 */

#ifndef EXOKOMODO_VIGIL_FFI_H
#define EXOKOMODO_VIGIL_FFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Verify a Moderator-signed policy envelope and enforce monotonic anti-rollback.
 * A device that knows its user_id and device_id must pass them. A policy that names another user or device is
 * refused, and so is one for a single device when device_id is left out.
 * Request JSON: { envelope, moderator_pk_b64, user_id?, device_id?, last_applied_version?, last_applied_sha256?, trusted_now? }
 */
char *vigil_ffi_verify_policy(const char *request_json);

/**
 * Check that a moderator public key can verify signatures. Pin a key only when this returns ok.
 * Response data: { valid: true, moderator_key_id }. A key that is not valid gives an error envelope.
 * Request JSON: { moderator_pk_b64 }
 */
char *vigil_ffi_validate_moderator_key(const char *request_json);

/**
 * Evaluate a DNS wire-format query or response packet (base64) for anti-bypass,
 * domain policy, compiled lists.blk categories, CNAME cloaking, SafeSearch rewrite,
 * and HTTPS/SVCB ECH stripping.
 * Without lists_blk_b64, a policy that denies categories and names a list blocks every domain that no
 * other rule decides, with reason "blocklist_missing" and a tamper_kind. The same holds for
 * vigil_ffi_evaluate_sni and vigil_ffi_evaluate_url. A place to get help is allowed without a usable list, with the
 * same reason and tamper_kind.
 * Request JSON: { policy, grants?, packet_b64, domain_categories?, lists_blk_b64?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_dns_packet(const char *request_json);

/**
 * Evaluate a TCP TLS ClientHello or UDP QUIC Initial flow and SNI hostname.
 * When the policy blocks QUIC, a QUIC Initial without a readable name is blocked on every port, with a
 * tamper_kind.
 * Request JSON: { policy, grants?, payload_b64?, hostname?, dst_ip?, dst_port?, is_udp?, domain_categories?, lists_blk_b64?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_sni(const char *request_json);

/**
 * Evaluate a domain against a compiled binary blocklist (`lists.blk`, base64).
 * Request JSON: { lists_blk_b64, domain, deny_categories?, expected_sha256? }
 */
char *vigil_ffi_evaluate_blocklist(const char *request_json);

/**
 * Evaluate a Layer 3 URL against domain policy, url_path_deny, search_query_deny_lists,
 * and active UnlockGrants.
 * Request JSON: { policy, grants?, url, domain_categories?, lists_blk_b64?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_url(const char *request_json);

/**
 * Check an outbound network connection tuple against Layer 4 anti-bypass rules.
 * Request JSON: { policy, dst_ip?, dst_host?, dst_port, is_udp? }
 */
char *vigil_ffi_check_antibypass(const char *request_json);

/**
 * Verify an offline break-glass challenge-response code against K_offline.
 * Request JSON: { device_id, device_short_id_hex, offline_secret_encoded, challenge, response_code, last_consumed_counter?, now_secs }
 */
char *vigil_ffi_verify_offline_response(const char *request_json);

/**
 * Check that enough of the pinned key holders signed the release of this device. Only `ok` releases it.
 * Request JSON: { envelope, holders, device_id, trusted_now }
 */
char *vigil_ffi_verify_release(const char *request_json);

/**
 * Check that enough of the pinned key holders signed a new set. `data.holders` is the set to pin.
 * Request JSON: { envelope, holders, device_id, trusted_now }
 */
char *vigil_ffi_verify_key_holder_change(const char *request_json);

/*
 * Device client. No function takes the device's private key: a "prepare" function returns the bytes to sign, the
 * platform's key store signs them with Ed25519, and the "finish" function checks the signature. Binary values are
 * standard base64. Keys (_pk_b64) are unpadded base64url, as the server sends them.
 *
 * On an error these functions may add a "code" beside "error": wrong_key, invalid_signature, invalid_key,
 * unreadable, moderator_not_a_holder, invalid_holders, another_device, needs_cosigned_release, not_yet_valid,
 * expired or already_used. If the refusal has to be reported, tamper_kind, tamper_severity and tamper_metadata are
 * there too. Report the same refused message once.
 */

/**
 * Start trusted time again when the app or the device starts, before anything else about time.
 * high_water_unix_ts is the value that was saved last. monotonic_secs has to come from a clock that also counts
 * during sleep, and always from the same one. clock_verified stays false until the server has answered.
 * Request JSON: { high_water_unix_ts, monotonic_secs, wall_unix_ts }
 * Response data: { clock, trusted_now, clock_tampered, clock_verified, high_water_unix_ts, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_resume_clock(const char *request_json);

/**
 * Look at both clocks, before each heartbeat and each decision that depends on time.
 * Store data.clock in place of the one passed in, and save data.high_water_unix_ts. Report a tamper_kind.
 * Pass data.trusted_now and data.clock_tampered on to the evaluation functions.
 * Request JSON: { clock, monotonic_secs, wall_unix_ts }
 * Response data: { clock, trusted_now, clock_tampered, clock_verified, high_water_unix_ts, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_check_clock(const char *request_json);

/**
 * Check the keys to pin and build the enrollment request. Nothing is sent, so the token is not used up.
 * POST the decoded body to data.path as JSON, without device headers. Pin data.holders if the device enrolls.
 * Request JSON: { enrollment_token, device_name, platform, device_pk_b64, protection_tier, moderator_pk_b64, release_holder_pks_b64, release_threshold }
 * Response data: { path, body_b64, holders, only_one_holder }
 */
char *vigil_ffi_prepare_enrollment(const char *request_json);

/**
 * Check the server's answer against the pinned moderator key. On an error, pin and save nothing.
 * The token is used up, so save the data before anything else. initial_policy is NOT verified: pass it to
 * vigil_ffi_verify_policy.
 * Request JSON: { answer, moderator_pk_b64, asked_at_monotonic_secs, answered_after_secs, wall_unix_ts }
 * Response data: { device_id, user_id, server_pk_b64, offline_secret_b64, device_short_id_hex, initial_policy, + the data of check_clock }
 */
char *vigil_ffi_verify_enrollment(const char *request_json);

/**
 * Get the bytes that the device key has to sign for a request. Every request after enrollment needs it.
 * timestamp is the wall clock in Unix seconds.
 * Request JSON: { method, path, timestamp, body_b64? }
 * Response data: { message_b64 }
 */
char *vigil_ffi_prepare_device_request(const char *request_json);

/**
 * Check the signature and get the headers to send.
 * signature_b64 holds the 64 bytes of the Ed25519 signature over the decoded message_b64.
 * Request JSON: { method, path, timestamp, body_b64?, device_id, device_pk_b64, signature_b64 }
 * Response data: { headers }
 */
char *vigil_ffi_finish_device_request(const char *request_json);

/**
 * Number a heartbeat and get the bytes that the device key has to sign for it.
 * heartbeat is a HeartbeatPayload without seq. Leave out of its health_flags what was not measured; clock_verified
 * is filled in from clock. Save data.seq as last_seq before the heartbeat is sent.
 * Request JSON: { last_seq, clock, heartbeat }
 * Response data: { seq, payload_json, message_b64 }
 */
char *vigil_ffi_prepare_heartbeat(const char *request_json);

/**
 * Check the signature and get the body, which then goes out as a signed device request.
 * Pass payload_json back exactly as it came.
 * Request JSON: { payload_json, device_pk_b64, signature_b64 }
 * Response data: { path, body_b64 }
 */
char *vigil_ffi_finish_heartbeat(const char *request_json);

/**
 * Get the last_seq to save after a heartbeat without a verified answer.
 * connected is false only if no connection was made. status is the HTTP status, if an answer arrived. Keep the
 * events and send them again.
 * Request JSON: { seq, connected, status? }
 * Response data: { last_seq }
 */
char *vigil_ffi_settle_failed_heartbeat(const char *request_json);

/**
 * Check that the pinned server signed the answer for this device, and take over its time.
 * Forget the events and counters that were sent only if data.acknowledged is true. Treat an error like a failed
 * heartbeat, with its status.
 * Request JSON: { answer, device_id, server_pk_b64, clock, asked_at_monotonic_secs, answered_after_secs, wall_unix_ts, active_policy_version }
 * Response data: { acknowledged, fetch_policy, fetch_grants, usage_schema_version, + the data of check_clock }
 */
char *vigil_ffi_verify_heartbeat_answer(const char *request_json);

/**
 * Check that the pinned moderator signed a grant for this device, and that it is not over or used up.
 * envelope is an entry of the server's list, unchanged. grant_uses is {} at first. Only data.grant may go to the
 * evaluation functions. They do not look at single_use: if data.records_use is true, evaluate without the grant
 * first, and use it only if that blocks and vigil_ffi_begin_grant_use then returns ok.
 * Request JSON: { envelope, moderator_pk_b64, device_id, grant_uses, trusted_now }
 * Response data: { grant, payload_sha256_hex, moderator_key_id, active, records_use }
 */
char *vigil_ffi_verify_grant(const char *request_json);

/**
 * Begin the use of a grant, or go on with it. The same checks are made again, and it must be valid now.
 * Save data.grant_uses before the grant opens anything. If that fails, keep blocking.
 * Request JSON: { envelope, moderator_pk_b64, device_id, grant_uses, trusted_now }
 * Response data: { grant_uses, ends_at }
 */
char *vigil_ffi_begin_grant_use(const char *request_json);

/**
 * Release a UTF-8 JSON string returned by any `vigil_ffi_*` function.
 * Passing NULL is a safe no-op.
 */
void vigil_ffi_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* EXOKOMODO_VIGIL_FFI_H */
