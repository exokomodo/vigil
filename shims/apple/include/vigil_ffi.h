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

/**
 * Release a UTF-8 JSON string returned by any `vigil_ffi_*` function.
 * Passing NULL is a safe no-op.
 */
void vigil_ffi_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* EXOKOMODO_VIGIL_FFI_H */
