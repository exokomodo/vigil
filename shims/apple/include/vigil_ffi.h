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
 * - Every function but the two for the packets of a relay returns a heap-allocated NUL-terminated UTF-8 JSON envelope:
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
 * Refusal codes: another_user (another user, whatever the device), another_device, rollback (an older version, or
 * the same version with another payload), not_in_force, wrong_key, invalid_signature.
 * Response data: { list_to_fetch, policy, payload_sha256_hex, moderator_key_id }. list_to_fetch is the digest of the
 * compiled list that the policy needs, or null.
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
 * lists_blk_path can name a file with the list instead. A list is too large to pass along each time. The last file that
 * was read stays in memory, up to 64 MiB, and is used again only for the digest that it was checked against.
 * An allowed or rewritten query that may go to a DNS server has forward_packet_b64: send exactly that, and nothing when it
 * is null. Then pass the original query as query_b64 along with each packet that comes back. The action is then:
 * "allow", "strip_ech" or "block", and response_packet_b64 is the whole answer to give; "ignore" for a packet that does
 * not answer the query, so keep waiting; "retry_tcp" for an answer that was cut, so ask the same server over TCP. Who
 * cannot do that gives response_packet_b64, which tells the app that the answer was cut. The query is decided on again,
 * so a policy that changed meanwhile counts.
 * A tunnel with a relay passes that as relay, so that it remembers which addresses an allowed answer gives for the name.
 * Anything but a standard query with one question gets the action "block" with the reason "not_a_plain_query", and
 * response_packet_b64 is the refusal to give.
 * Request JSON: { policy, grants?, grant_uses?, offline_opening?, packet_b64, query_b64?, relay?, domain_categories?, lists_blk_b64?, lists_blk_path?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_dns_packet(const char *request_json);

/**
 * Evaluate a TCP TLS ClientHello or UDP QUIC Initial flow and SNI hostname.
 * When the policy blocks QUIC, a QUIC Initial without a readable name is blocked on every port, with a
 * tamper_kind.
 * unnamed is "no_name" or "unreadable" if no rule for a site could decide, because nobody can say which site it is for, and
 * null otherwise. The policy has no setting that blocks such a TCP connection, so it is allowed. Count it, and do not
 * report each one: ordinary apps make them too. A relay counts its own.
 * Request JSON: { policy, grants?, grant_uses?, offline_opening?, payload_b64?, hostname?, dst_ip?, dst_port?, is_udp?, domain_categories?, lists_blk_b64?, lists_blk_path?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_sni(const char *request_json);

/**
 * Evaluate a domain against a compiled binary blocklist (`lists.blk`, base64).
 * Request JSON: { lists_blk_b64, domain, deny_categories?, expected_sha256? }
 */
char *vigil_ffi_evaluate_blocklist(const char *request_json);

/**
 * Check a downloaded lists.blk file against list_to_fetch before it is kept. An error has the code "missing",
 * "unreadable", "damaged" or "different".
 * Response data: { entry_count }
 * Request JSON: { path, expected_sha256 }
 */
char *vigil_ffi_verify_blocklist_file(const char *request_json);

/**
 * Say which denied categories the list of the policy in force does not block, if that has to be reported now. Call it
 * after each answer to a heartbeat. If data.tamper_kind is not null, queue the event with data.tamper_metadata, and
 * then save data.tamper_metadata for the next call as reported. A list that is not there or damaged is "unusable" in it.
 * reads_category_reports is from the last answer of vigil_ffi_verify_heartbeat_answer, and false before the first.
 * Response data: { tamper_kind, tamper_severity, tamper_metadata }
 * Request JSON: { policy, lists_blk_path?, reported?, reads_category_reports }
 */
char *vigil_ffi_check_categories(const char *request_json);

/**
 * Evaluate a Layer 3 URL against domain policy, url_path_deny, search_query_deny_lists,
 * and active UnlockGrants.
 * Request JSON: { policy, grants?, grant_uses?, offline_opening?, url, domain_categories?, lists_blk_b64?, lists_blk_path?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_evaluate_url(const char *request_json);

/**
 * Check an outbound network connection tuple against Layer 4 anti-bypass rules.
 * Request JSON: { policy, dst_ip?, dst_host?, dst_port, is_udp? }
 */
char *vigil_ffi_check_antibypass(const char *request_json);

/**
 * Make the next offline challenge of a device. Save `issued_counter` of the answer before the challenge is shown.
 * Request JSON: { device_id, last_issued_counter }
 */
char *vigil_ffi_issue_offline_challenge(const char *request_json);

/**
 * Verify an offline break-glass challenge-response code against K_offline.
 * Request JSON: { device_id, device_short_id_hex, offline_secret_encoded, challenge, response_code, last_consumed_counter?, now_secs }
 */
char *vigil_ffi_verify_offline_response(const char *request_json);

/**
 * Count the try of an offline code. Save `tries` of the answer before the code is checked. With `wait_secs` there were too
 * many, and no code may be checked.
 * since_boot is { boot, secs }: what tells this start of the device from others, and the seconds since then.
 * Request JSON: { tries, since_boot }
 */
char *vigil_ffi_begin_offline_try(const char *request_json);

/**
 * Check an offline code after vigil_ffi_begin_offline_try. Save all that the answer has and queue its event before anything
 * opens. `opening` then goes into each decision as offline_opening: { opening, since_boot }. It is no grant, and ends with
 * a restart of the device. A refusal has a code: wrong_code, used_up, other_device, start_unknown, no_try_begun or unreadable.
 * Request JSON: { device_id, offline_secret_b64, challenge, code, consumed_counter, tries, since_boot, opening? }
 */
char *vigil_ffi_redeem_offline_code(const char *request_json);

/**
 * Say in left_secs how long what an offline code opened still lasts, or null if it is over.
 * Request JSON: { offline_opening }
 */
char *vigil_ffi_show_offline_opening(const char *request_json);

/**
 * Check that enough of the pinned key holders signed the release of this device. Only `ok` releases it.
 * A refusal with the code "not_in_force" is only early or late. Any other has a tamper kind to report.
 * Request JSON: { envelope, holders, device_id, trusted_now }
 */
char *vigil_ffi_verify_release(const char *request_json);

/**
 * Check that enough of the pinned key holders signed a new set. `data.holders` is the set to pin.
 * A refusal has the same codes and tamper kind as that of a release.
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
 * expired, already_used or clock_tampered. If the refusal has to be reported, tamper_kind, tamper_severity and tamper_metadata are
 * there too. Report the same refused message once. A request that cannot be read gives only its line and column.
 *
 * Stored state. The caller keeps the clock, last_seq, high_water_unix_ts, confirmed_unix_ts, grant_uses, use_reports and
 * the pinned keys. Empty values, {} for grant_uses and 0 for a time or number, are right only for a device that has just
 * enrolled. State that is missing or cannot be read later is not empty: keep blocking, and report it.
 *
 * Order. Run every call that takes a clock or grant_uses one after the other, from reading the stored value to
 * storing the new one. A result that is stored late overwrites a newer time of the server, or forgets a use. The wait
 * for the server's answer is not part of that: pass the clock that is stored when the answer arrives.
 */

/**
 * Start trusted time again when the app or the device starts, before anything else about time.
 * high_water_unix_ts and confirmed_unix_ts are the values that were saved last. Never go on with a stored clock after
 * the device was started again, because the monotonic clock began anew and that is not always noticed. monotonic_secs has to come from a clock that also counts
 * during sleep, and always from the same one. clock_verified stays false until the server has answered.
 * Request JSON: { high_water_unix_ts, confirmed_unix_ts, monotonic_secs, wall_unix_ts }
 * Response data: { clock, trusted_now, clock_tampered, clock_verified, clock_confirmed, high_water_unix_ts, confirmed_unix_ts, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_resume_clock(const char *request_json);

/**
 * Look at both clocks just before a heartbeat, and only then. The server's answer must not be older than this look,
 * so a call while a heartbeat is under way can make its answer look old. Decisions use vigil_ffi_peek_clock.
 * Store data.clock in place of the one passed in, and save data.high_water_unix_ts and data.confirmed_unix_ts
 * together. Report a tamper_kind.
 * Request JSON: { clock, monotonic_secs, wall_unix_ts }
 * Response data: { clock, trusted_now, clock_tampered, clock_verified, clock_confirmed, high_water_unix_ts, confirmed_unix_ts, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_check_clock(const char *request_json);

/**
 * Look at both clocks for a decision that depends on time. It may run while a heartbeat is under way.
 * Store data.clock in place of the one passed in, because it remembers a wall clock that is far off. Pass
 * data.trusted_now and data.clock_tampered on to the evaluation and grant functions. The next check_clock finds what
 * has to be reported.
 * Request JSON: { clock, monotonic_secs, wall_unix_ts }
 * Response data: { clock, trusted_now, clock_tampered, clock_verified, clock_confirmed, high_water_unix_ts, confirmed_unix_ts, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_peek_clock(const char *request_json);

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
 * is filled in from clock. All four counters in counters_since_last are required, and a field that is not known is an
 * error, so that nothing misspelled is signed as 0 or left out. Save data.seq as last_seq before the heartbeat is sent.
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
 * connected is false only if no connection was made, and then a status is an error. status is the HTTP status, if an answer arrived. Keep the
 * events and send them again.
 * Request JSON: { seq, connected, status? }
 * Response data: { last_seq }
 */
char *vigil_ffi_settle_failed_heartbeat(const char *request_json);

/**
 * Say which of the events that wait go into the next heartbeat, when there are more than fit in one. If an answer was
 * not acknowledged because of its time, the server may have what was sent or not. Everything then stays, and what
 * never went out goes first.
 * removed has the places of the events that left the list since the last call, each as it was when that event left.
 * Keep order for the next call, or order_after_refusal if the answer was not acknowledged because of its time. Neither
 * is saved.
 * Response data: { places, order, order_after_refusal, more_after_refusal }
 * Request JSON: { order?, removed?, len, room }
 */
char *vigil_ffi_choose_reports(const char *request_json);

/**
 * Say which events to ask Android's UsageStatsManager for, just before vigil_ffi_collect_android_usage.
 * reading: { wall_ms, monotonic_ms, boot_count, utc_offset_min, trusted_now, clock_confirmed? }, with trusted_now in seconds.
 * clock_confirmed is that of the clock. Without it, no new day begins for daily budgets.
 * Ask for the events from events_from_ms to reading.wall_ms, and hand on those of event_types.
 * Request JSON: { state?, reading }
 * Response data: { events_from_ms, event_types }
 */
char *vigil_ffi_plan_android_usage(const char *request_json);

/**
 * Count the time in apps since the last call. Save state before you send usage with a heartbeat, and keep it as it is.
 * Leave out access or events if Android does not give them. An empty list says that nothing happened.
 * state_lost says that there was a state and it cannot be read.
 * events: [{ type, time_ms, package, class, category? }], with ApplicationInfo.category
 * Request JSON: { state?, state_lost?, reading, access?, events? }
 * Response data: { state, usage, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_collect_android_usage(const char *request_json);

/**
 * Take over what the answer to a heartbeat says about its usage. Without a verified answer, leave out acknowledged and
 * usage_schema_version. trusted_now is the one of the reading that sent was made at. Save state.
 * Request JSON: { state, sent?, trusted_now, acknowledged?, usage_schema_version? }
 * Response data: { state }
 */
char *vigil_ffi_settle_android_usage(const char *request_json);

/**
 * Make entries of the device journal, and get what the device key has to sign for each. The library keeps no journal:
 * pass the text that was saved last, or leave journal out if there never was one. That is so for all four functions.
 * records: [{ type: "tamper_event", event } | { type: "usage_sample", usage } | { type: "heartbeat_tick",
 * monotonic_uptime_sec }]. ts is the wall clock in seconds. Above max_bytes, usage samples that were never sent are
 * merged and the entries after them are signed again.
 * An error with the code "journal_unusable" says that the text is damaged. Do not begin another one then.
 * Request JSON: { journal?, device_id, device_pk_b64, records, ts, max_bytes }
 * Response data: { draft_json, messages_b64 }
 */
char *vigil_ffi_prepare_journal_entries(const char *request_json);

/**
 * Check the signatures, one for each message, and get the journal with the entries. Save it before anything is sent.
 * Pass draft_json back exactly as it came, with the same journal.
 * Request JSON: { journal?, device_id, device_pk_b64, draft_json, signatures_b64 }
 * Response data: { journal }
 */
char *vigil_ffi_finish_journal_entries(const char *request_json);

/**
 * Get the oldest entries that the server has not acknowledged. Save journal, then send the body as a signed device
 * request. upload is null if nothing waits.
 * Request JSON: { journal?, device_id, device_pk_b64 }
 * Response data: { journal, upload: { path, body_b64, last_seq } | null }
 */
char *vigil_ffi_next_journal_upload(const char *request_json);

/**
 * Take the entries out that the server acknowledged. Save journal. If complete, there can be another upload.
 * Not needed if no answer arrived. answer is the body of it as text.
 * Request JSON: { journal?, device_id, device_pk_b64, last_seq, status, answer? }
 * Response data: { journal, complete }
 */
char *vigil_ffi_settle_journal_upload(const char *request_json);

/**
 * Say whether the number of other users and profiles on an Android phone has to be reported. Leave out count if Android
 * does not say. Queue the event before you save state.
 * Request JSON: { state?, count? }
 * Response data: { state, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_check_other_profiles(const char *request_json);

/**
 * Name the apps that an Android phone has to look at for vigil_ffi_check_apps.
 * Request JSON: { policy, state? }
 * If needs_usage is true, count with vigil_ffi_collect_android_usage just before the check, and hand its state on as usage.
 * Response data: { names, needs_usage }
 */
char *vigil_ffi_list_apps_to_check(const char *request_json);

/**
 * Say which apps an Android phone has to suspend and which to open again, and what to report.
 * apps has an entry { name, state, system?, persistent? } for each listed name. state is "absent", "open", "suspended" or "unknown".
 * Without a saved state, leave out state and add an entry for each suspended app.
 * roles is { phone?, messages?, launcher?, keyboards?, settings?, accessibility? }, each a list of names. Leave out what
 * Android does not say, because nothing new is suspended then.
 * 1. If data.grant_to_begin is not null, begin that use, save it, drop this answer and ask again.
 * 2. Queue the event, save data.state, and only then suspend data.suspend and open data.open.
 * 3. If there was something to do, look at the apps again and call this with that state and acted = true.
 * Check again after data.check_again_in_secs, because a grant has ended then, or blocked hours can begin or end.
 * clock_confirmed is that of the clock. utc_offset_min is by how many minutes local time is ahead of UTC at trusted_now.
 * Leave it out if Android does not say. Without one of the two, nobody knows what hour it is: an app with blocked hours
 * is not opened then, and from the second such check in a row on it is suspended.
 * Leave out usage if time in apps could not be read. A strict limit on use then counts as reached from the second such check on.
 * reads_limit_reports is from the last answer of vigil_ffi_verify_heartbeat_answer. Queue data.limit_report like the event.
 * Show data.notices of an answer without acted: { kind, minutes_left, closes }, with kind "ends_soon" or
 * "used_up" for a daily budget, "last_open" or "too_many_opens" for opens a day, and "too_soon" for a cool-down.
 * Also check again after data.check_budgets_in_secs seconds in which the phone was awake.
 * status is what the last report says, for the user: "no_rules", "in_place", "not_blocked" or "unknown".
 * Request JSON: { policy, grants?, grant_uses?, offline_opening?, trusted_now, clock_tampered?, clock_confirmed?, utc_offset_min?, usage?, reads_limit_reports?, state?, apps, roles, acted? }
 * Response data: { state, suspend, open, grant_to_begin, check_again_in_secs, check_budgets_in_secs, notices, limit_report: { tamper_kind, tamper_severity, tamper_metadata }, tamper_kind, tamper_severity, tamper_metadata, status }
 */
char *vigil_ffi_check_apps(const char *request_json);

/**
 * Add connections, udp and unreadable, which is how much unnamed, unnamed_udp and unreadable in vigil_ffi_relay_status rose
 * since the last call,
 * and say once a day what to report. Queue the event before you save state.
 * Request JSON: { state?, connections, udp?, unreadable?, trusted_now }
 * Response data: { state, tamper_kind, tamper_severity, tamper_metadata }
 */
char *vigil_ffi_count_unnamed_connections(const char *request_json);

/**
 * Make the body of a request to the moderator from what a person asks for. It opens nothing.
 * asked_for is { kind: "pause" }, { kind: "site", address, whole_site? } or { kind: "app", name }.
 * A refusal has a code: "no_reason", "reason_too_long", "key_in_reason", "not_a_website", "shared_domain", "not_an_app"
 * or "time".
 * Request JSON: { asked_for, secs, reason }
 * Response data: { request }
 */
char *vigil_ffi_prepare_access_request(const char *request_json);

/**
 * Say what a try to send a request came to. Leave out status if there was no answer.
 * data.result is "sent", "not_reached", "no_answer", "too_many" or "refused". After "no_answer", look at the requests
 * that the server lists before you send it again.
 * Request JSON: { connected, status? }
 * Response data: { result, try_again }
 */
char *vigil_ffi_settle_access_request(const char *request_json);

/**
 * Say how things stand with the requests that the server lists. One is "approved" only if its verified grant is in grants.
 * unconfirmed is { requested_scope, requested_ttl_s, first_try_at }, the request that got no answer.
 * awaited is a list of IDs, [] at first. Then news says which requests to tell the person about now, and which IDs to pass
 * as awaited the next time. Save those after you told the person.
 * Request JSON: { requests, grants?, grant_uses?, trusted_now, clock_tampered?, unconfirmed?, awaited? }
 * Response data: { requests: [{ id, asked_for, asked_secs, asked_at, state, ... }], has_arrived, news: { answered, awaited } }
 */
char *vigil_ffi_show_access_requests(const char *request_json);

/**
 * Check that the pinned server signed the answer for this device, and take over its time.
 * Pass answer as it arrived, with every field. request_body_b64 is the body_b64 of finish_heartbeat that was sent, and
 * answer_record what you saved, or {} at first. They go together. With them, the answer has to be the one to this very
 * heartbeat if the server signs that, and trusted time waits for a server whose clock was set back by a little. Save
 * data.answer_record with the clock. Without them, nothing of this is checked, as before.
 * Report everything in data.findings, besides what the clock says.
 * Forget the events and counters that were sent only if data.acknowledged is true. Treat an error like a failed
 * heartbeat, with its status.
 * The first answer after a restart can set trusted time back, if the wall clock was ahead. data.grant_uses then ends
 * sooner, as it does when trusted time has to wait, so save it with the clock. End everything else that you timed by trusted time data.set_back_secs sooner.
 * Send the next heartbeat after data.next_heartbeat_sec. heartbeat_interval_sec is the one of the verified policy, and
 * the server can only shorten it.
 * If the heartbeat had one_use_grants, pass use_report = { use_reports, trusted_now }: what is saved now, and the time of
 * vigil_ffi_report_grant_uses. Save data.use_reports then. data.reads_grant_uses says whether the next heartbeat may have
 * one_use_grants. An older server refuses such a heartbeat, so leave them out after a failure and after a restart.
 * Request JSON: { answer, device_id, server_pk_b64, clock, asked_at_monotonic_secs, answered_after_secs, wall_unix_ts, active_policy_version, heartbeat_interval_sec, grant_uses, request_body_b64?, answer_record?, use_report? }
 * Response data: { acknowledged, fetch_policy, fetch_grants, usage_schema_version, reads_grant_uses, reads_category_reports, reads_limit_reports, use_reports, next_heartbeat_sec, grant_uses, set_back_secs, answer_record, findings: [{ tamper_kind, tamper_severity, tamper_metadata }], + the data of check_clock }
 */
char *vigil_ffi_verify_heartbeat_answer(const char *request_json);

/**
 * Check that the pinned moderator signed a grant for this device, and that it is not over or used up.
 * envelope is an entry of the server's list, unchanged. Only data.grant may go to the evaluation functions, together
 * with the saved grant_uses. If data.records_use is true, the grant opens nothing before its use has begun:
 * 1. Evaluate with the grant and grant_uses. If something is blocked that the grant would open, data.grant_to_begin is
 *    its ID. It is null if no grant would, or if nothing is blocked.
 * 2. Call vigil_ffi_begin_grant_use for that grant and save data.grant_uses.
 * 3. Only if both worked, evaluate again with the saved uses. Otherwise the first answer stands.
 * Without grant_uses the evaluation functions do not look at single_use.
 * Request JSON: { envelope, moderator_pk_b64, device_id, grant_uses, trusted_now }
 * Response data: { grant, payload_sha256_hex, moderator_key_id, active, records_use }
 */
char *vigil_ffi_verify_grant(const char *request_json);

/**
 * Begin the use of a grant, or go on with it. The same checks are made again, and it must be valid now.
 * Save data.grant_uses before the grant opens anything. If that fails, keep blocking. While the clock counts as
 * tampered with, this is an error. trusted_now and clock_tampered are those of the decision.
 * Request JSON: { envelope, moderator_pk_b64, device_id, grant_uses, trusted_now, clock_tampered }
 * Response data: { grant_uses, ends_at }
 */
char *vigil_ffi_begin_grant_use(const char *request_json);

/**
 * Say what a heartbeat reports about the grants for one use: whether each was used, and when its use ends.
 * Call it when new grants were verified and before each heartbeat, with the verified grants that the device has now, and
 * save data.use_reports. A grant stays in it until the server has heard of it after its end.
 * Put data.one_use_grants into the heartbeat as it is, if it is not null and the server's last answer had
 * data.reads_grant_uses. A grant with null in it counts as not used, and one that is left out as unknown. So if this gives
 * an error, leave that out and report the problem. Never pass empty grant_uses instead.
 * not_saved has the IDs of the grants whose use could not be saved, until it is. use_reports begins with that of
 * vigil_ffi_verify_enrollment. Leave it out if none is saved or it cannot be read: the grants that began until now are then
 * left out until their use is saved.
 * Request JSON: { use_reports?, grant_uses, grants, not_saved, trusted_now }
 * Response data: { use_reports, one_use_grants }
 */
char *vigil_ffi_report_grant_uses(const char *request_json);

/*
 * The relay of a VPN tunnel. It takes the TCP and UDP packets of the apps, and connects or sends to a server only after
 * vigil_ffi_relay_decide allowed it. A UDP flow, from one address and port to another, is a connection here too. `relay` is a number from vigil_ffi_relay_start. With one that is wrong or old, the
 * JSON functions give an error with the code "no_relay". All of these may be called from any thread. A tunnel needs three:
 * - one hands each TCP packet, and each UDP packet that is no DNS query, from the tunnel to vigil_ffi_relay_packet_from_app;
 * - one writes what vigil_ffi_relay_next_packet returns to the tunnel;
 * - one gets the connections from vigil_ffi_relay_next_question and has each decided on. Without an answer within
 *   10 seconds, the connection ends.
 */

/**
 * Start a relay. mtu is that of the tunnel, from 1280 to 65535.
 * tunnel_addresses are those that exist only in the tunnel, such as that of its DNS server. The relay refuses connections
 * to them without a question, so that the system's own attempts at DNS over TLS there are not reported.
 * Request JSON: { mtu, tunnel_addresses? }
 * Response data: { relay }
 */
char *vigil_ffi_relay_start(const char *request_json);

/**
 * Wait for the next connection that needs a decision, for 60 seconds at most.
 * Request JSON: { relay, timeout_ms }
 * Response data: { connection }, which is null if there was none in time.
 */
char *vigil_ffi_relay_next_question(const char *request_json);

/**
 * Decide on a connection like vigil_ffi_evaluate_sni, and tell the relay. Rust fills in hostname, dst_ip, dst_port and
 * is_udp itself, and does not look at those of the caller. An error envelope refuses the connection.
 * If the app gave no name, all names that DNS answers gave for the address have to be allowed. data.sni is then the one that
 * decided. A connection can be asked about again once the app sent a name.
 * If data.grant_to_begin is not null, the connection still waits. Begin the use of that grant and call this again with
 * last_try, also if it could not be begun.
 * The error code "no_question" means that the connection ended or was answered already. It is nothing to report.
 * Request JSON: { relay, connection, last_try?, policy, grants?, grant_uses?, offline_opening?, domain_categories?, lists_blk_b64?, lists_blk_path?, trusted_now, clock_tampered? }
 */
char *vigil_ffi_relay_decide(const char *request_json);

/**
 * Refuse a connection, for a caller that has no policy.
 * Request JSON: { relay, connection }
 */
char *vigil_ffi_relay_refuse(const char *request_json);

/**
 * Have all open connections decided on again. Call it after each change of the policy, the grants or their uses.
 * Request JSON: { relay }
 */
char *vigil_ffi_relay_recheck(const char *request_json);

/**
 * What the relay does now, in numbers: open TCP connections, UDP flows (those refused lately included), and since the start those that were refused over the limit, those
 * that ended without a decision, the allowed ones to public addresses that no DNS answer named (TCP and UDP apart), the TCP
 * connections to public addresses that ended because what the app sent first could not be read, and
 * errors inside that ended all connections.
 * Request JSON: { relay }
 * Response data: { open, open_udp, over_limit, undecided, unnamed, unnamed_udp, unreadable, restarts }
 */
char *vigil_ffi_relay_status(const char *request_json);

/**
 * End a relay and all its connections. Every call that waits for it returns.
 * Request JSON: { relay }
 */
char *vigil_ffi_relay_stop(const char *request_json);

/**
 * Hand over a whole IP packet that an app sent. packet is borrowed for the call.
 * Returns 0, or -1 if there is no such relay.
 */
int32_t vigil_ffi_relay_packet_from_app(uint64_t relay, const uint8_t *packet, uint32_t length);

/**
 * Wait for the next IP packet for the apps, for 60 seconds at most, and copy it to buffer. capacity is at least the mtu.
 * Returns the length of the packet, 0 if none came in time, or -1 if there is no such relay or capacity is too small.
 */
int32_t vigil_ffi_relay_next_packet(uint64_t relay, uint8_t *buffer, uint32_t capacity, uint32_t timeout_ms);

/**
 * Release a UTF-8 JSON string returned by any `vigil_ffi_*` function.
 * Passing NULL is a safe no-op.
 */
void vigil_ffi_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* EXOKOMODO_VIGIL_FFI_H */
