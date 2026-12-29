use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, SINGLE_USE_SECS, ServerKeypair,
    StarterProfileKind, UnlistedSites, UnlistedSitesMode, build_starter_policy, sign_grant,
    sign_heartbeat_answer, sign_policy, sign_server_time, verify_device_request,
    verify_heartbeat_json,
};

use super::*;
use crate::tests::call_ffi;

const NOW: u64 = 1_797_532_800;
const DEVICE: &str = "dev_ffi_client";

type Function = unsafe extern "C" fn(*const c_char) -> *mut c_char;

fn accept(function: Function, request: &Value) -> Value {
    let mut answer = call_ffi(function, request);
    assert_eq!(answer["ok"], true, "{answer}");
    answer["data"].take()
}

fn refuse(function: Function, request: &Value, code: &str) -> Value {
    let answer = call_ffi(function, request);
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(answer["code"], code, "{answer}");
    assert_eq!(answer.get("data"), None);
    answer
}

/// `request` with one field replaced.
fn with(request: &Value, field: &str, value: impl Into<Value>) -> Value {
    let mut changed = request.clone();
    changed[field] = value.into();
    changed
}

fn decode(field: &Value) -> Vec<u8> {
    BASE64_STANDARD
        .decode(field.as_str().expect("text"))
        .expect("base64")
}

/// Sign as a platform's key store does: it gets the bytes and gives back 64 raw ones.
fn key_store_signs(key: &DeviceKeypair, message_b64: &Value) -> String {
    let signature = key.sign_raw(&decode(message_b64));
    BASE64_STANDARD.encode(URL_SAFE_NO_PAD.decode(signature).expect("base64url"))
}

fn assert_needs_every_field(function: Function, request: &Value) {
    for field in request.as_object().expect("object").keys() {
        let mut without = request.clone();
        without.as_object_mut().expect("object").remove(field);
        assert_eq!(call_ffi(function, &without)["ok"], false, "{field}");
    }
}

fn enrollment_answer(moderator: &ModeratorKeypair, server: &ServerKeypair) -> Value {
    json!({
        "device_id": DEVICE,
        "user_id": "usr_ffi",
        "moderator_pk_b64": moderator.public_key().to_base64url(),
        "moderator_key_id": moderator.key_id(),
        "server_pk_b64": server.public_key().to_base64url(),
        "offline_secret_b64": OfflineSecret::from_bytes([7; 32]).to_base64url(),
        "initial_policy": null,
        "server_unix_ts": NOW,
        "server_time_sig_ed25519": sign_server_time(server, DEVICE, NOW, 0),
    })
}

fn enrollment(moderator: &ModeratorKeypair, server: &ServerKeypair) -> Value {
    json!({
        "answer": enrollment_answer(moderator, server),
        "moderator_pk_b64": moderator.public_key().to_base64url(),
        "asked_at_monotonic_secs": 100,
        "answered_after_secs": 1,
        "wall_unix_ts": NOW,
    })
}

/// The clock of a device that has just enrolled.
fn enrolled_clock() -> Value {
    let request = enrollment(&ModeratorKeypair::generate(), &ServerKeypair::generate());
    accept(vigil_ffi_verify_enrollment, &request)["clock"].take()
}

fn check_clock(clock: &Value, monotonic_secs: u64, wall_unix_ts: u64) -> Value {
    accept(
        vigil_ffi_check_clock,
        &json!({ "clock": clock, "monotonic_secs": monotonic_secs, "wall_unix_ts": wall_unix_ts }),
    )
}

#[test]
fn an_enrollment_request_is_built_only_with_keys_that_can_be_pinned() {
    let device = DeviceKeypair::generate();
    let [moderator, second] = [(); 2].map(|()| ModeratorKeypair::generate());
    let keys = [&moderator, &second].map(|key| key.public_key().to_base64url());
    let request = json!({
        "enrollment_token": "token",
        "device_name": "phone",
        "platform": "android",
        "device_pk_b64": device.public_key().to_base64url(),
        "protection_tier": "TIER_1_STANDARD",
        "moderator_pk_b64": keys[0],
        "release_holder_pks_b64": keys,
        "release_threshold": 2,
    });
    let data = accept(vigil_ffi_prepare_enrollment, &request);
    assert_eq!(data["path"], "/api/v1/enroll");
    assert_eq!(data["only_one_holder"], false);
    assert_eq!(data["holders"]["holders"], json!(keys));
    let body: Value = serde_json::from_slice(&decode(&data["body_b64"])).expect("JSON");
    assert_eq!(
        body,
        json!({
            "enrollment_token": "token",
            "device_name": "phone",
            "platform": "android",
            "device_pk_b64": device.public_key().to_base64url(),
            "protection_tier": "TIER_1_STANDARD",
        })
    );
    let alone = with(&request, "release_holder_pks_b64", json!([keys[0]]));
    let data = accept(vigil_ffi_prepare_enrollment, &alone);
    assert_eq!(data["only_one_holder"], true);

    for (field, value, code) in [
        (
            "release_holder_pks_b64",
            json!([keys[1]]),
            "moderator_not_a_holder",
        ),
        ("release_threshold", json!(1), "invalid_holders"),
        ("release_threshold", json!(3), "invalid_holders"),
        ("device_pk_b64", json!("AAAA"), "invalid_key"),
        // The identity point, a weak key.
        (
            "device_pk_b64",
            json!(format!("AQ{}", "A".repeat(41))),
            "invalid_key",
        ),
        ("moderator_pk_b64", json!("AAAA"), "invalid_key"),
    ] {
        refuse(
            vigil_ffi_prepare_enrollment,
            &with(&request, field, value),
            code,
        );
    }
    assert_needs_every_field(vigil_ffi_prepare_enrollment, &request);
}

#[test]
fn an_enrollment_answer_needs_the_pinned_moderator_and_the_server_that_it_names() {
    let moderator = ModeratorKeypair::generate();
    let server = ServerKeypair::generate();
    let request = enrollment(&moderator, &server);
    let data = accept(vigil_ffi_verify_enrollment, &request);
    assert_eq!(data["device_id"], DEVICE);
    assert_eq!(data["user_id"], "usr_ffi");
    assert_eq!(data["server_pk_b64"], server.public_key().to_base64url());
    let short_id = data["device_short_id_hex"].as_str().expect("text");
    assert_eq!(
        crate::parse_hex_4(short_id).expect("hex"),
        device_short_id(DEVICE)
    );
    assert_eq!(data["initial_policy"], Value::Null);
    assert_eq!(data["trusted_now"], NOW);
    assert_eq!(data["clock_verified"], true);
    assert_eq!(data["tamper_kind"], Value::Null);

    let stranger = ModeratorKeypair::generate().public_key().to_base64url();
    refuse(
        vigil_ffi_verify_enrollment,
        &with(&request, "moderator_pk_b64", stranger),
        "wrong_key",
    );
    let answer = &request["answer"];
    for changed in [
        with(answer, "device_id", "dev_other"),
        with(answer, "server_unix_ts", NOW + 1),
        with(
            answer,
            "server_pk_b64",
            ServerKeypair::generate().public_key().to_base64url(),
        ),
    ] {
        refuse(
            vigil_ffi_verify_enrollment,
            &with(&request, "answer", changed),
            "invalid_signature",
        );
    }
    // A device whose own clock is wrong enrolls, and its clock counts as tampered with.
    let data = accept(
        vigil_ffi_verify_enrollment,
        &with(&request, "wall_unix_ts", NOW - 7_200),
    );
    assert_eq!(data["clock_tampered"], true);
    assert_eq!(data["clock_verified"], false);
    assert_eq!(data["trusted_now"], NOW);
    assert_needs_every_field(vigil_ffi_verify_enrollment, &request);
}

#[test]
fn a_first_policy_with_unlisted_sites_is_refused_when_it_is_verified() {
    let moderator = ModeratorKeypair::generate();
    let server = ServerKeypair::generate();
    let mut policy = build_starter_policy(
        StarterProfileKind::Standard,
        "pol_ffi",
        "usr_ffi",
        None,
        NOW,
        30,
    );
    for (unlisted_sites, ok) in [
        (None, true),
        (
            Some(UnlistedSites {
                mode: UnlistedSitesMode::KnownSites,
                list_sha256: "a".repeat(64),
                starts_at: None,
                part_hosts: Vec::new(),
                step_hosts: Vec::new(),
            }),
            false,
        ),
    ] {
        policy.unlisted_sites = unlisted_sites;
        let mut request = enrollment(&moderator, &server);
        let answer = &mut request["answer"];
        answer["initial_policy"] = json!(sign_policy(&policy, &moderator).expect("sign policy"));
        answer["server_time_sig_ed25519"] =
            sign_server_time(&server, DEVICE, NOW, policy.policy_version).into();
        // The token is used up, so the device learns who it is in both cases.
        let data = accept(vigil_ffi_verify_enrollment, &request);

        let verify = json!({
            "envelope": data["initial_policy"],
            "moderator_pk_b64": moderator.public_key().to_base64url(),
            "user_id": "usr_ffi",
            "device_id": DEVICE,
        });
        let answer = call_ffi(crate::vigil_ffi_verify_policy, &verify);
        assert_eq!(answer["ok"], ok, "{answer}");
        if !ok {
            let error = answer["error"].as_str().expect("error");
            assert!(error.contains("unlisted_sites"), "{error}");
        }
    }
}

#[test]
fn a_device_request_is_signed_outside_and_checked() {
    let device = DeviceKeypair::generate();
    let body = br#"{"events":[]}"#;
    let request = json!({
        "method": "POST",
        "path": "/api/v1/events",
        "timestamp": NOW,
        "body_b64": BASE64_STANDARD.encode(body),
    });
    let message = accept(vigil_ffi_prepare_device_request, &request);
    let mut finish = request.clone();
    finish["device_id"] = DEVICE.into();
    finish["device_pk_b64"] = device.public_key().to_base64url().into();
    finish["signature_b64"] = key_store_signs(&device, &message["message_b64"]).into();
    let data = accept(vigil_ffi_finish_device_request, &finish);
    let headers = &data["headers"];
    assert_eq!(headers["X-Device-Id"], DEVICE);
    assert_eq!(headers["X-Device-Timestamp"], NOW.to_string());
    verify_device_request(
        device.public_key(),
        "POST",
        "/api/v1/events",
        NOW,
        body,
        headers["X-Device-Signature"].as_str().expect("text"),
    )
    .expect("the server accepts it");

    let other = DeviceKeypair::generate();
    for (field, value) in [
        ("device_pk_b64", json!(other.public_key().to_base64url())),
        (
            "signature_b64",
            json!(key_store_signs(&other, &message["message_b64"])),
        ),
        ("signature_b64", json!("")),
        ("timestamp", json!(NOW + 1)),
        ("path", json!("/api/v1/heartbeat")),
        ("method", json!("GET")),
        ("body_b64", json!("")),
    ] {
        refuse(
            vigil_ffi_finish_device_request,
            &with(&finish, field, value),
            "invalid_signature",
        );
    }
    let not_base64 = with(&request, "body_b64", "!");
    let answer = call_ffi(vigil_ffi_prepare_device_request, &not_base64);
    assert_eq!(answer["ok"], false);
}

fn heartbeat_request(clock: &Value) -> Value {
    json!({
        "last_seq": 41,
        "clock": clock,
        "heartbeat": {
            "device_id": DEVICE,
            "device_unix_ts": NOW,
            "monotonic_uptime_sec": 100,
            "active_policy_version": 3,
            "active_policy_sha256": "",
            "platform": "android",
            "os_version": "16",
            "client_version": "0.3.0",
            "protection_tier": "TIER_1_STANDARD",
            // The caller cannot vouch for its own clock.
            "health_flags": { "dns_proxy_active": true, "clock_verified": true },
            "counters_since_last": {
                "dns_queries_total": 9,
                "dns_blocked": 1,
                "sni_blocked": 0,
                "bypass_attempts_blocked": 0,
            },
            "events": [{
                "event_id": "evt_1",
                "ts": NOW,
                "severity": "HIGH_TAMPER",
                "kind": "CLOCK_TAMPER",
                "metadata": { "ratio": 1.0 },
            }],
        },
    })
}

#[test]
fn a_heartbeat_is_signed_outside_and_checked() {
    let device = DeviceKeypair::generate();
    let request = heartbeat_request(&enrolled_clock());
    let prepared = accept(vigil_ffi_prepare_heartbeat, &request);
    assert_eq!(prepared["seq"], 42);
    let finish = json!({
        "payload_json": prepared["payload_json"],
        "device_pk_b64": device.public_key().to_base64url(),
        "signature_b64": key_store_signs(&device, &prepared["message_b64"]),
    });
    let data = accept(vigil_ffi_finish_heartbeat, &finish);
    assert_eq!(data["path"], "/api/v1/heartbeat");
    let body: Value = serde_json::from_slice(&decode(&data["body_b64"])).expect("JSON");
    verify_heartbeat_json(&body, device.public_key()).expect("the server accepts it");
    assert_eq!(body["seq"], 42);
    assert_eq!(body["events"][0]["event_id"], "evt_1");
    // What was not measured is left out, and never filled in.
    assert_eq!(
        body["health_flags"],
        json!({ "dns_proxy_active": true, "clock_verified": true })
    );

    let other = DeviceKeypair::generate();
    let renumbered = finish["payload_json"]
        .as_str()
        .expect("text")
        .replace("\"seq\":42", "\"seq\":43");
    for (field, value) in [
        ("payload_json", renumbered),
        ("device_pk_b64", other.public_key().to_base64url()),
        (
            "signature_b64",
            key_store_signs(&other, &prepared["message_b64"]),
        ),
        // A signature over a device request does not pass for one over a heartbeat.
        ("signature_b64", {
            let message = accept(
                vigil_ffi_prepare_device_request,
                &json!({ "method": "POST", "path": "/api/v1/heartbeat", "timestamp": NOW }),
            );
            key_store_signs(&device, &message["message_b64"])
        }),
    ] {
        refuse(
            vigil_ffi_finish_heartbeat,
            &with(&finish, field, value),
            "invalid_signature",
        );
    }
    assert_needs_every_field(vigil_ffi_finish_heartbeat, &finish);
}

#[test]
fn a_heartbeat_tells_only_what_the_clock_shows_and_loses_no_field() {
    let clock = enrolled_clock();
    let moved = check_clock(&clock, 160, NOW - 3_600);
    assert_eq!(moved["tamper_kind"], "CLOCK_TAMPER");
    let restarted = accept(
        vigil_ffi_resume_clock,
        &json!({ "high_water_unix_ts": NOW, "confirmed_unix_ts": NOW, "monotonic_secs": 3, "wall_unix_ts": NOW + 60 }),
    );
    for unverified in [&moved["clock"], &restarted["clock"]] {
        let prepared = accept(vigil_ffi_prepare_heartbeat, &heartbeat_request(unverified));
        let payload = prepared["payload_json"].as_str().expect("text");
        let payload: Value = serde_json::from_str(payload).expect("JSON");
        assert_eq!(payload["health_flags"]["clock_verified"], false);
    }

    let request = heartbeat_request(&clock);
    assert_needs_every_field(vigil_ffi_prepare_heartbeat, &request);
    for field in request["heartbeat"].as_object().expect("object").keys() {
        let mut heartbeat = request["heartbeat"].clone();
        heartbeat.as_object_mut().expect("object").remove(field);
        let answer = call_ffi(
            vigil_ffi_prepare_heartbeat,
            &with(&request, "heartbeat", heartbeat),
        );
        assert_eq!(answer["ok"], false, "{field}");
    }
    let mut incomplete = Vec::new();
    for counter in COUNTERS {
        let mut heartbeat = request["heartbeat"].clone();
        let counters = heartbeat["counters_since_last"].as_object_mut();
        counters.expect("object").remove(counter);
        incomplete.push(heartbeat);
    }
    for place in [
        "",
        "/health_flags",
        "/counters_since_last",
        "/events/0",
        "/usage",
    ] {
        let mut heartbeat = request["heartbeat"].clone();
        heartbeat["usage"] = json!({ "records": [], "hours": [] });
        let known = with(&request, "heartbeat", heartbeat.clone());
        accept(vigil_ffi_prepare_heartbeat, &known);
        heartbeat.pointer_mut(place).expect("place")["misspelled"] = 1.into();
        incomplete.push(heartbeat);
    }
    for heartbeat in incomplete {
        let changed = with(&request, "heartbeat", heartbeat);
        let answer = call_ffi(vigil_ffi_prepare_heartbeat, &changed);
        assert_eq!(answer["ok"], false, "{changed}");
    }
    let unknown = with(&request, "misspelled", 1);
    assert_eq!(call_ffi(vigil_ffi_prepare_heartbeat, &unknown)["ok"], false);
    let last = with(&request, "last_seq", u64::MAX);
    assert_eq!(call_ffi(vigil_ffi_prepare_heartbeat, &last)["ok"], false);
}

#[test]
fn a_sequence_number_is_used_again_only_if_the_server_cannot_have_it() {
    for (connected, status, last_seq) in [
        (false, None, 41),
        (true, None, 42),
        (true, Some(400), 41),
        (true, Some(409), 42),
        (true, Some(503), 42),
        // Answered, and the time in the answer had a wrong signature.
        (true, Some(200), 42),
    ] {
        let data = accept(
            vigil_ffi_settle_failed_heartbeat,
            &json!({ "seq": 42, "connected": connected, "status": status }),
        );
        assert_eq!(data["last_seq"], last_seq, "{connected} {status:?}");
    }
    let unknown = call_ffi(vigil_ffi_settle_failed_heartbeat, &json!({ "seq": 42 }));
    assert_eq!(unknown["ok"], false);
    let contradiction = json!({ "seq": 42, "connected": false, "status": 503 });
    let answer = call_ffi(vigil_ffi_settle_failed_heartbeat, &contradiction);
    assert_eq!(answer["ok"], false);
}

fn heartbeat_answer(server: &ServerKeypair, device_id: &str, server_unix_ts: u64) -> Value {
    json!({
        "server_unix_ts": server_unix_ts,
        "latest_policy_version": 4,
        "pending_grant_ids": ["grt_1"],
        "server_time_sig_ed25519": sign_server_time(server, device_id, server_unix_ts, 4),
        "usage_schema_version": 2,
    })
}

#[test]
fn a_heartbeat_answer_needs_the_pinned_server_and_a_time_from_after_the_request() {
    let server = ServerKeypair::generate();
    let clock = enrolled_clock();
    let request = json!({
        "answer": heartbeat_answer(&server, DEVICE, NOW + 600),
        "device_id": DEVICE,
        "server_pk_b64": server.public_key().to_base64url(),
        "clock": check_clock(&clock, 700, NOW + 600)["clock"],
        "asked_at_monotonic_secs": 700,
        "answered_after_secs": 0,
        "wall_unix_ts": NOW + 600,
        "active_policy_version": 3,
        "heartbeat_interval_sec": 900,
        "grant_uses": {},
    });
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["fetch_policy"], true);
    assert_eq!(data["fetch_grants"], true);
    assert_eq!(data["usage_schema_version"], 2);
    assert_eq!(data["trusted_now"], NOW + 600);
    assert_eq!(data["clock_verified"], true);
    let current = with(&request, "active_policy_version", 4);
    let data = accept(vigil_ffi_verify_heartbeat_answer, &current);
    assert_eq!(data["fetch_policy"], false);
    assert_eq!(data["next_heartbeat_sec"], 900);
    // The server can ask for a shorter wait only, and not for one below a minute.
    for (asked, wait) in [(60, 60), (0, 60), (86_400, 900)] {
        let answer = with(&request["answer"], "next_heartbeat_sec", asked);
        let data = accept(
            vigil_ffi_verify_heartbeat_answer,
            &with(&request, "answer", answer),
        );
        assert_eq!(data["next_heartbeat_sec"], wait, "{asked}");
    }

    let stranger = ServerKeypair::generate();
    let good = &request["answer"];
    for (field, value) in [
        (
            "answer",
            heartbeat_answer(&stranger, DEVICE, NOW + 600), // the wrong key
        ),
        (
            "answer",
            heartbeat_answer(&server, "dev_other", NOW + 600), // another device
        ),
        ("answer", with(good, "server_unix_ts", NOW + 601)),
        ("answer", with(good, "latest_policy_version", 3)),
        ("server_pk_b64", json!(stranger.public_key().to_base64url())),
        ("device_id", json!("dev_other")),
    ] {
        refuse(
            vigil_ffi_verify_heartbeat_answer,
            &with(&request, field, value),
            "invalid_signature",
        );
    }

    // An earlier answer again, with and without a look at the clock before the request.
    let earlier = with(
        &request,
        "answer",
        heartbeat_answer(&server, DEVICE, NOW + 60),
    );
    let mut earlier = earlier;
    earlier["answer"]["next_heartbeat_sec"] = json!(60);
    for replayed in [earlier.clone(), with(&earlier, "clock", clock)] {
        let data = accept(vigil_ffi_verify_heartbeat_answer, &replayed);
        assert_eq!(data["acknowledged"], false);
        assert_eq!(
            data["next_heartbeat_sec"], 900,
            "it does not say what is wanted now"
        );
        assert_eq!(data["clock_tampered"], true);
        assert_eq!(data["clock_verified"], false);
        // The answer to the enrollment took a second, and the anchor lies two after it.
        assert_eq!(data["trusted_now"], NOW + 597);
        assert_eq!(data["tamper_kind"], "CLOCK_TAMPER");
        assert_eq!(data["tamper_metadata"]["reason"], "trusted_time_regression");
    }
    assert_needs_every_field(vigil_ffi_verify_heartbeat_answer, &request);
}

fn answered(server: &ServerKeypair, clock: &Value, asked_at: u64, server_unix_ts: u64) -> Value {
    json!({
        "answer": heartbeat_answer(server, DEVICE, server_unix_ts),
        "device_id": DEVICE,
        "server_pk_b64": server.public_key().to_base64url(),
        "clock": clock,
        "asked_at_monotonic_secs": asked_at,
        "answered_after_secs": 5,
        "wall_unix_ts": server_unix_ts,
        "active_policy_version": 4,
        "heartbeat_interval_sec": 900,
        "grant_uses": {},
    })
}

/// `request` with an answer that the server signed as the one to `body`, for `device_id`.
fn signed_whole(request: &Value, server: &ServerKeypair, device_id: &str, body: &[u8]) -> Value {
    let mut answer = serde_json::from_value(request["answer"].clone()).expect("answer");
    sign_heartbeat_answer(server, device_id, body, &mut answer).expect("sign");
    let mut request = with(
        request,
        "answer",
        serde_json::to_value(answer).expect("json"),
    );
    request["request_body_b64"] = json!(BASE64_STANDARD.encode(BODY));
    request["answer_record"] = json!({});
    request
}

/// The body of the heartbeat that was sent.
const BODY: &[u8] = b"{\"seq\":7}";

#[test]
fn a_whole_answer_counts_only_for_the_heartbeat_that_was_sent() {
    let server = ServerKeypair::generate();
    let clock = check_clock(&enrolled_clock(), 700, NOW + 600)["clock"].clone();
    let plain = answered(&server, &clock, 700, NOW + 600);
    let request = signed_whole(&plain, &server, DEVICE, BODY);
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["findings"], json!([]));
    assert_eq!(data["answer_record"]["signs_answers"], true);

    let stranger = ServerKeypair::generate();
    let mut unknown_field = request.clone();
    unknown_field["answer"]["from_a_later_version"] = json!(true);
    let mut changed = request.clone();
    changed["answer"]["pending_grant_ids"] = json!([]);
    let mut wrong_key = signed_whole(&plain, &stranger, DEVICE, BODY);
    wrong_key["answer"]["server_time_sig_ed25519"] =
        plain["answer"]["server_time_sig_ed25519"].clone();
    for refused in [
        signed_whole(&plain, &server, DEVICE, b"{\"seq\":6}"),
        signed_whole(&plain, &server, "dev_other", BODY),
        wrong_key,
        changed,
        unknown_field,
    ] {
        refuse(
            vigil_ffi_verify_heartbeat_answer,
            &refused,
            "invalid_signature",
        );
    }

    // An older shim passes neither, and gets what it got before. One without the other is a mistake.
    for (field, other) in [
        ("request_body_b64", "answer_record"),
        ("answer_record", "request_body_b64"),
    ] {
        let mut older = request.clone();
        older.as_object_mut().expect("object").remove(field);
        assert_eq!(
            call_ffi(vigil_ffi_verify_heartbeat_answer, &older)["ok"],
            false
        );
        older.as_object_mut().expect("object").remove(other);
        let data = accept(vigil_ffi_verify_heartbeat_answer, &older);
        assert_eq!(data["acknowledged"], true);
        assert_eq!(data["answer_record"], Value::Null);
    }
    let mut unreadable = request.clone();
    unreadable["answer"] = json!("a secret");
    let refusal = call_ffi(vigil_ffi_verify_heartbeat_answer, &unreadable);
    assert_eq!(refusal["ok"], false);
    assert!(!refusal.to_string().contains("a secret"));
}

#[test]
fn trusted_time_waits_for_a_server_whose_clock_was_set_back_by_a_little() {
    let server = ServerKeypair::generate();
    let clock = check_clock(&enrolled_clock(), 700, NOW + 600)["clock"].clone();
    let back = |server_unix_ts: u64, record: &Value| {
        let request = answered(&server, &clock, 700, server_unix_ts);
        let mut request = signed_whole(&request, &server, DEVICE, BODY);
        request["answer_record"] = record.clone();
        request["grant_uses"] = json!({ "grt_1": NOW + 1_000 });
        accept(vigil_ffi_verify_heartbeat_answer, &request)
    };
    let data = back(NOW + 397, &json!({}));
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["clock_tampered"], false);
    assert_eq!(data["trusted_now"], NOW + 597);
    assert_eq!(data["set_back_secs"], 200);
    assert_eq!(data["grant_uses"], json!({ "grt_1": NOW + 800 }));
    assert_eq!(data["findings"][0]["tamper_kind"], "CLOCK_TAMPER");
    assert_eq!(data["findings"][0]["tamper_severity"], "HIGH_TAMPER");
    assert_eq!(data["findings"][0]["tamper_metadata"]["set_back_secs"], 200);

    // What was followed before counts.
    let data = back(NOW + 397, &data["answer_record"]);
    assert_eq!(data["clock_tampered"], true);
    assert_eq!(data["trusted_now"], NOW + 597);
    assert_eq!(data["set_back_secs"], 0);
    assert_eq!(data["answer_record"]["followed_back_secs"], 200);
}

#[test]
fn a_server_that_stops_signing_its_answers_is_a_finding_once() {
    let server = ServerKeypair::generate();
    let clock = check_clock(&enrolled_clock(), 700, NOW + 600)["clock"].clone();
    let mut request = answered(&server, &clock, 700, NOW + 600);
    request["request_body_b64"] = json!(BASE64_STANDARD.encode(BODY));
    request["answer_record"] = json!({ "signs_answers": true });
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["findings"].as_array().map(Vec::len), Some(1));
    request["answer_record"] = data["answer_record"].clone();
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["findings"], json!([]));
}

#[test]
fn decisions_during_a_heartbeat_do_not_make_its_answer_look_old() {
    let server = ServerKeypair::generate();
    let asked = check_clock(&enrolled_clock(), 700, NOW + 600);
    let look = |function| {
        let request = json!({
            "clock": asked["clock"], "monotonic_secs": 704, "wall_unix_ts": NOW + 604,
        });
        accept(function, &request)
    };
    // The server read its clock as soon as it was asked, and its answer takes five seconds.
    let peeked = look(vigil_ffi_peek_clock);
    assert_eq!(peeked["clock_tampered"], false);
    assert_eq!(peeked["trusted_now"], NOW + 601);
    let answer = answered(&server, &peeked["clock"], 700, NOW + 600);
    let data = accept(vigil_ffi_verify_heartbeat_answer, &answer);
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["clock_verified"], true);

    let checked = look(vigil_ffi_check_clock);
    let answer = answered(&server, &checked["clock"], 700, NOW + 600);
    let data = accept(vigil_ffi_verify_heartbeat_answer, &answer);
    assert_eq!(data["acknowledged"], false, "why there is a peek");

    // A wall clock that is far off is remembered all the same.
    let request = |clock: &Value, wall_unix_ts: u64| json!({ "clock": clock, "monotonic_secs": 704, "wall_unix_ts": wall_unix_ts });
    let moved = accept(
        vigil_ffi_peek_clock,
        &request(&asked["clock"], NOW + 86_400),
    );
    assert_eq!(moved["tamper_kind"], "CLOCK_TAMPER");
    let right_again = check_clock(&moved["clock"], 705, NOW + 605);
    assert_eq!(right_again["clock_tampered"], true);
    assert_needs_every_field(vigil_ffi_peek_clock, &request(&asked["clock"], NOW + 604));
}

#[test]
fn the_server_sets_a_fast_clock_right_after_a_restart() {
    let server = ServerKeypair::generate();
    let resumed = accept(
        vigil_ffi_resume_clock,
        &json!({
            "high_water_unix_ts": NOW,
            "confirmed_unix_ts": NOW,
            "monotonic_secs": 3,
            "wall_unix_ts": NOW + 100,
        }),
    );
    assert_eq!(resumed["clock_confirmed"], false);
    assert_eq!(resumed["high_water_unix_ts"], NOW + 100);
    assert_eq!(resumed["confirmed_unix_ts"], NOW);
    let mut request = answered(&server, &resumed["clock"], 3, NOW + 45);
    request["grant_uses"] = json!({ "grt_1": NOW + 1_000 });
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["clock_verified"], true);
    assert_eq!(data["trusted_now"], NOW + 45);
    assert_eq!(data["high_water_unix_ts"], NOW + 45);
    assert_eq!(data["clock_confirmed"], true);
    assert_eq!(data["confirmed_unix_ts"], NOW + 45);
    assert_eq!(data["set_back_secs"], 60);
    assert_eq!(data["grant_uses"], json!({ "grt_1": NOW + 940 }));

    let old = answered(&server, &resumed["clock"], 3, NOW - 1);
    let data = accept(vigil_ffi_verify_heartbeat_answer, &old);
    assert_eq!(data["acknowledged"], false);
    assert_eq!(data["clock_tampered"], true);
    assert_eq!(data["set_back_secs"], 0);
}

#[test]
fn an_error_quotes_nothing_from_the_request() {
    let moderator = ModeratorKeypair::generate();
    let secret = OfflineSecret::from_bytes([7; 32]).to_base64url();
    // Different each time, as a token is.
    let token = format!("token_{}", moderator.key_id());
    let good = enrollment(&moderator, &ServerKeypair::generate());
    let as_text = with(&good, "answer", good["answer"].to_string());
    let as_time = with(&good, "wall_unix_ts", secret.as_str());
    let damaged = with(
        &good,
        "answer",
        with(&good["answer"], "offline_secret_b64", format!("{secret}!")),
    );
    let offline = json!({
        "device_id": DEVICE,
        "device_short_id_hex": "AABBCCDD",
        "offline_secret_encoded": format!("{secret}!"),
        "challenge": "",
        "response_code": "",
        "now_secs": NOW,
    });
    let calls: [(Function, Value); 9] = [
        (vigil_ffi_verify_enrollment, as_text),
        (vigil_ffi_verify_enrollment, as_time),
        (vigil_ffi_verify_enrollment, damaged),
        (vigil_ffi_verify_enrollment, json!(secret)),
        (vigil_ffi_prepare_enrollment, json!(token)),
        (
            vigil_ffi_prepare_enrollment,
            json!({ "release_threshold": token }),
        ),
        (
            vigil_ffi_verify_heartbeat_answer,
            json!({ "answer": secret }),
        ),
        (
            crate::vigil_ffi_verify_offline_response,
            with(&offline, "now_secs", secret.as_str()),
        ),
        (crate::vigil_ffi_verify_offline_response, offline),
    ];
    for (function, request) in calls {
        let answer = call_ffi(function, &request);
        assert_eq!(answer["ok"], false);
        let text = answer.to_string();
        for private in [&secret, &token] {
            assert!(!text.contains(private.as_str()), "{text}");
        }
        assert!(!text.contains("symbol"), "a part of the secret: {text}");
    }
    let mut heartbeat = heartbeat_request(&enrolled_clock());
    heartbeat["heartbeat"]["device_unix_ts"] = token.as_str().into();
    let mut grant = grant_request(&grant(GrantScope::TravelWindow), &moderator);
    grant["envelope"] = token.as_str().into();
    for (function, request) in [
        (vigil_ffi_prepare_heartbeat as Function, heartbeat),
        (vigil_ffi_verify_grant, grant),
    ] {
        let answer = call_ffi(function, &request);
        assert_eq!(answer["ok"], false);
        assert!(!answer.to_string().contains(&token), "{answer}");
    }
}

#[test]
fn awkward_decimals_in_an_event_keep_the_signature() {
    let device = DeviceKeypair::generate();
    let mut request = heartbeat_request(&enrolled_clock());
    // Decimals whose bits are spread as in random numbers, over small and large values.
    let mut bits = 0x9E37_79B9_7F4A_7C15_u64;
    let decimals: Vec<f64> = std::iter::repeat_with(|| {
        bits ^= bits << 13;
        bits ^= bits >> 7;
        bits ^= bits << 17;
        f64::from_bits(bits)
    })
    .filter(|number| number.is_finite())
    .take(2_000)
    .collect();
    request["heartbeat"]["events"][0]["metadata"] = json!({
        "decimals": decimals,
        "more": [0.1, 1e-7, 1e21, 5e-324, -0.0, 0.000_001_234_567_890_123_45],
    });
    let prepared = accept(vigil_ffi_prepare_heartbeat, &request);
    let finish = json!({
        "payload_json": prepared["payload_json"],
        "device_pk_b64": device.public_key().to_base64url(),
        "signature_b64": key_store_signs(&device, &prepared["message_b64"]),
    });
    let data = accept(vigil_ffi_finish_heartbeat, &finish);
    let body: Value = serde_json::from_slice(&decode(&data["body_b64"])).expect("JSON");
    verify_heartbeat_json(&body, device.public_key()).expect("the server accepts it");
}

#[test]
fn a_changed_clock_is_found_and_trusted_time_does_not_follow_it() {
    let clock = enrolled_clock();
    let fine = check_clock(&clock, 160, NOW + 60);
    assert_eq!(fine["clock_tampered"], false);
    // The answer took a second, and the anchor lies two after it.
    assert_eq!(fine["trusted_now"], NOW + 57);

    for (monotonic_secs, wall_unix_ts, trusted_now) in [
        (3_700, NOW, NOW + 3_597),
        (160, NOW + 86_400, NOW + 57),
        // The device was started again, and did not go through `vigil_ffi_resume_clock`.
        (5, NOW + 60, NOW),
    ] {
        let found = check_clock(&clock, monotonic_secs, wall_unix_ts);
        assert_eq!(found["clock_tampered"], true);
        assert_eq!(found["trusted_now"], trusted_now);
        assert_eq!(found["tamper_severity"], "HIGH_TAMPER");
        assert_eq!(found["tamper_metadata"]["detected_wall_ts"], wall_unix_ts);
        // Setting it right again does not hide that.
        let later = check_clock(&found["clock"], monotonic_secs + 60, trusted_now + 60);
        assert_eq!(later["clock_tampered"], true);
    }

    let resume = json!({
        "high_water_unix_ts": NOW,
        "confirmed_unix_ts": NOW,
        "monotonic_secs": 3,
        "wall_unix_ts": NOW + 60,
    });
    let data = accept(vigil_ffi_resume_clock, &resume);
    assert_eq!(data["clock_tampered"], false);
    assert_eq!(data["clock_verified"], false);
    let data = accept(
        vigil_ffi_resume_clock,
        &with(&resume, "wall_unix_ts", NOW - 1),
    );
    assert_eq!(data["clock_tampered"], true);
    assert_eq!(data["trusted_now"], NOW);
    assert_needs_every_field(vigil_ffi_resume_clock, &resume);
    let check = json!({ "clock": clock, "monotonic_secs": 1, "wall_unix_ts": NOW });
    assert_needs_every_field(vigil_ffi_check_clock, &check);
}

fn grant(scope: GrantScope) -> UnlockGrant {
    UnlockGrant {
        grant_id: "grt_ffi".to_owned(),
        device_id: DEVICE.to_owned(),
        issued_by_moderator_id: "mod_ffi".to_owned(),
        scope,
        reason: String::new(),
        not_before: NOW,
        expires_at: NOW + 10 * SINGLE_USE_SECS,
        single_use: true,
    }
}

fn grant_request(grant: &UnlockGrant, signer: &ModeratorKeypair) -> Value {
    json!({
        "envelope": sign_grant(grant, signer).expect("sign grant"),
        "moderator_pk_b64": signer.public_key().to_base64url(),
        "device_id": DEVICE,
        "grant_uses": {},
        "trusted_now": NOW,
        "clock_tampered": false,
    })
}

#[test]
fn a_grant_needs_the_pinned_moderator_this_device_and_its_time() {
    let moderator = ModeratorKeypair::generate();
    let site = grant(GrantScope::AllowDomain("docs.example.test".to_owned()));
    let request = grant_request(&site, &moderator);
    let data = accept(vigil_ffi_verify_grant, &request);
    assert_eq!(data["grant"], json!(site));
    assert_eq!(data["active"], true);
    assert_eq!(data["records_use"], true);
    assert_eq!(data["moderator_key_id"], moderator.key_id());

    // A grant for later is kept, and opens nothing yet.
    let early = with(&request, "trusted_now", NOW - 1);
    assert_eq!(accept(vigil_ffi_verify_grant, &early)["active"], false);
    refuse(vigil_ffi_begin_grant_use, &early, "not_yet_valid");

    let stranger = ModeratorKeypair::generate();
    let mut disguised = grant_request(&site, &stranger)["envelope"].clone();
    disguised["moderator_key_id"] = moderator.key_id().into();
    let release = grant_request(&grant(GrantScope::Unenroll), &moderator);
    for function in [
        vigil_ffi_verify_grant as Function,
        vigil_ffi_begin_grant_use,
    ] {
        for (field, value, code, reported) in [
            (
                "envelope",
                grant_request(&site, &stranger)["envelope"].clone(),
                "wrong_key",
                true,
            ),
            ("envelope", disguised.clone(), "invalid_signature", true),
            ("envelope", json!({}), "unreadable", true),
            (
                "envelope",
                release["envelope"].clone(),
                "needs_cosigned_release",
                true,
            ),
            ("device_id", json!("dev_other"), "another_device", false),
            ("trusted_now", json!(site.expires_at + 1), "expired", false),
            (
                "grant_uses",
                json!({ "grt_ffi": NOW - 1 }),
                "already_used",
                false,
            ),
        ] {
            let refusal = refuse(function, &with(&request, field, value.clone()), code);
            if reported {
                assert_eq!(refusal["tamper_kind"], "POLICY_ROLLBACK_ATTEMPT");
                assert_eq!(refusal["tamper_severity"], "HIGH_TAMPER");
                assert_eq!(refusal["tamper_metadata"]["reason"], "grant_not_applied");
                let digest = &refusal["tamper_metadata"]["grant_payload_sha256"];
                assert_eq!(digest.is_string(), value.get("payload_jcs").is_some());
                if value["payload_jcs"] == request["envelope"]["payload_jcs"] {
                    assert_eq!(digest, &data["payload_sha256_hex"]);
                }
            } else {
                assert_eq!(refusal.get("tamper_kind"), None, "{code}");
            }
        }
    }
    assert_needs_every_field(vigil_ffi_begin_grant_use, &request);
    let mut request = request;
    request["clock_tampered"] = true.into();
    refuse(vigil_ffi_begin_grant_use, &request, "clock_tampered");
    request
        .as_object_mut()
        .expect("object")
        .remove("clock_tampered");
    assert_needs_every_field(vigil_ffi_verify_grant, &request);
}

#[test]
fn a_single_use_grant_works_for_one_use() {
    let moderator = ModeratorKeypair::generate();
    let site = grant(GrantScope::AllowDomain("docs.example.test".to_owned()));
    let request = grant_request(&site, &moderator);
    let ends_at = NOW + SINGLE_USE_SECS;
    let begun = accept(vigil_ffi_begin_grant_use, &request);
    assert_eq!(begun["ends_at"], ends_at);
    assert_eq!(begun["grant_uses"], json!({ "grt_ffi": ends_at }));

    let request = with(&request, "grant_uses", begun["grant_uses"].clone());
    let last = with(&request, "trusted_now", ends_at);
    let again = accept(vigil_ffi_begin_grant_use, &last);
    assert_eq!(again["ends_at"], ends_at, "the same use goes on");
    let over = with(&request, "trusted_now", ends_at + 1);
    refuse(vigil_ffi_verify_grant, &over, "already_used");
    refuse(vigil_ffi_begin_grant_use, &over, "already_used");

    let many = UnlockGrant {
        single_use: false,
        ..site
    };
    let request = grant_request(&many, &moderator);
    let data = accept(vigil_ffi_begin_grant_use, &request);
    assert_eq!(data["grant_uses"], json!({}));
    assert_eq!(data["ends_at"], many.expires_at);
}

/// What a device has saved that reports on these grants, by ID and expiry.
fn reports_of(grants: &[(&str, u64)]) -> Value {
    let grants: serde_json::Map<_, _> = grants
        .iter()
        .map(|(id, expires_at)| {
            let grant = json!({ "expires_at": expires_at, "unsure": false });
            ((*id).to_owned(), grant)
        })
        .collect();
    json!({ "grants": grants, "unsure_until": 0 })
}

#[test]
fn a_heartbeat_names_the_grants_for_one_use_and_whether_each_was_used() {
    let site = |id: &str| UnlockGrant {
        grant_id: id.to_owned(),
        ..grant(GrantScope::AllowDomain("docs.example.test".to_owned()))
    };
    let lasting = UnlockGrant {
        single_use: false,
        ..site("grt_lasting")
    };
    let request = json!({
        "use_reports": reports_of(&[]),
        "grant_uses": { "grt_used": NOW + 60 },
        "grants": [site("grt_used"), site("grt_waiting"), lasting],
        "not_saved": [],
        "trusted_now": NOW,
    });
    let data = accept(vigil_ffi_report_grant_uses, &request);
    let expires_at = NOW + 10 * SINGLE_USE_SECS;
    let reports = reports_of(&[("grt_used", expires_at), ("grt_waiting", expires_at)]);
    let report = json!({ "grt_used": NOW + 60, "grt_waiting": null });
    assert_eq!(data["use_reports"], reports);
    assert_eq!(data["one_use_grants"], report);

    // They are named as well once the device does not have them any more.
    let mut later = with(&request, "use_reports", reports.clone());
    later["grants"] = json!([]);
    later["trusted_now"] = json!(expires_at + 1);
    let data = accept(vigil_ffi_report_grant_uses, &later);
    assert_eq!(data["one_use_grants"], report);

    let nothing = with(&request, "grants", json!([]));
    let data = accept(vigil_ffi_report_grant_uses, &nothing);
    assert_eq!(data["one_use_grants"], Value::Null);

    // A use that could not be saved, a new list and no list: only what is certain is said.
    let only_used = json!({ "grt_used": NOW + 60 });
    let doubted = with(&request, "not_saved", json!(["grt_waiting"]));
    let data = accept(vigil_ffi_report_grant_uses, &doubted);
    assert_eq!(data["one_use_grants"], only_used);
    let next = with(&request, "use_reports", data["use_reports"].clone());
    let data = accept(vigil_ffi_report_grant_uses, &next);
    assert_eq!(data["one_use_grants"], only_used, "it is remembered");
    let mut without = request.clone();
    without
        .as_object_mut()
        .expect("object")
        .remove("use_reports");
    let data = accept(vigil_ffi_report_grant_uses, &without);
    assert_eq!(data["one_use_grants"], only_used);
    assert_needs_every_field(vigil_ffi_report_grant_uses, &without);
    for (field, unreadable) in [
        ("grant_uses", json!({ "grt_used": "a secret" })),
        ("grant_uses", json!("a secret")),
        ("use_reports", json!({})),
        ("use_reports", json!("a secret")),
    ] {
        let refusal = call_ffi(
            vigil_ffi_report_grant_uses,
            &with(&request, field, unreadable),
        );
        assert_eq!(refusal["ok"], false, "never as not used");
        assert!(!refusal.to_string().contains("a secret"));
    }
}

/// The body of a heartbeat with this report, as a device sends it.
fn heartbeat_with_uses(clock: &Value, one_use_grants: &Value) -> Vec<u8> {
    let device = DeviceKeypair::generate();
    let mut request = heartbeat_request(clock);
    request["heartbeat"]["one_use_grants"] = one_use_grants.clone();
    let prepared = accept(vigil_ffi_prepare_heartbeat, &request);
    let finished = accept(
        vigil_ffi_finish_heartbeat,
        &json!({
            "payload_json": prepared["payload_json"],
            "device_pk_b64": device.public_key().to_base64url(),
            "signature_b64": key_store_signs(&device, &prepared["message_b64"]),
        }),
    );
    decode(&finished["body_b64"])
}

#[test]
fn a_grant_is_forgotten_once_the_server_heard_of_it_after_its_end() {
    let server = ServerKeypair::generate();
    let clock = check_clock(&enrolled_clock(), 700, NOW + 600)["clock"].clone();
    let sent = json!({ "grt_over": null, "grt_runs": NOW + 700 });
    let body = heartbeat_with_uses(&clock, &sent);
    let reports = reports_of(&[
        ("grt_over", NOW + 599),
        ("grt_runs", NOW + 600),
        ("grt_unsent", NOW),
    ]);
    let ask = |reads_grant_uses: bool, server_unix_ts: u64, trusted_now: u64| {
        let mut request = answered(&server, &clock, 700, server_unix_ts);
        request["answer"]["reads_grant_uses"] = json!(reads_grant_uses);
        request["answer"]["reads_category_reports"] = json!(reads_grant_uses);
        let mut request = signed_whole(&request, &server, DEVICE, &body);
        request["request_body_b64"] = json!(BASE64_STANDARD.encode(&body));
        request["use_report"] = json!({ "use_reports": reports, "trusted_now": trusted_now });
        request
    };
    let data = accept(
        vigil_ffi_verify_heartbeat_answer,
        &ask(true, NOW + 600, NOW + 600),
    );
    assert_eq!(data["acknowledged"], true);
    assert_eq!(data["reads_grant_uses"], true);
    assert_eq!(data["reads_category_reports"], true);
    assert_eq!(
        data["use_reports"],
        reports_of(&[("grt_runs", NOW + 600), ("grt_unsent", NOW)])
    );

    // A report from before the end proves nothing, and neither does a server that does not read it.
    for request in [
        ask(true, NOW + 600, NOW + 599),
        ask(false, NOW + 600, NOW + 600),
    ] {
        let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
        assert_eq!(data["acknowledged"], true);
        assert_eq!(data["use_reports"], reports);
    }
    // An answer from before the request, of a server that does not sign whole answers.
    let mut request = answered(&server, &clock, 700, NOW + 60);
    request["answer"]["reads_grant_uses"] = json!(true);
    request["request_body_b64"] = json!(BASE64_STANDARD.encode(&body));
    request["answer_record"] = json!({});
    request["use_report"] = json!({ "use_reports": reports, "trusted_now": NOW + 600 });
    let refused_time = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(refused_time["acknowledged"], false);
    assert_eq!(refused_time["use_reports"], reports);

    // An older shim does not pass the report, and one that does has to say what was sent.
    let mut request = ask(true, NOW + 600, NOW + 600);
    request
        .as_object_mut()
        .expect("object")
        .remove("use_report");
    let data = accept(vigil_ffi_verify_heartbeat_answer, &request);
    assert_eq!(data["use_reports"], Value::Null);
    let mut request = ask(true, NOW + 600, NOW + 600);
    for field in ["request_body_b64", "answer_record"] {
        request.as_object_mut().expect("object").remove(field);
    }
    assert_eq!(
        call_ffi(vigil_ffi_verify_heartbeat_answer, &request)["ok"],
        false
    );
}

#[test]
fn every_function_answers_a_call_without_a_request() {
    for function in [
        vigil_ffi_resume_clock as Function,
        vigil_ffi_check_clock,
        vigil_ffi_peek_clock,
        vigil_ffi_prepare_enrollment,
        vigil_ffi_verify_enrollment,
        vigil_ffi_prepare_device_request,
        vigil_ffi_finish_device_request,
        vigil_ffi_prepare_heartbeat,
        vigil_ffi_finish_heartbeat,
        vigil_ffi_settle_failed_heartbeat,
        vigil_ffi_verify_heartbeat_answer,
        vigil_ffi_verify_grant,
        vigil_ffi_begin_grant_use,
        vigil_ffi_report_grant_uses,
    ] {
        assert_eq!(call_ffi(function, &json!("text"))["ok"], false);
        // SAFETY: null is a documented input, and the answer is freed once, right after it is read.
        #[allow(unsafe_code)]
        let answer = unsafe {
            let answer = function(std::ptr::null());
            assert!(!answer.is_null());
            let text = std::ffi::CStr::from_ptr(answer).to_str().expect("UTF-8");
            let text = text.to_owned();
            crate::vigil_ffi_string_free(answer);
            text
        };
        assert!(answer.contains("null input pointer"), "{answer}");
    }
}

#[test]
fn after_a_refused_answer_the_events_that_never_went_out_are_next() {
    let choose = |request: &Value| accept(vigil_ffi_choose_reports, request);
    let first = choose(&json!({ "len": 5, "room": 3 }));
    assert_eq!(first["places"], json!([0, 1, 2]));
    assert_eq!(first["more_after_refusal"], true);
    let acknowledged =
        json!({ "order": first["order"], "removed": [0, 0, 0], "len": 2, "room": 3 });
    assert_eq!(choose(&acknowledged)["places"], json!([0, 1]));

    let refused = choose(&json!({ "order": first["order_after_refusal"], "len": 5, "room": 3 }));
    assert_eq!(refused["places"], json!([0, 3, 4]));
    assert_eq!(refused["more_after_refusal"], false);
    // One that had gone out left the full list.
    let shorter =
        json!({ "order": first["order_after_refusal"], "removed": [1], "len": 4, "room": 2 });
    assert_eq!(choose(&shorter)["places"], json!([2, 3]));
}
