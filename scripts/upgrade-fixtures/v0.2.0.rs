//! Writes the 0.2.0 upgrade fixtures with the code of release 0.2.0 itself.
//!
//! `scripts/generate-upgrade-fixtures.bash` copies this file into a checkout of the `v0.2.0` tag as an
//! integration test of `vigil-daemon` and runs it. It starts the 0.2.0 server on a database file, as
//! `vigil-server` 0.2.0 does, and acts as a moderator and a device through its HTTP API: it signs and
//! publishes a policy, enrolls a device, and sends heartbeats with an event. It then writes
//! `fixture.json`, which holds the synthetic keys and the next heartbeat that device would send,
//! signed but never sent.
//!
//! Release 0.2.0 kept no key file and the daemon kept no state, so there are no such files to keep.

use std::path::PathBuf;
use std::sync::Arc;

use reqwest::Client;
use serde_json::{Value, json};
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, PolicyBundle, ProtectionTier,
    ServerKeypair, StarterProfileKind, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, build_starter_policy, sign_device_request, sign_heartbeat, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const INTERVAL: u64 = 900;
/// Synthetic keys. They protect nothing.
const MODERATOR_SEED: [u8; 32] = [0x4d; 32];
const DEVICE_SEED: [u8; 32] = [0x44; 32];
const EMAIL: &str = "ally@example.test";
const PASSWORD: &str = "correct-horse-battery-staple";

fn heartbeat(device_id: &str, seq: u64, now: u64, events: Vec<TelemetryEvent>) -> HeartbeatPayload {
    HeartbeatPayload {
        device_id: device_id.to_owned(),
        seq,
        device_unix_ts: now,
        monotonic_uptime_sec: 100 + now - T0,
        active_policy_version: 1,
        active_policy_sha256: String::new(),
        platform: "linux".to_owned(),
        os_version: "6.12".to_owned(),
        client_version: "0.2.0".to_owned(),
        protection_tier: ProtectionTier::Tier2Hardened,
        health_flags: HealthFlags::default(),
        counters_since_last: TelemetryCounters {
            dns_queries_total: 40 * seq,
            dns_blocked: seq,
            ..TelemetryCounters::default()
        },
        events,
    }
}

/// The request the 0.2.0 daemon makes for one heartbeat: path, timestamp, body and signature.
fn signed_heartbeat(device: &DeviceKeypair, payload: HeartbeatPayload) -> (u64, Vec<u8>, String) {
    let now = payload.device_unix_ts;
    let body = serde_json::to_vec(&sign_heartbeat(payload, device).expect("sign")).expect("json");
    let signature = sign_device_request(device, "POST", "/api/v1/heartbeat", now, &body);
    (now, body, signature)
}

#[tokio::test]
async fn write_upgrade_fixtures() {
    let out = PathBuf::from(std::env::var("VIGIL_FIXTURE_OUT").expect("VIGIL_FIXTURE_OUT"));
    let db_path = out.join("vigil.db");
    assert!(!db_path.exists(), "{} exists", db_path.display());

    // As `vigil-server` 0.2.0 starts: a new master key and server key every time.
    let db = Database::open(&db_path, generate_master_key()).expect("database");
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("server");
    let base = format!("http://{addr}");
    let http = Client::new();

    let moderator = ModeratorKeypair::from_secret_bytes(&MODERATOR_SEED);
    let response = http
        .post(format!("{base}/api/v1/mod/register"))
        .json(&json!({
            "email": EMAIL,
            "display_name": "Ally",
            "password": PASSWORD,
            "signing_pk_b64": moderator.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("register");
    assert!(response.status().is_success(), "register");
    let moderator_id = response.json::<Value>().await.expect("json")["moderator"]["id"]
        .as_str()
        .expect("moderator id")
        .to_owned();
    let login: Value = http
        .post(format!("{base}/api/v1/mod/login"))
        .json(&json!({ "email": EMAIL, "password": PASSWORD }))
        .send()
        .await
        .expect("login")
        .json()
        .await
        .expect("json");
    let token = login["token"].as_str().expect("token").to_owned();

    let user: Value = http
        .post(format!("{base}/api/v1/mod/users"))
        .bearer_auth(&token)
        .json(&json!({ "display_name": "Sam", "email": "sam@example.test", "auto_assign_primary": true }))
        .send()
        .await
        .expect("user")
        .json()
        .await
        .expect("json");
    let user_id = user["id"].as_str().expect("user id").to_owned();

    let mut policy: PolicyBundle = build_starter_policy(
        StarterProfileKind::Standard,
        "pol_upgrade",
        &user_id,
        None,
        T0,
        10 * 365 * 86_400,
    );
    policy.policy_version = 1;
    policy.domains.deny = vec!["blocked.example.test".to_owned()];
    let envelope = sign_policy(&policy, &moderator).expect("sign policy");
    let response = http
        .post(format!("{base}/api/v1/mod/policies"))
        .bearer_auth(&token)
        .json(&envelope)
        .send()
        .await
        .expect("publish");
    assert!(response.status().is_success(), "publish policy");

    let enrollment: Value = http
        .post(format!("{base}/api/v1/enroll/start"))
        .bearer_auth(&token)
        .json(&json!({ "user_id": user_id, "expected_tier": "TIER_2_HARDENED" }))
        .send()
        .await
        .expect("enrollment token")
        .json()
        .await
        .expect("json");
    let device = DeviceKeypair::from_secret_bytes(&DEVICE_SEED);
    let response = http
        .post(format!("{base}/api/v1/enroll"))
        .json(&json!({
            "enrollment_token": enrollment["enrollment_token"],
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": device.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll");
    assert!(response.status().is_success(), "enroll");
    let enrolled: Value = response.json().await.expect("json");
    let device_id = enrolled["device_id"]
        .as_str()
        .expect("device id")
        .to_owned();
    assert!(enrolled["initial_policy"].is_object(), "initial policy");

    for seq in 1..=3 {
        let now = T0 + seq * INTERVAL;
        clock.set(now);
        let events = if seq == 2 {
            vec![TelemetryEvent {
                event_id: "evt_firewall_flushed".to_owned(),
                ts: now - 60,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::FirewallRuleTamper,
                metadata: json!({ "table": "inet vigil" }),
            }]
        } else {
            Vec::new()
        };
        let (now, body, signature) =
            signed_heartbeat(&device, heartbeat(&device_id, seq, now, events));
        let response = http
            .post(format!("{base}/api/v1/heartbeat"))
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .expect("heartbeat");
        assert!(response.status().is_success(), "heartbeat {seq}");
    }
    let last = T0 + 3 * INTERVAL;
    let path = "/api/v1/policy/latest";
    let response = http
        .get(format!("{base}{path}"))
        .header("X-Device-Id", &device_id)
        .header("X-Device-Timestamp", last.to_string())
        .header(
            "X-Device-Signature",
            sign_device_request(&device, "GET", path, last, &[]),
        )
        .send()
        .await
        .expect("policy");
    assert!(response.status().is_success(), "latest policy");

    let next = T0 + 4 * INTERVAL;
    let (next, body, signature) =
        signed_heartbeat(&device, heartbeat(&device_id, 4, next, Vec::new()));
    server.abort();
    let _ = server.await;
    drop(state);

    let fixture = json!({
        "release": "0.2.0",
        "last_heartbeat_at": last,
        "moderator": {
            "id": moderator_id,
            "email": EMAIL,
            "password": PASSWORD,
            "secret_b64": moderator.secret_base64url(),
        },
        "user_id": user_id,
        "device": {
            "id": device_id,
            "secret_b64": device.secret_base64url(),
        },
        "policy": { "id": policy.policy_id, "version": policy.policy_version },
        "next_heartbeat": {
            "path": "/api/v1/heartbeat",
            "timestamp": next,
            "signature": signature,
            "body": String::from_utf8(body).expect("utf-8"),
        },
    });
    std::fs::write(
        out.join("fixture.json"),
        serde_json::to_string_pretty(&fixture).expect("json") + "\n",
    )
    .expect("write fixture.json");
}
