//! Security & authorization integration tests for `vigil-server`:
//! - Device Ed25519 signature verification & seq replay protection (409 Conflict + `HIGH_TAMPER`)
//! - Moderator Ed25519 policy signature verification (forged / wrong-key rejected)
//! - `moderator_assignments` multi-moderator role support & unauthorized-moderator 403 check

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use vigil_core::{
    AntiBypassConfig, AppsConfig, CategoriesConfig, DeviceKeypair, DomainsConfig,
    EnforcementConfig, HealthFlags, HeartbeatPayload, KeywordsConfig, LocalAiConfig,
    ModeratorKeypair, PolicyBundle, ProtectionTier, SafeSearchConfig, ServerKeypair,
    TelemetryCounters, TelemetrySeverity, sign_device_request, sign_heartbeat, sign_policy,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn enforces_device_signatures_monotonic_seq_and_moderator_assignments() {
    let db = Database::open_in_memory(generate_master_key()).expect("in-memory sqlite");
    let t0 = 1_797_600_000;
    let clock = Arc::new(ManualServerClock::new(t0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::HighTamper, notifier.clone());

    let (bootstrap, bootstrap_token) = BootstrapToken::generate();
    let state = Arc::new(
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
            .with_bootstrap_token(bootstrap),
    );
    let (addr, server_handle) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    let base_url = format!("http://{addr}");
    let http = Client::new();

    // Register primary moderator + secondary moderator
    let mod1_kp = ModeratorKeypair::generate();
    let mod2_kp = ModeratorKeypair::generate();

    let reg1 = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
        .json(&serde_json::json!({
            "email": "primary@exokomodo.test",
            "display_name": "Primary Mod",
            "password": "password-one-123",
            "signing_pk_b64": mod1_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reg1");
    assert_eq!(reg1.status(), StatusCode::CREATED);

    let login1: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "primary@exokomodo.test",
            "password": "password-one-123",
        }))
        .send()
        .await
        .expect("login1")
        .json()
        .await
        .expect("login1 json");
    let mod1_token = login1["token"].as_str().expect("token1").to_owned();

    let reg2 = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({
            "email": "backup@exokomodo.test",
            "display_name": "Backup Mod",
            "password": "password-two-456",
            "signing_pk_b64": mod2_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reg2");
    assert_eq!(reg2.status(), StatusCode::CREATED);
    let reg2_json: serde_json::Value = reg2.json().await.expect("reg2 json");
    let mod2_id = reg2_json["moderator"]["id"].as_str().expect("mod2 id");

    let login2: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "backup@exokomodo.test",
            "password": "password-two-456",
        }))
        .send()
        .await
        .expect("login2")
        .json()
        .await
        .expect("login2 json");
    let mod2_token = login2["token"].as_str().expect("token2").to_owned();

    // Create user assigned only to mod1 initially.
    let user: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({ "display_name": "Alice" }))
        .send()
        .await
        .expect("create user")
        .json()
        .await
        .expect("user json");
    let user_id = user["id"].as_str().expect("user_id").to_owned();

    // Unassigned mod2 cannot issue enrollment tokens for Alice -> 403 Forbidden.
    let forbidden_enr = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod2_token)
        .json(&serde_json::json!({ "user_id": user_id }))
        .send()
        .await
        .expect("forbidden enr");
    assert_eq!(forbidden_enr.status(), StatusCode::FORBIDDEN);

    // Assign mod2 as backup moderator via `moderator_assignments` -> now authorized!
    let assign = http
        .post(format!("{base_url}/api/v1/mod/assignments"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({
            "moderator_id": mod2_id,
            "user_id": user_id,
            "role": "backup",
        }))
        .send()
        .await
        .expect("assign backup");
    assert_eq!(assign.status(), StatusCode::CREATED);

    // Forged policy signed by mod2 but submitted by mod1 must be rejected (400 Bad Request).
    let policy = PolicyBundle {
        schema_version: 1,
        policy_id: "pol_forged".to_owned(),
        policy_version: 1,
        user_id: user_id.clone(),
        device_id: None,
        issued_at: t0,
        not_before: t0,
        expires_at: t0 + 86_400,
        enforcement: EnforcementConfig::default(),
        anti_bypass: AntiBypassConfig::default(),
        safesearch: SafeSearchConfig::default(),
        categories: CategoriesConfig::default(),
        domains: DomainsConfig::default(),
        apps: AppsConfig::default(),
        keywords: KeywordsConfig::default(),
        local_ai: LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
    };
    let wrong_key_env = sign_policy(&policy, &mod2_kp).expect("sign with mod2");
    let forged_resp = http
        .post(format!("{base_url}/api/v1/mod/policies"))
        .bearer_auth(&mod1_token)
        .json(&wrong_key_env)
        .send()
        .await
        .expect("submit forged");
    assert_eq!(forged_resp.status(), StatusCode::BAD_REQUEST);

    // Enroll a device and test heartbeat seq monotonicity & signature verification.
    let enr_tok: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({ "user_id": user_id }))
        .send()
        .await
        .expect("start enroll")
        .json()
        .await
        .expect("enr tok json");
    let token_str = enr_tok["enrollment_token"].as_str().expect("token");

    let dev_kp = DeviceKeypair::generate();
    let enrolled: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": token_str,
            "device_name": "test-linux",
            "platform": "linux",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");
    let device_id = enrolled["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();

    // Reusing single-use enrollment token must fail with 409 Conflict.
    let reuse = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": token_str,
            "device_name": "second-try",
            "platform": "linux",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reuse token");
    assert_eq!(reuse.status(), StatusCode::CONFLICT);

    // Send valid heartbeat seq = 5.
    let make_hb = |seq: u64, ts: u64| {
        let payload = HeartbeatPayload {
            device_id: device_id.clone(),
            seq,
            device_unix_ts: ts,
            monotonic_uptime_sec: 100 + seq,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.1.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        sign_heartbeat(payload, &dev_kp).expect("sign hb")
    };

    let hb5 = make_hb(5, t0);
    let body5 = serde_json::to_vec(&hb5).expect("ser hb5");
    let sig5 = sign_device_request(&dev_kp, "POST", "/api/v1/heartbeat", t0, &body5);
    let ok_hb = http
        .post(format!("{base_url}/api/v1/heartbeat"))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", &device_id)
        .header("X-Device-Timestamp", t0.to_string())
        .header("X-Device-Signature", sig5)
        .body(body5)
        .send()
        .await
        .expect("post hb5");
    assert_eq!(ok_hb.status(), StatusCode::OK);

    // Replay seq = 5 (non-monotonic!) -> 409 Conflict + HIGH_TAMPER alert dispatched!
    let t1 = clock.advance(10);
    let replay_hb = make_hb(5, t1);
    let replay_body = serde_json::to_vec(&replay_hb).expect("ser replay");
    let replay_sig = sign_device_request(&dev_kp, "POST", "/api/v1/heartbeat", t1, &replay_body);
    let replay_resp = http
        .post(format!("{base_url}/api/v1/heartbeat"))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", &device_id)
        .header("X-Device-Timestamp", t1.to_string())
        .header("X-Device-Signature", replay_sig)
        .body(replay_body)
        .send()
        .await
        .expect("post replay");
    assert_eq!(replay_resp.status(), StatusCode::CONFLICT);
    assert!(
        !notifier.snapshot().is_empty(),
        "expected HIGH_TAMPER alert on non-monotonic heartbeat replay"
    );

    // Invalid HTTP device signature rejected with 401 Unauthorized.
    let bad_sig_resp = http
        .get(format!("{base_url}/api/v1/grants/active"))
        .header("X-Device-Id", &device_id)
        .header("X-Device-Timestamp", t1.to_string())
        .header("X-Device-Signature", "invalid-signature")
        .send()
        .await
        .expect("bad sig");
    assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);

    server_handle.abort();
}
