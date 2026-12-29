//! Phase 5 Daily Accountability Digest, Check-Ins, Starter Profiles & Web Portal tests.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, ProtectionTier, ServerKeypair,
    TelemetryCounters, TelemetrySeverity, sign_device_request, sign_heartbeat,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

async fn login_mod(http: &Client, base_url: &str, email: &str, password: &str) -> String {
    let resp = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::OK);
    let login: serde_json::Value = resp.json().await.expect("login json");
    login["token"].as_str().expect("token").to_owned()
}

async fn register_and_login(
    http: &Client,
    base_url: &str,
    email: &str,
    name: &str,
    password: &str,
    bootstrap_token: &str,
) -> (String, String) {
    let mod_kp = ModeratorKeypair::generate();
    let reg_req = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .json(&serde_json::json!({
            "email": email,
            "display_name": name,
            "password": password,
            "signing_pk_b64": mod_kp.public_key().to_base64url(),
        }))
        .header(BOOTSTRAP_TOKEN_HEADER, bootstrap_token);
    let reg = reg_req.send().await.expect("register");
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json: serde_json::Value = reg.json().await.expect("reg json");
    let mod_id = reg_json["moderator"]["id"]
        .as_str()
        .expect("mod id")
        .to_owned();

    let token = login_mod(http, base_url, email, password).await;
    (mod_id, token)
}

async fn user_session_token(
    http: &Client,
    base_url: &str,
    mod_token: &str,
    user_id: &str,
) -> String {
    let code: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users/{user_id}/login-code"))
        .bearer_auth(mod_token)
        .send()
        .await
        .expect("login code")
        .json()
        .await
        .expect("login code json");
    let session: serde_json::Value = http
        .post(format!("{base_url}/api/v1/user/login"))
        .json(&serde_json::json!({ "login_code": code["login_code"] }))
        .send()
        .await
        .expect("user login")
        .json()
        .await
        .expect("user login json");
    session["token"].as_str().expect("user token").to_owned()
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn phase5_accountability_profiles_checkins_digest_and_portal() {
    let db = Database::open_in_memory(generate_master_key()).expect("in-memory db");
    let t0 = 1_700_000_000u64;
    let clock = Arc::new(ManualServerClock::new(t0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());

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

    // 1. Verify /api/v1/profiles returns starter profile catalog.
    let profiles: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/profiles"))
        .send()
        .await
        .expect("get profiles")
        .json()
        .await
        .expect("profiles json");
    let profile_ids: Vec<&str> = profiles.iter().filter_map(|p| p["id"].as_str()).collect();
    assert_eq!(profile_ids, vec!["standard", "strict", "focus"]);

    let choices: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/block-choices"))
        .send()
        .await
        .expect("get choices")
        .json()
        .await
        .expect("choices json");
    let has_list = |id| {
        let choice = choices.iter().find(|choice| choice["id"] == id);
        choice.expect("choice")["has_list"].clone()
    };
    assert_eq!(has_list("gambling"), true);
    assert_eq!(has_list("adult"), true);
    let choice = choices.iter().find(|choice| choice["id"] == "image-search");
    assert_eq!(choice.expect("choice")["switch"], "block_image_search");
    let choice = choices
        .iter()
        .find(|choice| choice["id"] == "gambling-apps");
    assert_eq!(choice.expect("choice")["app_category"], "gambling");

    // 2. Verify embedded portal HTML and compiled JS are served with Phase 5 UX elements.
    let index_resp = http
        .get(format!("{base_url}/"))
        .send()
        .await
        .expect("get /");
    assert_eq!(index_resp.status(), StatusCode::OK);
    let index_html = index_resp.text().await.expect("index text");
    assert!(index_html.contains("mod-checkin-form"));
    assert!(index_html.contains("user-checkin-form"));
    assert!(index_html.contains("profiles-grid"));

    let js_resp = http
        .get(format!("{base_url}/assets/app.js"))
        .send()
        .await
        .expect("get app.js");
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_body = js_resp.text().await.expect("js text");
    assert!(js_body.contains("/api/v1/profiles"));
    assert!(js_body.contains("/check-ins"));

    // 3. Register primary + unassigned moderators and create user.
    let mod1_password = Uuid::new_v4().simple().to_string();
    let (_mod1_id, mod1_tok) = register_and_login(
        &http,
        &base_url,
        "ally1@example.org",
        "Primary Ally",
        &mod1_password,
        &bootstrap_token,
    )
    .await;
    let mod2_kp = ModeratorKeypair::generate();
    let mod2_password = Uuid::new_v4().simple().to_string();
    state
        .db
        .create_moderator(
            "mod_2",
            "ally2@example.org",
            "Unassigned Ally",
            &mod2_password,
            &mod2_kp.public_key().to_base64url(),
            mod2_kp.public_key().key_id(),
            t0,
        )
        .expect("moderator");
    let mod2_tok = login_mod(&http, &base_url, "ally2@example.org", &mod2_password).await;

    let user: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({ "display_name": "Sam" }))
        .send()
        .await
        .expect("create user")
        .json()
        .await
        .expect("user json");
    let user_id = user["id"].as_str().expect("user_id").to_owned();

    // 4. Enroll a Tier 1 device at t0.
    let enr_tok: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({
            "user_id": user_id,
            "expected_tier": "TIER_1_STANDARD",
        }))
        .send()
        .await
        .expect("enroll start")
        .json()
        .await
        .expect("enr tok json");
    let token_str = enr_tok["enrollment_token"].as_str().expect("token");

    let dev_kp = DeviceKeypair::generate();
    let enrolled: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": token_str,
            "device_name": "MacBook-Air",
            "platform": "macos",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_1_STANDARD",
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

    // 5. Validation + mutual check-in flows.
    let user_tok = user_session_token(&http, &base_url, &mod1_tok, &user_id).await;
    let bad_mood = http
        .post(format!("{base_url}/api/v1/user/{user_id}/check-ins"))
        .bearer_auth(&user_tok)
        .json(&serde_json::json!({ "mood": "invalid", "note": "test" }))
        .send()
        .await
        .expect("bad mood");
    assert_eq!(bad_mood.status(), StatusCode::BAD_REQUEST);

    let empty_note = http
        .post(format!("{base_url}/api/v1/user/{user_id}/check-ins"))
        .bearer_auth(&user_tok)
        .json(&serde_json::json!({ "mood": "strong", "note": "   " }))
        .send()
        .await
        .expect("empty note");
    assert_eq!(empty_note.status(), StatusCode::BAD_REQUEST);

    // The new device was announced, once.
    let announced = notifier.snapshot();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].kind.as_str(), "DEVICE_ENROLLED");
    notifier.clear();

    let strong_ci = http
        .post(format!("{base_url}/api/v1/user/{user_id}/check-ins"))
        .bearer_auth(&user_tok)
        .json(&serde_json::json!({ "mood": "strong", "note": "Solid focus day" }))
        .send()
        .await
        .expect("strong ci");
    assert_eq!(strong_ci.status(), StatusCode::CREATED);
    assert!(
        notifier.snapshot().is_empty(),
        "'strong' check-in should not dispatch an alert"
    );

    let tempted_ci = http
        .post(format!("{base_url}/api/v1/user/{user_id}/check-ins"))
        .bearer_auth(&user_tok)
        .json(&serde_json::json!({
            "mood": "tempted",
            "note": "Late evening fatigue, could use encouragement"
        }))
        .send()
        .await
        .expect("tempted ci");
    assert_eq!(tempted_ci.status(), StatusCode::CREATED);
    assert_eq!(notifier.snapshot().len(), 1);
    assert_eq!(notifier.snapshot()[0].severity, TelemetrySeverity::Info);

    let mod_forbidden = http
        .post(format!("{base_url}/api/v1/mod/users/{user_id}/check-ins"))
        .bearer_auth(&mod2_tok)
        .json(&serde_json::json!({ "mood": "note", "note": "Unauthorized" }))
        .send()
        .await
        .expect("forbidden mod ci");
    assert_eq!(mod_forbidden.status(), StatusCode::FORBIDDEN);

    let mod_ci = http
        .post(format!("{base_url}/api/v1/mod/users/{user_id}/check-ins"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({ "mood": "note", "note": "Proud of reaching out!" }))
        .send()
        .await
        .expect("mod ci");
    assert_eq!(mod_ci.status(), StatusCode::CREATED);

    let mod_list: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/users/{user_id}/check-ins"))
        .bearer_auth(&mod1_tok)
        .send()
        .await
        .expect("list ci")
        .json()
        .await
        .expect("list ci json");
    assert_eq!(mod_list.len(), 3);

    let send_hb = async |seq: u64, ts: u64| {
        let payload = HeartbeatPayload {
            device_id: device_id.clone(),
            seq,
            device_unix_ts: ts,
            monotonic_uptime_sec: 100 + seq,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "macos".to_owned(),
            os_version: "15.0".to_owned(),
            client_version: "0.1.0".to_owned(),
            protection_tier: ProtectionTier::Tier1Standard,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &dev_kp).expect("sign hb");
        let body = serde_json::to_vec(&signed).expect("ser hb");
        let signature = sign_device_request(&dev_kp, "POST", "/api/v1/heartbeat", ts, &body);
        http.post(format!("{base_url}/api/v1/heartbeat"))
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &device_id)
            .header("X-Device-Timestamp", ts.to_string())
            .header("X-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .expect("post hb")
            .status()
    };

    // 6. Advance 3 days cleanly -> clean_streak_days == 3, Tier 1 triage present, score == 85.
    let t_day3 = clock.advance(3 * 86_400);
    assert_eq!(send_hb(9, t_day3).await, StatusCode::OK);
    let mod1_tok_day3 = login_mod(&http, &base_url, "ally1@example.org", &mod1_password).await;
    let digest_day3_resp = http
        .get(format!(
            "{base_url}/api/v1/mod/users/{user_id}/digest?days=7"
        ))
        .bearer_auth(&mod1_tok_day3)
        .send()
        .await
        .expect("digest day3");
    assert_eq!(digest_day3_resp.status(), StatusCode::OK);
    let digest_day3: serde_json::Value = digest_day3_resp.json().await.expect("digest day3 json");
    assert_eq!(digest_day3["clean_streak_days"], 3);
    assert_eq!(digest_day3["protection_score"], 85);
    let triage_categories: Vec<&str> = digest_day3["triage"]
        .as_array()
        .expect("triage array")
        .iter()
        .filter_map(|item| item["category"].as_str())
        .collect();
    assert!(triage_categories.contains(&"tier"));

    // 7. Send heartbeat seq=10 then replay seq=10 (HIGH_TAMPER) -> resets streak to 0.
    assert_eq!(send_hb(10, t_day3).await, StatusCode::OK);
    assert_eq!(send_hb(10, t_day3).await, StatusCode::CONFLICT);

    let digest_reset_resp = http
        .get(format!(
            "{base_url}/api/v1/mod/users/{user_id}/digest?days=7"
        ))
        .bearer_auth(&mod1_tok_day3)
        .send()
        .await
        .expect("digest reset");
    assert_eq!(digest_reset_resp.status(), StatusCode::OK);
    let digest_reset: serde_json::Value =
        digest_reset_resp.json().await.expect("digest reset json");
    assert_eq!(digest_reset["clean_streak_days"], 0);
    assert_eq!(digest_reset["window"]["high_tamper_count"], 1);
    assert_eq!(digest_reset["window"]["check_in_count"], 3);

    // 8. Advance 2 more days -> streak recovers to 2.
    clock.advance(2 * 86_400);
    let mod1_tok_day5 = login_mod(&http, &base_url, "ally1@example.org", &mod1_password).await;
    let summary_resp = http
        .get(format!("{base_url}/api/v1/user/{user_id}/summary"))
        .bearer_auth(&user_tok)
        .send()
        .await
        .expect("user summary");
    assert_eq!(summary_resp.status(), StatusCode::OK);
    let summary: serde_json::Value = summary_resp.json().await.expect("user summary json");
    assert_eq!(summary["user_id"], user_id);
    assert_eq!(summary["display_name"], "Sam");
    assert_eq!(summary["clean_streak_days"], 2);
    assert!(summary["devices"].is_array());
    assert!(summary["recent_requests"].is_array());
    assert_eq!(summary["recent_check_ins"].as_array().expect("ci").len(), 3);

    let dashboard_resp = http
        .get(format!("{base_url}/api/v1/mod/dashboard"))
        .bearer_auth(&mod1_tok_day5)
        .send()
        .await
        .expect("dashboard");
    assert_eq!(dashboard_resp.status(), StatusCode::OK);
    let dashboard: serde_json::Value = dashboard_resp.json().await.expect("dashboard json");
    assert!(dashboard["moderator_id"].is_string());
    assert_eq!(dashboard["users"].as_array().expect("users").len(), 1);
    assert_eq!(dashboard["digests"].as_array().expect("digests").len(), 1);
    assert_eq!(dashboard["triage"][0]["category"], "tamper");
    assert_eq!(dashboard["triage"][1]["category"], "tier");

    server_handle.abort();
}
