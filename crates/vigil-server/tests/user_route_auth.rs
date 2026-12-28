use std::sync::Arc;

use axum::http::{Method, StatusCode};
use reqwest::{Client, RequestBuilder};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_DEVICE: &str = "dev_sam";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let keypair = DeviceKeypair::generate();

    for (id, email) in [("mod_ally", "ally"), ("mod_stranger", "stranger")] {
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator(id, email, id, &password, id, id, T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 86_400)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.assign_moderator("mod_ally", id, "primary", T0)
            .expect("assign");
        db.create_user_session(&format!("session_{id}"), id, T0, T0 + 86_400)
            .expect("user session");
    }
    db.create_device(&NewDevice {
        id: SAM_DEVICE,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");

    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    Harness {
        state,
        clock,
        notifier,
        keypair,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

fn check_in_body(mood: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "mood": mood, "note": "hello" })).expect("body")
}

fn requests(h: &Harness, user_id: &str) -> [(Method, String, Vec<u8>); 2] {
    let base = format!("{}/api/v1/user/{user_id}", h.base_url);
    [
        (Method::GET, format!("{base}/summary"), Vec::new()),
        (
            Method::POST,
            format!("{base}/check-ins"),
            check_in_body("struggled"),
        ),
    ]
}

async fn statuses(
    h: &Harness,
    user_id: &str,
    authorize: impl Fn(RequestBuilder, &Method, &str, &[u8]) -> RequestBuilder,
) -> Vec<StatusCode> {
    let mut out = Vec::new();
    for (method, url, body) in requests(h, user_id) {
        let path = url.strip_prefix(&h.base_url).expect("path");
        let request = h.http.request(method.clone(), &url).body(body.clone());
        let response = authorize(request, &method, path, &body).send().await;
        out.push(response.expect("response").status());
    }
    out
}

fn device_auth(
    h: &Harness,
) -> impl Fn(RequestBuilder, &Method, &str, &[u8]) -> RequestBuilder + '_ {
    |request, method, path, body| {
        let signature = sign_device_request(&h.keypair, method.as_str(), path, T0, body);
        request
            .header("X-Device-Id", SAM_DEVICE)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
    }
}

#[tokio::test]
async fn unauthenticated_and_moderator_requests_are_rejected() {
    let h = harness().await;
    let rejected = vec![StatusCode::UNAUTHORIZED; 2];

    assert_eq!(statuses(&h, SAM, |r, _, _, _| r).await, rejected);
    assert_eq!(statuses(&h, "usr_missing", |r, _, _, _| r).await, rejected);
    assert_eq!(
        statuses(&h, SAM, |r, _, _, _| r.bearer_auth("mod_ally")).await,
        rejected
    );
    assert_eq!(
        statuses(&h, SAM, |r, _, _, _| {
            r.header("X-Device-Id", SAM_DEVICE)
                .header("X-Device-Timestamp", T0.to_string())
                .header("X-Device-Signature", "forged")
        })
        .await,
        rejected
    );

    assert_eq!(h.notifier.snapshot(), []);
    let check_ins = h.state.db.list_check_ins_for_user(SAM, 10).expect("list");
    assert_eq!(check_ins, []);
}

#[tokio::test]
async fn credentials_are_scoped_to_their_own_user() {
    let h = harness().await;
    let accepted = vec![StatusCode::OK, StatusCode::CREATED];
    let forbidden = vec![StatusCode::FORBIDDEN; 2];

    let sam = |r: RequestBuilder, _: &Method, _: &str, _: &[u8]| r.bearer_auth("session_usr_sam");
    assert_eq!(statuses(&h, SAM, sam).await, accepted);
    assert_eq!(statuses(&h, ALEX, sam).await, forbidden);

    assert_eq!(statuses(&h, SAM, device_auth(&h)).await, accepted);
    assert_eq!(statuses(&h, ALEX, device_auth(&h)).await, forbidden);

    let audit = h.state.db.list_audit_log(20).expect("audit");
    for (actor_type, actor_id) in [("user", SAM), ("device", SAM_DEVICE)] {
        for action in ["USER_SUMMARY_VIEWED", "USER_CHECK_IN_CREATED"] {
            assert!(audit.iter().any(|entry| entry.actor_type == actor_type
                && entry.actor_id == actor_id
                && entry.action == action));
        }
    }
    // Everyone assigned to the user reads the log, and it stays readable for the operator.
    for entry in audit.iter().filter(|e| e.action == "USER_CHECK_IN_CREATED") {
        let details: serde_json::Value =
            serde_json::from_str(&entry.details_json).expect("details");
        let names: Vec<_> = details.as_object().expect("object").keys().collect();
        assert_eq!(names, ["check_in_id"]);
    }
}

#[tokio::test]
async fn expired_sessions_and_unenrolled_devices_are_rejected() {
    let h = harness().await;
    h.state
        .db
        .set_device_deadman_state(SAM_DEVICE, "unenrolled", Some(T0))
        .expect("unenroll");
    assert_eq!(
        statuses(&h, SAM, device_auth(&h)).await,
        vec![StatusCode::FORBIDDEN; 2]
    );

    h.clock.advance(86_401);
    assert_eq!(
        statuses(&h, SAM, |r, _, _, _| r.bearer_auth("session_usr_sam")).await,
        vec![StatusCode::UNAUTHORIZED; 2]
    );
}

async fn create_code(h: &Harness, moderator_token: &str) -> reqwest::Response {
    h.http
        .post(format!("{}/api/v1/mod/users/{SAM}/login-code", h.base_url))
        .bearer_auth(moderator_token)
        .send()
        .await
        .expect("create code")
}

async fn login(h: &Harness, code: &serde_json::Value) -> reqwest::Response {
    h.http
        .post(format!("{}/api/v1/user/login", h.base_url))
        .json(&serde_json::json!({ "login_code": code["login_code"] }))
        .send()
        .await
        .expect("login")
}

#[tokio::test]
async fn login_codes_are_single_use_short_lived_and_moderator_issued() {
    let h = harness().await;
    assert_eq!(
        create_code(&h, "nobody").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        create_code(&h, "mod_stranger").await.status(),
        StatusCode::FORBIDDEN
    );

    let code = create_code(&h, "mod_ally")
        .await
        .json()
        .await
        .expect("code");
    let response = login(&h, &code).await;
    assert_eq!(response.status(), StatusCode::OK);
    let session: serde_json::Value = response.json().await.expect("session");
    assert_eq!(session["user_id"], SAM);
    let token = session["token"].as_str().expect("token");
    assert_eq!(
        statuses(&h, SAM, |r, _, _, _| r.bearer_auth(token)).await,
        vec![StatusCode::OK, StatusCode::CREATED]
    );
    assert_eq!(login(&h, &code).await.status(), StatusCode::UNAUTHORIZED);

    let stale = create_code(&h, "mod_ally")
        .await
        .json()
        .await
        .expect("code");
    h.clock.advance(901);
    assert_eq!(login(&h, &stale).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn user_routes_are_rate_limited_per_user() {
    let h = harness().await;
    for (index, budget, window) in [(0, 30, 60), (1, 10, 3_600)] {
        let send = |user_id: &'static str| {
            let (method, url, body) = requests(&h, user_id)[index].clone();
            h.http
                .request(method, url)
                .bearer_auth(format!("session_{user_id}"))
                .body(body)
                .send()
        };
        for _ in 0..budget {
            assert!(send(SAM).await.expect("send").status().is_success());
        }
        assert_eq!(
            send(SAM).await.expect("send").status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(send(ALEX).await.expect("send").status().is_success());
        h.clock.advance(window);
        assert!(send(SAM).await.expect("send").status().is_success());
    }
}
