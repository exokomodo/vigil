//! A user and their moderators see whether the user's rules ask for findings and which sites they leave out of content
//! analysis, and a moderator can check sites before signing them.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, MAX_EXCLUDED_SITES, ModeratorKeypair, PolicyBundle, ServerKeypair,
    StarterProfileKind, build_starter_policy, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, PolicyRecord};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const CHECK: &str = "/api/v1/mod/excluded-sites/check";
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PAT: &str = "mod_pat";
const VIEWER: &str = "mod_viewer";
/// Has no role for anybody.
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn user_path(user_id: &str) -> String {
    format!("/api/v1/user/{user_id}/excluded-sites")
}

fn mod_path(user_id: &str) -> String {
    format!("/api/v1/mod/users/{user_id}/excluded-sites")
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for id in [PAT, VIEWER, STRANGER] {
        // The key ID of these moderators is their own ID, because no signature is checked here.
        let public_key = ModeratorKeypair::generate().public_key().to_base64url();
        let name = format!("Name of {id}");
        db.create_moderator(id, id, &name, &random(), &public_key, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.create_user_session(&session(id), id, T0, T0 + 86_400)
            .expect("user session");
    }
    for (moderator, role) in [(PAT, "primary"), (VIEWER, "viewer")] {
        db.assign_moderator(moderator, SAM, role, T0)
            .expect("assign");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
    }
}

fn policy(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let device_id = device_id.map(str::to_owned);
    PolicyBundle {
        policy_version: version,
        ..build_starter_policy(
            StarterProfileKind::Standard,
            random(),
            SAM,
            device_id,
            T0,
            10,
        )
    }
}

fn leaving_out(version: u64, device_id: Option<&str>, sites: &[&str]) -> PolicyBundle {
    let mut policy = policy(version, device_id);
    policy.local_ai.excluded_sites = sites.iter().map(|&site| site.to_owned()).collect();
    policy
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        let body = body.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::get(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    /// What Sam sees.
    async fn own(&self) -> Value {
        let (status, answer) = self.get(&user_path(SAM), Some(&session(SAM))).await;
        assert_eq!(status, StatusCode::OK);
        answer
    }

    async fn check(&self, body: &Value, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::post(CHECK).header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::from(body.to_string())).expect("request"))
            .await
    }

    /// Store a policy that `moderator` published, a minute after the last one.
    fn store(&self, policy: &PolicyBundle, moderator: &str) {
        let written = serde_json::to_string(policy).expect("json");
        self.store_text(policy, written, moderator);
    }

    fn store_text(&self, policy: &PolicyBundle, payload_jcs: String, moderator: &str) {
        self.clock.advance(60);
        let record = PolicyRecord {
            id: policy.policy_id.clone(),
            user_id: policy.user_id.clone(),
            device_id: policy.device_id.clone(),
            version: policy.policy_version,
            payload_jcs,
            payload_sha256: String::new(),
            moderator_key_id: moderator.to_owned(),
            signature_b64: String::new(),
            created_at: self.now(),
        };
        self.state.db.insert_policy(&record).expect("store");
    }

    fn now(&self) -> u64 {
        self.state.clock.now_unix_ts()
    }

    /// Enroll a device of Sam that pins the key of `moderator`.
    async fn enroll(&self, moderator: &str) -> (String, DeviceKeypair) {
        self.clock.advance(60);
        let token = random();
        let expires_at = self.now() + 60;
        self.state
            .db
            .create_enrollment_token(&token, SAM, moderator, "TIER_2_HARDENED", expires_at)
            .expect("token");
        let keypair = DeviceKeypair::generate();
        let body = json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": keypair.public_key().to_base64url(),
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()));
        let (status, answer) = self.send(request.expect("request")).await;
        assert_eq!(status, StatusCode::CREATED);
        (
            answer["device_id"].as_str().expect("id").to_owned(),
            keypair,
        )
    }
}

#[tokio::test]
async fn the_sites_of_the_latest_policy_of_each_device_are_listed() {
    let h = harness();
    let none = json!([{ "device_ids": [], "not_in_use_device_ids": [], "version": null, "reports_findings": false, "sites": [] }]);
    assert_eq!(h.own().await, none);
    let (laptop, _) = h.enroll(PAT).await;
    let (phone, _) = h.enroll(PAT).await;
    h.store(&leaving_out(1, None, &["old.example"]), PAT);
    let mut reporting = leaving_out(2, None, &["example.com"]);
    reporting.local_ai.enabled = true;
    h.store(&reporting, PAT);
    h.store(&leaving_out(3, Some(&phone), &["example.org"]), PAT);

    let own = h.own().await;
    let mut entries = own.as_array().expect("entries").clone();
    entries.sort_by_key(|entry| entry["version"].as_u64());
    // Neither device reported using its rules yet.
    assert_eq!(
        entries,
        [
            json!({ "device_ids": [laptop], "not_in_use_device_ids": [laptop], "version": 2, "reports_findings": true, "sites": ["example.com"] }),
            json!({ "device_ids": [phone], "not_in_use_device_ids": [phone], "version": 3, "reports_findings": false, "sites": ["example.org"] }),
        ]
    );
    for moderator in [PAT, VIEWER] {
        let (status, seen) = h.get(&mod_path(SAM), Some(&session(moderator))).await;
        assert_eq!((status, &seen), (StatusCode::OK, &own));
    }
}

#[tokio::test]
async fn sites_that_cannot_be_read_are_unknown_and_not_none() {
    let h = harness();
    h.store_text(&policy(1, None), r#"{"local_ai":7}"#.to_owned(), PAT);
    assert_eq!(h.own().await[0]["sites"], Value::Null);
    assert_eq!(h.own().await[0]["reports_findings"], Value::Null);
    assert_eq!(h.own().await[0]["version"], 1);
}

#[tokio::test]
async fn only_the_user_and_their_moderators_see_the_sites_and_both_leave_a_trace() {
    let h = harness();
    let (device, keypair) = h.enroll(PAT).await;
    h.store(&leaving_out(1, None, &["example.com"]), PAT);
    let (own, seen) = (user_path(SAM), mod_path(SAM));
    let of_alex = mod_path(ALEX);
    let refusals = [
        (&own, None, StatusCode::UNAUTHORIZED),
        (&own, Some("wrong".to_owned()), StatusCode::UNAUTHORIZED),
        (&own, Some(session(ALEX)), StatusCode::FORBIDDEN),
        (&own, Some(session(PAT)), StatusCode::UNAUTHORIZED),
        (&seen, None, StatusCode::UNAUTHORIZED),
        (&seen, Some(session(SAM)), StatusCode::UNAUTHORIZED),
        (&seen, Some(session(STRANGER)), StatusCode::FORBIDDEN),
        (&of_alex, Some(session(PAT)), StatusCode::FORBIDDEN),
    ];
    for (case, (path, token, expected)) in refusals.into_iter().enumerate() {
        let (status, body) = h.get(path, token.as_deref()).await;
        assert_eq!(status, expected, "case {case}");
        assert!(!body.to_string().contains("example.com"), "case {case}");
    }
    let now = h.now();
    let signature = sign_device_request(&keypair, "GET", &own, now, &[]);
    let request = Request::get(&own)
        .header("X-Device-Id", device)
        .header("X-Device-Timestamp", now.to_string())
        .header("X-Device-Signature", signature)
        .body(Body::empty());
    let (refused, _) = h.send(request.expect("request")).await;
    assert_eq!(refused, StatusCode::UNAUTHORIZED);

    let traces = || {
        let views = h
            .state
            .db
            .list_moderator_views(SAM, h.now())
            .expect("views");
        let viewed = views.iter().filter(|view| view.last_viewed_day.is_some());
        let log = h
            .state
            .db
            .list_audit_log_for_moderator(PAT, 100)
            .expect("log");
        assert!(
            !log.iter()
                .any(|entry| entry.details_json.contains("example.com"))
        );
        let own = log
            .iter()
            .filter(|e| e.action == "USER_EXCLUDED_SITES_VIEWED");
        (viewed.count(), own.count())
    };
    assert_eq!(traces(), (0, 0));
    h.own().await;
    h.get(&seen, Some(&session(PAT))).await;
    assert_eq!(traces(), (1, 1));

    h.clock.advance(86_400);
    for (path, id) in [(&own, SAM), (&seen, PAT)] {
        let (status, _) = h.get(path, Some(&session(id))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "the session has ended");
    }
}

#[tokio::test]
async fn a_moderator_learns_which_sites_can_be_signed_and_why_others_cannot() {
    let h = harness();
    let sites = json!({ "sites": ["www.Example.com", "bbc.co.uk", "github.io", "printer.lan", "192.0.2.1", ""] });
    let (status, answer) = h.check(&sites, Some(&session(PAT))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer,
        json!([
            { "site": "example.com" },
            { "site": "bbc.co.uk" },
            { "problem": "shared_domain" },
            { "problem": "not_a_website" },
            { "problem": "not_a_website" },
            { "problem": "not_a_website" },
        ])
    );
    for token in [None, Some(session(SAM))] {
        let (status, _) = h.check(&sites, token.as_deref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_check_of_too_many_sites_or_of_something_else_is_refused_without_repeating_it() {
    let h = harness();
    let many = |count: usize| json!({ "sites": vec!["secret.example"; count] });
    let token = session(PAT);
    let (status, _) = h.check(&many(MAX_EXCLUDED_SITES), Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    for body in [
        many(MAX_EXCLUDED_SITES + 1),
        json!({ "sites": "secret.example" }),
        json!({ "sites": [], "secret.example": 1 }),
    ] {
        let (status, answer) = h.check(&body, Some(&token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!answer.to_string().contains("secret"));
    }
}
