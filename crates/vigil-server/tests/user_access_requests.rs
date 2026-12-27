//! A user asks for access from the console with their own session, and for nobody else.

#[path = "support/test_log.rs"]
mod test_log;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use test_log::TestLog;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, MAX_REASON_CHARS, ModeratorKeypair, OfflineSecret, ServerKeypair,
    TelemetrySeverity, UnlockGrant, UsageReport, moderator_key_text, sign_device_request,
    sign_grant,
};
use vigil_server::access_requests::{ACCESS_REQUEST_LIMIT, MAX_TTL_SECS, USER_BODY_LIMIT};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{DEFAULT_ORGANIZATION, Database, NewDevice, PolicyRecord};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_LAPTOP: &str = "dev_sam_laptop";
const SAM_OLD_PHONE: &str = "dev_sam_old_phone";
const ALEX_LAPTOP: &str = "dev_alex_laptop";
const ALLY: &str = "mod_ally";
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let keypair = DeviceKeypair::generate();

    for id in [ALLY, STRANGER] {
        let password = uuid::Uuid::new_v4().to_string();
        db.create_moderator(id, id, id, &password, id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.create_user_session(&session(id), id, T0, T0 + 86_400)
            .expect("user session");
    }
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    db.assign_moderator(STRANGER, ALEX, "primary", T0)
        .expect("assign");
    for (id, user_id, key) in [
        (SAM_LAPTOP, SAM, &keypair),
        (SAM_OLD_PHONE, SAM, &DeviceKeypair::generate()),
        (ALEX_LAPTOP, ALEX, &DeviceKeypair::generate()),
    ] {
        db.create_device(&NewDevice {
            id,
            user_id,
            name: id,
            platform: "linux",
            device_pk_b64: &key.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    db.set_device_deadman_state(SAM_OLD_PHONE, "unenrolled", Some(T0))
        .expect("release");

    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        keypair,
    }
}

fn ask(device_id: &str) -> Value {
    json!({
        "device_id": device_id,
        "domain": "forum.example.com",
        "requested_ttl_s": 3_600,
        "user_reason": "Parts list",
    })
}

fn with(field: &str, value: impl Into<Value>) -> Value {
    let mut body = ask(SAM_LAPTOP);
    body[field] = value.into();
    body
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn post(&self, user_id: &str, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
        let mut request = Request::post(format!("/api/v1/user/{user_id}/access-requests"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::from(body.to_string())).expect("request"))
            .await
    }

    async fn post_as_sam(&self, body: &Value) -> (StatusCode, Value) {
        self.post(SAM, Some(&session(SAM)), body).await
    }

    async fn get(&self, path: &str, token: &str) -> Value {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    async fn post_as_device(&self, path: &str, body: &Value) -> StatusCode {
        let body = body.to_string();
        let signature = sign_device_request(
            &self.keypair,
            Method::POST.as_str(),
            path,
            T0,
            body.as_bytes(),
        );
        let request = Request::post(path)
            .header("X-Device-Id", SAM_LAPTOP)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await.0
    }

    fn stored(&self) -> usize {
        [SAM, ALEX]
            .map(|id| self.state.db.list_requests_for_user(id, 100).expect("list"))
            .concat()
            .len()
    }

    fn assert_nothing_happened(&self) {
        assert_eq!(self.stored(), 0);
        assert_eq!(self.notifier.snapshot(), []);
        let audit = self.state.db.list_audit_log(100).expect("audit");
        assert!(audit.iter().all(|e| e.action != "ACCESS_REQUEST_SUBMITTED"));
    }
}

#[tokio::test]
async fn a_request_reaches_the_ally_and_the_user_sees_its_state() {
    let h = harness();
    let (status, created) = h.post_as_sam(&with("domain", " Forum.Example.com. ")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["requested_scope"], "domain:forum.example.com");
    assert_eq!(created["status"], "pending");
    assert_eq!(created["user_id"], SAM);
    assert_eq!(created["device_id"], SAM_LAPTOP);
    let id = created["id"].as_str().expect("id");

    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].user_id, SAM);

    let audit = h.state.db.list_audit_log(100).expect("audit");
    let entry = audit
        .iter()
        .find(|e| e.action == "ACCESS_REQUEST_SUBMITTED")
        .expect("entry");
    assert_eq!(entry.actor_type, "user");
    assert_eq!(entry.actor_id, SAM);
    assert_eq!(entry.target_id.as_deref(), Some(id));
    let details: Value = serde_json::from_str(&entry.details_json).expect("details");
    assert_eq!(details, json!({ "device_id": SAM_LAPTOP, "ttl_s": 3_600 }));

    let waiting = h.get("/api/v1/mod/requests", &session(ALLY)).await;
    assert_eq!(waiting, json!([created]));
    let unassigned = h.get("/api/v1/mod/requests", &session(STRANGER)).await;
    assert_eq!(unassigned, json!([]));

    let deny = Request::post(format!("/api/v1/mod/requests/{id}/resolve"))
        .header(header::AUTHORIZATION, format!("Bearer {}", session(ALLY)))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "approve": false }).to_string()))
        .expect("request");
    assert_eq!(h.send(deny).await.0, StatusCode::OK);

    let own = h
        .get(&format!("/api/v1/user/{SAM}/summary"), &session(SAM))
        .await;
    assert_eq!(own["recent_requests"][0]["id"], id);
    assert_eq!(own["recent_requests"][0]["status"], "denied");
    let other = h
        .get(&format!("/api/v1/user/{ALEX}/summary"), &session(ALEX))
        .await;
    assert_eq!(other["recent_requests"], json!([]));
}

#[tokio::test]
async fn only_the_users_own_session_is_accepted() {
    let h = harness();
    let body = ask(SAM_LAPTOP);
    for token in [None, Some("unknown"), Some(&session(ALLY) as &str)] {
        let (status, _) = h.post(SAM, token, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{token:?}");
    }
    let (status, _) = h.post(SAM, Some(&session(ALEX)), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let path = format!("/api/v1/user/{SAM}/access-requests");
    assert_eq!(
        h.post_as_device(&path, &body).await,
        StatusCode::UNAUTHORIZED
    );

    h.clock.advance(86_401);
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::UNAUTHORIZED);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn a_user_id_in_the_body_changes_nothing() {
    let h = harness();
    let (status, created) = h.post_as_sam(&with("user_id", ALEX)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["user_id"], SAM);
    let alex = h.state.db.list_requests_for_user(ALEX, 10).expect("list");
    assert!(alex.is_empty());
}

#[tokio::test]
async fn the_device_has_to_be_the_users_own_and_still_enrolled() {
    let h = harness();
    let someone_elses = h.post_as_sam(&ask(ALEX_LAPTOP)).await;
    let unknown = h.post_as_sam(&ask("dev_unknown")).await;
    assert_eq!(someone_elses.0, StatusCode::NOT_FOUND);
    assert_eq!(someone_elses, unknown);

    let (status, _) = h.post_as_sam(&ask(SAM_OLD_PHONE)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn malformed_and_oversized_requests_are_refused() {
    let h = harness();
    let long = |chars: usize| "é".repeat(chars);
    for body in [
        json!({}),
        with("domain", ""),
        with("domain", "com"),
        with("domain", "*.example.com"),
        with("domain", "example.com/path"),
        with("domain", "192.0.2.1"),
        with("domain", "example.com\nunenroll"),
        with("domain", format!("{}.example.com", "a".repeat(300))),
        with("user_reason", "  "),
        with("user_reason", long(MAX_REASON_CHARS + 1)),
        with("requested_ttl_s", 0),
        with("requested_ttl_s", MAX_TTL_SECS + 1),
        with("requested_ttl_s", -1),
    ] {
        let (status, _) = h.post_as_sam(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, _) = h
        .post_as_sam(&with("user_reason", long(USER_BODY_LIMIT)))
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    h.assert_nothing_happened();

    let (status, _) = h
        .post_as_sam(&with("user_reason", long(MAX_REASON_CHARS)))
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_user_asks_for_one_name_or_for_the_whole_site() {
    let h = harness();
    for (domain, whole, scope) in [
        ("www.example.com", false, "domain:www.example.com"),
        ("www.example.com", true, "domain:*.example.com"),
        ("bbc.co.uk", false, "domain:bbc.co.uk"),
        ("www.bbc.co.uk", true, "domain:*.bbc.co.uk"),
        ("github.io", false, "domain:github.io"),
        ("sam.github.io", true, "domain:*.sam.github.io"),
    ] {
        let mut body = with("domain", domain);
        body["include_subdomains"] = whole.into();
        let (status, created) = h.post_as_sam(&body).await;
        assert_eq!(status, StatusCode::CREATED, "{domain}");
        assert_eq!(created["requested_scope"], scope);
    }
}

#[tokio::test]
async fn the_sites_of_strangers_cannot_be_asked_for_together() {
    let h = harness();
    for (domain, expected) in [
        ("github.io", StatusCode::UNPROCESSABLE_ENTITY),
        ("www.co.uk", StatusCode::UNPROCESSABLE_ENTITY),
        ("co.uk", StatusCode::BAD_REQUEST),
        ("*.example.com", StatusCode::BAD_REQUEST),
    ] {
        let mut body = with("domain", domain);
        body["include_subdomains"] = true.into();
        assert_eq!(h.post_as_sam(&body).await.0, expected, "{domain}");
    }
    for scope in [
        "domain:*.github.io",
        " allow_domain: *.co.uk",
        "domain:*.com",
    ] {
        let body =
            json!({ "requested_scope": scope, "requested_ttl_s": 60, "user_reason": "work" });
        let status = h.post_as_device("/api/v1/access-requests", &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{scope}");
    }
    h.assert_nothing_happened();
}

#[tokio::test]
async fn a_device_request_has_the_same_limits() {
    let h = harness();
    let request = |scope: &str, ttl: u64, reason: &str| json!({ "requested_scope": scope, "requested_ttl_s": ttl, "user_reason": reason });
    let path = "/api/v1/access-requests";
    for body in [
        request(&"a".repeat(1_000), 60, "work"),
        request("domain:a.example", MAX_TTL_SECS + 1, "work"),
        request("domain:a.example", 60, &"a".repeat(MAX_REASON_CHARS + 1)),
    ] {
        assert_eq!(h.post_as_device(path, &body).await, StatusCode::BAD_REQUEST);
    }
    h.assert_nothing_happened();
}

#[tokio::test]
async fn requests_are_counted_per_user_over_the_console_and_their_devices() {
    let h = harness();
    let from_device =
        json!({ "requested_scope": "pause_all", "requested_ttl_s": 60, "user_reason": "work" });
    for path in ["/api/v1/access-requests", "/api/v1/device/requests"] {
        let status = h.post_as_device(path, &from_device).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    for _ in 2..ACCESS_REQUEST_LIMIT.max_requests {
        let (status, _) = h.post_as_sam(&ask(SAM_LAPTOP)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let sent = h.notifier.snapshot().len();
    let (status, _) = h.post_as_sam(&ask(SAM_LAPTOP)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = h
        .post_as_device("/api/v1/access-requests", &from_device)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h.notifier.snapshot().len(), sent);

    let (status, _) = h.post(ALEX, Some(&session(ALEX)), &ask(ALEX_LAPTOP)).await;
    assert_eq!(status, StatusCode::CREATED);
    h.clock.advance(ACCESS_REQUEST_LIMIT.window_secs);
    let (status, _) = h.post_as_sam(&ask(SAM_LAPTOP)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn neither_the_log_the_audit_entries_nor_the_alert_repeat_what_was_asked() {
    let h = harness();
    let log = TestLog::start();
    tracing::info!("capturing");

    let secret = Uuid::new_v4().simple().to_string();
    let domain = format!("{secret}.example.com");
    let mut body = with("user_reason", secret.clone());
    body["domain"] = domain.into();
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::CREATED);
    body["requested_ttl_s"] = secret.clone().into();
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::BAD_REQUEST);

    assert!(log.take().contains("capturing"));
    let logged = log.with_other_threads();
    assert!(logged.contains("capturing"));
    assert!(!logged.contains(&secret));
    let audit = h.state.db.list_audit_log(100).expect("audit");
    assert!(!format!("{audit:?}").contains(&secret));
    assert!(!format!("{:?}", h.notifier.snapshot()).contains(&secret));
}

const GAME: &str = "org.example.game";
const BROWSER: &str = "org.example.browser";

fn ask_app(app: &str) -> Value {
    json!({
        "device_id": SAM_LAPTOP,
        "app": app,
        "requested_ttl_s": 1_800,
        "user_reason": "Finish the level",
    })
}

impl Harness {
    /// Store a policy for all devices of `user_id`, with these rules for apps.
    fn set_app_rules(&self, user_id: &str, version: u64, apps: &Value) {
        let payload = json!({ "policy_id": "p", "policy_version": version, "user_id": user_id,
                              "issued_at": T0, "not_before": T0, "expires_at": T0 + 1, "apps": apps });
        self.store_policy(user_id, version, payload.to_string());
    }

    fn store_policy(&self, user_id: &str, version: u64, payload_jcs: String) {
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: format!("pol_{user_id}_{version}"),
                user_id: user_id.to_owned(),
                device_id: None,
                version,
                payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: "key".to_owned(),
                signature_b64: String::new(),
                created_at: T0,
            })
            .expect("policy");
    }

    /// Store an hour of time in the browser and in an editor on Sam's laptop.
    fn use_apps(&self) {
        let record = |app: &str, category: &str| {
            json!({
                "start_unix_ts": T0 - 3_600, "utc_offset_min": 0, "foreground_seconds": 60,
                "attributes": { "vigil.app.id": app, "vigil.app.category": category },
            })
        };
        let records = [record(BROWSER, "browsers"), record("editor", "development")];
        let report: UsageReport =
            serde_json::from_value(json!({ "records": records })).expect("report");
        self.state
            .db
            .in_transaction(|tx| tx.store_usage(SAM_LAPTOP, &report, 0, T0))
            .expect("usage");
    }

    async fn apps_in_summary(&self, user_id: &str) -> Value {
        let path = format!("/api/v1/user/{user_id}/summary");
        self.get(&path, &session(user_id)).await["apps_to_ask_for"].clone()
    }

    async fn resolve(&self, token: &str, request: &str, body: &Value) -> StatusCode {
        let request = Request::post(format!("/api/v1/mod/requests/{request}/resolve"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await.0
    }
}

fn game_limit() -> Value {
    json!({ "limits": [{ "id": "games", "apps": [GAME], "daily_budget_minutes": 30 }] })
}

#[tokio::test]
async fn a_user_asks_for_an_app_that_the_rules_name_or_that_is_in_a_limited_category() {
    let h = harness();
    h.set_app_rules(
        SAM,
        1,
        &json!({
            "deny": [GAME],
            "close_denied": true,
            "limits": [{ "id": "web", "apps": ["category:browsers"], "daily_budget_minutes": 30 }],
        }),
    );
    h.set_app_rules(ALEX, 1, &json!({ "deny": ["org.example.other"] }));
    h.use_apps();

    let apps = [
        json!({ "app": BROWSER, "restrictions": ["limited"] }),
        json!({ "app": GAME, "restrictions": ["blocked"] }),
    ];
    assert_eq!(
        h.apps_in_summary(SAM).await,
        json!([{ "device_id": SAM_LAPTOP, "policy_version": 1, "apps": apps, "closes_denied": true }])
    );
    for app in [GAME, BROWSER] {
        let (status, created) = h.post_as_sam(&ask_app(app)).await;
        assert_eq!(status, StatusCode::CREATED, "{app}");
        assert_eq!(created["requested_scope"], format!("app:{app}"));
        assert_eq!(created["requested_ttl_s"], 1_800);
        assert_eq!(created["user_reason"], "Finish the level");
        assert_eq!(created["status"], "pending");
        assert_eq!(created["granted"], Value::Null);
        let waiting = h.get("/api/v1/mod/requests", &session(ALLY)).await;
        assert!(waiting.as_array().expect("list").contains(&created));
    }
    let unassigned = h.get("/api/v1/mod/requests", &session(STRANGER)).await;
    assert_eq!(unassigned, json!([]));
    let grants = h.state.db.list_active_grants(SAM_LAPTOP, T0);
    assert!(grants.expect("grants").is_empty());

    let audit = h.state.db.list_audit_log(100).expect("audit");
    assert!(!format!("{audit:?}").contains(GAME));
    assert!(!format!("{:?}", h.notifier.snapshot()).contains(GAME));
}

#[tokio::test]
async fn an_app_that_no_rule_is_about_cannot_be_asked_for() {
    let h = harness();
    assert_eq!(
        h.apps_in_summary(SAM).await,
        json!([{ "device_id": SAM_LAPTOP, "policy_version": null, "apps": null, "closes_denied": false }])
    );
    let refused = async |app: &str| {
        let (status, _) = h.post_as_sam(&ask_app(app)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{app}");
    };
    refused(GAME).await;

    h.use_apps();
    h.set_app_rules(ALEX, 1, &json!({ "deny": ["org.example.other"] }));
    h.set_app_rules(SAM, 1, &json!({ "deny": [GAME, "category:games"] }));
    for app in [
        "org.example.other",
        "editor",
        BROWSER,
        "category:games",
        "Org.Example.Game",
        "org.example.game\nunenroll",
        "",
    ] {
        refused(app).await;
    }

    h.set_app_rules(SAM, 2, &json!({}));
    refused(GAME).await;
    h.store_policy(SAM, 3, "{}".to_owned());
    refused(GAME).await;
    assert_eq!(
        h.apps_in_summary(SAM).await,
        json!([{ "device_id": SAM_LAPTOP, "policy_version": 3, "apps": null, "closes_denied": false }])
    );
    h.assert_nothing_happened();
}

#[tokio::test]
async fn an_app_is_asked_for_only_by_the_user_of_the_device() {
    let h = harness();
    h.set_app_rules(SAM, 1, &game_limit());
    h.set_app_rules(ALEX, 1, &game_limit());
    let body = ask_app(GAME);
    for token in [None, Some("unknown"), Some(&session(ALLY) as &str)] {
        let (status, _) = h.post(SAM, token, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = h.post(SAM, Some(&session(ALEX)), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let path = format!("/api/v1/user/{SAM}/access-requests");
    assert_eq!(
        h.post_as_device(&path, &body).await,
        StatusCode::UNAUTHORIZED
    );

    let on = |device: &str| {
        let mut body = ask_app(GAME);
        body["device_id"] = device.into();
        body
    };
    let someone_elses = h.post_as_sam(&on(ALEX_LAPTOP)).await;
    assert_eq!(someone_elses.0, StatusCode::NOT_FOUND);
    assert_eq!(someone_elses, h.post_as_sam(&on("dev_unknown")).await);
    let (status, _) = h.post_as_sam(&on(SAM_OLD_PHONE)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    h.clock.advance(86_401);
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::UNAUTHORIZED);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn a_malformed_request_for_an_app_is_refused() {
    let h = harness();
    h.set_app_rules(SAM, 1, &game_limit());
    let changed = |field: &str, value: Value| {
        let mut body = ask_app(GAME);
        body[field] = value;
        body
    };
    let mut neither = ask_app(GAME);
    neither.as_object_mut().expect("object").remove("app");
    let key = moderator_key_text(&ModeratorKeypair::generate());
    let picture = format!("data:image/png;base64,{}", "iVBORw0KGgo".repeat(20));
    for (case, body) in [
        ("neither", neither),
        ("both", changed("domain", "example.com".into())),
        ("whole site", changed("include_subdomains", true.into())),
        ("no reason", changed("user_reason", " ".into())),
        (
            "long reason",
            changed("user_reason", "a".repeat(MAX_REASON_CHARS + 1).into()),
        ),
        (
            "a key",
            changed("user_reason", format!("my {}", *key).into()),
        ),
        ("a picture", changed("user_reason", picture.into())),
        ("no time", changed("requested_ttl_s", 0.into())),
        (
            "too long",
            changed("requested_ttl_s", (MAX_TTL_SECS + 1).into()),
        ),
    ] {
        let (status, _) = h.post_as_sam(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
    }
    h.assert_nothing_happened();
}

#[tokio::test]
async fn a_reason_with_a_signing_key_is_refused_for_every_request() {
    let h = harness();
    let key = moderator_key_text(&ModeratorKeypair::generate());
    let (status, _) = h.post_as_sam(&with("user_reason", key.as_str())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = json!({ "requested_scope": "domain:a.example", "requested_ttl_s": 60, "user_reason": key.as_str() });
    let status = h.post_as_device("/api/v1/access-requests", &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn only_an_acting_ally_opens_an_app_and_only_with_a_signed_grant() {
    const SIGNER: &str = "mod_signer";
    const VIEWER: &str = "mod_viewer";
    const FORMER: &str = "mod_former";
    const ELSEWHERE: &str = "mod_elsewhere";
    let h = harness();
    let db = &h.state.db;
    db.create_organization("org_other", "Other")
        .expect("organization");
    let mut keys = Vec::new();
    for (id, organization) in [
        (SIGNER, DEFAULT_ORGANIZATION),
        (VIEWER, DEFAULT_ORGANIZATION),
        (FORMER, DEFAULT_ORGANIZATION),
        (ELSEWHERE, "org_other"),
    ] {
        let key = ModeratorKeypair::generate();
        let public = key.public_key();
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator_in(
            organization,
            id,
            id,
            id,
            &password,
            &public.to_base64url(),
            public.key_id(),
            T0,
        )
        .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("session");
        keys.push((id, key));
    }
    db.assign_moderator(SIGNER, SAM, "primary", T0)
        .expect("assign");
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("assign");
    db.assign_moderator(FORMER, SAM, "backup", T0)
        .expect("assign");
    h.set_app_rules(SAM, 1, &game_limit());
    let (_, created) = h.post_as_sam(&ask_app(GAME)).await;
    let id = created["id"].as_str().expect("id");
    // This ends the session of the user too.
    db.change_assignment(SIGNER, FORMER, SAM, "viewer", T0)
        .expect("role");

    let approval = |moderator: &str, lifetime: u64| {
        let key = &keys.iter().find(|(id, _)| *id == moderator).expect("key").1;
        let grant = UnlockGrant {
            grant_id: format!("grt_{moderator}"),
            device_id: SAM_LAPTOP.to_owned(),
            issued_by_moderator_id: moderator.to_owned(),
            scope: GrantScope::AllowApp(GAME.to_owned()),
            reason: "test".to_owned(),
            not_before: T0,
            expires_at: T0 + lifetime,
            single_use: false,
        };
        json!({ "approve": true, "grant_envelope": sign_grant(&grant, key).expect("sign") })
    };
    let is_open = || {
        let grants = db.list_active_grants(SAM_LAPTOP, T0).expect("grants");
        let request = db.get_access_request(id).expect("query").expect("request");
        assert_eq!(grants.is_empty(), request.status == "pending");
        !grants.is_empty()
    };
    for (moderator, expected) in [
        (VIEWER, StatusCode::FORBIDDEN),
        (FORMER, StatusCode::FORBIDDEN),
        (ELSEWHERE, StatusCode::NOT_FOUND),
    ] {
        let body = approval(moderator, 600);
        let status = h.resolve(&session(moderator), id, &body).await;
        assert_eq!(status, expected, "{moderator}");
        assert!(!is_open(), "{moderator}");
    }
    for (case, body) in [
        ("no grant", json!({ "approve": true })),
        ("signed by a viewer", approval(VIEWER, 600)),
        ("longer than any grant", approval(SIGNER, MAX_TTL_SECS + 1)),
    ] {
        let status = h.resolve(&session(SIGNER), id, &body).await;
        assert!(status.is_client_error(), "{case}: {status}");
        assert!(!is_open(), "{case}");
    }
    let status = h
        .resolve(&session(SIGNER), id, &approval(SIGNER, 600))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_open());
    let path = "/api/v1/access-requests";
    let (_, listed) = h.list_as(path, SAM_LAPTOP, &h.keypair).await;
    let listed = &listed["requests"][0];
    assert_eq!(listed["status"], "approved");
    assert_eq!(listed["grant_id"], format!("grt_{SIGNER}"));
    assert_eq!(listed["approved_until"], T0 + 600);
}

impl Harness {
    /// Ask with this device ID and signature key how the requests for the device stand.
    async fn list_as(
        &self,
        path: &str,
        device_id: &str,
        key: &DeviceKeypair,
    ) -> (StatusCode, Value) {
        let signature = sign_device_request(key, Method::GET.as_str(), path, T0, &[]);
        let request = Request::get(path)
            .header("X-Device-Id", device_id)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::empty())
            .expect("request");
        self.send(request).await
    }
}

#[tokio::test]
async fn a_device_sees_how_its_requests_stand_and_not_the_reasons() {
    let h = harness();
    for path in ["/api/v1/access-requests", "/api/v1/device/requests"] {
        let (status, none) = h.list_as(path, SAM_LAPTOP, &h.keypair).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(none, json!({ "requests": [] }));
    }
    let (_, first) = h.post_as_sam(&ask(SAM_LAPTOP)).await;
    let (status, _) = h.post(ALEX, Some(&session(ALEX)), &ask(ALEX_LAPTOP)).await;
    assert_eq!(status, StatusCode::CREATED);

    let path = "/api/v1/access-requests";
    let (_, waiting) = h.list_as(path, SAM_LAPTOP, &h.keypair).await;
    let mut expected = json!({
        "id": first["id"],
        "requested_scope": "domain:forum.example.com",
        "requested_ttl_s": 3_600,
        "status": "pending",
        "grant_id": null,
        "approved_until": null,
        "created_at": T0,
    });
    assert_eq!(waiting, json!({ "requests": [expected] }));

    let id = first["id"].as_str().expect("id");
    let deny = json!({ "approve": false });
    assert_eq!(h.resolve(&session(ALLY), id, &deny).await, StatusCode::OK);
    expected["status"] = "denied".into();
    let (_, answered) = h.list_as(path, SAM_LAPTOP, &h.keypair).await;
    assert_eq!(answered, json!({ "requests": [expected] }));
}

#[tokio::test]
async fn only_the_device_itself_can_ask_how_its_requests_stand() {
    let h = harness();
    let path = "/api/v1/access-requests";
    let (status, _) = h
        .list_as(path, SAM_LAPTOP, &DeviceKeypair::generate())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The right key for another device.
    let (status, _) = h.list_as(path, ALEX_LAPTOP, &h.keypair).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A session of the user or of a moderator is no signature.
    for token in [None, Some(session(SAM)), Some(session(ALLY))] {
        let mut request = Request::get(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let (status, _) = h.send(request.body(Body::empty()).expect("request")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // A signature for sending a request does not count for reading them.
    let signature = sign_device_request(&h.keypair, Method::POST.as_str(), path, T0, &[]);
    let request = Request::get(path)
        .header("X-Device-Id", SAM_LAPTOP)
        .header("X-Device-Timestamp", T0.to_string())
        .header("X-Device-Signature", signature)
        .body(Body::empty())
        .expect("request");
    assert_eq!(h.send(request).await.0, StatusCode::UNAUTHORIZED);
}
