//! A user asks for access from the console with their own session, and for nobody else.

use std::io;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity, sign_device_request,
};
use vigil_server::access_requests::{
    ACCESS_REQUEST_LIMIT, MAX_REASON_CHARS, MAX_TTL_SECS, USER_BODY_LIMIT,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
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
        assert_eq!(status, StatusCode::OK, "{path}");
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

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for LogBuffer {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn neither_the_log_the_audit_entries_nor_the_alert_repeat_what_was_asked() {
    let h = harness();
    let log = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(log.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::info!("capturing");

    let secret = Uuid::new_v4().simple().to_string();
    let domain = format!("{secret}.example.com");
    let mut body = with("user_reason", secret.clone());
    body["domain"] = domain.into();
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::CREATED);
    body["requested_ttl_s"] = secret.clone().into();
    assert_eq!(h.post_as_sam(&body).await.0, StatusCode::BAD_REQUEST);

    let logged = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
    assert!(logged.contains("capturing"));
    assert!(!logged.contains(&secret));
    let audit = h.state.db.list_audit_log(100).expect("audit");
    assert!(!format!("{audit:?}").contains(&secret));
    assert!(!format!("{:?}", h.notifier.snapshot()).contains(&secret));
}
