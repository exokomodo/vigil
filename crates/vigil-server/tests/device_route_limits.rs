//! Every device route refuses a released device, and device and enrollment routes bound the size of a
//! body and the number of requests, without affecting healthy devices.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier, ServerKeypair,
    TelemetryCounters, sign_device_request, sign_heartbeat,
};
use vigil_server::api::{DEVICE_REPORT_BODY_LIMIT, DEVICE_REQUEST_LIMIT, ENROLL_SOURCE_LIMIT};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    db.create_user(SAM, SAM, None, T0).expect("user");
    for id in [LAPTOP, PHONE] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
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
        keypair,
    }
}

/// Every route a device signs, with a body it would send.
fn device_routes() -> Vec<(Method, String, Vec<u8>)> {
    let request = serde_json::to_vec(&json!({
        "requested_scope": "full",
        "requested_ttl_s": 600,
        "user_reason": "work",
    }))
    .expect("body");
    let events = serde_json::to_vec(&json!({ "events": [] })).expect("body");
    let check_in = serde_json::to_vec(&json!({ "mood": "ok", "note": "" })).expect("body");
    let mut routes = Vec::new();
    for prefix in ["/api/v1", "/api/v1/device"] {
        routes.push((Method::GET, format!("{prefix}/policy/latest"), Vec::new()));
        routes.push((Method::GET, format!("{prefix}/grants/active"), Vec::new()));
        routes.push((Method::POST, format!("{prefix}/heartbeat"), Vec::new()));
        routes.push((Method::POST, format!("{prefix}/events"), events.clone()));
    }
    routes.push((
        Method::POST,
        "/api/v1/access-requests".to_owned(),
        request.clone(),
    ));
    routes.push((Method::POST, "/api/v1/device/requests".to_owned(), request));
    for path in ["/api/v1/access-requests", "/api/v1/device/requests"] {
        routes.push((Method::GET, path.to_owned(), Vec::new()));
    }
    for path in ["summary", "usage"] {
        routes.push((
            Method::GET,
            format!("/api/v1/user/{SAM}/{path}"),
            Vec::new(),
        ));
    }
    routes.push((
        Method::POST,
        format!("/api/v1/user/{SAM}/check-ins"),
        check_in,
    ));
    routes
}

impl Harness {
    fn signed_heartbeat(&self, device_id: &str, seq: u64) -> Vec<u8> {
        let payload = HeartbeatPayload {
            device_id: device_id.to_owned(),
            seq,
            device_unix_ts: T0,
            monotonic_uptime_sec: 100,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        serde_json::to_vec(&signed).expect("body")
    }

    async fn device(
        &self,
        device_id: &str,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(&self.keypair, method.as_str(), path, now, &body);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let _ = to_bytes(response.into_body(), usize::MAX).await;
        status
    }

    async fn enroll(&self, source: &str, body: Vec<u8>) -> StatusCode {
        let address: SocketAddr = source.parse().expect("address");
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(address))
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        response.status()
    }

    fn release(&self, device_id: &str) {
        let changed = self
            .state
            .db
            .set_device_deadman_state(device_id, "unenrolled", Some(T0))
            .expect("release");
        assert!(changed);
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        self.state
            .db
            .list_audit_log(1_000)
            .expect("audit log")
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| serde_json::from_str(&entry.details_json).expect("details"))
            .collect()
    }
}

/// A well-formed enrollment body whose token the server does not know.
fn enroll_body() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "enrollment_token": "unknown",
        "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        "device_name": "laptop",
        "platform": "linux",
        "protection_tier": "TIER_2_HARDENED",
    }))
    .expect("body")
}

#[tokio::test]
async fn a_released_device_is_refused_on_every_device_route_and_alias_and_recorded_once() {
    let h = harness();
    h.release(LAPTOP);
    for (method, path, body) in device_routes() {
        let body = if path.ends_with("/heartbeat") {
            h.signed_heartbeat(LAPTOP, 9)
        } else {
            body
        };
        let status = h.device(LAPTOP, method, &path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(h.audited("RELEASED_DEVICE_REFUSED"), [json!({})]);
    assert_eq!(h.audited("ACCESS_REQUEST_SUBMITTED"), Vec::<Value>::new());

    // Another device of the same user is not affected.
    let status = h
        .device(PHONE, Method::GET, "/api/v1/grants/active", Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_oversized_body_is_refused_on_every_device_body_route_and_enrollment() {
    let h = harness();
    let oversized = vec![b' '; DEVICE_REPORT_BODY_LIMIT + 1];
    for (method, path, _) in device_routes() {
        if method != Method::POST {
            continue;
        }
        let status = h.device(LAPTOP, method, &path, oversized.clone()).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
    for path in ["/api/v1/enroll", "/api/v1/enroll/complete"] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oversized.clone()))
            .expect("request");
        let response = h.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }

    // A heartbeat of a normal size is still accepted.
    let body = h.signed_heartbeat(LAPTOP, 1);
    let status = h
        .device(LAPTOP, Method::POST, "/api/v1/heartbeat", body)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_burst_from_one_device_is_limited_until_the_window_ends_without_affecting_others() {
    let h = harness();
    let path = "/api/v1/device/grants/active";
    for _ in 0..DEVICE_REQUEST_LIMIT.max_requests {
        let status = h.device(LAPTOP, Method::GET, path, Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
    }
    for (method, path, body) in [
        (Method::GET, path, Vec::new()),
        (Method::GET, "/api/v1/policy/latest", Vec::new()),
        (
            Method::POST,
            "/api/v1/heartbeat",
            h.signed_heartbeat(LAPTOP, 1),
        ),
    ] {
        let status = h.device(LAPTOP, method, path, body).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
    assert_eq!(h.audited("DEVICE_REQUEST_LIMITED").len(), 1);

    let body = h.signed_heartbeat(PHONE, 1);
    let status = h
        .device(PHONE, Method::POST, "/api/v1/heartbeat", body)
        .await;
    assert_eq!(status, StatusCode::OK);

    h.clock.advance(DEVICE_REQUEST_LIMIT.window_secs);
    let status = h.device(LAPTOP, Method::GET, path, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_burst_of_enrollments_from_one_source_is_limited_without_affecting_others() {
    let h = harness();
    let home = "198.51.100.7:4000";
    for _ in 0..ENROLL_SOURCE_LIMIT.max_requests {
        assert_eq!(h.enroll(home, enroll_body()).await, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        h.enroll(home, enroll_body()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Two sources can share a counter, once in 65,536 times. Three others do not all share the one of `home`.
    let mut others = Vec::new();
    for source in ["203.0.113.9:1", "203.0.113.10:1", "203.0.113.11:1"] {
        others.push(h.enroll(source, enroll_body()).await);
    }
    assert!(others.contains(&StatusCode::NOT_FOUND));

    h.clock.advance(ENROLL_SOURCE_LIMIT.window_secs);
    assert_eq!(h.enroll(home, enroll_body()).await, StatusCode::NOT_FOUND);
}
