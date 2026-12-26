//! An enrollment that cannot finish leaves its token usable, and a device that never reported is told apart from
//! one that went silent.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, OfflineSecret, PolicyBundle, ServerKeypair,
    StarterProfileKind, TelemetrySeverity, build_starter_policy, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DeviceRecord, NewDevice, NewHeartbeat, PolicyRecord};
use vigil_server::deadman::{REMINDER_INTERVAL_SECS, sweep_deadman_switch};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    ally: ModeratorKeypair,
    session: String,
    app: Router,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let [ally, _] = [ALLY, STRANGER].map(|id| {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        keypair
    });
    db.create_user_with_primary(SAM, SAM, None, ALLY, T0)
        .expect("user");
    let session = random();
    db.create_moderator_session(&session, ALLY, T0, T0 + 30 * DAY)
        .expect("session");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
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
        ally,
        session,
    }
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn post_enrollment(&self, body: &Value) -> (StatusCode, Value) {
        let request = Request::post("/api/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await
    }

    async fn enroll(&self, token: &str, platform: &str) -> (StatusCode, Value) {
        self.post_enrollment(&enrollment(token, platform)).await
    }

    async fn read(&self, path: &str) -> Value {
        let request = Request::get(format!("/api/v1/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    fn token_from(&self, moderator: &str) -> String {
        let token = random();
        self.state
            .db
            .create_enrollment_token(&token, SAM, moderator, "TIER_2_HARDENED", T0 + DAY)
            .expect("token");
        token
    }

    fn publish(&self, version: u64, not_before: u64, expires_at: u64) {
        let policy = PolicyBundle {
            policy_version: version,
            not_before,
            expires_at,
            ..build_starter_policy(StarterProfileKind::Standard, "pol", SAM, None, T0, 30)
        };
        let envelope = sign_policy(&policy, &self.ally).expect("sign");
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: format!("pol_{version}"),
                user_id: SAM.to_owned(),
                device_id: None,
                version,
                payload_jcs: envelope.payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: envelope.moderator_key_id,
                signature_b64: envelope.signature_ed25519,
                created_at: T0,
            })
            .expect("policy");
    }

    fn device(&self, id: &str) -> DeviceRecord {
        self.state.db.get_device(id).expect("db").expect("device")
    }

    fn add_device(&self, id: &str) {
        self.state
            .db
            .create_device(&NewDevice {
                id,
                user_id: SAM,
                name: id,
                platform: "linux",
                device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
    }

    fn refused_enrollments(&self) -> Vec<Value> {
        let log = self
            .state
            .db
            .list_audit_log_for_moderator(ALLY, 100)
            .expect("audit log");
        log.iter()
            .rev()
            .filter(|entry| entry.action == "ENROLLMENT_REFUSED")
            .map(|entry| serde_json::from_str(&entry.details_json).expect("details"))
            .collect()
    }

    fn devices(&self) -> usize {
        self.state.db.list_devices(None).expect("devices").len()
    }
}

fn enrollment(token: &str, platform: &str) -> Value {
    json!({
        "enrollment_token": token,
        "device_name": "laptop",
        "platform": platform,
        "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
    })
}

fn message(body: &Value) -> &str {
    body["error"].as_str().expect("error")
}

#[tokio::test]
async fn rules_that_no_device_would_accept_leave_the_token_usable() {
    for (not_before, expires_at, reason, says) in [
        (T0 - 9 * DAY, T0 - 1, "rules_ended", "publish new rules"),
        (T0 + 1, T0 + 9 * DAY, "rules_not_begun", "have not begun"),
    ] {
        let h = harness();
        h.publish(1, not_before, expires_at);
        let token = h.token_from(ALLY);
        for _ in 0..3 {
            let (status, body) = h.enroll(&token, "linux").await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(message(&body).contains(says), "{body}");
            assert!(message(&body).contains("not used up"), "{body}");
        }
        assert_eq!(h.devices(), 0);
        // The moderator can see that somebody tried, once an hour.
        assert_eq!(h.refused_enrollments(), [json!({ "reason": reason })]);

        h.publish(2, T0, T0 + DAY);
        assert_eq!(h.enroll(&token, "linux").await.0, StatusCode::CREATED);
        assert_eq!(h.enroll(&token, "linux").await.0, StatusCode::CONFLICT);
        assert_eq!(h.devices(), 1);
    }
}

#[tokio::test]
async fn a_setup_that_can_finish_is_not_refused() {
    let h = harness();
    // Before the first rules, a device enrolls and waits for them.
    let (status, body) = h.enroll(&h.token_from(ALLY), "linux").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["initial_policy"], Value::Null);

    // The first and the last second of the rules count, as they do on the device.
    for (version, not_before, expires_at) in [(1, T0, T0 + DAY), (2, T0 - DAY, T0)] {
        h.publish(version, not_before, expires_at);
        let (status, _) = h.enroll(&h.token_from(ALLY), "linux").await;
        assert_eq!(status, StatusCode::CREATED);
    }

    // An Apple device that only MDM manages never reads the rules.
    h.publish(3, T0 - DAY, T0 - 1);
    for platform in ["ios", "macos"] {
        let (status, _) = h.enroll(&h.token_from(ALLY), platform).await;
        assert_eq!(status, StatusCode::CREATED, "{platform}");
    }
    assert_eq!(h.refused_enrollments(), Vec::<Value>::new());
}

#[tokio::test]
async fn a_request_that_cannot_be_read_leaves_the_token_usable() {
    let h = harness();
    let token = h.token_from(ALLY);
    let mut unreadable = enrollment(&token, "linux");
    unreadable["offline_ikm_b64"] = json!("not base64url!");
    let (status, _) = h.post_enrollment(&unreadable).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(h.enroll(&token, "linux").await.0, StatusCode::CREATED);
}

/// Whoever has no usable token learns nothing about the rules, and leaves no entry in anyone's record.
#[tokio::test]
async fn without_a_usable_token_nothing_is_said_about_the_rules() {
    let h = harness();
    h.publish(1, T0, T0 + 60);
    let used = h.token_from(ALLY);
    assert_eq!(h.enroll(&used, "linux").await.0, StatusCode::CREATED);
    let expired = h.token_from(ALLY);
    let foreign = h.token_from(STRANGER);

    h.clock.set(T0 + 61);
    let unknown = random();
    let mut refused = vec![
        (used, StatusCode::CONFLICT, "already used"),
        (foreign, StatusCode::CONFLICT, "may no longer act"),
        (unknown, StatusCode::NOT_FOUND, "does not know"),
        (String::new(), StatusCode::NOT_FOUND, "does not know"),
    ];
    for (token, status, says) in refused.drain(..) {
        let (answered, body) = h.enroll(&token, "linux").await;
        assert_eq!(answered, status, "{body}");
        assert!(message(&body).contains(says), "{body}");
        assert!(message(&body).contains("for a new one"), "{body}");
        assert!(!message(&body).contains("rules"), "{body}");
    }
    h.clock.set(T0 + DAY + 1);
    let (status, body) = h.enroll(&expired, "linux").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message(&body).contains("has expired"), "{body}");

    let mut no_token = enrollment("", "linux");
    no_token
        .as_object_mut()
        .expect("body")
        .remove("enrollment_token");
    let (status, _) = h.post_enrollment(&no_token).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(h.devices(), 1);
    assert_eq!(h.refused_enrollments(), Vec::<Value>::new());
}

#[tokio::test]
async fn an_unfinished_setup_is_named_and_alerts_like_any_silent_device() {
    let h = harness();
    h.add_device("dev_unfinished");
    h.add_device("dev_worked");
    let heard = h.state.db.in_transaction(|tx| {
        tx.record_heartbeat(&NewHeartbeat {
            device_id: "dev_worked",
            seq: 1,
            device_unix_ts: T0,
            received_at: T0,
            monotonic_uptime_sec: 1,
            active_policy_version: 1,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: None,
        })
    });
    assert!(heard.expect("heartbeat"));
    assert!(h.device("dev_unfinished").setup_unfinished);
    assert!(!h.device("dev_worked").setup_unfinished);

    h.clock.set(T0 + 3_601);
    assert_eq!(
        sweep_deadman_switch(&h.state).await.expect("sweep").len(),
        2
    );
    h.clock.set(T0 + 3_601 + REMINDER_INTERVAL_SECS);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    for (id, unfinished) in [("dev_unfinished", true), ("dev_worked", false)] {
        let device = h.device(id);
        assert_eq!(device.deadman_state, "missing");
        assert_eq!(device.setup_unfinished, unfinished, "{id}");
        let alerts = h.notifier.snapshot();
        let of_device: Vec<_> = alerts.iter().filter(|a| a.device_id == id).collect();
        assert_eq!(of_device.len(), 2, "{id}");
        for alert in of_device {
            assert_eq!(alert.severity, TelemetrySeverity::CriticalDeadman);
        }
    }

    // Every list of devices says it, and the unfinished one is as urgent as the silent one.
    let listed = h.read("mod/devices").await;
    let digest = h.read(&format!("mod/users/{SAM}/digest")).await;
    let triage = digest["triage"].as_array().expect("triage");
    assert_eq!(triage.len(), 2);
    for device in listed.as_array().expect("devices") {
        let unfinished = device["id"] == "dev_unfinished";
        assert_eq!(device["setup_unfinished"], unfinished);
        let item = triage
            .iter()
            .find(|item| item["device_id"] == device["id"])
            .expect("item");
        assert_eq!(item["severity"], "critical");
        let headline = item["headline"].as_str().expect("headline");
        assert_eq!(
            headline.contains("did not finish"),
            unfinished,
            "{headline}"
        );
    }
}

#[tokio::test]
async fn an_apple_device_that_checked_in_to_mdm_did_finish() {
    let h = harness();
    h.add_device("dev_phone");
    let secret = random();
    let db = &h.state.db;
    db.create_mdm_enrollment_secret(&secret, "dev_phone", ALLY, T0)
        .expect("secret");
    assert!(h.device("dev_phone").setup_unfinished);
    let stored = db
        .find_mdm_enrollment_secret(&secret, "dev_phone")
        .expect("query")
        .expect("secret");
    db.authenticate_mdm_enrollment(&stored, "UDID-1", "topic", T0)
        .expect("check-in");
    assert!(!h.device("dev_phone").setup_unfinished);
}

#[tokio::test]
async fn the_list_of_devices_needs_a_session() {
    let h = harness();
    h.add_device("dev_unfinished");
    let request = Request::get("/api/v1/mod/devices")
        .body(Body::empty())
        .expect("request");
    let (status, body) = h.send(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!body.to_string().contains("dev_unfinished"));
}
