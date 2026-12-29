//! A moderator closes the entry of a device whose setup never finished. That is no release: whatever arrives from
//! the device opens the entry again.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret, ProtectionTier,
    ServerKeypair, StarterProfileKind, TamperEventKind, TelemetryCounters, TelemetrySeverity,
    build_starter_policy, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DeviceRecord, NewDevice};
use vigil_server::deadman::{REMINDER_INTERVAL_SECS, sweep_deadman_switch, update_gap_ledger};
use vigil_server::notify::{AlertDispatcher, AlertKind, AlertMessage, MemoryNotifier, NoticeKind};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const LAPTOP: &str = "dev_laptop";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
    sessions: [(&'static str, String); 3],
    device_key: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn add_device(db: &Database, id: &str, key: &DeviceKeypair) {
    db.create_device(&NewDevice {
        id,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &key.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let sessions = [ALLY, VIEWER, STRANGER].map(|id| {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 30 * DAY)
            .expect("session");
        (id, session)
    });
    for (user, moderator) in [(SAM, ALLY), (ALEX, STRANGER)] {
        db.create_user_with_primary(user, user, None, moderator, T0)
            .expect("user");
    }
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("viewer");
    let device_key = DeviceKeypair::generate();
    add_device(&db, LAPTOP, &device_key);

    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    // As a channel is set up by default.
    dispatcher.add_notifier(TelemetrySeverity::Warn, notifier.clone());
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
        sessions,
        device_key,
    }
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn close_request(device: &str, session: Option<&str>) -> Request<Body> {
    let mut request = Request::post(format!("/api/v1/mod/devices/{device}/close-setup"));
    if let Some(session) = session {
        request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
    }
    request.body(Body::empty()).expect("request")
}

fn signed(
    key: &DeviceKeypair,
    device: &str,
    (method, path): (&str, &str),
    signed_at: u64,
    body: Vec<u8>,
) -> Request<Body> {
    let signature = sign_device_request(key, method, path, signed_at, &body);
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-device-id", device)
        .header("x-device-timestamp", signed_at)
        .header("x-device-signature", signature)
        .body(Body::from(body))
        .expect("request")
}

fn heartbeat(key: &DeviceKeypair, device: &str, seq: u64, now: u64) -> Request<Body> {
    let payload = HeartbeatPayload {
        device_id: device.to_owned(),
        seq,
        device_unix_ts: now,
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
    let body = serde_json::to_vec(&sign_heartbeat(payload, key).expect("sign")).expect("body");
    signed(key, device, ("POST", "/api/v1/heartbeat"), now, body)
}

impl Harness {
    fn session(&self, moderator: &str) -> &str {
        let found = self.sessions.iter().find(|(id, _)| *id == moderator);
        &found.expect("session").1
    }

    async fn close(&self, moderator: &str) -> (StatusCode, Value) {
        let request = close_request(LAPTOP, Some(self.session(moderator)));
        send(&self.app, request).await
    }

    async fn read(&self, path: &str) -> Value {
        let request = Request::get(format!("/api/v1/{path}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.session(ALLY)),
            )
            .body(Body::empty())
            .expect("request");
        let (status, body) = send(&self.app, request).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    fn device(&self) -> DeviceRecord {
        self.state
            .db
            .get_device(LAPTOP)
            .expect("db")
            .expect("device")
    }

    fn audited(&self, action: &str) -> usize {
        let log = self.state.db.list_audit_log(1_000).expect("audit log");
        log.iter().filter(|entry| entry.action == action).count()
    }

    fn alerts(&self, kind: impl Into<AlertKind>) -> Vec<AlertMessage> {
        let kind = kind.into();
        let mut alerts = self.notifier.snapshot();
        alerts.retain(|alert| alert.kind == kind);
        alerts
    }

    /// The device does not wait for the alert about it, so the alert may come a moment after the answer.
    async fn alerts_after_contact(&self) -> Vec<AlertMessage> {
        for _ in 0..200 {
            if !self.alerts(TamperEventKind::ClosedSetupReported).is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        self.alerts(TamperEventKind::ClosedSetupReported)
    }

    fn reopening_events(&self) -> usize {
        let events = self
            .state
            .db
            .list_tamper_events_for_user(SAM, 100)
            .expect("events");
        events
            .iter()
            .filter(|event| event.kind == "CLOSED_SETUP_REPORTED")
            .count()
    }

    async fn assert_reopened(&self, by: &str) {
        let device = self.device();
        assert!(!device.is_setup_closed(), "{by}");
        assert!(!device.setup_closable, "{by}");
        let closure = device.setup_closed.expect("record of the closure");
        assert_eq!(closure.closed_by, ALLY, "{by}");
        assert_eq!(
            closure.reopened_at,
            Some(self.state.clock.now_unix_ts()),
            "{by}"
        );
        assert_eq!(self.reopening_events(), 1, "{by}");
        assert_eq!(self.audited("CLOSED_SETUP_REOPENED"), 1, "{by}");
        assert_eq!(self.alerts_after_contact().await.len(), 1, "{by}");
        // It cannot be closed a second time.
        assert_eq!(self.close(ALLY).await.0, StatusCode::CONFLICT, "{by}");
    }
}

#[tokio::test]
async fn a_closed_entry_says_who_closed_it_and_stops_the_reminders_only() {
    let h = harness();
    h.clock.set(T0 + 3_601);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(h.alerts(TamperEventKind::CriticalDeadman).len(), 1);

    let (status, body) = h.close(ALLY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["setup_closed"],
        json!({ "closed_at": T0 + 3_601, "closed_by": ALLY, "closed_by_name": ALLY, "reopened_at": null })
    );
    assert_eq!(body["setup_closable"], false);
    assert_eq!(body["unenrolled_at"], Value::Null);

    // Everyone who gets warnings about this user is told, and the audit log has it.
    let told = h.alerts(NoticeKind::UnfinishedSetupClosed);
    assert_eq!(told.len(), 1);
    assert_eq!((&*told[0].user_id, &*told[0].device_id), (SAM, LAPTOP));
    assert_eq!(h.audited("UNFINISHED_SETUP_CLOSED"), 1);

    h.clock.advance(3 * REMINDER_INTERVAL_SECS);
    assert_eq!(sweep_deadman_switch(&h.state).await.expect("sweep"), []);
    assert_eq!(h.alerts(TamperEventKind::CriticalDeadman).len(), 1);

    // The silence goes on in the ledger, and the entry is in every list.
    update_gap_ledger(&h.state, std::time::Duration::from_secs(60)).expect("ledger");
    let digest = h.read(&format!("mod/users/{SAM}/digest")).await;
    assert_eq!(digest["gaps"]["gaps"][0]["started_at"], T0);
    assert_eq!(digest["gaps"]["gaps"][0]["ended_at"], Value::Null);
    assert_eq!(digest["triage"].as_array().expect("triage").len(), 1);
    assert_eq!(digest["triage"][0]["category"], "setup_closed");
    assert_eq!(digest["protection_score"], Value::Null);
    assert_eq!(
        h.read("mod/devices").await[0]["setup_closed"]["closed_by"],
        ALLY
    );

    // The user sees it too.
    let session = random();
    h.state
        .db
        .create_user_session(&session, SAM, T0, T0 + 30 * DAY)
        .expect("session");
    let request = Request::get(format!("/api/v1/user/{SAM}/summary"))
        .header(header::AUTHORIZATION, format!("Bearer {session}"))
        .body(Body::empty())
        .expect("request");
    let (status, summary) = send(&h.app, request).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(
        summary["devices"][0]["setup_closed"]["closed_by_name"],
        ALLY
    );

    assert_eq!(h.close(ALLY).await.0, StatusCode::CONFLICT);
    assert_eq!(h.audited("UNFINISHED_SETUP_CLOSED"), 1);
}

#[tokio::test]
async fn new_rules_are_not_compared_for_a_closed_entry() {
    let h = harness();
    let policy = build_starter_policy(StarterProfileKind::Standard, "pol", SAM, None, T0, 10);
    let body = json!({ "policy": policy }).to_string();
    let compared = async || {
        let request = Request::post("/api/v1/mod/policies/compare")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", h.session(ALLY)))
            .body(Body::from(body.clone()))
            .expect("request");
        let (status, answer) = send(&h.app, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer.to_string()
    };
    assert!(compared().await.contains(LAPTOP));
    assert_eq!(h.close(ALLY).await.0, StatusCode::OK);
    let answer = compared().await;
    assert!(!answer.contains(LAPTOP), "{answer}");
}

/// Even a device that is only not late yet can be closed, and is not reported as missing afterwards.
#[tokio::test]
async fn a_setup_closed_before_the_grace_window_ends_is_not_reported_missing() {
    let h = harness();
    assert_eq!(h.close(ALLY).await.0, StatusCode::OK);
    h.clock.advance(DAY);
    assert_eq!(sweep_deadman_switch(&h.state).await.expect("sweep"), []);
    assert_eq!(h.device().deadman_state, "unknown");
}

#[tokio::test]
async fn only_a_moderator_who_may_act_for_the_user_closes_the_entry() {
    let h = harness();
    for (session, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(random()), StatusCode::UNAUTHORIZED),
        (Some(h.session(VIEWER).to_owned()), StatusCode::FORBIDDEN),
        (Some(h.session(STRANGER).to_owned()), StatusCode::FORBIDDEN),
    ] {
        let (answered, body) = send(&h.app, close_request(LAPTOP, session.as_deref())).await;
        assert_eq!(answered, status, "{body}");
    }
    let unknown = close_request("dev_none", Some(h.session(ALLY)));
    assert_eq!(send(&h.app, unknown).await.0, StatusCode::NOT_FOUND);
    // The device cannot do it either.
    let path = format!("/api/v1/mod/devices/{LAPTOP}/close-setup");
    let own = signed(&h.device_key, LAPTOP, ("POST", &path), T0, Vec::new());
    assert_eq!(send(&h.app, own).await.0, StatusCode::UNAUTHORIZED);

    assert_eq!(h.device().setup_closed, None);
    assert!(h.device().setup_closable);
    assert_eq!(h.audited("UNFINISHED_SETUP_CLOSED"), 0);
    assert_eq!(h.notifier.snapshot(), []);
}

/// Requests that a device signs, whether or not the server accepts what they say.
fn contacts(h: &Harness, now: u64) -> Vec<(&'static str, Request<Body>, StatusCode)> {
    let key = &h.device_key;
    let events = "/api/v1/events";
    vec![
        ("heartbeat", heartbeat(key, LAPTOP, 1, now), StatusCode::OK),
        // A server restored from a backup may hear from a device that has reported for months.
        (
            "a late heartbeat",
            heartbeat(key, LAPTOP, 90_000, now),
            StatusCode::OK,
        ),
        (
            "grants",
            signed(
                key,
                LAPTOP,
                ("GET", "/api/v1/grants/active"),
                now,
                Vec::new(),
            ),
            StatusCode::OK,
        ),
        (
            "events nobody can read",
            signed(key, LAPTOP, ("POST", events), now, b"{".to_vec()),
            StatusCode::BAD_REQUEST,
        ),
        (
            "a device with a wrong clock",
            signed(key, LAPTOP, ("POST", events), T0 - 30 * DAY, b"[]".to_vec()),
            StatusCode::UNAUTHORIZED,
        ),
    ]
}

#[tokio::test]
async fn whatever_a_closed_device_sends_opens_its_entry_again() {
    for index in 0..contacts(&harness(), T0).len() {
        let h = harness();
        assert_eq!(h.close(ALLY).await.0, StatusCode::OK);
        h.clock.advance(2 * DAY);
        update_gap_ledger(&h.state, std::time::Duration::from_secs(60)).expect("ledger");
        let now = h.state.clock.now_unix_ts();
        let (by, request, status) = contacts(&h, now).swap_remove(index);
        let (answered, body) = send(&h.app, request).await;
        assert_eq!(answered, status, "{by}: {body}");
        h.assert_reopened(by).await;

        // From here on the device counts like any other: its next silence is reported.
        let heard = h.device().last_heartbeat_at.is_some();
        h.clock.advance(DAY);
        sweep_deadman_switch(&h.state).await.expect("sweep");
        assert_eq!(h.device().deadman_state, "missing", "{by}");
        assert_eq!(h.alerts(TamperEventKind::CriticalDeadman).len(), 1, "{by}");

        let digest = h.read(&format!("mod/users/{SAM}/digest")).await;
        let gaps = digest["gaps"]["gaps"].as_array().expect("gaps");
        let first = gaps.last().expect("gap");
        assert_eq!(first["started_at"], T0, "{by}");
        let ended_at = if heard { json!(now) } else { Value::Null };
        assert_eq!(first["ended_at"], ended_at, "{by}");
    }
}

#[tokio::test]
async fn a_device_that_sent_anything_cannot_be_closed() {
    for index in 0..contacts(&harness(), T0).len() {
        let h = harness();
        let (by, request, status) = contacts(&h, T0).swap_remove(index);
        assert_eq!(send(&h.app, request).await.0, status, "{by}");
        assert!(!h.device().setup_closable, "{by}");
        let (answered, body) = h.close(ALLY).await;
        assert_eq!(answered, StatusCode::CONFLICT, "{by}");
        assert!(
            body["error"]
                .as_str()
                .expect("error")
                .contains("signed release"),
            "{body}"
        );
        assert_eq!(h.device().setup_closed, None, "{by}");
        assert_eq!(h.alerts(NoticeKind::UnfinishedSetupClosed), [], "{by}");
    }
}

/// Nobody else can make it look as if the device had reported.
#[tokio::test]
async fn a_request_that_the_device_did_not_sign_opens_nothing() {
    let h = harness();
    assert_eq!(h.close(ALLY).await.0, StatusCode::OK);
    let forged = heartbeat(&DeviceKeypair::generate(), LAPTOP, 1, T0);
    assert_eq!(send(&h.app, forged).await.0, StatusCode::UNAUTHORIZED);
    assert!(h.device().is_setup_closed());
    assert_eq!(h.reopening_events(), 0);
}

#[tokio::test]
async fn a_released_device_cannot_be_closed() {
    let h = harness();
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(T0))
        .expect("release");
    assert_eq!(h.close(ALLY).await.0, StatusCode::CONFLICT);
}

/// Whichever comes first, a device that reported is never left with a closed entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_begins_to_report_while_it_is_closed_stays_open() {
    let h = harness();
    for round in 0..40 {
        let id = format!("dev_{round}");
        let key = DeviceKeypair::generate();
        add_device(&h.state.db, &id, &key);
        let close = close_request(&id, Some(h.session(ALLY)));
        let report = heartbeat(&key, &id, 1, T0);
        let (first, second) = if round % 2 == 0 {
            (close, report)
        } else {
            (report, close)
        };
        let [first, second] = [first, second].map(|request| {
            let app = h.app.clone();
            tokio::spawn(async move { send(&app, request).await.0 })
        });
        let answers = [first.await.expect("task"), second.await.expect("task")];
        let [closed, reported] = if round % 2 == 0 {
            answers
        } else {
            [answers[1], answers[0]]
        };
        assert_eq!(reported, StatusCode::OK);
        let device = h.state.db.get_device(&id).expect("db").expect("device");
        assert!(!device.is_setup_closed());
        assert_eq!(device.deadman_state, "healthy");
        match closed {
            StatusCode::OK => {
                let closure = device.setup_closed.expect("closure");
                assert_eq!(closure.reopened_at, Some(T0));
            }
            StatusCode::CONFLICT => assert_eq!(device.setup_closed, None),
            other => panic!("{other}"),
        }
    }
}
