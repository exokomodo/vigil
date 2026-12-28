//! "Ask my ally to get in touch", as a device sends it: once for each press of the button, with the time of the press,
//! and only from a device of that person.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;
use vigil_core::{
    ALLY_REQUEST_NOTE, AllyRequest, DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity,
    sign_device_request,
};
use vigil_server::api::build_router;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{CheckInRecord, Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const ALEX_PC: &str = "dev_alex";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    key: DeviceKeypair,
}

impl Harness {
    /// Every device has the same key, so that only its ID tells it from the others.
    fn new() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        let key = DeviceKeypair::generate();
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator("mod_ally", "ally", "Ally", &password, "key", "key", T0)
            .expect("moderator");
        for user in [SAM, ALEX] {
            db.create_user(user, user, None, T0).expect("user");
            db.assign_moderator("mod_ally", user, "primary", T0)
                .expect("assign");
        }
        db.create_user_session("session", SAM, T0, T0 + 86_400)
            .expect("session");
        for (id, user_id) in [(LAPTOP, SAM), (PHONE, SAM), (ALEX_PC, ALEX)] {
            db.create_device(&NewDevice {
                id,
                user_id,
                name: id,
                platform: "linux",
                device_pk_b64: &key.public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_1_STANDARD",
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
        }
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
        Self {
            state,
            clock,
            notifier,
            key,
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let answer = build_router(Arc::clone(&self.state)).oneshot(request).await;
        let answer = answer.expect("answer");
        let status = answer.status();
        let body = to_bytes(answer.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn signed(&self, device: &str, user: &str, body: &Value, ts: u64) -> Request<Body> {
        self.signed_by(&self.key, device, user, body, ts)
    }

    #[allow(clippy::unused_self)]
    fn signed_by(
        &self,
        key: &DeviceKeypair,
        device: &str,
        user: &str,
        body: &Value,
        ts: u64,
    ) -> Request<Body> {
        let path = format!("/api/v1/user/{user}/check-ins");
        let body = body.to_string().into_bytes();
        let signature = sign_device_request(key, "POST", &path, ts, &body);
        Request::post(path)
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", ts.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request")
    }

    fn check_ins(&self, user: &str) -> Vec<CheckInRecord> {
        let list = self.state.db.list_check_ins_for_user(user, 50);
        list.expect("check-ins")
    }

    fn assert_nothing_happened(&self) {
        for user in [SAM, ALEX] {
            assert_eq!(self.check_ins(user).len(), 0);
        }
        assert_eq!(self.notifier.snapshot().len(), 0);
        let audit = self.state.db.list_audit_log(50).expect("audit");
        assert!(audit.iter().all(|e| e.action != "USER_CHECK_IN_CREATED"));
    }
}

fn press(at: u64) -> Value {
    let id = Uuid::new_v4().simple().to_string();
    serde_json::to_value(AllyRequest::new(id, at)).expect("body")
}

#[tokio::test]
async fn the_ally_hears_once_and_sees_when_it_was_asked() {
    let h = Harness::new();
    let asked = press(T0 - 7_200);
    let (status, first) = h.send(h.signed(LAPTOP, SAM, &asked, T0)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(first["created_at"], T0);

    // The answer was lost, so the device sends it again, much later and signed anew.
    h.clock.advance(7_200);
    let again = h.signed(LAPTOP, SAM, &asked, T0 + 7_200);
    let (status, second) = h.send(again).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second, first);

    let stored = h.check_ins(SAM);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].mood, "tempted");
    assert_eq!(stored[0].note, ALLY_REQUEST_NOTE);
    assert_eq!(stored[0].asked_at, Some(T0 - 7_200));
    assert_eq!(stored[0].created_at, T0);
    let audit = h.state.db.list_audit_log(50).expect("audit");
    let created = audit
        .iter()
        .filter(|e| e.action == "USER_CHECK_IN_CREATED")
        .collect::<Vec<_>>();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].actor_id, LAPTOP);
    let details: Value = serde_json::from_str(&created[0].details_json).expect("details");
    assert_eq!(details, json!({ "check_in_id": stored[0].id }));

    // The alert says that it is late, and nothing of the text.
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, TelemetrySeverity::Warn);
    assert_eq!(alerts[0].metadata["asked_at"], T0 - 7_200);
    assert!(alerts[0].body.contains("2 hours before it arrived"));
    assert!(!alerts[0].body.contains(ALLY_REQUEST_NOTE));

    // The ally reads both times.
    let digest = h.state.db.compute_user_accountability_digest(SAM, T0, 7);
    let digest = digest.expect("digest").expect("user");
    assert_eq!(digest.recent_check_ins, stored);
}

#[tokio::test]
async fn another_press_is_another_request_and_one_in_time_is_not_called_late() {
    let h = Harness::new();
    for at in [T0, T0 + 1_800] {
        h.clock.set(at);
        let (status, _) = h.send(h.signed(LAPTOP, SAM, &press(at - 1), at)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    assert_eq!(h.check_ins(SAM).len(), 2);
    for alert in h.notifier.snapshot() {
        assert!(!alert.body.contains("before it arrived"));
    }
}

#[tokio::test]
async fn a_clock_that_is_ahead_does_not_put_it_into_the_future() {
    let h = Harness::new();
    for at in [T0 + 86_400, u64::MAX] {
        let (status, answer) = h.send(h.signed(LAPTOP, SAM, &press(at), T0)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(answer["asked_at"], T0);
    }
}

#[tokio::test]
async fn an_id_belongs_to_one_device() {
    let h = Harness::new();
    let asked = press(T0);
    for (device, user) in [(LAPTOP, SAM), (PHONE, SAM), (ALEX_PC, ALEX)] {
        // Nobody learns that another device used the ID, or keeps it from asking.
        let (status, _) = h.send(h.signed(device, user, &asked, T0)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    assert_eq!((h.check_ins(SAM).len(), h.check_ins(ALEX).len()), (2, 1));
}

#[tokio::test]
async fn only_a_device_of_that_person_can_ask() {
    let h = Harness::new();
    let asked = press(T0);
    let path = format!("/api/v1/user/{SAM}/check-ins");
    let none = Request::post(&path)
        .body(Body::from(asked.to_string()))
        .expect("request");
    assert_eq!(h.send(none).await.0, StatusCode::UNAUTHORIZED);

    let stranger = DeviceKeypair::generate();
    let wrong_key = h.signed_by(&stranger, LAPTOP, SAM, &asked, T0);
    assert_eq!(h.send(wrong_key).await.0, StatusCode::UNAUTHORIZED);
    let unknown = h.signed("dev_nobody", SAM, &asked, T0);
    assert_eq!(h.send(unknown).await.0, StatusCode::UNAUTHORIZED);
    let other_person = h.signed(ALEX_PC, SAM, &asked, T0);
    assert_eq!(h.send(other_person).await.0, StatusCode::FORBIDDEN);

    // Another text under the signature of this one.
    let mut changed = h.signed(LAPTOP, SAM, &asked, T0);
    *changed.body_mut() = Body::from(press(T0).to_string());
    assert_eq!(h.send(changed).await.0, StatusCode::UNAUTHORIZED);

    let set = h
        .state
        .db
        .set_device_deadman_state(PHONE, "unenrolled", Some(T0));
    set.expect("release");
    let released = h.signed(PHONE, SAM, &asked, T0);
    assert_eq!(h.send(released).await.0, StatusCode::FORBIDDEN);

    // A recorded request, sent again a day later by somebody without the key.
    h.clock.advance(86_400);
    let replayed = h.signed(LAPTOP, SAM, &asked, T0);
    assert_eq!(h.send(replayed).await.0, StatusCode::UNAUTHORIZED);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn a_request_can_hold_nothing_but_the_fixed_text() {
    let h = Harness::new();
    let id = press(T0)["asked"]["id"].clone();
    for (field, value) in [
        ("note", json!("example.com")),
        ("mood", json!("struggled")),
        ("asked", json!({ "id": "example.com", "at": T0 })),
        ("asked", json!({ "id": id, "at": "now" })),
        ("asked", json!({ "id": id })),
    ] {
        let mut asked = press(T0);
        asked[field] = value;
        let (status, _) = h.send(h.signed(LAPTOP, SAM, &asked, T0)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // A person who is signed in writes an ordinary check-in instead.
    let session = Request::post(format!("/api/v1/user/{SAM}/check-ins"))
        .header("Authorization", "Bearer session")
        .body(Body::from(press(T0).to_string()))
        .expect("request");
    assert_eq!(h.send(session).await.0, StatusCode::BAD_REQUEST);
    h.assert_nothing_happened();
}

#[tokio::test]
async fn an_ordinary_check_in_says_nothing_about_a_button() {
    let h = Harness::new();
    let body = json!({ "mood": "strong", "note": "A good day" });
    let (status, answer) = h.send(h.signed(LAPTOP, SAM, &body, T0)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(answer.get("asked_at").is_none());
}
