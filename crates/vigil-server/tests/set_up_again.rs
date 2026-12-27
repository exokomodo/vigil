//! A moderator marks a silent device as set up again. That is a note: it holds back no alert, and whatever arrives
//! from the old entry ends it.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, OfflineSecret, ServerKeypair, TamperEventKind,
    TelemetrySeverity, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DeviceRecord, NewDevice, NewHeartbeat};
use vigil_server::deadman::{REMINDER_INTERVAL_SECS, sweep_deadman_switch};
use vigil_server::notify::{AlertDispatcher, AlertKind, AlertMessage, MemoryNotifier, NoticeKind};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
/// When the new entries were enrolled.
const T1: u64 = T0 + 10 * DAY;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const OLD: &str = "dev_old";
const NEW: &str = "dev_new";
const OTHER_NEW: &str = "dev_other_new";
/// Enrolled as early as [`OLD`].
const TABLET: &str = "dev_tablet";
const OF_ALEX: &str = "dev_of_alex";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
    sessions: [(&'static str, String); 3],
    old_key: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn add_device(db: &Database, (id, user_id): (&str, &str), key: &DeviceKeypair, enrolled_at: u64) {
    db.create_device(&NewDevice {
        id,
        user_id,
        name: "Name of a device",
        platform: "linux",
        device_pk_b64: &key.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at,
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
        db.create_moderator_session(&session, id, T0, T0 + 60 * DAY)
            .expect("session");
        (id, session)
    });
    for (user, moderator) in [(SAM, ALLY), (ALEX, STRANGER)] {
        db.create_user_with_primary(user, user, None, moderator, T0)
            .expect("user");
    }
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("viewer");
    let old_key = DeviceKeypair::generate();
    add_device(&db, (OLD, SAM), &old_key, T0);
    for (id, user, enrolled_at) in [
        (TABLET, SAM, T0),
        (NEW, SAM, T1),
        (OTHER_NEW, SAM, T1),
        (OF_ALEX, ALEX, T1),
    ] {
        add_device(&db, (id, user), &DeviceKeypair::generate(), enrolled_at);
    }
    for id in [OLD, TABLET] {
        db.set_device_deadman_state(id, "missing", None)
            .expect("state");
    }

    let clock = Arc::new(ManualServerClock::new(T1));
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
        old_key,
    }
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn session(&self, moderator: &str) -> &str {
        let found = self.sessions.iter().find(|(id, _)| *id == moderator);
        &found.expect("session").1
    }

    async fn mark_with(&self, session: Option<&str>, old: &str, new: &str) -> (StatusCode, Value) {
        let mut request = Request::post(format!("/api/v1/mod/devices/{old}/set-up-again"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let body = Body::from(json!({ "new_device_id": new }).to_string());
        self.send(request.body(body).expect("request")).await
    }

    async fn mark(&self, old: &str, new: &str) -> (StatusCode, Value) {
        self.mark_with(Some(self.session(ALLY)), old, new).await
    }

    /// A request that the old entry signs.
    async fn old_entry_asks(&self, signed_at: u64) -> StatusCode {
        let path = "/api/v1/grants/active";
        let signature = sign_device_request(&self.old_key, "GET", path, signed_at, &[]);
        let request = Request::get(path)
            .header("x-device-id", OLD)
            .header("x-device-timestamp", signed_at)
            .header("x-device-signature", signature)
            .body(Body::empty())
            .expect("request");
        self.send(request).await.0
    }

    fn old(&self) -> DeviceRecord {
        self.state.db.get_device(OLD).expect("db").expect("device")
    }

    fn is_marked(&self) -> bool {
        self.old()
            .set_up_again
            .is_some_and(|mark| mark.ended_at.is_none())
    }

    fn audited(&self, action: &str) -> usize {
        let log = self.state.db.list_audit_log(1_000).expect("audit log");
        log.iter().filter(|entry| entry.action == action).count()
    }

    fn alerts(&self, kind: impl Into<AlertKind>) -> Vec<AlertMessage> {
        let kind = kind.into();
        let mut alerts = self.notifier.snapshot();
        alerts.retain(|alert| alert.kind == kind && alert.device_id == OLD);
        alerts
    }

    /// The device does not wait for the alert about it, so the alert may come a moment after the answer.
    async fn alerts_after_contact(&self) -> usize {
        for _ in 0..200 {
            if !self.alerts(NoticeKind::MarkedDeviceReported).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.alerts(NoticeKind::MarkedDeviceReported).len()
    }
}

#[tokio::test]
async fn a_mark_changes_the_text_of_the_daily_alert_and_nothing_else() {
    let h = harness();
    sweep_deadman_switch(&h.state).await.expect("sweep");
    let before = h.alerts(TamperEventKind::CriticalDeadman);
    assert_eq!(before.len(), 1);
    assert!(!before[0].body.contains("set up again"));
    assert_eq!(before[0].metadata.get("set_up_again"), None);

    let (status, body) = h.mark(OLD, NEW).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["set_up_again"],
        json!({ "new_device_id": NEW, "marked_at": T1, "marked_by": ALLY, "marked_by_name": ALLY, "ended_at": null })
    );
    assert_eq!(body["deadman_state"], "missing");
    assert_eq!(body["unenrolled_at"], Value::Null);
    let told = h.alerts(NoticeKind::DeviceMarkedSetUpAgain);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].severity, TelemetrySeverity::Warn);
    assert!(told[0].body.contains("Vigil cannot check that"));
    assert_eq!(h.audited("DEVICE_MARKED_SET_UP_AGAIN"), 1);

    // As often as before, to the second, and as severe.
    h.clock.advance(REMINDER_INTERVAL_SECS - 1);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(h.alerts(TamperEventKind::CriticalDeadman).len(), 1);
    for (day, ago) in [(1, "24 hours ago"), (2, "2 days ago"), (3, "3 days ago")] {
        h.clock.set(T1 + day * REMINDER_INTERVAL_SECS);
        sweep_deadman_switch(&h.state).await.expect("sweep");
        let mut alerts = h.alerts(TamperEventKind::CriticalDeadman);
        assert_eq!(alerts.len() as u64, 1 + day);
        let alert = alerts.pop().expect("alert");
        assert_eq!(alert.severity, TelemetrySeverity::CriticalDeadman);
        assert_eq!(alert.title, before[0].title);
        assert!(!alert.body.contains("Name of"));
        for (index, part) in [ALLY, NEW, ago, "Vigil cannot check that"]
            .into_iter()
            .enumerate()
        {
            assert!(alert.body.contains(part), "part {index} on day {day}");
        }
        assert_eq!(
            alert.metadata["set_up_again"],
            json!({ "moderator_id": ALLY, "new_device_id": NEW, "marked_at": T1 })
        );
    }
    assert!(h.is_marked());
}

#[tokio::test]
async fn the_user_sees_who_marked_it() {
    let h = harness();
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::OK);
    let session = random();
    h.state
        .db
        .create_user_session(&session, SAM, T1, T1 + DAY)
        .expect("session");
    let request = Request::get(format!("/api/v1/user/{SAM}/summary"))
        .header(header::AUTHORIZATION, format!("Bearer {session}"))
        .body(Body::empty())
        .expect("request");
    let (status, summary) = h.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let devices = summary["devices"].as_array().expect("devices");
    let old = devices.iter().find(|d| d["id"] == OLD).expect("old entry");
    assert_eq!(old["set_up_again"]["marked_by_name"], ALLY);
}

#[tokio::test]
async fn only_a_moderator_who_may_act_for_the_user_can_mark_a_device() {
    let h = harness();
    for (session, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(random()), StatusCode::UNAUTHORIZED),
        (Some(h.session(VIEWER).to_owned()), StatusCode::FORBIDDEN),
        (Some(h.session(STRANGER).to_owned()), StatusCode::FORBIDDEN),
    ] {
        let answer = h.mark_with(session.as_deref(), OLD, NEW).await;
        assert_eq!(answer.0, status);
    }
    assert_eq!(h.old().set_up_again, None);
    assert_eq!(h.audited("DEVICE_MARKED_SET_UP_AGAIN"), 0);
    assert_eq!(h.notifier.snapshot().len(), 0);
}

#[tokio::test]
async fn entries_that_do_not_fit_together_are_refused() {
    let h = harness();
    assert_eq!(h.mark("dev_none", NEW).await.0, StatusCode::NOT_FOUND);
    let unknown = h.mark(OLD, "dev_none").await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    // An entry of somebody else looks like one that does not exist.
    assert_eq!(h.mark(OLD, OF_ALEX).await, unknown);
    for (old, new) in [(OLD, OLD), (OLD, TABLET), (NEW, OLD), (NEW, OTHER_NEW)] {
        assert_eq!(h.mark(old, new).await.0, StatusCode::CONFLICT);
    }

    let db = &h.state.db;
    db.in_transaction(|tx| tx.close_unfinished_setup(NEW, ALLY, T1))
        .expect("close");
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::CONFLICT);
    db.in_transaction(|tx| tx.close_unfinished_setup(TABLET, ALLY, T1))
        .expect("close");
    assert_eq!(h.mark(TABLET, OTHER_NEW).await.0, StatusCode::CONFLICT);

    // The old entry was heard from after the new one was enrolled.
    db.upsert_gateway_witness(OLD, true, 3_600, Some(T1 + 1))
        .expect("query");
    assert_eq!(h.mark(OLD, OTHER_NEW).await.0, StatusCode::CONFLICT);
    assert_eq!(h.old().set_up_again, None);
    assert_eq!(h.audited("DEVICE_MARKED_SET_UP_AGAIN"), 0);
    assert_eq!(h.notifier.snapshot().len(), 0);
}

#[tokio::test]
async fn an_entry_that_reported_after_the_new_one_was_enrolled_is_refused() {
    for (received_at, status) in [(T1 - 1, StatusCode::OK), (T1, StatusCode::CONFLICT)] {
        let h = harness();
        let heartbeat = NewHeartbeat {
            device_id: OLD,
            seq: 1,
            device_unix_ts: received_at,
            received_at,
            monotonic_uptime_sec: 1,
            active_policy_version: 0,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: Some(3_600),
        };
        let db = &h.state.db;
        db.in_transaction(|tx| tx.record_heartbeat(&heartbeat))
            .expect("heartbeat");
        // Not while it still counts as working.
        assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::CONFLICT);
        db.set_device_deadman_state(OLD, "missing", None)
            .expect("state");
        assert_eq!(h.mark(OLD, NEW).await.0, status);
    }
}

#[tokio::test]
async fn a_released_entry_is_refused_as_the_old_and_as_the_new_one() {
    for released in [OLD, NEW] {
        let h = harness();
        h.state
            .db
            .in_transaction(|tx| tx.set_device_deadman_state(released, "unenrolled", Some(T1)))
            .expect("release");
        assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::CONFLICT);
        assert_eq!(h.old().set_up_again, None);
    }
}

#[tokio::test]
async fn whatever_the_old_entry_sends_ends_the_mark_even_if_it_was_heard_from_before() {
    // A device with a wrong clock is refused, but it did sign the request.
    for (clock_error, status) in [(0, StatusCode::OK), (30 * DAY, StatusCode::UNAUTHORIZED)] {
        let h = harness();
        h.clock.set(T0 + 60);
        assert_eq!(h.old_entry_asks(T0 + 60).await, StatusCode::OK);
        h.clock.set(T1);
        assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::OK);

        h.clock.advance(5 * DAY);
        let now = T1 + 5 * DAY;
        assert_eq!(h.old_entry_asks(now - clock_error).await, status);
        assert!(!h.is_marked());
        let mark = h.old().set_up_again.expect("record of the mark");
        assert_eq!((mark.marked_at, mark.ended_at), (T1, Some(now)));
        assert_eq!(h.alerts_after_contact().await, 1);
        assert_eq!(h.audited("SET_UP_AGAIN_MARK_ENDED"), 1);

        // Said once. The next daily alert does not repeat what no longer counts.
        assert_eq!(h.old_entry_asks(now - clock_error).await, status);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(h.alerts(NoticeKind::MarkedDeviceReported).len(), 1);
        sweep_deadman_switch(&h.state).await.expect("sweep");
        let silent = h.alerts(TamperEventKind::CriticalDeadman);
        assert_eq!(silent.len(), 1);
        assert!(!silent[0].body.contains("set up again"));
    }
}

#[tokio::test]
async fn a_forged_request_does_not_end_the_mark() {
    let mut h = harness();
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::OK);
    h.old_key = DeviceKeypair::generate();
    assert_eq!(h.old_entry_asks(T1).await, StatusCode::UNAUTHORIZED);
    assert!(h.is_marked());
    assert_eq!(h.audited("SET_UP_AGAIN_MARK_ENDED"), 0);
}

#[tokio::test]
async fn a_wrong_mark_is_replaced_and_the_same_one_is_not_repeated() {
    let h = harness();
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::OK);
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::CONFLICT);
    let (status, body) = h.mark(OLD, OTHER_NEW).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["set_up_again"]["new_device_id"], OTHER_NEW);
    assert!(h.is_marked());
    assert_eq!(h.alerts(NoticeKind::DeviceMarkedSetUpAgain).len(), 2);
    assert_eq!(h.audited("DEVICE_MARKED_SET_UP_AGAIN"), 2);
}

#[test]
fn the_record_of_a_mark_cannot_be_changed() {
    let file = tempfile::NamedTempFile::new().expect("file");
    let db = Database::open(file.path(), generate_master_key()).expect("db");
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key();
    db.create_moderator(
        ALLY,
        ALLY,
        ALLY,
        &random(),
        &key.to_base64url(),
        key.key_id(),
        T0,
    )
    .expect("moderator");
    db.create_user_with_primary(SAM, SAM, None, ALLY, T0)
        .expect("user");
    add_device(&db, (OLD, SAM), &DeviceKeypair::generate(), T0);
    add_device(&db, (NEW, SAM), &DeviceKeypair::generate(), T1);
    db.set_device_deadman_state(OLD, "missing", None)
        .expect("state");
    assert!(
        db.in_transaction(|tx| tx.mark_set_up_again(OLD, NEW, ALLY, T1))
            .expect("mark")
    );

    let raw = rusqlite::Connection::open(file.path()).expect("connection");
    for (step, sql) in [
        "DELETE FROM set_up_again_marks",
        "UPDATE set_up_again_marks SET marked_at = 1",
        "UPDATE set_up_again_marks SET new_device_id = device_id, ended_at = 1",
        "REPLACE INTO set_up_again_marks SELECT id, device_id, new_device_id, 1, marked_by, ended_at
           FROM set_up_again_marks",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(raw.execute(sql, []).is_err(), "statement {step}");
    }
    let end = "UPDATE set_up_again_marks SET ended_at = 1";
    assert_eq!(raw.execute(end, []).expect("end"), 1);
    assert!(raw.execute(end, []).is_err());
}

const HOUR: u64 = 3_600;
/// Stands for the device in an alert about more than one.
const SEVERAL: &str = "several-devices";
/// Enrolled just after the last report of [`TABLET`].
const TABLET_NEW: &str = "dev_tablet_new";

impl Harness {
    fn silence(&self, device_id: &str) -> Vec<AlertMessage> {
        let mut alerts = self.notifier.snapshot();
        alerts.retain(|alert| {
            alert.kind == TamperEventKind::CriticalDeadman && alert.device_id == device_id
        });
        alerts
    }

    /// When each report of the silence of a device was stored.
    fn reports(&self, device_id: &str) -> Vec<u64> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 1_000);
        let mut times: Vec<u64> = events
            .expect("events")
            .into_iter()
            .filter(|event| event.device_id == device_id && event.kind == "CRITICAL_DEADMAN")
            .map(|event| event.received_at)
            .collect();
        times.sort_unstable();
        times
    }

    async fn sweep_at(&self, time: u64) {
        self.clock.set(time);
        sweep_deadman_switch(&self.state).await.expect("sweep");
    }

    /// The old entry is reported at [`T1`] and the tablet five hours later. Then both are marked.
    async fn mark_two_with_reminders_at_different_times(&self) {
        let db = &self.state.db;
        db.in_transaction(|tx| {
            tx.record_heartbeat(&NewHeartbeat {
                device_id: TABLET,
                seq: 1,
                device_unix_ts: T1,
                received_at: T1,
                monotonic_uptime_sec: 1,
                active_policy_version: 0,
                protection_tier: "TIER_2_HARDENED",
                health_flags_json: "{}",
                counters_json: "{}",
                deadman_state: "healthy",
                heartbeat_grace_sec: Some(HOUR),
            })
        })
        .expect("heartbeat");
        add_device(db, (TABLET_NEW, SAM), &DeviceKeypair::generate(), T1 + 1);
        self.sweep_at(T1).await;
        assert_eq!(self.mark(OLD, NEW).await.0, StatusCode::OK);
        // The first alert about a silence comes at once, whatever else is marked.
        self.sweep_at(T1 + 5 * HOUR).await;
        assert_eq!(self.silence(TABLET).len(), 1);
        assert_eq!(self.mark(TABLET, TABLET_NEW).await.0, StatusCode::OK);
        assert_eq!(self.silence(OLD).len(), 1);
        assert_eq!(self.silence(SEVERAL).len(), 0);
    }
}

#[tokio::test]
async fn marked_devices_share_one_alert_a_day_that_is_never_late() {
    let h = harness();
    h.mark_two_with_reminders_at_different_times().await;
    h.sweep_at(T1 + DAY - 1).await;
    assert_eq!(h.silence(SEVERAL).len(), 0);

    for day in 1..=3 {
        h.sweep_at(T1 + day * DAY - 1).await;
        assert_eq!(h.silence(SEVERAL).len() as u64, day - 1);
        h.sweep_at(T1 + day * DAY).await;
        let mut shared = h.silence(SEVERAL);
        assert_eq!(shared.len() as u64, day);
        let alert = shared.pop().expect("alert");
        assert_eq!(alert.severity, TelemetrySeverity::CriticalDeadman);
        assert_eq!(alert.user_id, SAM);
        assert_eq!(alert.title, h.silence(OLD)[0].title);
        for (index, part) in [OLD, NEW, TABLET, TABLET_NEW, ALLY, "Vigil cannot check"]
            .into_iter()
            .enumerate()
        {
            assert!(alert.body.contains(part), "part {index} on day {day}");
        }
        assert!(!alert.body.contains("Name of"));
        let named = alert.metadata["devices"].as_array().expect("devices");
        assert_eq!(named.len(), 2);
        for device in named {
            assert!(device["elapsed_sec"].as_u64().expect("seconds") >= day * DAY);
            assert_eq!(device["set_up_again"]["moderator_id"], ALLY);
        }
        // No second alert about the same devices.
        assert_eq!((h.silence(OLD).len(), h.silence(TABLET).len()), (1, 1));
    }

    // Each has its own events, never more than a day apart. The tablet's came early once.
    let days = [1, 2, 3].map(|day| T1 + day * DAY);
    assert_eq!(h.reports(OLD), [&[T1][..], &days].concat());
    assert_eq!(h.reports(TABLET), [&[T1 + 5 * HOUR][..], &days].concat());
    assert_eq!(h.old().deadman_state, "missing");
}

#[tokio::test]
async fn a_device_without_a_mark_keeps_its_own_alerts() {
    let h = harness();
    h.mark_two_with_reminders_at_different_times().await;
    // Nothing came from the new entries either, and nobody marked those.
    assert_eq!(h.reports(NEW), [T1 + 5 * HOUR]);
    h.sweep_at(T1 + DAY).await;
    assert_eq!(h.reports(NEW), [T1 + 5 * HOUR]);
    h.sweep_at(T1 + DAY + 5 * HOUR).await;
    assert_eq!(h.reports(NEW), [T1 + 5 * HOUR, T1 + DAY + 5 * HOUR]);
    assert_eq!(h.silence(NEW).len(), 2);
    assert_eq!(h.silence(SEVERAL).len(), 1);
}

#[tokio::test]
async fn a_device_whose_mark_ended_has_its_own_alert_again() {
    let h = harness();
    h.mark_two_with_reminders_at_different_times().await;
    h.sweep_at(T1 + DAY).await;
    h.clock.set(T1 + DAY + HOUR);
    assert_eq!(h.old_entry_asks(T1 + DAY + HOUR).await, StatusCode::OK);
    h.sweep_at(T1 + 2 * DAY).await;
    assert_eq!(h.silence(SEVERAL).len(), 1);
    let (old, tablet) = (h.silence(OLD), h.silence(TABLET));
    assert_eq!((old.len(), tablet.len()), (2, 2));
    assert!(!old[1].body.contains("set up again"));
    assert!(tablet[1].body.contains("set up again"));
}

#[tokio::test]
async fn devices_of_two_users_never_share_an_alert() {
    let h = harness();
    let db = &h.state.db;
    let theirs = "dev_old_of_alex";
    add_device(db, (theirs, ALEX), &DeviceKeypair::generate(), T0);
    db.set_device_deadman_state(theirs, "missing", None)
        .expect("state");
    assert!(
        db.in_transaction(|tx| tx.mark_set_up_again(theirs, OF_ALEX, STRANGER, T1))
            .expect("mark")
    );
    assert_eq!(h.mark(OLD, NEW).await.0, StatusCode::OK);
    h.sweep_at(T1).await;
    assert_eq!(h.silence(SEVERAL).len(), 0);
    for (id, user) in [(OLD, SAM), (theirs, ALEX)] {
        let alerts = h.silence(id);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].user_id, user);
    }
}
