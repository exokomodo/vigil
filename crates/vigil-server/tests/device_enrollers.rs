//! Moderators and the user see who enrolled each device, and are pointed to the devices of a moderator whose
//! role no longer lets them act.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, AlertKind, MemoryNotifier, NoticeKind};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
}

/// Enroll a device. Without a moderator the server has no record of who did it.
fn device(db: &Database, id: &str, user: &str, moderator: Option<&str>) {
    db.create_device(&NewDevice {
        id,
        user_id: user,
        name: id,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    if let Some(moderator) = moderator {
        let moderator = db.get_moderator_by_id(moderator).expect("query");
        db.record_device_pin(id, &moderator.expect("moderator"), T0)
            .expect("pin");
    }
}

/// Sam has one device from each moderator and one from before the server recorded who enrolled it.
fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for id in [PRIMARY, BACKUP, STRANGER] {
        let password = Uuid::new_v4().simple().to_string();
        let name = format!("Name of {id}");
        db.create_moderator(id, id, &name, &password, &format!("pk_{id}"), id, T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 86_400)
            .expect("session");
    }
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, T0).expect("user");
        db.create_user_session(user, user, T0, T0 + 86_400)
            .expect("session");
        db.assign_moderator(PRIMARY, user, "primary", T0)
            .expect("assign");
        db.assign_moderator(BACKUP, user, "backup", T0)
            .expect("assign");
    }
    device(&db, "dev_a_primary", SAM, Some(PRIMARY));
    device(&db, "dev_b_backup", SAM, Some(BACKUP));
    device(&db, "dev_c_unknown", SAM, None);
    device(&db, "dev_alex", ALEX, Some(BACKUP));

    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        dispatcher,
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        notifier,
        app,
    }
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn get(&self, path: &str, session: &str) -> Value {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        body
    }

    async fn change_role(&self, caller: &str, moderator: &str, role: &str) -> StatusCode {
        let body = json!({ "moderator_id": moderator, "user_id": SAM, "role": role });
        let request = Request::post("/api/v1/mod/assignments")
            .header(header::AUTHORIZATION, format!("Bearer {caller}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await.0
    }

    /// Who enrolled `device`, in the answer that `session` gets.
    async fn enroller(&self, path: &str, session: &str, device: &str) -> Value {
        let body = self.get(path, session).await;
        let entries = body["device_enrollers"].as_array().expect("list");
        let mut found = entries.iter().filter(|entry| entry["device_id"] == device);
        let entry = found.next().expect("an entry for each device").clone();
        assert!(found.next().is_none());
        entry["moderator"].clone()
    }
}

#[tokio::test]
async fn moderators_and_the_user_see_who_enrolled_each_device() {
    let h = harness();
    let summary = format!("/api/v1/user/{SAM}/summary");
    for (path, session) in [("/api/v1/mod/dashboard", PRIMARY), (summary.as_str(), SAM)] {
        for (device, moderator) in [("dev_a_primary", PRIMARY), ("dev_b_backup", BACKUP)] {
            assert_eq!(
                h.enroller(path, session, device).await,
                json!({ "display_name": format!("Name of {moderator}"), "may_act": true })
            );
        }
        let unknown = h.enroller(path, session, "dev_c_unknown").await;
        assert_eq!(unknown, Value::Null);
    }
    // The answer is about the caller's own devices only.
    let own = h.get(&summary, SAM).await;
    assert_eq!(own["device_enrollers"].as_array().map(Vec::len), Some(3));
    let none = h.get("/api/v1/mod/dashboard", STRANGER).await;
    assert_eq!(none["device_enrollers"], json!([]));

    let changed = h.change_role(PRIMARY, BACKUP, "viewer").await;
    assert_eq!(changed, StatusCode::CREATED);
    // The change ended Sam's session, because the server does not know whose code opened it.
    h.state
        .db
        .create_user_session(SAM, SAM, T0, T0 + 86_400)
        .expect("session");
    for (path, session) in [("/api/v1/mod/dashboard", PRIMARY), (summary.as_str(), SAM)] {
        let enroller = h.enroller(path, session, "dev_b_backup").await;
        assert_eq!(enroller["may_act"], false);
        let enroller = h.enroller(path, session, "dev_a_primary").await;
        assert_eq!(enroller["may_act"], true);
    }
    // The role is the one for the device's user.
    let enroller = h
        .enroller("/api/v1/mod/dashboard", PRIMARY, "dev_alex")
        .await;
    assert_eq!(enroller["may_act"], true);
}

#[tokio::test]
async fn a_role_that_ends_points_once_to_the_devices_and_leaves_them_as_they_are() {
    let h = harness();
    let before = h.state.db.list_devices_for_user(SAM).expect("devices");
    for role in ["quorum_cosigner", "viewer", "viewer"] {
        let status = h.change_role(PRIMARY, BACKUP, role).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(
        alert.kind,
        AlertKind::Notice(NoticeKind::EnrolledDevicesToCheck)
    );
    assert_eq!(alert.severity, TelemetrySeverity::Warn);
    assert_eq!(alert.user_id, SAM);
    assert_eq!(alert.device_id, "dev_b_backup");
    assert_eq!(
        alert.metadata,
        json!({ "moderator_id": BACKUP, "device_ids": ["dev_b_backup"] })
    );
    assert!(!format!("{alert:?}").contains("Name of"));

    let after = h.state.db.list_devices_for_user(SAM).expect("devices");
    let states = |devices: &[vigil_server::db::DeviceRecord]| -> Vec<_> {
        devices
            .iter()
            .map(|d| (d.id.clone(), d.deadman_state.clone(), d.unenrolled_at))
            .collect()
    };
    assert_eq!(states(&after), states(&before));
}

#[tokio::test]
async fn several_devices_are_named_in_one_alert() {
    let h = harness();
    device(&h.state.db, "dev_d_backup", SAM, Some(BACKUP));
    h.change_role(PRIMARY, BACKUP, "viewer").await;
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].device_id, "several-devices");
    assert_eq!(
        alerts[0].metadata["device_ids"],
        json!(["dev_b_backup", "dev_d_backup"])
    );
}

#[tokio::test]
async fn there_is_no_alert_without_a_lost_role_or_an_enrolled_device() {
    let h = harness();
    // Somebody who never had a role, one who enrolled nothing, and a change that is refused.
    for role in ["viewer", "backup", "viewer"] {
        let status = h.change_role(PRIMARY, STRANGER, role).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let refused = h.change_role(BACKUP, PRIMARY, "viewer").await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    assert_eq!(h.notifier.snapshot(), []);
}
