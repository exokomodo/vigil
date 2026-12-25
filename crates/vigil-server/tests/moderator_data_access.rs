//! Which moderator may use an alert channel or an MDM enrollment, and what a `viewer` may read.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, QuorumApprovalRecord, QuorumRequestRecord};
use vigil_server::destination::{DestinationPolicy, HostResolver};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_UDID: &str = "UDID-SAM";
const UNLINKED_UDID: &str = "UDID-UNLINKED";
const COMMAND: &str = "CMD-1";
const CHANNELS: &str = "mod/alerts/channels";

const ACTING: [(&str, &str); 3] = [
    ("mod_primary", "primary"),
    ("mod_backup", "backup"),
    ("mod_cosigner", "quorum_cosigner"),
];
/// A `viewer` for Sam and the `primary` for Alex.
const VIEWER: &str = "mod_viewer";
/// Assigned to nobody.
const OTHER: &str = "mod_other";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    sessions: HashMap<&'static str, String>,
    /// Values stored with Sam's records that only an acting role may read.
    withheld: Withheld,
}

struct Withheld {
    grant_payload: String,
    grant_signature: String,
    push_magic: String,
    push_token: String,
    command_payload: String,
    command_response: String,
}

impl Withheld {
    fn all(&self) -> [&str; 6] {
        [
            &self.grant_payload,
            &self.grant_signature,
            &self.push_magic,
            &self.push_token,
            &self.command_payload,
            &self.command_response,
        ]
    }
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn seed_moderators(db: &Database) -> HashMap<&'static str, String> {
    let mut sessions = HashMap::new();
    for id in ACTING.map(|(id, _)| id).into_iter().chain([VIEWER, OTHER]) {
        db.create_moderator(id, id, id, &random(), id, id, T0)
            .expect("moderator");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        sessions.insert(id, session);
    }
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, T0).expect("user");
        db.create_device(&NewDevice {
            id: &device_of(user),
            user_id: user,
            name: "phone",
            platform: "ios",
            device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    for (id, role) in ACTING.into_iter().chain([(VIEWER, "viewer")]) {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    db.assign_moderator(VIEWER, ALEX, "primary", T0)
        .expect("assign");
    sessions
}

fn device_of(user: &str) -> String {
    format!("dev_{user}")
}

/// A pending release request for `user`, with one signature.
fn seed_quorum(db: &Database, user: &str, payload: &str, signature: &str) {
    let id = format!("qrm_{user}");
    db.create_quorum_request(&QuorumRequestRecord {
        id: id.clone(),
        device_id: device_of(user),
        user_id: user.to_owned(),
        action: "unenroll".to_owned(),
        reason: "test".to_owned(),
        requested_by: ACTING[0].0.to_owned(),
        required_approvals: 2,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: T0,
        expires_at: T0 + 86_400,
        resolved_at: None,
    })
    .expect("quorum request");
    db.add_quorum_approval(&QuorumApprovalRecord {
        quorum_id: id,
        moderator_id: ACTING[0].0.to_owned(),
        moderator_key_id: "kid".to_owned(),
        grant_payload_jcs: Some(payload.to_owned()),
        signature_b64: Some(signature.to_owned()),
        approved_at: T0,
    })
    .expect("approval");
}

fn enroll_mdm(db: &Database, user: &str, udid: &str) {
    let device = device_of(user);
    let enrollment_secret = random();
    db.create_mdm_enrollment_secret(&enrollment_secret, &device, ACTING[0].0, T0)
        .expect("enrollment secret");
    let record = db
        .find_mdm_enrollment_secret(&enrollment_secret, &device)
        .expect("find secret")
        .expect("secret exists");
    db.authenticate_mdm_enrollment(&record, udid, "topic", T0)
        .expect("mdm enrollment");
}

fn seed_command(db: &Database, withheld: &Withheld) {
    db.update_mdm_token(
        SAM_UDID,
        "topic",
        &withheld.push_magic,
        &withheld.push_token,
        None,
        T0,
    )
    .expect("push token");
    db.enqueue_mdm_command(
        COMMAND,
        SAM_UDID,
        "DeviceLock",
        &withheld.command_payload,
        Some(ACTING[0].0),
        T0,
    )
    .expect("queue");
    db.update_mdm_command_result(
        COMMAND,
        SAM_UDID,
        "acknowledged",
        &withheld.command_response,
        T0 + 5,
    )
    .expect("result");
}

/// Store an enrollment without a device record, as servers did before enrollment secrets existed.
/// No current method creates one, so this writes to the database file.
fn seed_unlinked_enrollment(path: &std::path::Path) {
    rusqlite::Connection::open(path)
        .expect("open")
        .execute(
            "INSERT INTO mdm_enrollments (udid, device_id, topic, enrolled_at, last_checkin_at)
             VALUES (?1, NULL, 'topic', 1, 1)",
            [UNLINKED_UDID],
        )
        .expect("insert enrollment");
}

fn harness() -> Harness {
    harness_with(&Database::open_in_memory, |_| {})
}

fn harness_with(
    open: &dyn Fn([u8; 32]) -> Result<Database, vigil_server::db::DbError>,
    after_open: impl FnOnce(&Database),
) -> Harness {
    let db = open(generate_master_key()).expect("db");
    let sessions = seed_moderators(&db);
    let withheld = Withheld {
        grant_payload: random(),
        grant_signature: random(),
        push_magic: random(),
        push_token: random(),
        command_payload: random(),
        command_response: random(),
    };
    seed_quorum(&db, SAM, &withheld.grant_payload, &withheld.grant_signature);
    enroll_mdm(&db, SAM, SAM_UDID);
    seed_command(&db, &withheld);
    after_open(&db);

    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new()
            .with_destinations(DestinationPolicy::default().with_resolver(Arc::new(PublicHosts))),
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        app,
        sessions,
        withheld,
    }
}

impl Harness {
    /// Requests go straight to the router, so nothing is sent over a socket.
    async fn send(
        &self,
        moderator: Option<&str>,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = moderator {
            request = request.header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.sessions[id]),
            );
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn get(&self, moderator: &str, path: &str) -> (StatusCode, Value) {
        self.send(Some(moderator), Method::GET, path, &Value::Null)
            .await
    }

    async fn put_channel(&self, moderator: Option<&str>, body: &Value) -> (StatusCode, Value) {
        self.send(moderator, Method::PUT, CHANNELS, body).await
    }
}

/// Gives every host a public address, so that no test looks up a name.
struct PublicHosts;

#[async_trait]
impl HostResolver for PublicHosts {
    async fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![([203, 0, 113, 10], port).into()])
    }
}

fn channel(id: Option<&str>, topic: &str) -> Value {
    let mut body = json!({
        "kind": "ntfy",
        "config": { "base_url": "https://ntfy.example.test", "topic": topic },
    });
    if let Some(id) = id {
        body["id"] = json!(id);
    }
    body
}

#[tokio::test]
async fn moderator_creates_reads_and_updates_own_alert_channels() {
    let h = harness();
    let (status, created) = h
        .put_channel(Some(ACTING[0].0), &channel(None, "first"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let id = created["id"].as_str().expect("id");

    let mut update = channel(Some(id), "second");
    update["enabled"] = json!(false);
    let (status, updated) = h.put_channel(Some(ACTING[0].0), &update).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["id"], id);

    let (status, own) = h.get(ACTING[0].0, CHANNELS).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own, json!([updated]));
    assert_eq!(own[0]["enabled"], false);

    // A colleague assigned to the same user does not see it either.
    let (status, others) = h.get(ACTING[1].0, CHANNELS).await;
    assert_eq!((status, others), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn alert_channel_of_another_moderator_is_refused_like_an_unknown_id() {
    let h = harness();
    let (_, created) = h
        .put_channel(Some(ACTING[0].0), &channel(None, "owner"))
        .await;
    let id = created["id"].as_str().expect("id");

    for caller in [ACTING[1].0, VIEWER, OTHER] {
        let (foreign_status, foreign) = h
            .put_channel(Some(caller), &channel(Some(id), "changed"))
            .await;
        let (unknown_status, unknown) = h
            .put_channel(Some(caller), &channel(Some("chn_unknown"), "changed"))
            .await;
        assert_eq!(foreign_status, StatusCode::NOT_FOUND);
        assert_eq!(unknown_status, StatusCode::NOT_FOUND);
        assert_eq!(
            foreign.to_string().replace(id, "ID"),
            unknown.to_string().replace("chn_unknown", "ID")
        );
        assert_eq!(h.get(caller, CHANNELS).await.1, json!([]));
    }
    let (status, _) = h.put_channel(None, &channel(Some(id), "changed")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, own) = h.get(ACTING[0].0, CHANNELS).await;
    assert_eq!(own, json!([created]));
}

#[tokio::test]
async fn mdm_enrollment_without_a_device_is_refused_until_it_is_linked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let h = harness_with(&|key| Database::open(&path, key), |_| {
        seed_unlinked_enrollment(&path);
    });
    let device_path = format!("mod/mdm/devices/{UNLINKED_UDID}");
    let commands_path = format!("{device_path}/commands");
    let command = json!({ "request_type": "InstalledApplicationList" });

    for moderator in [ACTING[0].0, VIEWER, OTHER] {
        let (status, _) = h.get(moderator, &device_path).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = h
            .send(Some(moderator), Method::POST, &commands_path, &command)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let db = &h.state.db;
    let queued = db.list_mdm_commands(UNLINKED_UDID, 10).expect("commands");
    assert_eq!(queued.len(), 0);
    assert_eq!(db.list_audit_log(10).expect("audit").len(), 0);

    // Enrolling the hardware for a device record links it, and the usual assignment rules apply.
    enroll_mdm(db, SAM, UNLINKED_UDID);
    let (status, _) = h.get(ACTING[0].0, &device_path).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h
        .send(Some(ACTING[0].0), Method::POST, &commands_path, &command)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = h.get(OTHER, &device_path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn viewer_reads_mdm_state_without_command_contents_or_push_credentials() {
    let h = harness();
    let (status, body) = h.get(VIEWER, &format!("mod/mdm/devices/{SAM_UDID}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "enrollment": {
                "udid": SAM_UDID,
                "device_id": device_of(SAM),
                "topic": "topic",
                "status": "enrolled",
                "enrolled_at": T0,
                "last_checkin_at": T0,
                "checked_out_at": null,
            },
            "has_unlock_token": false,
            "commands": [{
                "command_uuid": COMMAND,
                "udid": SAM_UDID,
                "request_type": "DeviceLock",
                "status": "acknowledged",
                "queued_by": ACTING[0].0,
                "created_at": T0,
                "sent_at": null,
                "completed_at": T0 + 5,
            }],
        })
    );
}

#[tokio::test]
async fn acting_roles_read_mdm_command_contents() {
    let h = harness();
    for (moderator, _) in ACTING {
        let (status, body) = h
            .get(moderator, &format!("mod/mdm/devices/{SAM_UDID}"))
            .await;
        assert_eq!(status, StatusCode::OK);
        let enrollment = &body["enrollment"];
        assert!(
            enrollment["push_magic"] == h.withheld.push_magic,
            "an acting role must receive this field"
        );
        assert!(
            enrollment["push_token_b64"] == h.withheld.push_token,
            "an acting role must receive this field"
        );
        let command = &body["commands"][0];
        assert!(
            command["payload_plist"] == h.withheld.command_payload,
            "an acting role must receive this field"
        );
        assert!(
            command["response_plist"] == h.withheld.command_response,
            "an acting role must receive this field"
        );
    }
}

#[tokio::test]
async fn viewer_reads_quorum_requests_without_the_signed_message() {
    let h = harness();
    let (status, body) = h.get(VIEWER, "mod/quorum").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().expect("list").len(), 1);
    assert!(body[0].get("envelope").is_none());
    let request = &body[0]["request"];
    assert_eq!(request["id"], format!("qrm_{SAM}"));
    assert_eq!(request["status"], "pending");
    assert_eq!(request["created_at"], T0);
    assert_eq!(request["expires_at"], T0 + 86_400);
    assert_eq!(
        body[0]["approvals"],
        json!([{
            "quorum_id": format!("qrm_{SAM}"),
            "moderator_id": ACTING[0].0,
            "moderator_key_id": "kid",
            "approved_at": T0,
        }])
    );

    let (status, body) = h.get(OTHER, "mod/quorum").await;
    assert_eq!((status, body), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn acting_roles_read_the_signed_message_of_a_quorum_request() {
    let h = harness();
    for (moderator, _) in ACTING {
        let (status, body) = h.get(moderator, "mod/quorum").await;
        assert_eq!(status, StatusCode::OK);
        let approval = &body[0]["approvals"][0];
        assert!(
            approval["grant_payload_jcs"] == h.withheld.grant_payload,
            "an acting role must receive this field"
        );
        assert!(
            approval["signature_b64"] == h.withheld.grant_signature,
            "an acting role must receive this field"
        );
    }
}

#[tokio::test]
async fn quorum_list_applies_the_role_held_for_each_user() {
    let alex_payload = random();
    let h = harness_with(&Database::open_in_memory, |db| {
        seed_quorum(db, ALEX, &alex_payload, &random());
    });
    let (_, body) = h.get(VIEWER, "mod/quorum").await;
    let list = body.as_array().expect("list");
    assert_eq!(list.len(), 2);
    for entry in list {
        let grant = entry["approvals"][0].get("grant_payload_jcs");
        if entry["request"]["user_id"] == ALEX {
            assert_eq!(grant, Some(&json!(alex_payload)));
        } else {
            assert_eq!(grant, None);
        }
    }
}

#[tokio::test]
async fn no_read_route_returns_withheld_values_to_a_viewer() {
    let h = harness();
    let device = device_of(SAM);
    for path in [
        "mod/dashboard".to_owned(),
        "mod/devices".to_owned(),
        format!("mod/devices/{device}"),
        format!("mod/users/{SAM}/digest"),
        format!("mod/users/{SAM}/check-ins"),
        "mod/requests".to_owned(),
        "mod/events".to_owned(),
        "mod/quorum".to_owned(),
        "mod/users".to_owned(),
        "mod/audit".to_owned(),
        CHANNELS.to_owned(),
        format!("mod/mdm/devices/{SAM_UDID}"),
    ] {
        let (status, body) = h.get(VIEWER, &path).await;
        assert_eq!(status, StatusCode::OK);
        let text = body.to_string();
        for value in h.withheld.all() {
            assert!(!text.contains(value), "a viewer received a withheld value");
        }
    }
}
