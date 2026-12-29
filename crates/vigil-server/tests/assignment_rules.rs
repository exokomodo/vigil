//! Which assignment changes are allowed, whose approvals complete a two-person release, and how a
//! user without a moderator gets one.

mod cosigned;

use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Barrier};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, CosignedKind, DeviceKeypair, ModeratorKeypair, OfflineSecret, ServerKeypair,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AssignmentRefusal, Database, DbError, NewDevice};
use vigil_server::keys::{KeySource, SERVER_KEYS_ENV, open_database};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const DEVICE: &str = "dev_sam";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const COSIGNER: &str = "mod_cosigner";
const VIEWER: &str = "mod_viewer";
const NEWCOMER: &str = "mod_newcomer";
const EVERYONE: [&str; 5] = [PRIMARY, BACKUP, COSIGNER, VIEWER, NEWCOMER];
const FULL_TEAM: [(&str, &str); 4] = [
    (PRIMARY, "primary"),
    (BACKUP, "backup"),
    (COSIGNER, "quorum_cosigner"),
    (VIEWER, "viewer"),
];

struct Moderator {
    keypair: ModeratorKeypair,
    session: String,
}

struct Harness {
    state: Arc<AppState>,
    app: Router,
    moderators: HashMap<&'static str, Moderator>,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn create_moderator(db: &Database, id: &str) -> ModeratorKeypair {
    let keypair = ModeratorKeypair::generate();
    let public_key = keypair.public_key();
    db.create_moderator(
        id,
        id,
        id,
        &random(),
        &public_key.to_base64url(),
        public_key.key_id(),
        T0,
    )
    .expect("moderator");
    keypair
}

/// A server where Sam has one device and exactly the moderators in `team`.
fn harness(team: &[(&str, &str)]) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let mut moderators = HashMap::new();
    for id in EVERYONE {
        let keypair = create_moderator(&db, id);
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        moderators.insert(id, Moderator { keypair, session });
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    for (id, role) in team {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    let keys: Vec<_> = moderators.values().map(|m| &m.keypair).collect();
    cosigned::report_holders(&db, DEVICE, &cosigned::holders(&keys, 2), T0);

    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        app,
        moderators,
    }
}

impl Harness {
    /// Requests go straight to the router, so nothing is sent over a socket.
    async fn post(&self, caller: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        let session = &self.moderators[caller].session;
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/mod/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn assign(&self, caller: &str, moderator: &str, role: &str) -> StatusCode {
        let body = json!({ "moderator_id": moderator, "user_id": SAM, "role": role });
        self.post(caller, "assignments", &body).await.0
    }

    fn role_of(&self, moderator: &str) -> Option<String> {
        role_of(&self.state.db, moderator)
    }

    /// The action, actor and details of the latest audit entry.
    fn last_audit(&self) -> (String, String, Value) {
        let entry = self.state.db.list_audit_log(1).expect("audit").remove(0);
        let details = serde_json::from_str(&entry.details_json).expect("details");
        (entry.action, entry.actor_id, details)
    }

    async fn assert_refused(
        &self,
        (caller, moderator, role): (&str, &str, &str),
        expected: StatusCode,
    ) {
        let before = self.role_of(moderator);
        let status = self.assign(caller, moderator, role).await;
        assert_eq!(status, expected, "{caller} makes {moderator} {role}");
        assert_eq!(self.role_of(moderator), before);
        let (action, actor, details) = self.last_audit();
        assert_eq!(action, "ASSIGNMENT_CHANGE_REFUSED");
        assert_eq!(actor, caller);
        assert_eq!(details["moderator_id"], moderator);
        assert_eq!(details["role"], role);
    }

    async fn assert_allowed(&self, caller: &str, moderator: &str, role: &str) {
        let status = self.assign(caller, moderator, role).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{caller} makes {moderator} {role}"
        );
        assert_eq!(self.role_of(moderator).as_deref(), Some(role));
        let (action, actor, details) = self.last_audit();
        assert_eq!(action, "MODERATOR_ASSIGNED");
        assert_eq!(actor, caller);
        assert_eq!(details, json!({ "moderator_id": moderator, "role": role }));
    }

    /// Open a release as `moderator`. Returns the ID of the request and the signed message.
    async fn open_release(&self, moderator: &str) -> (String, CosignedEnvelope) {
        let release = cosigned::release(DEVICE, (T0, T0 + 600));
        let envelope = release
            .sign(&self.moderators[moderator].keypair)
            .expect("sign");
        let path = format!("devices/{DEVICE}/unenroll-quorum");
        let (status, body) = self
            .post(moderator, &path, &json!({ "envelope": envelope }))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = body["quorum"]["id"].as_str().expect("id").to_owned();
        (id, envelope)
    }

    /// Add the signature of `moderator` to the message with the first one.
    async fn approve(
        &self,
        moderator: &str,
        (id, envelope): &(String, CosignedEnvelope),
    ) -> (StatusCode, Value) {
        let mut envelope = envelope.clone();
        envelope
            .add_signature(CosignedKind::Release, &self.moderators[moderator].keypair)
            .expect("sign");
        let body = json!({ "envelope": envelope });
        self.post(moderator, &format!("quorum/{id}/approve"), &body)
            .await
    }

    fn assert_not_released(&self, id: &str) {
        assert!(!self.state.db.has_approved_release(DEVICE, T0).expect("db"));
        let request = self.state.db.get_quorum_request(id).expect("get");
        assert_eq!(request.expect("request").status, "pending");
    }
}

fn role_of(db: &Database, moderator: &str) -> Option<String> {
    db.get_moderator_assignment(moderator, SAM)
        .expect("assignment")
        .map(|a| a.role)
}

#[tokio::test]
async fn only_the_primary_gives_up_the_primary_role() {
    let h = harness(&FULL_TEAM);
    for caller in [BACKUP, COSIGNER] {
        for role in ["backup", "quorum_cosigner", "viewer"] {
            h.assert_refused((caller, PRIMARY, role), StatusCode::FORBIDDEN)
                .await;
        }
    }
    h.assert_allowed(PRIMARY, NEWCOMER, "primary").await;
    h.assert_refused((NEWCOMER, PRIMARY, "viewer"), StatusCode::FORBIDDEN)
        .await;
    h.assert_allowed(PRIMARY, PRIMARY, "viewer").await;
}

#[tokio::test]
async fn only_a_primary_appoints_another_primary() {
    let h = harness(&FULL_TEAM);
    for caller in [BACKUP, COSIGNER] {
        for target in [caller, NEWCOMER, VIEWER] {
            h.assert_refused((caller, target, "primary"), StatusCode::FORBIDDEN)
                .await;
        }
    }
    h.assert_allowed(PRIMARY, BACKUP, "primary").await;
}

#[tokio::test]
async fn an_acting_moderator_appoints_a_primary_when_there_is_none() {
    let h = harness(&[(BACKUP, "backup"), (COSIGNER, "quorum_cosigner")]);
    h.assert_allowed(COSIGNER, BACKUP, "primary").await;
    h.assert_refused((COSIGNER, COSIGNER, "primary"), StatusCode::FORBIDDEN)
        .await;
}

#[tokio::test]
async fn other_roles_are_changed_by_any_acting_moderator() {
    for caller in [PRIMARY, BACKUP, COSIGNER] {
        let h = harness(&FULL_TEAM);
        h.assert_allowed(caller, NEWCOMER, "backup").await;
        h.assert_allowed(caller, NEWCOMER, "viewer").await;
        h.assert_allowed(caller, VIEWER, "quorum_cosigner").await;
    }
}

#[tokio::test]
async fn the_last_acting_moderator_keeps_an_acting_role() {
    for role in ["primary", "backup", "quorum_cosigner"] {
        let h = harness(&[(PRIMARY, role), (VIEWER, "viewer")]);
        h.assert_refused((PRIMARY, PRIMARY, "viewer"), StatusCode::CONFLICT)
            .await;
        h.assert_allowed(PRIMARY, PRIMARY, "backup").await;
        h.assert_allowed(PRIMARY, NEWCOMER, "quorum_cosigner").await;
        h.assert_allowed(PRIMARY, PRIMARY, "viewer").await;
    }
}

#[test]
fn concurrent_changes_leave_an_acting_moderator() {
    let h = harness(&[(BACKUP, "backup"), (COSIGNER, "quorum_cosigner")]);
    let barrier = Barrier::new(2);
    let step_down = |id: &'static str| {
        barrier.wait();
        h.state.db.change_assignment(id, id, SAM, "viewer", T0)
    };
    let results = std::thread::scope(|scope| {
        [BACKUP, COSIGNER]
            .map(|id| scope.spawn(move || step_down(id)))
            .map(|thread| thread.join().expect("thread"))
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(DbError::AssignmentRefused(AssignmentRefusal::LastActing))
    )));
}

#[tokio::test]
async fn two_acting_moderators_complete_a_release() {
    let h = harness(&FULL_TEAM);
    let opened = h.open_release(PRIMARY).await;
    h.assert_not_released(&opened.0);
    let (status, body) = h.approve(COSIGNER, &opened).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["quorum"]["status"], "approved");
    let (action, _, details) = h.last_audit();
    assert_eq!(action, "UNENROLL_QUORUM_APPROVED");
    assert_eq!(details["counted_approvers"], json!([COSIGNER, PRIMARY]));
    assert!(h.state.db.has_approved_release(DEVICE, T0).expect("db"));
}

#[tokio::test]
async fn an_approval_counts_only_while_its_moderator_has_an_acting_role() {
    let h = harness(&FULL_TEAM);
    let opened = h.open_release(BACKUP).await;
    h.assert_allowed(PRIMARY, BACKUP, "viewer").await;

    let (status, body) = h.approve(COSIGNER, &opened).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["quorum"]["status"], "pending");
    let signatures = body["envelope"]["signatures"].as_array().expect("list");
    assert_eq!(signatures.len(), 1);
    assert_eq!(
        signatures[0]["moderator_key_id"],
        h.moderators[COSIGNER].keypair.key_id()
    );
    h.assert_not_released(&opened.0);
    let (action, actor, details) = h.last_audit();
    assert_eq!(action, "UNENROLL_QUORUM_NOT_COMPLETED");
    assert_eq!(actor, COSIGNER);
    assert_eq!(details["quorum_id"], opened.0);
    assert_eq!(details["counted_approvers"], json!([COSIGNER]));
    assert_eq!(details["lapsed_approvers"], json!([BACKUP]));

    // The signature that does count still needs a second one, which can complete the request.
    let (status, _) = h.approve(COSIGNER, &opened).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body) = h.approve(PRIMARY, &opened).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["quorum"]["status"], "approved");
    let (action, _, details) = h.last_audit();
    assert_eq!(action, "UNENROLL_QUORUM_APPROVED");
    assert_eq!(details["counted_approvers"], json!([COSIGNER, PRIMARY]));
}

#[tokio::test]
async fn an_approved_release_ends_when_a_signer_loses_the_acting_role() {
    let h = harness(&FULL_TEAM);
    let opened = h.open_release(BACKUP).await;
    let (status, _) = h.approve(PRIMARY, &opened).await;
    assert_eq!(status, StatusCode::OK);
    let approved = || h.state.db.has_approved_release(DEVICE, T0).expect("db");
    assert!(approved());
    h.assert_allowed(PRIMARY, BACKUP, "viewer").await;
    assert!(!approved());
}

fn assign_primary(db: &Path, user: &str, moderator: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil-server"))
        .args(["assign-primary", "--user", user, "--moderator", moderator])
        .arg("--db")
        .arg(db)
        .env_remove(SERVER_KEYS_ENV)
        .output()
        .expect("run vigil-server")
}

#[test]
fn the_server_command_gives_a_primary_only_to_a_user_nobody_can_act_for() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let keys = KeySource::from_operator(None, None, &path).expect("key source");
    let (db, _) = open_database(&path, &keys, T0).expect("db");
    for id in EVERYONE {
        create_moderator(&db, id);
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("assign");

    for (user, moderator) in [("usr_unknown", PRIMARY), (SAM, "mod_unknown")] {
        assert!(!assign_primary(&path, user, moderator).status.success());
    }
    assert_eq!(db.list_audit_log(10).expect("audit").len(), 0);

    // Whoever has the machine also decides about somebody whom the person invited.
    rusqlite::Connection::open(&path)
        .expect("open directly")
        .execute(
            "INSERT INTO unapproved_allies (moderator_id, user_id) VALUES (?1, ?2)",
            [PRIMARY, SAM],
        )
        .expect("mark");
    let output = assign_primary(&path, SAM, PRIMARY);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(role_of(&db, PRIMARY).as_deref(), Some("primary"));
    assert!(!db.is_unapproved_account(PRIMARY).expect("db"));
    let audit = db.list_audit_log(10).expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor_type, "operator");
    assert_eq!(audit[0].action, "MODERATOR_ASSIGNED");
    assert_eq!(audit[0].target_id.as_deref(), Some(SAM));

    for role in ["primary", "backup", "quorum_cosigner"] {
        db.assign_moderator(PRIMARY, SAM, role, T0).expect("assign");
        assert!(!assign_primary(&path, SAM, NEWCOMER).status.success());
        assert_eq!(role_of(&db, NEWCOMER), None);
    }
}
