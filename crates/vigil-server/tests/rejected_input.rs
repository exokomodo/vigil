//! Input that breaks a rule of the database is refused with a 4xx status in plain words, and an internal
//! error tells the caller nothing about the database.

#[path = "support/test_log.rs"]
mod test_log;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use test_log::TestLog;
use tower::ServiceExt;
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, ServerKeypair, StarterProfileKind,
    UnlockGrant, build_starter_policy, sign_grant, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, ModeratorInvitation, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const ALLY: &str = "mod_ally";
const SAM: &str = "usr_sam";
const SAM_EMAIL: &str = "sam@example.test";
const DEVICE: &str = "dev_sam";
const UDID: &str = "00008130-0011223344556677";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    ally: ModeratorKeypair,
    session: String,
}

fn random() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn harness_with(db: Database) -> Harness {
    let ally = ModeratorKeypair::generate();
    let public_key = ally.public_key();
    db.create_moderator(
        ALLY,
        "ally@example.test",
        "Ally",
        &random(),
        &public_key.to_base64url(),
        public_key.key_id(),
        T0,
    )
    .expect("moderator");
    let session = random();
    db.create_moderator_session(&session, ALLY, T0, T0 + 86_400)
        .expect("session");
    db.create_user(SAM, "Sam", Some(SAM_EMAIL), T0)
        .expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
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
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        ally,
        session,
    }
}

fn harness() -> Harness {
    harness_with(Database::open_in_memory(generate_master_key()).expect("db"))
}

impl Harness {
    async fn post(&self, path: &str, body: &Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("text"))
    }

    /// `body` is refused with `status`, and the answer says `words` and nothing about the database.
    async fn assert_refused(&self, path: &str, body: &Value, status: StatusCode, words: &str) {
        let (got, answer) = self.post(path, body).await;
        assert_eq!(got, status, "{answer}");
        assert!(answer.contains(words), "{answer}");
        assert!(!answer.contains("constraint"), "{answer}");
    }

    fn grant(&self, grant_id: &str) -> Value {
        let grant = UnlockGrant {
            grant_id: grant_id.to_owned(),
            device_id: DEVICE.to_owned(),
            issued_by_moderator_id: ALLY.to_owned(),
            scope: GrantScope::AllowDomain("example.test".to_owned()),
            reason: "test".to_owned(),
            not_before: T0,
            expires_at: T0 + 600,
            single_use: true,
        };
        serde_json::to_value(sign_grant(&grant, &self.ally).expect("sign")).expect("envelope")
    }

    fn policy(&self, policy_id: &str, version: u64) -> Value {
        let mut policy = build_starter_policy(
            StarterProfileKind::Standard,
            policy_id.to_owned(),
            SAM,
            None,
            T0,
            10,
        );
        policy.policy_version = version;
        serde_json::to_value(sign_policy(&policy, &self.ally).expect("sign")).expect("envelope")
    }
}

fn registration(secret: &str, email: &str, key: &ModeratorKeypair) -> Value {
    json!({
        "secret": secret,
        "email": email,
        "display_name": "Bea",
        "password": random(),
        "signing_pk_b64": key.public_key().to_base64url(),
    })
}

#[tokio::test]
async fn a_moderator_cannot_be_registered_with_an_email_or_key_in_use() {
    let h = harness();
    let secret = random();
    let invitation = ModeratorInvitation {
        id: "inv_1".to_owned(),
        organization_id: "org_2".to_owned(),
        created_at: T0,
        expires_at: T0 + 600,
    };
    h.state
        .db
        .in_transaction(|tx| {
            tx.insert_organization("org_2", "Riverside")?;
            tx.insert_operator("opr_1", "robin", "", T0)?;
            tx.insert_moderator_invitation(&invitation, &secret, "opr_1")
        })
        .expect("invitation");
    h.assert_refused(
        "invitations/accept",
        &registration(&secret, "bea@example.test", &h.ally),
        StatusCode::CONFLICT,
        "this email address or this key cannot be used",
    )
    .await;
    h.assert_refused(
        "invitations/accept",
        &registration(&secret, "Ally@Example.test", &ModeratorKeypair::generate()),
        StatusCode::CONFLICT,
        "this email address or this key cannot be used",
    )
    .await;
    assert_eq!(h.state.db.count_moderators().expect("count"), 1);

    let free = registration(&secret, "bea@example.test", &ModeratorKeypair::generate());
    let (status, answer) = h.post("invitations/accept", &free).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}

#[tokio::test]
async fn a_moderator_who_does_not_exist_cannot_be_assigned() {
    let h = harness();
    let before = h.state.db.list_audit_log(100).expect("audit").len();
    for role in ["primary", "backup", "quorum_cosigner", "viewer"] {
        h.assert_refused(
            "mod/assignments",
            &json!({ "moderator_id": "mod_nobody", "user_id": SAM, "role": role }),
            StatusCode::NOT_FOUND,
            "no moderator has the ID",
        )
        .await;
    }
    assert_eq!(
        h.state.db.list_audit_log(100).expect("audit").len(),
        before,
        "nothing was assigned"
    );
}

#[tokio::test]
async fn a_user_cannot_be_created_with_an_email_in_use() {
    let h = harness();
    h.assert_refused(
        "mod/users",
        &json!({ "display_name": "Sam again", "email": SAM_EMAIL }),
        StatusCode::CONFLICT,
        "email address already exists",
    )
    .await;
    assert_eq!(h.state.db.list_users().expect("users").len(), 1);
}

#[tokio::test]
async fn a_policy_id_cannot_be_published_twice() {
    let h = harness();
    let (status, answer) = h.post("mod/policies", &h.policy("pol_one", 1)).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    h.assert_refused(
        "mod/policies",
        &h.policy("pol_one", 2),
        StatusCode::CONFLICT,
        "a policy with this ID",
    )
    .await;
}

#[tokio::test]
async fn a_grant_cannot_be_submitted_twice() {
    let h = harness();
    let path = format!("mod/devices/{DEVICE}/grants");
    let grant = h.grant("grt_one");
    let (status, answer) = h.post(&path, &grant).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    h.assert_refused(
        &path,
        &grant,
        StatusCode::CONFLICT,
        "a grant with this ID was already submitted",
    )
    .await;
}

#[tokio::test]
async fn an_mdm_command_cannot_be_queued_twice() {
    let h = harness();
    let db = &h.state.db;
    let secret = random();
    db.create_mdm_enrollment_secret(&secret, DEVICE, ALLY, T0)
        .expect("secret");
    let secret = db
        .find_mdm_enrollment_secret(&secret, DEVICE)
        .expect("lookup")
        .expect("stored");
    db.authenticate_mdm_enrollment(&secret, UDID, "topic", T0)
        .expect("enroll");
    let path = format!("mod/mdm/devices/{UDID}/commands");
    let command = json!({
        "command_uuid": "5E1E8D5A-0000-4000-8000-000000000001",
        "request_type": "InstalledApplicationList",
    });
    let (status, answer) = h.post(&path, &command).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    h.assert_refused(
        &path,
        &command,
        StatusCode::CONFLICT,
        "command_uuid was already queued",
    )
    .await;
}

#[tokio::test]
async fn an_internal_error_is_explained_in_the_log_and_not_to_the_caller() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vigil.db");
    let h = harness_with(Database::open(&path, generate_master_key()).expect("db"));
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute_batch(
            "CREATE TRIGGER broken BEFORE INSERT ON users
             BEGIN SELECT RAISE(ABORT, 'the table is broken'); END;",
        )
        .expect("break");

    let log = TestLog::start();
    let user = json!({ "display_name": "Robin Quill", "email": "robin@example.test" });
    let (status, answer) = h.post("mod/users", &user).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        serde_json::from_str::<Value>(&answer).expect("json"),
        json!({ "error": "something went wrong on the server; the details are in its log" })
    );
    assert!(log.take().contains("the table is broken"));
    let log = log.with_other_threads();
    assert!(log.contains("the table is broken"), "{log}");
    for content in ["Robin Quill", "robin@example.test"] {
        assert!(!log.contains(content), "{log}");
    }
}

#[test]
fn a_json_error_does_not_quote_the_value() {
    let err =
        serde_json::from_str::<GrantScope>(r#"{"type":"private-words"}"#).expect_err("not a scope");
    assert!(err.to_string().contains("private-words"), "{err}");
    let shown = DbError::from(err).to_string();
    assert!(!shown.contains("private-words"), "{shown}");
}
