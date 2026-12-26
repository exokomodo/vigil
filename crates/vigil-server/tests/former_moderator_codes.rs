//! What a moderator's sign-in codes opened for a user ends when the moderator may no longer act for them.
//! Everything else that signs the user in stays.

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::ServerKeypair;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const NEWCOMER: &str = "mod_newcomer";
const ENDED: &str = "USER_ACCESS_FROM_CODES_ENDED";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// The session of a moderator in these tests.
fn session(moderator: &str) -> String {
    format!("session_{moderator}")
}

fn seed(db: &Database) {
    for id in [PRIMARY, BACKUP, NEWCOMER] {
        db.create_moderator(id, id, id, &random(), &format!("pk_{id}"), id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("session");
    }
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, T0).expect("user");
        db.assign_moderator(PRIMARY, user, "primary", T0)
            .expect("assign");
        db.assign_moderator(BACKUP, user, "backup", T0)
            .expect("assign");
    }
}

struct Harness {
    state: Arc<AppState>,
    app: Router,
}

fn serve(db: Database) -> Harness {
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let app = build_app(Arc::clone(&state));
    Harness { state, app }
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    seed(&db);
    serve(db)
}

async fn send(app: Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, serde_json::from_slice(&bytes).expect("json"))
}

fn post(path: &str, token: Option<&str>, body: &Value) -> Request<Body> {
    let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    request.body(Body::from(body.to_string())).expect("request")
}

fn login(code: &str) -> Request<Body> {
    post("/api/v1/user/login", None, &json!({ "login_code": code }))
}

fn change_role(caller: &str, moderator: &str, role: &str) -> Request<Body> {
    let body = json!({ "moderator_id": moderator, "user_id": SAM, "role": role });
    post("/api/v1/mod/assignments", Some(&session(caller)), &body)
}

impl Harness {
    async fn code(&self, moderator: &str, user: &str) -> String {
        let path = format!("/api/v1/mod/users/{user}/login-code");
        let request = post(&path, Some(&session(moderator)), &json!({}));
        let (status, body) = send(self.app.clone(), request).await;
        assert_eq!(status, StatusCode::CREATED);
        body["login_code"].as_str().expect("code").to_owned()
    }

    async fn redeem(&self, code: &str) -> Option<String> {
        let (status, body) = send(self.app.clone(), login(code)).await;
        if status == StatusCode::OK {
            return Some(body["token"].as_str().expect("token").to_owned());
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        None
    }

    async fn sign_in(&self, moderator: &str, user: &str) -> String {
        let code = self.code(moderator, user).await;
        self.redeem(&code).await.expect("signed in")
    }

    async fn is_signed_in(&self, token: &str) -> bool {
        let request = Request::get("/api/v1/user/session")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        send(self.app.clone(), request).await.0 == StatusCode::OK
    }

    async fn change(&self, caller: &str, moderator: &str, role: &str) -> StatusCode {
        send(self.app.clone(), change_role(caller, moderator, role))
            .await
            .0
    }

    /// Actor, target and details of every entry about ended access.
    fn ended(&self) -> Vec<(String, Option<String>, Value)> {
        let log = self.state.db.list_audit_log(1_000).expect("audit");
        log.into_iter()
            .filter(|entry| entry.action == ENDED)
            .map(|entry| {
                let details = serde_json::from_str(&entry.details_json).expect("details");
                (entry.actor_id, entry.target_id, details)
            })
            .collect()
    }
}

fn entry(sessions: u32, codes: u32) -> (String, Option<String>, Value) {
    let details = json!({
        "moderator_id": BACKUP,
        "sessions_ended": sessions,
        "codes_cancelled": codes,
    });
    (PRIMARY.to_owned(), Some(SAM.to_owned()), details)
}

#[tokio::test]
async fn losing_the_role_ends_what_the_moderators_codes_opened_and_nothing_else() {
    let h = harness();
    let first = h.sign_in(BACKUP, SAM).await;
    let second = h.sign_in(BACKUP, SAM).await;
    let unused = h.code(BACKUP, SAM).await;
    let from_primary = h.sign_in(PRIMARY, SAM).await;
    let unused_from_primary = h.code(PRIMARY, SAM).await;
    let of_alex = h.sign_in(BACKUP, ALEX).await;
    let unused_for_alex = h.code(BACKUP, ALEX).await;

    assert_eq!(
        h.change(PRIMARY, BACKUP, "viewer").await,
        StatusCode::CREATED
    );

    assert!(!h.is_signed_in(&first).await);
    assert!(!h.is_signed_in(&second).await);
    assert!(h.is_signed_in(&from_primary).await);
    assert!(h.is_signed_in(&of_alex).await);
    assert_eq!(h.redeem(&unused).await, None);
    assert!(h.redeem(&unused_from_primary).await.is_some());
    assert!(h.redeem(&unused_for_alex).await.is_some());
    assert_eq!(h.ended(), [entry(2, 1)]);

    // The same change again finds nothing to end, and the role does not bring the code back.
    assert_eq!(
        h.change(PRIMARY, BACKUP, "viewer").await,
        StatusCode::CREATED
    );
    assert_eq!(
        h.change(PRIMARY, BACKUP, "backup").await,
        StatusCode::CREATED
    );
    assert_eq!(h.redeem(&unused).await, None);
    assert!(!h.is_signed_in(&first).await);
    assert!(h.is_signed_in(&from_primary).await);
    assert_eq!(h.ended().len(), 1);
}

#[tokio::test]
async fn another_acting_role_and_a_refused_change_end_nothing() {
    let h = harness();
    let from_backup = h.sign_in(BACKUP, SAM).await;
    let from_primary = h.sign_in(PRIMARY, SAM).await;
    let unused = h.code(PRIMARY, SAM).await;

    let changed = h.change(PRIMARY, BACKUP, "quorum_cosigner").await;
    assert_eq!(changed, StatusCode::CREATED);
    let refused = h.change(BACKUP, PRIMARY, "viewer").await;
    assert!(refused.is_client_error(), "{refused}");

    assert!(h.is_signed_in(&from_backup).await);
    assert!(h.is_signed_in(&from_primary).await);
    assert!(h.redeem(&unused).await.is_some());
    assert_eq!(h.ended(), []);
}

#[tokio::test]
async fn the_last_acting_moderator_and_the_sessions_from_their_codes_stay() {
    let h = harness();
    assert_eq!(
        h.change(PRIMARY, BACKUP, "viewer").await,
        StatusCode::CREATED
    );
    let token = h.sign_in(PRIMARY, SAM).await;
    let refused = h.change(PRIMARY, PRIMARY, "viewer").await;
    assert!(refused.is_client_error(), "{refused}");
    assert!(h.is_signed_in(&token).await);
    assert_eq!(h.ended(), []);
}

#[tokio::test]
async fn a_session_of_unknown_origin_ends_only_when_somebody_loses_the_role() {
    let h = harness();
    let unknown = random();
    h.state
        .db
        .create_user_session(&unknown, SAM, T0, T0 + 86_400)
        .expect("session");

    // A new viewer had no role to lose.
    assert_eq!(
        h.change(PRIMARY, NEWCOMER, "viewer").await,
        StatusCode::CREATED
    );
    assert!(h.is_signed_in(&unknown).await);

    assert_eq!(
        h.change(PRIMARY, BACKUP, "viewer").await,
        StatusCode::CREATED
    );
    assert!(!h.is_signed_in(&unknown).await);
    assert_eq!(h.ended(), [entry(1, 0)]);
    // Whoever still acts for the user can sign them in again.
    let again = h.sign_in(PRIMARY, SAM).await;
    assert!(h.is_signed_in(&again).await);
}

/// The role change arrives after the code was accepted and before the sign-in is stored. It has to wait, and
/// then ends the new session.
#[tokio::test]
async fn a_role_change_during_a_sign_in_waits_for_it_and_ends_the_session() {
    let h = harness();
    let code = h.code(BACKUP, SAM).await;
    let token = random();
    let (done, waiting) = mpsc::channel();
    let change = h
        .state
        .db
        .in_transaction(|tx| {
            let redeemed = tx.redeem_user_login_code(&code, &token, T0, T0 + 86_400)?;
            assert_eq!(redeemed.as_deref(), Some(SAM));
            let state = Arc::clone(&h.state);
            let change = thread::spawn(move || {
                let changed = state
                    .db
                    .change_assignment(PRIMARY, BACKUP, SAM, "viewer", T0);
                done.send(()).expect("still waiting");
                changed.expect("changed")
            });
            assert_eq!(
                waiting.recv_timeout(Duration::from_millis(200)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            Ok::<_, DbError>(change)
        })
        .expect("signed in");
    assert_eq!(change.join().expect("thread").role, "viewer");
    assert!(!h.is_signed_in(&token).await);
    assert_eq!(h.ended(), [entry(1, 0)]);
}

/// Version 3 did not store whose code opened a session. The time of both says it, unless two moderators'
/// codes were redeemed in the same second.
#[tokio::test]
async fn sessions_from_version_3_are_kept_and_matched_to_the_code_that_opened_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let db = Database::open(&path, key).expect("create");
    seed(&db);
    let opened = [
        ("by_backup", T0 + 1),
        ("by_primary", T0 + 2),
        ("by_either", T0 + 3),
        ("by_nobody_known", T0 + 4),
    ];
    for (token, at) in opened {
        db.create_user_session(token, SAM, at, T0 + 86_400)
            .expect("session");
    }
    for (code, moderator) in [
        ("code_1", BACKUP),
        ("code_2", PRIMARY),
        ("code_3", BACKUP),
        ("code_4", PRIMARY),
    ] {
        db.create_user_login_code(code, SAM, moderator, T0, T0 + 900)
            .expect("code");
    }
    drop(db);
    let hash = |code: &str| vigil_server::db::sha256_hex(code.as_bytes());
    let conn = Connection::open(&path).expect("open");
    for (code, at) in [
        ("code_1", T0 + 1),
        ("code_2", T0 + 2),
        ("code_3", T0 + 3),
        ("code_4", T0 + 3),
    ] {
        let used = conn.execute(
            "UPDATE user_login_codes SET consumed_at = ?1 WHERE code_hash = ?2",
            rusqlite::params![i64::try_from(at).expect("time"), hash(code)],
        );
        assert_eq!(used.expect("use"), 1);
    }
    conn.execute_batch(
        "ALTER TABLE user_sessions DROP COLUMN opened_by_moderator_id;
         PRAGMA user_version = 3;",
    )
    .expect("version 3");
    drop(conn);

    let h = serve(Database::open(&path, key).expect("upgrade"));
    for (token, _) in opened {
        assert!(h.is_signed_in(token).await, "{token}");
    }
    assert_eq!(
        h.change(PRIMARY, BACKUP, "viewer").await,
        StatusCode::CREATED
    );
    for (token, stays) in [
        ("by_backup", false),
        ("by_primary", true),
        ("by_either", false),
        ("by_nobody_known", false),
    ] {
        assert_eq!(h.is_signed_in(token).await, stays, "{token}");
    }
    assert_eq!(h.ended(), [entry(3, 0)]);
}
