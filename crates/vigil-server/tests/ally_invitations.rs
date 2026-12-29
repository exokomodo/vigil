//! A primary ally invites somebody to help one person. The link creates an account with that one role, works only as long as
//! the ally may invite, and no operator learns of it.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, RemovalStarter, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PRIMARY: &str = "mod_primary";
const SECOND_PRIMARY: &str = "mod_second";
const BACKUP: &str = "mod_backup";
const COSIGNER: &str = "mod_cosigner";
const VIEWER: &str = "mod_viewer";
/// The primary ally of Alex, who does not help Sam.
const OTHER: &str = "mod_other";
/// In another organization.
const FOREIGN: &str = "mod_foreign";
const PRIMARY_EMAIL: &str = "mod_primary@example.test";
const ACCEPT: &str = "/api/v1/invitations/accept";
const OPERATOR_LIST: &str = "/api/v1/operator/invitations";
const NAME: &str = "Aunt Kim";

struct Harness {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    operator: String,
    sam: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    db.create_organization("org_other", "Riverside")
        .expect("organization");
    for id in [
        PRIMARY,
        SECOND_PRIMARY,
        BACKUP,
        COSIGNER,
        VIEWER,
        OTHER,
        FOREIGN,
    ] {
        let organization = if id == FOREIGN {
            "org_other"
        } else {
            "org_default"
        };
        let email = format!("{id}@example.test");
        db.create_moderator_in(organization, id, &email, id, &random(), id, id, T0)
            .expect("moderator");
    }
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, T0).expect("user");
    }
    for (id, user, role) in [
        (PRIMARY, SAM, "primary"),
        (SECOND_PRIMARY, SAM, "primary"),
        (BACKUP, SAM, "backup"),
        (COSIGNER, SAM, "quorum_cosigner"),
        (VIEWER, SAM, "viewer"),
        (OTHER, ALEX, "primary"),
    ] {
        db.assign_moderator(id, user, role, T0).expect("assignment");
    }
    let (operator, sam) = (random(), random());
    db.create_user_session(&sam, SAM, T0, T0 + 30 * DAY)
        .expect("user session");
    db.in_transaction(|tx| {
        tx.insert_operator("opr_1", "robin", &random(), T0)?;
        tx.insert_operator_session(&operator, "opr_1", T0, T0 + 30 * DAY)
    })
    .expect("operator");
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    Harness {
        dir,
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        operator,
        sam,
    }
}

fn invitations(user: &str) -> String {
    format!("/api/v1/mod/users/{user}/invitations")
}

/// What an invited person sends. Every call has another password, address and key.
fn account(secret: &str) -> Value {
    json!({
        "secret": secret,
        "email": format!("{}@example.test", random()),
        "display_name": "Kim",
        "password": random(),
        "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
    })
}

impl Harness {
    fn session(&self, moderator: &str) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_moderator_session(&session, moderator, T0, T0 + 30 * DAY)
            .expect("session");
        session
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        session: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&bytes.expect("body")).unwrap_or(Value::Null);
        (status, body)
    }

    /// The ID and the secret of a new invitation by `ally` to help Sam.
    async fn invite(&self, ally: &str, role: &str) -> (String, String) {
        let session = self.session(ally);
        let body = json!({ "invited_name": NAME, "role": role });
        let (status, made) = self
            .call(Method::POST, &invitations(SAM), Some(&session), &body)
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let text = |field: &str| made[field].as_str().expect("text").to_owned();
        (text("id"), text("secret"))
    }

    async fn accept(&self, secret: &str) -> (StatusCode, Value) {
        self.call(Method::POST, ACCEPT, None, &account(secret))
            .await
    }

    /// That the link gets the answer of one that never existed, and creates nothing.
    async fn assert_ended(&self, secret: &str, case: u32) {
        let before = self.moderators();
        let unknown = self.accept(&random()).await;
        assert_eq!(unknown.0, StatusCode::UNAUTHORIZED, "case {case}");
        assert_eq!(self.accept(secret).await, unknown, "case {case}");
        assert_eq!(self.moderators(), before, "case {case}");
    }

    async fn open(&self) -> Vec<Value> {
        let session = self.session(SECOND_PRIMARY);
        let (status, listed) = self
            .call(Method::GET, &invitations(SAM), Some(&session), &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        listed["invitations"].as_array().expect("list").clone()
    }

    async fn summary(&self) -> Value {
        let path = format!("/api/v1/user/{SAM}/summary");
        let (status, summary) = self
            .call(Method::GET, &path, Some(&self.sam), &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        summary
    }

    async fn give_role(&self, caller: &str, moderator: &str, role: &str) {
        let session = self.session(caller);
        let body = json!({ "moderator_id": moderator, "user_id": SAM, "role": role });
        let path = "/api/v1/mod/assignments";
        let (status, _) = self.call(Method::POST, path, Some(&session), &body).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    async fn switch_sign_in(&self, moderator: &str, on: bool) {
        let path = format!("/api/v1/operator/moderators/{moderator}/sign-in");
        let body = json!({ "sign_in_on": on });
        let answer = self
            .call(Method::PUT, &path, Some(&self.operator), &body)
            .await;
        assert_eq!(answer.0, StatusCode::OK);
    }

    fn moderators(&self) -> u64 {
        self.state.db.count_moderators().expect("count")
    }

    /// The actor, the target and the details of the entries with this action, oldest first.
    fn entries(&self, action: &str) -> Vec<(String, Option<String>, Value)> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        let found = audit.into_iter().rev().filter(|e| e.action == action);
        found
            .map(|e| {
                let details = serde_json::from_str(&e.details_json).expect("details");
                (e.actor_id, e.target_id, details)
            })
            .collect()
    }
}

#[tokio::test]
async fn an_invited_ally_gets_an_account_with_that_role_for_that_person_only() {
    for role in ["primary", "backup", "quorum_cosigner", "viewer"] {
        let h = harness();
        let (id, secret) = h.invite(PRIMARY, role).await;
        let new = account(&secret);
        let (status, answer) = h.call(Method::POST, ACCEPT, None, &new).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(answer["has_role"], true);
        assert_eq!(answer["awaits_approval"], false);
        assert!(
            !h.state
                .db
                .is_unapproved_account(answer["moderator_id"].as_str().expect("id"))
                .expect("db")
        );
        let moderator = answer["moderator_id"].as_str().expect("id").to_owned();
        let db = &h.state.db;
        let assignment = db.get_moderator_assignment(&moderator, SAM).expect("db");
        assert_eq!(assignment.expect("assignment").role, role);
        assert!(
            db.get_moderator_assignment(&moderator, ALEX)
                .expect("db")
                .is_none()
        );
        let stored = db.get_moderator_by_id(&moderator).expect("db");
        assert_eq!(stored.expect("account").organization_id, "org_default");

        let sam = Some(SAM.to_owned());
        assert_eq!(
            h.entries("MODERATOR_INVITED"),
            [(
                PRIMARY.to_owned(),
                sam.clone(),
                json!({ "invitation_id": id, "expires_at": T0 + WEEK, "role": role })
            )]
        );
        assert_eq!(
            h.entries("MODERATOR_ASSIGNED"),
            [(
                PRIMARY.to_owned(),
                sam.clone(),
                json!({ "moderator_id": moderator, "role": role })
            )]
        );
        assert_eq!(
            h.entries("MODERATOR_INVITATION_USED"),
            [(moderator, sam, json!({ "invitation_id": id }))]
        );
        // Twice is once too often.
        h.assert_ended(&secret, 0).await;
    }
}

#[tokio::test]
async fn an_account_from_an_operator_still_helps_nobody() {
    let h = harness();
    let (status, made) = h
        .call(Method::POST, OPERATOR_LIST, Some(&h.operator), &json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, answer) = h.accept(made["secret"].as_str().expect("secret")).await;
    assert_eq!(answer["has_role"], false);
    assert_eq!(h.entries("MODERATOR_ASSIGNED"), []);
}

#[tokio::test]
async fn nobody_but_a_primary_ally_of_the_person_makes_sees_or_takes_back_one() {
    let h = harness();
    let (id, secret) = h.invite(PRIMARY, "backup").await;
    let one = format!("{}/{id}", invitations(SAM));
    let body = json!({ "invited_name": NAME, "role": "viewer" });
    let mut callers: Vec<(Option<String>, StatusCode)> = [BACKUP, COSIGNER, VIEWER, OTHER, FOREIGN]
        .map(|id| (Some(h.session(id)), StatusCode::FORBIDDEN))
        .into();
    for session in [None, Some(h.sam.clone()), Some(h.operator.clone())] {
        callers.push((session, StatusCode::UNAUTHORIZED));
    }
    for (n, (session, refusal)) in callers.iter().enumerate() {
        for (method, path) in [
            (Method::POST, invitations(SAM)),
            (Method::GET, invitations(SAM)),
            (Method::DELETE, one.clone()),
        ] {
            let (status, answer) = h.call(method, &path, session.as_deref(), &body).await;
            assert_eq!(status, *refusal, "caller {n}");
            assert!(!answer.to_string().contains(NAME), "caller {n}");
        }
    }
    assert_eq!(h.open().await.len(), 1);
    assert_eq!(h.entries("MODERATOR_INVITED").len(), 1);

    // The invitation of one person cannot be reached through another person.
    let other = h.session(OTHER);
    let through_alex = format!("{}/{id}", invitations(ALEX));
    let (status, _) = h
        .call(Method::DELETE, &through_alex, Some(&other), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, listed) = h
        .call(Method::GET, &invitations(ALEX), Some(&other), &Value::Null)
        .await;
    assert_eq!(listed, json!({ "invitations": [] }));

    // A person of whom there is no trace gets the answer of one whom the ally does not help.
    for unknown in ["usr_unknown", SAM] {
        let answer = h
            .call(Method::GET, &invitations(unknown), Some(&other), &body)
            .await;
        assert_eq!(answer.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(h.accept(&secret).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn any_primary_ally_takes_one_back_and_only_once() {
    let h = harness();
    let (id, secret) = h.invite(PRIMARY, "backup").await;
    let path = format!("{}/{id}", invitations(SAM));
    let session = h.session(SECOND_PRIMARY);
    // The console reads the answer, so it cannot be empty.
    let answer = h
        .call(Method::DELETE, &path, Some(&session), &Value::Null)
        .await;
    assert_eq!(answer, (StatusCode::OK, json!({ "id": id })));
    let again = h
        .call(Method::DELETE, &path, Some(&session), &Value::Null)
        .await;
    assert_eq!(again.0, StatusCode::NOT_FOUND);
    h.assert_ended(&secret, 0).await;
    assert_eq!(
        h.entries("MODERATOR_INVITATION_TAKEN_BACK"),
        [(
            SECOND_PRIMARY.to_owned(),
            Some(SAM.to_owned()),
            json!({ "invitation_id": id })
        )]
    );
}

#[tokio::test]
async fn one_works_for_a_week() {
    let h = harness();
    let (_, late) = h.invite(PRIMARY, "backup").await;
    let (_, in_time) = h.invite(PRIMARY, "backup").await;
    h.clock.set(T0 + WEEK);
    assert_eq!(h.accept(&in_time).await.0, StatusCode::CREATED);
    h.clock.set(T0 + WEEK + 1);
    h.assert_ended(&late, 0).await;
    assert_eq!(h.open().await, Vec::<Value>::new());
}

#[tokio::test]
async fn an_ally_who_is_no_longer_primary_leaves_no_invitation() {
    for role in ["backup", "viewer"] {
        let h = harness();
        let (id, secret) = h.invite(PRIMARY, "backup").await;
        let (_, kept) = h.invite(SECOND_PRIMARY, "backup").await;
        h.give_role(PRIMARY, PRIMARY, role).await;
        h.assert_ended(&secret, 1).await;
        assert_eq!(
            h.entries("MODERATOR_INVITATION_TAKEN_BACK"),
            [(
                PRIMARY.to_owned(),
                Some(SAM.to_owned()),
                json!({ "invitation_id": id })
            )]
        );
        // It does not come back with the role.
        h.give_role(SECOND_PRIMARY, PRIMARY, "primary").await;
        h.assert_ended(&secret, 2).await;
        assert_eq!(h.accept(&kept).await.0, StatusCode::CREATED);
    }
}

#[tokio::test]
async fn the_role_is_looked_up_when_the_link_is_used() {
    let h = harness();
    let (id, secret) = h.invite(PRIMARY, "backup").await;
    // Not through a route, which would end the invitation.
    let db = &h.state.db;
    db.assign_moderator(PRIMARY, SAM, "backup", T0)
        .expect("role");
    h.assert_ended(&secret, 0).await;
    assert_eq!(h.open().await, Vec::<Value>::new());
    let session = h.session(SECOND_PRIMARY);
    let path = format!("{}/{id}", invitations(SAM));
    let answer = h
        .call(Method::DELETE, &path, Some(&session), &Value::Null)
        .await;
    assert_eq!(answer.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_ally_whose_sign_in_is_off_leaves_no_invitation() {
    let h = harness();
    let (_, secret) = h.invite(PRIMARY, "backup").await;
    h.switch_sign_in(PRIMARY, false).await;
    h.assert_ended(&secret, 1).await;
    h.switch_sign_in(PRIMARY, true).await;
    h.assert_ended(&secret, 2).await;
}

#[tokio::test]
async fn nobody_new_comes_to_a_record_that_is_about_to_go() {
    let h = harness();
    let (_, secret) = h.invite(PRIMARY, "backup").await;
    let db = &h.state.db;
    let asked = db.in_transaction(|tx| tx.insert_record_deletion(SAM, RemovalStarter::Person, T0));
    asked.expect("asked");
    h.assert_ended(&secret, 0).await;
    let session = h.session(PRIMARY);
    let body = json!({ "invited_name": NAME, "role": "backup" });
    let (status, _) = h
        .call(Method::POST, &invitations(SAM), Some(&session), &body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.open().await, Vec::<Value>::new());
}

#[tokio::test]
async fn two_at_the_same_moment_make_one_ally() {
    let h = harness();
    let (_, secret) = h.invite(PRIMARY, "backup").await;
    let before = h.moderators();
    let attempts: Vec<_> = (0..6)
        .map(|_| {
            let request = Request::post(ACCEPT)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(account(&secret).to_string()))
                .expect("request");
            tokio::spawn(h.app.clone().oneshot(request))
        })
        .collect();
    let mut created = 0;
    for attempt in attempts {
        let response = attempt.await.expect("task").expect("response");
        match response.status() {
            StatusCode::CREATED => created += 1,
            status => assert_eq!(status, StatusCode::UNAUTHORIZED),
        }
    }
    assert_eq!((created, h.moderators()), (1, before + 1));
    assert_eq!(h.entries("MODERATOR_ASSIGNED").len(), 1);
}

#[tokio::test]
async fn an_operator_neither_sees_nor_ends_one() {
    let h = harness();
    let (id, secret) = h.invite(PRIMARY, "backup").await;
    let (status, listed) = h
        .call(Method::GET, OPERATOR_LIST, Some(&h.operator), &Value::Null)
        .await;
    assert_eq!(
        (status, listed),
        (StatusCode::OK, json!({ "invitations": [] }))
    );
    // The same answer as for one that never was.
    let mut answers = Vec::new();
    for id in [id.as_str(), "inv_unknown"] {
        let path = format!("{OPERATOR_LIST}/{id}");
        let answer = h
            .call(Method::DELETE, &path, Some(&h.operator), &Value::Null)
            .await;
        assert_eq!(answer.0, StatusCode::NOT_FOUND);
        answers.push(answer.1);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(h.accept(&secret).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn the_person_sees_who_is_invited_and_who_came() {
    let h = harness();
    let (id, secret) = h.invite(PRIMARY, "viewer").await;
    let invited = json!([{
        "id": id,
        "invited_name": NAME,
        "role": "viewer",
        "invited_by": PRIMARY,
        "created_at": T0,
        "expires_at": T0 + WEEK,
    }]);
    let summary = h.summary().await;
    assert_eq!(summary["ally_invitations"], invited);
    assert_eq!(summary["allies"].as_array().expect("allies").len(), 5);
    assert_eq!(json!(h.open().await), invited);

    h.clock.set(T0 + DAY);
    assert_eq!(h.accept(&secret).await.0, StatusCode::CREATED);
    let summary = h.summary().await;
    assert_eq!(summary["ally_invitations"], json!([]));
    let allies = summary["allies"].as_array().expect("allies");
    assert_eq!(
        allies.last(),
        Some(
            &json!({ "display_name": "Kim", "role": "viewer", "since_at": T0 + DAY, "awaits_approval": false })
        )
    );
}

#[tokio::test]
async fn an_address_that_has_an_account_is_not_said_to_have_one_and_few_can_be_tried() {
    let h = harness();
    let mut answers = Vec::new();
    // An ally can make many links, so the attempts with all of them count together.
    for _ in 0..5 {
        let (_, secret) = h.invite(PRIMARY, "backup").await;
        for _ in 0..5 {
            let mut taken = account(&secret);
            taken["email"] = json!(PRIMARY_EMAIL);
            answers.push(h.call(Method::POST, ACCEPT, None, &taken).await);
        }
    }
    let (tried, refused) = answers.split_at(20);
    for (status, answer) in tried {
        assert_eq!(*status, StatusCode::CONFLICT);
        assert!(!answer.to_string().contains("already"));
    }
    for (status, _) in refused {
        assert_eq!(*status, StatusCode::TOO_MANY_REQUESTS);
    }
    // The links of others are not affected, and those of this ally work again on the next day.
    let (_, others) = h.invite(SECOND_PRIMARY, "backup").await;
    assert_eq!(h.accept(&others).await.0, StatusCode::CREATED);
    let (_, own) = h.invite(PRIMARY, "backup").await;
    assert_eq!(h.accept(&own).await.0, StatusCode::TOO_MANY_REQUESTS);
    h.clock.set(T0 + DAY);
    assert_eq!(h.accept(&own).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn an_invitation_needs_a_name_and_a_role_that_exists() {
    let h = harness();
    let session = h.session(PRIMARY);
    for (name, role) in [
        ("", "backup"),
        (" ", "backup"),
        ("two\nlines", "backup"),
        (NAME, "operator"),
        (NAME, ""),
        (&"k".repeat(101), "backup"),
        (
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB",
            "backup",
        ),
    ] {
        let body = json!({ "invited_name": name, "role": role });
        let (status, _) = h
            .call(Method::POST, &invitations(SAM), Some(&session), &body)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.open().await, Vec::<Value>::new());
}

#[tokio::test]
async fn neither_the_name_nor_the_secret_is_in_the_log_and_the_secret_is_stored_nowhere() {
    let h = harness();
    let (_, secret) = h.invite(PRIMARY, "backup").await;
    let audit = serde_json::to_string(&h.state.db.list_audit_log(100).expect("audit"));
    let audit = audit.expect("json");
    assert!(!audit.contains(NAME), "the log has the name");
    assert!(!audit.contains(&secret), "the log has the secret");
    let conn = Connection::open(h.dir.path().join("vigil.db")).expect("open directly");
    let hash: String = conn
        .query_row("SELECT token_hash FROM moderator_invitations", [], |r| {
            r.get(0)
        })
        .expect("row");
    assert!(hash != secret, "the secret is stored");
    // The person and the role are there together, or neither is.
    assert!(
        conn.execute("UPDATE moderator_invitations SET user_id = NULL", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE moderator_invitations SET operator_id = 'opr_1'", [])
            .is_err()
    );
}

#[tokio::test]
async fn an_expired_one_is_deleted_on_schedule_with_the_name_in_it() {
    let h = harness();
    h.invite(PRIMARY, "backup").await;
    let db = &h.state.db;
    let ended = db.delete_credentials_ended_before(T0 + WEEK, T0 + 40 * DAY);
    let before = ended.expect("deleted");
    let ended = db.delete_credentials_ended_before(T0 + WEEK + 1, T0 + 40 * DAY);
    assert_eq!((before, ended.expect("deleted")), (0, 1));
}
