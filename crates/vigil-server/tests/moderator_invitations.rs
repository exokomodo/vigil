//! An operator invites a moderator. The link works once and for 7 days, only the invited person ever has the password and the
//! key, and nobody else learns anything from a link that does not work.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, ModeratorInvitation};
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::{create_operator, remove_operator};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
const ALLY: &str = "mod_ally";
const ALLY_EMAIL: &str = "ally@example.test";
const OTHER_ALLY: &str = "mod_other";
const OTHER_ORGANIZATION: &str = "org_other";
const SAM: &str = "usr_sam";
const ACCEPT: &str = "/api/v1/invitations/accept";
/// Where a moderator could once create an account for somebody else.
const REGISTER: &str = "/api/v1/mod/register";
const INVITATIONS: &str = "/api/v1/operator/invitations";

struct Harness {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    /// The session of the operator `robin`.
    operator: String,
    ally: String,
    user: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn add_operator(db: &Database, dir: &tempfile::TempDir, name: &str) -> String {
    let id = create_operator(db, name, &dir.path().join(random()), T0).expect("operator");
    let session = random();
    db.in_transaction(|tx| tx.insert_operator_session(&session, &id, T0, T0 + 30 * DAY))
        .expect("operator session");
    session
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    db.create_organization(OTHER_ORGANIZATION, "Riverside")
        .expect("organization");
    for (organization, id, email) in [
        ("org_default", ALLY, ALLY_EMAIL),
        (OTHER_ORGANIZATION, OTHER_ALLY, "other@example.test"),
    ] {
        db.create_moderator_in(organization, id, email, id, &random(), id, id, T0)
            .expect("moderator");
    }
    db.create_user(SAM, "Sam", None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assignment");
    let (ally, user) = (random(), random());
    db.create_moderator_session(&ally, ALLY, T0, T0 + 30 * DAY)
        .expect("moderator session");
    db.create_user_session(&user, SAM, T0, T0 + 30 * DAY)
        .expect("user session");
    let operator = add_operator(&db, &dir, "robin");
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
        ally,
        user,
    }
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
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn invite_as(&self, operator: &str, body: &Value) -> (String, String) {
        let (status, made) = self
            .call(Method::POST, INVITATIONS, Some(operator), body)
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(made["expires_at"], T0 + WEEK);
        let text = |field: &str| made[field].as_str().expect("text").to_owned();
        (text("id"), text("secret"))
    }

    /// The ID and the secret of a new invitation.
    async fn invite(&self) -> (String, String) {
        self.invite_as(&self.operator, &json!({})).await
    }

    async fn accept(&self, body: &Value) -> (StatusCode, Value) {
        self.call(Method::POST, ACCEPT, None, body).await
    }

    async fn open(&self) -> Vec<Value> {
        let (status, listed) = self
            .call(Method::GET, INVITATIONS, Some(&self.operator), &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        listed["invitations"].as_array().expect("list").clone()
    }

    async fn take_back(&self, id: &str) -> StatusCode {
        let path = format!("{INVITATIONS}/{id}");
        self.call(Method::DELETE, &path, Some(&self.operator), &Value::Null)
            .await
            .0
    }

    fn moderators(&self) -> u64 {
        self.state.db.count_moderators().expect("count")
    }

    fn entries(&self, action: &str) -> Vec<Value> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| serde_json::from_str(&entry.details_json).expect("details"))
            .collect()
    }

    fn database_file(&self) -> PathBuf {
        self.dir.path().join("vigil.db")
    }
}

#[tokio::test]
async fn an_invited_person_chooses_everything_themselves_and_helps_nobody_yet() {
    let h = harness();
    let (id, secret) = h.invite().await;
    let open = h.open().await;
    assert_eq!(
        open,
        [json!({ "id": id, "created_at": T0, "expires_at": T0 + WEEK })]
    );

    let new = account(&secret);
    let (status, answer) = h.accept(&new).await;
    assert_eq!(status, StatusCode::CREATED);
    // The answer has the ID, that there is no role yet and nothing to approve, and nothing else.
    assert_eq!(answer.as_object().expect("object").len(), 3);
    assert_eq!(answer["awaits_approval"], false);
    assert_eq!(answer["has_role"], false);
    let moderator_id = answer["moderator_id"].as_str().expect("id");
    let stored = h.state.db.get_moderator_by_id(moderator_id).expect("db");
    let stored = stored.expect("moderator");
    assert_eq!(new["email"], stored.email.as_str());
    assert_eq!(new["signing_pk_b64"], stored.signing_pk_b64.as_str());
    assert_eq!(stored.organization_id, "org_default");
    assert_eq!(h.open().await, Vec::<Value>::new());

    let sign_in = json!({ "email": new["email"], "password": new["password"] });
    let (status, session) = h
        .call(Method::POST, "/api/v1/mod/login", None, &sign_in)
        .await;
    assert_eq!(status, StatusCode::OK);
    let session = session["token"].as_str().expect("session");
    let users = h
        .call(
            Method::GET,
            "/api/v1/mod/users",
            Some(session),
            &Value::Null,
        )
        .await;
    assert_eq!(users, (StatusCode::OK, json!([])));

    // The log says that it was used, to the moderators of the organization only.
    let sees = |moderator: &str| {
        let shown = h.state.db.list_audit_log_for_moderator(moderator, 100);
        let shown = shown.expect("audit").into_iter().rev();
        let shown = shown.filter(|entry| entry.action.contains("INVIT"));
        shown.map(|entry| entry.action).collect::<Vec<_>>()
    };
    let both = ["MODERATOR_INVITED", "MODERATOR_INVITATION_USED"];
    assert_eq!(sees(ALLY), both);
    assert_eq!(sees(moderator_id), both);
    assert_eq!(sees(OTHER_ALLY), [""; 0]);
    assert_eq!(
        h.entries("MODERATOR_INVITATION_USED"),
        [json!({ "invitation_id": id })]
    );
}

#[tokio::test]
async fn a_link_that_does_not_work_gets_one_answer_whatever_the_reason() {
    let h = harness();
    let (_, used) = h.invite().await;
    assert_eq!(h.accept(&account(&used)).await.0, StatusCode::CREATED);
    let (id, taken_back) = h.invite().await;
    assert_eq!(h.take_back(&id).await, StatusCode::OK);
    let (_, of_removed) = {
        let other = add_operator(&h.state.db, &h.dir, "kit");
        h.invite_as(&other, &json!({})).await
    };
    remove_operator(&h.state.db, "kit", T0).expect("removed");
    let (_, expired) = h.invite().await;
    h.clock.set(T0 + WEEK + 1);
    let before = h.moderators();

    let unknown = h.accept(&account(&random())).await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    for secret in ["", &used, &taken_back, &of_removed, &expired] {
        assert_eq!(h.accept(&account(secret)).await, unknown);
        // Nothing else that is wrong is looked at, or said.
        for (field, value) in [
            ("email", json!(ALLY_EMAIL)),
            ("email", json!("nobody")),
            ("password", json!("")),
            ("signing_pk_b64", json!("")),
            ("display_name", json!("")),
        ] {
            let mut wrong = account(secret);
            wrong[field] = value;
            assert_eq!(h.accept(&wrong).await, unknown, "{field}");
        }
    }
    assert_eq!(h.moderators(), before);

    // The last second of the week still counts.
    h.clock.set(T0 + WEEK);
    assert_eq!(h.accept(&account(&expired)).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn two_at_the_same_moment_make_one_account() {
    let h = harness();
    let (_, secret) = h.invite().await;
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
    assert_eq!(h.entries("MODERATOR_INVITATION_USED").len(), 1);
}

#[tokio::test]
async fn an_account_that_cannot_be_created_leaves_the_invitation_open() {
    let h = harness();
    let (_, secret) = h.invite().await;
    let before = h.moderators();
    let mut long_name = account(&secret);
    long_name["display_name"] = json!("k".repeat(101));
    let mut short = account(&secret);
    short["password"] = json!(random()[..14]);
    let mut same = account(&secret);
    same["password"] = same["email"].clone();
    let mut no_key = account(&secret);
    no_key["signing_pk_b64"] = json!("key");
    let mut no_address = account(&secret);
    no_address["email"] = json!("kim at example.test");
    for body in [&long_name, &short, &same, &no_key, &no_address] {
        assert_eq!(h.accept(body).await.0, StatusCode::BAD_REQUEST);
    }

    // The answer is the same for an address and for a key that somebody has, and does not say that somebody does.
    let mut address = account(&secret);
    address["email"] = json!(ALLY_EMAIL.to_uppercase());
    let taken = h.accept(&address).await;
    assert_eq!(taken.0, StatusCode::CONFLICT);
    assert!(!taken.1.to_string().contains("already"));
    let (_, first) = h.invite().await;
    let kim = account(&first);
    assert_eq!(h.accept(&kim).await.0, StatusCode::CREATED);
    let mut key = account(&secret);
    key["signing_pk_b64"] = kim["signing_pk_b64"].clone();
    assert_eq!(h.accept(&key).await, taken);
    assert_eq!(h.moderators(), before + 1);

    assert_eq!(h.accept(&account(&secret)).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn attempts_are_limited_as_sign_ins_are_and_alike_for_every_link() {
    let h = harness();
    let (_, secret) = h.invite().await;
    let mut answers = Vec::new();
    for (secret, refusal) in [
        (secret.clone(), StatusCode::CONFLICT),
        (random(), StatusCode::UNAUTHORIZED),
    ] {
        let mut taken = account(&secret);
        taken["email"] = json!(ALLY_EMAIL);
        for _ in 0..10 {
            assert_eq!(h.accept(&taken).await.0, refusal);
        }
        answers.push(h.accept(&account(&secret)).await);
    }
    assert_eq!(answers[0].0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answers[0], answers[1]);
    h.clock.set(T0 + 300);
    assert_eq!(h.accept(&account(&secret)).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn a_removed_operator_leaves_no_open_invitation_and_the_others_keep_theirs() {
    let h = harness();
    let kit = add_operator(&h.state.db, &h.dir, "kit");
    let (kept, _) = h.invite().await;
    for _ in 0..2 {
        h.invite_as(&kit, &json!({})).await;
    }
    let operator = remove_operator(&h.state.db, "KIT", T0).expect("removed");
    assert_eq!(
        h.entries("OPERATOR_REMOVED"),
        [json!({ "operator_id": operator, "invitations_ended": 2 })]
    );
    let open = h.open().await;
    assert_eq!((open.len(), &open[0]["id"]), (1, &json!(kept)));
    let body = json!({});
    let refused = h.call(Method::POST, INVITATIONS, Some(&kit), &body).await;
    assert_eq!(refused.0, StatusCode::UNAUTHORIZED);

    // Signing out ends the session and not what was handed out.
    let logout = "/api/v1/operator/logout";
    h.call(Method::POST, logout, Some(&h.operator), &body).await;
    let open = h.state.db.open_moderator_invitations(T0).expect("open");
    assert_eq!(open.len(), 1);
}

#[tokio::test]
async fn an_invitation_is_taken_back_once_and_by_any_operator() {
    let h = harness();
    let kit = add_operator(&h.state.db, &h.dir, "kit");
    let (id, _) = h.invite_as(&kit, &json!({})).await;
    assert_eq!(h.take_back(&id).await, StatusCode::OK);
    assert_eq!(h.take_back(&id).await, StatusCode::NOT_FOUND);
    assert_eq!(h.take_back("inv_unknown").await, StatusCode::NOT_FOUND);
    let (expired, _) = h.invite().await;
    h.clock.set(T0 + WEEK + 1);
    assert_eq!(h.take_back(&expired).await, StatusCode::NOT_FOUND);
    assert_eq!(
        h.entries("MODERATOR_INVITATION_TAKEN_BACK"),
        [json!({ "invitation_id": id })]
    );
}

#[tokio::test]
async fn only_an_operator_invites_and_no_session_replaces_the_link() {
    let h = harness();
    let (id, _) = h.invite().await;
    let before = (h.moderators(), h.open().await);
    let path = format!("{INVITATIONS}/{id}");
    for session in [None, Some(h.ally.as_str()), Some(h.user.as_str())] {
        for (method, path) in [
            (Method::POST, INVITATIONS),
            (Method::GET, INVITATIONS),
            (Method::DELETE, path.as_str()),
        ] {
            let refused = h.call(method, path, session, &json!({})).await;
            assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
        }
    }
    // The secret counts, and not who is signed in. A session in its place opens nothing either.
    for session in [&h.operator, &h.ally, &h.user] {
        let body = account(&random());
        let refused = h.call(Method::POST, ACCEPT, Some(session), &body).await;
        assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
        assert_eq!(h.accept(&account(session)).await, refused);
    }
    assert_eq!((h.moderators(), h.open().await), before);
}

#[tokio::test]
async fn nobody_creates_the_account_of_another_the_old_way() {
    let h = harness();
    let (_, secret) = h.invite().await;
    let before = h.moderators();
    let body = account(&secret);
    for session in [None, Some(&h.ally), Some(&h.operator), Some(&h.user)] {
        let session = session.map(String::as_str);
        let refused = h.call(Method::POST, REGISTER, session, &body).await;
        assert_eq!(refused.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(h.moderators(), before);
}

#[tokio::test]
async fn an_operator_cannot_give_the_new_moderator_anybody() {
    let h = harness();
    let (_, secret) = h.invite().await;
    let (_, answer) = h.accept(&account(&secret)).await;
    let body = json!({ "moderator_id": answer["moderator_id"], "user_id": SAM, "role": "viewer" });
    let path = "/api/v1/mod/assignments";
    let refused = h.call(Method::POST, path, Some(&h.operator), &body).await;
    assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
    // Nor does the invitation take the name of a person.
    let named = json!({ "user_id": SAM });
    let refused = h
        .call(Method::POST, INVITATIONS, Some(&h.operator), &named)
        .await;
    assert_eq!(refused.0, StatusCode::UNPROCESSABLE_ENTITY);
    let stored = h.state.db.list_audit_log(100).expect("audit");
    assert!(
        !stored
            .iter()
            .any(|entry| entry.action == "MODERATOR_ASSIGNED")
    );
}

#[tokio::test]
async fn an_invitation_to_another_organization_leads_there_and_the_list_does_not_say_so() {
    let h = harness();
    let there = json!({ "organization_id": OTHER_ORGANIZATION });
    let (id, secret) = h.invite_as(&h.operator, &there).await;
    assert_eq!(
        h.open().await,
        [json!({ "id": id, "created_at": T0, "expires_at": T0 + WEEK })]
    );
    let (_, answer) = h.accept(&account(&secret)).await;
    let new = answer["moderator_id"].as_str().expect("id");
    let stored = h.state.db.get_moderator_by_id(new).expect("db");
    assert_eq!(
        stored.expect("moderator").organization_id,
        OTHER_ORGANIZATION
    );

    let unknown = json!({ "organization_id": "org_unknown" });
    let refused = h
        .call(Method::POST, INVITATIONS, Some(&h.operator), &unknown)
        .await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    assert_eq!(h.open().await, Vec::<Value>::new());
}

#[tokio::test]
async fn an_operator_invites_the_first_moderator_of_a_server_that_has_none() {
    let h = harness();
    Connection::open(h.database_file())
        .expect("open directly")
        .execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM moderators;")
        .expect("no moderators");
    // Nobody but the operator can, although there is no moderator who could say no.
    for session in [None, Some(h.ally.as_str()), Some(&h.user)] {
        let refused = h.call(Method::POST, INVITATIONS, session, &json!({})).await;
        assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
    }
    let (_, secret) = h.invite().await;
    assert_eq!(h.accept(&account(&secret)).await.0, StatusCode::CREATED);
    assert_eq!(h.moderators(), 1);
}

#[tokio::test]
async fn the_secret_is_stored_as_a_hash_and_is_in_no_log() {
    let h = harness();
    let (_, open) = h.invite().await;
    let (_, used) = h.invite().await;
    let new = account(&used);
    assert_eq!(h.accept(&new).await.0, StatusCode::CREATED);
    let audit = serde_json::to_string(&h.state.db.list_audit_log(100).expect("audit"));
    let audit = audit.expect("json");
    let conn = Connection::open(h.database_file()).expect("open directly");
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .expect("tables")
        .query_map([], |r| r.get(0))
        .expect("tables")
        .collect::<Result<_, _>>()
        .expect("tables");
    let password = new["password"].as_str().expect("password");
    for secret in [open.as_str(), used.as_str(), password] {
        assert!(!audit.contains(secret), "the audit log has a secret");
        for table in &tables {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .expect("rows");
            let columns = stmt.column_count();
            let mut rows = stmt.query([]).expect("rows");
            while let Some(row) = rows.next().expect("row") {
                for column in 0..columns {
                    let value: rusqlite::types::Value = row.get(column).expect("value");
                    if let rusqlite::types::Value::Text(text) = value {
                        assert!(!text.contains(secret), "{table} has a secret");
                    }
                }
            }
        }
    }
}

#[test]
fn an_expired_invitation_is_deleted_with_the_other_credentials() {
    let h = harness();
    let operator = h.state.db.get_operator("robin").expect("db");
    let operator = operator.expect("operator").id;
    let store = |id: &str, expires_at: u64| {
        let invitation = ModeratorInvitation {
            id: id.to_owned(),
            organization_id: "org_default".to_owned(),
            created_at: T0,
            expires_at,
        };
        let secret = random();
        h.state
            .db
            .in_transaction(|tx| tx.insert_moderator_invitation(&invitation, &secret, &operator))
            .expect("invitation");
    };
    store("inv_old", T0 + 1);
    store("inv_new", T0 + 2);
    let ended = h
        .state
        .db
        .delete_credentials_ended_before(T0 + 2, T0 + 40 * DAY);
    assert_eq!(ended.expect("deleted"), 1);
    let left = h.state.db.open_moderator_invitations(T0).expect("left");
    assert_eq!((left.len(), left[0].id.as_str()), (1, "inv_new"));
}
