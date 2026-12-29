//! A person invites somebody to help them. Whoever comes can watch, and nothing else until a primary ally of the person
//! approves them, because the person could have made the account themselves.

#[path = "support/channel_destination.rs"]
mod channel_destination;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use channel_destination::Destination;
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, OfflineSecret, RemovalStarter, ServerKeypair,
    sign_device_request,
};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, MAX_UNAPPROVED, NewDevice};
use vigil_server::destination::DestinationPolicy;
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
/// A device of Sam that only Apple's MDM manages, so the server says whose keys release it.
const PHONE: &str = "dev_phone";
const ACCEPT: &str = "/api/v1/invitations/accept";
const ASSIGN: &str = "/api/v1/mod/assignments";
const OWN: &str = "/api/v1/user/usr_sam/invitations";
const FOR_ALLIES: &str = "/api/v1/mod/users/usr_sam/invitations";
const NAME: &str = "Aunt Kim";

struct Harness {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    to: Destination,
    /// Where the alerts go.
    alerts_to: String,
    device: DeviceKeypair,
    operator: String,
    sam: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn add_moderators(db: &Database, alerts_to: &str) {
    db.create_organization("org_other", "Riverside")
        .expect("organization");
    for (id, organization) in [
        (PRIMARY, "org_default"),
        (SECOND_PRIMARY, "org_default"),
        (BACKUP, "org_default"),
        (COSIGNER, "org_default"),
        (VIEWER, "org_default"),
        (OTHER, "org_default"),
        (FOREIGN, "org_other"),
    ] {
        let key = ModeratorKeypair::generate();
        let public = key.public_key().to_base64url();
        let email = format!("{id}@example.test");
        db.create_moderator_in(
            organization,
            id,
            &email,
            id,
            &random(),
            &public,
            key.key_id(),
            T0,
        )
        .expect("moderator");
        add_channel(db, id, alerts_to);
    }
}

/// One that takes the most serious alerts only.
fn add_channel(db: &Database, moderator: &str, url: &str) {
    db.create_alert_channel(&AlertChannelRecord {
        id: moderator.to_owned(),
        moderator_id: moderator.to_owned(),
        kind: "ntfy".to_owned(),
        config_json: Some(json!({ "base_url": url, "topic": moderator }).to_string()),
        min_severity: "CRITICAL_DEADMAN".to_owned(),
        enabled: true,
    })
    .expect("channel");
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    let to = Destination::default();
    let url = to.start().await;
    add_moderators(&db, &url);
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
    let device = DeviceKeypair::generate();
    db.create_device(&NewDevice {
        id: PHONE,
        user_id: SAM,
        name: PHONE,
        platform: "ios",
        device_pk_b64: &device.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 1_000 * DAY,
        enrolled_at: T0,
    })
    .expect("device");
    let (operator, sam) = (random(), random());
    db.create_user_session(&sam, SAM, T0, T0 + 30 * DAY)
        .expect("user session");
    db.in_transaction(|tx| {
        tx.insert_operator("opr_1", "robin", &random(), T0)?;
        tx.insert_operator_session(&operator, "opr_1", T0, T0 + 30 * DAY)
    })
    .expect("operator");
    let clock = Arc::new(ManualServerClock::new(T0));
    let allowed = vec![url.parse().expect("destination")];
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
    ));
    Harness {
        dir,
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        to,
        alerts_to: url,
        device,
        operator,
        sam,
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

type Answer = (StatusCode, Value);

impl Harness {
    fn session(&self, moderator: &str) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_moderator_session(&session, moderator, T0, T0 + 30 * DAY)
            .expect("session");
        session
    }

    async fn call(&self, method: Method, path: &str, session: &str, body: &Value) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if !session.is_empty() {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        self.send(request).await
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&bytes.expect("body")).unwrap_or(Value::Null);
        (status, body)
    }

    async fn ask(&self) -> Answer {
        let body = json!({ "invited_name": NAME });
        self.call(Method::POST, OWN, &self.sam, &body).await
    }

    /// The ID and the secret of a new invitation by Sam.
    async fn invite(&self) -> (String, String) {
        let (status, made) = self.ask().await;
        assert_eq!(status, StatusCode::CREATED);
        let text = |field: &str| made[field].as_str().expect("text").to_owned();
        (text("id"), text("secret"))
    }

    async fn accept(&self, secret: &str) -> Answer {
        self.call(Method::POST, ACCEPT, "", &account(secret)).await
    }

    /// The ID of an ally whom Sam invited and who came.
    async fn newcomer(&self) -> String {
        let (_, secret) = self.invite().await;
        let (status, answer) = self.accept(&secret).await;
        assert_eq!(status, StatusCode::CREATED);
        answer["moderator_id"].as_str().expect("id").to_owned()
    }

    async fn give_role(&self, session: &str, moderator: &str, role: &str) -> StatusCode {
        let body = json!({ "moderator_id": moderator, "user_id": SAM, "role": role });
        self.call(Method::POST, ASSIGN, session, &body).await.0
    }

    /// That the link gets the answer of one that never existed, and creates nothing.
    async fn assert_ended(&self, secret: &str, case: &str) {
        let count = || self.state.db.count_moderators().expect("count");
        let before = count();
        let unknown = self.accept(&random()).await;
        assert_eq!(unknown.0, StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(self.accept(secret).await, unknown, "{case}");
        assert_eq!(count(), before, "{case}");
    }

    async fn open(&self) -> Value {
        let session = self.session(SECOND_PRIMARY);
        let listed = self.call(Method::GET, FOR_ALLIES, &session, &Value::Null);
        let (status, mut listed) = listed.await;
        assert_eq!(status, StatusCode::OK);
        listed["invitations"].take()
    }

    fn sql(&self, sql: &str) -> rusqlite::Result<usize> {
        let conn = Connection::open(self.dir.path().join("vigil.db")).expect("open directly");
        conn.pragma_update(None, "foreign_keys", true)
            .expect("foreign keys");
        conn.execute(sql, [])
    }

    fn role(&self, moderator: &str) -> Option<String> {
        let assignment = self.state.db.get_moderator_assignment(moderator, SAM);
        assignment.expect("db").map(|a| a.role)
    }

    fn waits(&self) -> Vec<String> {
        self.state.db.unapproved_allies_of(SAM).expect("db")
    }

    /// The type and ID of the actor, the target and the details of the entries with this action, oldest first.
    fn entries(&self, action: &str) -> Vec<Value> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        let found = audit.into_iter().rev().filter(|e| e.action == action);
        found
            .map(|e| {
                let details: Value = serde_json::from_str(&e.details_json).expect("details");
                json!([e.actor_type, e.actor_id, e.target_id, details])
            })
            .collect()
    }

    /// Sends what waits. Returns who got something, and the texts.
    async fn alerts(&self) -> Vec<(String, String)> {
        send_again(&self.state).expect("send");
        self.state.dispatcher.idle().await;
        self.to.texts()
    }
}

#[tokio::test]
async fn whoever_the_person_invites_watches_until_a_primary_ally_approves_them() {
    let h = harness().await;
    let (id, secret) = h.invite().await;
    let (status, answer) = h.accept(&secret).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        (&answer["has_role"], &answer["awaits_approval"]),
        (&json!(true), &json!(true))
    );
    let kim = answer["moderator_id"].as_str().expect("id").to_owned();
    assert_eq!(h.role(&kim).as_deref(), Some("viewer"));
    assert_eq!(h.waits(), [kim.as_str()]);
    h.assert_ended(&secret, "used").await;

    let primary = h.session(PRIMARY);
    let approved = h.give_role(&primary, &kim, "quorum_cosigner").await;
    assert_eq!(approved, StatusCode::CREATED);
    assert_eq!(h.role(&kim).as_deref(), Some("quorum_cosigner"));
    assert_eq!(h.waits(), Vec::<String>::new());

    let terms = json!({ "invitation_id": id, "expires_at": T0 + WEEK, "role": "viewer" });
    assert_eq!(
        h.entries("MODERATOR_INVITED"),
        [json!(["user", SAM, SAM, terms])]
    );
    assert_eq!(
        h.entries("MODERATOR_INVITATION_USED"),
        [json!(["moderator", kim, SAM, { "invitation_id": id }])]
    );
    assert_eq!(
        h.entries("MODERATOR_APPROVED"),
        [json!(["moderator", PRIMARY, SAM, { "moderator_id": kim }])]
    );
    assert_eq!(
        h.entries("MODERATOR_ASSIGNED"),
        [
            json!(["user", SAM, SAM, { "moderator_id": kim, "role": "viewer" }]),
            json!(["moderator", PRIMARY, SAM, { "moderator_id": kim, "role": "quorum_cosigner" }]),
        ]
    );
    // One approval is enough, and it is not logged for every later change.
    let changed = h.give_role(&primary, &kim, "backup").await;
    assert_eq!(changed, StatusCode::CREATED);
    assert_eq!(h.entries("MODERATOR_APPROVED").len(), 1);
}

#[tokio::test]
async fn an_ally_can_let_somebody_go_on_watching() {
    let h = harness().await;
    let kim = h.newcomer().await;
    let approved = h.give_role(&h.session(PRIMARY), &kim, "viewer").await;
    assert_eq!(approved, StatusCode::CREATED);
    assert_eq!(h.waits(), Vec::<String>::new());
    assert_eq!(h.entries("MODERATOR_APPROVED").len(), 1);
}

#[tokio::test]
async fn nobody_but_a_primary_ally_of_the_person_approves() {
    let h = harness().await;
    let kim = h.newcomer().await;
    let mut callers = vec![
        (String::new(), StatusCode::UNAUTHORIZED),
        (h.sam.clone(), StatusCode::UNAUTHORIZED),
        (h.operator.clone(), StatusCode::UNAUTHORIZED),
    ];
    for ally in [&kim, VIEWER, BACKUP, COSIGNER, OTHER, FOREIGN] {
        callers.push((h.session(ally), StatusCode::FORBIDDEN));
    }
    for (n, (session, refusal)) in callers.iter().enumerate() {
        for role in ["viewer", "quorum_cosigner", "backup", "primary"] {
            let status = h.give_role(session, &kim, role).await;
            assert_eq!(status, *refusal, "caller {n}");
        }
    }
    assert_eq!(h.role(&kim).as_deref(), Some("viewer"));
    assert_eq!(h.waits(), [kim.as_str()]);
    assert_eq!(h.entries("MODERATOR_APPROVED"), Vec::<Value>::new());
    // Nor does time.
    h.clock.set(T0 + 29 * DAY);
    let own = h.give_role(&h.session(&kim), &kim, "backup").await;
    assert_eq!(own, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_account_that_waits_can_read_and_do_nothing_else() {
    let h = harness().await;
    let kim = h.newcomer().await;
    let session = h.session(&kim);
    let get = |path: &'static str| h.call(Method::GET, path, &session, &Value::Null);
    let (status, people) = get("/api/v1/mod/users").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(people[0]["awaits_approval"], true);
    assert_eq!(get(FOR_ALLIES).await.0, StatusCode::FORBIDDEN);

    let refused = |method, path: String, body: Value| {
        let (h, session) = (&h, &session);
        async move {
            let (status, _) = h.call(method, &path, session, &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    };
    let users = "/api/v1/mod/users";
    let person = json!({ "display_name": "New" });
    refused(Method::POST, users.to_owned(), person.clone()).await;
    let organization = "/api/v1/mod/organization".to_owned();
    refused(Method::PATCH, organization.clone(), person.clone()).await;
    let token = "/api/v1/mod/enrollment-tokens".to_owned();
    refused(Method::POST, token, json!({ "user_id": SAM })).await;
    refused(Method::POST, format!("{users}/{SAM}/login-code"), json!({})).await;
    let invited = json!({ "invited_name": NAME, "role": "viewer" });
    refused(Method::POST, FOR_ALLIES.to_owned(), invited).await;

    // Deleting the record of the person does not make it an account like others.
    h.sql(&format!(
        "UPDATE devices SET deadman_state = 'unenrolled', unenrolled_at = {T0}"
    ))
    .expect("release");
    let db = &h.state.db;
    let deletion = db
        .in_transaction(|tx| tx.insert_record_deletion(SAM, RemovalStarter::Person, T0 + 1))
        .expect("asked");
    db.settle_record_deletion(&deletion.id, &h.state.server_keypair, deletion.due_at)
        .expect("settle");
    assert!(db.get_user(SAM).expect("db").is_none());
    assert_eq!(h.waits(), Vec::<String>::new());
    assert!(db.is_unapproved_account(&kim).expect("db"));
    refused(Method::POST, users.to_owned(), person.clone()).await;
    refused(Method::PATCH, organization, person).await;
    // Whoever has another person to help decides about it again.
    let body = json!({ "moderator_id": kim, "user_id": ALEX, "role": "backup" });
    let given = h.call(Method::POST, ASSIGN, &h.session(OTHER), &body).await;
    assert_eq!(given.0, StatusCode::CREATED);
    assert!(!h.state.db.is_unapproved_account(&kim).expect("db"));
}

#[tokio::test]
async fn the_key_of_one_who_waits_releases_nothing() {
    let h = harness().await;
    h.sql(&format!(
        "INSERT INTO mdm_enrollments (udid, device_id, topic, enrolled_at, last_checkin_at)
         VALUES ('UDID-1', '{PHONE}', 'topic', {T0}, {T0})"
    ))
    .expect("enrollment");
    let kim = h.newcomer().await;
    let db = &h.state.db;
    let key = db.get_moderator_by_id(&kim).expect("db").expect("account");
    let holds = || {
        let holders = db.key_holders(PHONE).expect("db").expect("holders");
        holders
            .keys()
            .iter()
            .any(|holder| holder.key_id() == key.signing_key_id)
    };
    assert!(!holds());
    let session = h.session(PRIMARY);
    let path = format!("/api/v1/mod/users/{SAM}/key-checks");
    let (status, shown) = h.call(Method::GET, &path, &session, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!shown.to_string().contains(&key.signing_key_id));

    // The database refuses it too, whichever way somebody tries.
    let acting =
        format!("UPDATE moderator_assignments SET role = 'backup' WHERE moderator_id = '{kim}'");
    assert!(h.sql(&acting).is_err());
    assert!(db.assign_moderator(&kim, SAM, "primary", T0).is_err());
    let approved = h.give_role(&session, &kim, "backup").await;
    assert_eq!(approved, StatusCode::CREATED);
    assert!(holds());
}

#[tokio::test]
async fn only_the_person_makes_and_takes_back_one_of_their_own() {
    let h = harness().await;
    let (id, _) = h.invite().await;
    let one = format!("{OWN}/{id}");
    let body = json!({ "invited_name": NAME });
    let alex = random();
    h.state
        .db
        .create_user_session(&alex, ALEX, T0, T0 + DAY)
        .expect("session");
    let mut callers = vec![
        (String::new(), StatusCode::UNAUTHORIZED),
        (h.operator.clone(), StatusCode::UNAUTHORIZED),
        (alex.clone(), StatusCode::FORBIDDEN),
    ];
    for ally in [PRIMARY, BACKUP, VIEWER, OTHER, FOREIGN] {
        callers.push((h.session(ally), StatusCode::UNAUTHORIZED));
    }
    for (n, (session, refusal)) in callers.iter().enumerate() {
        for (method, path) in [(Method::POST, OWN), (Method::DELETE, one.as_str())] {
            let (status, _) = h.call(method, path, session, &body).await;
            assert_eq!(status, *refusal, "caller {n}");
        }
    }
    let through_alex = format!("/api/v1/user/{ALEX}/invitations/{id}");
    let answer = h
        .call(Method::DELETE, &through_alex, &alex, &Value::Null)
        .await;
    assert_eq!(answer.0, StatusCode::NOT_FOUND);

    // A device of the person proves only which device it is.
    for (method, path) in [("POST", OWN), ("DELETE", one.as_str())] {
        let bytes = body.to_string().into_bytes();
        let signature = sign_device_request(&h.device, method, path, T0, &bytes);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", PHONE)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(bytes))
            .expect("request");
        assert_eq!(h.send(request).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.open().await.as_array().expect("list").len(), 1);
}

#[tokio::test]
async fn the_person_cannot_choose_a_role() {
    let h = harness().await;
    for body in [
        json!({ "invited_name": NAME, "role": "primary" }),
        json!({ "invited_name": NAME, "role": "viewer" }),
        json!({ "invited_name": NAME, "awaits_approval": false }),
        json!({}),
    ] {
        let (status, _) = h.call(Method::POST, OWN, &h.sam, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    for name in [
        "",
        " ",
        "two\nlines",
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB",
    ] {
        let body = json!({ "invited_name": name });
        let (status, _) = h.call(Method::POST, OWN, &h.sam, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.open().await, json!([]));
    h.invite().await;
    assert!(
        h.sql("UPDATE moderator_invitations SET role = 'primary'")
            .is_err()
    );
}

#[tokio::test]
async fn the_person_and_their_primary_allies_see_it_and_take_it_back() {
    let h = harness().await;
    let (id, by_person) = h.invite().await;
    assert_eq!(
        h.open().await,
        json!([{
            "id": id,
            "invited_name": NAME,
            "role": "viewer",
            "invited_by": null,
            "created_at": T0,
            "expires_at": T0 + WEEK,
        }])
    );
    let path = format!("{OWN}/{id}");
    let taken = h.call(Method::DELETE, &path, &h.sam, &Value::Null).await;
    assert_eq!(taken, (StatusCode::OK, json!({ "id": id })));
    let again = h.call(Method::DELETE, &path, &h.sam, &Value::Null).await;
    assert_eq!(again.0, StatusCode::NOT_FOUND);
    h.assert_ended(&by_person, "by the person").await;

    let (second, by_ally) = h.invite().await;
    let path = format!("{FOR_ALLIES}/{second}");
    let ally = h.session(SECOND_PRIMARY);
    let taken = h.call(Method::DELETE, &path, &ally, &Value::Null).await;
    assert_eq!(taken.0, StatusCode::OK);
    h.assert_ended(&by_ally, "by an ally").await;
    assert_eq!(
        h.entries("MODERATOR_INVITATION_TAKEN_BACK"),
        [
            json!(["user", SAM, SAM, { "invitation_id": id }]),
            json!(["moderator", SECOND_PRIMARY, SAM, { "invitation_id": second }]),
        ]
    );

    // What an ally made is not for the person to end.
    let body = json!({ "invited_name": NAME, "role": "backup" });
    let (_, made) = h.call(Method::POST, FOR_ALLIES, &ally, &body).await;
    let path = format!("{OWN}/{}", made["id"].as_str().expect("id"));
    let refused = h.call(Method::DELETE, &path, &h.sam, &Value::Null).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    let secret = made["secret"].as_str().expect("secret");
    assert_eq!(h.accept(secret).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn it_ends_with_the_session_in_which_it_was_made() {
    let other_session = random();
    for path in ["logout", "logout-all"] {
        let h = harness().await;
        let (_, secret) = h.invite().await;
        let path = format!("/api/v1/user/{path}");
        let (status, _) = h.call(Method::POST, &path, &h.sam, &json!({})).await;
        assert!(status.is_success());
        h.assert_ended(&secret, &path).await;
        assert_eq!(h.open().await, json!([]));
    }

    // Signing out elsewhere does not end it.
    let h = harness().await;
    let db = &h.state.db;
    db.create_user_session(&other_session, SAM, T0, T0 + 2 * DAY)
        .expect("session");
    let (_, kept) = h.invite().await;
    let (status, _) = h
        .call(
            Method::POST,
            "/api/v1/user/logout",
            &other_session,
            &json!({}),
        )
        .await;
    assert!(status.is_success());
    assert_eq!(h.accept(&kept).await.0, StatusCode::CREATED);

    // A session that has run out.
    let h = harness().await;
    h.sql(&format!(
        "UPDATE user_sessions SET expires_at = {}",
        T0 + 2 * DAY
    ))
    .expect("expiry");
    let (_, secret) = h.invite().await;
    h.clock.set(T0 + 2 * DAY + 1);
    h.assert_ended(&secret, "session over").await;
    h.sql("DELETE FROM user_sessions").expect("clean up");
    h.assert_ended(&secret, "session deleted").await;
}

#[tokio::test]
async fn it_ends_when_the_ally_whose_code_opened_the_session_stops_acting() {
    let h = harness().await;
    let primary = h.session(PRIMARY);
    let path = format!("/api/v1/mod/users/{SAM}/login-code");
    let (status, made) = h
        .call(Method::POST, &path, &h.session(BACKUP), &json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, signed_in) = h
        .call(
            Method::POST,
            "/api/v1/user/login",
            "",
            &json!({ "login_code": made["login_code"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let session = signed_in["token"].as_str().expect("token");
    let body = json!({ "invited_name": NAME });
    let (status, made) = h.call(Method::POST, OWN, session, &body).await;
    assert_eq!(status, StatusCode::CREATED);
    let demoted = h.give_role(&primary, BACKUP, "viewer").await;
    assert_eq!(demoted, StatusCode::CREATED);
    h.assert_ended(made["secret"].as_str().expect("secret"), "ally demoted")
        .await;
}

#[tokio::test]
async fn it_works_for_a_week_and_never_for_a_record_that_is_about_to_go() {
    let h = harness().await;
    let (_, late) = h.invite().await;
    let (_, in_time) = h.invite().await;
    h.clock.set(T0 + WEEK);
    assert_eq!(h.accept(&in_time).await.0, StatusCode::CREATED);
    h.clock.set(T0 + WEEK + 1);
    h.assert_ended(&late, "late").await;

    let h = harness().await;
    let (_, secret) = h.invite().await;
    let db = &h.state.db;
    db.in_transaction(|tx| tx.insert_record_deletion(SAM, RemovalStarter::Person, T0 + 1))
        .expect("asked");
    h.assert_ended(&secret, "deletion").await;
    assert_eq!(h.ask().await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn it_needs_a_primary_ally_who_can_sign_in() {
    let h = harness().await;
    let (_, secret) = h.invite().await;
    let switch = |ally: &'static str, on: bool| {
        let h = &h;
        async move {
            let path = format!("/api/v1/operator/moderators/{ally}/sign-in");
            let body = json!({ "sign_in_on": on });
            let answer = h.call(Method::PUT, &path, &h.operator, &body).await;
            assert_eq!(answer.0, StatusCode::OK);
        }
    };
    switch(PRIMARY, false).await;
    assert_eq!(h.open().await.as_array().expect("list").len(), 1);
    switch(SECOND_PRIMARY, false).await;
    h.assert_ended(&secret, "nobody to approve").await;
    assert_eq!(h.ask().await.0, StatusCode::CONFLICT);
    switch(PRIMARY, true).await;
    assert_eq!(h.accept(&secret).await.0, StatusCode::CREATED);

    // The first ally of a person comes from somebody who has the machine, not from the person.
    let session = random();
    let db = &h.state.db;
    db.create_user("usr_new", "New", None, T0).expect("user");
    db.create_user_session(&session, "usr_new", T0, T0 + DAY)
        .expect("session");
    let path = "/api/v1/user/usr_new/invitations";
    let body = json!({ "invited_name": NAME });
    for role in [
        None,
        Some("viewer"),
        Some("backup"),
        Some("quorum_cosigner"),
    ] {
        if let Some(role) = role {
            db.assign_moderator(OTHER, "usr_new", role, T0)
                .expect("assignment");
        }
        let (status, _) = h.call(Method::POST, path, &session, &body).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
}

#[tokio::test]
async fn two_at_the_same_moment_make_one_ally() {
    let h = harness().await;
    let (_, secret) = h.invite().await;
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
    assert_eq!((created, h.waits().len()), (1, 1));
}

#[tokio::test]
async fn few_can_be_open_or_wait_and_few_can_be_made_in_a_day() {
    let h = harness().await;
    let kim = h.newcomer().await;
    let (id, _) = h.invite().await;
    h.invite().await;
    assert_eq!(MAX_UNAPPROVED, 3);
    assert_eq!(h.ask().await.0, StatusCode::CONFLICT);
    // Each of the two ways makes room for one more.
    let path = format!("{OWN}/{id}");
    let taken = h.call(Method::DELETE, &path, &h.sam, &Value::Null).await;
    assert_eq!(taken.0, StatusCode::OK);
    h.invite().await;
    assert_eq!(h.ask().await.0, StatusCode::CONFLICT);
    h.give_role(&h.session(PRIMARY), &kim, "viewer").await;
    h.invite().await;

    for _ in 0..3 {
        assert_eq!(h.ask().await.0, StatusCode::CONFLICT);
    }
    // Those that were refused count as well, so this is the eleventh.
    h.ask().await;
    assert_eq!(h.ask().await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_attempts_with_all_links_of_a_person_count_together() {
    let h = harness().await;
    let mut answers = Vec::new();
    for _ in 0..3 {
        let (_, secret) = h.invite().await;
        for _ in 0..8 {
            let mut taken = account(&secret);
            taken["email"] = json!("mod_primary@example.test");
            answers.push(h.call(Method::POST, ACCEPT, "", &taken).await.0);
        }
    }
    let (tried, refused) = answers.split_at(20);
    assert!(tried.iter().all(|s| *s == StatusCode::CONFLICT));
    assert!(refused.iter().all(|s| *s == StatusCode::TOO_MANY_REQUESTS));
}

#[tokio::test]
async fn the_other_allies_hear_of_it_and_see_who_waits() {
    let h = harness().await;
    // One ally's channel does not take the first message.
    h.to.refuse(PRIMARY, 1);
    let kim = h.newcomer().await;
    let mut got = h.alerts().await;
    h.clock.set(T0 + 3_600);
    got.extend(h.alerts().await);
    got.sort();
    let told: Vec<&str> = got.iter().map(|(channel, _)| channel.as_str()).collect();
    assert_eq!(told, [BACKUP, COSIGNER, PRIMARY, SECOND_PRIMARY, VIEWER]);
    for (_, text) in &got {
        assert!(text.contains("until a primary ally approves them"));
        assert!(
            !text.contains(NAME) && !text.contains(&kim),
            "it has a name"
        );
    }

    let session = h.session(PRIMARY);
    let path = format!("/api/v1/mod/users/{SAM}/moderators");
    let (_, allies) = h.call(Method::GET, &path, &session, &Value::Null).await;
    let waiting: Vec<&Value> = allies
        .as_array()
        .expect("allies")
        .iter()
        .filter(|ally| ally["awaits_approval"] == true)
        .collect();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["moderator_id"], kim);
    let (_, people) = h
        .call(Method::GET, "/api/v1/mod/users", &session, &Value::Null)
        .await;
    assert_eq!(people[0]["others_await_approval"], 1);
    assert_eq!(people[0]["awaits_approval"], false);
    let path = format!("/api/v1/user/{SAM}/summary");
    let (_, summary) = h.call(Method::GET, &path, &h.sam, &Value::Null).await;
    let allies = summary["allies"].as_array().expect("allies");
    let mut waiting = allies.iter().filter(|a| a["awaits_approval"] == true);
    let last = waiting.next().expect("the new one");
    assert!(waiting.next().is_none());
    assert_eq!(
        (&last["display_name"], &last["awaits_approval"]),
        (&json!("Kim"), &json!(true))
    );

    // A second one is news for everybody except the first, who may be the same person.
    add_channel(&h.state.db, &kim, &h.alerts_to);
    h.newcomer().await;
    let told: Vec<String> = h.alerts().await.into_iter().map(|(to, _)| to).collect();
    assert_eq!(told, [BACKUP, COSIGNER, PRIMARY, SECOND_PRIMARY, VIEWER]);
}

#[tokio::test]
async fn neither_the_name_nor_a_secret_is_in_the_log_or_for_an_operator() {
    let h = harness().await;
    let (id, secret) = h.invite().await;
    let audit = h.state.db.list_audit_log(100).expect("audit");
    let audit = serde_json::to_string(&audit).expect("json");
    for (what, private) in [("name", NAME), ("secret", &secret), ("session", &h.sam)] {
        assert!(!audit.contains(private), "the log has the {what}");
    }
    let list = "/api/v1/operator/invitations";
    let listed = h.call(Method::GET, list, &h.operator, &Value::Null).await;
    assert_eq!(listed, (StatusCode::OK, json!({ "invitations": [] })));
    let path = format!("{list}/{id}");
    let ended = h.call(Method::DELETE, &path, &h.operator, &Value::Null);
    assert_eq!(ended.await.0, StatusCode::NOT_FOUND);
    assert_eq!(h.accept(&secret).await.0, StatusCode::CREATED);
}
