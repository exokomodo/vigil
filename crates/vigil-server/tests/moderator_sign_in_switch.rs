//! Whoever runs the server turns the sign-in of a moderator off and on. Nothing else changes, everybody concerned is told in
//! the same step, and the operator learns nothing about the people whom the moderator helps.

#[path = "support/channel_destination.rs"]
mod channel_destination;
#[path = "support/mail_server.rs"]
mod mail_server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use channel_destination::Destination;
use mail_server::mail_server;
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, OfflineSecret, RecoveryChallenge, ServerKeypair};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, DbError, NewDevice};
use vigil_server::destination::DestinationPolicy;
use vigil_server::email_alerts::MailAccount;
use vigil_server::moderator_password::{
    RECOVERY_CODE_WAIT_SECS, announce_sign_in_changes, create_recovery_code,
};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_753_600;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const DEVICE: &str = "dev_sam";
/// The primary ally of Sam, whose sign-in is turned off.
const ALLY: &str = "mod_ally";
/// Another ally of Sam.
const COLLEAGUE: &str = "mod_colleague";
/// An ally of Alex and not of Sam.
const STRANGER: &str = "mod_stranger";
const OPERATOR: &str = "opr_1";
const ACCOUNTS: &str = "operator/moderators";
const OWN_OFF: &str = "turned off your sign-in to Vigil";
const OFF: &str = "turned off the sign-in of an ally who helps a person that you help too";
const OWN_ON: &str = "turned on your sign-in to Vigil again";
const ON: &str = "turned on the sign-in of an ally again";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    to: Destination,
    path: PathBuf,
    /// The password and the key of [`ALLY`].
    password: String,
    signer: ModeratorKeypair,
    /// The session of the operator.
    operator: String,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn email(id: &str) -> String {
    format!("{id}@example.test")
}

fn name(id: &str) -> String {
    format!("Name of {id}")
}

async fn harness() -> Harness {
    harness_with(None).await
}

async fn harness_with(account: Option<MailAccount>) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("db");
    let to = Destination::default();
    let url = to.start().await;
    let (password, signer) = (random(), ModeratorKeypair::generate());
    for id in [ALLY, COLLEAGUE, STRANGER] {
        let (key, password) = if id == ALLY {
            (&signer, password.clone())
        } else {
            (&ModeratorKeypair::generate(), random())
        };
        let public = key.public_key().to_base64url();
        db.create_moderator(
            id,
            &email(id),
            &name(id),
            &password,
            &public,
            key.key_id(),
            T0,
        )
        .expect("moderator");
        db.create_alert_channel(&AlertChannelRecord {
            id: id.to_owned(),
            moderator_id: id.to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
            // It takes serious alerts only, and has to get these anyway.
            min_severity: "CRITICAL_DEADMAN".to_owned(),
            enabled: true,
        })
        .expect("channel");
    }
    for user in [SAM, ALEX] {
        db.create_user(user, &name(user), Some(&email(user)), T0)
            .expect("user");
    }
    for (moderator, user, role) in [
        (ALLY, SAM, "primary"),
        (COLLEAGUE, SAM, "backup"),
        (STRANGER, ALEX, "primary"),
    ] {
        db.assign_moderator(moderator, user, role, T0)
            .expect("assignment");
    }
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: SAM,
        name: "Laptop",
        platform: "linux",
        device_pk_b64: "",
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    let operator = random();
    db.in_transaction(|tx| {
        tx.insert_operator(OPERATOR, "robin", "no password", T0)?;
        tx.insert_operator_session(&operator, OPERATOR, T0, T0 + 100 * DAY)
    })
    .expect("operator");
    let clock = Arc::new(ManualServerClock::new(T0));
    let allowed = vec![url.parse().expect("destination")];
    let dispatcher = AlertDispatcher::new()
        .with_destinations(DestinationPolicy::new(allowed))
        .with_mail_account(account);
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
        to,
        path,
        password,
        signer,
        operator,
        _dir: dir,
    }
}

impl Harness {
    fn db(&self) -> &Database {
        &self.state.db
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn count(&self, rows: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {rows}"), [], |r| r.get(0))
            .expect("count")
    }

    /// Everything about roles, keys, channels and devices, which must stay as it is.
    fn protection(&self) -> Vec<String> {
        [
            "SELECT group_concat(moderator_id || user_id || role) FROM moderator_assignments",
            "SELECT group_concat(id || signing_pk_b64 || password_hash || email) FROM moderators",
            "SELECT group_concat(id || enabled || min_severity) FROM alert_channels",
            "SELECT group_concat(id || heartbeat_grace_sec || deadman_state || ifnull(unenrolled_at, '')) FROM devices",
            "SELECT count(*) || '' FROM device_moderator_pins",
        ]
        .map(|sql| {
            self.sql()
                .query_row(sql, [], |r| r.get(0))
                .expect("protection")
        })
        .to_vec()
    }

    fn session(&self, id: &str) -> String {
        let session = random();
        let until = T0 + 100 * DAY;
        if id.starts_with("mod_") {
            self.db().create_moderator_session(&session, id, T0, until)
        } else {
            self.db().create_user_session(&session, id, T0, until)
        }
        .expect("session");
        session
    }

    fn request(session: Option<&str>, method: Method, path: &str, body: &Value) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        request.body(Body::from(body.to_string())).expect("request")
    }

    async fn send(
        &self,
        session: Option<&str>,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let request = Self::request(session, method, path, body);
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        self.state.dispatcher.idle().await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn get(&self, session: &str, path: &str) -> (StatusCode, Value) {
        self.send(Some(session), Method::GET, path, &Value::Null)
            .await
    }

    async fn switch(&self, id: &str, on: bool) -> (StatusCode, Value) {
        let path = format!("{ACCOUNTS}/{id}/sign-in");
        let body = json!({ "sign_in_on": on });
        self.send(Some(&self.operator), Method::PUT, &path, &body)
            .await
    }

    /// Without the API, so that nothing else can run in between.
    fn turn_off_now(&self) {
        self.db()
            .in_transaction(|tx| tx.switch_moderator_sign_in(ALLY, OPERATOR, false, T0))
            .expect("off")
            .expect("it was on");
    }

    fn login_body(&self) -> Value {
        json!({ "email": email(ALLY), "password": self.password })
    }

    async fn sign_in(&self) -> StatusCode {
        let body = self.login_body();
        self.send(None, Method::POST, "mod/login", &body).await.0
    }

    async fn signed_challenge(&self) -> Value {
        let body = json!({ "email": email(ALLY) });
        let (_, answer) = self
            .send(None, Method::POST, "mod/recover/challenge", &body)
            .await;
        let text = answer["challenge"].as_str().expect("challenge");
        let challenge = RecoveryChallenge::parse(text).expect("challenge");
        json!({
            "challenge": text,
            "signature_ed25519": challenge.sign(&self.signer).expect("signature"),
            "new_password": random(),
        })
    }

    async fn with_key(&self, body: &Value) -> StatusCode {
        self.send(None, Method::POST, "mod/recover/key", body)
            .await
            .0
    }

    async fn with_code(&self, code: &str) -> StatusCode {
        let body = json!({ "email": email(ALLY), "code": code, "new_password": random() });
        self.send(None, Method::POST, "mod/recover/code", &body)
            .await
            .0
    }

    /// The channels that got a message since the last call, each with the one of the known texts that it had.
    fn told(&self) -> Vec<(String, &'static str)> {
        let texts = self.to.texts().into_iter();
        let mut told: Vec<_> = texts
            .map(|(channel, text)| {
                for private in ["Name of", "example.test", SAM, ALLY, DEVICE] {
                    assert!(!text.contains(private));
                }
                let known = [OWN_OFF, OFF, OWN_ON, ON].into_iter();
                let mut known = known.filter(|known| text.contains(known));
                (channel, known.next().expect("a known text"))
            })
            .collect();
        told.sort();
        told
    }

    fn logged(&self, reader: &str, action: &str) -> usize {
        let entries = self.db().list_audit_log_for_moderator(reader, 100);
        let entries = entries.expect("log").into_iter();
        entries.filter(|entry| entry.action == action).count()
    }
}

/// Start `request`, and stop where it waits for a password to be hashed.
async fn begin(h: &Harness, request: Request<Body>) -> tokio::task::JoinHandle<StatusCode> {
    let app = h.app.clone();
    let task = tokio::spawn(async move { app.oneshot(request).await.expect("response").status() });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    task
}

#[tokio::test]
async fn the_list_has_names_addresses_and_whether_the_sign_in_is_on() {
    let h = harness().await;
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
    let (status, answer) = h.get(&h.operator, ACCOUNTS).await;
    assert_eq!(status, StatusCode::OK);
    let row = |id: &str, on: bool| json!({ "moderator_id": id, "display_name": name(id), "email": email(id), "sign_in_on": on });
    // The whole answer, so that a new field needs a decision here.
    assert_eq!(
        answer,
        json!({ "moderators": [row(ALLY, false), row(COLLEAGUE, true), row(STRANGER, true)] })
    );
}

#[tokio::test]
async fn turned_off_nobody_gets_in_and_nothing_else_changes() {
    let h = harness().await;
    let (old, colleague) = (h.session(ALLY), h.session(COLLEAGUE));
    let code = create_recovery_code(h.db(), &email(ALLY), T0).expect("code");
    announce_sign_in_changes(&h.state).await.expect("announce");
    h.clock.set(T0 + RECOVERY_CODE_WAIT_SECS);
    let challenge = h.signed_challenge().await;
    let before = h.protection();

    let (status, answer) = h.switch(ALLY, false).await;
    // It does not say whether the ally was signed in.
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({ "sign_in_on": false }))
    );
    assert_eq!(
        h.get(&old, "mod/dashboard").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.get(&colleague, "mod/dashboard").await.0, StatusCode::OK);
    assert_eq!(
        h.count("moderator_sessions WHERE moderator_id = 'mod_ally'"),
        0
    );

    assert_eq!(h.sign_in().await, StatusCode::FORBIDDEN);
    // Somebody without the password does not learn it.
    let wrong = json!({ "email": email(ALLY), "password": random() });
    let (status, _) = h.send(None, Method::POST, "mod/login", &wrong).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.with_key(&challenge).await, StatusCode::FORBIDDEN);
    assert_eq!(
        h.with_key(&h.signed_challenge().await).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(h.with_code(&code).await, StatusCode::UNAUTHORIZED);
    let new_code = create_recovery_code(h.db(), &email(ALLY), T0);
    assert!(matches!(new_code, Err(DbError::Conflict(_))));
    // The database refuses a session too.
    let forced = h
        .db()
        .create_moderator_session(&random(), ALLY, T0, T0 + DAY);
    assert!(forced.is_err());
    assert_eq!(h.protection(), before);

    h.clock.advance(1);
    assert_eq!(h.switch(ALLY, true).await.0, StatusCode::OK);
    // What was open before stays closed: the session, the code and the challenge.
    assert_eq!(
        h.get(&old, "mod/dashboard").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.with_code(&code).await, StatusCode::UNAUTHORIZED);
    assert_eq!(h.with_key(&challenge).await, StatusCode::CONFLICT);
    assert_eq!(h.sign_in().await, StatusCode::OK);
    assert_eq!(h.protection(), before);
}

#[tokio::test]
async fn alerts_still_reach_an_ally_who_cannot_sign_in() {
    let h = harness().await;
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
    h.told();
    h.clock.advance(2 * HOUR);
    vigil_server::deadman::sweep_deadman_switch(&h.state)
        .await
        .expect("sweep");
    h.state.dispatcher.idle().await;
    let mut channels: Vec<_> = h.to.texts().into_iter().map(|(to, _)| to).collect();
    channels.dedup();
    assert_eq!(channels, [ALLY, COLLEAGUE]);
}

#[tokio::test]
async fn everybody_concerned_is_told_at_once_and_nobody_else() {
    let h = harness().await;
    let (stranger, colleague, sam) = (h.session(STRANGER), h.session(COLLEAGUE), h.session(SAM));
    let summary = format!("user/{SAM}/summary");
    let steps = [
        (
            false,
            OWN_OFF,
            OFF,
            "turned_off",
            "MODERATOR_SIGN_IN_TURNED_OFF",
        ),
        (true, OWN_ON, ON, "turned_on", "MODERATOR_SIGN_IN_TURNED_ON"),
    ];
    for (on, to_ally, to_others, change, action) in steps {
        assert_eq!(h.switch(ALLY, on).await.0, StatusCode::OK);
        let expected = [
            (ALLY.to_owned(), to_ally),
            (COLLEAGUE.to_owned(), to_others),
        ];
        assert_eq!(h.told(), expected);
        let (_, page) = h.get(&sam, &summary).await;
        let (_, dashboard) = h.get(&colleague, "mod/dashboard").await;
        for list in [
            &page["moderator_sign_in_changes"],
            &dashboard["sign_in_changes"],
        ] {
            assert_eq!(list[0]["change_kind"], change);
            assert_eq!(list[0]["display_name"], name(ALLY));
        }
        let (_, other) = h.get(&stranger, "mod/dashboard").await;
        assert_eq!(other["sign_in_changes"], json!([]));
        for (reader, entries) in [(ALLY, 1), (COLLEAGUE, 1), (STRANGER, 0)] {
            assert_eq!(h.logged(reader, action), entries);
        }
        // Done already: no second message, no second entry, and the sweep has nothing to add.
        assert_eq!(h.switch(ALLY, on).await.0, StatusCode::OK);
        assert_eq!(announce_sign_in_changes(&h.state).await.expect("sweep"), 0);
        assert_eq!(h.told(), []);
        assert_eq!(h.logged(COLLEAGUE, action), 1);
    }
}

#[tokio::test]
async fn a_message_that_a_channel_did_not_take_is_sent_again() {
    let h = harness().await;
    h.to.refuse(COLLEAGUE, 1);
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
    assert_eq!(h.told(), [(ALLY.to_owned(), OWN_OFF)]);
    h.clock.advance(HOUR);
    send_again(&h.state).expect("send");
    h.state.dispatcher.idle().await;
    assert_eq!(h.told(), [(COLLEAGUE.to_owned(), OFF)]);
}

#[tokio::test]
async fn without_the_messages_or_the_entry_the_sign_in_stays_on() {
    for change in [
        "ALTER TABLE alert_retries RENAME TO gone",
        "CREATE TRIGGER no_entry BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'full'); END",
    ] {
        let h = harness().await;
        let session = h.session(ALLY);
        h.sql().execute_batch(change).expect("change");
        let (status, _) = h.switch(ALLY, false).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(h.count("moderator_sign_in_off"), 0);
        assert_eq!(h.count("moderator_sign_in_changes"), 0);
        let found = h.db().authenticate_session(&session, T0).expect("session");
        assert!(found.is_some());
    }
}

#[tokio::test]
async fn a_sign_in_that_is_off_stays_on_the_page_whatever_happens_later() {
    let h = harness().await;
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
    for _ in 0..6 {
        for on in [false, true] {
            assert_eq!(h.switch(COLLEAGUE, on).await.0, StatusCode::OK);
        }
    }
    let changes = h.db().list_sign_in_changes_for_user(SAM).expect("changes");
    assert_eq!(changes.len(), 10);
    assert_eq!(changes[0].change_kind, "turned_off");
    assert_eq!(changes[0].display_name, name(ALLY));
}

#[tokio::test]
async fn the_ally_and_the_person_get_an_email() {
    let (port, inbox) = mail_server().await;
    let account = json!({
        "host": "127.0.0.1", "port": port, "from": "vigil@example.test", "starttls": false,
    });
    let h = harness_with(MailAccount::parse(&account.to_string()).ok()).await;
    for (on, own, other) in [
        (
            false,
            "your sign-in was turned off",
            "one of your allies was turned off",
        ),
        (
            true,
            "your sign-in was turned on again",
            "your ally was turned on again",
        ),
    ] {
        assert_eq!(h.switch(ALLY, on).await.0, StatusCode::OK);
        for _ in 0..500 {
            if inbox.lock().expect("inbox").len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mails: Vec<String> = inbox.lock().expect("inbox").drain(..).collect();
        assert_eq!(mails.len(), 2);
        for (id, subject) in [(ALLY, own), (SAM, other)] {
            let found = mails.iter().find(|mail| mail.contains(&email(id)));
            // A long subject is on two lines.
            let found = found.map(|mail| mail.replace("\n ", " "));
            assert!(found.is_some_and(|mail| mail.contains(subject)));
        }
        assert!(mails.iter().all(|mail| !mail.contains("Name of")));
    }
}

#[tokio::test]
async fn an_unknown_and_a_closed_account_get_the_same_answer() {
    let h = harness().await;
    // Nobody needs the account of the stranger any more, so the database lets it be closed.
    h.sql()
        .execute_batch(
            "DELETE FROM moderator_assignments WHERE moderator_id = 'mod_stranger';
             INSERT INTO deleted_ally_accounts VALUES ('ald_1', 'mod_stranger', 1, 2, 'person');",
        )
        .expect("closed");
    let unknown = h.switch("mod_nobody", false).await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    for on in [false, true] {
        for id in ["mod_nobody", STRANGER, SAM, OPERATOR] {
            assert_eq!(h.switch(id, on).await, unknown);
        }
    }
    let (_, list) = h.get(&h.operator, ACCOUNTS).await;
    assert_eq!(list["moderators"].as_array().map(Vec::len), Some(2));
    assert_eq!(h.told(), []);
    assert_eq!(h.count("moderator_sign_in_off"), 0);
}

#[tokio::test]
async fn an_incomplete_or_longer_request_changes_nothing() {
    let h = harness().await;
    let path = format!("{ACCOUNTS}/{ALLY}/sign-in");
    for body in [
        json!({}),
        json!({ "sign_in_on": "no" }),
        json!({ "sign_in_on": false, "new_password": "x" }),
    ] {
        let (status, _) = h.send(Some(&h.operator), Method::PUT, &path, &body).await;
        assert!(status.is_client_error());
    }
    assert_eq!(h.count("moderator_sign_in_off"), 0);
}

#[tokio::test]
async fn nobody_floods_the_others_with_changes() {
    let h = harness().await;
    for at in 0..20 {
        assert_eq!(h.switch(ALLY, at % 2 == 1).await.0, StatusCode::OK);
    }
    let (status, _) = h.switch(ALLY, false).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h.switch(COLLEAGUE, false).await.0, StatusCode::OK);
    h.clock.advance(HOUR);
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
}

// These run on one thread, so nothing happens between two steps that the test does not cause.

#[tokio::test]
async fn a_sign_in_that_runs_at_the_same_moment_gets_no_session() {
    let h = harness().await;
    let request = Harness::request(None, Method::POST, "mod/login", &h.login_body());
    let running = begin(&h, request).await;
    h.turn_off_now();
    assert_eq!(running.await.expect("answer"), StatusCode::FORBIDDEN);
    assert_eq!(h.count("moderator_sessions"), 0);
}

#[tokio::test]
async fn a_new_password_that_is_set_at_the_same_moment_is_not_stored() {
    let h = harness().await;
    let code = create_recovery_code(h.db(), &email(ALLY), T0).expect("code");
    announce_sign_in_changes(&h.state).await.expect("announce");
    h.clock.set(T0 + RECOVERY_CODE_WAIT_SECS);
    let before = h.protection();
    let with_code = json!({ "email": email(ALLY), "code": code, "new_password": random() });
    let change = json!({ "current_password": h.password, "new_password": random() });
    let session = h.session(ALLY);
    let with_key = h.signed_challenge().await;
    for (session, path, body, expected) in [
        (None, "mod/recover/key", with_key, StatusCode::CONFLICT),
        (
            None,
            "mod/recover/code",
            with_code,
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(session.as_str()),
            "mod/password",
            change,
            StatusCode::CONFLICT,
        ),
    ] {
        // Each starts from an account that is on, with its code and session.
        let copy = h.sql();
        copy.execute_batch(
            "CREATE TABLE IF NOT EXISTS s AS SELECT * FROM moderator_sessions;
             CREATE TABLE IF NOT EXISTS c AS SELECT * FROM moderator_recovery_codes;",
        )
        .expect("copy");
        let running = begin(&h, Harness::request(session, Method::POST, path, &body)).await;
        h.turn_off_now();
        assert_eq!(running.await.expect("answer"), expected);
        assert_eq!(h.protection(), before);
        copy.execute_batch(
            "DELETE FROM moderator_sign_in_off;
             INSERT INTO moderator_sessions SELECT * FROM s;
             INSERT INTO moderator_recovery_codes SELECT * FROM c;",
        )
        .expect("on again");
    }
}

#[tokio::test]
async fn nobody_leaves_a_person_with_an_ally_who_cannot_sign_in() {
    let h = harness().await;
    let session = h.session(COLLEAGUE);
    assert_eq!(h.switch(ALLY, false).await.0, StatusCode::OK);
    let give_up = || {
        h.db()
            .change_assignment(COLLEAGUE, COLLEAGUE, SAM, "viewer", T0)
    };
    assert!(matches!(give_up(), Err(DbError::AssignmentRefused(_))));
    let obstacles = async || {
        let (status, answer) = h.get(&session, "mod/account/deletion").await;
        assert_eq!(status, StatusCode::OK);
        let found = answer["in_the_way"].as_array().expect("list").iter();
        found.filter(|one| one["what"] == "last_ally").count()
    };
    assert_eq!(obstacles().await, 1);

    assert_eq!(h.switch(ALLY, true).await.0, StatusCode::OK);
    assert_eq!(obstacles().await, 0);
    give_up().expect("the ally can act again");
}
