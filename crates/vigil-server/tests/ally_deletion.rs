//! An ally has their account deleted: only from their own session with their password or by a command, never while somebody
//! still needs the account, and nobody can tell from it that there is a hidden hold.

#[path = "support/channel_destination.rs"]
mod channel_destination;
#[path = "support/mail_server.rs"]
mod mail_server;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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
use vigil_core::{
    ModeratorKeypair, ModeratorPublicKey, OfflineSecret, RemovalStarter, ServerKeypair,
};
use vigil_server::alert_retries::send_again;
use vigil_server::ally_deletion::{ask, cancel};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{AlertChannelRecord, Database, DbError, FORMER_ALLY, NewDevice};
use vigil_server::deadman::update_gap_ledger;
use vigil_server::destination::DestinationPolicy;
use vigil_server::email_alerts::MailAccount;
use vigil_server::holds::{HOLD_GRACE_SECS, HoldKind, set_as_operator};
use vigil_server::keys::{KeySource, open_database};
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::create_operator;
use vigil_server::record_deletion::{DeletionListState, DeletionLists, WAIT_SECS, carry_out};
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const T0: u64 = 1_797_753_600;
const DUE: u64 = T0 + WAIT_SECS;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const DEVICE: &str = "dev_sam";
/// The ally of Sam who stays, and whose key the device trusts.
const STAYS: &str = "mod_stays";
/// The ally of Sam who leaves. Their role is viewer.
const LEAVES: &str = "mod_leaves";
/// An ally of Alex and not of Sam.
const OTHER: &str = "mod_other";
/// The name and the address of the one who leaves, and the name and the address of Sam.
const WRITTEN: [&str; 4] = [
    "Wilhelmina",
    "wilhelmina@example.test",
    "Samantha",
    "sam@example.test",
];
const ACCOUNT: &str = "mod/account/deletion";
const STARTED: &str = "asked to delete the account of an ally";
const OWN_STARTED: &str = "asked to delete your Vigil account";
const CALLED_OFF: &str = "The account of an ally that was to be deleted stays";
const DELETED: &str = "The account of an ally who helped a person that you help too was deleted on";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    to: Destination,
    path: PathBuf,
    master_key: [u8; 32],
    /// The password of the one who leaves.
    password: String,
    /// Their signing key.
    signer: ModeratorKeypair,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn channel(id: &str, url: &str) -> AlertChannelRecord {
    AlertChannelRecord {
        id: id.to_owned(),
        moderator_id: id.to_owned(),
        kind: "ntfy".to_owned(),
        config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
        min_severity: "CRITICAL_DEADMAN".to_owned(),
        enabled: true,
    }
}

async fn harness() -> Harness {
    harness_with(None).await
}

async fn harness_with(account: Option<MailAccount>) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let master_key = generate_master_key();
    let db = Database::open(&path, master_key).expect("create");
    let to = Destination::default();
    let url = to.start().await;
    let (password, signer) = (random(), ModeratorKeypair::generate());
    let other_keys = [ModeratorKeypair::generate(), ModeratorKeypair::generate()];
    for (id, name, email, password, key) in [
        (
            STAYS,
            STAYS,
            "stays@example.test",
            &random(),
            &other_keys[0],
        ),
        (LEAVES, WRITTEN[0], WRITTEN[1], &password, &signer),
        (
            OTHER,
            OTHER,
            "other@example.test",
            &random(),
            &other_keys[1],
        ),
    ] {
        let public = key.public_key().to_base64url();
        db.create_moderator(id, email, name, password, &public, key.key_id(), T0)
            .expect("moderator");
        db.create_alert_channel(&channel(id, &url))
            .expect("channel");
    }
    db.create_user(SAM, WRITTEN[2], Some(WRITTEN[3]), T0)
        .expect("user");
    db.create_user(ALEX, ALEX, None, T0).expect("user");
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: SAM,
        name: DEVICE,
        platform: "linux",
        device_pk_b64: "",
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 1_000 * DAY,
        enrolled_at: T0 - DAY,
    })
    .expect("device");
    for (moderator, user, role) in [
        (STAYS, SAM, "primary"),
        (LEAVES, SAM, "viewer"),
        (OTHER, ALEX, "primary"),
    ] {
        db.assign_moderator(moderator, user, role, T0)
            .expect("assign");
    }
    let keypair = ServerKeypair::generate();
    let lists = DeletionLists::new(&path, None);
    lists.repeat(&db, &keypair, T0).expect("start");
    let clock = Arc::new(ManualServerClock::new(T0));
    let allowed = vec![url.parse().expect("destination")];
    let dispatcher = AlertDispatcher::new()
        .with_destinations(DestinationPolicy::new(allowed))
        .with_mail_account(account);
    let state = AppState::with_components(db, keypair, clock.clone(), dispatcher);
    let state = Arc::new(state.with_deletion_lists(lists));
    let h = Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        to,
        path,
        master_key,
        password,
        signer,
        _dir: dir,
    };
    let stays = &other_keys[0];
    h.run(&format!(
        "INSERT OR REPLACE INTO device_moderator_pins VALUES ('{DEVICE}', '{STAYS}', '{}', {T0});
         INSERT INTO device_release_holders VALUES ('{DEVICE}', '{}', {T0})",
        stays.key_id(),
        holders(stays.public_key()),
    ));
    h
}

fn holders(key: &ModeratorPublicKey) -> Value {
    json!({ "version": 1, "threshold": 1, "holders": [key.to_base64url()], "release_not_before": 0 })
}

impl Harness {
    fn db(&self) -> &Database {
        &self.state.db
    }

    fn now(&self) -> u64 {
        self.clock.now_unix_ts()
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn run(&self, sql: &str) {
        self.sql().execute_batch(sql).expect("statement");
    }

    fn count(&self, rows: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {rows}"), [], |r| r.get(0))
            .expect("count")
    }

    fn session(&self, caller: &str) -> String {
        let session = random();
        let now = self.now();
        if caller.starts_with("mod_") {
            self.db()
                .create_moderator_session(&session, caller, now, now + 100 * DAY)
        } else {
            self.db()
                .create_user_session(&session, caller, now, now + 100 * DAY)
        }
        .expect("session");
        session
    }

    async fn send(
        &self,
        session: Option<&str>,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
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
        self.state.dispatcher.idle().await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn get(&self, caller: &str, path: &str) -> Value {
        let session = self.session(caller);
        let (status, answer) = self
            .send(Some(&session), Method::GET, path, &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        answer
    }

    fn yes(&self) -> Value {
        json!({ "current_password": self.password, "no_court_case": true })
    }

    async fn ask(&self) -> StatusCode {
        let session = self.session(LEAVES);
        self.send(Some(&session), Method::POST, ACCOUNT, &self.yes())
            .await
            .0
    }

    async fn cancel(&self) -> StatusCode {
        let session = self.session(LEAVES);
        let path = format!("{ACCOUNT}/cancel");
        self.send(Some(&session), Method::POST, &path, &json!({}))
            .await
            .0
    }

    /// What the console shows as open, without the people.
    async fn in_the_way(&self) -> Vec<String> {
        let answer = self.get(LEAVES, ACCOUNT).await;
        let found = answer["in_the_way"].as_array().expect("list").iter();
        found
            .map(|one| one["what"].as_str().expect("name").to_owned())
            .collect()
    }

    async fn sweep(&self) -> bool {
        update_gap_ledger(&self.state, Duration::from_hours(6)).expect("ledger");
        let is_done = carry_out(&self.state).await;
        self.state.dispatcher.idle().await;
        is_done
    }

    /// Sweep every six hours until `end`.
    async fn run_until(&self, end: u64) {
        while self.now() < end {
            self.clock.advance((end - self.now()).min(6 * HOUR));
            assert!(self.sweep().await);
        }
    }

    /// The channels that got a message since the last call, each with the one of the known texts that it had.
    fn told(&self) -> Vec<(String, &'static str)> {
        let mut told: Vec<_> = self
            .to
            .texts()
            .into_iter()
            .map(|(channel, text)| {
                assert!(WRITTEN.iter().all(|written| !text.contains(written)));
                let known = [OWN_STARTED, STARTED, CALLED_OFF, DELETED]
                    .into_iter()
                    .find(|known| text.contains(known))
                    .expect("a known text");
                (channel, known)
            })
            .collect();
        told.sort();
        told
    }

    fn is_closed(&self) -> bool {
        self.count("deleted_ally_accounts") == 1
    }

    /// Everything that hangs on the account of the one who leaves.
    fn fill(&self) {
        let db = self.db();
        self.session(LEAVES);
        db.create_recovery_code(WRITTEN[1], &random(), T0, T0 + DAY)
            .expect("code");
        let key_id = self.signer.key_id();
        self.run(&format!(
            "INSERT INTO key_check_challenges VALUES ('{LEAVES}', 'kch_1', {T0}, {T0});
             INSERT INTO key_proofs VALUES ('{key_id}', {T0});
             INSERT INTO key_check_reminders VALUES ('{key_id}', 1, {T0});
             INSERT INTO deletion_notices (moderator_id, deleted_at) VALUES ('{LEAVES}', {T0});
             INSERT INTO weekly_reviews VALUES ('{LEAVES}', '{SAM}', 20700, {T0}, 7, 'private words', NULL);
             INSERT INTO weekly_reviews VALUES ('{STAYS}', '{SAM}', 20700, {T0}, 7, 'other words', NULL);
             INSERT INTO record_views (user_id, moderator_id, day, kind) VALUES ('{SAM}', '{LEAVES}', {T0} / 86400, 'digest');
             INSERT INTO check_ins VALUES ('chk_1', '{SAM}', 'moderator', '{LEAVES}', 'note', 'well done', {T0});"
        ));
        let payload = r#"{"rules":1}"#;
        db.append_audit_log(
            "moderator",
            LEAVES,
            "USER_CHECK_IN_CREATED",
            Some(SAM),
            &json!({}),
            T0,
        )
        .expect("log");
        self.run(&format!(
            "INSERT INTO policies (id, user_id, version, payload_jcs, payload_sha256, moderator_key_id, signature_b64, created_at)
             VALUES ('pol_1', '{SAM}', 1, '{payload}', 'sha', '{key_id}', 'signature', {T0})"
        ));
    }
}

fn row(found: &[Value], name: &str) -> bool {
    found.iter().any(|ally| ally["display_name"] == name)
}

#[tokio::test]
async fn only_the_ally_with_their_password_asks_and_nobody_else_cancels() {
    let h = harness().await;
    let ended = random();
    h.db()
        .create_moderator_session(&ended, LEAVES, T0 - DAY, T0 - 1)
        .expect("session");
    let file = h.path.with_file_name("password");
    create_operator(h.db(), "Robin", &file, T0).expect("operator");
    let password = fs::read_to_string(&file).expect("password");
    let login = json!({ "name": "Robin", "password": password.trim() });
    let (status, answer) = h.send(None, Method::POST, "operator/login", &login).await;
    assert_eq!(status, StatusCode::OK);
    let operator = answer["token"].as_str().expect("session").to_owned();
    let cancel = format!("{ACCOUNT}/cancel");

    // No session of a moderator: nobody, the person, an operator, a session that ended, and one that never was.
    for session in [
        None,
        Some(h.session(SAM)),
        Some(operator),
        Some(ended),
        Some(random()),
    ] {
        for (method, path, body) in [
            (Method::GET, ACCOUNT, Value::Null),
            (Method::POST, ACCOUNT, h.yes()),
            (Method::POST, cancel.as_str(), json!({})),
            (Method::GET, "mod/leaving-allies", Value::Null),
        ] {
            let (status, _) = h.send(session.as_deref(), method, path, &body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }

    let own = h.session(LEAVES);
    for body in [
        json!({ "current_password": random(), "no_court_case": true }),
        json!({ "current_password": "", "no_court_case": true }),
    ] {
        let (status, _) = h.send(Some(&own), Method::POST, ACCOUNT, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let unsure = json!({ "current_password": h.password, "no_court_case": false });
    let (status, _) = h.send(Some(&own), Method::POST, ACCOUNT, &unsure).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nobody can name another account.
    let named =
        json!({ "current_password": h.password, "no_court_case": true, "moderator_id": STAYS });
    let (status, _) = h.send(Some(&own), Method::POST, ACCOUNT, &named).await;
    assert!(status.is_client_error());
    // With the password of the one who leaves, another ally gets nowhere either.
    let another = h.session(STAYS);
    let (status, _) = h
        .send(Some(&another), Method::POST, ACCOUNT, &h.yes())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.count("ally_deletions"), 0);
    assert_eq!(h.told().len(), 0);

    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert_eq!(h.ask().await, StatusCode::CONFLICT);
    let (status, _) = h
        .send(Some(&another), Method::POST, &cancel, &json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.count("ally_deletions WHERE state = 'waiting'"), 1);
    assert_eq!(h.cancel().await, StatusCode::OK);
    assert_eq!(h.cancel().await, StatusCode::NOT_FOUND);
}

/// The name of what is in the way, how it comes about, how it goes, and whether the database refuses it on its own.
type Case = (&'static str, String, String, bool);

fn cases_about_roles_and_keys(h: &Harness) -> Vec<Case> {
    let key = h.signer.public_key().to_base64url();
    let key_id = h.signer.key_id();
    let request = |status: &str, expires_at: u64| {
        format!(
            "INSERT INTO quorum_requests (id, device_id, user_id, action, reason, requested_by, created_at, expires_at)
             VALUES ('qr_1', '{DEVICE}', '{SAM}', 'change_key_holders', '', '{STAYS}', {T0}, {expires_at});
             INSERT INTO quorum_approvals VALUES ('qr_1', '{STAYS}', 'k', '{{\"holders\":[\"{key}\"]}}', 's', {T0});
             UPDATE quorum_requests SET status = '{status}', resolved_at = {T0} WHERE '{status}' <> 'pending'"
        )
    };
    let no_request = "DELETE FROM quorum_approvals; DELETE FROM quorum_requests";
    let kept_holders: String = h
        .sql()
        .query_row("SELECT holders_json FROM device_release_holders", [], |r| {
            r.get(0)
        })
        .expect("holders");
    let own_holders = holders(h.signer.public_key()).to_string();
    let role = |role: &str| {
        format!("UPDATE moderator_assignments SET role = '{role}' WHERE moderator_id = '{LEAVES}'")
    };
    let pin = |id: &str, key: &str| {
        format!(
            "UPDATE device_moderator_pins SET moderator_id = '{id}', moderator_key_id = '{key}'"
        )
    };
    let set_holders = |to: &str| {
        format!(
            "DELETE FROM device_release_holders; INSERT INTO device_release_holders VALUES ('{DEVICE}', '{to}', {T0})"
        )
    };
    vec![
        ("still_acts", role("backup"), role("viewer"), true),
        ("still_acts", role("quorum_cosigner"), role("viewer"), true),
        ("key_trusted", pin(LEAVES, "k"), pin(STAYS, "k"), true),
        ("key_trusted", pin(STAYS, key_id), pin(STAYS, "k"), true),
        (
            "key_trusted",
            set_holders(&own_holders),
            set_holders(&kept_holders),
            true,
        ),
        // A change that is not signed by all yet, one that is, and one that the device can have accepted before its last
        // report.
        (
            "key_trusted",
            request("pending", T0 + 100 * DAY),
            no_request.to_owned(),
            false,
        ),
        (
            "key_trusted",
            request("approved", T0 + 100 * DAY),
            no_request.to_owned(),
            false,
        ),
        (
            "key_trusted",
            request("approved", T0 + 1),
            no_request.to_owned(),
            false,
        ),
        (
            "keys_unknown",
            "DELETE FROM device_release_holders".to_owned(),
            set_holders(&kept_holders),
            false,
        ),
    ]
}

fn cases_about_people() -> Vec<Case> {
    let passcode = |holder: &str, next: &str| {
        format!(
            "INSERT INTO held_passcodes VALUES ('hpc_1', '{DEVICE}', 'screen_time_passcode', '{holder}', {T0}, {T0}, {next}, NULL, NULL)"
        )
    };
    vec![
        (
            "keeps_passcode",
            passcode(LEAVES, "NULL"),
            "DELETE FROM held_passcodes".to_owned(),
            true,
        ),
        (
            "keeps_passcode",
            passcode(STAYS, &format!("'{LEAVES}'")),
            "DELETE FROM held_passcodes".to_owned(),
            true,
        ),
        (
            "last_ally",
            format!("DELETE FROM moderator_assignments WHERE moderator_id = '{STAYS}'"),
            format!(
                "INSERT INTO moderator_assignments VALUES ('{STAYS}', '{SAM}', 'primary', {T0})"
            ),
            false,
        ),
        (
            "only_alerts",
            format!("UPDATE alert_channels SET enabled = 0 WHERE id = '{STAYS}'"),
            "UPDATE alert_channels SET enabled = 1".to_owned(),
            false,
        ),
    ]
}

/// Each case needs the account in another way. All of them refuse the request, stop a deletion that waits, and the most
/// important ones are refused by the database itself.
#[tokio::test]
async fn an_account_that_somebody_needs_is_never_deleted() {
    let h = harness().await;
    let mut cases = cases_about_roles_and_keys(&h);
    cases.extend(cases_about_people());
    for (n, (name, make, undo, is_guarded)) in cases.iter().enumerate() {
        h.run(make);
        assert!(
            h.in_the_way().await.iter().any(|what| what == name),
            "case {n}"
        );
        assert!(
            ask(h.db(), LEAVES, RemovalStarter::Person, T0).is_err(),
            "case {n}"
        );
        assert!(
            ask(h.db(), LEAVES, RemovalStarter::Operator, T0).is_err(),
            "case {n}"
        );
        if *is_guarded {
            let forced = h.sql().execute(
                "INSERT INTO deleted_ally_accounts VALUES ('ald_x', ?1, 0, 0, 'person')",
                [LEAVES],
            );
            assert!(forced.is_err(), "case {n}");
        }
        h.run(undo);
        assert_eq!(h.in_the_way().await.len(), 0, "case {n}");

        // The same while a deletion waits.
        ask(h.db(), LEAVES, RemovalStarter::Person, T0).expect("ask");
        h.run(make);
        assert!(h.sweep().await);
        assert_eq!(
            h.count("ally_deletions WHERE state = 'waiting'"),
            0,
            "case {n}"
        );
        assert!(!h.is_closed(), "case {n}");
        h.run(undo);
    }
    let answer = h.get(LEAVES, ACCOUNT).await;
    assert_eq!(answer["called_off"], true);
    assert_eq!(answer["waiting"], Value::Null);
}

#[tokio::test]
async fn a_released_device_needs_nobody_and_a_silent_one_still_does() {
    let h = harness().await;
    h.run(&format!(
        "UPDATE device_moderator_pins SET moderator_id = '{LEAVES}'"
    ));
    h.run("UPDATE devices SET deadman_state = 'missing'");
    assert_eq!(h.in_the_way().await, ["key_trusted"]);
    h.run(&format!(
        "UPDATE devices SET deadman_state = 'unenrolled', unenrolled_at = {T0}"
    ));
    assert_eq!(h.in_the_way().await.len(), 0);
}

/// The person could have made that account themselves.
#[tokio::test]
async fn somebody_whom_only_the_person_invited_does_not_replace_the_last_ally() {
    let h = harness().await;
    assert_eq!(h.in_the_way().await.len(), 0);
    h.run(&format!(
        "UPDATE moderator_assignments SET role = 'viewer';
         INSERT INTO unapproved_allies (moderator_id, user_id) VALUES ('{STAYS}', '{SAM}')"
    ));
    assert_eq!(h.in_the_way().await, ["last_ally", "only_alerts"]);
    h.run("DELETE FROM unapproved_allies");
    assert_eq!(h.in_the_way().await.len(), 0);
}

#[tokio::test]
async fn the_last_ally_of_a_group_stays_as_long_as_it_has_people() {
    let h = harness().await;
    h.run(
        "DELETE FROM alert_channels WHERE id <> 'mod_leaves';
         DELETE FROM moderator_assignments;
         DELETE FROM device_moderator_pins;
         DELETE FROM moderators WHERE id <> 'mod_leaves'",
    );
    let answer = h.get(LEAVES, ACCOUNT).await;
    assert_eq!(
        answer["in_the_way"],
        json!([{ "what": "last_ally", "user_ids": [] }])
    );
    h.run(
        "PRAGMA foreign_keys = OFF; DELETE FROM device_release_holders; DELETE FROM devices; DELETE FROM users",
    );
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.run_until(DUE).await;
    assert!(h.is_closed());
    // The server is as new, and can be set up again.
    assert_eq!(h.db().count_moderators().expect("count"), 0);
    let use_token = |hash: &str| h.db().in_transaction(|tx| tx.use_setup_token(hash));
    assert!(h.db().is_unclaimed().expect("db"));
    assert!(use_token("first").expect("db"));
    let password = random();
    h.db()
        .create_moderator(
            "mod_new", WRITTEN[1], "New", &password, "key_new", "key_new", DUE,
        )
        .expect("the address is free again");
    assert!(!h.db().is_unclaimed().expect("db"));
    assert!(!use_token("second").expect("db"));
}

#[tokio::test]
async fn the_account_goes_after_14_days_and_what_the_ally_did_stays() {
    let h = harness().await;
    h.fill();
    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert_eq!(
        h.told(),
        [
            (LEAVES.to_owned(), OWN_STARTED),
            (STAYS.to_owned(), STARTED)
        ]
    );
    for (caller, path) in [
        (STAYS, "mod/leaving-allies".to_owned()),
        (SAM, format!("user/{SAM}/leaving-allies")),
    ] {
        let seen = h.get(caller, &path).await;
        let seen = seen["allies"].as_array().expect("list");
        assert!(row(seen, WRITTEN[0]) && seen[0]["due_at"] == DUE);
    }
    assert_eq!(
        h.get(OTHER, "mod/leaving-allies").await["allies"],
        json!([])
    );
    let own = h.session(LEAVES);
    h.run_until(DUE - 1).await;
    assert!(!h.is_closed());
    h.run_until(DUE).await;
    assert!(h.is_closed());
    assert_eq!(h.told(), [(STAYS.to_owned(), DELETED)]);

    // Nothing of the ally is left.
    let (status, _) = h.send(Some(&own), Method::GET, ACCOUNT, &Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for table in [
        "moderator_sessions",
        "moderator_sign_in_changes",
        "moderator_recovery_codes",
        "alert_channels",
        "key_check_challenges",
        "deletion_notices",
        "moderator_assignments",
    ] {
        assert_eq!(
            h.count(&format!("{table} WHERE moderator_id = '{LEAVES}'")),
            0
        );
    }
    assert_eq!(h.count("key_proofs") + h.count("key_check_reminders"), 0);
    assert_eq!(h.count("kept_rows"), 0);
    let file = fs::read(&h.path).expect("database");
    for written in [WRITTEN[0], WRITTEN[1], "private words"] {
        assert!(
            !file
                .windows(written.len())
                .any(|part| part == written.as_bytes())
        );
    }

    // What they did is there, with the key that checks their signatures.
    let ally = h
        .db()
        .get_moderator_by_id(LEAVES)
        .expect("read")
        .expect("row");
    assert_eq!(ally.display_name, FORMER_ALLY);
    assert_eq!(ally.signing_pk_b64, h.signer.public_key().to_base64url());
    assert_eq!(ally.signing_key_id, h.signer.key_id());
    assert_eq!(h.count("weekly_reviews WHERE reviewed_at IS NOT NULL"), 2);
    assert_eq!(h.count("weekly_reviews WHERE note = 'other words'"), 1);
    assert_eq!(h.count("policies") + h.count("check_ins"), 2);
    let views = h.db().list_moderator_views(SAM, T0).expect("views");
    assert!(
        views
            .iter()
            .any(|v| v.display_name == FORMER_ALLY && v.days_viewed == 1)
    );
    for (caller, path) in [
        (STAYS, "mod/leaving-allies".to_owned()),
        (SAM, format!("user/{SAM}/leaving-allies")),
    ] {
        let seen = h.get(caller, &path).await;
        let seen = seen["allies"].as_array().expect("list");
        assert!(seen.len() == 1 && row(seen, FORMER_ALLY) && seen[0]["deleted_at"] == DUE);
    }

    // The other ally sees all of it in the log. Nobody else does.
    let actions = |ally: &str| -> Vec<String> {
        let log = h
            .db()
            .list_audit_log_for_moderator(ally, 1_000)
            .expect("log");
        log.into_iter()
            .map(|entry| entry.action)
            .filter(|action| action.starts_with("ALLY_"))
            .collect()
    };
    assert_eq!(
        actions(STAYS),
        ["ALLY_ACCOUNT_DELETED", "ALLY_DELETION_ASKED"]
    );
    assert_eq!(actions(OTHER).len(), 0);
    assert_eq!(h.count("removed_log_entries"), 0);
    assert_eq!(
        h.count(&format!("audit_log WHERE actor_id = '{LEAVES}'")),
        2
    );
}

#[tokio::test]
async fn a_closed_account_stays_closed() {
    let h = harness().await;
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.run_until(DUE).await;
    assert!(h.is_closed());
    let placeholder: String = h
        .sql()
        .query_row(
            "SELECT email FROM moderators WHERE id = ?1",
            [LEAVES],
            |r| r.get(0),
        )
        .expect("address");
    for email in [WRITTEN[1], &placeholder] {
        assert!(
            h.db()
                .get_moderator_by_email(email)
                .expect("read")
                .is_none()
        );
        for password in [h.password.as_str(), ""] {
            let login = json!({ "email": email, "password": password });
            let (status, _) = h.send(None, Method::POST, "mod/login", &login).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        assert!(matches!(
            h.db()
                .create_recovery_code(email, &random(), DUE, DUE + DAY),
            Err(DbError::NotFound(_))
        ));
    }
    assert!(matches!(
        h.db().change_assignment(STAYS, LEAVES, SAM, "backup", DUE),
        Err(DbError::NotFound(_))
    ));
    assert!(h.db().assign_moderator(LEAVES, SAM, "viewer", DUE).is_err());
    assert!(
        h.db()
            .create_moderator_session(&random(), LEAVES, DUE, DUE + DAY)
            .is_err()
    );
    assert!(
        h.db()
            .create_alert_channel(&channel(LEAVES, "https://example.test"))
            .is_err()
    );
    for sql in [
        "UPDATE moderators SET password_hash = 'x' WHERE id = 'mod_leaves'",
        "DELETE FROM deleted_ally_accounts",
    ] {
        assert!(h.sql().execute_batch(sql).is_err());
    }
    // The address is free, and the key is not.
    let password = random();
    let register = |key: &str| {
        h.db()
            .create_moderator("mod_new", WRITTEN[1], "New", &password, key, key, DUE)
    };
    assert!(register(h.signer.key_id()).is_err());
    assert!(register("key_new").is_ok());
}

/// A review that was made is changed by nothing but the end of the account of its writer.
#[tokio::test]
async fn a_review_that_was_made_only_loses_the_note_of_a_closed_account() {
    let h = harness().await;
    h.fill();
    let clear = format!("UPDATE weekly_reviews SET note = NULL WHERE moderator_id = '{LEAVES}'");
    assert!(h.sql().execute_batch(&clear).is_err());
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.run_until(DUE).await;
    h.sql()
        .execute_batch(&clear)
        .expect("nothing left to clear");
    for change in [
        "note = 'new'",
        "note = NULL, reviewed_at = 1",
        "note = NULL, days_with_usage = 1",
    ] {
        let sql = format!("UPDATE weekly_reviews SET {change} WHERE moderator_id = '{LEAVES}'");
        assert!(h.sql().execute_batch(&sql).is_err());
    }
    assert!(
        h.sql()
            .execute_batch(&format!(
                "UPDATE weekly_reviews SET note = NULL WHERE moderator_id = '{STAYS}'"
            ))
            .is_err()
    );
}

#[tokio::test]
async fn a_cancelled_deletion_is_told_once_and_time_without_a_server_does_not_count() {
    let h = harness().await;
    assert!(h.sweep().await);
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.told();
    assert_eq!(h.cancel().await, StatusCode::OK);
    h.run_until(T0 + DAY).await;
    assert_eq!(
        h.told(),
        [
            (LEAVES.to_owned(), CALLED_OFF),
            (STAYS.to_owned(), CALLED_OFF)
        ]
    );
    h.run_until(DUE + DAY).await;
    assert!(h.told().is_empty() && !h.is_closed());

    let asked = h.now();
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.clock.advance(20 * DAY);
    assert!(h.sweep().await);
    assert!(!h.is_closed());
    let due = h.get(LEAVES, ACCOUNT).await["waiting"]["due_at"]
        .as_u64()
        .expect("date");
    assert!(due > asked + WAIT_SECS + 19 * DAY);
    h.run_until(due - 1).await;
    assert!(!h.is_closed());
    h.run_until(due).await;
    assert!(h.is_closed());
}

#[tokio::test]
async fn a_hold_that_all_may_see_stands_in_the_way() {
    let h = harness().await;
    assert_eq!(h.ask().await, StatusCode::CREATED);
    set_as_operator(h.db(), SAM, HoldKind::Case, T0).expect("hold");
    assert!(h.sweep().await);
    assert_eq!(h.count("ally_deletions WHERE state = 'stopped'"), 1);
    assert_eq!(h.in_the_way().await, ["hold"]);
    assert_eq!(h.ask().await, StatusCode::CONFLICT);
    h.run(&format!("UPDATE record_holds SET ended_at = {T0}"));
    assert_eq!(h.in_the_way().await, ["hold"]);
    h.clock.advance(HOLD_GRACE_SECS);
    assert_eq!(h.in_the_way().await.len(), 0);
}

/// The same steps with and without an order that nobody may know of: every answer, message and list is the same. Only what
/// the order keeps is different, and nobody but whoever runs the server can see that.
#[tokio::test]
async fn nobody_can_tell_that_there_is_a_hidden_hold() {
    let mut seen = Vec::new();
    for is_held in [false, true] {
        let h = harness().await;
        h.fill();
        if is_held {
            set_as_operator(h.db(), SAM, HoldKind::Order, T0).expect("order");
            assert!(ask(h.db(), LEAVES, RemovalStarter::Operator, T0).is_err());
        }
        let mut answers = vec![h.get(LEAVES, ACCOUNT).await];
        assert_eq!(h.ask().await, StatusCode::CREATED);
        answers.push(h.get(LEAVES, ACCOUNT).await);
        h.run_until(DUE - 1).await;
        assert!(!h.is_closed());
        h.run_until(DUE).await;
        assert!(h.is_closed());
        answers.push(h.get(STAYS, "mod/leaving-allies").await);
        answers.push(h.get(SAM, &format!("user/{SAM}/leaving-allies")).await);
        let log: Vec<_> = h
            .db()
            .list_audit_log_for_moderator(STAYS, 1_000)
            .expect("log")
            .into_iter()
            .map(|entry| {
                (
                    entry.actor_type,
                    entry.action,
                    entry.target_id,
                    entry.created_at,
                )
            })
            .collect();
        seen.push((answers, h.told(), log));

        let kept = "kept_rows WHERE source";
        assert_eq!(
            h.count(&format!("{kept} = 'moderators'")),
            i64::from(is_held)
        );
        assert_eq!(
            h.count(&format!("{kept} = 'weekly_reviews'")),
            i64::from(is_held)
        );
        if is_held {
            let rows: String = h
                .sql()
                .query_row("SELECT GROUP_CONCAT(row_json) FROM kept_rows", [], |r| {
                    r.get(0)
                })
                .expect("rows");
            assert!(rows.contains(WRITTEN[1]) && rows.contains("private words"));
            for secret in ["hash", "config", "other words"] {
                assert!(!rows.contains(secret));
            }
            // It goes 30 days after the hold.
            h.run(&format!("UPDATE record_holds SET ended_at = {DUE}"));
            h.db()
                .delete_kept_rows(DUE + HOLD_GRACE_SECS - 1)
                .expect("sweep");
            assert!(h.count("kept_rows") > 0);
            h.db()
                .delete_kept_rows(DUE + HOLD_GRACE_SECS)
                .expect("sweep");
            assert_eq!(h.count("kept_rows"), 0);
        }
    }
    assert_eq!(seen[0], seen[1]);
}

/// Put the database back as it was, with the list of today.
fn restore(h: &Harness, backup: &Path, change: &str) -> (Database, DeletionLists) {
    let path = h.path.with_file_name("restored.db");
    let _ = fs::remove_file(&path);
    fs::copy(backup, &path).expect("restore");
    fs::copy(
        h.path.with_file_name("vigil.db.deletions"),
        h.path.with_file_name("restored.db.deletions"),
    )
    .expect("list");
    Connection::open(&path)
        .expect("open directly")
        .execute_batch(change)
        .expect("change");
    let db = Database::open(&path, h.master_key).expect("open");
    let lists = DeletionLists::new(&path, None);
    lists
        .repeat(&db, &ServerKeypair::generate(), DUE + DAY)
        .expect("start");
    (db, lists)
}

#[tokio::test]
async fn a_restored_backup_does_not_bring_the_account_back_unless_somebody_needs_it() {
    let h = harness().await;
    h.fill();
    assert_eq!(h.ask().await, StatusCode::CREATED);
    let backup = h.path.with_file_name("backup.db");
    h.sql()
        .execute("VACUUM INTO ?1", [backup.to_str().expect("path")])
        .expect("backup");
    h.run_until(DUE).await;
    assert!(h.is_closed());

    let (db, lists) = restore(&h, &backup, "");
    assert_eq!(lists.state(), DeletionListState::OnlyBesideDatabase);
    assert!(
        db.get_moderator_by_email(WRITTEN[1])
            .expect("read")
            .is_none()
    );
    assert_eq!(db.waiting_ally_deletions().expect("read").len(), 0);
    let gone = db.listed_deletions().expect("list");
    assert!(gone.len() == 1 && gone[0].deleted_at == DUE);
    drop(db);

    // At the time of this backup the ally still acted for Sam. Whoever runs the server hears of it.
    let acted =
        "UPDATE moderator_assignments SET role = 'primary' WHERE moderator_id = 'mod_leaves'";
    let (db, lists) = restore(&h, &backup, acted);
    assert_eq!(lists.state(), DeletionListState::NotRepeated);
    assert!(
        db.get_moderator_by_email(WRITTEN[1])
            .expect("read")
            .is_some()
    );
    drop(db);

    // A line that says that another account was deleted is not genuine.
    let list = h.path.with_file_name("vigil.db.deletions");
    let text = fs::read_to_string(&list).expect("list");
    assert!(text.contains("ally_account"));
    fs::write(&list, text.replace(LEAVES, OTHER)).expect("write");
    let (db, lists) = restore(&h, &backup, "");
    assert_eq!(lists.state(), DeletionListState::NotRepeated);
    assert_eq!(db.count_moderators().expect("count"), 3);
}

#[tokio::test]
async fn the_ally_and_the_person_get_an_email_at_each_step() {
    let (port, inbox) = mail_server().await;
    let account = json!({
        "host": "127.0.0.1",
        "port": port,
        "from": "vigil@example.test",
        "starttls": false,
    });
    let h = harness_with(MailAccount::parse(&account.to_string()).ok()).await;
    let next = async |to_ally: &str, to_person: &str| {
        for _ in 0..500 {
            if inbox.lock().expect("inbox").len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mails: Vec<String> = inbox.lock().expect("inbox").drain(..).collect();
        assert_eq!(mails.len(), 2);
        for (address, subject) in [(WRITTEN[1], to_ally), (WRITTEN[3], to_person)] {
            let found = mails.iter().find(|mail| mail.contains(address));
            assert!(found.is_some_and(|mail| mail.contains(subject)));
        }
        for name in [WRITTEN[0], WRITTEN[2]] {
            assert!(mails.iter().all(|mail| !mail.contains(name)));
        }
    };
    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert!(h.sweep().await);
    next(
        "your account is to be deleted",
        "one of your allies is leaving",
    )
    .await;
    cancel(h.db(), LEAVES, RemovalStarter::Operator, T0).expect("cancel");
    assert!(h.sweep().await);
    next("your account stays", "your ally stays").await;
    ask(h.db(), LEAVES, RemovalStarter::Operator, T0).expect("ask");
    assert!(h.sweep().await);
    next(
        "your account is to be deleted",
        "one of your allies is leaving",
    )
    .await;
    h.run_until(DUE).await;
    next("your account was deleted", "an ally left").await;
}

#[test]
fn the_command_asks_under_the_same_conditions_and_cancels() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let keys = KeySource::from_operator(None, None, &path).expect("key source");
    let (db, _) = open_database(&path, &keys, T0).expect("db");
    db.create_user(SAM, WRITTEN[2], None, T0).expect("user");
    for (id, email, role) in [
        (STAYS, "stays@example.test", "primary"),
        (LEAVES, WRITTEN[1], "backup"),
    ] {
        db.create_moderator(id, email, WRITTEN[0], &random(), id, id, T0)
            .expect("moderator");
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    let command = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_vigil-server"))
            .args(args)
            .arg("--db")
            .arg(&path)
            .env_remove("VIGIL_SERVER_KEYS")
            .output()
            .expect("run vigil-server");
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        assert!(!text.contains(WRITTEN[0]) && !text.contains(WRITTEN[2]));
        (output.status.success(), text)
    };
    let ask = ["delete-ally", "--email", WRITTEN[1], "--no-court-case"];
    let cancel = ["cancel-ally-deletion", "--email", WRITTEN[1]];
    let (is_ok, text) = command(&ask[..3]);
    assert!(!is_ok && text.contains("court case"));
    let (is_ok, text) = command(&ask);
    assert!(!is_ok && text.contains("may still act") && text.contains(SAM));
    db.assign_moderator(LEAVES, SAM, "viewer", T0)
        .expect("assign");
    let hold = set_as_operator(&db, SAM, HoldKind::Order, T0).expect("order");
    let (is_ok, text) = command(&ask);
    assert!(!is_ok && text.contains("list-holds"));
    Connection::open(&path)
        .expect("open directly")
        .execute(
            "UPDATE record_holds SET ended_at = 1 WHERE id = ?1",
            [hold.id],
        )
        .expect("end");
    assert!(!command(&cancel).0);
    let (is_ok, text) = command(&ask);
    assert!(is_ok && text.contains("No lawyer has checked"));
    assert_eq!(db.waiting_ally_deletions().expect("read").len(), 1);
    assert!(!command(&ask).0);
    assert!(command(&cancel).0);
    assert_eq!(db.waiting_ally_deletions().expect("read").len(), 0);
    assert!(
        !command(&[
            "delete-ally",
            "--email",
            "nobody@example.test",
            "--no-court-case"
        ])
        .0
    );
}

#[tokio::test]
async fn a_message_that_a_channel_did_not_take_is_sent_again() {
    let h = harness().await;
    h.to.refuse(STAYS, 1);
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.state.dispatcher.idle().await;
    assert_eq!(h.told(), [(LEAVES.to_owned(), OWN_STARTED)]);
    h.clock.advance(HOUR);
    assert!(h.sweep().await);
    send_again(&h.state).expect("send");
    h.state.dispatcher.idle().await;
    assert_eq!(h.told(), [(STAYS.to_owned(), STARTED)]);
}
