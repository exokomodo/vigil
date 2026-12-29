//! A person asks on their page to have their record deleted: only their own session can, every ally is told at once, and
//! nobody can tell a hidden hold from a deletion that somebody cancelled.

#[path = "support/channel_destination.rs"]
mod channel_destination;
#[path = "support/mail_server.rs"]
mod mail_server;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
use vigil_core::{OfflineSecret, RemovalStarter, ServerKeypair};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{AlertChannelRecord, Database, NewDevice};
use vigil_server::deadman::update_gap_ledger;
use vigil_server::destination::DestinationPolicy;
use vigil_server::email_alerts::MailAccount;
use vigil_server::holds::{HoldKind, set_as_operator};
use vigil_server::keys::{KeySource, open_database};
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::create_operator;
use vigil_server::record_deletion::{
    DeletionLists, KEPT_AFTER_RELEASE_SECS, WAIT_SECS, cancel, carry_out,
};
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const T0: u64 = 1_797_753_600;
const DUE: u64 = T0 + WAIT_SECS;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PRIMARY: &str = "mod_primary";
const VIEWER: &str = "mod_viewer";
/// An ally of Alex and not of Sam.
const OTHER: &str = "mod_other";
/// Names and an address that no message, log entry or answer may have.
const WRITTEN: [&str; 3] = ["Samantha", "Rainbow", "sam@example.test"];

const STARTED: &str = "somebody asked to delete everything";
const BY_ITSELF: &str = "was released from Vigil a year ago or more";
const CALLED_OFF: &str = "Nothing was deleted, and the record stays";
const DELETED: &str = "A record that you had access to was deleted on";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    to: Destination,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sam's only device is released. The channel of the first ally takes serious alerts only.
async fn harness() -> Harness {
    harness_with(None).await
}

async fn harness_with(account: Option<MailAccount>) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("create");
    let to = Destination::default();
    let url = to.start().await;
    for (id, min_severity) in [
        (PRIMARY, "CRITICAL_DEADMAN"),
        (VIEWER, "WARN"),
        (OTHER, "INFO"),
    ] {
        db.create_moderator(id, id, id, &random(), id, id, T0)
            .expect("moderator");
        db.create_alert_channel(&AlertChannelRecord {
            id: id.to_owned(),
            moderator_id: id.to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
            min_severity: min_severity.to_owned(),
            enabled: true,
        })
        .expect("channel");
    }
    db.create_user(SAM, WRITTEN[0], Some(WRITTEN[2]), T0)
        .expect("user");
    db.create_user(ALEX, ALEX, None, T0).expect("user");
    for (id, user_id) in [("dev_sam", SAM), ("dev_alex", ALEX)] {
        db.create_device(&NewDevice {
            id,
            user_id,
            name: WRITTEN[1],
            platform: "linux",
            device_pk_b64: "",
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: HOUR,
            enrolled_at: T0 - DAY,
        })
        .expect("device");
    }
    for (moderator, user, role) in [
        (PRIMARY, SAM, "primary"),
        (VIEWER, SAM, "viewer"),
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
        _dir: dir,
    };
    h.run(&format!(
        "UPDATE devices SET unenrolled_at = {T0}, deadman_state = 'unenrolled' WHERE user_id = '{SAM}'"
    ));
    h
}

impl Harness {
    fn now(&self) -> u64 {
        self.clock.now_unix_ts()
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn run(&self, sql: &str) {
        self.sql().execute_batch(sql).expect("statement");
    }

    fn count(&self, table: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }

    fn session(&self, caller: &str) -> String {
        let session = random();
        let (db, now) = (&self.state.db, self.now());
        if caller.starts_with("mod_") {
            db.create_moderator_session(&session, caller, now, now + 100 * DAY)
        } else {
            db.create_user_session(&session, caller, now, now + 100 * DAY)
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

    async fn page(&self) -> Value {
        self.get(SAM, &own()).await
    }

    async fn seen_by_ally(&self) -> Value {
        self.get(PRIMARY, &format!("mod/users/{SAM}/deletion"))
            .await
    }

    async fn ask(&self) -> StatusCode {
        let session = self.session(SAM);
        self.send(Some(&session), Method::POST, &own(), &yes())
            .await
            .0
    }

    async fn cancel(&self) -> StatusCode {
        let session = self.session(SAM);
        let path = format!("{}/cancel", own());
        self.send(Some(&session), Method::POST, &path, &json!({}))
            .await
            .0
    }

    /// What the scheduler does with deletions, on a server that sweeps every hour.
    async fn sweep(&self) -> bool {
        update_gap_ledger(&self.state, Duration::from_hours(1)).expect("ledger");
        let is_done = carry_out(&self.state).await;
        self.state.dispatcher.idle().await;
        is_done
    }

    /// Sweep every hour until `end`.
    async fn run_until(&self, end: u64) {
        while self.now() < end {
            self.clock.advance((end - self.now()).min(HOUR));
            assert!(self.sweep().await);
        }
    }

    /// The channels that got a message with `text` since the last call, and nothing else arrived.
    fn told(&self, text: &str) -> Vec<String> {
        let texts = self.to.texts();
        assert!(texts.iter().all(|(_, got)| got.contains(text)));
        assert!(
            texts
                .iter()
                .all(|(_, got)| WRITTEN.iter().all(|written| !got.contains(written)))
        );
        texts.into_iter().map(|(channel, _)| channel).collect()
    }

    /// The log as an ally of Sam sees it, without IDs and times.
    fn log_of_ally(&self) -> Vec<(String, String, Option<String>, String)> {
        let log = self
            .state
            .db
            .list_audit_log_for_moderator(PRIMARY, 1_000)
            .expect("log");
        log.into_iter()
            .map(|e| (e.actor_type, e.action, e.target_id, e.details_json))
            .collect()
    }

    fn sam_exists(&self) -> bool {
        self.state.db.get_user(SAM).expect("read").is_some()
    }
}

fn own() -> String {
    format!("user/{SAM}/deletion")
}

fn yes() -> Value {
    json!({ "confirm": "delete", "no_court_case": true })
}

#[tokio::test]
async fn only_the_session_of_the_person_asks_reads_or_cancels() {
    let h = harness().await;
    let ended = random();
    h.state
        .db
        .create_user_session(&ended, SAM, T0 - DAY, T0 - 1)
        .expect("session");
    let file = h.path.with_file_name("password");
    create_operator(&h.state.db, "Robin", &file, T0).expect("operator");
    let password = fs::read_to_string(&file).expect("password");
    let login = json!({ "name": "Robin", "password": password.trim() });
    let (status, answer) = h.send(None, Method::POST, "operator/login", &login).await;
    assert_eq!(status, StatusCode::OK);
    let operator = answer["token"].as_str().expect("session").to_owned();
    let ally = h.session(PRIMARY);
    let refused = [
        None,
        Some(ally.clone()),
        Some(h.session(VIEWER)),
        Some(h.session(OTHER)),
        Some(operator),
        Some(h.session(ALEX)),
        Some(ended),
        Some(random()),
    ];
    // An ally with less access than when the session began.
    h.run(&format!(
        "UPDATE moderator_assignments SET role = 'viewer' WHERE moderator_id = '{PRIMARY}'"
    ));
    let routes = [
        (Method::GET, own(), Value::Null),
        (Method::POST, own(), yes()),
        (Method::POST, format!("{}/cancel", own()), json!({})),
    ];
    for is_waiting in [false, true] {
        if is_waiting {
            assert_eq!(h.ask().await, StatusCode::CREATED);
        }
        for session in &refused {
            for (method, path, body) in &routes {
                let (status, _) = h.send(session.as_deref(), method.clone(), path, body).await;
                assert!(matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ));
            }
        }
        assert_eq!(h.count("record_deletions"), i64::from(is_waiting));
    }
    assert_eq!(h.page().await["state"], "waiting");
    // Nor does an ally who was removed learn anything with an old session.
    h.run(&format!(
        "DELETE FROM moderator_assignments WHERE moderator_id = '{PRIMARY}'"
    ));
    for session in [ally, h.session(OTHER)] {
        let path = format!("mod/users/{SAM}/deletion");
        let (status, answer) = h
            .send(Some(&session), Method::GET, &path, &Value::Null)
            .await;
        assert!(status.is_client_error());
        assert!(answer.get("waiting").is_none());
    }
}

#[tokio::test]
async fn a_court_case_a_wrong_word_and_an_obstacle_store_nothing() {
    let h = harness().await;
    let session = h.session(SAM);
    let before = h.count("audit_log");
    for body in [
        json!({ "confirm": "delete", "no_court_case": false }),
        json!({ "confirm": "delete" }),
        json!({ "confirm": "yes", "no_court_case": true }),
        json!({ "confirm": "", "no_court_case": true }),
        json!({ "confirm": "delete", "no_court_case": true, "reason": "" }),
        json!({}),
    ] {
        let (status, _) = h.send(Some(&session), Method::POST, &own(), &body).await;
        assert!(status.is_client_error());
    }
    h.run(&format!(
        "UPDATE devices SET unenrolled_at = NULL, deadman_state = 'critical' WHERE user_id = '{SAM}'"
    ));
    let (status, answer) = h.send(Some(&session), Method::POST, &own(), &yes()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let text = answer["error"].as_str().expect("error");
    assert!(text.contains("a device is not released"));
    assert_eq!(h.page().await["in_the_way"], json!(["device_not_released"]));
    assert_eq!(h.cancel().await, StatusCode::NOT_FOUND);
    assert_eq!(h.count("record_deletions"), 0);
    assert_eq!(h.count("audit_log"), before);
    assert_eq!(h.to.texts().len(), 0);
}

#[tokio::test]
async fn a_deletion_starts_only_if_the_messages_to_the_allies_are_stored() {
    let h = harness().await;
    h.run(
        "CREATE TRIGGER full BEFORE INSERT ON alert_retries BEGIN SELECT RAISE(ABORT, 'full'); END",
    );
    let before = h.count("audit_log");
    assert_eq!(h.ask().await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(h.count("record_deletions"), 0);
    assert_eq!(h.count("audit_log"), before);
    assert_eq!(h.page().await["state"], "none");
    h.run("DROP TRIGGER full");
    assert_eq!(h.ask().await, StatusCode::CREATED);
}

#[tokio::test]
async fn every_ally_is_told_at_once_and_a_channel_that_fails_is_tried_again() {
    let h = harness().await;
    h.to.refuse(PRIMARY, 1);
    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert_eq!(h.told(STARTED), [VIEWER]);
    h.clock.advance(HOUR);
    send_again(&h.state).expect("send");
    h.state.dispatcher.idle().await;
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    assert_eq!(texts[0].0, PRIMARY);
    assert!(
        texts[0]
            .1
            .contains("It was asked for on the page of the person")
    );
    let seen = h.seen_by_ally().await;
    assert_eq!(seen["waiting"]["asked_at"], T0);
    assert_eq!(seen["waiting"]["due_at"], DUE);
    let page = h.page().await;
    assert_eq!(page["waiting"], seen["waiting"]);
    assert_eq!(page["copies_until"], Value::Null);
    // A second one does not start, and tells nobody.
    assert_eq!(h.ask().await, StatusCode::CONFLICT);
    assert_eq!(h.to.texts().len(), 0);
}

#[tokio::test]
async fn after_the_deletion_the_session_is_gone_and_former_allies_see_a_date_only() {
    let h = harness().await;
    let session = h.session(SAM);
    assert_eq!(h.ask().await, StatusCode::CREATED);
    let id = h.page().await["deletion_id"]
        .as_str()
        .expect("ID")
        .to_owned();
    let public = format!("deleted-records/{id}");
    h.told(STARTED);
    h.to.refuse(VIEWER, 1);
    h.run_until(DUE - 1).await;
    assert!(h.sam_exists());
    let (status, _) = h.send(None, Method::GET, &public, &Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.run_until(DUE).await;
    assert!(!h.sam_exists());
    assert_eq!(h.told(DELETED), [PRIMARY]);
    // It is tried again although nothing else is left of the record.
    h.run_until(DUE + HOUR).await;
    send_again(&h.state).expect("send");
    h.state.dispatcher.idle().await;
    assert_eq!(h.told(DELETED), [VIEWER]);
    for path in [own(), format!("{}/cancel", own())] {
        let (status, _) = h.send(Some(&session), Method::POST, &path, &yes()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, answer) = h.send(None, Method::GET, &public, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer,
        json!({ "deleted_at": DUE, "copies_until": Value::Null })
    );
    for (caller, expected) in [
        (PRIMARY, json!([DUE])),
        (VIEWER, json!([DUE])),
        (OTHER, json!([])),
    ] {
        let answer = h.get(caller, "mod/deleted-records").await;
        assert_eq!(answer, json!({ "deleted_at": expected }));
    }
    // One who was no ally any more, and a session of a person, get no list.
    let (status, _) = h
        .send(None, Method::GET, "mod/deleted-records", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// How a deletion ends early, in the ways that an ally may not tell apart.
#[derive(Clone, Copy, PartialEq)]
enum End {
    Cancelled,
    OrderBefore,
    OwnHoldBefore,
    OrderMeanwhile,
}

#[tokio::test]
async fn an_ally_and_the_page_cannot_tell_a_hidden_hold_from_a_cancelled_deletion() {
    let mut all = Vec::new();
    for end in [
        End::Cancelled,
        End::OrderBefore,
        End::OwnHoldBefore,
        End::OrderMeanwhile,
    ] {
        let h = harness().await;
        let order = |now| set_as_operator(&h.state.db, SAM, HoldKind::Order, now).expect("order");
        match end {
            End::OrderBefore => {
                order(T0);
            }
            End::OwnHoldBefore => h.run(&format!(
                "INSERT INTO record_holds (id, user_id, kind, set_by, code_hash, set_at, confirmed_at)
                 VALUES ('hold_own', '{SAM}', 'case', 'person', 'hash', {T0}, {T0})"
            )),
            End::Cancelled | End::OrderMeanwhile => {}
        }
        let nothing_asked = h.page().await;
        assert_eq!(h.ask().await, StatusCode::CREATED);
        let mut waiting = h.page().await;
        assert!(waiting["deletion_id"].take().is_string());
        let ally_waiting = h.seen_by_ally().await;
        assert_eq!(h.told(STARTED), [PRIMARY, VIEWER]);
        // A hold from before can end the deletion at any sweep, the first one too. So none runs before the check below.
        if matches!(end, End::Cancelled | End::OrderMeanwhile) {
            h.run_until(T0 + HOUR).await;
        }
        match end {
            End::Cancelled => assert_eq!(h.cancel().await, StatusCode::OK),
            End::OrderMeanwhile => {
                order(h.now());
            }
            End::OrderBefore | End::OwnHoldBefore => {}
        }
        // Whoever cancels is not told sooner than the sweep, which is what a hold is too.
        assert_eq!(h.to.texts().len(), 0);
        let mut told = Vec::new();
        while told.is_empty() {
            assert!(h.now() < DUE);
            h.run_until(h.now() + HOUR).await;
            told = h.told(CALLED_OFF);
        }
        let mut page = h.page().await;
        assert_eq!(page["state"], "called_off");
        assert_eq!(page["in_the_way"], json!([]));
        let mut ally = h.seen_by_ally().await;
        // It counts from the message, which everybody got.
        for answer in [&mut page, &mut ally] {
            let ends_at = answer["ends_by_itself_at"].take();
            assert_eq!(ends_at, h.now() + KEPT_AFTER_RELEASE_SECS);
        }
        let log: Vec<_> = h
            .log_of_ally()
            .into_iter()
            .filter(|(_, action, _, _)| action.contains("DELETION"))
            .collect();
        assert!(
            log.iter()
                .all(|(_, action, _, _)| !action.starts_with("HIDDEN"))
        );
        // Nothing more follows, and it can be asked for again.
        h.run_until(DUE + DAY).await;
        assert_eq!(h.to.texts().len(), 0);
        assert!(h.sam_exists());
        assert_eq!(h.ask().await, StatusCode::CREATED);
        all.push((nothing_asked, waiting, ally_waiting, told, page, ally, log));
    }
    assert!(all.iter().all(|seen| *seen == all[0]));
}

/// How a deletion ends in the test below, between two sweeps.
#[derive(Clone, Copy, PartialEq)]
enum Meanwhile {
    Nothing,
    CancelledByPerson,
    CancelledByOperator,
    Order,
    OwnHold,
    Device,
}

const MEANWHILE: [Meanwhile; 6] = [
    Meanwhile::Nothing,
    Meanwhile::CancelledByPerson,
    Meanwhile::CancelledByOperator,
    Meanwhile::Order,
    Meanwhile::OwnHold,
    Meanwhile::Device,
];

impl Harness {
    /// Let `what` happen to a deletion that waits.
    async fn happen(&self, what: Meanwhile) {
        let now = self.now();
        match what {
            Meanwhile::Nothing => {}
            Meanwhile::CancelledByPerson => assert_eq!(self.cancel().await, StatusCode::OK),
            Meanwhile::CancelledByOperator => {
                cancel(&self.state.db, SAM, RemovalStarter::Operator, now).expect("cancel");
            }
            Meanwhile::Order => {
                set_as_operator(&self.state.db, SAM, HoldKind::Order, now).expect("order");
            }
            Meanwhile::OwnHold => self.run(&format!(
                "INSERT INTO record_holds (id, user_id, kind, set_by, code_hash, set_at, confirmed_at)
                 VALUES ('hold_own', '{SAM}', 'case', 'person', 'hash', {now}, {now})"
            )),
            Meanwhile::Device => self.run(&format!(
                "UPDATE devices SET unenrolled_at = NULL, deadman_state = 'healthy' WHERE user_id = '{SAM}'"
            )),
        }
    }

    /// Everything that the person and an ally get about a deletion, except its random ID.
    async fn everything_shown(&self) -> Vec<Value> {
        let mut page = self.page().await;
        assert!(page["deletion_id"].take().is_string());
        let session = self.session(SAM);
        let again = self
            .send(Some(&session), Method::POST, &own(), &yes())
            .await;
        assert_eq!(again.0, StatusCode::CONFLICT);
        let log: Vec<_> = self
            .log_of_ally()
            .into_iter()
            .filter(|(_, action, _, _)| action.contains("DELETION"))
            .collect();
        vec![page, again.1, self.seen_by_ally().await, json!(log)]
    }
}

#[tokio::test]
async fn the_end_of_a_deletion_is_shown_when_everybody_is_told_of_it() {
    let mut between = Vec::new();
    for what in MEANWHILE {
        let h = harness().await;
        assert_eq!(h.ask().await, StatusCode::CREATED);
        h.told(STARTED);
        h.run_until(T0 + HOUR).await;
        h.clock.advance(HOUR / 4);
        h.happen(what).await;
        // At once, and later before the next sweep.
        let mut shown = h.everything_shown().await;
        h.clock.advance(HOUR / 2);
        shown.extend(h.everything_shown().await);
        assert_eq!(shown[0]["state"], "waiting");
        between.push(shown);
        if what == Meanwhile::Nothing {
            continue;
        }
        assert_eq!(h.to.texts().len(), 0);
        // With each sweep either everybody is told and it is shown, or neither.
        loop {
            assert!(h.now() < DUE);
            h.run_until(h.now() + HOUR).await;
            if !h.told(CALLED_OFF).is_empty() {
                break;
            }
            assert_eq!(h.page().await["state"], "waiting");
            assert!(h.seen_by_ally().await["waiting"].is_object());
        }
        assert_eq!(h.page().await["state"], "called_off");
        assert_eq!(h.seen_by_ally().await["waiting"], Value::Null);
    }
    assert!(between.iter().all(|shown| *shown == between[0]));
}

#[tokio::test]
async fn whoever_cancels_gets_the_same_answer_whatever_happened_before() {
    let mut answers = Vec::new();
    for what in MEANWHILE {
        // A device is no secret, and the answer says that it is in the way.
        if what == Meanwhile::Device {
            continue;
        }
        let h = harness().await;
        assert_eq!(h.ask().await, StatusCode::CREATED);
        h.happen(what).await;
        let session = h.session(SAM);
        let path = format!("{}/cancel", own());
        let answer = h
            .send(Some(&session), Method::POST, &path, &json!({}))
            .await;
        assert_eq!(answer.0, StatusCode::OK);
        assert_eq!(answer.1["state"], "called_off");
        assert_eq!(answer.1["waiting"], Value::Null);
        // It ended once, and all are told once.
        assert_eq!(
            h.count("audit_log WHERE action = 'HIDDEN_RECORD_DELETION_ENDED'"),
            1
        );
        h.told(STARTED);
        assert!(h.sweep().await);
        assert_eq!(h.told(CALLED_OFF), [PRIMARY, VIEWER]);
        assert_eq!(h.cancel().await, StatusCode::NOT_FOUND);
        answers.push(answer.1);
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]));
}

/// The first start with this version finds a record whose time was over long ago, and still waits 14 days.
#[tokio::test]
async fn the_server_ends_a_record_by_itself_and_tells_everybody_14_days_before() {
    let h = harness().await;
    let ends = T0 + KEPT_AFTER_RELEASE_SECS;
    assert_eq!(h.page().await["ends_by_itself_at"], ends);
    assert_eq!(h.seen_by_ally().await["ends_by_itself_at"], ends);
    h.clock.advance(KEPT_AFTER_RELEASE_SECS - 1);
    assert!(h.sweep().await);
    assert_eq!(h.page().await["state"], "none");
    assert_eq!(h.to.texts().len(), 0);
    h.clock.advance(400 * DAY);
    assert!(h.sweep().await);
    let started = h.now();
    assert_eq!(h.told(BY_ITSELF), [PRIMARY, VIEWER]);
    let page = h.page().await;
    let due = started + WAIT_SECS;
    let waiting = json!({ "asked_at": started, "asked_by": "schedule", "due_at": due });
    assert_eq!(page["waiting"], waiting);
    assert_eq!(page["ends_by_itself_at"], Value::Null);
    assert_eq!(h.seen_by_ally().await["waiting"], waiting);
    h.run_until(due - 1).await;
    assert!(h.sam_exists());
    assert_eq!(h.to.texts().len(), 0);
    h.run_until(due).await;
    assert!(!h.sam_exists());
    assert_eq!(h.told(DELETED), [PRIMARY, VIEWER]);
    assert!(h.state.db.get_user(ALEX).expect("read").is_some());
}

/// Sam keeps the record for another year, or a hold that nobody may tell of stops the deletion. Both look the same, also a year later.
#[tokio::test]
async fn a_record_that_was_kept_starts_to_end_again_a_year_later_whatever_the_reason() {
    let mut all = Vec::new();
    for has_order in [false, true] {
        let h = harness().await;
        if has_order {
            set_as_operator(&h.state.db, SAM, HoldKind::Order, T0).expect("order");
        }
        h.clock.advance(KEPT_AFTER_RELEASE_SECS);
        assert!(h.sweep().await);
        assert_eq!(h.told(BY_ITSELF), [PRIMARY, VIEWER]);
        if !has_order {
            assert_eq!(h.cancel().await, StatusCode::OK);
        }
        let mut told = Vec::new();
        while told.is_empty() {
            h.run_until(h.now() + HOUR).await;
            told = h.told(CALLED_OFF);
        }
        assert_eq!(told, [PRIMARY, VIEWER]);
        let ends = h.now() + KEPT_AFTER_RELEASE_SECS;
        assert_eq!(h.page().await["ends_by_itself_at"], ends);
        assert_eq!(h.seen_by_ally().await["ends_by_itself_at"], ends);
        h.clock.advance(KEPT_AFTER_RELEASE_SECS - 1);
        assert!(h.sweep().await);
        assert_eq!(h.to.texts().len(), 0);
        h.clock.advance(1);
        assert!(h.sweep().await);
        assert_eq!(h.told(BY_ITSELF), [PRIMARY, VIEWER]);
        let log: Vec<_> = h
            .log_of_ally()
            .into_iter()
            .map(|(actor, action, target, _)| (actor, action, target))
            .filter(|(_, action, _)| action.contains("DELETION"))
            .collect();
        assert_eq!(log.len(), 3);
        all.push(log);
    }
    assert_eq!(all[0], all[1]);
}

#[tokio::test]
async fn time_in_which_the_server_was_off_does_not_count() {
    let h = harness().await;
    assert!(h.sweep().await);
    assert_eq!(h.ask().await, StatusCode::CREATED);
    h.run_until(T0 + DAY).await;
    h.told(STARTED);
    // It is off for 30 days, and comes back long after the date that everybody was told.
    h.clock.advance(30 * DAY);
    assert!(h.sweep().await);
    assert!(h.sam_exists());
    let due = DUE + 30 * DAY;
    assert_eq!(h.page().await["waiting"]["due_at"], due);
    assert_eq!(h.seen_by_ally().await["waiting"]["due_at"], due);
    h.run_until(due - 1).await;
    assert!(h.sam_exists());
    h.run_until(due).await;
    assert!(!h.sam_exists());
    assert_eq!(h.told(DELETED), [PRIMARY, VIEWER]);
}

/// A request that a command stored while the server was off, and that it finds 20 days later.
#[tokio::test]
async fn a_server_that_was_off_the_whole_time_tells_before_it_deletes() {
    let h = harness().await;
    assert!(h.sweep().await);
    h.clock.advance(DAY);
    vigil_server::record_deletion::ask(
        &h.state.db,
        SAM,
        vigil_core::RemovalStarter::Operator,
        h.now(),
    )
    .expect("ask");
    h.clock.advance(20 * DAY);
    assert!(h.sweep().await);
    send_again(&h.state).expect("send");
    h.state.dispatcher.idle().await;
    assert!(h.sam_exists());
    let due = h.now() + WAIT_SECS;
    assert_eq!(h.seen_by_ally().await["waiting"]["due_at"], due);
    let texts = h.to.texts();
    assert_eq!(texts.len(), 2);
    assert!(
        texts
            .iter()
            .all(|(_, text)| text.contains("Whoever runs the server asked for it"))
    );
    h.run_until(due - 1).await;
    assert!(h.sam_exists());
}

#[tokio::test]
async fn the_person_gets_an_email_at_each_step_and_no_address_stays() {
    let (port, inbox) = mail_server().await;
    let account = json!({
        "host": "127.0.0.1",
        "port": port,
        "from": "vigil@example.test",
        "starttls": false,
    });
    let h = harness_with(MailAccount::parse(&account.to_string()).ok()).await;
    let next = async |subject: &str| {
        for _ in 0..500 {
            if let Some(mail) = inbox.lock().expect("inbox").pop() {
                assert!(mail.contains(subject));
                assert!(mail.contains(WRITTEN[2]));
                assert!(!mail.contains(WRITTEN[0]));
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no email");
    };
    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert!(h.sweep().await);
    next("your record is to be deleted").await;
    assert_eq!(h.cancel().await, StatusCode::OK);
    assert!(h.sweep().await);
    next("the deletion of your record was called off").await;
    assert_eq!(h.ask().await, StatusCode::CREATED);
    assert!(h.sweep().await);
    next("your record is to be deleted").await;
    h.run_until(DUE).await;
    next("your record was deleted").await;
    assert!(inbox.lock().expect("inbox").is_empty());
    let left = fs::read(&h.path).expect("database");
    let address = WRITTEN[2].as_bytes();
    assert!(!left.windows(address.len()).any(|part| part == address));
}

#[tokio::test]
async fn the_person_gets_an_email_when_their_record_ends_by_itself() {
    let (port, inbox) = mail_server().await;
    let account = json!({
        "host": "127.0.0.1",
        "port": port,
        "from": "vigil@example.test",
        "starttls": false,
    });
    let h = harness_with(MailAccount::parse(&account.to_string()).ok()).await;
    h.clock.advance(KEPT_AFTER_RELEASE_SECS);
    assert!(h.sweep().await);
    for _ in 0..500 {
        if let Some(mail) = inbox.lock().expect("inbox").pop() {
            assert!(mail.contains("your record is to be deleted"));
            assert!(mail.contains("another year"));
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no email");
}

fn run(db: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil-server"))
        .args(args)
        .arg("--db")
        .arg(db)
        .env_remove("VIGIL_SERVER_KEYS")
        .output()
        .expect("run vigil-server")
}

#[test]
fn the_command_asks_under_the_same_conditions_and_cancels() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let keys = KeySource::from_operator(None, None, &path).expect("key source");
    let (db, _) = open_database(&path, &keys, T0).expect("db");
    db.create_user(SAM, WRITTEN[0], Some(WRITTEN[2]), T0)
        .expect("user");
    let state = || {
        Connection::open(&path)
            .expect("open directly")
            .query_row(
                "SELECT COALESCE(GROUP_CONCAT(state), '') FROM record_deletions",
                [],
                |r| r.get::<_, String>(0),
            )
            .expect("state")
    };
    let command = |args: &[&str]| {
        let output = run(&path, args);
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        assert!(WRITTEN.iter().all(|written| !text.contains(written)));
        (output.status.success(), text)
    };
    let ask = ["delete-record", "--user", SAM, "--no-court-case"];
    let (is_ok, text) = command(&ask[..3]);
    assert!(!is_ok && text.contains("court case"));
    // Somebody with an order that nobody may be told of, except whoever runs the server.
    db.create_user(ALEX, ALEX, None, T0).expect("user");
    set_as_operator(&db, ALEX, HoldKind::Order, T0).expect("order");
    let (is_ok, text) = command(&["delete-record", "--user", ALEX, "--no-court-case"]);
    assert!(!is_ok && text.contains("a hold is on"));
    assert_eq!(state(), "");
    let (is_ok, text) = command(&ask);
    assert!(is_ok && text.contains("No lawyer has checked"));
    assert_eq!(state(), "waiting");
    assert!(!command(&ask).0);
    let cancel = ["cancel-deletion", "--user", SAM];
    assert!(command(&cancel).0);
    assert_eq!(state(), "cancelled");
    assert!(!command(&cancel).0);
}
