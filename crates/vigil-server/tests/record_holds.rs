//! A hold stops the deletion of one person's record. Who may set, renew and end one, and that nobody learns of a hidden
//! hold who may not know of it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{OfflineSecret, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, NewDevice, NewHeartbeat};
use vigil_server::end_dates::delete_on_schedule;
use vigil_server::holds::{
    CASE_NOTE, EndStatements, HoldKind, LAW_NOTE, OPERATOR_NOTE, confirm_as_operator,
    end_as_operator, list_as_operator, set_as_operator, tell_about_holds,
};
use vigil_server::keys::{KeySource, open_database};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const T0: u64 = 1_797_753_600;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_DEVICE: &str = "dev_sam";
const ALEX_DEVICE: &str = "dev_alex";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const VIEWER: &str = "mod_viewer";
/// An ally of Alex and not of Sam.
const OTHER: &str = "mod_other";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("create");
    for id in [PRIMARY, BACKUP, VIEWER, OTHER] {
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator(id, id, id, &password, id, id, T0)
            .expect("moderator");
    }
    for (user, device) in [(SAM, SAM_DEVICE), (ALEX, ALEX_DEVICE)] {
        db.create_user(user, user, None, T0).expect("user");
        db.create_device(&NewDevice {
            id: device,
            user_id: user,
            name: device,
            platform: "linux",
            device_pk_b64: "",
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: HOUR,
            enrolled_at: T0,
        })
        .expect("device");
    }
    for (moderator, user, role) in [
        (PRIMARY, SAM, "primary"),
        (BACKUP, SAM, "backup"),
        (VIEWER, SAM, "viewer"),
        (OTHER, ALEX, "primary"),
    ] {
        db.assign_moderator(moderator, user, role, T0)
            .expect("assign");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    Harness {
        state,
        clock,
        notifier,
        path,
        _dir: dir,
    }
}

impl Harness {
    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn count(&self, table: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }

    fn now(&self) -> u64 {
        self.state.clock.now_unix_ts()
    }

    /// A request with a new session of `caller`, who is a moderator or a person.
    async fn send(
        &self,
        caller: &str,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let session = Uuid::new_v4().simple().to_string();
        let (db, now) = (&self.state.db, self.now());
        if caller.starts_with("mod_") {
            db.create_moderator_session(&session, caller, now, now + HOUR)
        } else {
            db.create_user_session(&session, caller, now, now + HOUR)
        }
        .expect("session");
        self.send_with(Some(&session), method, path, body).await
    }

    async fn send_with(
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
        let response = build_app(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn status(&self, caller: &str, path: &str) -> StatusCode {
        self.send(caller, Method::POST, path, &json!({})).await.0
    }

    /// The visible holds, as `caller` gets them.
    async fn holds(&self, caller: &str) -> Vec<Value> {
        let path = if caller == SAM {
            format!("user/{SAM}/holds")
        } else {
            format!("mod/users/{SAM}/holds")
        };
        let (status, answer) = self.send(caller, Method::GET, &path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["note"], LAW_NOTE);
        assert_eq!(answer["case_note"], CASE_NOTE);
        assert_eq!(answer["operator_note"], OPERATOR_NOTE);
        answer["holds"].as_array().expect("holds").clone()
    }

    /// Set a precaution as an ally. Returns its ID.
    async fn precaution(&self, moderator: &str) -> String {
        let path = format!("mod/users/{SAM}/holds");
        let (status, answer) = self
            .send(moderator, Method::POST, &path, &Value::Null)
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let holds = answer["holds"].as_array().expect("holds");
        let newest = holds.last().expect("the new hold");
        newest["id"].as_str().expect("id").to_owned()
    }

    /// Set a hold as Sam. Returns its code.
    async fn private(&self, kind: &str) -> String {
        let path = format!("user/{SAM}/holds");
        let (status, answer) = self
            .send(SAM, Method::POST, &path, &json!({ "kind": kind }))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        answer["code"].as_str().expect("code").to_owned()
    }

    async fn open(&self, code: &str, action: &str) -> (StatusCode, Value) {
        let path = format!("user/{SAM}/holds/private");
        let body = json!({ "code": code, "action": action });
        self.send(SAM, Method::POST, &path, &body).await
    }

    /// What the scheduler does with holds and end dates.
    async fn sweep(&self) -> bool {
        tell_about_holds(&self.state).await.expect("tell");
        delete_on_schedule(&self.state)
    }

    /// Three heartbeats, an hour of time in an app, and an ended session, of both people.
    fn record_something(&self) {
        let now = self.now();
        let day = i64::try_from(now / DAY).expect("day");
        for (user, device) in [(SAM, SAM_DEVICE), (ALEX, ALEX_DEVICE)] {
            for seq in 1..=3 {
                let heartbeat = NewHeartbeat {
                    device_id: device,
                    seq,
                    device_unix_ts: now,
                    received_at: now,
                    monotonic_uptime_sec: seq,
                    active_policy_version: 0,
                    protection_tier: "TIER_2_HARDENED",
                    health_flags_json: "{}",
                    counters_json: "{}",
                    deadman_state: "healthy",
                    heartbeat_grace_sec: None,
                };
                self.state
                    .db
                    .in_transaction(|tx| tx.record_heartbeat(&heartbeat))
                    .expect("heartbeat");
            }
            let conn = self.sql();
            conn.execute(
                "INSERT INTO usage_records VALUES (?1, ?2, 'app', '', 'games', 0, ?3, 600)",
                rusqlite::params![device, day * 86_400, day],
            )
            .expect("usage");
            conn.execute(
                "INSERT INTO usage_hours VALUES (?1, ?2, 0, ?3, 0)",
                rusqlite::params![device, day * 86_400, day],
            )
            .expect("hours");
            conn.execute(
                "INSERT INTO usage_events VALUES (?1, 'e', ?2, 0, ?3, 'limit_reached', 'app', 'games', NULL)",
                rusqlite::params![device, day * 86_400, day],
            )
            .expect("event");
            self.state
                .db
                .create_user_session(&format!("old_{user}"), user, now, now + 1)
                .expect("session");
        }
    }

    /// The tables of the rows that are left of one person after their end date, and only because of a hold. The sessions
    /// of allies are left out, because the requests of a test add some.
    fn kept(&self, user: &str) -> Vec<String> {
        let conn = self.sql();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT source FROM kept_rows
                  WHERE user_id = ?1 AND source <> 'moderator_sessions' ORDER BY source",
            )
            .expect("prepare");
        let rows = stmt.query_map([user], |r| r.get(0)).expect("query");
        rows.collect::<Result<_, _>>().expect("rows")
    }

    fn audit_actions(&self) -> Vec<String> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit.into_iter().rev().map(|e| e.action).collect()
    }

    fn alerts(&self) -> Vec<(String, u64)> {
        let alerts = self.notifier.snapshot();
        alerts
            .into_iter()
            .map(|a| (a.kind.as_str().to_owned(), (a.timestamp - T0) / DAY))
            .collect()
    }
}

/// Everything of one person that ends in this test, by table.
const EVERYTHING: [&str; 5] = [
    "heartbeats",
    "usage_events",
    "usage_hours",
    "usage_records",
    "user_sessions",
];

#[tokio::test]
async fn a_hold_keeps_everything_of_its_person_and_nothing_of_anybody_else() {
    let h = harness();
    h.record_something();
    set_as_operator(&h.state.db, SAM, HoldKind::Case, T0).expect("set");
    h.clock.advance(400 * DAY);
    assert!(h.sweep().await);
    assert_eq!(h.kept(SAM), EVERYTHING);
    assert_eq!(h.kept(ALEX), Vec::<String>::new());
    assert_eq!(h.count("kept_rows WHERE source = 'heartbeats'"), 2);
    // The rows are out of their tables, so that no view shows that they were kept.
    assert_eq!(h.count("heartbeats"), 2);
    assert_eq!(h.count("usage_records"), 0);
    let row: String = h
        .sql()
        .query_row(
            "SELECT row_json FROM kept_rows WHERE source = 'usage_records'",
            [],
            |r| r.get(0),
        )
        .expect("row");
    let row: Value = serde_json::from_str(&row).unwrap_or_default();
    assert_eq!(row["device_id"], SAM_DEVICE);
    assert_eq!(row["foreground_seconds"], 600);
}

#[tokio::test]
async fn nothing_is_deleted_until_30_days_after_the_last_of_several_holds() {
    let h = harness();
    h.record_something();
    let code = h.private("case").await;
    let order = set_as_operator(&h.state.db, SAM, HoldKind::Order, T0).expect("order");
    h.precaution(PRIMARY).await;
    h.clock.advance(400 * DAY);
    assert!(h.sweep().await);
    assert_eq!(h.kept(SAM), EVERYTHING);

    let (status, answer) = h.open(&code, "end").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["hold"]["ended_at"], h.now());
    h.clock.advance(31 * DAY);
    assert!(h.sweep().await);
    assert_eq!(h.kept(SAM), EVERYTHING);

    let statements = EndStatements {
        order_has_ended: true,
        ..EndStatements::default()
    };
    end_as_operator(&h.state.db, &order.id, statements, h.now()).expect("end");
    h.clock.advance(30 * DAY - 1);
    assert!(h.sweep().await);
    assert_eq!(h.kept(SAM), EVERYTHING);
    h.clock.advance(1);
    assert!(h.sweep().await);
    assert_eq!(h.kept(SAM), Vec::<String>::new());
}

#[tokio::test]
async fn nothing_is_deleted_while_it_is_unknown_whether_there_is_a_hold() {
    let h = harness();
    h.record_something();
    h.clock.advance(400 * DAY);
    h.sql()
        .execute_batch("ALTER TABLE record_holds RENAME TO lost")
        .expect("lose the table");
    let before = ["heartbeats", "usage_records", "user_sessions"].map(|table| h.count(table));
    assert!(!delete_on_schedule(&h.state));
    assert!(tell_about_holds(&h.state).await.is_err());
    let after = ["heartbeats", "usage_records", "user_sessions"].map(|table| h.count(table));
    assert_eq!(before, after);
    h.sql()
        .execute_batch("ALTER TABLE lost RENAME TO record_holds")
        .expect("find it");
    assert!(delete_on_schedule(&h.state));
    assert_eq!(h.count("usage_records"), 0);
}

#[test]
fn a_lost_table_is_not_replaced_by_an_empty_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    drop(Database::open(&path, key).expect("create"));
    Connection::open(&path)
        .expect("open directly")
        .execute_batch("DROP TABLE record_holds")
        .expect("drop");
    let db = Database::open(&path, key).expect("open");
    let answer = db.in_transaction(|tx| tx.may_delete_data_of(SAM, T0));
    assert!(matches!(answer, Err(DbError::Sqlite(_))));
}

#[test]
fn a_database_from_before_the_holds_gets_the_tables_and_keeps_its_rows() {
    let h = harness();
    h.record_something();
    h.sql()
        .execute_batch(
            "DROP TRIGGER record_deletions_start_guard; DROP TABLE record_holds; DROP TABLE kept_rows;
             PRAGMA user_version = 6;",
        )
        .expect("schema before the holds");
    let db = Database::open(&h.path, generate_master_key()).expect("upgrade");
    let hold = set_as_operator(&db, SAM, HoldKind::Case, T0).expect("set");
    assert_eq!(h.count("heartbeats"), 6);
    let may_delete = |user| db.in_transaction(|tx| tx.may_delete_data_of(user, T0));
    assert!(!may_delete(SAM).expect("read"));
    assert!(may_delete(ALEX).expect("read"));
    let refused = h
        .sql()
        .execute("DELETE FROM record_holds WHERE id = ?1", [&hold.id]);
    assert!(refused.is_err());
}

#[tokio::test]
async fn the_allies_of_a_person_share_three_periods() {
    let h = harness();
    let first = h.precaution(PRIMARY).await;
    let renew = |id: &str| format!("mod/users/{SAM}/holds/{id}/renew");
    let end = |id: &str| format!("mod/users/{SAM}/holds/{id}/end");
    assert_eq!(h.holds(VIEWER).await[0]["renewals_left"], 2);
    assert_eq!(h.status(PRIMARY, &renew(&first)).await, StatusCode::OK);
    h.clock.advance(1);
    let second = h.precaution(BACKUP).await;
    assert_eq!(h.holds(SAM).await[0]["renewals_left"], 0);
    // Three are used, whoever asks and for whichever hold.
    let set = format!("mod/users/{SAM}/holds");
    for (moderator, path) in [
        (PRIMARY, renew(&first)),
        (BACKUP, renew(&second)),
        (PRIMARY, set.clone()),
        (BACKUP, set.clone()),
    ] {
        assert_eq!(h.status(moderator, &path).await, StatusCode::CONFLICT);
    }
    // Ending one does not give a period back.
    assert_eq!(h.status(BACKUP, &end(&second)).await, StatusCode::OK);
    assert_eq!(h.status(BACKUP, &set).await, StatusCode::CONFLICT);
    // The first ends on day 180, and the pause on day 270. The second was set later and ended early.
    h.clock.set(T0 + 270 * DAY - 1);
    assert_eq!(h.status(BACKUP, &set).await, StatusCode::CONFLICT);
    h.clock.advance(1);
    assert_eq!(
        h.status(PRIMARY, &renew(&first)).await,
        StatusCode::CONFLICT
    );
    assert_eq!(h.status(BACKUP, &set).await, StatusCode::CREATED);
}

#[tokio::test]
async fn only_the_ally_who_set_a_hold_and_still_may_act_can_change_it() {
    let h = harness();
    let set = format!("mod/users/{SAM}/holds");
    for caller in [VIEWER, OTHER] {
        assert_eq!(h.status(caller, &set).await, StatusCode::FORBIDDEN);
    }
    let get = |caller| h.send(caller, Method::GET, &set, &Value::Null);
    assert_eq!(get(OTHER).await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(SAM).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.count("record_holds"), 0);

    let id = h.precaution(PRIMARY).await;
    let changes = ["renew", "end"].map(|what| format!("{set}/{id}/{what}"));
    for path in &changes {
        for caller in [BACKUP, VIEWER, OTHER] {
            assert_eq!(h.status(caller, path).await, StatusCode::FORBIDDEN);
        }
        let answer = h.send_with(None, Method::POST, path, &json!({})).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
        // Another person's ID in the path does not lead to the hold.
        let elsewhere = path.replace(SAM, ALEX);
        assert_eq!(h.status(OTHER, &elsewhere).await, StatusCode::NOT_FOUND);
        assert_eq!(h.status(PRIMARY, &elsewhere).await, StatusCode::FORBIDDEN);
    }
    // A former ally: first one who may only read, then one who is not assigned at all.
    h.state
        .db
        .assign_moderator(PRIMARY, SAM, "viewer", T0)
        .expect("assign");
    for path in &changes {
        assert_eq!(h.status(PRIMARY, path).await, StatusCode::FORBIDDEN);
    }
    h.sql()
        .execute(
            "DELETE FROM moderator_assignments WHERE moderator_id = ?1",
            [PRIMARY],
        )
        .expect("remove");
    for path in changes.iter().chain([&set]) {
        assert_eq!(h.status(PRIMARY, path).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(get(PRIMARY).await.0, StatusCode::FORBIDDEN);
    let holds = h.holds(BACKUP).await;
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0]["ends_at"], T0 + 90 * DAY);
    assert_eq!(holds[0]["is_own"], false);
}

#[tokio::test]
async fn an_ended_hold_cannot_be_changed() {
    let h = harness();
    let id = h.precaution(PRIMARY).await;
    let path = |what: &str| format!("mod/users/{SAM}/holds/{id}/{what}");
    assert_eq!(h.status(PRIMARY, &path("end")).await, StatusCode::OK);
    for what in ["renew", "end"] {
        assert_eq!(h.status(PRIMARY, &path(what)).await, StatusCode::CONFLICT);
    }
    let code = h.private("precaution").await;
    h.clock.advance(90 * DAY);
    for action in ["renew", "end"] {
        assert_eq!(h.open(&code, action).await.0, StatusCode::CONFLICT);
    }
}

#[tokio::test]
async fn a_person_opens_their_hold_only_with_its_code() {
    let h = harness();
    let code = h.private("precaution").await;
    // The page does not say that there is one, because an ally could be the one who signed in.
    assert_eq!(h.holds(SAM).await, Vec::<Value>::new());
    let (status, shown) = h.open(&code, "show").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["hold"]["ends_at"], T0 + 90 * DAY);
    assert!(shown.get("code").is_none());
    let (wrong, answer) = h.open("hold_wrong", "show").await;
    assert_eq!(wrong, StatusCode::NOT_FOUND);
    // It is the same answer for somebody without any hold.
    let alex = format!("user/{ALEX}/holds/private");
    let body = json!({ "code": code, "action": "show" });
    let other = h.send(ALEX, Method::POST, &alex, &body).await;
    assert_eq!(other, (StatusCode::NOT_FOUND, answer));

    assert_eq!(h.open(&code, "still_needed").await.0, StatusCode::CONFLICT);
    for left in [1, 0] {
        let (status, answer) = h.open(&code, "renew").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["hold"]["renewals_left"], left);
    }
    assert_eq!(h.open(&code, "renew").await.0, StatusCode::CONFLICT);
    let (_, shown) = h.open(&code, "show").await;
    assert_eq!(shown["hold"]["ends_at"], T0 + 270 * DAY);

    let case = h.private("case").await;
    assert_eq!(h.open(&case, "renew").await.0, StatusCode::CONFLICT);
    h.clock.advance(100 * DAY);
    assert_eq!(
        h.open(&case, "show").await.1["hold"]["needs_an_answer"],
        true
    );
    let (_, answer) = h.open(&case, "still_needed").await;
    assert_eq!(answer["hold"]["needs_an_answer"], false);
}

#[tokio::test]
async fn the_routes_of_a_person_need_their_own_valid_session() {
    let h = harness();
    let code = h.private("case").await;
    let db = &h.state.db;
    db.create_user_session("ended", SAM, T0 - 2, T0 - 1)
        .expect("session");
    let moderator = Uuid::new_v4().simple().to_string();
    db.create_moderator_session(&moderator, PRIMARY, T0, T0 + HOUR)
        .expect("session");
    let before = h.count("record_holds");
    let calls = [
        (Method::GET, "holds", Value::Null),
        (Method::POST, "holds", json!({ "kind": "case" })),
        (
            Method::POST,
            "holds/private",
            json!({ "code": code, "action": "end" }),
        ),
    ];
    for (method, path, body) in calls {
        let path = format!("user/{SAM}/{path}");
        for session in [None, Some("ended"), Some(moderator.as_str())] {
            let (status, _) = h.send_with(session, method.clone(), &path, &body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, _) = h.send(ALEX, method, &path, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let order = json!({ "kind": "order" });
    let (status, _) = h
        .send(SAM, Method::POST, &format!("user/{SAM}/holds"), &order)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(h.count("record_holds"), before);
    assert_eq!(
        h.open(&code, "show").await.1["hold"]["ended_at"],
        Value::Null
    );
}

#[tokio::test]
async fn the_operator_ends_an_order_only_in_a_second_step() {
    let h = harness();
    let db = &h.state.db;
    let refused = |id: &str, statements| {
        matches!(
            end_as_operator(db, id, statements, T0),
            Err(DbError::Conflict(_))
        )
    };
    let order = set_as_operator(db, SAM, HoldKind::Order, T0).expect("order");
    let none = EndStatements::default();
    let lost_code = EndStatements {
        person_lost_code: true,
        ..none
    };
    let order_over = EndStatements {
        order_has_ended: true,
        ..none
    };
    assert!(refused(&order.id, none));
    assert!(refused(&order.id, lost_code));
    end_as_operator(db, &order.id, order_over, T0).expect("end");
    assert!(refused(&order.id, order_over));

    h.private("case").await;
    let ally = h.precaution(PRIMARY).await;
    let all = list_as_operator(db, Some(SAM), T0).expect("list");
    assert_eq!(all.len(), 3);
    let of_sam = all.iter().find(|hold| hold.kind == HoldKind::Case);
    let of_sam = &of_sam.expect("the hold of the person").id;
    assert!(refused(of_sam, order_over));
    assert!(confirm_as_operator(db, of_sam, T0).is_err());
    end_as_operator(db, of_sam, lost_code, T0).expect("end");
    let everything = EndStatements {
        order_has_ended: true,
        person_lost_code: true,
    };
    assert!(refused(&ally, everything));

    assert!(set_as_operator(db, SAM, HoldKind::Precaution, T0).is_err());
    assert!(set_as_operator(db, "usr_unknown", HoldKind::Case, T0).is_err());
    assert!(end_as_operator(db, "hld_unknown", everything, T0).is_err());
}

#[tokio::test]
async fn everybody_concerned_is_told_of_a_visible_hold_at_each_stage() {
    let h = harness();
    let id = h.precaution(PRIMARY).await;
    for day in 1..=130 {
        h.clock.set(T0 + day * DAY);
        if day == 65 {
            let path = format!("mod/users/{SAM}/holds/{id}/renew");
            assert_eq!(h.status(PRIMARY, &path).await, StatusCode::OK);
        }
        h.sweep().await;
    }
    for day in 131..=215 {
        h.clock.set(T0 + day * DAY);
        h.sweep().await;
    }
    let told = |kind: &str, day| (kind.to_owned(), day);
    assert_eq!(
        h.alerts(),
        [
            told("HOLD_SET", 0),
            told("HOLD_ENDS_SOON", 60),
            told("HOLD_RENEWED", 65),
            told("HOLD_ENDS_SOON", 150),
            told("HOLD_ENDS_SOON", 173),
            told("HOLD_ENDED", 180),
        ]
    );
    let ended = h.audit_actions();
    assert_eq!(ended.iter().filter(|a| *a == "HOLD_ENDED").count(), 1);
    // It is shown until its data may be deleted.
    assert_eq!(h.holds(VIEWER).await, Vec::<Value>::new());
}

#[tokio::test]
async fn a_visible_case_is_told_once_and_the_operator_answers() {
    let h = harness();
    let case = set_as_operator(&h.state.db, SAM, HoldKind::Case, T0).expect("set");
    for day in 0..200 {
        h.clock.set(T0 + day * DAY);
        h.sweep().await;
    }
    assert_eq!(h.alerts(), [("HOLD_SET".to_owned(), 0)]);
    assert_eq!(h.holds(VIEWER).await[0]["needs_an_answer"], true);
    confirm_as_operator(&h.state.db, &case.id, h.now()).expect("confirm");
    assert_eq!(h.holds(VIEWER).await[0]["needs_an_answer"], false);
}

/// The routes that an ally can call, from the source.
fn moderator_routes() -> Vec<String> {
    let sources = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).expect("src");
    let mut routes: Vec<String> = sources
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .flat_map(|file| {
            let source = fs::read_to_string(file).expect("source");
            let routes = source.split('"').filter_map(|text| {
                let path = text.strip_prefix("/api/v1/")?;
                let is_moderators = ["mod/", "mdm/profile", "mdm/enroll-profile"]
                    .iter()
                    .any(|prefix| path.starts_with(prefix));
                // These two hash a password, which is slow, and answer nothing about anybody.
                let is_sign_in = ["mod/login", "mod/register"].contains(&path);
                (is_moderators && !is_sign_in).then(|| path.to_owned())
            });
            routes.collect::<Vec<_>>()
        })
        .collect();
    routes.sort();
    routes.dedup();
    assert!(routes.len() > 45, "{}", routes.len());
    routes
}

/// Take out what is random in every answer, and the numbers of log entries, which `server.md` names as something
/// that an ally can see.
fn comparable(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(comparable),
        Value::Object(fields) => {
            fields.retain(|name, value| {
                name != "log_checkpoint" && !(name == "id" && value.is_number())
            });
            fields.values_mut().for_each(comparable);
        }
        // The ID of a hold is random. It can be in the details of an entry too, which are JSON in a text.
        Value::String(text) => {
            while let Some(at) = text.find("hld_").filter(|at| text.len() >= at + 36) {
                text.replace_range(at..at + 36, "HOLD");
            }
        }
        _ => {}
    }
}

/// Everything that the allies of Sam get in 300 days: each answer, each alert and each stored alert.
async fn what_allies_get(hidden: bool) -> Vec<String> {
    let h = harness();
    let mut got = Vec::new();
    h.record_something();
    let ally_hold = h.precaution(PRIMARY).await;
    let mut hidden_id = "hld_unknown".to_owned();
    if hidden {
        h.private("precaution").await;
        h.private("case").await;
        let order = set_as_operator(&h.state.db, SAM, HoldKind::Order, T0).expect("order");
        hidden_id = order.id;
    }
    for day in [0, 45, 62, 85, 95, 125, 300] {
        h.clock.set(T0 + day * DAY);
        assert!(h.sweep().await);
        let methods = [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ];
        for method in methods {
            // A change would make the rest of the answers depend on it, so changes come last.
            if method != Method::GET && day < 300 {
                continue;
            }
            for route in moderator_routes() {
                let path = route
                    .replace("{user_id}", SAM)
                    .replace("{device_id}", SAM_DEVICE)
                    .replace("{hold_id}", &hidden_id);
                for caller in [PRIMARY, VIEWER] {
                    let (status, mut answer) =
                        h.send(caller, method.clone(), &path, &json!({})).await;
                    let text = answer.to_string();
                    assert!(!text.contains("HIDDEN_"), "{method} {route}");
                    let is_random = status.is_success() && method != Method::GET;
                    comparable(&mut answer);
                    if is_random {
                        answer = Value::Null;
                    }
                    got.push(format!("{day} {method} {route} {status} {answer}"));
                }
            }
        }
        if day == 45 {
            let path = format!("mod/users/{SAM}/holds/{ally_hold}/renew");
            assert_eq!(h.status(PRIMARY, &path).await, StatusCode::OK);
        }
    }
    got.extend(
        h.notifier
            .snapshot()
            .iter()
            .map(|alert| format!("{alert:?}")),
    );
    assert_eq!(h.kept(SAM).is_empty(), !hidden);
    got
}

#[tokio::test]
async fn no_route_and_no_alert_tells_an_ally_of_a_hidden_hold() {
    let (without, with) = tokio::join!(what_allies_get(false), what_allies_get(true));
    assert_eq!(without.len(), with.len());
    for (without, with) in without.iter().zip(&with) {
        // The text could have a token in it, so only the route is printed.
        let route: Vec<&str> = with.splitn(4, ' ').take(3).collect();
        assert!(without == with, "{route:?} differs");
    }
}

#[tokio::test]
async fn hidden_entries_are_in_the_log_and_every_look_adds_one() {
    let h = harness();
    // Nobody has a hold. The numbers still have gaps, so a gap does not show that there is one.
    h.holds(SAM).await;
    h.open("hold_wrong", "show").await;
    assert_eq!(h.audit_actions(), ["HIDDEN_HOLDS_CHECKED"; 2]);
    let code = h.private("case").await;
    h.open(&code, "still_needed").await;
    h.open(&code, "end").await;
    let order = set_as_operator(&h.state.db, SAM, HoldKind::Order, T0).expect("order");
    assert_eq!(
        h.audit_actions()[2..],
        [
            "HIDDEN_HOLD_SET",
            "HIDDEN_HOLD_CONFIRMED",
            "HIDDEN_HOLD_ENDED",
            "HIDDEN_HOLD_SET",
        ]
    );
    let newest = &h.state.db.list_audit_log(1).expect("audit")[0];
    assert_eq!(newest.target_id.as_deref(), Some(order.id.as_str()));
    assert!(newest.details_json.contains(SAM));
    // Each is linked into the log, so taking one out is noticed.
    let unlinked: i64 = h
        .sql()
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE chain_number IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(unlinked, 0);
    // No code is stored or logged.
    let stored: i64 = h
        .sql()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM record_holds WHERE code_hash = ?1)
                  + (SELECT COUNT(*) FROM audit_log WHERE instr(details_json, ?1) > 0)",
            [&code],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(stored, 0);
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

fn printed(output: &Output) -> String {
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn the_commands_set_list_keep_and_end_a_hold() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let keys = KeySource::from_operator(None, None, &path).expect("key source");
    let (db, _) = open_database(&path, &keys, T0).expect("db");
    db.create_user(SAM, SAM, None, T0).expect("user");

    let set = |kind| run(&path, &["set-hold", "--user", SAM, "--kind", kind]);
    assert!(!set("precaution").status.success());
    assert!(printed(&set("order")).contains("Nobody is told"));
    assert!(printed(&set("case")).contains("Backups run out"));
    let listed = printed(&run(&path, &["list-holds"]));
    assert!(listed.starts_with("2 holds"));
    let id = |kind: &str| {
        let line = listed.lines().find(|line| line.contains(kind));
        let id = line.and_then(|line| line.split_whitespace().next());
        id.expect("a line for the hold").to_owned()
    };
    let (order, case) = (id("  order  "), id("  case  "));
    assert!(printed(&run(&path, &["keep-hold", "--id", &case])).contains("stays"));
    let refused = run(&path, &["end-hold", "--id", &order]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(said.contains("--order-has-ended"));
    printed(&run(
        &path,
        &["end-hold", "--id", &order, "--order-has-ended"],
    ));
    printed(&run(&path, &["end-hold", "--id", &case]));
    let listed = printed(&run(&path, &["list-holds", "--user", SAM]));
    assert_eq!(listed.matches("ended ").count(), 2);
}
