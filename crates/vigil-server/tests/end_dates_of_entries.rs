//! Events, check-ins, answered requests and log entries end after a year. A shorter time applies after 14 days, and
//! everybody is told. Nothing is deleted that is still needed or that a hold keeps, and every list says what is gone.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{OfflineSecret, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{
    AlertChannelRecord, CheckInRecord, Database, KeptData, NewDevice, TamperEventRecord,
};
use vigil_server::end_dates::{delete_on_schedule, prune_entries, take_over_end_dates};
use vigil_server::holds::{HoldKind, set_as_operator};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const DAY: u64 = 86_400;
/// 2026-12-20 08:00 UTC.
const T0: u64 = 1_797_753_600;
const YEAR: u64 = 365 * DAY;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const FORMER: &str = "mod_former";
const PAT: &str = "mod_pat";
const LAPTOP: &str = "dev_laptop";
const ALEX_DEVICE: &str = "dev_alex";
const SHORTER: &str = "END_DATES_SHORTER";
const STAY: &str = "END_DATES_STAY";

struct Harness {
    state: AppState,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    path: PathBuf,
    key: [u8; 32],
    dir: tempfile::TempDir,
}

fn state_of(db: Database, clock: &Arc<ManualServerClock>, to: &Arc<MemoryNotifier>) -> AppState {
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, to.clone());
    AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let db = Database::open(&path, key).expect("create");
    let password = Uuid::new_v4().simple().to_string();
    db.create_moderator(PAT, PAT, PAT, &password, PAT, PAT, T0)
        .expect("moderator");
    for (user, device) in [(SAM, LAPTOP), (ALEX, ALEX_DEVICE)] {
        db.create_user(user, user, None, T0).expect("user");
        db.assign_moderator(PAT, user, "primary", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: device,
            user_id: user,
            name: device,
            platform: "linux",
            device_pk_b64: "",
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let state = state_of(db, &clock, &notifier);
    let h = Harness {
        state,
        clock,
        notifier,
        path,
        key,
        dir,
    };
    // As after the first heartbeat.
    h.sql()
        .execute_batch(&format!(
            "UPDATE devices SET last_heartbeat_at = {T0}, deadman_state = 'healthy'"
        ))
        .expect("heard");
    h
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

    fn texts(&self, sql: &str) -> Vec<String> {
        self.sql()
            .prepare(sql)
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("texts")
    }

    /// The database as a server from before version 11 left it, opened by this one.
    fn after_an_update(self) -> Self {
        let Self {
            state,
            clock,
            notifier,
            path,
            key,
            dir,
        } = self;
        drop(state);
        Connection::open(&path)
            .expect("open directly")
            .execute_batch(
                "DROP TRIGGER entry_deletions_begin; DROP TABLE entry_deletions; DROP TABLE kept_times;
                 PRAGMA user_version = 10;",
            )
            .expect("old schema");
        let state = state_of(Database::open(&path, key).expect("open"), &clock, &notifier);
        Self {
            state,
            clock,
            notifier,
            path,
            key,
            dir,
        }
    }

    /// Restart the server with another number of days for entries.
    fn restart_with(&mut self, days: u32) {
        let db = Database::open(&self.path, self.key).expect("open");
        self.state = state_of(db, &self.clock, &self.notifier).with_entry_retention_days(days);
    }

    fn add_channel(&self, enabled: bool) {
        self.state
            .db
            .create_alert_channel(&AlertChannelRecord {
                id: format!("chn_{enabled}"),
                moderator_id: PAT.to_owned(),
                kind: "webhook".to_owned(),
                config_json: Some(json!({ "url": "http://127.0.0.1:9/x" }).to_string()),
                // The messages about end dates come all the same.
                min_severity: "CRITICAL_DEADMAN".to_owned(),
                enabled,
            })
            .expect("channel");
    }

    /// The kinds of the messages that wait for a channel, which are then taken away.
    fn queued(&self) -> Vec<String> {
        let kinds = self.texts("SELECT kind FROM alert_retries ORDER BY id");
        self.sql()
            .execute("DELETE FROM alert_retries", [])
            .expect("clear");
        kinds
    }

    fn event(&self, device: &str, id: &str, kind: &str, severity: &str) {
        let now = self.state.clock.now_unix_ts();
        let event = TamperEventRecord {
            id: id.to_owned(),
            device_id: device.to_owned(),
            seq: 1,
            event_ts: now,
            received_at: now,
            severity: severity.to_owned(),
            kind: kind.to_owned(),
            metadata_json: json!({}).to_string(),
        };
        self.state
            .db
            .in_transaction(|tx| tx.record_device_event(&event))
            .expect("event");
    }

    fn check_in(&self, user: &str, id: &str) {
        self.state
            .db
            .insert_check_in(&CheckInRecord {
                id: id.to_owned(),
                user_id: user.to_owned(),
                author_role: "user".to_owned(),
                author_id: user.to_owned(),
                mood: "strong".to_owned(),
                note: "a note".to_owned(),
                created_at: self.state.clock.now_unix_ts(),
                asked_at: None,
            })
            .expect("check-in");
    }

    /// An event, a check-in, an answered and an open request, an answered and an open suggestion, and two log entries.
    fn record_something(&self, user: &str, device: &str) {
        let now = self.state.clock.now_unix_ts();
        self.event(
            device,
            &format!("evt_{user}"),
            "CLOCK_TAMPER",
            "HIGH_TAMPER",
        );
        self.check_in(user, &format!("chk_{user}"));
        self.sql()
            .execute_batch(&format!(
                "INSERT INTO check_in_asks VALUES ('chk_{user}', '{device}', {now});
                 INSERT INTO access_requests
                    (id, device_id, user_id, requested_scope, requested_ttl_s, user_reason, status, created_at, resolved_at)
                 VALUES ('req_old_{user}', '{device}', '{user}', '{{}}', 60, 'why', 'denied', {now}, {now}),
                        ('req_open_{user}', '{device}', '{user}', '{{}}', 60, 'why', 'pending', {now}, NULL);
                 INSERT INTO block_suggestions (id, user_id, choice_id, status, created_at, answered_at)
                 VALUES ('bsg_old_{user}', '{user}', 'one', 'done', {now}, {now}),
                        ('bsg_open_{user}', '{user}', 'two', 'open', {now}, NULL);"
            ))
            .expect("rows");
        for action in ["USER_LOGOUT", "SOLO_EXIT_SEEN"] {
            self.state
                .db
                .append_audit_log("user", user, action, Some(user), &json!({}), now)
                .expect("entry");
        }
    }

    fn at(&self, ts: u64) {
        self.clock.set(ts);
    }

    fn take_over(&self) {
        take_over_end_dates(&self.state).expect("take over");
    }

    fn days(&self, data: KeptData) -> (Option<u32>, Option<(u32, u64)>) {
        let times = self
            .state
            .db
            .kept_times(self.state.clock.now_unix_ts())
            .expect("times");
        let time = times.iter().find(|time| time.data == data).expect("time");
        (time.days, time.next.map(|next| (next.days, next.from)))
    }

    /// Whether every removed entry has its place in the chain, exactly one list names it, and the head is signed.
    fn chain_is_whole(&self) -> bool {
        let conn = self.sql();
        let whole: bool = conn
            .query_row(
                "WITH places AS (
                     SELECT chain_number n, prev_hash p, entry_hash e FROM audit_log WHERE chain_number IS NOT NULL
                     UNION ALL SELECT chain_number, prev_hash, entry_hash FROM tamper_events WHERE chain_number IS NOT NULL
                     UNION ALL SELECT chain_number, prev_hash, entry_hash FROM removed_log_entries)
                 SELECT (SELECT COUNT(*) FROM places) = (SELECT entries FROM log_chain)
                    AND NOT EXISTS (SELECT 1 FROM places a JOIN places b ON b.n = a.n + 1 WHERE b.p <> a.e)",
                [],
                |r| r.get(0),
            )
            .expect("chain");
        whole
    }

    async fn get(&self, caller: &str, path: &str) -> (String, Value) {
        let session = Uuid::new_v4().simple().to_string();
        let now = self.state.clock.now_unix_ts();
        let db = Database::open(&self.path, self.key).expect("open");
        if caller == PAT {
            db.create_moderator_session(&session, caller, now, now + 60)
        } else {
            db.create_user_session(&session, caller, now, now + 60)
        }
        .expect("session");
        let state = state_of(db, &self.clock, &self.notifier);
        let request = Request::builder()
            .uri(format!("/api/v1/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .body(Body::empty())
            .expect("request");
        let response = build_app(Arc::new(state))
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let before = response
            .headers()
            .get("x-deleted-before")
            .map_or(String::new(), |v| v.to_str().expect("text").to_owned());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (before, serde_json::from_slice(&body).expect("json"))
    }
}

#[test]
fn entries_end_after_a_year_and_what_is_open_or_about_a_release_stays() {
    let h = harness();
    h.take_over();
    h.record_something(SAM, LAPTOP);
    h.at(T0 + YEAR);
    assert!(prune_entries(&h.state).expect("prune"));
    assert_eq!(h.count("tamper_events"), 1);
    h.at(T0 + YEAR + DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    assert_eq!(h.count("tamper_events"), 0);
    assert_eq!(h.count("check_ins") + h.count("check_in_asks"), 0);
    assert_eq!(
        h.texts("SELECT id FROM access_requests"),
        ["req_open_usr_sam"]
    );
    assert_eq!(
        h.texts("SELECT id FROM block_suggestions"),
        ["bsg_open_usr_sam"]
    );
    let left = h.texts("SELECT action FROM audit_log ORDER BY id");
    assert!(!left.contains(&"USER_LOGOUT".to_owned()));
    assert!(left.contains(&"SOLO_EXIT_SEEN".to_owned()));
    assert_eq!(left.last().map(String::as_str), Some("LOG_ENTRIES_EXPIRED"));
    assert!(h.chain_is_whole());

    let gone = Some(T0 + DAY);
    let deleted = h.state.db.entries_deleted(SAM).expect("dates");
    for date in [
        deleted.events,
        deleted.check_ins,
        deleted.access_requests,
        deleted.suggestions,
        deleted.log_entries,
    ] {
        assert_eq!(date.expect("known").before, gone);
    }
    // Nothing of Alex but the log ended, and there is nothing to say about the rest.
    let of_alex = h.state.db.entries_deleted(ALEX).expect("dates");
    assert_eq!(of_alex.events.expect("known").before, None);
    assert_eq!(of_alex.check_ins.expect("known").before, None);
}

#[test]
fn the_log_gets_one_list_a_day() {
    let h = harness();
    h.take_over();
    for hour in 0..48 {
        h.at(T0 + hour * 3_600);
        h.event(LAPTOP, &format!("evt_{hour}"), "CLOCK_TAMPER", "WARN");
    }
    h.at(T0 + YEAR + DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    h.at(T0 + YEAR + DAY + 3_600);
    assert!(!prune_entries(&h.state).expect("prune"));
    h.at(T0 + YEAR + 2 * DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    let lists = h.texts("SELECT target_id FROM audit_log WHERE action = 'LOG_ENTRIES_EXPIRED'");
    assert_eq!(lists.len(), 2);
    assert_eq!(h.count("tamper_events"), 0);
    assert!(h.chain_is_whole());
}

#[test]
fn an_event_that_still_says_something_about_now_or_a_silent_period_stays() {
    let h = harness();
    h.take_over();
    h.event(LAPTOP, "evt_1", "BROWSER_NOT_COVERED", "WARN");
    h.event(LAPTOP, "evt_2", "BROWSERS_COVERED", "INFO");
    h.event(ALEX_DEVICE, "evt_3", "CLOCK_TAMPER", "WARN");
    h.event(LAPTOP, "evt_4", "OFFLINE_UNLOCK_USED", "WARN");
    h.event(ALEX_DEVICE, "evt_5", "OFFLINE_UNLOCK_USED", "WARN");
    h.sql()
        .execute_batch(&format!(
            "UPDATE devices SET last_heartbeat_at = NULL WHERE id = '{ALEX_DEVICE}';
             INSERT INTO heartbeats (device_id, seq, device_unix_ts, received_at, monotonic_uptime_sec,
                 active_policy_version, protection_tier, health_flags_json, counters_json)
             VALUES ('{ALEX_DEVICE}', 1, {T0} - 60, {T0} - 60, 1, 0, '', '{{}}', '{{}}');
             INSERT INTO gaps (device_id, kind, started_at, detected_at, ended_at, after_seq)
             VALUES ('{LAPTOP}', 'silence', {T0} + 60, {T0} + 60, {T0} + 7200, 1),
                    ('{ALEX_DEVICE}', 'silence', {T0} - 7200, {T0} - 7200, {T0} - 3600, 1);"
        ))
        .expect("rows");
    h.at(T0 + YEAR + DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    let left = h.texts("SELECT id FROM tamper_events ORDER BY id");
    // evt_5 is the last sign that anything ever arrived from the device of Alex.
    assert_eq!(
        left,
        ["dev_alex:evt_5", "dev_laptop:evt_2", "dev_laptop:evt_4"]
    );
    assert_eq!(h.count("gaps"), 2);

    // Once it is released, how it stood a year ago is no longer the state of anything.
    h.sql()
        .execute_batch("UPDATE devices SET unenrolled_at = 1")
        .expect("release");
    h.at(T0 + YEAR + 3 * DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    let left = h.texts("SELECT id FROM tamper_events ORDER BY id");
    assert_eq!(left, ["dev_laptop:evt_4"]);
}

#[test]
fn days_before_the_deleted_events_do_not_count_as_clean() {
    let h = harness();
    h.take_over();
    h.at(T0 + 100 * DAY);
    h.event(LAPTOP, "evt_1", "CLOCK_TAMPER", "HIGH_TAMPER");
    let streak = |days: u64| {
        h.state
            .db
            .compute_user_accountability_digest(SAM, T0 + days * DAY, 7)
            .expect("digest")
            .expect("Sam")
            .clean_streak_days
    };
    assert_eq!(streak(110), Some(10));
    h.at(T0 + 500 * DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    assert_eq!(h.count("tamper_events"), 0);
    assert_eq!(streak(500), Some(365));
    h.sql()
        .execute("DELETE FROM entry_deletions", [])
        .expect("lose");
    assert_eq!(streak(500), None);
}

#[test]
fn a_hold_keeps_the_rows_apart_and_nothing_shows_it() {
    let (held, free) = (harness(), harness());
    for h in [&held, &free] {
        h.take_over();
        h.record_something(SAM, LAPTOP);
        h.record_something(ALEX, ALEX_DEVICE);
        h.state
            .db
            .append_audit_log(
                "moderator",
                PAT,
                "MODERATOR_LOGOUT",
                Some(PAT),
                &json!({}),
                T0,
            )
            .expect("entry");
        // An ally of Sam whose account was deleted since then, so there is no assignment any more.
        let db = &h.state.db;
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator(FORMER, FORMER, FORMER, &password, FORMER, FORMER, T0)
            .expect("moderator");
        db.append_audit_log("moderator", FORMER, "MODERATOR_LOGIN", None, &json!({}), T0)
            .expect("entry");
        h.sql()
            .execute(
                "INSERT INTO ally_deletion_people (deletion_id, moderator_id, user_id) VALUES ('ald_1', ?1, ?2)",
                [FORMER, SAM],
            )
            .expect("former ally");
    }
    set_as_operator(&held.state.db, SAM, HoldKind::Order, T0).expect("order");
    for h in [&held, &free] {
        h.at(T0 + YEAR + DAY);
        assert!(delete_on_schedule(&h.state));
        assert!(h.chain_is_whole());
    }
    for user in [SAM, ALEX] {
        assert_eq!(
            held.state.db.entries_deleted(user).expect("dates"),
            free.state.db.entries_deleted(user).expect("dates")
        );
    }
    for table in [
        "tamper_events",
        "check_ins",
        "access_requests",
        "block_suggestions",
    ] {
        assert_eq!(held.count(table), free.count(table));
    }
    let seen = |h: &Harness| -> Vec<String> {
        let log = h
            .state
            .db
            .list_audit_log_for_moderator(PAT, 100)
            .expect("log");
        log.into_iter().map(|entry| entry.action).collect()
    };
    assert_eq!(seen(&held), seen(&free));
    assert_eq!(free.count("kept_rows"), 0);
    let kept = held.texts("SELECT source FROM kept_rows ORDER BY source, id");
    for source in [
        "access_requests",
        "audit_log",
        "block_suggestions",
        "check_in_asks",
        "check_ins",
        "tamper_events",
    ] {
        assert!(kept.iter().any(|kept| kept == source), "{source}");
    }
    let rows = held.texts("SELECT row_json FROM kept_rows").concat();
    assert!(rows.contains("MODERATOR_LOGOUT") && rows.contains("USER_LOGOUT"));
    assert!(rows.contains(FORMER));
    assert!(!rows.contains(ALEX));
}

#[test]
fn if_nobody_knows_whether_there_is_a_hold_nothing_ends() {
    let h = harness();
    h.take_over();
    h.record_something(SAM, LAPTOP);
    let before = h.count("audit_log");
    h.sql()
        .execute_batch("ALTER TABLE record_holds RENAME TO lost")
        .expect("lose");
    h.at(T0 + YEAR + DAY);
    assert!(prune_entries(&h.state).is_err());
    assert_eq!(
        (h.count("tamper_events"), h.count("audit_log")),
        (1, before)
    );
    assert_eq!(h.count("removed_log_entries"), 0);
}

#[test]
fn after_an_update_nothing_ends_before_everybody_was_told_for_14_days() {
    let h = harness();
    h.record_something(SAM, LAPTOP);
    h.at(T0 + 2 * YEAR);
    let h = h.after_an_update();
    h.add_channel(true);
    h.add_channel(false);
    assert_eq!(h.days(KeptData::Entries), (None, None));
    assert!(delete_on_schedule(&h.state));
    assert_eq!(h.count("tamper_events"), 1);
    // Nobody knows whether the earlier version deleted time in apps.
    let deleted = h.state.db.entries_deleted(SAM).expect("dates");
    assert_eq!(deleted.time_in_apps, None);
    assert_eq!(deleted.events.expect("known").before, None);

    let told_at = T0 + 2 * YEAR;
    h.queued();
    let tell = tokio::runtime::Runtime::new().expect("runtime");
    tell.block_on(async { h.take_over() });
    assert_eq!(h.queued(), [SHORTER]);
    for data in KeptData::ALL {
        let (days, next) = h.days(data);
        assert_eq!(
            (days, next.map(|next| next.1)),
            (None, Some(told_at + 14 * DAY))
        );
    }
    h.at(told_at + 14 * DAY - 1);
    h.take_over();
    assert!(delete_on_schedule(&h.state));
    assert_eq!(h.count("tamper_events"), 1);
    h.at(told_at + 14 * DAY);
    h.take_over();
    assert_eq!(h.days(KeptData::Entries), (Some(365), None));
    assert!(delete_on_schedule(&h.state));
    assert_eq!(h.count("tamper_events"), 0);
    let deleted = h.state.db.entries_deleted(SAM).expect("dates");
    assert!(deleted.time_in_apps.expect("known now").before.is_some());
    // It applies without another message.
    assert_eq!(h.queued(), Vec::<String>::new());
}

#[tokio::test]
async fn a_shorter_time_waits_through_restarts_and_a_longer_one_does_not() {
    let mut h = harness();
    h.take_over();
    h.add_channel(true);
    let days = |h: &Harness| h.days(KeptData::Entries);
    assert_eq!(days(&h), (Some(365), None));
    h.restart_with(200);
    h.take_over();
    assert_eq!(h.queued(), [SHORTER]);
    assert_eq!(days(&h), (Some(365), Some((200, T0 + 14 * DAY))));
    // A restart with the same time changes nothing.
    h.at(T0 + 5 * DAY);
    h.restart_with(200);
    h.take_over();
    assert_eq!(h.queued(), Vec::<String>::new());
    assert_eq!(days(&h), (Some(365), Some((200, T0 + 14 * DAY))));
    // Another time starts the wait anew, also one that is less short.
    h.restart_with(300);
    h.take_over();
    assert_eq!(h.queued(), [SHORTER]);
    assert_eq!(days(&h), (Some(365), Some((300, T0 + 19 * DAY))));
    // Set back, nothing comes, and everybody hears that.
    h.at(T0 + 10 * DAY);
    h.restart_with(365);
    h.take_over();
    assert_eq!(h.queued(), [STAY]);
    assert_eq!(days(&h), (Some(365), None));
    h.at(T0 + 30 * DAY);
    h.take_over();
    assert_eq!(days(&h), (Some(365), None));
    h.restart_with(700);
    h.take_over();
    assert_eq!(h.queued(), Vec::<String>::new());
    assert_eq!(days(&h), (Some(700), None));
    let actions =
        h.texts("SELECT action FROM audit_log WHERE action GLOB 'END_DATE_*' ORDER BY id");
    assert_eq!(
        actions,
        [
            "END_DATE_CHANGE_ANNOUNCED",
            "END_DATE_CHANGE_ANNOUNCED",
            "END_DATE_CHANGE_DROPPED",
            "END_DATE_CHANGED"
        ]
    );
}

#[test]
fn time_in_which_the_server_was_off_does_not_count() {
    let mut h = harness();
    h.take_over();
    h.restart_with(200);
    h.take_over();
    h.sql()
        .execute(
            "INSERT INTO server_outages (started_at, ended_at) VALUES (?1, ?2)",
            [T0 + DAY, T0 + 11 * DAY].map(|ts| i64::try_from(ts).expect("time")),
        )
        .expect("outage");
    h.at(T0 + 20 * DAY);
    h.take_over();
    assert_eq!(
        h.days(KeptData::Entries),
        (Some(365), Some((200, T0 + 24 * DAY)))
    );
    h.at(T0 + 24 * DAY);
    h.take_over();
    assert_eq!(h.days(KeptData::Entries), (Some(200), None));
}

#[test]
fn after_a_longer_time_the_lists_still_say_what_is_gone() {
    let mut h = harness();
    h.restart_with(180);
    h.take_over();
    h.record_something(SAM, LAPTOP);
    h.at(T0 + 200 * DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    let gone = h.state.db.entries_deleted(SAM).expect("dates");
    h.restart_with(700);
    h.take_over();
    assert!(!prune_entries(&h.state).expect("prune"));
    assert_eq!(h.state.db.entries_deleted(SAM).expect("dates"), gone);
}

#[test]
fn a_time_that_is_lost_deletes_nothing() {
    let h = harness();
    h.take_over();
    h.record_something(SAM, LAPTOP);
    h.sql()
        .execute_batch("DELETE FROM kept_times")
        .expect("lose");
    h.at(T0 + YEAR + DAY);
    assert!(take_over_end_dates(&h.state).is_err());
    assert!(!delete_on_schedule(&h.state));
    assert_eq!(h.count("tamper_events"), 1);
}

#[tokio::test]
async fn every_list_says_from_when_on_it_is_complete() {
    let mut h = harness();
    h.take_over();
    h.record_something(SAM, LAPTOP);
    let lists = [
        (PAT, "mod/events".to_owned()),
        (PAT, "mod/audit".to_owned()),
        (PAT, format!("mod/users/{SAM}/check-ins")),
        (PAT, format!("mod/users/{SAM}/block-suggestions")),
        (SAM, format!("user/{SAM}/block-suggestions")),
    ];
    for (caller, path) in &lists {
        assert_eq!(h.get(caller, path).await.0, "none");
    }
    h.at(T0 + YEAR + DAY);
    assert!(prune_entries(&h.state).expect("prune"));
    h.restart_with(200);
    h.take_over();
    let before = T0 + DAY;
    for (caller, path) in &lists {
        assert_eq!(h.get(caller, path).await.0, before.to_string());
    }
    let (_, summary) = h.get(SAM, &format!("user/{SAM}/summary")).await;
    assert_eq!(
        summary["entries_deleted"]["events"],
        json!({ "before": before })
    );
    assert_eq!(
        summary["entries_deleted"]["time_in_apps"],
        json!({ "before": null })
    );
    let next = json!({ "days": 200, "from": T0 + YEAR + 15 * DAY });
    let waiting = json!({ "data": "entries", "days": 365, "next": next });
    assert_eq!(summary["kept_times"][2], waiting);
    let (_, dashboard) = h.get(PAT, "mod/dashboard").await;
    assert_eq!(dashboard["kept_times"][2], waiting);
    // Those of Sam and Alex, and of nobody else.
    assert_eq!(
        dashboard["entries_deleted"].as_array().map(Vec::len),
        Some(2)
    );

    h.sql()
        .execute("DELETE FROM entry_deletions WHERE user_id = 'usr_alex'", [])
        .expect("lose");
    assert_eq!(h.get(PAT, "mod/events").await.0, "unknown");
}
