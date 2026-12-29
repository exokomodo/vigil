//! Heartbeats and ended credentials are deleted on schedule. Nothing that is computed from heartbeats changes, nothing
//! that is still valid goes, and the server says what was deleted.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::OfflineSecret;
use vigil_server::clock::ManualServerClock;
use vigil_server::cross_check;
use vigil_server::db::{
    DEFAULT_ORGANIZATION, Database, DbError, NewDevice, NewHeartbeat, TamperEventRecord,
};
use vigil_server::deadman::{spawn_deadman_scheduler, sweep_deadman_switch};
use vigil_server::end_dates::{prune_ended_credentials, prune_heartbeats};
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// 2026-12-20 08:00 UTC.
const T0: u64 = 1_797_753_600;
const ALLY: &str = "mod_ally";
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const ALEX_DEVICE: &str = "dev_alex";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn harness(retention_days: u32) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("create");
    let password = Uuid::new_v4().to_string();
    db.create_moderator(ALLY, ALLY, ALLY, &password, ALLY, ALLY, T0)
        .expect("moderator");
    for (user, devices) in [(SAM, vec![LAPTOP, PHONE]), (ALEX, vec![ALEX_DEVICE])] {
        db.create_user(user, user, None, T0).expect("user");
        db.assign_moderator(ALLY, user, "primary", T0)
            .expect("assign");
        for id in devices {
            db.create_device(&NewDevice {
                id,
                user_id: user,
                name: id,
                platform: "linux",
                device_pk_b64: "",
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: HOUR,
                enrolled_at: T0,
            })
            .expect("device");
        }
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let mut state = AppState::new(db).with_heartbeat_retention_days(retention_days);
    state.clock = clock.clone();
    Harness {
        state: Arc::new(state),
        clock,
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

    fn at(&self, ts: u64) {
        self.clock.set(ts);
    }

    /// Accept a heartbeat now, as the route does.
    fn heartbeat(&self, device: &str, seq: u64) {
        let now = self.state.clock.now_unix_ts();
        let health = json!({
            "dns_proxy_active": true,
            "network_filter_active": seq.is_multiple_of(2),
            "device_owner_or_mdm_active": true,
            "clock_verified": true,
            "local_ai_state": "disabled",
        })
        .to_string();
        let counters = json!({
            "dns_queries_total": seq,
            "dns_blocked": 0,
            "sni_blocked": 0,
            "bypass_attempts_blocked": 0,
        })
        .to_string();
        let heartbeat = NewHeartbeat {
            device_id: device,
            seq,
            device_unix_ts: now,
            received_at: now,
            monotonic_uptime_sec: 100 + seq,
            active_policy_version: 0,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: &health,
            counters_json: &counters,
            deadman_state: "healthy",
            heartbeat_grace_sec: None,
        };
        self.state
            .db
            .in_transaction(|tx| {
                assert!(tx.record_heartbeat(&heartbeat)?);
                tx.record_heartbeat_gap(&heartbeat, 900)?;
                tx.record_analysis_gap(&heartbeat, "disabled")
            })
            .expect("heartbeat");
    }

    fn offline_code_used(&self, id: &str, seq: u64, event_ts: u64) {
        let event = TamperEventRecord {
            id: id.to_owned(),
            device_id: LAPTOP.to_owned(),
            seq,
            event_ts,
            received_at: self.state.clock.now_unix_ts(),
            severity: "WARN".to_owned(),
            kind: "OFFLINE_UNLOCK_USED".to_owned(),
            metadata_json: json!({ "action": "PAUSE_1H" }).to_string(),
        };
        self.state
            .db
            .in_transaction(|tx| tx.record_device_event(&event))
            .expect("event");
    }

    /// The numbers of the stored heartbeats of a device.
    fn stored(&self, device: &str) -> Vec<i64> {
        self.sql()
            .prepare("SELECT seq FROM heartbeats WHERE device_id = ?1 ORDER BY seq")
            .expect("prepare")
            .query_map([device], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("numbers")
    }

    /// What the server says about the deleted heartbeats of a device.
    fn deleted(&self, device: &str) -> Value {
        let device = self.state.db.get_device(device).expect("device");
        serde_json::to_value(device).expect("json")["heartbeats_deleted"].clone()
    }

    fn prune(&self) -> usize {
        prune_heartbeats(&self.state).expect("prune")
    }

    /// Everything that is worked out from heartbeats.
    fn computed(&self) -> Vec<String> {
        let db = &self.state.db;
        let now = self.state.clock.now_unix_ts();
        let mut computed = vec![
            format!("{:?}", db.list_gaps_for_user(SAM, None, 100, now)),
            format!("{:?}", db.summarize_gaps(SAM, T0, now)),
            format!("{:?}", db.summarize_pauses(SAM, T0, now)),
            format!("{:?}", db.running_pauses(SAM, now)),
            format!("{:?}", db.weekly_time_use(SAM, None, now)),
            format!("{:?}", db.findings_between(SAM, T0, now)),
        ];
        for device in [LAPTOP, PHONE] {
            let mut shown = db.get_device(device).expect("device").expect("known");
            shown.offline_secret_enc.clear();
            shown.heartbeats_deleted = None;
            computed.push(format!("{shown:?}"));
            computed.push(format!("{:?}", db.last_health_flags(device)));
        }
        assert!(computed.iter().all(|c| !c.starts_with("Err")));
        computed
    }
}

/// A laptop that is silent for a while, uses offline codes, loses heartbeats, is silent for more than 90 days and
/// comes back. Returns what the server computes on the way.
async fn history(prune: bool) -> Vec<Vec<String>> {
    let h = harness(90);
    let mut seen = Vec::new();
    let mut deleted = 0;
    for seq in 1..=4 {
        h.at(T0 + seq * 900);
        h.heartbeat(LAPTOP, seq);
        h.heartbeat(PHONE, seq);
    }
    // The device says that the codes were used long ago, so only the heartbeat before says when.
    h.at(T0 + 5 * 900);
    h.heartbeat(LAPTOP, 5);
    h.offline_code_used("evt_1", 5, 0);
    h.at(T0 + 10 * DAY);
    h.heartbeat(LAPTOP, 9);
    h.offline_code_used("evt_2", 9, 0);
    h.at(T0 + 10 * DAY + 900);
    h.heartbeat(LAPTOP, 12);

    let mut step = |h: &Harness, at: u64| {
        h.at(at);
        h.state.db.update_open_gaps(at).expect("gaps");
        if prune {
            deleted += h.prune();
        }
    };
    for days in [20, 95, 101, 102, 140] {
        step(&h, T0 + days * DAY);
        sweep_deadman_switch(&h.state).await.expect("sweep");
        cross_check::sweep(&h.state).expect("cross-check");
        seen.push(h.computed());
    }
    for (seq, after) in [(13, 0), (14, 900), (17, 1_800)] {
        step(&h, T0 + 150 * DAY + after);
        h.heartbeat(LAPTOP, seq);
        sweep_deadman_switch(&h.state).await.expect("sweep");
        cross_check::sweep(&h.state).expect("cross-check");
        seen.push(h.computed());
    }
    // An event from before the silence that arrives after a further heartbeat.
    h.offline_code_used("evt_3", 12, 0);
    step(&h, T0 + 150 * DAY + 2_700);
    seen.push(h.computed());
    assert_eq!(deleted > 0, prune);
    seen
}

#[tokio::test]
async fn deleting_heartbeats_changes_nothing_that_is_computed_from_them() {
    let (kept, pruned) = (history(false).await, history(true).await);
    assert_eq!(kept.len(), pruned.len());
    for (kept, pruned) in kept.iter().flatten().zip(pruned.iter().flatten()) {
        assert!(kept == pruned, "a computed value changed");
    }
    // The history does have a silence with a code used in it, so that there is something to change.
    assert!(kept[0][0].contains("Pause"));
}

#[test]
fn a_heartbeat_goes_after_the_retention_period_and_the_latest_stays() {
    let h = harness(90);
    for seq in 1..=3 {
        h.at(T0 + seq * HOUR);
        h.heartbeat(LAPTOP, seq);
    }
    h.at(T0 + 80 * DAY);
    h.heartbeat(ALEX_DEVICE, 1);
    h.heartbeat(ALEX_DEVICE, 2);
    assert_eq!(h.deleted(LAPTOP), json!({ "before": null }));

    // Heartbeat 1 ends when heartbeat 2 is 90 days old, because until then it is the start of what followed.
    h.at(T0 + 2 * HOUR + 90 * DAY);
    assert_eq!(h.prune(), 0);
    assert_eq!(h.deleted(LAPTOP), json!({ "before": null }));
    h.clock.advance(1);
    assert_eq!(h.prune(), 1);
    assert_eq!(h.stored(LAPTOP), [2, 3]);
    assert_eq!(h.deleted(LAPTOP), json!({ "before": T0 + 2 * HOUR + 1 }));

    h.clock.advance(5 * DAY);
    assert_eq!(h.prune(), 1);
    assert_eq!(h.stored(LAPTOP), [3]);
    let last = h.deleted(LAPTOP);
    h.clock.advance(400 * DAY);
    assert_eq!(h.prune(), 1);
    assert_eq!(h.stored(LAPTOP), [3]);
    // Nothing more was deleted of the laptop. The other device is another person's and had its own date.
    assert_eq!(h.deleted(LAPTOP), last);
    assert_eq!(h.stored(ALEX_DEVICE), [2]);
    assert_eq!(h.deleted(PHONE), json!({ "before": null }));
}

#[test]
fn another_persons_heartbeats_stay() {
    let h = harness(90);
    h.heartbeat(LAPTOP, 1);
    h.heartbeat(LAPTOP, 2);
    h.at(T0 + 91 * DAY);
    h.heartbeat(ALEX_DEVICE, 1);
    h.heartbeat(ALEX_DEVICE, 2);
    assert_eq!(h.prune(), 1);
    assert_eq!(h.stored(ALEX_DEVICE), [1, 2]);
    assert_eq!(h.deleted(ALEX_DEVICE), json!({ "before": null }));
}

#[test]
fn heartbeats_that_the_cross_checks_look_at_stay() {
    let mut h = harness(30);
    let rules = vigil_core::CrossCheckRules::from_toml("version = 1\nlookback_hours = 744\n")
        .expect("rules");
    let state = Arc::get_mut(&mut h.state).expect("only owner");
    state.cross_check_rules = Arc::new(rules);
    h.heartbeat(LAPTOP, 1);
    h.heartbeat(LAPTOP, 2);
    h.at(T0 + 31 * DAY);
    assert_eq!(h.prune(), 0);
    h.clock.advance(1);
    assert_eq!(h.prune(), 1);
}

#[test]
fn only_heartbeats_are_deleted_with_them() {
    let h = harness(90);
    h.heartbeat(LAPTOP, 1);
    h.offline_code_used("evt_1", 1, T0);
    h.at(T0 + DAY);
    h.heartbeat(LAPTOP, 2);
    h.heartbeat(LAPTOP, 3);
    let kept = ["tamper_events", "audit_log", "gaps", "analysis_gaps"];
    let before = kept.map(|table| h.count(table));
    h.at(T0 + 400 * DAY);
    assert!(h.prune() > 0);
    prune_ended_credentials(&h.state).expect("credentials");
    assert_eq!(kept.map(|table| h.count(table)), before);
}

/// `ended_at` is when each of the credentials with this name ends.
fn create_credentials(h: &Harness, name: &str, user: &str, ended_at: u64) {
    let db = &h.state.db;
    let raw = |kind: &str| format!("{name}_{kind}");
    db.create_moderator_session(&raw("mod"), ALLY, T0, ended_at)
        .expect("session");
    db.create_user_session(&raw("user"), user, T0, ended_at)
        .expect("session");
    db.create_user_login_code(&raw("code"), user, ALLY, T0, ended_at)
        .expect("code");
    db.create_enrollment_token(&raw("token"), user, ALLY, "TIER_2_HARDENED", ended_at)
        .expect("token");
    h.sql()
        .execute(
            "INSERT INTO organization_setup_tokens (token_hash, organization_id, expires_at)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![
                name,
                DEFAULT_ORGANIZATION,
                i64::try_from(ended_at).expect("time")
            ],
        )
        .expect("setup token");
    h.sql()
        .execute_batch(&format!(
            "INSERT OR IGNORE INTO operators (id, name, password_hash, created_at)
             VALUES ('op_1', 'op', '', 0);
             INSERT INTO operator_sessions (token_hash, operator_id, created_at, expires_at)
             VALUES ('{name}', 'op_1', 0, {ended_at});"
        ))
        .expect("operator session");
}

const CREDENTIALS: [&str; 6] = [
    "moderator_sessions",
    "user_sessions",
    "operator_sessions",
    "user_login_codes",
    "enrollment_tokens",
    "organization_setup_tokens",
];

#[test]
fn credentials_go_30_days_after_they_expired_and_valid_ones_stay() {
    let h = harness(90);
    let valid_until = T0 + 60 * DAY;
    create_credentials(&h, "ended", SAM, T0 + HOUR);
    create_credentials(&h, "valid", ALEX, valid_until);
    h.at(T0 + HOUR + 30 * DAY);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 0);
    h.clock.advance(1);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 6);
    assert_eq!(CREDENTIALS.map(|table| h.count(table)), [1; 6]);

    h.at(valid_until);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 0);
    let db = &h.state.db;
    let is_in = |found: Result<bool, DbError>| assert!(found.expect("query"));
    is_in(
        db.authenticate_session("valid_mod", valid_until)
            .map(|m| m.is_some()),
    );
    is_in(
        db.authenticate_user_session("valid_user", valid_until)
            .map(|u| u.is_some()),
    );
    is_in(
        db.usable_enrollment_token("valid_token", valid_until)
            .map(|_| true),
    );
    is_in(
        db.in_transaction(|tx| {
            tx.redeem_user_login_code("valid_code", "new", valid_until, valid_until + DAY)
        })
        .map(|u| u.is_some()),
    );
}

#[test]
fn a_used_code_and_token_go_30_days_after_their_use() {
    let h = harness(90);
    let db = &h.state.db;
    let far = T0 + 365 * DAY;
    db.create_user_login_code("code", SAM, ALLY, T0, far)
        .expect("code");
    db.create_enrollment_token("token", SAM, ALLY, "TIER_2_HARDENED", far)
        .expect("token");
    let used_at = T0 + DAY;
    db.in_transaction(|tx| tx.redeem_user_login_code("code", "session", used_at, far))
        .expect("redeem")
        .expect("usable");
    db.consume_enrollment_token("token", used_at)
        .expect("consume");
    h.at(used_at + 30 * DAY);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 0);
    h.clock.advance(1);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 2);
    // The session that the code opened is still valid.
    let user = db
        .authenticate_user_session("session", h.state.clock.now_unix_ts())
        .expect("query");
    assert!(user.is_some());
}

#[test]
fn a_token_stays_while_it_is_the_only_trace_of_who_enrolled_a_device() {
    let h = harness(90);
    let db = &h.state.db;
    db.create_enrollment_token("token", SAM, ALLY, "TIER_2_HARDENED", T0 + DAY)
        .expect("token");
    // The devices were enrolled at the same moment and have no pin.
    db.consume_enrollment_token("token", T0).expect("consume");
    h.at(T0 + 400 * DAY);
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 0);
    for device in [LAPTOP, PHONE] {
        h.sql()
            .execute(
                "INSERT INTO device_moderator_pins VALUES (?1, ?2, ?2, 0)",
                [device, ALLY],
            )
            .expect("pin");
    }
    assert_eq!(prune_ended_credentials(&h.state).expect("prune"), 1);
}

#[tokio::test]
async fn the_devices_of_both_pages_say_what_was_deleted_or_that_nobody_knows() {
    let h = harness(90);
    h.heartbeat(LAPTOP, 1);
    h.heartbeat(LAPTOP, 2);
    h.at(T0 + 100 * DAY);
    assert_eq!(h.prune(), 1);
    h.sql()
        .execute(
            "DELETE FROM heartbeat_deletions WHERE device_id = ?1",
            [PHONE],
        )
        .expect("lose the date");
    let now = h.state.clock.now_unix_ts();
    h.state
        .db
        .create_moderator_session("mod", ALLY, now, now + DAY)
        .expect("session");
    h.state
        .db
        .create_user_session("sam", SAM, now, now + DAY)
        .expect("session");
    for (token, path) in [
        ("mod", "/api/v1/mod/devices".to_owned()),
        ("sam", format!("/api/v1/user/{SAM}/summary")),
    ] {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = build_app(Arc::clone(&h.state))
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let devices = body.get("devices").unwrap_or(&body);
        let of = |id: &str| {
            let devices = devices.as_array().expect("devices");
            let device = devices.iter().find(|d| d["id"] == id).expect("listed");
            device["heartbeats_deleted"].clone()
        };
        assert_eq!(of(LAPTOP), json!({ "before": T0 + 10 * DAY }));
        assert_eq!(of(PHONE), Value::Null);
    }
}

#[tokio::test]
async fn the_server_deletes_both_by_itself() {
    let h = harness(90);
    h.heartbeat(LAPTOP, 1);
    h.heartbeat(LAPTOP, 2);
    create_credentials(&h, "ended", SAM, T0 + HOUR);
    h.at(T0 + 91 * DAY);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&h.state), Duration::from_hours(1));
    let deleted = async {
        while h.count("heartbeats") > 1 || h.count("enrollment_tokens") > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(20), deleted).await;
    scheduler.abort();
    result.expect("the scheduler deletes both");
}

#[test]
fn the_server_does_not_start_with_a_time_that_is_too_short() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("vigil.db");
    for (option, days, range) in [
        ("--heartbeat-retention-days", "29", "30..=3650"),
        ("--entry-retention-days", "179", "180..=3650"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vigil-server"))
            .args([option, days, "--db"])
            .arg(&db)
            .output()
            .expect("run vigil-server");
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(option) && said.contains(range));
        assert!(!db.exists());
    }
}
