//! The gap ledger: every silent period is recorded once, explained only as far as the evidence goes, shown
//! to the moderator and the user, and never removed.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier,
    ServerKeypair, StarterProfileKind, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, build_starter_policy, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice, PolicyRecord, UnlockGrantRecord};
use vigil_server::deadman::{
    REMINDER_INTERVAL_SECS, TRAVEL_GRACE_SECS, spawn_deadman_scheduler, sweep_deadman_switch,
    update_gap_ledger,
};
use vigil_server::gaps::{AnalysisGap, Gap, GapCause, GapCover, GapGrant, GapKind, GapPage};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::pauses::PauseSummary;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const INTERVAL: u64 = 900;
const GRACE: u64 = 3_600;
const SWEEP: Duration = Duration::from_mins(1);

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
    db_path: PathBuf,
    master_key: [u8; 32],
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn seed(db: &Database, keypair: &DeviceKeypair) {
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.create_user_session(&format!("session_{id}"), id, T0, T0 + 86_400)
            .expect("user session");
    }
    for id in [ALLY, VIEWER, STRANGER] {
        db.create_moderator(id, id, id, &random(), id, id, T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 86_400)
            .expect("session");
    }
    for (id, user, role) in [
        (ALLY, SAM, "primary"),
        (VIEWER, SAM, "viewer"),
        (STRANGER, ALEX, "primary"),
    ] {
        db.assign_moderator(id, user, role, T0).expect("assign");
    }
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: GRACE,
        enrolled_at: T0,
    })
    .expect("device");
}

fn app_state(db: Database, clock: &Arc<ManualServerClock>) -> (Arc<AppState>, Arc<MemoryNotifier>) {
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher);
    (Arc::new(state), notifier)
}

/// A server that has just started, with one device enrolled.
fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    let master_key = generate_master_key();
    let db = Database::open(&db_path, master_key).expect("db");
    let keypair = DeviceKeypair::generate();
    seed(&db, &keypair);
    let clock = Arc::new(ManualServerClock::new(T0));
    let (state, notifier) = app_state(db, &clock);
    let h = Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        keypair,
        db_path,
        master_key,
        _dir: dir,
    };
    h.sweep_ledger();
    h
}

impl Harness {
    fn sweep_ledger(&self) {
        update_gap_ledger(&self.state, SWEEP).expect("ledger");
    }

    /// Let time pass while the server runs, as its scheduler would.
    async fn run_for(&self, secs: u64) {
        let end = self.clock.now_unix_ts() + secs;
        while self.clock.now_unix_ts() < end {
            let left = end - self.clock.now_unix_ts();
            self.clock.advance(left.min(SWEEP.as_secs()));
            self.sweep_ledger();
            sweep_deadman_switch(&self.state).await.expect("sweep");
        }
    }

    /// Stop the server for `secs`, then start another one on the same database.
    fn restart_after(&mut self, secs: u64) {
        self.clock.advance(secs);
        let db = Database::open(&self.db_path, self.master_key).expect("reopen");
        (self.state, self.notifier) = app_state(db, &self.clock);
        self.app = build_app(Arc::clone(&self.state));
        spawn_deadman_scheduler(Arc::clone(&self.state), SWEEP).abort();
    }

    async fn heartbeat(&self, seq: u64, uptime: u64) {
        self.heartbeat_with(seq, uptime, Vec::new()).await;
    }

    async fn heartbeat_with(&self, seq: u64, uptime: u64, events: Vec<TelemetryEvent>) {
        self.send_heartbeat(seq, uptime, events, HealthFlags::default())
            .await;
    }

    /// A heartbeat that reports content analysis as `state`, any text, or leaves it out.
    async fn heartbeat_analysis(&self, seq: u64, uptime: u64, state: Option<&str>) {
        let health_flags = HealthFlags {
            local_ai_state: state.map(|s| serde_json::from_value(json!(s)).expect("state")),
            ..HealthFlags::default()
        };
        self.send_heartbeat(seq, uptime, Vec::new(), health_flags)
            .await;
    }

    async fn send_heartbeat(
        &self,
        seq: u64,
        uptime: u64,
        events: Vec<TelemetryEvent>,
        health_flags: HealthFlags,
    ) {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: uptime,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags,
            counters_since_last: TelemetryCounters::default(),
            events,
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        let body = serde_json::to_vec(&signed).expect("body");
        let path = "/api/v1/heartbeat";
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        let request = Request::post(path)
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        assert_eq!(self.send(request).await.0, StatusCode::OK);
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn get(&self, path: &str, token: &str) -> Value {
        let (status, body) = self.request(Method::GET, path, Some(token)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        body
    }

    fn gaps(&self) -> Vec<Gap> {
        let now = self.clock.now_unix_ts();
        let page = self.state.db.list_gaps_for_user(SAM, None, 100, now);
        page.expect("gaps").gaps
    }

    fn analysis(&self) -> Vec<AnalysisGap> {
        let now = self.clock.now_unix_ts();
        let page = self.state.db.list_gaps_for_user(SAM, None, 100, now);
        page.expect("gaps").analysis
    }

    fn only_gap(&self) -> Gap {
        let mut gaps = self.gaps();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        gaps.remove(0)
    }

    fn state(&self) -> String {
        let device = self.state.db.get_device(LAPTOP).expect("db");
        device.expect("device").deadman_state
    }

    fn pauses(&self) -> PauseSummary {
        let now = self.clock.now_unix_ts();
        let summary = self.state.db.summarize_pauses(SAM, T0, now);
        summary.expect("pauses")
    }

    fn grant(&self, scope: &GrantScope, not_before: u64, expires_at: u64) -> String {
        let grant = UnlockGrantRecord {
            id: random(),
            device_id: LAPTOP.to_owned(),
            moderator_id: ALLY.to_owned(),
            scope_json: serde_json::to_string(scope).expect("scope"),
            reason: "test".to_owned(),
            not_before,
            expires_at,
            payload_jcs: "{}".to_owned(),
            moderator_key_id: ALLY.to_owned(),
            signature_b64: "sig".to_owned(),
            revoked_at: None,
            created_at: self.clock.now_unix_ts(),
        };
        self.state.db.insert_unlock_grant(&grant).expect("grant");
        grant.id
    }

    fn sqlite(&self) -> Connection {
        Connection::open(&self.db_path).expect("open")
    }
}

#[tokio::test]
async fn a_daemon_killed_for_twenty_minutes_leaves_one_closed_gap_with_a_cause() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.run_for(INTERVAL).await;
    h.heartbeat(2, INTERVAL).await;
    let killed_at = h.clock.now_unix_ts();

    h.run_for(960).await;
    assert_eq!(h.gaps(), []);
    h.run_for(60).await;
    let open = h.only_gap();
    assert_eq!((open.started_at, open.ended_at), (killed_at, None));
    assert_eq!((open.cause, open.duration_sec), (GapCause::Unknown, 1_020));

    h.run_for(180).await;
    h.heartbeat(3, 1).await;
    h.run_for(INTERVAL).await;
    h.heartbeat(4, INTERVAL + 1).await;

    let expected = Gap {
        id: open.id,
        device_id: LAPTOP.to_owned(),
        kind: GapKind::Silence,
        cause: GapCause::Restarted,
        started_at: killed_at,
        ended_at: Some(killed_at + 1_200),
        duration_sec: 1_200,
        server_down_sec: 0,
        ended_by_release: false,
        covered_by: None,
        grants: Vec::new(),
        skipped_heartbeats: Some(0),
        uptime_before_sec: Some(INTERVAL),
        uptime_after_sec: Some(1),
        findings: Vec::new(),
    };
    assert_eq!(h.only_gap(), expected);

    let missing = h.analysis();
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert_eq!(
        (missing[0].state.as_str(), missing[0].started_at),
        ("missing", T0)
    );
    let page = json!(GapPage {
        gaps: vec![expected],
        analysis: missing,
        older: 0,
        next_before: None,
        findings: Vec::new(),
    });
    let summary = json!({
        "gap_count": 1,
        "open_gap_count": 0,
        "sequence_gap_count": 0,
        "silent_sec": 1_200,
        "server_down_sec": 0,
    });
    let pauses = json!({ "paused_sec": 0, "travel_sec": 0, "unreadable_count": 0 });
    let sam = format!("session_{SAM}");
    for (path, token) in [
        (format!("/api/v1/mod/users/{SAM}/gaps"), ALLY),
        (format!("/api/v1/mod/users/{SAM}/gaps"), VIEWER),
        (format!("/api/v1/user/{SAM}/gaps"), sam.as_str()),
    ] {
        assert_eq!(h.get(&path, token).await, page);
    }
    let dashboard = h.get("/api/v1/mod/dashboard", ALLY).await;
    let digest = h
        .get(&format!("/api/v1/mod/users/{SAM}/digest"), ALLY)
        .await;
    let view = h.get(&format!("/api/v1/user/{SAM}/summary"), &sam).await;
    for shown in [&dashboard["digests"][0], &digest, &view] {
        assert_eq!(shown["gaps"], page);
        assert_eq!(shown["silence"], summary);
        assert_eq!(shown["pauses"], pauses);
    }
}

#[tokio::test]
async fn no_method_of_any_gap_route_removes_or_changes_a_gap() {
    let h = harness();
    h.run_for(1_200).await;
    h.heartbeat(1, 0).await;
    let before = h.gaps();
    let sam = format!("session_{SAM}");
    for (path, token) in [
        (format!("/api/v1/mod/users/{SAM}/gaps"), ALLY),
        (format!("/api/v1/user/{SAM}/gaps"), sam.as_str()),
    ] {
        for method in [Method::DELETE, Method::POST, Method::PUT, Method::PATCH] {
            let (status, _) = h.request(method, &path, Some(token)).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        }
        let one = format!("{path}/{}", before[0].id);
        let (status, _) = h.request(Method::DELETE, &one, Some(token)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(h.gaps(), before);
}

#[tokio::test]
async fn the_database_refuses_to_delete_or_rewrite_the_ledger() {
    let mut h = harness();
    h.restart_after(100);
    h.run_for(1_200).await;
    h.heartbeat(1, 0).await;
    h.run_for(1_200).await;
    let before = h.gaps();
    let ids: Vec<_> = before
        .iter()
        .map(|g| (g.id, g.ended_at.is_some()))
        .collect();
    assert_eq!(ids, [(2, false), (1, true)]);

    let insert = "INTO gaps (id, device_id, kind, started_at, detected_at, ended_at, after_seq)";
    let db = h.sqlite();
    for statement in [
        "DELETE FROM gaps".to_owned(),
        "DELETE FROM gaps WHERE id = 1".to_owned(),
        "DELETE FROM gaps WHERE id = 2".to_owned(),
        "UPDATE gaps SET cause = 'server_down' WHERE id = 1".to_owned(),
        "UPDATE gaps SET ended_at = NULL WHERE id = 1".to_owned(),
        "UPDATE gaps SET ended_at = ended_at + 1 WHERE id = 1".to_owned(),
        "UPDATE gaps SET cause = 'server_down' WHERE id = 2".to_owned(),
        "UPDATE gaps SET started_at = started_at + 600 WHERE id = 2".to_owned(),
        "UPDATE gaps SET started_at = 9e9, ended_at = 9e9 WHERE id = 2".to_owned(),
        "UPDATE gaps SET ended_at = 1 WHERE id = 2".to_owned(),
        "UPDATE OR REPLACE gaps SET id = 1, ended_at = 9e9 WHERE id = 2".to_owned(),
        format!("INSERT OR REPLACE {insert} VALUES (1, '{LAPTOP}', 'silence', 1, 1, 1, 0)"),
        format!("INSERT OR REPLACE {insert} VALUES (2, '{LAPTOP}', 'silence', 1, 1, 1, 0)"),
        format!("INSERT OR REPLACE {insert} VALUES (9, '{LAPTOP}', 'silence', 1, 1, NULL, 0)"),
        "DELETE FROM server_outages".to_owned(),
        "UPDATE server_outages SET started_at = 1".to_owned(),
        "INSERT OR REPLACE INTO server_outages VALUES (1, 1, 2)".to_owned(),
    ] {
        let refused = db.execute(&statement, []).expect_err(&statement);
        assert!(
            refused.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation),
            "{statement}: {refused}"
        );
    }
    assert_eq!(h.gaps(), before);
    let outages: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM server_outages WHERE ended_at - started_at = 100",
            [],
            |r| r.get(0),
        )
        .expect("outages");
    assert_eq!(outages, 1);
}

#[tokio::test]
async fn silence_during_server_downtime_is_attributed_to_the_server() {
    let mut h = harness();
    h.heartbeat(1, 0).await;
    h.run_for(600).await;
    h.restart_after(7_200);
    h.run_for(300).await;
    let open = h.only_gap();
    assert_eq!((open.ended_at, open.server_down_sec), (None, 7_200));
    h.heartbeat(2, 8_100).await;

    let gap = h.only_gap();
    assert_eq!(gap.cause, GapCause::ServerDown);
    assert_eq!((gap.duration_sec, gap.server_down_sec), (8_100, 7_200));
    let view = h
        .get(&format!("/api/v1/mod/users/{SAM}/digest"), ALLY)
        .await;
    assert_eq!(view["silence"]["silent_sec"], 900);
    assert_eq!(view["silence"]["server_down_sec"], 7_200);

    let events = h.state.db.list_tamper_events_for_user(SAM, 10);
    let events = events.expect("events");
    assert_eq!(events.len(), 1);
    let metadata: Value = serde_json::from_str(&events[0].metadata_json).expect("metadata");
    assert_eq!(metadata["server_down_sec"], 7_200);
}

#[tokio::test]
async fn a_heartbeat_right_after_a_restart_finds_the_downtime_already_recorded() {
    let mut h = harness();
    h.heartbeat(1, 0).await;
    h.restart_after(3_000);
    h.heartbeat(2, 3_000).await;
    let gap = h.only_gap();
    assert_eq!(gap.cause, GapCause::ServerDown);
    assert_eq!(gap.server_down_sec, 3_000);
}

#[tokio::test]
async fn server_downtime_does_not_excuse_a_device_that_was_silent_around_it() {
    let mut h = harness();
    h.heartbeat(1, 5_000).await;
    h.run_for(1_800).await;
    h.restart_after(600);
    h.heartbeat(2, 10).await;
    let gap = h.only_gap();
    assert_eq!(gap.cause, GapCause::Restarted);
    assert_eq!((gap.duration_sec, gap.server_down_sec), (2_400, 600));
}

#[tokio::test]
async fn a_server_that_was_suspended_does_not_blame_the_device() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.clock.advance(5_000);
    h.heartbeat(2, 5_000).await;
    assert_eq!(h.only_gap().cause, GapCause::ServerDown);
    h.sweep_ledger();
    assert_eq!(h.only_gap().server_down_sec, 5_000);
    let down = h.state.db.server_down_secs(T0, T0 + 5_000);
    assert_eq!(down.expect("outages"), 5_000);
}

#[tokio::test]
async fn a_grant_is_the_cause_only_if_it_covered_the_gap_and_the_client_kept_running() {
    for (scope, cover, cause) in [
        (
            GrantScope::TravelWindow,
            GapCover::TravelWindow,
            GapCause::TravelWindow,
        ),
        (GrantScope::PauseFiltering, GapCover::Pause, GapCause::Pause),
        (
            GrantScope::CaptivePortalBypass,
            GapCover::Pause,
            GapCause::Pause,
        ),
    ] {
        let h = harness();
        h.grant(&scope, T0, T0 + 5_000);
        h.heartbeat(1, 0).await;
        h.run_for(2_000).await;
        h.heartbeat(2, 2_000).await;
        h.run_for(2_000).await;
        h.heartbeat(3, 5).await;
        h.run_for(2_000).await;
        h.heartbeat(4, 2_005).await;

        let seen: Vec<_> = h.gaps().iter().map(|g| (g.cause, g.covered_by)).collect();
        assert_eq!(
            seen,
            [
                (GapCause::Disconnected, None),
                (GapCause::Restarted, Some(cover)),
                (cause, Some(cover)),
            ]
        );
    }
}

#[tokio::test]
async fn a_grant_issued_during_the_silence_does_not_explain_it() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.run_for(1_200).await;
    let id = h.grant(&GrantScope::TravelWindow, T0, T0 + 90_000);
    h.run_for(600).await;
    h.heartbeat(2, 1_800).await;
    let gap = h.only_gap();
    assert_eq!((gap.cause, gap.covered_by), (GapCause::Disconnected, None));
    assert_eq!(gap.grants, [label(GapCover::TravelWindow, Some(&id), 600)]);
}

#[tokio::test]
async fn skipped_sequence_numbers_are_recorded_even_without_silence() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.run_for(60).await;
    h.heartbeat(2, 60).await;
    assert_eq!(h.gaps(), []);
    h.run_for(60).await;
    h.heartbeat(6, 120).await;
    let gap = h.only_gap();
    assert_eq!(gap.kind, GapKind::Sequence);
    assert_eq!(gap.skipped_heartbeats, Some(3));
    assert_eq!((gap.duration_sec, gap.cause), (60, GapCause::Disconnected));

    let view = h
        .get(&format!("/api/v1/mod/users/{SAM}/digest"), ALLY)
        .await;
    assert_eq!(view["silence"]["gap_count"], 0);
    assert_eq!(view["silence"]["sequence_gap_count"], 1);
}

#[tokio::test]
async fn the_policy_that_the_last_heartbeat_was_answered_with_sets_the_interval() {
    let h = harness();
    let policy = build_starter_policy(
        StarterProfileKind::Strict,
        "pol_strict".to_owned(),
        SAM,
        None,
        T0,
        30,
    );
    assert_eq!(policy.enforcement.heartbeat_interval_sec, 300);
    h.heartbeat(1, 0).await;
    h.state
        .db
        .insert_policy(&PolicyRecord {
            id: policy.policy_id.clone(),
            user_id: SAM.to_owned(),
            device_id: None,
            version: policy.policy_version,
            payload_jcs: serde_json::to_string(&policy).expect("policy"),
            payload_sha256: String::new(),
            moderator_key_id: ALLY.to_owned(),
            signature_b64: String::new(),
            created_at: T0,
        })
        .expect("publish");
    h.run_for(900).await;
    h.heartbeat(2, 900).await;
    assert_eq!(h.gaps(), []);
    h.run_for(360).await;
    h.heartbeat(3, 1_260).await;
    assert_eq!(h.gaps(), []);
    h.run_for(420).await;
    assert_eq!(h.only_gap().duration_sec, 420);
}

#[tokio::test]
async fn a_missing_device_is_reported_again_every_day_until_it_returns() {
    let h = harness();
    h.heartbeat(1, 0).await;
    let reports = |h: &Harness| h.notifier.snapshot().len();
    h.run_for(GRACE).await;
    assert_eq!(reports(&h), 0);
    h.run_for(60).await;
    assert_eq!(reports(&h), 1);
    h.run_for(REMINDER_INTERVAL_SECS - 60).await;
    assert_eq!(reports(&h), 1);
    h.run_for(60).await;
    assert_eq!(reports(&h), 2);
    let device = h.state.db.get_device(LAPTOP).expect("db").expect("device");
    assert_eq!(device.deadman_state, "missing");

    let now = h.clock.now_unix_ts();
    h.grant(
        &GrantScope::TravelWindow,
        now,
        now + 3 * REMINDER_INTERVAL_SECS,
    );
    h.run_for(REMINDER_INTERVAL_SECS - 60).await;
    assert_eq!(reports(&h), 2);
    assert_eq!(h.state(), "missing");
    h.run_for(60).await;
    assert_eq!(reports(&h), 3);
    assert_eq!(h.gaps().len(), 1);

    h.heartbeat(2, 0).await;
    h.run_for(GRACE).await;
    assert_eq!(reports(&h), 3);
    let kinds: Vec<_> = h
        .state
        .db
        .list_tamper_events_for_user(SAM, 10)
        .expect("events")
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, ["CRITICAL_DEADMAN"; 3]);
}

#[tokio::test]
async fn a_release_ends_the_gap_and_no_further_one_opens() {
    let h = harness();
    h.run_for(1_200).await;
    let released_at = h.clock.advance(30);
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(released_at))
        .expect("release");
    h.run_for(5_000).await;
    let gap = h.only_gap();
    assert_eq!(gap.ended_at, Some(released_at));
    assert!(gap.ended_by_release);
    assert_eq!(gap.cause, GapCause::Unknown);
    assert_eq!(gap.skipped_heartbeats, None);
}

#[tokio::test]
async fn older_gaps_are_listed_by_page_and_open_ones_always_come_first() {
    let h = harness();
    for seq in 1..=12 {
        h.heartbeat(seq * 2, 0).await;
    }
    h.run_for(1_200).await;
    let path = format!("/api/v1/user/{SAM}/summary");
    let token = format!("session_{SAM}");
    let page: GapPage =
        serde_json::from_value(h.get(&path, &token).await["gaps"].clone()).expect("page");
    let ids: Vec<_> = page.gaps.iter().map(|g| g.id).collect();
    assert_eq!(ids, [13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3]);
    assert_eq!((page.older, page.next_before), (2, Some(3)));

    let path = format!("/api/v1/user/{SAM}/gaps?before=3");
    let page: GapPage = serde_json::from_value(h.get(&path, &token).await).expect("page");
    let ids: Vec<_> = page.gaps.iter().map(|g| g.id).collect();
    assert_eq!(ids, [2, 1]);
    assert_eq!((page.older, page.next_before), (0, None));
}

fn stretch(id: u64, state: &str, started_at: u64, ended_at: Option<u64>, now: u64) -> AnalysisGap {
    AnalysisGap {
        id,
        device_id: LAPTOP.to_owned(),
        state: state.to_owned(),
        started_at,
        ended_at,
        duration_sec: ended_at.unwrap_or(now) - started_at,
        ended_by_release: false,
    }
}

#[tokio::test]
async fn content_analysis_that_does_not_run_is_recorded_until_it_runs_again() {
    let h = harness();
    h.heartbeat_analysis(1, 0, Some("running")).await;
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(2, INTERVAL, Some("running")).await;
    assert_eq!(h.analysis(), []);

    let last_running = h.clock.now_unix_ts();
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(3, 2 * INTERVAL, Some("paused_battery"))
        .await;
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(4, 3 * INTERVAL, Some("paused_battery"))
        .await;
    let now = h.clock.now_unix_ts();
    assert_eq!(
        h.analysis(),
        [stretch(1, "paused_battery", last_running, None, now)]
    );

    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(5, 4 * INTERVAL, Some("failed")).await;
    let failed = h.clock.now_unix_ts();
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(6, 5 * INTERVAL, Some("running")).await;
    let back = h.clock.now_unix_ts();
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(7, 6 * INTERVAL, Some("running")).await;
    let now = h.clock.now_unix_ts();
    assert_eq!(
        h.analysis(),
        [
            stretch(2, "failed", failed, Some(back), now),
            stretch(1, "paused_battery", last_running, Some(failed), now),
        ]
    );
    assert_eq!(h.gaps(), []);
}

#[tokio::test]
async fn a_missing_or_unknown_analysis_state_is_recorded_and_not_taken_as_running() {
    let h = harness();
    h.heartbeat_analysis(1, 0, None).await;
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(2, INTERVAL, Some("dreaming")).await;
    let second = h.clock.now_unix_ts();
    h.run_for(INTERVAL).await;
    h.heartbeat_analysis(3, 2 * INTERVAL, Some("disabled"))
        .await;
    let third = h.clock.now_unix_ts();
    assert_eq!(
        h.analysis(),
        [
            stretch(3, "disabled", third, None, third),
            stretch(2, "unrecognized", second, Some(third), third),
            stretch(1, "missing", T0, Some(second), third),
        ]
    );
}

#[tokio::test]
async fn a_release_ends_the_analysis_stretch_and_the_database_keeps_it() {
    let h = harness();
    h.heartbeat_analysis(1, 0, Some("disabled")).await;
    let released_at = h.clock.advance(30);
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(released_at))
        .expect("release");
    h.run_for(120).await;
    let stretches = h.analysis();
    assert_eq!(
        stretches,
        [AnalysisGap {
            ended_by_release: true,
            ..stretch(1, "disabled", T0, Some(released_at), released_at)
        }]
    );
    let path = format!("/api/v1/mod/users/{SAM}/gaps");
    assert_eq!(h.get(&path, ALLY).await["analysis"], json!(stretches));

    let insert = "INTO analysis_gaps (id, device_id, state, started_at, ended_at)";
    let db = h.sqlite();
    for statement in [
        "DELETE FROM analysis_gaps".to_owned(),
        "UPDATE analysis_gaps SET ended_at = NULL WHERE id = 1".to_owned(),
        "UPDATE analysis_gaps SET ended_at = ended_at + 1 WHERE id = 1".to_owned(),
        "UPDATE analysis_gaps SET state = 'running' WHERE id = 1".to_owned(),
        format!("INSERT OR REPLACE {insert} VALUES (1, '{LAPTOP}', 'running', 1, 1)"),
    ] {
        let refused = db.execute(&statement, []).expect_err(&statement);
        assert!(
            refused.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation),
            "{statement}: {refused}"
        );
    }
    let open = format!("INSERT {insert} VALUES (NULL, '{LAPTOP}', 'failed', 1, NULL)");
    db.execute(&open, []).expect("the first open stretch");
    let refused = db.execute(&open, []).expect_err("a second open stretch");
    assert_eq!(
        refused.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
}

#[tokio::test]
async fn gap_routes_refuse_everyone_else() {
    let h = harness();
    h.run_for(1_200).await;
    let mod_path = format!("/api/v1/mod/users/{SAM}/gaps");
    let user_path = format!("/api/v1/user/{SAM}/gaps");
    let (sam, alex) = (format!("session_{SAM}"), format!("session_{ALEX}"));
    for (path, token, status) in [
        (&mod_path, None, StatusCode::UNAUTHORIZED),
        (&mod_path, Some("nobody"), StatusCode::UNAUTHORIZED),
        (&mod_path, Some(sam.as_str()), StatusCode::UNAUTHORIZED),
        (&mod_path, Some(STRANGER), StatusCode::FORBIDDEN),
        (&user_path, None, StatusCode::UNAUTHORIZED),
        (&user_path, Some(ALLY), StatusCode::UNAUTHORIZED),
        (&user_path, Some(alex.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (got, body) = h.request(Method::GET, path, token).await;
        assert_eq!(got, status, "{path} {token:?}");
        assert!(!body.to_string().contains(LAPTOP));
    }

    let now = h.clock.now_unix_ts();
    let signature = sign_device_request(&h.keypair, "GET", &user_path, now, &[]);
    let signed_by_device = Request::get(&user_path)
        .header("X-Device-Id", LAPTOP)
        .header("X-Device-Timestamp", now.to_string())
        .header("X-Device-Signature", signature)
        .body(Body::empty())
        .expect("request");
    assert_eq!(h.send(signed_by_device).await.0, StatusCode::UNAUTHORIZED);

    for _ in 0..30 {
        h.get(&user_path, &sam).await;
    }
    let (status, _) = h.request(Method::GET, &user_path, Some(&sam)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let audit = h.state.db.list_audit_log(100).expect("audit");
    let views = audit.iter().filter(|e| e.action == "USER_GAPS_VIEWED");
    assert_eq!(views.count(), 30);

    h.clock.advance(86_400);
    for (path, token) in [(&mod_path, ALLY), (&user_path, sam.as_str())] {
        let (status, _) = h.request(Method::GET, path, Some(token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_database_from_before_the_ledger_gains_it_and_old_silence_stays_unexplained() {
    let mut h = harness();
    h.heartbeat(1, 0).await;
    h.sqlite()
        .execute_batch(
            "DROP TABLE gaps; DROP TABLE server_outages; DROP TABLE server_presence;
             DROP TABLE heartbeat_schedules; DROP INDEX idx_heartbeats_device_seq;",
        )
        .expect("old schema");
    h.restart_after(5_000);
    h.run_for(60).await;
    h.heartbeat(2, 5_060).await;
    let gap = h.only_gap();
    assert_eq!((gap.cause, gap.duration_sec), (GapCause::Unknown, 5_060));

    h.run_for(1_200).await;
    h.heartbeat(3, 1).await;
    assert_eq!(h.gaps()[0].cause, GapCause::Restarted);
    h.restart_after(10);
    assert_eq!(h.gaps().len(), 2);
}

fn label(kind: GapCover, grant_id: Option<&str>, covered_sec: u64) -> GapGrant {
    GapGrant {
        kind,
        grant_id: grant_id.map(str::to_owned),
        covered_sec,
    }
}

fn offline_code_used(at: u64, metadata: Value) -> TelemetryEvent {
    TelemetryEvent {
        event_id: random(),
        ts: at,
        severity: TelemetrySeverity::Warn,
        kind: TamperEventKind::OfflineUnlockUsed,
        metadata,
    }
}

#[tokio::test]
async fn silence_in_a_travel_window_is_recorded_at_once_and_reported_after_a_day() {
    for state in ["unknown", "healthy", "degraded", "tamper_suspected"] {
        let h = harness();
        h.heartbeat(1, 0).await;
        let changed = h.state.db.set_device_deadman_state(LAPTOP, state, None);
        assert!(changed.expect("state"));
        let id = h.grant(&GrantScope::TravelWindow, T0, T0 + 3 * TRAVEL_GRACE_SECS);
        h.run_for(2 * INTERVAL).await;
        let gap = h.only_gap();
        assert_eq!((gap.started_at, gap.ended_at), (T0, None));
        assert_eq!(
            gap.grants,
            [label(GapCover::TravelWindow, Some(&id), 2 * INTERVAL)]
        );

        h.grant(&GrantScope::TravelWindow, T0, T0 + 7 * TRAVEL_GRACE_SECS);
        h.run_for(TRAVEL_GRACE_SECS - 2 * INTERVAL).await;
        assert_eq!(h.notifier.snapshot().len(), 0);
        let shown = if state == "healthy" { "travel" } else { state };
        assert_eq!(h.state(), shown);

        h.run_for(60).await;
        assert_eq!(h.state(), "missing");
        let alerts = h.notifier.snapshot();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].metadata["heartbeat_grace_sec"], TRAVEL_GRACE_SECS);
        h.run_for(REMINDER_INTERVAL_SECS).await;
        assert_eq!(h.state(), "missing");
        assert_eq!(h.notifier.snapshot().len(), 2);
        assert_eq!(h.only_gap().started_at, T0);
    }
}

#[tokio::test]
async fn a_pause_of_filtering_does_not_delay_the_report_of_silence() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.grant(&GrantScope::PauseFiltering, T0, T0 + 86_400);
    h.heartbeat_with(
        2,
        0,
        vec![offline_code_used(T0, json!({ "action": "pause_24h" }))],
    )
    .await;
    let before = h.notifier.snapshot().len();
    h.run_for(GRACE).await;
    assert_eq!(h.notifier.snapshot().len(), before);
    h.run_for(60).await;
    assert_eq!(h.state(), "missing");
    assert_eq!(h.notifier.snapshot().len(), before + 1);
}

#[tokio::test]
async fn a_gap_names_every_grant_that_covered_a_part_of_it() {
    let h = harness();
    let early = h.grant(&GrantScope::PauseFiltering, T0 - 600, T0 + 1_000);
    let late = h.grant(&GrantScope::TravelWindow, T0 + 1_000, T0 + 90_000);
    h.grant(&GrantScope::PauseFiltering, T0 + 2_000, T0 + 3_000);
    h.grant(&GrantScope::PauseFiltering, T0 - 600, T0);
    h.grant(
        &GrantScope::AllowDomain("docs.example.test".to_owned()),
        T0,
        T0 + 90_000,
    );
    h.heartbeat(1, 0).await;
    h.run_for(2_000).await;
    h.heartbeat(2, 2_000).await;
    let gap = h.only_gap();
    assert_eq!((gap.cause, gap.covered_by), (GapCause::Disconnected, None));
    assert_eq!(
        gap.grants,
        [
            label(GapCover::Pause, Some(&early), 1_000),
            label(GapCover::TravelWindow, Some(&late), 1_000),
        ]
    );
}

#[tokio::test]
async fn the_total_counts_overlaps_once_and_only_the_time_a_grant_was_in_force() {
    let h = harness();
    h.grant(&GrantScope::PauseFiltering, T0 - 500, T0 + 1_000);
    h.grant(&GrantScope::PauseFiltering, T0 + 500, T0 + 2_000);
    h.grant(&GrantScope::CaptivePortalBypass, T0 + 1_500, T0 + 2_500);
    let ended_early = h.grant(&GrantScope::PauseFiltering, T0 + 3_000, T0 + 9_000);
    h.sqlite()
        .execute(
            "UPDATE unlock_grants SET revoked_at = ?1 WHERE id = ?2",
            (i64::try_from(T0 + 3_100).expect("time"), ended_early),
        )
        .expect("revoke");
    h.grant(&GrantScope::PauseFiltering, T0 + 50_000, T0 + 60_000);
    h.grant(&GrantScope::TravelWindow, T0, T0 + 4_000);
    h.clock.advance(5_000);
    let issued_late = GrantScope::PauseFiltering;
    h.grant(&issued_late, T0, T0 + 5_200);
    h.clock.advance(1_000);

    let expected = PauseSummary {
        paused_sec: 2_500 + 100 + 200,
        travel_sec: 4_000,
        unreadable_count: 0,
    };
    assert_eq!(h.pauses(), expected);
    let sam = format!("session_{SAM}");
    let dashboard = h.get("/api/v1/mod/dashboard", ALLY).await;
    let digest = h
        .get(&format!("/api/v1/mod/users/{SAM}/digest"), ALLY)
        .await;
    let view = h.get(&format!("/api/v1/user/{SAM}/summary"), &sam).await;
    for shown in [&dashboard["digests"][0], &digest, &view] {
        assert_eq!(shown["pauses"]["paused_sec"], expected.paused_sec);
        assert_eq!(shown["pauses"]["travel_sec"], expected.travel_sec);
    }
    let other = h
        .get(&format!("/api/v1/mod/users/{ALEX}/digest"), STRANGER)
        .await;
    assert_eq!(other["pauses"], json!(PauseSummary::default()));
}

#[tokio::test]
async fn the_total_ends_with_the_release_of_the_device_and_the_limit_of_a_travel_window() {
    let h = harness();
    let week = 7 * 86_400;
    h.grant(&GrantScope::TravelWindow, T0, T0 + 52 * week);
    h.grant(&GrantScope::PauseFiltering, T0, T0 + 86_400);
    h.clock.advance(600);
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(T0 + 600))
        .expect("release");
    h.clock.advance(2 * week);
    let pauses = h.pauses();
    assert_eq!((pauses.paused_sec, pauses.travel_sec), (600, 600));

    let h = harness();
    h.grant(&GrantScope::TravelWindow, T0, T0 + 52 * week);
    h.clock.advance(2 * week);
    assert_eq!(h.pauses().travel_sec, week);
}

#[tokio::test]
async fn an_offline_pause_counts_once_the_device_reports_it_but_explains_no_gap() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.run_for(5_000).await;
    assert_eq!(h.pauses(), PauseSummary::default());
    assert_eq!(h.only_gap().grants, []);
    let used = vec![
        offline_code_used(T0 + 600, json!({ "action": "pause_1h" })),
        offline_code_used(T0 + 1_200, json!({ "action": "captive_15m" })),
    ];
    h.heartbeat_with(2, 5_000, used).await;

    let gap = h.only_gap();
    assert_eq!((gap.cause, gap.covered_by), (GapCause::Disconnected, None));
    assert_eq!(
        gap.grants,
        [
            label(GapCover::Pause, None, 3_600),
            label(GapCover::Pause, None, 900)
        ]
    );
    assert_eq!(h.pauses().paused_sec, 3_600);
}

#[tokio::test]
async fn a_wrong_device_clock_or_unreadable_code_does_not_hide_an_offline_pause() {
    let h = harness();
    h.heartbeat(1, 0).await;
    h.clock.advance(10_000);
    h.heartbeat_with(
        2,
        10_000,
        vec![
            offline_code_used(1, json!({ "action": "pause_1h" })),
            offline_code_used(u64::from(u32::MAX), json!({ "action": "pause_1h" })),
            offline_code_used(T0, json!({ "action": "pause_forever" })),
            offline_code_used(T0, json!({ "action": "clean_unenroll" })),
        ],
    )
    .await;
    h.clock.advance(10_000);
    let expected = PauseSummary {
        paused_sec: 7_200,
        travel_sec: 0,
        unreadable_count: 1,
    };
    assert_eq!(h.pauses(), expected);
}

#[tokio::test]
async fn a_grant_of_a_former_moderator_explains_nothing_but_stays_in_the_record() {
    let h = harness();
    h.heartbeat(1, 0).await;
    let id = h.grant(&GrantScope::PauseFiltering, T0, T0 + 5_000);
    let changed = h.state.db.assign_moderator(ALLY, SAM, "viewer", T0);
    changed.expect("role");
    h.run_for(2_000).await;
    h.heartbeat(2, 2_000).await;
    let gap = h.only_gap();
    assert_eq!((gap.cause, gap.covered_by), (GapCause::Disconnected, None));
    assert_eq!(gap.grants, [label(GapCover::Pause, Some(&id), 2_000)]);
    assert_eq!(h.pauses().paused_sec, 2_000);
}
