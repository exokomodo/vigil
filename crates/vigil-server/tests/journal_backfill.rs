//! Journal backfill: a device that was offline sends the signed, hash-chained journal it kept, and the
//! server marks the gaps it covers as offline with the journal intact. A journal that does not verify
//! is a tamper event, and the gaps stay as they were.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, JOURNAL_GENESIS_HASH, JournalEntryBody,
    JournalRecord, OfflineSecret, ProtectionTier, ServerKeypair, TelemetryCounters,
    TelemetrySeverity, sign_device_request, sign_heartbeat, sign_journal_entry,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice};
use vigil_server::deadman::update_gap_ledger;
use vigil_server::gaps::{Gap, GapCause};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const INTERVAL: u64 = 900;
const SWEEP: Duration = Duration::from_mins(1);
const PATH: &str = "/api/v1/device/journal";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    laptop: DeviceKeypair,
    phone: DeviceKeypair,
    app: Router,
    db_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    let db = Database::open(&db_path, generate_master_key()).expect("db");
    db.create_user(SAM, SAM, None, T0).expect("user");
    let laptop = DeviceKeypair::generate();
    let phone = DeviceKeypair::generate();
    for (id, keypair) in [(LAPTOP, &laptop), (PHONE, &phone)] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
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
    let h = Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        laptop,
        phone,
        db_path,
        _dir: dir,
    };
    h.sweep();
    h
}

/// Journal ticks every `INTERVAL` from `from` to `to`, numbered from 1.
fn ticks(keypair: &DeviceKeypair, from: u64, to: u64) -> Vec<Value> {
    let times: Vec<u64> = (0..=(to - from) / INTERVAL)
        .map(|i| from + i * INTERVAL)
        .collect();
    journal_at(keypair, &times)
}

/// A journal with one tick at each of `times`, numbered from 1.
fn journal_at(keypair: &DeviceKeypair, times: &[u64]) -> Vec<Value> {
    let mut prev = JOURNAL_GENESIS_HASH.to_owned();
    (1..)
        .zip(times)
        .map(|(seq, &ts)| {
            let body = JournalEntryBody {
                device_id: LAPTOP.to_owned(),
                seq,
                ts,
                prev_hash: prev.clone(),
                record: JournalRecord::HeartbeatTick {
                    monotonic_uptime_sec: ts - T0,
                },
            };
            let entry = sign_journal_entry(body, keypair).expect("sign");
            prev.clone_from(&entry.entry_hash);
            serde_json::to_value(entry).expect("json")
        })
        .collect()
}

impl Harness {
    fn sweep(&self) {
        update_gap_ledger(&self.state, SWEEP).expect("ledger");
    }

    fn run_for(&self, secs: u64) {
        let end = self.clock.now_unix_ts() + secs;
        while self.clock.now_unix_ts() < end {
            let left = end - self.clock.now_unix_ts();
            self.clock.advance(left.min(SWEEP.as_secs()));
            self.sweep();
        }
    }

    async fn heartbeat(&self, seq: u64) {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: now - T0,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::default(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.laptop).expect("sign");
        let body = serde_json::to_vec(&signed).expect("body");
        let (status, _) = self
            .signed(LAPTOP, &self.laptop, "/api/v1/heartbeat", body)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// One hour of silence between heartbeats 2 and 3, in which the device kept running.
    async fn offline_hour(&self) -> Gap {
        self.heartbeat(1).await;
        self.run_for(INTERVAL);
        self.heartbeat(2).await;
        self.run_for(3_600);
        self.heartbeat(3).await;
        let gaps = self.gaps();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        gaps[0].clone()
    }

    async fn signed(
        &self,
        device_id: &str,
        keypair: &DeviceKeypair,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(keypair, "POST", path, now, &body);
        let request = Request::post(path)
            .header("X-Device-Id", device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    async fn backfill(&self, entries: &[Value]) -> (StatusCode, Value) {
        let body = serde_json::to_vec(&json!({ "entries": entries })).expect("body");
        self.signed(LAPTOP, &self.laptop, PATH, body).await
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// The laptop's gaps. The phone never reports and stays silent.
    fn gaps(&self) -> Vec<Gap> {
        let now = self.clock.now_unix_ts();
        let page = self.state.db.list_gaps_for_user(SAM, None, 100, now);
        let gaps = page.expect("gaps").gaps;
        gaps.into_iter().filter(|g| g.device_id == LAPTOP).collect()
    }

    fn journal_kinds(&self) -> Vec<String> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 100);
        events
            .expect("events")
            .into_iter()
            .filter(|e| e.kind == "JOURNAL_CHAIN_BROKEN")
            .map(|e| e.metadata_json)
            .collect()
    }

    fn sqlite(&self) -> Connection {
        Connection::open(&self.db_path).expect("open")
    }

    fn stored_entries(&self) -> i64 {
        self.sqlite()
            .query_row("SELECT COUNT(*) FROM journal_entries", [], |r| r.get(0))
            .expect("count")
    }

    fn audited(&self, action: &str) -> usize {
        let log = self.state.db.list_audit_log(100).expect("audit");
        log.iter().filter(|e| e.action == action).count()
    }
}

#[tokio::test]
async fn an_intact_journal_marks_the_gap_offline_and_leaves_the_stored_row_alone() {
    let h = harness();
    let gap = h.offline_hour().await;
    assert_ne!(gap.cause, GapCause::OfflineJournalIntact);
    let stored_cause = gap.cause;
    let (start, end) = (gap.started_at, gap.ended_at.expect("closed"));

    let (status, body) = h.backfill(&ticks(&h.laptop, start, end)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 5);
    assert_eq!(body["already_stored"], 0);
    assert_eq!(body["last_seq"], 5);
    assert_eq!(body["intact_gap_ids"], json!([gap.id]));

    let marked = h.gaps().remove(0);
    assert_eq!(marked.cause, GapCause::OfflineJournalIntact);
    assert_eq!((marked.started_at, marked.ended_at), (start, Some(end)));
    let raw: String = h
        .sqlite()
        .query_row(
            "SELECT cause FROM gaps WHERE id = ?1",
            [i64::try_from(gap.id).expect("id")],
            |r| r.get(0),
        )
        .expect("cause");
    assert_eq!(json!(raw), json!(stored_cause));
    assert_eq!(h.audited("JOURNAL_BACKFILL_ACCEPTED"), 1);
    assert_eq!(h.journal_kinds(), Vec::<String>::new());
}

#[tokio::test]
async fn a_journal_with_a_long_pause_inside_the_gap_explains_nothing() {
    let h = harness();
    let gap = h.offline_hour().await;
    let (start, end) = (gap.started_at, gap.ended_at.expect("closed"));
    let (status, body) = h.backfill(&journal_at(&h.laptop, &[start, end])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 2);
    assert_eq!(body["intact_gap_ids"], json!([]));
    assert_eq!(h.gaps()[0].cause, gap.cause);

    let late = journal_at(&h.laptop, &[start, end, end + 10 * INTERVAL]);
    assert_eq!(h.backfill(&late).await.1["intact_gap_ids"], json!([]));
}

#[tokio::test]
async fn sending_the_same_journal_again_changes_nothing() {
    let h = harness();
    let gap = h.offline_hour().await;
    let entries = ticks(&h.laptop, gap.started_at, gap.ended_at.expect("closed"));
    assert_eq!(h.backfill(&entries).await.0, StatusCode::OK);

    let (status, body) = h.backfill(&entries).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 0);
    assert_eq!(body["already_stored"], 5);
    assert_eq!(body["intact_gap_ids"], json!([]));
    assert_eq!(h.stored_entries(), 5);
    assert_eq!(h.audited("JOURNAL_BACKFILL_ACCEPTED"), 1);
    assert_eq!(h.journal_kinds(), Vec::<String>::new());

    let (status, body) = h.backfill(&entries[..2]).await;
    assert_eq!(
        (status, body["already_stored"].clone()),
        (StatusCode::OK, json!(2))
    );
    assert_eq!(h.gaps()[0].cause, GapCause::OfflineJournalIntact);
}

#[tokio::test]
async fn a_missing_entry_is_a_tamper_event_and_the_gap_stays_unexplained() {
    let h = harness();
    let gap = h.offline_hour().await;
    let mut entries = ticks(&h.laptop, gap.started_at, gap.ended_at.expect("closed"));
    entries.remove(2);

    let (status, _) = h.backfill(&entries).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.gaps()[0].cause, gap.cause);
    assert_eq!(h.stored_entries(), 0);
    let events = h.journal_kinds();
    assert_eq!(events.len(), 1, "{events:?}");
    let meta: Value = serde_json::from_str(&events[0]).expect("meta");
    assert_eq!(meta, json!({ "journal_seq": 3, "reason": "missing" }));
    let alerts = h.notifier.snapshot();
    assert!(
        alerts
            .iter()
            .any(|a| a.kind.as_str() == "JOURNAL_CHAIN_BROKEN"
                && a.severity == TelemetrySeverity::HighTamper),
        "{alerts:?}"
    );
}

#[tokio::test]
async fn a_journal_that_does_not_start_at_the_stored_head_is_refused() {
    let h = harness();
    let gap = h.offline_hour().await;
    let entries = ticks(&h.laptop, gap.started_at, gap.ended_at.expect("closed"));

    let (status, _) = h.backfill(&entries[1..]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.stored_entries(), 0);
    assert_eq!(h.gaps()[0].cause, gap.cause);
    let meta: Value = serde_json::from_str(&h.journal_kinds()[0]).expect("meta");
    assert_eq!(meta, json!({ "journal_seq": 1, "reason": "missing" }));
}

#[tokio::test]
async fn a_changed_or_rewritten_entry_breaks_the_chain() {
    let h = harness();
    let gap = h.offline_hour().await;
    let (start, end) = (gap.started_at, gap.ended_at.expect("closed"));
    let entries = ticks(&h.laptop, start, end);

    let mut changed = entries.clone();
    changed[1]["ts"] = json!(start + 1);
    assert_eq!(h.backfill(&changed).await.0, StatusCode::CONFLICT);

    assert_eq!(h.backfill(&entries[..2]).await.0, StatusCode::OK);
    let rewritten = ticks(&h.laptop, start + 60, end);
    assert_eq!(h.backfill(&rewritten).await.0, StatusCode::CONFLICT);

    let reasons: Vec<Value> = h
        .journal_kinds()
        .iter()
        .map(|m| serde_json::from_str::<Value>(m).expect("meta")["reason"].clone())
        .collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons.contains(&json!("changed")), "{reasons:?}");
    assert!(reasons.contains(&json!("forked")), "{reasons:?}");
    assert_ne!(h.gaps()[0].cause, GapCause::OfflineJournalIntact);
    assert_eq!(h.stored_entries(), 2);
}

#[tokio::test]
async fn entries_signed_with_another_key_are_a_tamper_event() {
    let h = harness();
    let gap = h.offline_hour().await;
    let forged = ticks(&h.phone, gap.started_at, gap.ended_at.expect("closed"));
    assert_eq!(h.backfill(&forged).await.0, StatusCode::CONFLICT);
    let meta: Value = serde_json::from_str(&h.journal_kinds()[0]).expect("meta");
    assert_eq!(meta["reason"], "signature");
    assert_eq!(h.stored_entries(), 0);
}

#[tokio::test]
async fn backfill_refuses_unauthenticated_and_released_devices() {
    let h = harness();
    let entries = ticks(&h.laptop, T0, T0 + INTERVAL);
    let body = serde_json::to_vec(&json!({ "entries": entries })).expect("body");

    for path in ["/api/v1/journal", PATH] {
        let bare = Request::post(path)
            .body(Body::from(body.clone()))
            .expect("request");
        assert_eq!(h.send(bare).await.0, StatusCode::UNAUTHORIZED, "{path}");
        let (status, _) = h.signed(LAPTOP, &h.phone, path, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        let (status, _) = h.signed("dev_nobody", &h.laptop, path, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (status, _) = h.signed(PHONE, &h.phone, PATH, body.clone()).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the phone cannot send the laptop's journal"
    );

    let released_at = h.clock.advance(30);
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(released_at))
        .expect("release");
    let (status, _) = h.backfill(&entries).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.stored_entries(), 0);

    let (status, _) = h.signed(LAPTOP, &h.laptop, "/api/v1/journal", body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_body_without_an_entries_array_is_a_bad_request_and_records_nothing() {
    let h = harness();
    for body in [&b"not json"[..], b"[]", b"{}", br#"{"entries": 5}"#] {
        let (status, _) = h.signed(LAPTOP, &h.laptop, PATH, body.to_vec()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    assert_eq!(h.stored_entries(), 0);
    assert_eq!(h.journal_kinds(), Vec::<String>::new());
}

#[tokio::test]
async fn the_database_refuses_to_delete_or_rewrite_the_journal() {
    let h = harness();
    let gap = h.offline_hour().await;
    let entries = ticks(&h.laptop, gap.started_at, gap.ended_at.expect("closed"));
    assert_eq!(h.backfill(&entries).await.0, StatusCode::OK);
    let db = h.sqlite();
    for statement in [
        "DELETE FROM journal_entries",
        "UPDATE journal_entries SET entry_hash = 'x'",
        "INSERT OR REPLACE INTO journal_entries
             SELECT device_id, seq, ts, kind, prev_hash, 'x', received_at FROM journal_entries",
        "DELETE FROM gap_journals",
        "UPDATE gap_journals SET last_seq = 0",
        "INSERT OR REPLACE INTO gap_journals SELECT gap_id, 0, 0, 0 FROM gap_journals",
        "UPDATE gaps SET cause = 'offline_journal_intact'",
    ] {
        assert!(db.execute(statement, []).is_err(), "{statement}");
    }
    assert_eq!(h.stored_entries(), 5);
}
