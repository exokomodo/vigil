//! Repeated alerts of one kind about one device: the first is sent at once, the others are counted, and one
//! message at the end of the window says how many there were. No report is lost.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{Duration, timeout};
use uuid::Uuid;
use vigil_core::TamperEventKind::{
    BrowserNotCovered, BypassDnsAttempt, BypassDohAttempt, BypassQuicAttempt, BypassVpnAttempt,
    ClockTamper, CriticalDeadman, DaemonKilledRestarted, FirewallRuleTamper, LocalAiFlagged,
    PolicyRollbackAttempt, UnauthorizedBrowserLaunched, UninstallAttempt,
};
use vigil_core::TelemetrySeverity::{CriticalDeadman as Critical, HighTamper, Info, Warn};
use vigil_core::{
    Confidence, ContentAction, ContentCategory, ContentFinding, ContentPlatform, ContentSurface,
    DeviceKeypair, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier, RegistrableDomain,
    ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity,
    sign_device_request, sign_heartbeat,
};
use vigil_server::alert_groups::{GROUPED_KINDS, send_summaries};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{
    AlertChannelRecord, Database, GROUP_WINDOW_SECS, NewDevice, SUMMARY_ATTEMPTS,
    SUMMARY_RETRY_SECS,
};
use vigil_server::deadman::{spawn_deadman_scheduler, sweep_deadman_switch};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{
    AlertDispatcher, AlertKind, AlertMessage, MemoryNotifier, Notifier, NotifyError,
};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const COLLEAGUE: &str = "mod_colleague";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn seed(db: &Database, keypair: &DeviceKeypair) {
    for id in [ALLY, COLLEAGUE] {
        db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
            .expect("moderator");
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    for id in [ALLY, COLLEAGUE] {
        db.assign_moderator(id, SAM, "primary", T0).expect("assign");
    }
    for id in [LAPTOP, PHONE] {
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
}

/// Refuses the next deliveries, as many as it is told to.
struct Flaky {
    failures: AtomicU64,
    inner: MemoryNotifier,
}

impl Flaky {
    fn new(failures: u64) -> Arc<Self> {
        Arc::new(Self {
            failures: AtomicU64::new(failures),
            inner: MemoryNotifier::new(),
        })
    }
}

#[async_trait]
impl Notifier for Flaky {
    fn name(&self) -> &'static str {
        "flaky"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let left = self.failures.load(Ordering::SeqCst);
        if left > 0 {
            self.failures.store(left - 1, Ordering::SeqCst);
            return Err(NotifyError::Stopped);
        }
        self.inner.send(alert).await
    }
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
    sent: MemoryNotifier,
}

fn serve(db: Database, keypair: DeviceKeypair, now: u64, allowed: &[&str]) -> Harness {
    let allowed = allowed
        .iter()
        .map(|text| text.parse().expect("destination"))
        .collect();
    let clock = Arc::new(ManualServerClock::new(now));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
    ));
    let sent = MemoryNotifier::new();
    state.dispatcher.add_notifier(Info, Arc::new(sent.clone()));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        keypair,
        sent,
    }
}

fn harness_allowing(allowed: &[&str]) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    seed(&db, &keypair);
    serve(db, keypair, T0, allowed)
}

fn harness() -> Harness {
    harness_allowing(&[])
}

fn event(kind: TamperEventKind, severity: TelemetrySeverity) -> TelemetryEvent {
    TelemetryEvent {
        event_id: random(),
        ts: T0,
        severity,
        kind,
        metadata: json!({}),
    }
}

const FIRST_ONLY: &str = "Sign in to the Vigil console to read the details.";

/// A valid finding that the device made at `found_at`.
fn finding(category: ContentCategory, action: ContentAction, found_at: u64) -> TelemetryEvent {
    ContentFinding {
        category,
        confidence_percent: Confidence::from_score(1.0),
        surface: ContentSurface::Page,
        platform: ContentPlatform::Linux,
        domain: RegistrableDomain::from_host("secret-site.example.com"),
        found_at,
        action,
    }
    .to_telemetry_event()
}

fn adult(found_at: u64) -> TelemetryEvent {
    finding(ContentCategory::Adult, ContentAction::Block, found_at)
}

/// Kind, severity, device and, for a summary, how many alerts it stands for.
type Sent = (TamperEventKind, TelemetrySeverity, String, Option<u64>);

fn summary_of(alert: &AlertMessage) -> Sent {
    let AlertKind::Event(kind) = alert.kind else {
        panic!("a notice: {alert:?}");
    };
    (
        kind,
        alert.severity,
        alert.device_id.clone(),
        alert.metadata["repeated"].as_u64(),
    )
}

fn one(kind: TamperEventKind, severity: TelemetrySeverity) -> Sent {
    (kind, severity, LAPTOP.to_owned(), None)
}

fn more(kind: TamperEventKind, severity: TelemetrySeverity, count: u64) -> Sent {
    (kind, severity, LAPTOP.to_owned(), Some(count))
}

impl Harness {
    async fn post(&self, device: &str, path: &str, body: Vec<u8>) -> StatusCode {
        use tower::ServiceExt;
        let now = self.state.clock.now_unix_ts();
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        response.status()
    }

    /// Report events in a batch of their own.
    async fn report(&self, device: &str, events: &[TelemetryEvent]) {
        let body = json!({ "events": events }).to_string().into_bytes();
        let status = self.post(device, "/api/v1/events", body).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Report one event of a kind from the laptop.
    async fn say(&self, kind: TamperEventKind, severity: TelemetrySeverity) {
        self.report(LAPTOP, &[event(kind, severity)]).await;
    }

    async fn heartbeat(&self, seq: u64, events: Vec<TelemetryEvent>) -> StatusCode {
        let now = self.state.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: 100,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events,
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        let body = serde_json::to_vec(&signed).expect("body");
        self.post(LAPTOP, "/api/v1/heartbeat", body).await
    }

    /// What the scheduler does, waiting for the deliveries.
    async fn sweep(&self) {
        send_summaries(&self.state).expect("sweep").join_all().await;
    }

    /// The first lines of the texts sent since the last call, which are only about findings.
    fn texts(&self) -> Vec<String> {
        let sent = self.sent.snapshot();
        self.sent.clear();
        sent.iter()
            .map(|alert| {
                assert_eq!(alert.kind, AlertKind::Event(LocalAiFlagged));
                let all = format!("{} {} {}", alert.title, alert.body, alert.metadata);
                assert!(!all.contains("example"), "an alert names no site");
                assert!(!all.contains("block"), "nor what the device did");
                alert.body.lines().next().unwrap_or_default().to_owned()
            })
            .collect()
    }

    /// Report one valid finding that was just made.
    async fn find(&self, category: ContentCategory, action: ContentAction) {
        let now = self.state.clock.now_unix_ts();
        self.report(LAPTOP, &[finding(category, action, now)]).await;
    }

    /// What was sent since the last call.
    fn sent(&self) -> Vec<Sent> {
        let sent = self.sent.snapshot().iter().map(summary_of).collect();
        self.sent.clear();
        sent
    }

    /// The severities of the stored events of the laptop.
    fn stored(&self) -> Vec<String> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 1_000);
        events
            .expect("events")
            .into_iter()
            .filter(|event| event.device_id == LAPTOP)
            .map(|event| event.severity)
            .collect()
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| serde_json::from_str(&entry.details_json).expect("details"))
            .collect()
    }

    fn add_channel(&self, id: &str, moderator: &str, url: &str, min_severity: &str) {
        self.state
            .db
            .create_alert_channel(&AlertChannelRecord {
                id: id.to_owned(),
                moderator_id: moderator.to_owned(),
                kind: "ntfy".to_owned(),
                config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
                min_severity: min_severity.to_owned(),
                enabled: true,
            })
            .expect("channel");
    }
}

/// A web server on loopback that passes on the path of each request, which names the channel.
async fn sink() -> (String, mpsc::UnboundedReceiver<String>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let router = Router::new().fallback(move |uri: axum::http::Uri| {
        let _ = sender.send(uri.path().trim_start_matches('/').to_owned());
        std::future::ready(StatusCode::OK)
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, router).await });
    (url, receiver)
}

fn received(receiver: &mut mpsc::UnboundedReceiver<String>) -> Vec<String> {
    let mut all: Vec<String> = std::iter::from_fn(|| receiver.try_recv().ok()).collect();
    all.sort();
    all
}

#[tokio::test]
async fn the_first_is_sent_at_once_and_one_message_counts_the_others() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(h.sent(), [one(BypassDohAttempt, HighTamper)]);

    for _ in 0..9 {
        h.clock.advance(5);
        h.say(BypassDohAttempt, HighTamper).await;
    }
    h.sweep().await;
    assert_eq!(h.sent(), [], "the window is still open");

    h.clock.advance(GROUP_WINDOW_SECS - 45);
    h.sweep().await;
    let sent = h.sent.snapshot();
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 9)]);
    assert!(
        sent[0]
            .body
            .starts_with("9 more reports of this kind within 1 minute of the first alert.")
    );
    assert_eq!(
        sent[0].metadata,
        json!({ "repeated": 9, "from": T0, "to": T0 + 45 })
    );

    h.sweep().await;
    assert_eq!(h.sent(), [], "sent once");
    assert_eq!(h.stored(), ["HIGH_TAMPER"; 10], "every event is stored");

    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(
        h.sent(),
        [one(BypassDohAttempt, HighTamper)],
        "a new window"
    );
}

#[tokio::test]
async fn events_of_one_heartbeat_are_counted_too_and_a_single_one_has_no_second_message() {
    let h = harness();
    let events = (0..3).map(|_| event(BypassDnsAttempt, HighTamper));
    let quic = event(BypassQuicAttempt, Warn);
    let status = h.heartbeat(1, events.chain([quic]).collect()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.sent(),
        [
            one(BypassDnsAttempt, HighTamper),
            one(BypassQuicAttempt, Warn)
        ]
    );
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDnsAttempt, HighTamper, 2)]);
}

#[tokio::test]
async fn an_exact_repeat_of_an_event_is_not_counted() {
    let h = harness();
    let same = event(BypassDohAttempt, HighTamper);
    for _ in 0..3 {
        h.report(LAPTOP, std::slice::from_ref(&same)).await;
    }
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [one(BypassDohAttempt, HighTamper)]);
}

#[tokio::test]
async fn a_burst_holds_back_no_other_kind_no_other_device_and_no_higher_severity() {
    let h = harness();
    for _ in 0..3 {
        h.say(BypassQuicAttempt, Warn).await;
    }
    h.say(BypassDohAttempt, HighTamper).await;
    h.report(PHONE, &[event(BypassQuicAttempt, Warn)]).await;
    h.say(BypassQuicAttempt, HighTamper).await;
    h.say(BypassQuicAttempt, HighTamper).await;
    h.say(BypassQuicAttempt, Critical).await;
    assert_eq!(
        h.sent(),
        [
            one(BypassQuicAttempt, Warn),
            one(BypassDohAttempt, HighTamper),
            (BypassQuicAttempt, Warn, PHONE.to_owned(), None),
            one(BypassQuicAttempt, HighTamper),
            one(BypassQuicAttempt, Critical),
        ]
    );
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    // Two at WARN and one at HIGH_TAMPER: the message has the highest severity it stands for.
    assert_eq!(h.sent(), [more(BypassQuicAttempt, HighTamper, 3)]);
}

#[tokio::test]
async fn of_the_kinds_without_a_valid_finding_only_blocked_connections_are_grouped() {
    assert_eq!(
        GROUPED_KINDS,
        [
            BypassDohAttempt,
            BypassVpnAttempt,
            BypassQuicAttempt,
            BypassDnsAttempt
        ]
    );
    let h = harness();
    // The content reports have no valid finding. The device may not report the last one, which is recorded as an attempt to remove the protection.
    for kind in [
        UninstallAttempt,
        FirewallRuleTamper,
        DaemonKilledRestarted,
        ClockTamper,
        PolicyRollbackAttempt,
        UnauthorizedBrowserLaunched,
        BrowserNotCovered,
        LocalAiFlagged,
        CriticalDeadman,
    ] {
        for _ in 0..3 {
            h.say(kind, HighTamper).await;
        }
        let sent = h.sent();
        assert_eq!(sent.len(), 3, "{kind:?}");
        assert!(sent.iter().all(|(.., count)| count.is_none()), "{kind:?}");
    }
    // A sequence number that does not increase.
    assert_eq!(h.heartbeat(5, vec![]).await, StatusCode::OK);
    for _ in 0..3 {
        assert_eq!(h.heartbeat(5, vec![]).await, StatusCode::CONFLICT);
    }
    assert_eq!(h.sent().len(), 3);
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), []);
}

#[tokio::test]
async fn an_event_after_the_window_is_sent_at_once_and_the_old_count_is_not_lost() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.clock.advance(GROUP_WINDOW_SECS - 1);
    h.say(BypassDohAttempt, HighTamper).await;
    h.sent();
    // No sweep ran since the window ended.
    h.clock.advance(1);
    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(h.sent(), [one(BypassDohAttempt, HighTamper)]);
    h.say(BypassDohAttempt, HighTamper).await;
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 2)]);
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 1)]);
}

fn reopen(path: &Path, key: [u8; 32]) -> Database {
    Database::open(path, key).expect("db")
}

#[tokio::test]
async fn the_count_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    let db = reopen(&path, key);
    seed(&db, &keypair);
    let h = serve(db, keypair, T0, &[]);
    for _ in 0..3 {
        h.say(BypassDohAttempt, HighTamper).await;
    }
    assert_eq!(h.sent().len(), 1);
    let Harness {
        state,
        app,
        keypair,
        ..
    } = h;
    drop((state, app));

    let h = serve(reopen(&path, key), keypair, T0 + 60, &[]);
    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(h.sent(), [], "the window is still open");
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 3)]);
}

#[tokio::test]
async fn a_server_that_stopped_while_it_sent_a_summary_sends_it_again() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.sent();
    h.clock.advance(GROUP_WINDOW_SECS);
    let now = h.state.clock.now_unix_ts();
    // Claimed, and never sent.
    assert_eq!(
        h.state.db.claim_alert_summaries(now).expect("claim").len(),
        1
    );
    h.sweep().await;
    assert_eq!(h.sent(), [], "somebody may be sending it");
    h.clock.advance(SUMMARY_RETRY_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 1)]);
}

#[tokio::test]
async fn events_are_sent_one_by_one_if_the_count_cannot_be_read_or_stored() {
    for damage in [
        "UPDATE alert_groups SET sent_severity = 'unreadable'",
        "UPDATE alert_groups SET held = 'unreadable'",
        "UPDATE alert_groups SET started_at = 'unreadable'",
        "DROP TABLE alert_groups",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vigil.db");
        let keypair = DeviceKeypair::generate();
        let db = reopen(&path, generate_master_key());
        seed(&db, &keypair);
        let h = serve(db, keypair, T0, &[]);
        h.say(BypassDohAttempt, HighTamper).await;
        rusqlite::Connection::open(&path)
            .expect("open")
            .execute_batch(damage)
            .expect("damage");
        for _ in 0..3 {
            h.say(BypassDohAttempt, HighTamper).await;
        }
        assert_eq!(h.sent().len(), 4, "{damage}");
        assert_eq!(h.stored().len(), 4, "{damage}");
    }
}

#[tokio::test]
async fn a_summary_is_tried_again_only_where_it_did_not_arrive() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.sent();
    let flaky = Flaky::new(2);
    h.state.dispatcher.add_notifier(Info, flaky.clone());
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    h.sweep().await;
    assert_eq!(h.sent().len(), 1);
    for arrived in [0, 1, 1] {
        h.clock.advance(SUMMARY_RETRY_SECS);
        h.sweep().await;
        assert_eq!(flaky.inner.snapshot().len(), arrived);
    }
    assert_eq!(h.sent(), [], "the working channel got it once");
    assert_eq!(h.audited("ALERT_SUMMARY_NOT_SENT").len(), 0);
}

#[tokio::test]
async fn giving_up_a_summary_is_recorded() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    let flaky = Flaky::new(u64::MAX);
    h.state.dispatcher.add_notifier(Info, flaky.clone());
    h.clock.advance(GROUP_WINDOW_SECS);
    for _ in 0..SUMMARY_ATTEMPTS {
        h.sweep().await;
        assert_eq!(h.audited("ALERT_SUMMARY_NOT_SENT"), [] as [Value; 0]);
        h.clock.advance(SUMMARY_RETRY_SECS);
    }
    h.sweep().await;
    let tried = u64::MAX - flaky.failures.load(Ordering::SeqCst);
    assert_eq!(tried, u64::from(SUMMARY_ATTEMPTS));
    assert_eq!(
        h.audited("ALERT_SUMMARY_NOT_SENT"),
        [json!({
            "alert": "BYPASS_DOH_ATTEMPT",
            "severity": "HIGH_TAMPER",
            "alert_count": 1,
            "attempts": SUMMARY_ATTEMPTS,
            "delivered": 1,
        })]
    );
}

#[tokio::test]
async fn a_device_that_goes_silent_or_is_released_still_has_its_count_sent() {
    let h = harness();
    assert_eq!(h.heartbeat(1, vec![]).await, StatusCode::OK);
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.sent();
    h.clock.advance(4_000);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    let silent = h.sent();
    assert!(
        silent.contains(&one(CriticalDeadman, Critical)),
        "{silent:?}"
    );
    h.state
        .db
        .in_transaction(|tx| tx.set_device_deadman_state(LAPTOP, "unenrolled", Some(T0 + 4_000)))
        .expect("release");
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 1)]);
}

#[tokio::test]
async fn each_ally_gets_what_their_channel_asks_for() {
    let (url, mut arrived) = sink().await;
    let h = harness_allowing(&[&url]);
    h.add_channel("all", ALLY, &url, "WARN");
    h.add_channel("severe", COLLEAGUE, &url, "HIGH_TAMPER");

    h.say(BypassQuicAttempt, Warn).await;
    h.say(BypassQuicAttempt, Warn).await;
    h.state.dispatcher.idle().await;
    assert_eq!(received(&mut arrived), ["all"]);
    h.say(BypassQuicAttempt, HighTamper).await;
    h.state.dispatcher.idle().await;
    assert_eq!(received(&mut arrived), ["all", "severe"]);
    h.say(BypassQuicAttempt, HighTamper).await;
    // One that is added during the window gets the count.
    h.add_channel("late", COLLEAGUE, &url, "WARN");
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(received(&mut arrived), ["all", "late", "severe"]);

    h.say(BypassQuicAttempt, Warn).await;
    h.say(BypassQuicAttempt, Warn).await;
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    h.state.dispatcher.idle().await;
    assert_eq!(received(&mut arrived), ["all", "all", "late", "late"]);
}

#[tokio::test]
async fn the_scheduler_sends_the_count() {
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.clock.advance(GROUP_WINDOW_SECS);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&h.state), Duration::from_millis(10));
    let counted = more(BypassDohAttempt, HighTamper, 1);
    timeout(Duration::from_secs(20), async {
        while !h
            .sent
            .snapshot()
            .iter()
            .any(|a| matches!(a.kind, AlertKind::Event(_)) && summary_of(a) == counted)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the count");
    scheduler.abort();
}

#[tokio::test]
async fn a_clock_that_jumps_ends_the_window() {
    for jump in [T0 - 86_400, T0 + 10 * 86_400] {
        let h = harness();
        h.say(BypassDohAttempt, HighTamper).await;
        h.say(BypassDohAttempt, HighTamper).await;
        h.sent();
        h.clock.set(jump);
        h.say(BypassDohAttempt, HighTamper).await;
        assert_eq!(h.sent(), [one(BypassDohAttempt, HighTamper)], "{jump}");
        h.sweep().await;
        assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 1)], "{jump}");
    }

    // Also if no event follows, and between two attempts.
    let h = harness();
    h.say(BypassDohAttempt, HighTamper).await;
    h.say(BypassDohAttempt, HighTamper).await;
    h.sent();
    let flaky = Flaky::new(1);
    h.state.dispatcher.add_notifier(Info, flaky.clone());
    h.clock.set(T0 - 86_400);
    h.sweep().await;
    assert_eq!(h.sent().len(), 1);
    h.clock.set(T0 - 2 * 86_400);
    h.sweep().await;
    assert_eq!(flaky.inner.snapshot().len(), 1);
}

#[tokio::test]
async fn the_first_finding_is_sent_at_once_and_one_message_counts_the_others() {
    let h = harness();
    h.report(LAPTOP, &[adult(T0)]).await;
    assert_eq!(h.texts(), [FIRST_ONLY]);
    for _ in 0..14 {
        h.clock.advance(60);
        h.find(ContentCategory::Adult, ContentAction::Block).await;
    }
    h.sweep().await;
    assert_eq!(h.texts(), [] as [&str; 0]);
    h.clock.advance(60);
    h.sweep().await;
    let sent = h.sent.snapshot();
    assert_eq!(
        sent[0].metadata,
        json!({
            "repeated": 14, "from": T0, "to": T0 + 840,
            "category": "adult", "found_from": T0 + 60, "found_to": T0 + 840,
        })
    );
    assert_eq!(sent[0].severity, Warn);
    assert_eq!(
        h.texts(),
        ["14 more reports of adult content arrived within 14 minutes of the first alert."]
    );
    assert_eq!(h.stored(), ["WARN"; 15], "every finding is stored");
    h.sweep().await;
    h.find(ContentCategory::Adult, ContentAction::Block).await;
    assert_eq!(h.texts(), [FIRST_ONLY], "a new window");
}

#[tokio::test]
async fn a_finding_is_not_hidden_behind_another_category_action_device_or_severity() {
    let h = harness();
    for _ in 0..3 {
        h.find(ContentCategory::Adult, ContentAction::Block).await;
        h.find(ContentCategory::ProxyBypass, ContentAction::Block)
            .await;
    }
    assert_eq!(h.texts().len(), 2);
    h.find(ContentCategory::Adult, ContentAction::None).await;
    assert_eq!(h.texts().len(), 1, "another action");
    h.report(PHONE, &[adult(T0)]).await;
    assert_eq!(h.texts().len(), 1, "another device");
    let severe = TelemetryEvent {
        severity: HighTamper,
        ..adult(T0)
    };
    h.report(LAPTOP, &[severe]).await;
    assert_eq!(h.sent(), [one(LocalAiFlagged, HighTamper)]);
    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(h.sent(), [one(BypassDohAttempt, HighTamper)]);

    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    let mut texts = h.texts();
    texts.sort();
    assert_eq!(
        texts,
        [
            "2 more reports of adult content arrived within 1 minute of the first alert.",
            "2 more reports of looking for ways around the filter arrived within 1 minute of the first alert.",
        ]
    );
}

#[tokio::test]
async fn a_malformed_or_lost_finding_is_never_counted() {
    let h = harness();
    h.report(LAPTOP, &[adult(T0), adult(T0)]).await;
    assert_eq!(h.sent().len(), 1);
    let mut malformed = adult(T0);
    malformed.metadata["text"] = "anything".into();
    let dropped = TelemetryEvent {
        metadata: json!({
            "reason": "events_dropped_from_full_queue",
            "dropped_events": 3, "first_ts": T0, "last_ts": T0,
        }),
        ..adult(T0)
    };
    // The ID of a finding that is stored, for another finding.
    let first = adult(T0);
    let mut reused = adult(T0);
    reused.event_id.clone_from(&first.event_id);
    reused.metadata["confidence_percent"] = 1.into();
    h.report(LAPTOP, &[malformed, dropped, first, reused]).await;
    assert_eq!(h.sent(), vec![one(LocalAiFlagged, Warn); 3]);
    assert_eq!(h.audited("CONTENT_REPORT_REJECTED").len(), 1);
    h.clock.advance(GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(LocalAiFlagged, Warn, 2)]);
}

#[tokio::test]
async fn findings_that_arrive_late_say_so() {
    let late = "The device reported this late: by its clock, this was found 5 hours before the report arrived.";
    let start = "arrived within 1 minute of the first alert.";
    let hours = |n: u64| T0 - n * 3_600;
    for (found, expected) in [
        (
            vec![hours(5), hours(4), hours(2)],
            format!(
                "2 more reports of adult content {start} The device sent them late: by its clock, they were found between 4 hours and 2 hours before that alert."
            ),
        ),
        (
            vec![hours(5), hours(5), hours(5) + 60],
            format!(
                "2 more reports of adult content {start} The device sent them late: by its clock, they were found between 5 hours and 4 hours before that alert."
            ),
        ),
        (
            vec![hours(5), hours(4), hours(4)],
            format!(
                "2 more reports of adult content {start} The device sent them late: by its clock, they were found 4 hours before that alert."
            ),
        ),
        (
            vec![hours(5), T0, hours(4)],
            format!(
                "2 more reports of adult content {start} The device sent some of them late: by its clock, the earliest was found 4 hours before that alert."
            ),
        ),
        (
            vec![hours(5), T0 - 300],
            format!(
                "1 more report of adult content {start} The device sent it late: by its clock, it was found less than an hour before that alert."
            ),
        ),
        // Not late, and a device whose clock is ahead.
        (
            vec![hours(5), T0 - 299, T0 + 9_000],
            format!("2 more reports of adult content {start}"),
        ),
    ] {
        let h = harness();
        let events: Vec<_> = found.iter().map(|&at| adult(at)).collect();
        assert_eq!(h.heartbeat(1, events).await, StatusCode::OK);
        assert_eq!(
            h.sent.snapshot()[0].metadata,
            json!({ "reported_late": true, "found_at": hours(5) })
        );
        assert_eq!(h.texts(), [late]);
        h.clock.advance(GROUP_WINDOW_SECS);
        h.sweep().await;
        let to = h.sent.snapshot()[0].metadata["found_to"].as_u64();
        assert!(to.is_some_and(|to| to <= T0), "never in the future");
        assert_eq!(h.texts(), [expected]);
    }
}

#[tokio::test]
async fn a_late_finding_joins_the_window_that_is_open_when_it_arrives() {
    let h = harness();
    h.report(LAPTOP, &[adult(T0)]).await;
    h.texts();
    h.clock.advance(120);
    h.report(LAPTOP, &[adult(T0 - 3 * 86_400)]).await;
    assert_eq!(h.texts(), [] as [&str; 0]);
    h.clock.advance(GROUP_WINDOW_SECS - 120);
    h.sweep().await;
    assert_eq!(
        h.texts(),
        [
            "1 more report of adult content arrived within 2 minutes of the first alert. The device sent it late: by its clock, it was found 3 days before that alert."
        ]
    );
}

#[tokio::test]
async fn the_count_of_findings_survives_a_restart_and_a_channel_that_failed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    let db = reopen(&path, key);
    seed(&db, &keypair);
    let h = serve(db, keypair, T0, &[]);
    h.report(LAPTOP, &[adult(T0 - 7_200), adult(T0 - 7_200)])
        .await;
    assert_eq!(h.sent().len(), 1);
    let Harness {
        state,
        app,
        keypair,
        ..
    } = h;
    drop((state, app));

    let h = serve(reopen(&path, key), keypair, T0 + 60, &[]);
    h.find(ContentCategory::Adult, ContentAction::Block).await;
    assert_eq!(h.sent(), [], "the window is still open");
    let flaky = Flaky::new(1);
    h.state.dispatcher.add_notifier(Info, flaky.clone());
    h.clock.set(T0 + GROUP_WINDOW_SECS);
    h.sweep().await;
    let expected = "2 more reports of adult content arrived within 1 minute of the first alert. The device sent some of them late: by its clock, the earliest was found 2 hours before that alert.";
    assert_eq!(h.texts(), [expected]);
    assert_eq!(flaky.inner.snapshot().len(), 0);
    h.clock.advance(SUMMARY_RETRY_SECS);
    h.sweep().await;
    assert_eq!(h.texts(), [] as [&str; 0], "this one has it");
    let again = flaky.inner.snapshot();
    assert_eq!(again.len(), 1);
    // The same words, although it is later now.
    assert!(again[0].body.starts_with(expected));
}

#[tokio::test]
async fn a_count_from_schema_version_8_goes_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    let db = reopen(&path, key);
    seed(&db, &keypair);
    drop(db);
    let conn = rusqlite::Connection::open(&path).expect("open");
    conn.execute_batch(&format!(
        "DROP TABLE alert_groups;
         CREATE TABLE alert_groups (
             id               INTEGER PRIMARY KEY AUTOINCREMENT,
             device_id        TEXT NOT NULL REFERENCES devices(id),
             kind             TEXT NOT NULL,
             started_at       INTEGER NOT NULL,
             closed           INTEGER NOT NULL DEFAULT 0,
             sent_severity    TEXT NOT NULL,
             held             INTEGER NOT NULL DEFAULT 0,
             held_severity    TEXT,
             last_held_at     INTEGER,
             attempts         INTEGER NOT NULL DEFAULT 0,
             last_attempt_at  INTEGER,
             delivered_to     TEXT NOT NULL DEFAULT '[]'
         );
         CREATE UNIQUE INDEX alert_groups_open ON alert_groups(device_id, kind) WHERE closed = 0;
         INSERT INTO alert_groups
             (device_id, kind, started_at, sent_severity, held, held_severity, last_held_at)
         VALUES ('{LAPTOP}', 'BYPASS_DOH_ATTEMPT', {T0}, 'HIGH_TAMPER', 4, 'HIGH_TAMPER', {T0} + 30);
         PRAGMA user_version = 8;"
    ))
    .expect("version 8");
    drop(conn);

    let h = serve(reopen(&path, key), keypair, T0 + 60, &[]);
    h.say(BypassDohAttempt, HighTamper).await;
    assert_eq!(h.sent(), [], "the window is still open");
    h.find(ContentCategory::Adult, ContentAction::Block).await;
    h.find(ContentCategory::ProxyBypass, ContentAction::Block)
        .await;
    assert_eq!(h.sent().len(), 2, "two windows of one kind");
    h.clock.set(T0 + GROUP_WINDOW_SECS);
    h.sweep().await;
    assert_eq!(h.sent(), [more(BypassDohAttempt, HighTamper, 5)]);
}
