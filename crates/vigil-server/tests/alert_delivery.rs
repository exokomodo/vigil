//! Alerts are delivered to each channel independently, without holding up whoever raised them, and
//! every alert that does not arrive is recorded.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier, ServerKeypair,
    TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity, sign_device_request,
    sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, NewDevice};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::destination::{DestinationPolicy, HostResolver};
use vigil_server::notify::{
    AlertDetails, AlertDispatcher, AlertMessage, DELIVERY_TIMEOUT, Deliveries,
};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const COLLEAGUE: &str = "mod_colleague";
const DEVICES: [&str; 3] = ["dev_laptop", "dev_phone", "dev_tablet"];
/// Looking this host up never ends.
const UNRESPONSIVE: &str = "https://unresponsive.example.test";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

struct UnresponsiveResolver;

#[async_trait]
impl HostResolver for UnresponsiveResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
        std::future::pending().await
    }
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
    session: String,
}

/// Two moderators assigned to Sam, who has three devices.
fn seed(db: &Database, keypair: &DeviceKeypair) {
    for id in [ALLY, COLLEAGUE] {
        db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
            .expect("moderator");
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    for id in [ALLY, COLLEAGUE] {
        db.assign_moderator(id, SAM, "primary", T0).expect("assign");
    }
    for id in DEVICES {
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

fn serve(db: Database, keypair: DeviceKeypair, allowed: &[&str]) -> Harness {
    let session = random();
    db.create_moderator_session(&session, ALLY, T0, T0 + 86_400)
        .expect("session");
    let allowed = allowed
        .iter()
        .map(|text| text.parse().expect("destination"))
        .collect();
    let policy = DestinationPolicy::new(allowed).with_resolver(Arc::new(UnresponsiveResolver));
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_destinations(policy),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        keypair,
        session,
    }
}

fn harness(allowed: &[&str]) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    seed(&db, &keypair);
    serve(db, keypair, allowed)
}

fn channel(id: &str, moderator: &str, config: &str) -> AlertChannelRecord {
    AlertChannelRecord {
        id: id.to_owned(),
        moderator_id: moderator.to_owned(),
        kind: "ntfy".to_owned(),
        config_json: Some(config.to_owned()),
        min_severity: "WARN".to_owned(),
        enabled: true,
    }
}

fn ntfy(base_url: &str) -> String {
    json!({ "base_url": base_url, "topic": random() }).to_string()
}

fn alert(severity: TelemetrySeverity) -> AlertMessage {
    AlertMessage::new(
        severity,
        TamperEventKind::FirewallRuleTamper,
        DEVICES[0],
        SAM,
        T0,
        &AlertDetails::None,
    )
}

/// A web server on loopback that announces every request it gets.
async fn sink() -> (String, mpsc::UnboundedReceiver<()>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let router = Router::new().fallback(move || {
        let _ = sender.send(());
        std::future::ready(StatusCode::OK)
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, router).await });
    (url, receiver)
}

impl Harness {
    fn add_channel(&self, id: &str, moderator: &str, config: &str) {
        let channel = channel(id, moderator, config);
        self.state.db.create_alert_channel(&channel).expect("save");
    }

    async fn dispatch(&self, severity: TelemetrySeverity) -> Deliveries {
        self.state
            .dispatcher
            .dispatch_for_user(&self.state.db, SAM, &alert(severity))
            .await
    }

    async fn heartbeat(&self, events: Vec<TelemetryEvent>) -> StatusCode {
        let payload = HeartbeatPayload {
            device_id: DEVICES[0].to_owned(),
            seq: 1,
            device_unix_ts: T0,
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
        let path = "/api/v1/heartbeat";
        let signature = sign_device_request(&self.keypair, "POST", path, T0, &body);
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("X-Device-Id", DEVICES[0])
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        response.status()
    }

    async fn channels(&self, method: &str, body: &Value) -> (StatusCode, Value) {
        self.call(method, "/api/v1/mod/alerts/channels", body).await
    }

    async fn change(&self, id: &str, body: &Value) -> (StatusCode, Value) {
        let path = format!("/api/v1/mod/alerts/channels/{id}");
        self.call("PATCH", &path, body).await
    }

    async fn test(&self, id: &str) -> (StatusCode, Value) {
        let path = format!("/api/v1/mod/alerts/channels/{id}/test");
        self.call("POST", &path, &Value::Null).await
    }

    async fn call(&self, method: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    /// The channel and details of each audit entry for `action`, oldest first.
    fn audited(&self, action: &str) -> Vec<(String, Value)> {
        let mut entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries.reverse();
        entries
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| {
                let details = serde_json::from_str(&entry.details_json).expect("details");
                (entry.target_id.expect("target"), details)
            })
            .collect()
    }
}

#[tokio::test]
async fn an_unresponsive_channel_does_not_delay_the_others() {
    let (url, mut received) = sink().await;
    let h = harness(&[&url]);
    h.add_channel("chn_a", ALLY, &ntfy(UNRESPONSIVE));
    h.add_channel("chn_b", ALLY, &ntfy(&url));
    h.add_channel("chn_c", COLLEAGUE, &ntfy(&url));

    let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    received.recv().await.expect("the other channel");
    received.recv().await.expect("the other moderator");
    // The first delivery has neither succeeded nor failed yet.
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 0);
}

#[tokio::test(start_paused = true)]
async fn heartbeats_and_the_sweep_do_not_wait_for_a_destination() {
    let h = harness(&[]);
    h.add_channel("chn_a", ALLY, &ntfy(UNRESPONSIVE));
    // Paused time only moves when something waits for a timer.
    let started = Instant::now();

    let event = TelemetryEvent {
        event_id: "evt_1".to_owned(),
        ts: T0,
        severity: TelemetrySeverity::HighTamper,
        kind: TamperEventKind::FirewallRuleTamper,
        metadata: json!({}),
    };
    assert_eq!(h.heartbeat(vec![event]).await, StatusCode::OK);
    h.clock.advance(10_000);
    let transitions = sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(transitions.len(), DEVICES.len());
    assert_eq!(started.elapsed(), Duration::ZERO);

    h.state.dispatcher.idle().await;
    assert!(started.elapsed() <= DELIVERY_TIMEOUT);
    let failed = h.audited("ALERT_DELIVERY_FAILED");
    assert_eq!(failed.len(), 1 + DEVICES.len());
    assert!(failed.iter().all(|(channel, _)| channel == "chn_a"));
    assert_eq!(
        failed[0].1,
        json!({
            "kind": "ntfy",
            "reason": "alert not sent: the destination host could not be resolved",
            "alert": "FIREWALL_RULE_TAMPER",
            "severity": "HIGH_TAMPER",
            "device_id": DEVICES[0],
        })
    );
}

#[tokio::test(start_paused = true)]
async fn a_destination_that_never_answers_is_given_up_and_recorded() {
    // Connections are accepted by the system, and nothing reads them.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let (web, mail) = (format!("http://{addr}"), format!("smtp://{addr}"));
    let h = harness(&[&web, &mail]);
    h.add_channel("chn_web", ALLY, &ntfy(&web));
    let mut email = channel("chn_mail", ALLY, "");
    email.kind = "smtp".to_owned();
    let settings = json!({
        "host": addr.ip().to_string(),
        "port": addr.port(),
        "from": "vigil@example.test",
        "to": "ally@example.test",
        "starttls": false,
    });
    email.config_json = Some(settings.to_string());
    h.state.db.create_alert_channel(&email).expect("save");

    let started = Instant::now();
    let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    h.state.dispatcher.idle().await;
    assert!(started.elapsed() <= DELIVERY_TIMEOUT + Duration::from_millis(10));
    let failed = h.audited("ALERT_DELIVERY_FAILED");
    assert_eq!(failed.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn many_minor_alerts_neither_displace_nor_delay_a_severe_one() {
    let h = harness(&[]);
    h.add_channel("chn_a", ALLY, &ntfy(UNRESPONSIVE));
    for _ in 0..300 {
        let _ = h.dispatch(TelemetrySeverity::Warn).await;
    }
    let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    h.state.dispatcher.idle().await;

    let failed = h.audited("ALERT_DELIVERY_FAILED");
    let severe = failed
        .iter()
        .position(|(_, details)| details["severity"] == "HIGH_TAMPER");
    assert!(severe.expect("the severe alert") < 10);
    // Each alert is accounted for: by an entry of its own, or in a count of those not accepted.
    let minor = failed
        .iter()
        .filter(|(_, details)| details["severity"] == "WARN" && details["alert"] != "MORE_ALERTS")
        .count();
    let refused: u64 = failed
        .iter()
        .filter_map(|(_, details)| details["alert_count"].as_u64())
        .sum();
    assert!(refused > 0);
    assert_eq!(minor as u64 + refused, 300);
}

/// A web server on loopback that takes a moment for each alert, and passes on its text.
async fn slow_sink() -> (String, mpsc::UnboundedReceiver<String>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let router = Router::new().fallback(move |text: String| {
        let sender = sender.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = sender.send(text);
            StatusCode::OK
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, router).await });
    (url, receiver)
}

fn about(device: &str, kind: TamperEventKind) -> AlertMessage {
    let severity = TelemetrySeverity::HighTamper;
    AlertMessage::new(severity, kind, device, SAM, T0, &AlertDetails::None)
}

fn firewall_events(count: usize) -> Vec<TelemetryEvent> {
    let event = |n| TelemetryEvent {
        event_id: format!("evt_{n}"),
        ts: T0,
        severity: TelemetrySeverity::HighTamper,
        kind: TamperEventKind::FirewallRuleTamper,
        metadata: json!({}),
    };
    (0..count).map(event).collect()
}

#[tokio::test]
async fn each_device_and_each_kind_that_the_server_raises_has_its_own_share_of_the_queue() {
    let (url, mut received) = slow_sink().await;
    let h = harness(&[&url]);
    h.add_channel("chn_a", ALLY, &ntfy(&url));
    let (db, dispatcher) = (&h.state.db, &h.state.dispatcher);
    assert_eq!(h.heartbeat(firewall_events(300)).await, StatusCode::OK);
    // The same device: what the server raises itself.
    for kind in [
        TamperEventKind::ClockTamper,
        TamperEventKind::MdmProfileRemoved,
        TamperEventKind::JournalChainBroken,
    ] {
        let alert = about(DEVICES[0], kind);
        let _ = dispatcher.dispatch_for_user(db, SAM, &alert).await;
    }
    // A release that a device reports, which the server has checked.
    let release = about(DEVICES[0], TamperEventKind::CleanUnenroll);
    let _ = dispatcher.dispatch_reported(db, SAM, &release).await;
    // Another device, with an event and with its silence.
    let other = about(DEVICES[1], TamperEventKind::FirewallRuleTamper);
    let _ = dispatcher.dispatch_reported(db, SAM, &other).await;
    h.clock.advance(10_000);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    dispatcher.idle().await;

    let texts: Vec<String> = std::iter::from_fn(|| received.try_recv().ok()).collect();
    let position = |device: &str, kind: &str| {
        let line = format!("Device: {device} | User: {SAM} | Kind: {kind} |");
        texts.iter().position(|text| text.contains(&line))
    };
    for (device, kind) in [
        (DEVICES[0], "CLOCK_TAMPER"),
        (DEVICES[0], "MDM_PROFILE_REMOVED"),
        (DEVICES[0], "JOURNAL_CHAIN_BROKEN"),
        (DEVICES[0], "CLEAN_UNENROLL"),
        (DEVICES[1], "FIREWALL_RULE_TAMPER"),
        (DEVICES[0], "CRITICAL_DEADMAN"),
        (DEVICES[1], "CRITICAL_DEADMAN"),
        (DEVICES[2], "CRITICAL_DEADMAN"),
    ] {
        // Neither left out nor waiting for the others.
        let place = position(device, kind).unwrap_or_else(|| panic!("{kind} about {device}"));
        assert!(place < 200, "{kind} about {device} came as number {place}");
    }
}

#[tokio::test]
async fn alerts_that_did_not_fit_are_counted_in_a_message_of_their_own() {
    let (url, mut received) = slow_sink().await;
    let h = harness(&[&url]);
    h.add_channel("chn_a", ALLY, &ntfy(&url));
    assert_eq!(h.heartbeat(firewall_events(1_000)).await, StatusCode::OK);
    h.state.dispatcher.idle().await;

    let texts: Vec<String> = std::iter::from_fn(|| received.try_recv().ok()).collect();
    let sent = texts.iter().filter(|t| t.contains("FIREWALL_RULE_TAMPER"));
    let counted: Vec<u64> = texts
        .iter()
        .filter(|text| text.contains("Kind: MORE_ALERTS"))
        .map(|text| {
            assert!(text.contains(DEVICES[0]));
            let rest = text.strip_prefix("Alerts that were not sent one by one: ");
            let count = rest.and_then(|rest| rest.split('.').next());
            count.expect("a count").parse().expect("a number")
        })
        .collect();
    assert!((1..5).contains(&counted.len()), "{counted:?}");
    assert_eq!(sent.count() as u64 + counted.iter().sum::<u64>(), 1_000);

    // The audit log names the device.
    let entries = h.audited("ALERT_DELIVERY_FAILED");
    assert!(entries.iter().all(|(_, d)| d["device_id"] == DEVICES[0]));
    let audited = entries
        .iter()
        .filter_map(|(_, d)| d["alert_count"].as_u64());
    assert_eq!(audited.sum::<u64>(), counted.iter().sum::<u64>());
}

#[tokio::test(start_paused = true)]
async fn stopping_records_the_alerts_that_were_still_waiting() {
    let h = harness(&[]);
    h.add_channel("chn_a", ALLY, &ntfy(UNRESPONSIVE));
    for _ in 0..10 {
        let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    }
    // Let the first deliveries begin.
    tokio::time::sleep(Duration::from_millis(1)).await;

    let started = Instant::now();
    h.state.dispatcher.stop().await;
    assert!(started.elapsed() <= DELIVERY_TIMEOUT);
    let stopped = |h: &Harness| {
        let failed = h.audited("ALERT_DELIVERY_FAILED");
        let stopped = failed.iter().filter(|(_, details)| {
            details["reason"] == "the server stopped before the alert was sent"
        });
        (failed.len(), stopped.count())
    };
    let (failed, waiting) = stopped(&h);
    assert_eq!(failed, 10);
    assert!((1..10).contains(&waiting));

    let _ = h.dispatch(TelemetrySeverity::Warn).await;
    h.state.dispatcher.idle().await;
    assert_eq!(stopped(&h), (11, waiting + 1));
}

fn reopen(path: &Path) -> Database {
    Database::open(path, generate_master_key()).expect("db")
}

#[tokio::test]
async fn an_unusable_channel_is_recorded_and_shown_and_the_others_still_deliver() {
    let (url, mut received) = sink().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let keypair = DeviceKeypair::generate();
    let topic = random();
    {
        // Settings saved under another master key cannot be decrypted.
        let db = reopen(&path);
        seed(&db, &keypair);
        let config = json!({ "base_url": url, "topic": topic }).to_string();
        db.create_alert_channel(&channel("chn_a", ALLY, &config))
            .expect("save");
    }
    let h = serve(reopen(&path), keypair, &[&url]);
    h.add_channel("chn_b", ALLY, &topic);
    h.add_channel("chn_c", ALLY, &ntfy(&url));

    let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    received.recv().await.expect("the usable channel");
    let unusable = h.audited("ALERT_CHANNEL_UNUSABLE");
    let ids: Vec<&str> = unusable.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["chn_a", "chn_b"]);
    for (_, details) in &unusable {
        assert!(!details.to_string().contains(&topic), "settings in audit");
        assert_eq!(details["alert"], "FIREWALL_RULE_TAMPER");
    }

    let (status, listed) = h.channels("GET", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let shown: Vec<&Value> = (0..3).map(|i| &listed[i]["status"]).collect();
    assert_eq!(shown, ["unusable", "unusable", "ready"]);
    assert_eq!(listed[0]["config_json"], Value::Null);

    // The owner repairs a channel by saving its settings again.
    let config = json!({ "base_url": url, "topic": random() });
    let update = json!({ "id": "chn_a", "kind": "ntfy", "config": config });
    let (status, saved) = h.channels("PUT", &update).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["status"], "ready");
    let _ = h.dispatch(TelemetrySeverity::HighTamper).await;
    h.state.dispatcher.idle().await;
    assert_eq!(h.audited("ALERT_CHANNEL_UNUSABLE").len(), 3);
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_channel_that_an_earlier_version_set_to_weekly_works_and_can_be_changed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("vigil.db");
    let key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    let db = Database::open(&path, key).expect("db");
    seed(&db, &keypair);
    let old = channel("chn_old", ALLY, &ntfy(UNRESPONSIVE));
    db.create_alert_channel(&old).expect("save");
    drop(db);
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute_batch(
            "ALTER TABLE alert_channels ADD COLUMN digest_mode TEXT NOT NULL DEFAULT 'instant';
             UPDATE alert_channels SET digest_mode = 'weekly';",
        )
        .expect("earlier schema");

    let h = serve(Database::open(&path, key).expect("upgrade"), keypair, &[]);
    let _ = h.dispatch(TelemetrySeverity::Warn).await;
    h.state.dispatcher.idle().await;
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 1, "sent at once");

    let (status, listed) = h.channels("GET", &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed[0]["id"], "chn_old");
    assert!(listed[0].get("digest_mode").is_none());

    // A client from before the setting was removed still sends it.
    let mut change = json!({
        "id": "chn_old",
        "kind": "ntfy",
        "config": { "base_url": "https://203.0.114.10", "topic": random() },
        "digest_mode": "daily",
    });
    let (status, _) = h.channels("PUT", &change).await;
    assert_eq!(status, StatusCode::OK);
    change.as_object_mut().expect("object").remove("id");
    let (status, created) = h.channels("PUT", &change).await;
    assert_eq!(status, StatusCode::OK);
    assert!(created.get("digest_mode").is_none());
}

#[tokio::test]
async fn a_test_says_whether_the_channel_took_it() {
    let (url, mut received) = sink().await;
    let h = harness(&[&url]);
    // Only severe alerts go to this channel, and a test goes there all the same.
    let mut working = channel("chn_works", ALLY, &ntfy(&url));
    working.min_severity = "CRITICAL_DEADMAN".to_owned();
    h.state.db.create_alert_channel(&working).expect("save");
    h.add_channel("chn_silent", ALLY, &ntfy(UNRESPONSIVE));
    h.add_channel("chn_broken", ALLY, "{}");

    let (status, answer) = h.test("chn_works").await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({ "delivered": true }))
    );
    received.try_recv().expect("the test alert");
    assert!(received.try_recv().is_err(), "one alert, to one channel");

    // Not before the real delivery: a stopped clock jumps to the timeout while the runtime waits for the network.
    tokio::time::pause();
    for id in ["chn_silent", "chn_broken"] {
        let (status, answer) = h.test(id).await;
        assert_eq!(
            (status, answer),
            (StatusCode::OK, json!({ "delivered": false }))
        );
    }

    let failed = h.audited("ALERT_DELIVERY_FAILED");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, "chn_silent");
    assert_eq!(failed[0].1["alert"], "CHANNEL_TEST");
    let tested = h.audited("ALERT_CHANNEL_TESTED");
    let ids: Vec<&str> = tested.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["chn_works", "chn_silent", "chn_broken"]);
}

#[tokio::test]
async fn a_failed_test_gives_one_reason_for_every_destination_that_cannot_be_used() {
    let h = harness(&[]);
    for (id, url) in [
        ("chn_private", "https://10.0.0.1"),
        ("chn_plain", "http://203.0.114.10"),
    ] {
        h.add_channel(id, ALLY, &ntfy(url));
        assert_eq!(h.test(id).await.1["delivered"], false, "{id}");
    }
    let failed = h.audited("ALERT_DELIVERY_FAILED");
    assert_eq!(failed.len(), 2);
    assert_eq!(failed[0].1, failed[1].1);
    assert_eq!(h.audited("ALERT_DESTINATION_REFUSED").len(), 0);
}

#[tokio::test]
async fn a_test_is_refused_for_a_channel_that_is_off_or_someone_elses_and_after_too_many() {
    let (url, mut received) = sink().await;
    let h = harness(&[&url]);
    h.add_channel("chn_theirs", COLLEAGUE, &ntfy(&url));
    let mut off = channel("chn_off", ALLY, &ntfy(&url));
    off.enabled = false;
    h.state.db.create_alert_channel(&off).expect("save");
    h.add_channel("chn_mine", ALLY, &ntfy(&url));

    for id in ["chn_theirs", "chn_unknown"] {
        assert_eq!(h.test(id).await.0, StatusCode::NOT_FOUND, "{id}");
    }
    assert_eq!(h.test("chn_off").await.0, StatusCode::CONFLICT);
    assert!(received.try_recv().is_err(), "nothing was sent");

    for _ in 0..10 {
        assert_eq!(h.test("chn_mine").await.0, StatusCode::OK);
    }
    assert_eq!(h.test("chn_mine").await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_change_keeps_the_settings_and_whatever_it_does_not_name() {
    let (url, mut received) = sink().await;
    let h = harness(&[&url]);
    h.add_channel("chn_mine", ALLY, &ntfy(&url));
    h.add_channel("chn_theirs", COLLEAGUE, &ntfy(&url));
    h.add_channel("chn_broken", ALLY, "{}");

    let (status, saved) = h
        .change("chn_mine", &json!({ "min_severity": "INFO" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (&saved["min_severity"], &saved["enabled"]),
        (&json!("INFO"), &json!(true))
    );
    for enabled in [false, true] {
        let (status, saved) = h.change("chn_mine", &json!({ "enabled": enabled })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&saved["min_severity"], &saved["enabled"]),
            (&json!("INFO"), &json!(enabled))
        );
    }
    assert_eq!(h.audited("ALERT_CHANNEL_DISABLED").len(), 1);
    assert_eq!(h.audited("ALERT_CHANNEL_UPDATED").len(), 2);
    assert_eq!(h.test("chn_mine").await.1["delivered"], true);
    received.try_recv().expect("sent with the stored settings");

    // One that cannot be used can still be turned off.
    let (status, saved) = h.change("chn_broken", &json!({ "enabled": false })).await;
    assert_eq!((status, &saved["enabled"]), (StatusCode::OK, &json!(false)));

    for id in ["chn_theirs", "chn_unknown"] {
        let (status, _) = h.change(id, &json!({ "enabled": false })).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{id}");
    }
    let theirs = h.state.db.list_alert_channels(COLLEAGUE).expect("list");
    assert!(theirs[0].enabled);
}
