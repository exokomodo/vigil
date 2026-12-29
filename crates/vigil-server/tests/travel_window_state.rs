//! A device on a travel window keeps one state across heartbeats and dead-man's-switch sweeps.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier,
    ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity,
    sign_device_request, sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice, UnlockGrantRecord};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::dns_gateway::GatewayWitness;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_target";
const GRACE: u64 = 3_600;
const WINDOW: u64 = 10 * GRACE;

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    base_url: String,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Harness {
    async fn start() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("open db");
        let clock = Arc::new(ManualServerClock::new(T0));
        let notifier = Arc::new(MemoryNotifier::new());
        let dispatcher = AlertDispatcher::new();
        dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
        let keypair = DeviceKeypair::generate();
        let password = uuid::Uuid::new_v4().simple().to_string();

        db.create_moderator(
            "mod_1",
            "ally@example.org",
            "Ally",
            &password,
            "pk",
            "kid",
            T0,
        )
        .expect("moderator");
        db.create_user("usr_1", "Sam", None, T0).expect("user");
        db.assign_moderator("mod_1", "usr_1", "primary", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: DEVICE,
            user_id: "usr_1",
            name: DEVICE,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: GRACE,
            enrolled_at: T0,
        })
        .expect("device");
        db.insert_unlock_grant(&UnlockGrantRecord {
            id: "grt_travel".to_owned(),
            device_id: DEVICE.to_owned(),
            moderator_id: "mod_1".to_owned(),
            scope_json: serde_json::to_string(&GrantScope::TravelWindow).expect("scope json"),
            reason: "test".to_owned(),
            not_before: T0,
            expires_at: T0 + WINDOW,
            payload_jcs: "{}".to_owned(),
            moderator_key_id: "kid".to_owned(),
            signature_b64: "sig".to_owned(),
            revoked_at: None,
            created_at: T0,
        })
        .expect("grant");

        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            dispatcher,
        ));
        let (addr, server) =
            spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("spawn server");
        Self {
            state,
            clock,
            notifier,
            keypair,
            base_url: format!("http://{addr}"),
            server,
        }
    }

    fn device_state(&self) -> String {
        let device = self.state.db.get_device(DEVICE).expect("db");
        device.expect("device").deadman_state
    }

    async fn heartbeat(
        &self,
        seq: u64,
        health_flags: HealthFlags,
        events: Vec<TelemetryEvent>,
    ) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: DEVICE.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: 100,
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
        let body = serde_json::to_vec(&signed).expect("serialize");
        let path = "/api/v1/heartbeat";
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        Client::new()
            .post(format!("{}{path}", self.base_url))
            .header("Content-Type", "application/json")
            .header("X-Device-Id", DEVICE)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .expect("post")
            .status()
    }

    async fn healthy_heartbeat(&self, seq: u64) {
        let status = self
            .heartbeat(seq, HealthFlags::healthy(), Vec::new())
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    async fn degraded_heartbeat(&self, seq: u64) {
        let status = self.heartbeat(seq, unhealthy(), Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
    }

    async fn sweep(&self) -> Vec<(String, String)> {
        sweep_deadman_switch(&self.state)
            .await
            .expect("sweep")
            .into_iter()
            .map(|t| (t.from_state, t.to_state))
            .collect()
    }

    fn deadman_alerts(&self) -> usize {
        self.notifier
            .snapshot()
            .iter()
            .filter(|alert| alert.kind == TamperEventKind::CriticalDeadman)
            .count()
    }
}

fn unhealthy() -> HealthFlags {
    HealthFlags {
        network_filter_active: Some(false),
        ..HealthFlags::healthy()
    }
}

fn transition(from: &str, to: &str) -> Vec<(String, String)> {
    vec![(from.to_owned(), to.to_owned())]
}

#[tokio::test]
async fn healthy_heartbeats_and_sweeps_agree_on_travel() {
    let h = Harness::start().await;
    let db = &h.state.db;
    let changed = db.set_device_deadman_state(DEVICE, "healthy", None);
    assert!(changed.expect("state"));
    assert_eq!(h.sweep().await, transition("healthy", "travel"));
    for seq in 1..=3 {
        h.clock.advance(900);
        h.healthy_heartbeat(seq).await;
        assert_eq!(h.device_state(), "travel");
        assert_eq!(h.sweep().await, []);
        assert_eq!(h.device_state(), "travel");
    }
}

#[tokio::test]
async fn degraded_heartbeat_stays_visible_until_a_healthy_one() {
    let h = Harness::start().await;
    h.sweep().await;
    h.degraded_heartbeat(1).await;
    assert_eq!(h.device_state(), "degraded");
    assert_eq!(h.sweep().await, []);
    assert_eq!(h.device_state(), "degraded");

    h.healthy_heartbeat(2).await;
    assert_eq!(h.device_state(), "travel");
}

#[tokio::test]
async fn rejected_release_claim_stays_visible_across_sweeps() {
    let h = Harness::start().await;
    let claim = TelemetryEvent {
        event_id: "evt_claim".to_owned(),
        ts: T0,
        severity: TelemetrySeverity::Info,
        kind: TamperEventKind::CleanUnenroll,
        metadata: serde_json::json!({}),
    };
    let status = h.heartbeat(1, HealthFlags::healthy(), vec![claim]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.device_state(), "tamper_suspected");
    assert_eq!(h.sweep().await, []);
    assert_eq!(h.device_state(), "tamper_suspected");
}

#[tokio::test]
async fn replayed_sequence_stays_visible_across_sweeps() {
    let h = Harness::start().await;
    h.healthy_heartbeat(1).await;
    let status = h.heartbeat(1, HealthFlags::healthy(), Vec::new()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.sweep().await, []);
    assert_eq!(h.device_state(), "tamper_suspected");
}

#[tokio::test]
async fn sweep_leaves_missing_and_unenrolled_devices_alone() {
    for (state, unenrolled_at) in [("missing", None), ("unenrolled", Some(T0))] {
        let h = Harness::start().await;
        h.state
            .db
            .set_device_deadman_state(DEVICE, state, unenrolled_at)
            .expect("set state");
        assert_eq!(h.sweep().await, []);
        assert_eq!(h.device_state(), state);
    }
}

#[tokio::test]
async fn released_device_cannot_report_its_way_back_to_travel() {
    let h = Harness::start().await;
    let db = &h.state.db;
    db.set_device_deadman_state(DEVICE, "unenrolled", Some(T0))
        .expect("release");
    let status = h.heartbeat(1, HealthFlags::healthy(), Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let replaced = db.replace_device_deadman_state(DEVICE, "unenrolled", "travel");
    assert!(!replaced.expect("replace"));
    assert_eq!(h.device_state(), "unenrolled");
}

#[tokio::test]
async fn state_is_not_replaced_after_it_changed() {
    let h = Harness::start().await;
    h.degraded_heartbeat(1).await;
    let db = &h.state.db;
    let replaced = db.replace_device_deadman_state(DEVICE, "healthy", "travel");
    assert!(!replaced.expect("replace"));
    assert_eq!(h.device_state(), "degraded");
}

#[tokio::test]
async fn silent_device_alerts_on_the_first_sweep_after_the_window() {
    for (flags, during) in [
        (HealthFlags::healthy(), "travel"),
        (unhealthy(), "degraded"),
    ] {
        let h = Harness::start().await;
        assert_eq!(h.heartbeat(1, flags, Vec::new()).await, StatusCode::OK);
        h.clock.set(T0 + WINDOW - 1);
        assert_eq!(h.sweep().await, []);
        assert_eq!(h.device_state(), during);
        assert_eq!(h.deadman_alerts(), 0);

        h.clock.set(T0 + WINDOW + 1);
        assert_eq!(h.sweep().await, transition(during, "missing"));
        assert_eq!(h.deadman_alerts(), 1);
    }
}

#[tokio::test]
async fn reporting_device_returns_to_healthy_after_the_window() {
    let h = Harness::start().await;
    h.clock.set(T0 + WINDOW - 1);
    h.healthy_heartbeat(1).await;
    assert_eq!(h.device_state(), "travel");

    h.clock.set(T0 + WINDOW + 1);
    assert_eq!(h.sweep().await, []);
    h.healthy_heartbeat(2).await;
    assert_eq!(h.device_state(), "healthy");
    assert_eq!(h.sweep().await, []);
    assert_eq!(h.device_state(), "healthy");

    h.clock.advance(GRACE + 1);
    assert_eq!(h.sweep().await, transition("healthy", "missing"));
    assert_eq!(h.deadman_alerts(), 1);
}

#[tokio::test]
async fn gateway_witness_stays_quiet_for_a_degraded_device_only_during_the_window() {
    let h = Harness::start().await;
    GatewayWitness::enroll_home_device(&h.state.db, DEVICE, 600, None).expect("enroll witness");
    h.clock.advance(900);
    h.degraded_heartbeat(1).await;
    h.sweep().await;
    assert_eq!(h.device_state(), "degraded");
    let findings = GatewayWitness::sweep(&h.state).await.expect("sweep");
    assert_eq!(findings, []);

    h.clock.set(T0 + WINDOW + 1);
    h.degraded_heartbeat(2).await;
    let findings = GatewayWitness::sweep(&h.state).await.expect("sweep");
    assert_eq!(findings.len(), 1);
}
