use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier,
    ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity,
    sign_device_request, sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, UnlockGrantRecord};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_target";
const OTHER_DEVICE: &str = "dev_other";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    base_url: String,
    db_path: std::path::PathBuf,
    _tmp: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("vigil.db");
    let db = Database::open(&db_path, generate_master_key()).expect("open db");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let keypair = DeviceKeypair::generate();

    db.create_moderator("mod_1", "ally@example.org", "Ally", "pw", "pk", "kid", T0)
        .expect("moderator");
    db.create_user("usr_1", "Sam", None, T0).expect("user");
    db.assign_moderator("mod_1", "usr_1", "primary", T0)
        .expect("assign");
    for id in [DEVICE, OTHER_DEVICE] {
        db.create_device(&NewDevice {
            id,
            user_id: "usr_1",
            name: id,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }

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

    Harness {
        state,
        clock,
        notifier,
        keypair,
        base_url: format!("http://{addr}"),
        db_path,
        _tmp: tmp,
        server,
    }
}

fn grant(id: &str, device_id: &str, scope: &GrantScope, window: (u64, u64)) -> UnlockGrantRecord {
    UnlockGrantRecord {
        id: id.to_owned(),
        device_id: device_id.to_owned(),
        moderator_id: "mod_1".to_owned(),
        scope_json: serde_json::to_string(scope).expect("scope json"),
        reason: "test".to_owned(),
        not_before: window.0,
        expires_at: window.1,
        payload_jcs: "{}".to_owned(),
        moderator_key_id: "kid".to_owned(),
        signature_b64: "sig".to_owned(),
        revoked_at: None,
        created_at: T0,
    }
}

fn clean_unenroll(metadata: serde_json::Value) -> TelemetryEvent {
    TelemetryEvent {
        event_id: "evt_claim".to_owned(),
        ts: T0,
        severity: TelemetrySeverity::Info,
        kind: TamperEventKind::CleanUnenroll,
        metadata,
    }
}

async fn post_signed(h: &Harness, path: &str, body: Vec<u8>) -> StatusCode {
    let signature = sign_device_request(&h.keypair, "POST", path, T0, &body);
    Client::new()
        .post(format!("{}{path}", h.base_url))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", DEVICE)
        .header("X-Device-Timestamp", T0.to_string())
        .header("X-Device-Signature", signature)
        .body(body)
        .send()
        .await
        .expect("post")
        .status()
}

async fn send_heartbeat(h: &Harness, event: TelemetryEvent) {
    let payload = HeartbeatPayload {
        device_id: DEVICE.to_owned(),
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
        events: vec![event],
        usage: None,
    };
    let body =
        serde_json::to_vec(&sign_heartbeat(payload, &h.keypair).expect("sign")).expect("serialize");
    assert_eq!(
        post_signed(h, "/api/v1/heartbeat", body).await,
        StatusCode::OK
    );
}

async fn send_events(h: &Harness, event: TelemetryEvent) {
    let body = serde_json::to_vec(&serde_json::json!({ "events": [event] })).expect("serialize");
    assert_eq!(post_signed(h, "/api/v1/events", body).await, StatusCode::OK);
}

async fn assert_rejected(h: &Harness) {
    let device = h.state.db.get_device(DEVICE).expect("db").expect("device");
    assert_eq!(device.deadman_state, "tamper_suspected");
    assert_eq!(device.unenrolled_at, None);

    let events = h.state.db.list_tamper_events("mod_1", 10).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "UNINSTALL_ATTEMPT");
    assert_eq!(events[0].severity, "HIGH_TAMPER");

    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, TamperEventKind::UninstallAttempt);
    assert_eq!(alerts[0].severity, TelemetrySeverity::HighTamper);

    h.clock.advance(3_601);
    let transitions = sweep_deadman_switch(&h.state).await.expect("sweep");
    assert!(
        transitions
            .iter()
            .any(|t| t.device_id == DEVICE && t.to_state == "missing")
    );
}

async fn assert_released(h: &Harness) {
    let device = h.state.db.get_device(DEVICE).expect("db").expect("device");
    assert_eq!(device.deadman_state, "unenrolled");
    assert_eq!(device.unenrolled_at, Some(T0));
    assert_eq!(
        h.notifier.snapshot()[0].kind,
        TamperEventKind::CleanUnenroll
    );

    h.clock.advance(100_000);
    let transitions = sweep_deadman_switch(&h.state).await.expect("sweep");
    assert!(transitions.iter().all(|t| t.device_id != DEVICE));
}

#[tokio::test]
async fn unenroll_without_grant_reference_is_rejected_on_both_routes() {
    let metadata = serde_json::json!({ "mechanism": "online_unenroll_grant" });

    let h = harness().await;
    send_heartbeat(&h, clean_unenroll(metadata.clone())).await;
    assert_rejected(&h).await;

    let h = harness().await;
    send_events(&h, clean_unenroll(metadata)).await;
    assert_rejected(&h).await;
}

#[tokio::test]
async fn unenroll_with_unusable_grant_is_rejected() {
    let live = (T0 - 10, T0 + 600);
    let unusable = [
        grant("grt", OTHER_DEVICE, &GrantScope::Unenroll, live),
        grant("grt", DEVICE, &GrantScope::PauseFiltering, live),
        grant("grt", DEVICE, &GrantScope::Unenroll, (T0 - 600, T0 - 1)),
        grant("grt", DEVICE, &GrantScope::Unenroll, (T0 + 1, T0 + 600)),
        grant("grt_unreferenced", DEVICE, &GrantScope::Unenroll, live),
    ];
    for record in unusable {
        let h = harness().await;
        h.state.db.insert_unlock_grant(&record).expect("grant");
        send_events(&h, clean_unenroll(serde_json::json!({ "grant_id": "grt" }))).await;
        assert_rejected(&h).await;
    }
}

#[tokio::test]
async fn unenroll_with_revoked_grant_is_rejected() {
    let h = harness().await;
    h.state
        .db
        .insert_unlock_grant(&grant("grt", DEVICE, &GrantScope::Unenroll, (T0, T0 + 600)))
        .expect("grant");
    rusqlite::Connection::open(&h.db_path)
        .expect("open")
        .execute(
            "UPDATE unlock_grants SET revoked_at = ?1",
            [T0.cast_signed()],
        )
        .expect("revoke");
    send_heartbeat(&h, clean_unenroll(serde_json::json!({ "grant_id": "grt" }))).await;
    assert_rejected(&h).await;
}

#[tokio::test]
async fn unenroll_with_valid_grant_is_accepted_on_both_routes() {
    let record = grant("grt", DEVICE, &GrantScope::Unenroll, (T0, T0 + 600));
    let metadata = serde_json::json!({ "grant_id": "grt" });

    let h = harness().await;
    h.state.db.insert_unlock_grant(&record).expect("grant");
    send_heartbeat(&h, clean_unenroll(metadata.clone())).await;
    assert_released(&h).await;

    let h = harness().await;
    h.state.db.insert_unlock_grant(&record).expect("grant");
    send_events(&h, clean_unenroll(metadata)).await;
    assert_released(&h).await;
}
