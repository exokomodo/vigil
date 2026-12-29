mod cosigned;

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret,
    ProtectionTier, ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock as _};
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
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("open db");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let keypair = DeviceKeypair::generate();

    let password = Uuid::new_v4().simple().to_string();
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

async fn post_for_answer(h: &Harness, path: &str, body: Vec<u8>) -> reqwest::Response {
    let now = h.clock.now_unix_ts();
    let signature = sign_device_request(&h.keypair, "POST", path, now, &body);
    Client::new()
        .post(format!("{}{path}", h.base_url))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", DEVICE)
        .header("X-Device-Timestamp", now.to_string())
        .header("X-Device-Signature", signature)
        .body(body)
        .send()
        .await
        .expect("post")
}

async fn post_signed(h: &Harness, path: &str, body: Vec<u8>) -> StatusCode {
    post_for_answer(h, path, body).await.status()
}

async fn send_heartbeat(h: &Harness, event: TelemetryEvent) {
    send_heartbeat_with(h, vec![event]).await;
}

async fn send_heartbeat_with(h: &Harness, events: Vec<TelemetryEvent>) {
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
        events,
        usage: None,
        one_use_grants: None,
        solo_exit: None,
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
async fn unenroll_without_a_named_release_is_rejected_on_both_routes() {
    let metadata = serde_json::json!({ "mechanism": "cosigned_release" });

    let h = harness().await;
    send_heartbeat(&h, clean_unenroll(metadata.clone())).await;
    assert_rejected(&h).await;

    let h = harness().await;
    send_events(&h, clean_unenroll(metadata)).await;
    assert_rejected(&h).await;
}

async fn report_release(h: &Harness, release_id: &str) {
    let metadata = serde_json::json!({ "release_id": release_id });
    send_events(h, clean_unenroll(metadata)).await;
}

#[tokio::test]
async fn a_stored_grant_releases_nothing() {
    for metadata in [
        serde_json::json!({ "grant_id": "grt" }),
        serde_json::json!({ "release_id": "grt" }),
    ] {
        let h = harness().await;
        let record = grant("grt", DEVICE, &GrantScope::Unenroll, (T0, T0 + 600));
        h.state.db.insert_unlock_grant(&record).expect("grant");
        send_events(&h, clean_unenroll(metadata)).await;
        assert_rejected(&h).await;
    }
}

#[tokio::test]
async fn a_release_that_does_not_apply_is_rejected() {
    let live = (T0 - 10, T0 + 600);
    let mut old_version = cosigned::release(DEVICE, live);
    old_version.holders_version = 0;
    let mut low_threshold = cosigned::release(DEVICE, live);
    low_threshold.threshold = 1;
    for release in [
        cosigned::release(OTHER_DEVICE, live),
        cosigned::release(DEVICE, (T0 - 600, T0 - 1)),
        cosigned::release(DEVICE, (T0 + 1, T0 + 600)),
        old_version,
        low_threshold,
    ] {
        let h = harness().await;
        cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
        report_release(&h, &release.release_id).await;
        assert_rejected(&h).await;
    }
}

#[tokio::test]
async fn a_release_without_enough_trusted_signatures_is_rejected() {
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    let [first, second] = cosigned::SIGNERS;
    // One signature, one signature stored under two names, a key that the device did not pin, and enough
    // signatures in a request that nobody approved.
    for case in 0..4 {
        let h = harness().await;
        let db = &h.state.db;
        let [a, b] = cosigned::add_signers(db, "usr_1", DEVICE, T0);
        let stranger = ModeratorKeypair::generate();
        let (signers, status) = match case {
            0 => (vec![(first, &a)], "approved"),
            1 => (vec![(first, &a), (second, &a)], "approved"),
            2 => (vec![(first, &a), ("mod_1", &stranger)], "approved"),
            _ => (vec![(first, &a), (second, &b)], "pending"),
        };
        cosigned::store_release(db, "usr_1", &release, &signers, status, T0);
        report_release(&h, &release.release_id).await;
        assert_rejected(&h).await;
    }
}

#[tokio::test]
async fn a_release_ends_when_a_signer_may_no_longer_act() {
    let h = harness().await;
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
    h.state
        .db
        .assign_moderator(cosigned::SIGNERS[1], "usr_1", "viewer", T0)
        .expect("assign");
    report_release(&h, &release.release_id).await;
    assert_rejected(&h).await;
}

#[tokio::test]
async fn a_release_that_the_device_does_not_name_is_rejected() {
    let h = harness().await;
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
    report_release(&h, "rel_other").await;
    assert_rejected(&h).await;
}

#[tokio::test]
async fn an_approved_release_is_accepted_on_both_routes() {
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    let h = harness().await;
    cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
    let metadata = serde_json::json!({ "release_id": release.release_id });
    send_heartbeat(&h, clean_unenroll(metadata)).await;
    assert_released(&h).await;

    let h = harness().await;
    cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
    report_release(&h, &release.release_id).await;
    assert_released(&h).await;
}

/// The device asks for a release. Returns the one that it was handed.
async fn sync(h: &Harness) -> serde_json::Value {
    let reported = h.state.db.reported_key_holders(DEVICE).expect("db");
    let body = serde_json::to_vec(&reported.expect("holders").holders).expect("serialize");
    let answer = post_for_answer(h, "/api/v1/release/sync", body).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let mut answer: serde_json::Value = answer.json().await.expect("json");
    answer["release"].take()
}

/// Send `events` and return what the answer says about a release.
async fn release_counted(h: &Harness, events: &[TelemetryEvent]) -> Option<bool> {
    let body = serde_json::to_vec(&serde_json::json!({ "events": events })).expect("serialize");
    let answer = post_for_answer(h, "/api/v1/events", body).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let answer: serde_json::Value = answer.json().await.expect("json");
    answer.get("release_counted").map(|counted| {
        counted
            .as_bool()
            .expect("a boolean, or no such field at all")
    })
}

fn claim(release_id: &str) -> TelemetryEvent {
    clean_unenroll(serde_json::json!({ "release_id": release_id }))
}

/// A release that is valid for 600 seconds and approved by two new moderators.
fn approved(h: &Harness) -> vigil_core::ReleaseGrant {
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    cosigned::approve_release(&h.state.db, "usr_1", &release, T0);
    release
}

#[tokio::test]
async fn a_late_report_counts_if_the_release_was_handed_over_in_time() {
    let h = harness().await;
    let release = approved(&h);
    h.clock.advance(60);
    assert!(sync(&h).await.is_object());
    h.clock.advance(100_000);
    let now = h.clock.now_unix_ts();
    assert_eq!(
        release_counted(&h, &[claim(&release.release_id)]).await,
        Some(true)
    );

    let device = h.state.db.get_device(DEVICE).expect("db").expect("device");
    assert_eq!(device.deadman_state, "unenrolled");
    assert_eq!(device.unenrolled_at, Some(now));
    let events = h.state.db.list_tamper_events("mod_1", 10).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "CLEAN_UNENROLL");
    assert_eq!((events[0].event_ts, events[0].received_at), (T0, now));
    let expected = serde_json::json!({
        "release_id": release.release_id,
        "reported_late": true,
        "handed_over_at": T0 + 60,
    });
    let stored: serde_json::Value =
        serde_json::from_str(&events[0].metadata_json).expect("metadata");
    assert_eq!(stored, expected);
    let audit = h.state.db.list_audit_log(50).expect("audit");
    let entry = audit.iter().find(|entry| entry.action == "CLEAN_UNENROLL");
    let logged: serde_json::Value =
        serde_json::from_str(&entry.expect("audited").details_json).expect("payload");
    assert_eq!(logged, expected);
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, TamperEventKind::CleanUnenroll);
    assert_eq!(
        alerts[0].metadata,
        serde_json::json!({ "reported_late": true, "handed_over_at": T0 + 60 })
    );
    assert!(alerts[0].body.starts_with(
        "The device reported this late: the server gave it the release 27 hours before"
    ));
}

#[tokio::test]
async fn a_release_whose_signer_left_after_the_hand_over_counts_as_a_late_one() {
    let h = harness().await;
    let release = approved(&h);
    sync(&h).await;
    h.state
        .db
        .assign_moderator(cosigned::SIGNERS[1], "usr_1", "viewer", T0)
        .expect("assign");
    assert_eq!(
        release_counted(&h, &[claim(&release.release_id)]).await,
        Some(true)
    );
}

#[tokio::test]
async fn a_late_report_of_a_release_that_was_not_handed_over_in_time_is_rejected() {
    // Never asked for, asked for only after it expired, and another one than was handed over.
    for case in 0..3 {
        let h = harness().await;
        let release = approved(&h);
        let mut named = release.release_id;
        if case == 2 {
            sync(&h).await;
            named = "rel_other".to_owned();
        }
        h.clock.advance(601);
        if case == 1 {
            assert!(sync(&h).await.is_null());
        }
        assert_eq!(release_counted(&h, &[claim(&named)]).await, Some(false));
        assert_rejected(&h).await;
    }
}

#[tokio::test]
async fn a_hand_over_counts_for_no_other_device_and_no_release_without_enough_signatures() {
    let h = harness().await;
    let theirs = cosigned::release(OTHER_DEVICE, (T0, T0 + 600));
    let [a, b] = cosigned::add_signers(&h.state.db, "usr_1", DEVICE, T0);
    let [first, second] = cosigned::SIGNERS;
    let signers = [(first, &a), (second, &b)];
    cosigned::report_holders(
        &h.state.db,
        OTHER_DEVICE,
        &cosigned::holders(&[&a, &b], 2),
        T0,
    );
    cosigned::store_release(&h.state.db, "usr_1", &theirs, &signers, "approved", T0);
    h.state
        .db
        .in_transaction(|tx| tx.record_release_handover(OTHER_DEVICE, Some(&theirs.release_id), T0))
        .expect("hand-over");
    assert!(sync(&h).await.is_null());
    h.clock.advance(601);
    assert_eq!(
        release_counted(&h, &[claim(&theirs.release_id)]).await,
        Some(false)
    );
    assert_rejected(&h).await;

    let h = harness().await;
    let release = cosigned::release(DEVICE, (T0, T0 + 600));
    let [a, _] = cosigned::add_signers(&h.state.db, "usr_1", DEVICE, T0);
    cosigned::store_release(
        &h.state.db,
        "usr_1",
        &release,
        &[(first, &a)],
        "approved",
        T0,
    );
    assert!(sync(&h).await.is_null());
    h.clock.advance(601);
    assert_eq!(
        release_counted(&h, &[claim(&release.release_id)]).await,
        Some(false)
    );
    assert_rejected(&h).await;
}

#[tokio::test]
async fn a_newer_hand_over_replaces_the_one_before() {
    let h = harness().await;
    let [a, b] = cosigned::add_signers(&h.state.db, "usr_1", DEVICE, T0);
    let [first, second] = cosigned::SIGNERS;
    let signers = [(first, &a), (second, &b)];
    let old = cosigned::release(DEVICE, (T0, T0 + 600));
    let new = cosigned::release(DEVICE, (T0, T0 + 600));
    cosigned::store_release(&h.state.db, "usr_1", &old, &signers, "approved", T0);
    assert!(sync(&h).await.is_object());
    cosigned::store_release(&h.state.db, "usr_1", &new, &signers, "approved", T0 + 1);
    let handed = sync(&h).await;
    let payload = handed["payload_jcs"].as_str().expect("payload");
    assert!(payload.contains(&new.release_id));
    h.clock.advance(601);
    assert_eq!(
        release_counted(&h, &[claim(&old.release_id)]).await,
        Some(false)
    );
    assert_eq!(
        release_counted(&h, &[claim(&new.release_id)]).await,
        Some(true)
    );
}

#[tokio::test]
async fn a_heartbeat_ends_the_hand_over_until_the_device_asks_again() {
    let h = harness().await;
    let release = approved(&h);
    sync(&h).await;
    send_heartbeat_with(&h, Vec::new()).await;
    h.clock.advance(601);
    assert_eq!(
        release_counted(&h, &[claim(&release.release_id)]).await,
        Some(false)
    );
    assert_rejected(&h).await;

    // In a heartbeat, too, because a device that accepted the release sends none.
    let h = harness().await;
    let release = approved(&h);
    sync(&h).await;
    h.clock.advance(601);
    send_heartbeat(&h, claim(&release.release_id)).await;
    assert_rejected(&h).await;

    let h = harness().await;
    let release = approved(&h);
    sync(&h).await;
    send_heartbeat_with(&h, Vec::new()).await;
    assert!(sync(&h).await.is_object());
    h.clock.advance(601);
    assert_eq!(
        release_counted(&h, &[claim(&release.release_id)]).await,
        Some(true)
    );
}

#[tokio::test]
async fn the_answer_mentions_a_release_only_if_the_report_does() {
    let h = harness().await;
    let mut other = claim("rel");
    other.event_id = "evt_other".to_owned();
    other.kind = TamperEventKind::BypassDohAttempt;
    assert_eq!(release_counted(&h, &[other]).await, None);
}

#[tokio::test]
async fn only_the_server_says_that_a_report_was_late() {
    let h = harness().await;
    let release = approved(&h);
    let metadata = serde_json::json!({
        "release_id": release.release_id,
        "reported_late": true,
        "handed_over_at": 1,
    });
    assert_eq!(
        release_counted(&h, &[clean_unenroll(metadata)]).await,
        Some(true)
    );
    let events = h.state.db.list_tamper_events("mod_1", 10).expect("events");
    let stored: serde_json::Value =
        serde_json::from_str(&events[0].metadata_json).expect("metadata");
    assert_eq!(
        stored,
        serde_json::json!({ "release_id": release.release_id })
    );
}
