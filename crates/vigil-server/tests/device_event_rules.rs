//! What the server accepts from a device that reports events: which kinds, at what severity, and what
//! it does with an event ID that is already in use.

mod cosigned;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HEARTBEAT_DOMAIN_PREFIX, HealthFlags, HeartbeatPayload, OfflineSecret,
    ProtectionTier, ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, canonicalize_value, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, TamperEventRecord};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const ALLY: &str = "mod_ally";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";

struct Harness {
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// One moderator, one user and two devices that share a key.
fn seed(db: &Database, keypair: &DeviceKeypair) {
    db.create_moderator(ALLY, ALLY, ALLY, &random(), &random(), &random(), T0)
        .expect("moderator");
    db.create_user("usr_sam", "Sam", None, T0).expect("user");
    db.assign_moderator(ALLY, "usr_sam", "primary", T0)
        .expect("assign");
    for id in [LAPTOP, PHONE] {
        db.create_device(&NewDevice {
            id,
            user_id: "usr_sam",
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

fn serve(db: Database, keypair: DeviceKeypair) -> Harness {
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Warn, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        dispatcher,
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        notifier,
        keypair,
        app,
    }
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    seed(&db, &keypair);
    serve(db, keypair)
}

fn event(
    id: &str,
    kind: TamperEventKind,
    severity: TelemetrySeverity,
    metadata: Value,
) -> TelemetryEvent {
    TelemetryEvent {
        event_id: id.to_owned(),
        ts: T0,
        severity,
        kind,
        metadata,
    }
}

fn doh(id: &str, target: &str) -> TelemetryEvent {
    event(
        id,
        TamperEventKind::BypassDohAttempt,
        TelemetrySeverity::Warn,
        json!({ "target": target }),
    )
}

impl Harness {
    async fn post(&self, device: &str, path: &str, body: Vec<u8>) -> StatusCode {
        let signature = sign_device_request(&self.keypair, "POST", path, T0, &body);
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.app
            .clone()
            .oneshot(request)
            .await
            .expect("response")
            .status()
    }

    async fn report(&self, device: &str, events: &[TelemetryEvent]) {
        let status = self.report_status(device, events).await;
        assert_eq!(status, StatusCode::OK);
    }

    async fn report_status(&self, device: &str, events: &[TelemetryEvent]) -> StatusCode {
        let body = serde_json::to_vec(&json!({ "events": events })).expect("body");
        self.post(device, "/api/v1/events", body).await
    }

    async fn heartbeat(&self, seq: u64, events: &[TelemetryEvent]) {
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq,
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
            events: events.to_vec(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        let body = serde_json::to_vec(&signed).expect("body");
        let status = self.post(LAPTOP, "/api/v1/heartbeat", body).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Everything stored, oldest first.
    fn stored(&self) -> Vec<TamperEventRecord> {
        let mut events = self
            .state
            .db
            .list_tamper_events_for_user("usr_sam", 100)
            .expect("events");
        events.reverse();
        events
    }

    fn stored_kinds(&self) -> Vec<(String, String)> {
        self.stored()
            .into_iter()
            .map(|e| (e.kind, e.severity))
            .collect()
    }

    fn alerted(&self) -> Vec<(&'static str, TelemetrySeverity)> {
        self.notifier
            .snapshot()
            .iter()
            .map(|a| (a.kind.as_str(), a.severity))
            .collect()
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(100).expect("audit");
        entries
            .iter()
            .filter(|e| e.action == action)
            .map(|e| serde_json::from_str(&e.details_json).expect("details"))
            .collect()
    }

    fn device_state(&self) -> String {
        let device = self.state.db.get_device(LAPTOP).expect("db");
        device.expect("device").deadman_state
    }
}

fn metadata(record: &TamperEventRecord) -> Value {
    serde_json::from_str(&record.metadata_json).expect("metadata")
}

fn pair(kind: &str, severity: &str) -> (String, String) {
    (kind.to_owned(), severity.to_owned())
}

#[tokio::test]
async fn a_server_only_kind_is_recorded_as_tampering_and_the_batch_is_kept() {
    for (kind, by_heartbeat) in [
        (TamperEventKind::CriticalDeadman, true),
        (TamperEventKind::GatewayWitnessMissing, false),
        (TamperEventKind::JournalChainBroken, false),
        (TamperEventKind::ClosedSetupReported, false),
        (TamperEventKind::ProtectionTierLowered, false),
        (TamperEventKind::ExitNoticeMismatch, false),
    ] {
        let h = harness();
        let batch = [
            doh("evt_1", "first.example"),
            event("evt_2", kind, TelemetrySeverity::Info, json!({})),
            doh("evt_3", "last.example"),
        ];
        if by_heartbeat {
            h.heartbeat(1, &batch).await;
        } else {
            h.report(LAPTOP, &batch).await;
        }

        assert_eq!(
            h.stored_kinds(),
            [
                pair("BYPASS_DOH_ATTEMPT", "WARN"),
                pair("UNINSTALL_ATTEMPT", "HIGH_TAMPER"),
                pair("BYPASS_DOH_ATTEMPT", "WARN"),
            ]
        );
        let details = metadata(&h.stored()[1]);
        assert_eq!(details["reason"], "server_only_event_kind");
        assert_eq!(details["reported_kind"], kind.as_str());
        assert_eq!(details["reported_event_id"], "evt_2");
        assert_eq!(
            h.alerted()[1],
            ("UNINSTALL_ATTEMPT", TelemetrySeverity::HighTamper)
        );
        assert_eq!(h.device_state(), "tamper_suspected");
        let audited = h.audited("EVENT_KIND_REJECTED");
        assert_eq!(audited.len(), 1);
        assert_eq!(audited[0]["reported_kind"], kind.as_str());
    }
}

#[tokio::test]
async fn a_severity_below_the_minimum_of_the_kind_is_raised_and_alerted() {
    let h = harness();
    let low = |id, kind| event(id, kind, TelemetrySeverity::Info, json!({}));
    let batch = [
        low("evt_1", TamperEventKind::FirewallRuleTamper),
        low("evt_2", TamperEventKind::OfflineUnlockUsed),
        low("evt_3", TamperEventKind::BypassQuicAttempt),
    ];
    h.heartbeat(1, &batch).await;

    assert_eq!(
        h.stored_kinds(),
        [
            pair("FIREWALL_RULE_TAMPER", "HIGH_TAMPER"),
            pair("OFFLINE_UNLOCK_USED", "WARN"),
            pair("BYPASS_QUIC_ATTEMPT", "INFO"),
        ]
    );
    assert_eq!(
        h.alerted(),
        [
            ("FIREWALL_RULE_TAMPER", TelemetrySeverity::HighTamper),
            ("OFFLINE_UNLOCK_USED", TelemetrySeverity::Warn),
        ]
    );
}

#[tokio::test]
async fn a_severity_above_the_minimum_of_the_kind_is_kept() {
    let h = harness();
    let raised = event(
        "evt_1",
        TamperEventKind::BypassQuicAttempt,
        TelemetrySeverity::HighTamper,
        json!({}),
    );
    h.report(LAPTOP, &[raised]).await;
    assert_eq!(
        h.stored_kinds(),
        [pair("BYPASS_QUIC_ATTEMPT", "HIGH_TAMPER")]
    );
    assert_eq!(h.alerted().len(), 1);
}

#[tokio::test]
async fn devices_may_use_the_same_event_id() {
    let h = harness();
    h.report(LAPTOP, &[doh("evt_1", "one.example")]).await;
    h.report(PHONE, &[doh("evt_1", "one.example")]).await;

    let stored = h.stored();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].device_id, LAPTOP);
    assert_eq!(stored[1].device_id, PHONE);
    assert_eq!(h.alerted().len(), 2);
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 0);
}

#[tokio::test]
async fn an_exact_retry_is_recorded_once() {
    let h = harness();
    let events = [doh("evt_1", "one.example")];
    h.heartbeat(1, &events).await;
    h.report(LAPTOP, &events).await;
    h.heartbeat(2, &events).await;

    assert_eq!(h.stored().len(), 1);
    assert_eq!(h.alerted().len(), 1);
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 0);
}

#[tokio::test]
async fn a_different_event_under_a_used_id_is_recorded_and_visible() {
    let h = harness();
    let quiet = event(
        "evt_1",
        TamperEventKind::BypassQuicAttempt,
        TelemetrySeverity::Info,
        json!({ "n": 1 }),
    );
    let mut changed = quiet.clone();
    changed.metadata = json!({ "n": 2 });
    let tamper = event(
        "evt_1",
        TamperEventKind::FirewallRuleTamper,
        TelemetrySeverity::HighTamper,
        json!({ "missing_rules": 3 }),
    );
    h.report(LAPTOP, &[quiet, changed, tamper]).await;

    assert_eq!(
        h.stored_kinds(),
        [
            pair("BYPASS_QUIC_ATTEMPT", "INFO"),
            pair("BYPASS_QUIC_ATTEMPT", "WARN"),
            pair("FIREWALL_RULE_TAMPER", "HIGH_TAMPER"),
        ]
    );
    let details = metadata(&h.stored()[2]);
    assert_eq!(details["reason"], "event_id_already_used");
    assert_eq!(details["reported_event_id"], "evt_1");
    assert_eq!(details["reported_metadata"], json!({ "missing_rules": 3 }));
    assert_eq!(h.alerted().len(), 2);
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 2);
}

#[tokio::test]
async fn an_existing_database_keeps_its_events_and_their_ids() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let master_key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    seed(&Database::open(&path, master_key).expect("db"), &keypair);
    // Earlier versions stored the ID exactly as the device sent it.
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute(
            "INSERT INTO tamper_events
                (id, device_id, seq, event_ts, received_at, severity, kind, metadata_json)
             VALUES ('evt_1', ?1, 1, ?2, ?2, 'WARN', 'BYPASS_DOH_ATTEMPT', ?3)",
            rusqlite::params![
                LAPTOP,
                T0.cast_signed() - 5,
                json!({ "target": "one.example" }).to_string()
            ],
        )
        .expect("insert");

    let h = serve(Database::open(&path, master_key).expect("db"), keypair);
    let mut retry = doh("evt_1", "one.example");
    retry.ts = T0 - 5;
    h.report(LAPTOP, std::slice::from_ref(&retry)).await;
    assert_eq!(h.stored().len(), 1);

    h.report(PHONE, &[retry]).await;
    assert_eq!(h.stored().len(), 2);
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 0);

    h.report(LAPTOP, &[doh("evt_1", "two.example")]).await;
    let stored = h.stored();
    assert_eq!(stored.len(), 3);
    assert_eq!(stored[0].id, "evt_1");
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 1);
}

#[tokio::test]
async fn a_completed_release_survives_a_retry_after_its_signatures_lapse() {
    let h = harness();
    let release = cosigned::release(LAPTOP, (T0, T0 + 600));
    cosigned::approve_release(&h.state.db, "usr_sam", &release, T0);
    let metadata = json!({ "release_id": release.release_id });
    let release = event(
        "evt_1",
        TamperEventKind::CleanUnenroll,
        TelemetrySeverity::Info,
        metadata.clone(),
    );
    h.report(LAPTOP, std::slice::from_ref(&release)).await;
    assert_eq!(h.device_state(), "unenrolled");

    // One signer may no longer act for the user, so the release no longer counts.
    h.state
        .db
        .assign_moderator(cosigned::SIGNERS[0], "usr_sam", "viewer", T0)
        .expect("assign");
    // Nothing that the device reports after its release is stored or changes its state.
    let status = h.report_status(LAPTOP, &[release]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.device_state(), "unenrolled");
    assert_eq!(h.stored_kinds(), [pair("CLEAN_UNENROLL", "INFO")]);

    let other = event(
        "evt_2",
        TamperEventKind::CleanUnenroll,
        TelemetrySeverity::Info,
        metadata,
    );
    let status = h.report_status(LAPTOP, &[other]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.device_state(), "unenrolled");
    assert_eq!(h.stored_kinds(), [pair("CLEAN_UNENROLL", "INFO")]);
    assert_eq!(h.audited("RELEASED_DEVICE_REFUSED").len(), 1);
}

/// Put `events` in a heartbeat and sign the JSON, as a device does that knows more kinds.
fn newer_heartbeat(h: &Harness, seq: u64, events: &Value) -> Value {
    signed_heartbeat(h, seq, &all_flags(), events)
}

fn all_flags() -> Value {
    json!({
        "dns_proxy_active": true,
        "network_filter_active": true,
        "device_owner_or_mdm_active": true,
        "clock_verified": true,
        "local_ai_state": "disabled",
    })
}

fn signed_heartbeat(h: &Harness, seq: u64, health_flags: &Value, events: &Value) -> Value {
    let mut payload = json!({
        "device_id": LAPTOP,
        "seq": seq,
        "device_unix_ts": T0,
        "monotonic_uptime_sec": 100,
        "active_policy_version": 0,
        "active_policy_sha256": "",
        "platform": "linux",
        "os_version": "6.12",
        "client_version": "9.0.0",
        "protection_tier": "TIER_2_HARDENED",
        "health_flags": health_flags,
        "counters_since_last": TelemetryCounters::default(),
        "events": events,
    });
    let canonical = canonicalize_value(&payload).expect("canonical");
    let mut message = HEARTBEAT_DOMAIN_PREFIX.to_vec();
    message.extend_from_slice(&Sha256::digest(canonical.as_bytes()));
    payload["signature_ed25519"] = h.keypair.sign_raw(&message).into();
    payload
}

fn future_event(id: &str, kind: &str, severity: &str) -> Value {
    json!({ "event_id": id, "ts": T0, "severity": severity, "kind": kind, "metadata": { "n": 1 } })
}

#[tokio::test]
async fn an_unknown_kind_is_stored_as_received_and_the_batch_is_kept() {
    for by_heartbeat in [true, false] {
        let h = harness();
        let events = json!([
            doh("evt_1", "first.example"),
            future_event("evt_2", "KIND_FROM_THE_FUTURE", "INFO"),
            doh("evt_3", "last.example"),
        ]);
        // The second time is a retry.
        for seq in 1..=2 {
            let (path, body) = if by_heartbeat {
                ("/api/v1/heartbeat", newer_heartbeat(&h, seq, &events))
            } else {
                ("/api/v1/device/events", json!({ "events": events }))
            };
            let status = h.post(LAPTOP, path, body.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::OK);
        }

        assert_eq!(
            h.stored_kinds(),
            [
                pair("BYPASS_DOH_ATTEMPT", "WARN"),
                pair("KIND_FROM_THE_FUTURE", "HIGH_TAMPER"),
                pair("BYPASS_DOH_ATTEMPT", "WARN"),
            ]
        );
        assert_eq!(
            metadata(&h.stored()[1]),
            json!({
                "unknown_kind": true,
                "reported_severity": "INFO",
                "reported_metadata": { "n": 1 },
            })
        );
        // The last event is of the same kind as the first, so its alert is counted and not sent.
        assert_eq!(
            h.alerted(),
            [
                ("BYPASS_DOH_ATTEMPT", TelemetrySeverity::Warn),
                ("UNKNOWN_EVENT_KIND", TelemetrySeverity::HighTamper),
            ]
        );
        let state = if by_heartbeat { "healthy" } else { "unknown" };
        assert_eq!(h.device_state(), state);
    }
}

#[tokio::test]
async fn an_unknown_kind_under_a_used_id_is_recorded_and_visible() {
    let h = harness();
    h.report(LAPTOP, &[doh("evt_1", "one.example")]).await;
    let events = json!([future_event("evt_1", "KIND_FROM_THE_FUTURE", "WARN")]);
    let body = newer_heartbeat(&h, 1, &events).to_string().into_bytes();
    assert_eq!(
        h.post(LAPTOP, "/api/v1/heartbeat", body).await,
        StatusCode::OK
    );
    let details = metadata(&h.stored()[1]);
    assert_eq!(details["reason"], "event_id_already_used");
    assert_eq!(details["reported_event_id"], "evt_1");
    assert_eq!(h.audited("EVENT_ID_CONFLICT").len(), 1);
}

#[tokio::test]
async fn an_unknown_kind_does_not_get_around_any_check() {
    let h = harness();
    let events = json!([future_event("evt_1", "KIND_FROM_THE_FUTURE", "INFO")]);

    let mut altered = newer_heartbeat(&h, 1, &events);
    altered["events"][0]["kind"] = "ANOTHER_KIND".into();
    let mut unsigned = newer_heartbeat(&h, 1, &events);
    unsigned["signature_ed25519"] = Value::Null;
    for body in [altered, unsigned] {
        let body = body.to_string().into_bytes();
        let status = h.post(LAPTOP, "/api/v1/heartbeat", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // A heartbeat of one device sent as another. Both have the same key here.
    let body = newer_heartbeat(&h, 1, &events).to_string().into_bytes();
    let status = h.post(PHONE, "/api/v1/heartbeat", body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Not the name of a kind, or a known kind with something else wrong.
    for event in [
        future_event("evt_1", "clock_tamper", "INFO"),
        future_event("evt_1", "<b>KIND</b>", "INFO"),
        future_event("evt_1", "", "INFO"),
        future_event("evt_1", &"K".repeat(65), "INFO"),
        future_event("evt_1", "CLOCK_TAMPER", "NONE"),
    ] {
        let body = newer_heartbeat(&h, 1, &json!([event])).to_string();
        let status = h.post(LAPTOP, "/api/v1/heartbeat", body.into_bytes()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.stored().len(), 0);
}

fn without(mut flags: Value, omitted: &str) -> Value {
    flags
        .as_object_mut()
        .expect("flags")
        .remove(omitted)
        .expect("flag");
    flags
}

#[tokio::test]
async fn an_omitted_health_flag_is_accepted_and_does_not_read_as_healthy() {
    let newer = json!([future_event("evt_1", "KIND_FROM_THE_FUTURE", "INFO")]);
    for events in [json!([]), newer] {
        for (omitted, state) in [
            ("dns_proxy_active", "unknown"),
            ("network_filter_active", "unknown"),
            ("clock_verified", "unknown"),
            ("device_owner_or_mdm_active", "healthy"),
            ("local_ai_state", "healthy"),
        ] {
            let h = harness();
            let flags = without(all_flags(), omitted);
            let body = signed_heartbeat(&h, 1, &flags, &events).to_string();
            let status = h.post(LAPTOP, "/api/v1/heartbeat", body.into_bytes()).await;
            assert_eq!(status, StatusCode::OK, "{omitted} {events}");
            assert_eq!(h.device_state(), state, "{omitted} {events}");
        }
    }
}

#[tokio::test]
async fn a_flag_reported_as_false_outweighs_an_omitted_one() {
    let h = harness();
    let mut flags = without(all_flags(), "clock_verified");
    flags["dns_proxy_active"] = false.into();
    let body = signed_heartbeat(&h, 1, &flags, &json!([])).to_string();
    let status = h.post(LAPTOP, "/api/v1/heartbeat", body.into_bytes()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.device_state(), "degraded");
}

#[tokio::test]
async fn a_flag_removed_after_signing_is_refused() {
    let h = harness();
    let mut heartbeat = signed_heartbeat(&h, 1, &all_flags(), &json!([]));
    heartbeat["health_flags"] = without(all_flags(), "clock_verified");
    let body = heartbeat.to_string().into_bytes();
    let status = h.post(LAPTOP, "/api/v1/heartbeat", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.stored().len(), 0);
}

#[tokio::test]
async fn a_browser_report_alerts_only_about_a_problem_and_the_latest_one_counts() {
    let h = harness();
    let devices = h
        .state
        .db
        .list_devices_for_user("usr_sam")
        .expect("devices");
    let coverage = || h.state.db.browser_coverage(&devices).expect("coverage");
    assert!(coverage().is_empty());

    let extension = json!({ "Firefox": "connected" });
    let missing = json!({ "not_covered": { "Opera": "settings_missing" }, "extension": extension });
    let kind = TamperEventKind::BrowserNotCovered;
    let report = event("evt_1", kind, TelemetrySeverity::Info, missing);
    h.heartbeat(1, &[report]).await;
    assert_eq!(h.stored_kinds(), [pair("BROWSER_NOT_COVERED", "WARN")]);
    assert_eq!(
        h.alerted(),
        [("BROWSER_NOT_COVERED", TelemetrySeverity::Warn)]
    );
    let latest = &coverage()[0];
    assert_eq!(
        (latest.device_id.as_str(), latest.reported_at),
        (LAPTOP, T0)
    );
    assert_eq!(
        json!(latest.not_covered),
        json!({ "Opera": "settings_missing" })
    );
    assert_eq!(json!(latest.extension), extension);

    let fixed = json!({ "not_covered": {}, "resolved": { "Opera": "settings_in_place" } });
    let kind = TamperEventKind::BrowsersCovered;
    let report = event("evt_2", kind, TelemetrySeverity::Info, fixed);
    h.heartbeat(2, &[report]).await;
    assert_eq!(h.alerted().len(), 1);
    assert_eq!(json!(coverage()[0].not_covered), json!({}));
    assert_eq!(
        json!(coverage()[0].resolved),
        json!({ "Opera": "settings_in_place" })
    );
    assert_eq!(coverage()[0].extension, None, "not looked for");

    let old = json!({ "not_covered": { "Firefox": "version_too_old" } });
    let report = event("evt_old", kind, TelemetrySeverity::Info, old);
    h.heartbeat(3, &[report]).await;
    assert_eq!(
        json!(coverage()[0].not_covered),
        json!({ "Firefox": "version_too_old" })
    );

    let unreadable = json!({ "not_covered": { "Opera": "a reason of the future" } });
    let report = event("evt_3", kind, TelemetrySeverity::Info, unreadable);
    h.heartbeat(4, &[report]).await;
    assert_eq!(coverage().len(), 1);
    assert_eq!(coverage()[0].not_covered, None, "unknown, not covered");
}

#[tokio::test]
async fn a_category_report_alerts_only_about_a_problem_and_the_latest_one_counts() {
    let h = harness();
    let devices = h
        .state
        .db
        .list_devices_for_user("usr_sam")
        .expect("devices");
    let coverage = || json!(h.state.db.category_coverage(&devices).expect("coverage"));
    assert_eq!(coverage(), json!([]));

    let missing = json!({ "policy_version": 1, "list": "not_named", "not_blocked": ["gambling"] });
    let kind = TamperEventKind::CategoryNotBlocked;
    let report = event("evt_1", kind, TelemetrySeverity::Info, missing.clone());
    h.heartbeat(1, &[report]).await;
    assert_eq!(h.stored_kinds(), [pair("CATEGORY_NOT_BLOCKED", "WARN")]);
    let alerts = [("CATEGORY_NOT_BLOCKED", TelemetrySeverity::Warn)];
    assert_eq!(h.alerted(), alerts);
    assert_eq!(
        coverage(),
        json!([{ "device_id": LAPTOP, "reported_at": T0, "report": missing, "list_uploaded_at": null }])
    );

    let fixed = json!({ "policy_version": 2, "list": "in_use", "not_blocked": [] });
    let kind = TamperEventKind::CategoriesChecked;
    let report = event("evt_2", kind, TelemetrySeverity::Info, fixed.clone());
    h.heartbeat(2, &[report]).await;
    assert_eq!(h.alerted(), alerts);
    assert_eq!(coverage()[0]["report"], fixed);

    let unreadable = json!({ "policy_version": 3, "list": "a state of the future" });
    let report = event("evt_3", kind, TelemetrySeverity::Info, unreadable);
    h.heartbeat(3, &[report]).await;
    assert_eq!(coverage()[0]["report"], json!(null), "unknown, not blocked");
}

#[tokio::test]
async fn a_report_about_limits_alerts_only_about_a_problem_and_the_latest_one_counts() {
    let h = harness();
    let devices = h
        .state
        .db
        .list_devices_for_user("usr_sam")
        .expect("devices");
    let limits = || json!(h.state.db.limit_enforcement(&devices).expect("limits"));
    assert_eq!(limits(), json!([]), "a silent device is left out");

    let not_enforced = TamperEventKind::AppLimitNotEnforced;
    let missing = json!({ "policy_version": 1, "problem": "helper_missing" });
    let report = event(
        "evt_1",
        not_enforced,
        TelemetrySeverity::Info,
        missing.clone(),
    );
    h.heartbeat(1, &[report]).await;
    assert_eq!(h.stored_kinds(), [pair("APP_LIMIT_NOT_ENFORCED", "WARN")]);
    let alerts = [("APP_LIMIT_NOT_ENFORCED", TelemetrySeverity::Warn)];
    assert_eq!(h.alerted(), alerts);
    assert_eq!(
        limits(),
        json!([{ "device_id": LAPTOP, "reported_at": T0, "report": missing }])
    );

    let enforced = TamperEventKind::AppLimitsEnforced;
    let fine = json!({ "policy_version": 1 });
    let report = event("evt_2", enforced, TelemetrySeverity::Info, fine.clone());
    h.heartbeat(2, &[report]).await;
    assert_eq!(h.alerted(), alerts);
    assert_eq!(limits()[0]["report"], fine);

    // A problem without a reason must not pass for the absence of one.
    let report = event("evt_3", not_enforced, TelemetrySeverity::Warn, fine);
    h.heartbeat(3, &[report]).await;
    assert_eq!(limits()[0]["report"], json!(null), "unknown, not enforced");

    let future = json!({ "policy_version": 1, "problem": "a reason of the future" });
    let report = event("evt_4", enforced, TelemetrySeverity::Info, future);
    h.heartbeat(4, &[report]).await;
    assert_eq!(limits()[0]["report"], json!(null), "unknown, not enforced");
}

#[tokio::test]
async fn a_denied_app_alerts_once_a_day_and_louder_if_it_could_not_be_closed() {
    let h = harness();
    let details = |closed: u32, not_closed: u32, problem: Option<&str>| {
        let mut details = json!({ "policy_version": 1, "app": "steam", "times_closed": closed,
                                  "times_not_closed": not_closed, "first_ts": T0, "last_ts": T0 });
        if let Some(problem) = problem {
            details["problem"] = json!(problem);
        }
        details
    };
    let opened = TamperEventKind::DeniedAppOpened;
    let first = event(
        "evt_1",
        opened,
        TelemetrySeverity::Warn,
        details(1, 0, None),
    );
    h.heartbeat(1, &[first]).await;
    let count = event(
        "evt_2",
        opened,
        TelemetrySeverity::Info,
        details(5, 0, None),
    );
    h.heartbeat(2, &[count]).await;
    // A device cannot play down that an app stayed open.
    let failed = event(
        "evt_3",
        TamperEventKind::DeniedAppNotClosed,
        TelemetrySeverity::Info,
        details(5, 1, Some("still_running")),
    );
    h.heartbeat(3, &[failed]).await;

    let mut stored = h.stored_kinds();
    stored.sort();
    assert_eq!(
        stored,
        [
            pair("DENIED_APP_NOT_CLOSED", "HIGH_TAMPER"),
            pair("DENIED_APP_OPENED", "INFO"),
            pair("DENIED_APP_OPENED", "WARN"),
        ]
    );
    let alerts = [
        ("DENIED_APP_OPENED", TelemetrySeverity::Warn),
        ("DENIED_APP_NOT_CLOSED", TelemetrySeverity::HighTamper),
    ];
    assert_eq!(h.alerted(), alerts);
}

#[tokio::test]
async fn time_in_apps_that_is_not_measured_alerts_and_is_worse_when_it_was_turned_off() {
    let h = harness();
    let kind = TamperEventKind::UsageNotMeasured;
    let missing = json!({ "problem": "access_missing" });
    let report = event("evt_1", kind, TelemetrySeverity::Info, missing);
    h.heartbeat(1, &[report]).await;
    let removed = json!({ "problem": "access_removed" });
    let report = event("evt_2", kind, TelemetrySeverity::HighTamper, removed);
    h.heartbeat(2, &[report]).await;
    let mut stored = h.stored_kinds();
    stored.sort();
    let name = "USAGE_NOT_MEASURED";
    assert_eq!(stored, [pair(name, "HIGH_TAMPER"), pair(name, "WARN")]);
    let alerts = [
        (name, TelemetrySeverity::Warn),
        (name, TelemetrySeverity::HighTamper),
    ];
    assert_eq!(h.alerted(), alerts);
}

#[tokio::test]
async fn another_profile_alerts_at_full_severity_and_an_unknown_number_stays_unknown() {
    let h = harness();
    let kind = TamperEventKind::OtherProfileFound;
    let found = json!({ "other_profiles": 1 });
    let report = event("evt_1", kind, TelemetrySeverity::Info, found.clone());
    h.heartbeat(1, &[report]).await;
    let report = event("evt_2", kind, TelemetrySeverity::HighTamper, json!({}));
    h.heartbeat(2, &[report]).await;
    let name = "OTHER_PROFILE_FOUND";
    let stored = pair(name, "HIGH_TAMPER");
    assert_eq!(h.stored_kinds(), [stored.clone(), stored]);
    let stored: Vec<Value> = h.stored().iter().map(metadata).collect();
    assert!(stored.iter().any(|m| m["other_profiles"] == 1));
    assert!(stored.iter().any(|m| m.get("other_profiles").is_none()));
    assert_eq!(h.alerted()[0], (name, TelemetrySeverity::HighTamper));
}

#[tokio::test]
async fn a_report_about_blocked_apps_alerts_only_about_a_problem_and_the_latest_one_counts() {
    let h = harness();
    let devices = h
        .state
        .db
        .list_devices_for_user("usr_sam")
        .expect("devices");
    let blocks = || json!(h.state.db.app_blocks(&devices).expect("blocks"));
    assert_eq!(blocks(), json!([]), "a silent device is left out");

    let not_blocked = TamperEventKind::AppNotBlocked;
    let open = json!({ "policy_version": 1, "blocked": ["named"], "not_blocked": ["gambling"] });
    let report = event("evt_1", not_blocked, TelemetrySeverity::Info, open.clone());
    h.heartbeat(1, &[report]).await;
    assert_eq!(h.stored_kinds(), [pair("APP_NOT_BLOCKED", "WARN")]);
    let alerts = [("APP_NOT_BLOCKED", TelemetrySeverity::Warn)];
    assert_eq!(h.alerted(), alerts);
    assert_eq!(
        blocks(),
        json!([{ "device_id": LAPTOP, "reported_at": T0, "report": open }])
    );

    let blocked = TamperEventKind::AppsBlocked;
    let fine = json!({ "policy_version": 1, "blocked": ["gambling", "named"], "not_blocked": [] });
    let report = event("evt_2", blocked, TelemetrySeverity::Info, fine.clone());
    h.heartbeat(2, &[report]).await;
    assert_eq!(h.alerted(), alerts);
    assert_eq!(blocks()[0]["report"], fine);

    let unknown = json!({ "policy_version": 1 });
    let report = event(
        "evt_3",
        not_blocked,
        TelemetrySeverity::Warn,
        unknown.clone(),
    );
    h.heartbeat(3, &[report]).await;
    assert_eq!(blocks()[0]["report"], unknown);

    // Neither a half report nor one with the name of an app says that anything is blocked.
    let named = json!({ "policy_version": 1, "blocked": ["org.example.app"], "not_blocked": [] });
    for (seq, metadata) in [(4, unknown), (5, open), (6, named)] {
        let id = format!("evt_{seq}");
        let report = event(&id, blocked, TelemetrySeverity::Info, metadata);
        h.heartbeat(seq, &[report]).await;
        assert_eq!(blocks()[0]["report"], json!(null), "unknown, not blocked");
    }
}

#[tokio::test]
async fn the_number_of_connections_without_a_name_is_kept_and_alerts_nobody() {
    let h = harness();
    let devices = h.state.db.list_devices_for_user("usr_sam");
    let devices = devices.expect("devices");
    let latest = || json!(h.state.db.unnamed_connections(&devices).expect("latest"));
    assert_eq!(latest(), json!([]), "a silent device is left out");

    let kind = TamperEventKind::UnnamedConnections;
    let numbers = json!({ "connections": 12, "udp": 3, "days": 1 });
    let report = event("evt_1", kind, TelemetrySeverity::Info, numbers.clone());
    h.heartbeat(1, &[report]).await;
    assert_eq!(
        latest(),
        json!([{ "device_id": LAPTOP, "reported_at": T0, "report": numbers }])
    );
    let report = event("evt_2", kind, TelemetrySeverity::Info, json!({}));
    h.heartbeat(2, &[report]).await;
    assert_eq!(latest()[0]["report"], json!(null), "unknown, not none");
    let stored = pair("UNNAMED_CONNECTIONS", "INFO");
    assert_eq!(h.stored_kinds(), [stored.clone(), stored]);
    let stored: Vec<Value> = h.stored().iter().map(metadata).collect();
    assert!(
        stored
            .iter()
            .any(|m| m["connections"] == 12 && m["udp"] == 3 && m["days"] == 1)
    );
    assert!(stored.iter().any(|m| m.get("connections").is_none()));
    assert_eq!(h.alerted(), []);
}
