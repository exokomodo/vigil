//! What the server keeps of the content findings and the analysis state that a device reports.

use std::fs;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    Confidence, ContentAction, ContentCategory, ContentFinding, ContentPlatform, ContentSurface,
    DeviceKeypair, OfflineSecret, RegistrableDomain, ServerKeypair, SignedHeartbeat,
    TamperEventKind, TelemetryEvent, TelemetrySeverity, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, TamperEventRecord};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const PRIVATE_TEXT: &str = "somethingthatwastyped";

struct Harness {
    dir: TempDir,
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    db.create_moderator("ally", "Ally", "ally", &random(), &random(), &random(), T0)
        .expect("moderator");
    db.create_user("sam", "Sam", None, T0).expect("user");
    db.assign_moderator("ally", "sam", "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: "laptop",
        user_id: "sam",
        name: "laptop",
        platform: "linux",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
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
        dir,
        state,
        notifier,
        keypair,
        app,
    }
}

impl Harness {
    async fn post(&self, path: &str, body: &Value) -> StatusCode {
        let body = body.to_string().into_bytes();
        let signature = sign_device_request(&self.keypair, "POST", path, T0, &body);
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", "laptop")
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await;
        response.expect("response").status()
    }

    async fn heartbeat(&self, seq: u64, state: &str, events: &[TelemetryEvent]) {
        let status = self
            .post("/api/v1/heartbeat", &json!(self.signed(seq, state, events)))
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    fn signed(&self, seq: u64, state: &str, events: &[TelemetryEvent]) -> SignedHeartbeat {
        let payload = json!({
            "device_id": "laptop",
            "seq": seq,
            "device_unix_ts": T0,
            "monotonic_uptime_sec": 100,
            "active_policy_version": 0,
            "active_policy_sha256": "",
            "platform": "linux",
            "os_version": "6.12",
            "client_version": "0.2.0",
            "protection_tier": "TIER_2_HARDENED",
            "health_flags": {
                "dns_proxy_active": true,
                "network_filter_active": true,
                "device_owner_or_mdm_active": true,
                "clock_verified": true,
                "local_ai_state": state,
            },
            "counters_since_last": {},
            "events": events,
        });
        let payload = serde_json::from_value(payload).expect("payload");
        sign_heartbeat(payload, &self.keypair).expect("sign")
    }

    fn stored(&self) -> Vec<TamperEventRecord> {
        let events = self.state.db.list_tamper_events_for_user("sam", 100);
        let mut events = events.expect("events");
        events.reverse();
        events
    }

    fn rejections(&self) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(100).expect("audit");
        entries
            .iter()
            .filter(|e| e.action == "CONTENT_REPORT_REJECTED")
            .map(|e| serde_json::from_str(&e.details_json).expect("details"))
            .collect()
    }

    fn stored_analysis_states(&self) -> Vec<String> {
        let conn = Connection::open(self.dir.path().join("vigil.db")).expect("open");
        let mut stmt = conn
            .prepare(
                "SELECT json_extract(health_flags_json, '$.local_ai_state') FROM heartbeats
                 ORDER BY seq",
            )
            .expect("query");
        let states = stmt.query_map([], |row| row.get(0)).expect("rows");
        states.collect::<Result<_, _>>().expect("states")
    }

    /// Search every file of the database, including the write-ahead log.
    fn assert_private_text_is_nowhere(&self) {
        for entry in fs::read_dir(self.dir.path()).expect("directory") {
            let path = entry.expect("entry").path();
            let bytes = fs::read(&path).expect("file");
            let found = bytes
                .windows(PRIVATE_TEXT.len())
                .any(|window| window == PRIVATE_TEXT.as_bytes());
            assert!(!found, "{}", path.display());
        }
        for alert in self.notifier.snapshot() {
            assert!(!format!("{alert:?}").contains(PRIVATE_TEXT));
        }
    }
}

fn finding() -> TelemetryEvent {
    ContentFinding {
        category: ContentCategory::Adult,
        confidence_percent: Confidence::from_score(0.9),
        surface: ContentSurface::Search,
        platform: ContentPlatform::Linux,
        domain: RegistrableDomain::from_host("www.example.com"),
        found_at: T0,
        action: ContentAction::None,
    }
    .to_telemetry_event()
}

fn finding_with(field: &str, value: Value) -> TelemetryEvent {
    let mut event = finding();
    event.metadata[field] = value;
    event
}

fn tampering() -> TelemetryEvent {
    TelemetryEvent {
        event_id: format!("evt_{}", random()),
        ts: T0,
        severity: TelemetrySeverity::HighTamper,
        kind: TamperEventKind::FirewallRuleTamper,
        metadata: json!({ "reason": "table_missing" }),
    }
}

fn metadata(record: &TamperEventRecord) -> Value {
    serde_json::from_str(&record.metadata_json).expect("metadata")
}

#[tokio::test]
async fn a_finding_is_stored_as_sent_and_alerts_once() {
    let h = harness();
    let event = finding();
    for seq in 1..=2 {
        h.heartbeat(seq, "running", std::slice::from_ref(&event))
            .await;
    }
    let stored = h.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].kind, "LOCAL_AI_FLAGGED");
    assert_eq!(metadata(&stored[0]), event.metadata);
    assert_eq!(h.notifier.snapshot().len(), 1);
    assert_eq!(h.rejections(), Vec::<Value>::new());
}

#[tokio::test]
async fn a_malformed_finding_is_recorded_without_its_content_and_hides_nothing_else() {
    let text = json!(PRIVATE_TEXT);
    let long_domain = json!(format!("{PRIVATE_TEXT}.example.com"));
    for by_heartbeat in [true, false] {
        for malformed in [
            finding_with("text", text.clone()),
            finding_with("category", text.clone()),
            finding_with("domain", long_domain.clone()),
            TelemetryEvent {
                metadata: text.clone(),
                ..finding()
            },
        ] {
            let h = harness();
            let events = [tampering(), malformed.clone(), finding(), tampering()];
            // The second time is a retry.
            for seq in 1..=2 {
                if by_heartbeat {
                    h.heartbeat(seq, "running", &events).await;
                } else {
                    let body = json!({ "events": events });
                    let status = h.post("/api/v1/device/events", &body).await;
                    assert_eq!(status, StatusCode::OK);
                }
            }

            let stored = h.stored();
            let kinds: Vec<_> = stored
                .iter()
                .map(|e| (e.kind.as_str(), e.severity.as_str()))
                .collect();
            let tampered = ("FIREWALL_RULE_TAMPER", "HIGH_TAMPER");
            let flagged = ("LOCAL_AI_FLAGGED", "WARN");
            assert_eq!(kinds, [tampered, flagged, flagged, tampered]);
            assert_eq!(
                metadata(&stored[1]),
                json!({ "reason": "malformed_content_report" })
            );
            assert_eq!(h.rejections(), [json!({ "event_id": malformed.event_id })]);
            assert_eq!(h.notifier.snapshot().len(), 4);
            h.assert_private_text_is_nowhere();
        }
    }
}

#[tokio::test]
async fn an_event_id_that_holds_text_is_replaced_and_severity_is_not_lowered() {
    let h = harness();
    let event = TelemetryEvent {
        event_id: PRIVATE_TEXT.to_owned(),
        severity: TelemetrySeverity::HighTamper,
        ..finding()
    };
    h.heartbeat(1, "running", &[event]).await;
    let stored = h.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].severity, "HIGH_TAMPER");
    assert_eq!(h.rejections().len(), 1);
    h.assert_private_text_is_nowhere();
}

#[tokio::test]
async fn a_malformed_finding_under_a_used_id_is_recorded_without_its_content() {
    let h = harness();
    let first = finding();
    let second = TelemetryEvent {
        event_id: first.event_id.clone(),
        ..finding_with("text", json!(PRIVATE_TEXT))
    };
    h.heartbeat(1, "running", &[first, second]).await;
    let stored = h.stored();
    assert_eq!(stored.len(), 2);
    assert_eq!(metadata(&stored[1])["reason"], "event_id_already_used");
    assert_eq!(h.rejections().len(), 1);
    h.assert_private_text_is_nowhere();
}

#[tokio::test]
async fn the_analysis_state_is_stored_and_unknown_text_in_its_place_is_not() {
    let h = harness();
    let states = ["running", "paused_battery", "disabled", PRIVATE_TEXT];
    for (seq, state) in (1..).zip(states) {
        h.heartbeat(seq, state, &[]).await;
    }
    assert_eq!(
        h.stored_analysis_states(),
        ["running", "paused_battery", "disabled", "unrecognized"]
    );
    h.assert_private_text_is_nowhere();
}

#[tokio::test]
async fn a_state_changed_after_signing_is_refused() {
    let h = harness();
    let mut body = json!(h.signed(1, "failed", &[]));
    body["health_flags"]["local_ai_state"] = "running".into();
    let status = h.post("/api/v1/heartbeat", &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.stored_analysis_states(), Vec::<String>::new());
}
