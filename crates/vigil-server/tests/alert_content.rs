//! Alerts pass through third-party services, so no channel may carry text a person typed or
//! metadata a device sent. Every alert the server raises is built here through its real route or
//! sweep, then rendered the way each channel would send it.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::sync::{Arc, LazyLock};

use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use reqwest::{Client, StatusCode};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, OfflineSecret, ProtectionTier, ServerKeypair,
    TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity, sign_device_request,
    sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::dns_gateway::GatewayWitness;
use vigil_server::notify::{
    AlertDispatcher, AlertMessage, MemoryNotifier, matrix_payload, ntfy_body, signal_message,
    smtp_body, smtp_subject,
};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

/// The Apple device identity that signs every MDM request in these tests.
static DEVICE_IDENTITY: LazyLock<MdmSigner> = LazyLock::new(MdmSigner::new);
const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_1";
const USER: &str = "usr_1";

fn random(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    moderator_token: String,
    user_token: String,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
    /// Text a person typed or a device supplied. No alert may contain any of it.
    typed: String,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    harness_at(None).await
}

/// A server whose operator set `public_address`.
async fn harness_at(public_address: Option<&str>) -> Harness {
    let typed = random("typed");
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let keypair = DeviceKeypair::generate();
    let moderator_token = random("moderator");
    let user_token = random("user");

    db.create_moderator(
        "mod_1",
        "ally",
        "Ally",
        &Uuid::new_v4().simple().to_string(),
        "pk",
        "kid",
        T0,
    )
    .expect("moderator");
    db.create_moderator_session(&moderator_token, "mod_1", T0, T0 + 86_400)
        .expect("moderator session");
    db.create_user(USER, &typed, None, T0).expect("user");
    db.assign_moderator("mod_1", USER, "primary", T0)
        .expect("assign");
    db.create_user_session(&user_token, USER, T0, T0 + 86_400)
        .expect("user session");
    let secret: [u8; 32] = std::array::from_fn(|_| Uuid::new_v4().as_bytes()[0]);
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: USER,
        name: &typed,
        platform: "ios",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes(secret),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");

    let mut state =
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher);
    if let Some(address) = public_address {
        state = state.with_public_address(address.parse().expect("address"));
    }
    let state = Arc::new(state);
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");

    Harness {
        state,
        clock,
        notifier,
        keypair,
        moderator_token,
        user_token,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
        typed,
    }
}

impl Harness {
    async fn post_signed(&self, path: &str, body: Vec<u8>) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        self.http
            .post(format!("{}{path}", self.base_url))
            .header("X-Device-Id", DEVICE)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .expect("post")
            .status()
    }

    fn event(&self, kind: TamperEventKind) -> TelemetryEvent {
        TelemetryEvent {
            event_id: format!("{}-{}", self.typed, Uuid::new_v4().simple()),
            ts: self.clock.now_unix_ts(),
            severity: TelemetrySeverity::HighTamper,
            kind,
            metadata: serde_json::json!({ "note": self.typed, "grant_id": self.typed }),
        }
    }

    async fn heartbeat(&self, seq: u64, events: Vec<TelemetryEvent>) -> StatusCode {
        let payload = HeartbeatPayload {
            device_id: DEVICE.to_owned(),
            seq,
            device_unix_ts: self.clock.now_unix_ts(),
            monotonic_uptime_sec: 100,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "ios".to_owned(),
            os_version: self.typed.clone(),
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
        let body = serde_json::to_vec(&signed).expect("serialize");
        self.post_signed("/api/v1/heartbeat", body).await
    }

    async fn mdm_checkout(&self) {
        let profile = self
            .http
            .get(format!(
                "{}/api/v1/mdm/enroll-profile/{DEVICE}?server_url=https://mdm.example.test",
                self.base_url
            ))
            .bearer_auth(&self.moderator_token)
            .send()
            .await
            .expect("profile")
            .text()
            .await
            .expect("profile body");
        let (_, rest) = profile
            .split_once("<key>CheckInURL</key>\n\t\t\t<string>")
            .expect("check-in URL key");
        let (url, _) = rest.split_once("</string>").expect("check-in URL");
        let url = url
            .replace("&amp;", "&")
            .replace("https://mdm.example.test", &self.base_url);

        for message_type in ["Authenticate", "CheckOut"] {
            let body = format!(
                "<plist version=\"1.0\"><dict><key>MessageType</key><string>{message_type}</string>\
                 <key>Topic</key><string>{typed}</string>\
                 <key>UDID</key><string>{typed}</string></dict></plist>",
                typed = self.typed
            );
            let response = self
                .http
                .put(&url)
                .header(MDM_SIGNATURE, DEVICE_IDENTITY.sign(body.as_bytes()))
                .body(body)
                .send()
                .await
                .expect("checkin");
            assert_eq!(response.status(), StatusCode::OK, "{message_type}");
        }
    }

    /// Take the alerts raised since the last call, after checking what every channel would send.
    fn take_alerts(&self) -> Vec<AlertMessage> {
        let alerts = self.notifier.snapshot();
        self.notifier.clear();
        for alert in &alerts {
            let webhook = serde_json::to_string(alert).expect("webhook body");
            let ntfy = format!("{}\n{}", alert.title, ntfy_body(alert));
            let email = format!("{}\n{}", smtp_subject(alert), smtp_body(alert));
            let matrix = matrix_payload(alert).to_string();
            let signal = signal_message(alert);
            for (channel, sent) in [
                ("webhook", webhook),
                ("ntfy", ntfy),
                ("email", email),
                ("matrix", matrix),
                ("signal", signal),
            ] {
                for secret in [self.typed.as_str(), "tempted", "struggled"] {
                    assert!(
                        !sent.contains(secret),
                        "{channel} carries user-written text"
                    );
                }
                for wanted in [alert.kind.as_str(), alert.device_id.as_str(), USER] {
                    assert!(sent.contains(wanted), "{channel} lacks an expected field");
                }
                assert!(
                    sent.contains(&alert.timestamp.to_string()),
                    "{channel} does not say when"
                );
                assert!(
                    sent.contains("Vigil console"),
                    "{channel} lacks the console line"
                );
            }
        }
        alerts
    }
}

fn kinds(alerts: &[AlertMessage]) -> Vec<&'static str> {
    alerts.iter().map(|a| a.kind.as_str()).collect()
}

fn metadata_keys(alert: &AlertMessage) -> Vec<&str> {
    let object = alert.metadata.as_object().expect("metadata object");
    object.keys().map(String::as_str).collect()
}

#[tokio::test]
async fn check_in_alerts_carry_no_note_and_say_they_are_check_ins() {
    let h = harness().await;
    for mood in ["tempted", "struggled"] {
        let response = h
            .http
            .post(format!("{}/api/v1/user/{USER}/check-ins", h.base_url))
            .bearer_auth(&h.user_token)
            .json(&serde_json::json!({ "mood": mood, "note": h.typed }))
            .send()
            .await
            .expect("check-in");
        assert_eq!(response.status(), StatusCode::CREATED);

        let alerts = h.take_alerts();
        assert_eq!(kinds(&alerts), ["USER_CHECK_IN_CREATED"]);
        assert_eq!(alerts[0].device_id, "portal");
        assert_eq!(metadata_keys(&alerts[0]), ["check_in_id"]);
    }
}

#[tokio::test]
async fn access_request_alert_carries_no_reason_or_scope() {
    let address = "https://vigil.example.test";
    for public_address in [None, Some(address)] {
        let h = harness_at(public_address).await;
        let body = serde_json::to_vec(&serde_json::json!({
            "requested_scope": h.typed,
            "requested_ttl_s": 600,
            "user_reason": h.typed,
        }))
        .expect("body");
        assert_eq!(
            h.post_signed("/api/v1/access-requests", body).await,
            StatusCode::CREATED
        );

        let alerts = h.take_alerts();
        assert_eq!(kinds(&alerts), ["ACCESS_REQUEST_SUBMITTED"]);
        assert_eq!(alerts[0].device_id, DEVICE);
        assert_eq!(metadata_keys(&alerts[0]), ["request_id"]);

        let request_id = alerts[0].metadata["request_id"].as_str().expect("ID");
        let link = public_address.map(|address| format!("{address}/request/{request_id}"));
        assert_eq!(alerts[0].link, link);
        for text in [
            ntfy_body(&alerts[0]),
            smtp_body(&alerts[0]),
            signal_message(&alerts[0]),
            matrix_payload(&alerts[0]).to_string(),
        ] {
            match &link {
                Some(link) => assert!(text.contains(link)),
                None => assert!(!text.contains("://")),
            }
        }
    }
}

#[tokio::test]
async fn device_event_alerts_carry_no_device_metadata() {
    let h = harness().await;
    let body = serde_json::to_vec(&serde_json::json!({ "events": [
        h.event(TamperEventKind::FirewallRuleTamper),
        h.event(TamperEventKind::CleanUnenroll),
    ] }))
    .expect("body");
    assert_eq!(h.post_signed("/api/v1/events", body).await, StatusCode::OK);
    let alerts = h.take_alerts();
    assert_eq!(
        kinds(&alerts),
        ["FIREWALL_RULE_TAMPER", "UNINSTALL_ATTEMPT"]
    );
    assert!(alerts.iter().all(|a| metadata_keys(a).is_empty()));

    let event = h.event(TamperEventKind::OfflineUnlockUsed);
    assert_eq!(h.heartbeat(1, vec![event]).await, StatusCode::OK);
    let alerts = h.take_alerts();
    assert_eq!(kinds(&alerts), ["OFFLINE_UNLOCK_USED"]);
    assert_eq!(metadata_keys(&alerts[0]).len(), 0);
}

#[tokio::test]
async fn server_observed_alerts_carry_only_listed_fields() {
    let h = harness().await;
    assert_eq!(h.heartbeat(1, vec![]).await, StatusCode::OK);
    assert_eq!(h.heartbeat(1, vec![]).await, StatusCode::CONFLICT);
    let alerts = h.take_alerts();
    assert_eq!(kinds(&alerts), ["CLOCK_TAMPER"]);
    assert_eq!(
        metadata_keys(&alerts[0]),
        ["incoming_seq", "last_heartbeat_seq"]
    );

    GatewayWitness::enroll_home_device(&h.state.db, DEVICE, 100, None).expect("witness");
    h.clock.advance(200);
    assert_eq!(h.heartbeat(2, vec![]).await, StatusCode::OK);
    GatewayWitness::sweep(&h.state)
        .await
        .expect("witness sweep");
    let alerts = h.take_alerts();
    assert_eq!(kinds(&alerts), ["GATEWAY_WITNESS_MISSING"]);
    assert_eq!(
        metadata_keys(&alerts[0]),
        [
            "gateway_grace_sec",
            "last_dns_query_at",
            "last_heartbeat_at",
            "silent_secs"
        ]
    );

    h.mdm_checkout().await;
    let alerts = h.take_alerts();
    assert_eq!(kinds(&alerts), ["MDM_PROFILE_REMOVED"]);
    assert_eq!(metadata_keys(&alerts[0]).len(), 0);

    h.clock.advance(3_601);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    let alerts = h.take_alerts();
    assert_eq!(kinds(&alerts), ["CRITICAL_DEADMAN"]);
    assert_eq!(
        metadata_keys(&alerts[0]),
        [
            "elapsed_sec",
            "heartbeat_grace_sec",
            "last_heartbeat_at",
            "last_heartbeat_seq"
        ]
    );
}
