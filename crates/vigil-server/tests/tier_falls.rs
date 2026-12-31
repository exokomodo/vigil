//! The server compares the protection tier in each heartbeat with the one before, and tells the allies about a fall.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret, ProtectionTier,
    ServerKeypair, TelemetryCounters, TelemetrySeverity, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_552_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const LAPTOP: &str = "dev_laptop";
const FALL: &str = "PROTECTION_TIER_LOWERED";

struct Harness {
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
    laptop: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sam's laptop said at enrollment that it is hardened. The ally's channel takes what channels take by default.
fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let ally = ModeratorKeypair::generate();
    let public = ally.public_key();
    let (key, key_id) = (public.to_base64url(), public.key_id());
    db.create_moderator(ALLY, ALLY, ALLY, &random(), &key, key_id, T0)
        .expect("moderator");
    db.create_moderator_session(ALLY, ALLY, T0, T0 + 86_400)
        .expect("session");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    let laptop = DeviceKeypair::generate();
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &laptop.public_key().to_base64url(),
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
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        notifier,
        laptop,
    }
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// A heartbeat signed by `signer`, with what the device found out about administrator rights.
    async fn heartbeat_by(
        &self,
        signer: &DeviceKeypair,
        seq: u64,
        tier: ProtectionTier,
        people_lack_root: Option<bool>,
    ) -> StatusCode {
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq,
            device_unix_ts: T0,
            monotonic_uptime_sec: seq,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.3.0".to_owned(),
            protection_tier: tier,
            health_flags: HealthFlags {
                device_owner_or_mdm_active: people_lack_root,
                ..HealthFlags::healthy()
            },
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let envelope = sign_heartbeat(payload, signer).expect("sign");
        let body = serde_json::to_vec(&envelope).expect("body");
        let path = "/api/v1/heartbeat";
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", T0.to_string())
            .header(
                "X-Device-Signature",
                sign_device_request(signer, "POST", path, T0, &body),
            )
            .body(Body::from(body))
            .expect("request");
        self.send(request).await.0
    }

    async fn heartbeat(&self, seq: u64, tier: ProtectionTier, people_lack_root: Option<bool>) {
        let status = self
            .heartbeat_by(&self.laptop, seq, tier, people_lack_root)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// What the server stored about falls, oldest first.
    fn falls(&self) -> Vec<Value> {
        let events = self
            .state
            .db
            .list_tamper_events_for_user(SAM, 100)
            .expect("events");
        let falls = events.iter().rev().filter(|event| event.kind == FALL);
        falls
            .map(|event| {
                assert_eq!(event.severity, "WARN");
                serde_json::from_str(&event.metadata_json).expect("metadata")
            })
            .collect()
    }

    async fn alerts(&self) -> usize {
        // Deliveries run beside the request.
        for _ in 0..100 {
            if self.notifier.snapshot().len() >= self.falls().len() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let messages = self.notifier.snapshot();
        messages.iter().filter(|m| m.kind.as_str() == FALL).count()
    }

    /// What the ally reads about the tier.
    async fn missing_for_the_higher_tier(&self) -> Vec<String> {
        let request = Request::get("/api/v1/mod/dashboard")
            .header(header::AUTHORIZATION, format!("Bearer {ALLY}"))
            .body(Body::empty())
            .expect("request");
        let (status, dashboard) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        let items = dashboard["triage"].as_array().expect("triage");
        let about_tier = items.iter().filter(|item| item["category"] == "tier");
        about_tier
            .map(|item| item["headline"].as_str().expect("headline").to_owned())
            .collect()
    }
}

#[tokio::test]
async fn a_fall_is_recorded_and_told_once() {
    use ProtectionTier::{Tier1Standard as Standard, Tier2Hardened as Hardened};
    let h = harness();
    h.heartbeat(1, Hardened, Some(true)).await;
    assert_eq!(h.falls().len(), 0);

    h.heartbeat(2, Standard, Some(false)).await;
    let fall = json!({ "from": "TIER_2_HARDENED", "to": "TIER_1_STANDARD" });
    assert_eq!(h.falls(), std::slice::from_ref(&fall));
    assert_eq!(h.alerts().await, 1);

    // Neither the same tier nor a higher one is a fall, and the next fall is one again.
    h.heartbeat(3, Standard, Some(false)).await;
    h.heartbeat(4, Hardened, Some(true)).await;
    assert_eq!(h.falls().len(), 1);
    h.heartbeat(5, Standard, None).await;
    assert_eq!(h.falls(), [fall.clone(), fall]);
    assert_eq!(h.alerts().await, 2);
}

#[tokio::test]
async fn a_first_report_below_the_tier_of_the_enrollment_is_a_fall() {
    let h = harness();
    h.heartbeat(1, ProtectionTier::Tier1Standard, None).await;
    assert_eq!(h.falls().len(), 1);
}

#[tokio::test]
async fn a_refused_heartbeat_changes_no_tier() {
    let h = harness();
    h.heartbeat(5, ProtectionTier::Tier2Hardened, Some(true))
        .await;
    let low = ProtectionTier::Tier1Standard;
    let forged = h
        .heartbeat_by(&DeviceKeypair::generate(), 6, low, None)
        .await;
    assert_eq!(forged, StatusCode::UNAUTHORIZED);
    let replayed = h.heartbeat_by(&h.laptop, 5, low, None).await;
    assert_eq!(replayed, StatusCode::CONFLICT);
    assert_eq!(h.falls().len(), 0);
    let device = h.state.db.get_device(LAPTOP).expect("db").expect("device");
    assert_eq!(device.protection_tier, "TIER_2_HARDENED");
}

#[tokio::test]
async fn the_ally_reads_what_is_missing_and_what_nobody_knows() {
    let h = harness();
    h.heartbeat(1, ProtectionTier::Tier2Hardened, Some(true))
        .await;
    assert_eq!(h.missing_for_the_higher_tier().await.len(), 0);
    h.heartbeat(2, ProtectionTier::Tier1Standard, Some(false))
        .await;
    assert_eq!(
        h.missing_for_the_higher_tier().await,
        ["Somebody who uses laptop has administrator rights, or may have them"]
    );
    h.heartbeat(3, ProtectionTier::Tier1Standard, None).await;
    assert_eq!(
        h.missing_for_the_higher_tier().await,
        ["Vigil could not check who has administrator rights on laptop"]
    );
}

#[tokio::test]
async fn a_lower_tier_is_called_known_only_where_the_device_worked_it_out() {
    const STANDARD: &str = "TIER_1_STANDARD";
    let easily = "Vigil can be removed too easily from other";
    let unknown = "It is not known how easily Vigil can be removed from other";
    for (platform, tier, headline) in [
        ("android", STANDARD, easily),
        ("macos", STANDARD, unknown),
        ("windows", STANDARD, unknown),
        ("ios", STANDARD, unknown),
        ("something new", STANDARD, unknown),
        ("ios", "TIER_0_NETWORK_ONLY", easily),
    ] {
        let h = harness();
        let secret = OfflineSecret::parse_encoded(&(random() + &random())).expect("secret");
        h.state
            .db
            .create_device(&NewDevice {
                id: "dev_other",
                user_id: SAM,
                name: "other",
                platform,
                device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
                offline_secret: &secret,
                protection_tier: tier,
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
        assert_eq!(
            h.missing_for_the_higher_tier().await,
            [headline],
            "{platform}"
        );
    }
}

#[tokio::test]
async fn a_device_that_names_no_tier_at_enrollment_is_not_hardened() {
    let h = harness();
    let token = random();
    h.state
        .db
        .create_enrollment_token(&token, SAM, ALLY, "TIER_2_HARDENED", T0 + 60)
        .expect("token");
    let body = json!({
        "enrollment_token": token,
        "device_name": "tablet",
        "platform": "linux",
        "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
    });
    let request = Request::post("/api/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let (status, answer) = h.send(request).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = answer["device_id"].as_str().expect("id");
    let device = h.state.db.get_device(id).expect("db").expect("device");
    assert_eq!(device.protection_tier, "TIER_1_STANDARD");
}
