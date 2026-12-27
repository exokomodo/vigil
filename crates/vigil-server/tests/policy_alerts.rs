//! The moderators of a user are told when new rules loosen something, and publishing does not depend on it.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, PolicyBundle, SafeSearchLevel, ServerKeypair,
    StarterProfileKind, TelemetrySeverity, build_starter_policy, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, PolicyRecord};
use vigil_server::notify::{
    AlertDispatcher, AlertMessage, MemoryNotifier, Notifier, NotifyError, matrix_payload,
    ntfy_body, signal_message, smtp_body, smtp_subject,
};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const PAT: &str = "mod_pat";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    key: ModeratorKeypair,
    session: String,
    notifier: Arc<MemoryNotifier>,
    app: Router,
}

/// Takes every alert and never finishes.
struct Stuck;

#[async_trait]
impl Notifier for Stuck {
    fn name(&self) -> &'static str {
        "stuck"
    }

    async fn send(&self, _alert: &AlertMessage) -> Result<(), NotifyError> {
        std::future::pending().await
    }
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let key = ModeratorKeypair::generate();
    let public = key.public_key();
    db.create_user(SAM, "Name of Sam", None, T0).expect("user");
    db.create_moderator(
        PAT,
        PAT,
        "Name of Pat",
        &random(),
        &public.to_base64url(),
        public.key_id(),
        T0,
    )
    .expect("moderator");
    db.assign_moderator(PAT, SAM, "primary", T0)
        .expect("assign");
    let session = random();
    db.create_moderator_session(&session, PAT, T0, T0 + 86_400)
        .expect("session");
    let dispatcher = AlertDispatcher::new();
    let notifier = Arc::new(MemoryNotifier::new());
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        key,
        session,
        notifier,
    }
}

fn policy(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let device_id = device_id.map(str::to_owned);
    PolicyBundle {
        policy_version: version,
        ..build_starter_policy(
            StarterProfileKind::Standard,
            random(),
            SAM,
            device_id,
            T0,
            10,
        )
    }
}

/// Loosens two settings of [`policy`], and names a site that no alert may repeat.
fn looser(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let mut policy = policy(version, device_id);
    policy.safesearch.google = SafeSearchLevel::Off;
    policy.domains.allow.push("typed-by-pat.test".to_owned());
    policy
}

impl Harness {
    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .body(Body::from(body.to_string()));
        let response = self.app.clone().oneshot(request.expect("request")).await;
        let response = response.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&body.expect("body"));
        (status, body.unwrap_or(Value::Null))
    }

    async fn publish(&self, policy: &PolicyBundle) {
        let envelope = sign_policy(policy, &self.key).expect("sign");
        let (status, answer) = self.post("/api/v1/mod/policies", &json!(envelope)).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }

    async fn enroll(&self) -> String {
        let token = random();
        self.state
            .db
            .create_enrollment_token(&token, SAM, PAT, "TIER_2_HARDENED", T0 + 60)
            .expect("token");
        let body = json!({
            "enrollment_token": token,
            "device_name": "Name of the laptop",
            "platform": "linux",
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        });
        let (status, answer) = self.post("/api/v1/enroll", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        answer["device_id"].as_str().expect("id").to_owned()
    }

    /// Store something in place of a policy, which the route would refuse.
    fn store_text(&self, version: u64, payload_jcs: &str) {
        let record = PolicyRecord {
            id: random(),
            user_id: SAM.to_owned(),
            device_id: None,
            version,
            payload_jcs: payload_jcs.to_owned(),
            payload_sha256: String::new(),
            moderator_key_id: self.key.key_id().to_owned(),
            signature_b64: String::new(),
            created_at: T0,
        };
        self.state.db.insert_policy(&record).expect("store");
    }

    /// The alerts so far, without those about a new device, which `new_device_alerts.rs` tests.
    fn sent(&self) -> Vec<AlertMessage> {
        let mut alerts = self.notifier.snapshot();
        alerts.retain(|alert| alert.kind.as_str() != "DEVICE_ENROLLED");
        alerts
    }

    /// The `count` alerts that were sent, after waiting for them and for any that should not be there.
    async fn alerts(&self, count: usize) -> Vec<AlertMessage> {
        for _ in 0..250 {
            if self.sent().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let alerts = self.sent();
        assert_eq!(alerts.len(), count, "{alerts:?}");
        alerts
    }
}

#[tokio::test]
async fn an_alert_says_who_loosened_how_much_for_which_devices_and_not_what() {
    let h = harness();
    let laptop = h.enroll().await;
    h.publish(&policy(1, None)).await;
    h.publish(&looser(2, None)).await;

    let alert = h.alerts(1).await.remove(0);
    assert_eq!(alert.kind.as_str(), "RULES_LOOSENED");
    assert_eq!(alert.severity, TelemetrySeverity::Warn);
    assert_eq!(alert.user_id, SAM);
    assert_eq!(alert.device_id, laptop);
    assert_eq!(
        alert.metadata,
        json!({
            "moderator_id": PAT,
            "version": 2,
            "loosened": 2,
            "loosened_device_ids": [laptop],
            "unknown_device_ids": [],
        })
    );
    assert!(alert.body.starts_with(&format!(
        "{PAT} published version 2 of the rules. It loosens 2 settings on {laptop}.\n"
    )));
    let sent = [
        smtp_subject(&alert),
        smtp_body(&alert),
        ntfy_body(&alert),
        signal_message(&alert),
        matrix_payload(&alert).to_string(),
        json!(alert).to_string(),
    ];
    for (format, text) in sent.iter().enumerate() {
        for (word, left_out) in ["Name of", "typed-by-pat", "SafeSearch", "Google"]
            .iter()
            .enumerate()
        {
            assert!(!text.contains(left_out), "word {word} in format {format}");
        }
    }
}

#[tokio::test]
async fn first_rules_stricter_ones_and_renewals_are_quiet() {
    let h = harness();
    h.publish(&looser(1, None)).await;
    // Nobody has a device yet, so nothing is loosened for one.
    let mut open = looser(2, None);
    open.safesearch.youtube = SafeSearchLevel::Off;
    h.publish(&open).await;
    // A device that enrolls in the same second counts as enrolled before.
    h.clock.advance(1);
    let laptop = h.enroll().await;
    h.publish(&policy(3, None)).await;
    let mut renewed = policy(4, None);
    renewed.expires_at += 86_400;
    h.publish(&renewed).await;
    h.publish(&policy(9, Some(&laptop))).await;
    // The laptop keeps its own version 9.
    h.publish(&looser(5, None)).await;
    h.alerts(0).await;
}

#[tokio::test]
async fn a_device_that_had_stricter_rules_of_its_own_is_the_one_named() {
    let h = harness();
    let laptop = h.enroll().await;
    let phone = h.enroll().await;
    h.publish(&looser(1, None)).await;
    h.publish(&policy(2, Some(&laptop))).await;
    h.publish(&looser(3, None)).await;
    let alert = h.alerts(1).await.remove(0);
    assert_eq!(alert.metadata["loosened_device_ids"], json!([laptop]));

    h.publish(&policy(4, None)).await;
    h.publish(&looser(5, None)).await;
    let alert = h.alerts(2).await.remove(1);
    assert_eq!(alert.device_id, "several-devices");
    assert_eq!(alert.metadata["loosened"], 2);
    assert!(alert.body.contains(&laptop) && alert.body.contains(&phone));
}

#[tokio::test]
async fn what_the_server_cannot_compare_is_reported_as_unknown() {
    let h = harness();
    let laptop = h.enroll().await;
    h.store_text(1, "{not a policy");
    h.publish(&policy(2, None)).await;
    let alert = h.alerts(1).await.remove(0);
    assert_eq!(alert.kind.as_str(), "RULES_MAY_BE_LOOSENED");
    assert_eq!(alert.metadata["unknown_device_ids"], json!([laptop]));
    assert!(
        alert
            .body
            .contains("It is unknown whether it loosens something on")
    );

    // Another list of sites can block less, and the server cannot tell.
    let mut list = policy(3, None);
    list.categories.list_bundle_sha256 = Some("ab".repeat(32));
    h.publish(&list).await;
    let mut other_list = looser(4, None);
    other_list.categories.list_bundle_sha256 = Some("cd".repeat(32));
    h.publish(&other_list).await;
    let alerts = h.alerts(2).await;
    let alert = alerts.last().expect("alert");
    assert_eq!(alert.kind.as_str(), "RULES_LOOSENED");
    assert_eq!(alert.metadata["unknown_device_ids"], json!([laptop]));
    assert!(
        alert
            .body
            .contains("It is unknown whether it loosens more on")
    );
}

#[tokio::test]
async fn publishing_does_not_wait_for_a_channel_that_never_answers() {
    let h = harness();
    h.state
        .dispatcher
        .add_notifier(TelemetrySeverity::Info, Arc::new(Stuck));
    h.enroll().await;
    let publishing = async {
        h.publish(&policy(1, None)).await;
        h.publish(&looser(2, None)).await;
        h.publish(&policy(3, None)).await;
    };
    tokio::time::timeout(Duration::from_secs(5), publishing)
        .await
        .expect("publishing waited for the alert");
    h.alerts(1).await;
}
