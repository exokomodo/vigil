//! Every moderator hears of a new device, once, also if a channel was down or the server stopped in between.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, ServerKeypair, TelemetrySeverity};
use vigil_server::alert_retries::send_again;
use vigil_server::api::build_router;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{
    AlertDetails, AlertDispatcher, AlertMessage, NoticeKind, Notifier, NotifyError,
};
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";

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

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    /// Whether the destination takes alerts.
    is_up: Arc<Mutex<bool>>,
    /// Which channel got each alert, and its text.
    got: Arc<Mutex<Vec<(String, String)>>>,
}

impl Harness {
    async fn new() -> Self {
        let is_up = Arc::new(Mutex::new(true));
        let got = Arc::new(Mutex::new(Vec::new()));
        let (up, texts) = (Arc::clone(&is_up), Arc::clone(&got));
        let router = Router::new().fallback(move |uri: axum::http::Uri, text: String| {
            let is_up = *up.lock().expect("up");
            if is_up {
                let channel = uri.path().trim_start_matches('/').to_owned();
                texts.lock().expect("texts").push((channel, text));
            }
            std::future::ready(if is_up {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            })
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, router).await });

        let db = Database::open_in_memory(generate_master_key()).expect("db");
        for id in [ALLY, VIEWER, STRANGER] {
            let password = Uuid::new_v4().simple().to_string();
            db.create_moderator(id, id, id, &password, &format!("pk_{id}"), id, T0)
                .expect("moderator");
            db.create_moderator_session(id, id, T0, T0 + 86_400)
                .expect("session");
            db.create_alert_channel(&AlertChannelRecord {
                id: id.to_owned(),
                moderator_id: id.to_owned(),
                kind: "ntfy".to_owned(),
                config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
                // What a channel has if nobody chose a level.
                min_severity: "WARN".to_owned(),
                enabled: true,
            })
            .expect("channel");
        }
        for (moderator, user, role) in [
            (ALLY, SAM, "primary"),
            (VIEWER, SAM, "viewer"),
            (STRANGER, ALEX, "primary"),
        ] {
            if role == "primary" {
                db.create_user(user, user, None, T0).expect("user");
            }
            db.assign_moderator(moderator, user, role, T0)
                .expect("assign");
        }
        let clock = Arc::new(ManualServerClock::new(T0));
        let allowed = vec![url.parse().expect("destination")];
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
        ));
        Self {
            state,
            clock,
            is_up,
            got,
        }
    }

    async fn post(&self, path: &str, session: Option<&str>, body: &Value) -> (StatusCode, Value) {
        let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let answer = build_router(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .expect("answer");
        // The route sends the alert in a task of its own. Let it start.
        tokio::task::yield_now().await;
        self.state.dispatcher.idle().await;
        let status = answer.status();
        let body = to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn token(&self) -> String {
        let body = json!({ "user_id": SAM, "expected_tier": "TIER_2_HARDENED" });
        let (status, answer) = self
            .post("/api/v1/mod/enrollment-tokens", Some(ALLY), &body)
            .await;
        assert_eq!(status, StatusCode::CREATED);
        answer["enrollment_token"]
            .as_str()
            .expect("token")
            .to_owned()
    }

    async fn enroll(&self, token: &str, name: &str, platform: &str) -> StatusCode {
        let body = json!({
            "enrollment_token": token,
            "device_name": name,
            "platform": platform,
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        });
        self.post("/api/v1/enroll", None, &body).await.0
    }

    /// Move the clock, then send what is due again.
    async fn after(&self, secs: u64) {
        self.clock.advance(secs);
        send_again(&self.state).expect("send again");
        self.state.dispatcher.idle().await;
    }

    /// What arrived since the last call, sorted by channel.
    fn got(&self) -> Vec<(String, String)> {
        let mut got = std::mem::take(&mut *self.got.lock().expect("got"));
        got.sort();
        got
    }

    fn channels(&self) -> Vec<String> {
        self.got().into_iter().map(|(channel, _)| channel).collect()
    }
}

#[tokio::test]
async fn every_moderator_of_the_user_hears_of_a_device_once_and_the_first_one_is_normal() {
    let h = Harness::new().await;
    let name = Uuid::new_v4().simple().to_string();
    let token = h.token().await;
    assert_eq!(h.got().len(), 0);
    assert_eq!(h.enroll(&token, &name, "linux").await, StatusCode::CREATED);
    let got = h.got();
    assert_eq!(got.len(), 2);
    for ((channel, text), expected) in got.iter().zip([ALLY, VIEWER]) {
        assert_eq!(channel, expected);
        assert!(text.contains("Kind: DEVICE_ENROLLED"));
        assert!(text.contains("A Linux computer was set up, with a code that mod_ally made."));
        assert!(text.contains("a normal part of setting up Vigil"));
        assert!(!text.contains("If you did not expect"));
        assert!(!text.contains(&name));
    }

    // The same second, as when somebody sets up two devices with a script.
    let token = h.token().await;
    let platform = Uuid::new_v4().simple().to_string();
    assert_eq!(
        h.enroll(&token, &name, &platform).await,
        StatusCode::CREATED
    );
    let got = h.got();
    assert_eq!(got.len(), 2);
    for (_, text) in &got {
        assert!(text.contains("A device of an unknown kind was set up"));
        assert!(text.contains("If you did not expect a new one, ask"));
        assert!(!text.contains("normal part"));
        assert!(!text.contains(&platform));
    }
    h.after(3_600).await;
    assert_eq!(h.got().len(), 0);
}

#[tokio::test]
async fn an_enrollment_that_is_refused_or_repeated_alerts_nobody() {
    let h = Harness::new().await;
    let token = h.token().await;
    assert_eq!(
        h.enroll("enr_unknown", "laptop", "linux").await,
        StatusCode::NOT_FOUND
    );
    let body = json!({ "enrollment_token": token, "device_name": "laptop", "platform": "linux",
                       "device_pk_b64": "no key" });
    let (status, _) = h.post("/api/v1/enroll", None, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(h.got().len(), 0);

    assert_eq!(
        h.enroll(&token, "laptop", "linux").await,
        StatusCode::CREATED
    );
    assert_eq!(h.channels(), [ALLY, VIEWER]);
    assert!(h.enroll(&token, "laptop", "linux").await.is_client_error());
    let late = h.token().await;
    h.clock.advance(86_401);
    assert!(h.enroll(&late, "laptop", "linux").await.is_client_error());
    h.after(3_600).await;
    assert_eq!(h.got().len(), 0);
    let devices = h.state.db.list_devices_for_user(SAM).expect("devices");
    assert_eq!(devices.len(), 1);
}

#[tokio::test]
async fn a_channel_that_was_down_hears_of_two_devices_later() {
    let h = Harness::new().await;
    *h.is_up.lock().expect("up") = false;
    for platform in ["linux", "android"] {
        let token = h.token().await;
        assert_eq!(h.enroll(&token, "new", platform).await, StatusCode::CREATED);
    }
    assert_eq!(h.got().len(), 0);
    *h.is_up.lock().expect("up") = true;
    h.after(60).await;
    assert_eq!(h.channels(), [ALLY, ALLY, VIEWER, VIEWER]);
    h.after(3_600).await;
    assert_eq!(h.got().len(), 0);
}

#[tokio::test]
async fn an_enrollment_does_not_wait_for_a_channel_that_never_answers() {
    let h = Harness::new().await;
    h.state
        .dispatcher
        .add_notifier(TelemetrySeverity::Info, Arc::new(Stuck));
    let token = h.token().await;
    let enrolling = h.enroll(&token, "laptop", "linux");
    let status = tokio::time::timeout(Duration::from_secs(5), enrolling)
        .await
        .expect("the enrollment waited for the alert");
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(h.channels(), [ALLY, VIEWER]);
}

#[tokio::test]
async fn a_server_that_stopped_before_the_alert_sends_it_afterwards() {
    let h = Harness::new().await;
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::DeviceEnrolled,
        "dev_1",
        SAM,
        T0,
        &AlertDetails::Enrolled {
            platform: "linux",
            moderator_id: ALLY.to_owned(),
            is_first: true,
        },
    );
    // All that the route does before it sends the alert.
    h.state
        .db
        .log_enrollment(&json!({}), &alert, &[ALLY.to_owned()])
        .expect("store");
    h.after(60).await;
    assert_eq!(h.channels(), [ALLY]);
    h.after(3_600).await;
    assert_eq!(h.got().len(), 0);
}
