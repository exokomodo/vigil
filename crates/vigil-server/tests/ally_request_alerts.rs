//! The alert about a request to get in touch reaches a channel that nobody has changed, once, also if the channel was
//! down or the server stopped in between.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use uuid::Uuid;
use vigil_core::{
    ALLY_REQUEST_NOTE, AllyRequest, DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity,
    sign_device_request,
};
use vigil_server::alert_retries::send_again;
use vigil_server::api::build_router;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, CheckInRecord, Database, NewDevice};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{AlertDetails, AlertDispatcher, AlertMessage, NoticeKind};
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
const CHANNEL: &str = "ally";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    key: DeviceKeypair,
    /// Whether the destination takes alerts.
    is_up: Arc<Mutex<bool>>,
    /// Whether each alert was taken, and its text.
    got: Arc<Mutex<Vec<(bool, String)>>>,
}

impl Harness {
    async fn new() -> Self {
        let is_up = Arc::new(Mutex::new(true));
        let got = Arc::new(Mutex::new(Vec::new()));
        let (up, texts) = (Arc::clone(&is_up), Arc::clone(&got));
        let router = Router::new().fallback(move |text: String| {
            let is_up = *up.lock().expect("up");
            texts.lock().expect("texts").push((is_up, text));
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
        let key = DeviceKeypair::generate();
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator("mod_ally", "ally", "Ally", &password, "key", "key", T0)
            .expect("moderator");
        db.create_user(SAM, SAM, None, T0).expect("user");
        db.assign_moderator("mod_ally", SAM, "primary", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: LAPTOP,
            user_id: SAM,
            name: LAPTOP,
            platform: "linux",
            device_pk_b64: &key.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_1_STANDARD",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
        db.create_alert_channel(&AlertChannelRecord {
            id: CHANNEL.to_owned(),
            moderator_id: "mod_ally".to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(json!({ "base_url": url, "topic": CHANNEL }).to_string()),
            // What a channel has if nobody chose a level.
            min_severity: "WARN".to_owned(),
            enabled: true,
        })
        .expect("channel");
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
            key,
            is_up,
            got,
        }
    }

    async fn check_in(&self, body: &Value) -> StatusCode {
        let ts = self.state.clock.now_unix_ts();
        let path = format!("/api/v1/user/{SAM}/check-ins");
        let body = body.to_string().into_bytes();
        let signature = sign_device_request(&self.key, "POST", &path, ts, &body);
        let request = Request::post(path)
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", ts.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let answer = build_router(Arc::clone(&self.state)).oneshot(request).await;
        self.state.dispatcher.idle().await;
        answer.expect("answer").status()
    }

    /// Move the clock, then send what is due again.
    async fn after(&self, secs: u64) {
        self.clock.advance(secs);
        send_again(&self.state).expect("send again");
        self.state.dispatcher.idle().await;
    }

    fn set_up(&self, is_up: bool) {
        *self.is_up.lock().expect("up") = is_up;
    }

    /// What arrived since the last call.
    fn got(&self) -> Vec<(bool, String)> {
        std::mem::take(&mut *self.got.lock().expect("got"))
    }

    fn taken(&self) -> Vec<bool> {
        self.got().into_iter().map(|(taken, _)| taken).collect()
    }
}

fn press() -> Value {
    let id = Uuid::new_v4().simple().to_string();
    serde_json::to_value(AllyRequest::new(id, T0)).expect("body")
}

#[tokio::test]
async fn a_channel_that_nobody_changed_gets_it_once() {
    let h = Harness::new().await;
    let asked = press();
    assert_eq!(h.check_in(&asked).await, StatusCode::CREATED);
    let got = h.got();
    assert_eq!(got.len(), 1);
    assert!(got[0].1.contains("Kind: ASKED_TO_GET_IN_TOUCH"));
    assert!(!got[0].1.contains(ALLY_REQUEST_NOTE));

    assert_eq!(h.check_in(&asked).await, StatusCode::OK);
    h.after(3_600).await;
    assert_eq!(h.check_in(&asked).await, StatusCode::OK);
    assert_eq!(h.taken().len(), 0);
}

#[tokio::test]
async fn an_ordinary_check_in_stays_below_the_level_of_that_channel() {
    let h = Harness::new().await;
    for mood in ["tempted", "struggled"] {
        let body = json!({ "mood": mood, "note": ALLY_REQUEST_NOTE });
        assert_eq!(h.check_in(&body).await, StatusCode::CREATED);
    }
    h.after(3_600).await;
    assert_eq!(h.taken().len(), 0);
}

#[tokio::test]
async fn a_channel_that_was_down_gets_it_later() {
    let h = Harness::new().await;
    h.set_up(false);
    let asked = press();
    assert_eq!(h.check_in(&asked).await, StatusCode::CREATED);
    assert_eq!(h.taken(), [false]);
    // The device repeats it. That is no other attempt.
    assert_eq!(h.check_in(&asked).await, StatusCode::OK);
    assert_eq!(h.taken().len(), 0);
    h.after(60).await;
    assert_eq!(h.taken(), [false]);
    h.set_up(true);
    h.after(120).await;
    assert_eq!(h.taken(), [true]);
    h.after(3_600).await;
    assert_eq!(h.taken().len(), 0);
}

#[tokio::test]
async fn a_server_that_stopped_before_the_alert_sends_it_afterwards() {
    let h = Harness::new().await;
    let record = CheckInRecord {
        id: "chk_1".to_owned(),
        user_id: SAM.to_owned(),
        author_role: "user".to_owned(),
        author_id: SAM.to_owned(),
        mood: "tempted".to_owned(),
        note: ALLY_REQUEST_NOTE.to_owned(),
        created_at: T0,
        asked_at: Some(T0),
    };
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::AskedToGetInTouch,
        "portal",
        SAM,
        T0,
        &AlertDetails::AskedToGetInTouch {
            check_in_id: record.id.clone(),
            asked_at: T0,
            received_at: T0,
        },
    );
    // All that the route does before it sends the alert.
    let store = || {
        let channels = [CHANNEL.to_owned()];
        let db = &h.state.db;
        db.insert_asked_check_in(&record, LAPTOP, T0, &alert, &channels)
            .expect("store")
    };
    assert_eq!(store(), None);
    assert_eq!(store(), Some(T0));
    h.after(59).await;
    assert_eq!(h.taken().len(), 0);
    h.after(1).await;
    assert_eq!(h.taken(), [true]);
    h.after(3_600).await;
    assert_eq!(h.taken().len(), 0);
}
