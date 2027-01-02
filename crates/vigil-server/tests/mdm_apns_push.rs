//! Waking a managed Apple device with a push from Apple's push service when an MDM command waits for it.
//!
//! Most tests push through a stand-in sender and move a `ManualServerClock`, so nothing sleeps and nothing leaves the
//! machine. One pushes with the real client, over HTTP/2, to a stand-in for Apple's service on loopback.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;
#[path = "support/push_certificate.rs"]
mod push_certificate;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode, Version, header};
use axum::routing::post;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity, xml_unescape};
use vigil_server::apns::{
    ApplePush, EXPIRY_WARNING_SECS, MDM_PUSH_TOKEN_REJECTED, MDM_PUSH_UNANSWERED, PushCertificate,
    PushCertificateError, PushOutcome, PushSender, TokenRejection, UNANSWERED_AFTER_PUSHES,
    read_push_certificate, sweep, wait_after,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, AlertKind, MemoryNotifier, NoticeKind};
use vigil_server::operators::create_operator;
use vigil_server::{AppState, build_app, generate_master_key};

use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use push_certificate::push_certificate;

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM_PHONE: &str = "dev_sam_phone";
const SAM_UDID: &str = "00008130-0011223344556677";
const TOPIC: &str = "com.apple.mgmt.External.2f1c0f7e-5c1d-4bb8-9d6a-0d6f3b1c2a10";
/// What the device sends in `TokenUpdate`: base64 of `token`.
const TOKEN_B64: &str = "dG9rZW4=";
const PUSH_MAGIC: &str = "push-magic-of-sam";
const PUBLIC_URL: &str = "https://vigil.example.test";

/// A push that the stand-in sender was asked to make.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pushed {
    token: Vec<u8>,
    push_magic: String,
}

/// Answers with the outcomes it is given, then accepts.
#[derive(Default)]
struct FakeSender {
    outcomes: Mutex<VecDeque<PushOutcome>>,
    pushed: Mutex<Vec<Pushed>>,
}

impl FakeSender {
    fn answer(&self, outcomes: &[PushOutcome]) {
        self.outcomes.lock().expect("lock").extend(outcomes);
    }

    fn pushed(&self) -> Vec<Pushed> {
        self.pushed.lock().expect("lock").clone()
    }
}

#[async_trait]
impl PushSender for FakeSender {
    async fn push(&self, token: &[u8], push_magic: &str) -> PushOutcome {
        self.pushed.lock().expect("lock").push(Pushed {
            token: token.to_vec(),
            push_magic: push_magic.to_owned(),
        });
        self.outcomes
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(PushOutcome::Accepted)
    }
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    sender: Arc<FakeSender>,
    app: Router,
    signer: MdmSigner,
    _dir: tempfile::TempDir,
}

fn seed(db: &Database) {
    let password = Uuid::new_v4().simple().to_string();
    db.create_moderator("mod_ally", "ally", "ally", &password, "pk", "key", T0)
        .expect("moderator");
    db.create_moderator_session("mod_ally", "mod_ally", T0, T0 + 400 * DAY)
        .expect("session");
    db.create_user("usr_sam", "usr_sam", None, T0)
        .expect("user");
    db.assign_moderator("mod_ally", "usr_sam", "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: SAM_PHONE,
        user_id: "usr_sam",
        name: "phone",
        platform: "ios",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
}

/// A server that pushes with what `push` makes of the stand-in sender, or has no push certificate without it.
fn serve(push: impl FnOnce(Arc<FakeSender>) -> Option<ApplePush>) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    seed(&db);
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let clock = Arc::new(ManualServerClock::new(T0));
    let sender = Arc::new(FakeSender::default());
    let mut state =
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher);
    if let Some(push) = push(Arc::clone(&sender)) {
        state = state.with_apple_push(push);
    }
    let state = Arc::new(state);
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        sender,
        signer: MdmSigner::new(),
        _dir: dir,
    }
}

/// A certificate that ends a year after the start.
fn fake_push(sender: Arc<FakeSender>) -> ApplePush {
    ApplePush::new(
        sender,
        PushCertificate {
            topic: TOPIC.to_owned(),
            not_after: T0 + 365 * DAY,
        },
    )
}

fn harness() -> Harness {
    serve(|sender| Some(fake_push(sender)))
}

struct Profile {
    checkin_url: String,
    connect_url: String,
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, body.to_vec())
    }

    async fn enroll(&self) -> Profile {
        let request = Request::builder()
            .uri(format!(
                "/api/v1/mdm/enroll-profile/{SAM_PHONE}?server_url={PUBLIC_URL}&topic={TOPIC}"
            ))
            .header(header::AUTHORIZATION, "Bearer mod_ally")
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        let xml = String::from_utf8(body).expect("utf8");
        let url = |key: &str| {
            let (_, rest) = xml
                .split_once(&format!("<key>{key}</key>\n\t\t\t<string>"))
                .expect("URL key");
            let (value, _) = rest.split_once("</string>").expect("URL value");
            xml_unescape(value).replace(PUBLIC_URL, "")
        };
        let profile = Profile {
            checkin_url: url("CheckInURL"),
            connect_url: url("ServerURL"),
        };
        for message_type in ["Authenticate", "TokenUpdate"] {
            assert_eq!(self.checkin(&profile, message_type).await, StatusCode::OK);
        }
        profile
    }

    async fn put(&self, url: &str, fields: &[(&str, &str)]) -> StatusCode {
        let mut body = "<plist version=\"1.0\"><dict>".to_owned();
        for (key, value) in fields {
            let _ = write!(body, "<key>{key}</key><string>{value}</string>");
        }
        body.push_str("</dict></plist>");
        let request = Request::builder()
            .method("PUT")
            .uri(url)
            .header(MDM_SIGNATURE, self.signer.sign(body.as_bytes()))
            .body(Body::from(body))
            .expect("request");
        self.send(request).await.0
    }

    async fn checkin(&self, profile: &Profile, message_type: &str) -> StatusCode {
        self.put(
            &profile.checkin_url,
            &[
                ("MessageType", message_type),
                ("Topic", TOPIC),
                ("UDID", SAM_UDID),
                ("PushMagic", PUSH_MAGIC),
                ("Token", TOKEN_B64),
            ],
        )
        .await
    }

    async fn connect(&self, profile: &Profile) -> StatusCode {
        self.put(
            &profile.connect_url,
            &[("Status", "Idle"), ("UDID", SAM_UDID)],
        )
        .await
    }

    /// Queue a command as a moderator would.
    async fn queue_command(&self) {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/mod/mdm/devices/{SAM_UDID}/commands"))
            .header(header::AUTHORIZATION, "Bearer mod_ally")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "request_type": "DeviceLock" }).to_string(),
            ))
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    async fn sweep_at(&self, at: u64) -> usize {
        self.clock.set(at);
        sweep(&self.state).await.expect("sweep")
    }

    fn push_state(&self) -> Option<vigil_server::db::MdmPushState> {
        self.state.db.mdm_push_state(SAM_UDID).expect("push state")
    }

    fn alerts_of(&self, kind: NoticeKind) -> Vec<vigil_server::notify::AlertMessage> {
        self.notifier
            .snapshot()
            .into_iter()
            .filter(|alert| alert.kind == AlertKind::Notice(kind))
            .collect()
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| {
                assert_eq!(entry.target_id.as_deref(), Some(SAM_PHONE));
                serde_json::from_str(&entry.details_json).expect("details")
            })
            .collect()
    }

    /// What `/api/v1/operator/status` answers an operator, as text and as JSON.
    async fn operator_status(&self) -> (String, Value) {
        let dir = tempfile::tempdir().expect("tempdir");
        let name = Uuid::new_v4().simple().to_string();
        let id = create_operator(&self.state.db, &name, &dir.path().join("password"), T0)
            .expect("operator");
        let session = Uuid::new_v4().simple().to_string();
        self.state
            .db
            .in_transaction(|tx| tx.insert_operator_session(&session, &id, T0, T0 + 400 * DAY))
            .expect("operator session");
        let request = Request::builder()
            .uri("/api/v1/operator/status")
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8(body).expect("utf8");
        let json = serde_json::from_str(&text).expect("json");
        (text, json)
    }
}

fn sam_push() -> Pushed {
    Pushed {
        token: b"token".to_vec(),
        push_magic: PUSH_MAGIC.to_owned(),
    }
}

#[tokio::test]
async fn a_server_without_a_certificate_starts_and_tells_the_operator() {
    let h = serve(|_| None);
    let (_, status) = h.operator_status().await;
    assert_eq!(
        status["apple_push"],
        json!({
            "configured": false,
            "certificate": "not_configured",
            "certificate_expires_at": null,
            "topic": null,
            "pushes_accepted": 0,
            "pushes_failed": 0,
            "pushes_rejected": 0,
        })
    );

    // Commands are still queued, and the wish to wake the device is kept for when a certificate is named.
    let profile = h.enroll().await;
    h.queue_command().await;
    assert_eq!(h.sweep_at(T0 + DAY).await, 0);
    let state = h.push_state().expect("waiting");
    assert_eq!((state.attempts, state.waiting_since), (0, T0));
    assert_eq!(h.notifier.snapshot(), []);

    assert_eq!(h.connect(&profile).await, StatusCode::OK);
    assert_eq!(h.push_state(), None);
}

#[tokio::test]
async fn queuing_a_command_pushes_the_token_and_push_magic_at_once() {
    let h = harness();
    let profile = h.enroll().await;
    assert_eq!(h.sender.pushed(), [], "nothing waits yet");

    h.queue_command().await;
    assert_eq!(h.sender.pushed(), [sam_push()]);
    let state = h.push_state().expect("waiting");
    assert_eq!(state.pushes_sent, 1);
    assert_eq!(state.last_outcome.as_deref(), Some("accepted"));
    assert_eq!(state.next_attempt_at, Some(T0 + wait_after(1)));

    // A second command while the device is waited for pushes again, and keeps the time since when it waits.
    h.clock.set(T0 + 10);
    h.queue_command().await;
    assert_eq!(h.sender.pushed().len(), 2);
    assert_eq!(h.push_state().expect("waiting").waiting_since, T0);

    // The device connects and fetches its commands, so nothing is pushed any more.
    assert_eq!(h.connect(&profile).await, StatusCode::OK);
    assert_eq!(h.push_state(), None);
    assert_eq!(h.sweep_at(T0 + DAY).await, 0);
    assert_eq!(h.sender.pushed().len(), 2);
}

#[tokio::test]
async fn a_failed_push_is_recorded_and_tried_again_with_a_growing_wait() {
    let h = harness();
    h.enroll().await;
    let failed = PushOutcome::Failed { status: Some(503) };
    h.sender
        .answer(&[failed, failed, failed, PushOutcome::Failed { status: None }]);

    h.queue_command().await;
    let state = h.push_state().expect("waiting");
    assert_eq!((state.attempts, state.pushes_sent), (1, 0));
    assert_eq!(state.last_outcome.as_deref(), Some("failed"));
    assert_eq!(state.last_status, Some(503));

    let mut at = T0;
    for attempts in 1..=4_u32 {
        let wait = wait_after(attempts);
        assert_eq!(
            h.push_state().expect("waiting").next_attempt_at,
            Some(at + wait)
        );
        assert_eq!(h.sweep_at(at + wait - 1).await, 0, "not yet due");
        at += wait;
        assert_eq!(h.sweep_at(at).await, 1, "due after {wait} seconds");
        assert_eq!(h.push_state().expect("waiting").attempts, attempts + 1);
    }
    assert_eq!(
        (1..=4).map(wait_after).collect::<Vec<_>>(),
        [60, 120, 240, 480],
        "the wait grows"
    );
    let state = h.push_state().expect("waiting");
    assert_eq!((state.attempts, state.pushes_sent), (5, 1));
    assert_eq!(state.last_outcome.as_deref(), Some("accepted"));
    assert_eq!(h.sender.pushed(), vec![sam_push(); 5]);

    let (_, status) = h.operator_status().await;
    assert_eq!(status["apple_push"]["pushes_failed"], 4);
    assert_eq!(status["apple_push"]["pushes_accepted"], 1);
    assert_eq!(
        h.notifier.snapshot(),
        [],
        "failures are the server's, not the device's"
    );
}

#[tokio::test]
async fn a_device_that_does_not_answer_pushes_is_reported_once() {
    let h = harness();
    let profile = h.enroll().await;
    h.queue_command().await;

    let mut at;
    while h.push_state().expect("waiting").pushes_sent < UNANSWERED_AFTER_PUSHES {
        assert_eq!(h.alerts_of(NoticeKind::MdmPushUnanswered), []);
        at = h
            .push_state()
            .expect("waiting")
            .next_attempt_at
            .expect("due");
        h.sweep_at(at).await;
    }
    assert_eq!(h.alerts_of(NoticeKind::MdmPushUnanswered), []);

    // The device had the whole wait after its last push to connect.
    at = h
        .push_state()
        .expect("waiting")
        .next_attempt_at
        .expect("due");
    h.sweep_at(at).await;
    let alerts = h.alerts_of(NoticeKind::MdmPushUnanswered);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, TelemetrySeverity::Warn);
    assert_eq!(alerts[0].device_id, SAM_PHONE);
    assert_eq!(alerts[0].user_id, "usr_sam");
    assert!(!alerts[0].body.contains(PUSH_MAGIC) && !alerts[0].body.contains(TOKEN_B64));
    let audited = h.audited(MDM_PUSH_UNANSWERED);
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["pushes_sent"], UNANSWERED_AFTER_PUSHES);
    assert_eq!(audited[0]["waiting_since"], T0);
    assert_eq!(h.push_state().expect("waiting").reported_at, Some(at));

    // The server keeps trying, and does not report the same silence again.
    for _ in 0..5 {
        at = h
            .push_state()
            .expect("waiting")
            .next_attempt_at
            .expect("due");
        h.sweep_at(at).await;
    }
    assert_eq!(h.alerts_of(NoticeKind::MdmPushUnanswered).len(), 1);
    assert_eq!(h.audited(MDM_PUSH_UNANSWERED).len(), 1);

    // Once it connects, a new silence is a new finding.
    assert_eq!(h.connect(&profile).await, StatusCode::OK);
    assert_eq!(h.push_state(), None);
}

#[tokio::test]
async fn a_token_that_apple_rejects_is_reported_and_not_pushed_again() {
    let h = harness();
    let profile = h.enroll().await;
    h.sender.answer(&[PushOutcome::Rejected {
        status: 410,
        reason: TokenRejection::Unregistered,
    }]);

    h.queue_command().await;
    let alerts = h.alerts_of(NoticeKind::MdmPushTokenRejected);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, TelemetrySeverity::HighTamper);
    assert_eq!(alerts[0].device_id, SAM_PHONE);
    assert_eq!(alerts[0].metadata["reason"], "unregistered");
    assert_eq!(alerts[0].metadata["apns_status"], 410);
    let audited = h.audited(MDM_PUSH_TOKEN_REJECTED);
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["reason"], "unregistered");
    let state = h.push_state().expect("kept");
    assert_eq!(state.last_outcome.as_deref(), Some("rejected"));
    assert_eq!(state.next_attempt_at, None);

    // Neither the sweep nor another command pushes to a token that Apple will not deliver to.
    assert_eq!(h.sweep_at(T0 + DAY).await, 0);
    h.queue_command().await;
    assert_eq!(h.sender.pushed().len(), 1);
    assert_eq!(h.alerts_of(NoticeKind::MdmPushTokenRejected).len(), 1);

    // A new token starts again.
    assert_eq!(h.checkin(&profile, "TokenUpdate").await, StatusCode::OK);
    assert_eq!(h.sweep_at(T0 + DAY + 1).await, 1);
    assert_eq!(h.sender.pushed().len(), 2);
    let state = h.push_state().expect("waiting");
    assert_eq!(state.last_outcome.as_deref(), Some("accepted"));

    let (_, status) = h.operator_status().await;
    assert_eq!(status["apple_push"]["pushes_rejected"], 1);
}

#[tokio::test]
async fn a_token_that_is_not_base64_is_reported_without_a_push() {
    let h = harness();
    let profile = h.enroll().await;
    let status = h
        .put(
            &profile.checkin_url,
            &[
                ("MessageType", "TokenUpdate"),
                ("Topic", TOPIC),
                ("UDID", SAM_UDID),
                ("PushMagic", PUSH_MAGIC),
                ("Token", "not base64!"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    h.queue_command().await;
    assert_eq!(h.sender.pushed(), []);
    let audited = h.audited(MDM_PUSH_TOKEN_REJECTED);
    assert_eq!(audited[0]["reason"], "bad_device_token");
}

#[tokio::test]
async fn a_checked_out_device_is_not_pushed_to() {
    let h = harness();
    let profile = h.enroll().await;
    h.sender
        .answer(&[PushOutcome::Failed { status: Some(500) }]);
    h.queue_command().await;
    assert_eq!(h.checkin(&profile, "CheckOut").await, StatusCode::OK);
    assert_eq!(h.push_state(), None);
    assert_eq!(h.sweep_at(T0 + DAY).await, 0);
    assert_eq!(h.sender.pushed().len(), 1);
}

#[tokio::test]
async fn the_operator_sees_when_the_certificate_ends_and_nothing_about_devices() {
    let h = harness();
    h.enroll().await;
    h.queue_command().await;

    let (text, status) = h.operator_status().await;
    let push = &status["apple_push"];
    assert_eq!(push["configured"], true);
    assert_eq!(push["certificate"], "valid");
    assert_eq!(push["certificate_expires_at"], T0 + 365 * DAY);
    assert_eq!(push["topic"], TOPIC);
    for private in [
        SAM_PHONE,
        SAM_UDID,
        "usr_sam",
        "mod_ally",
        PUSH_MAGIC,
        TOKEN_B64,
        "746f6b656e",
    ] {
        assert!(!text.contains(private), "{private} in {text}");
    }

    h.clock.set(T0 + 365 * DAY - EXPIRY_WARNING_SECS);
    assert_eq!(
        h.operator_status().await.1["apple_push"]["certificate"],
        "expires_soon"
    );
    h.clock.set(T0 + 365 * DAY);
    assert_eq!(
        h.operator_status().await.1["apple_push"]["certificate"],
        "expired"
    );
}

#[test]
fn the_topic_and_the_end_are_read_from_the_certificate() {
    let files = push_certificate(Some(TOPIC), "20280101000000Z");
    let certificate = read_push_certificate(files.certificate_pem.as_bytes()).expect("read");
    assert_eq!(certificate.topic, TOPIC);
    assert_eq!(certificate.not_after, 1_830_297_600);

    let without_topic = push_certificate(None, "20280101000000Z");
    assert!(matches!(
        read_push_certificate(without_topic.certificate_pem.as_bytes()),
        Err(PushCertificateError::NoTopic)
    ));
    assert!(matches!(
        read_push_certificate(files.key_pem.as_bytes()),
        Err(PushCertificateError::NoCertificate)
    ));
}

#[test]
fn certificate_files_that_cannot_be_used_are_refused_without_quoting_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let files = push_certificate(Some(TOPIC), "20280101000000Z");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &files.certificate_pem).expect("write");
    std::fs::write(
        &key,
        "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n",
    )
    .expect("write");
    let endpoint = "https://api.push.apple.com";

    let missing = ApplePush::from_files(&dir.path().join("missing.pem"), &key, endpoint);
    assert!(matches!(missing, Err(PushCertificateError::Read { .. })));
    let Err(bad_key) = ApplePush::from_files(&cert, &key, endpoint) else {
        panic!("a key that is not one was accepted");
    };
    assert!(matches!(bad_key, PushCertificateError::Identity));
    assert!(!bad_key.to_string().contains("bm90IGEga2V5"));
    let Err(swapped) = ApplePush::from_files(&key, &cert, endpoint) else {
        panic!("a key was taken for the certificate");
    };
    assert!(matches!(swapped, PushCertificateError::NoCertificate));
}

/// What the stand-in for Apple's push service received.
#[derive(Debug, Clone)]
struct Received {
    version: Version,
    path: String,
    topic: Option<String>,
    push_type: Option<String>,
    /// The bytes as they came, compared whole and never parsed.
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct FakeApple {
    received: Arc<Mutex<Vec<Received>>>,
}

async fn fake_apple_push(
    State(apple): State<FakeApple>,
    Path(token): Path<String>,
    request_version: Version,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
    };
    let mut received = apple.received.lock().expect("lock");
    received.push(Received {
        version: request_version,
        path: format!("/3/device/{token}"),
        topic: header("apns-topic"),
        push_type: header("apns-push-type"),
        body: body.to_vec(),
    });
    // The first push is taken, the next says that the token is gone.
    if received.len() == 1 {
        (StatusCode::OK, String::new())
    } else {
        (
            StatusCode::GONE,
            json!({ "reason": "Unregistered", "timestamp": 1 }).to_string(),
        )
    }
}

async fn serve_fake_apple() -> (SocketAddr, FakeApple) {
    let apple = FakeApple::default();
    let app = Router::new()
        .route("/3/device/{token}", post(fake_apple_push))
        .with_state(apple.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    (address, apple)
}

#[tokio::test]
async fn the_real_client_pushes_over_http2_with_the_certificate_from_files() {
    let (address, apple) = serve_fake_apple().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let files = push_certificate(Some(TOPIC), "20280101000000Z");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &files.certificate_pem).expect("write");
    std::fs::write(&key, &files.key_pem).expect("write");

    let push = ApplePush::from_files(&cert, &key, &format!("http://{address}/")).expect("push");
    assert_eq!(push.certificate().topic, TOPIC);
    assert_eq!(push.certificate().not_after, 1_830_297_600);

    let h = serve(|_| Some(push));
    h.enroll().await;

    h.queue_command().await;
    let received = apple.received.lock().expect("lock").clone();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].version, Version::HTTP_2);
    assert_eq!(received[0].path, "/3/device/746f6b656e");
    assert_eq!(received[0].topic.as_deref(), Some(TOPIC));
    assert_eq!(received[0].push_type.as_deref(), Some("mdm"));
    assert_eq!(
        String::from_utf8_lossy(&received[0].body),
        format!(r#"{{"mdm":"{PUSH_MAGIC}"}}"#)
    );
    let state = h.push_state().expect("waiting");
    assert_eq!((state.pushes_sent, state.last_status), (1, Some(200)));
}

#[tokio::test]
async fn the_real_client_reads_a_rejection_from_apple() {
    let (address, apple) = serve_fake_apple().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let files = push_certificate(Some(TOPIC), "20280101000000Z");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &files.certificate_pem).expect("write");
    std::fs::write(&key, &files.key_pem).expect("write");
    let push = ApplePush::from_files(&cert, &key, &format!("http://{address}")).expect("push");
    let client = push.sender();

    assert_eq!(
        client.push(b"token", PUSH_MAGIC).await,
        PushOutcome::Accepted
    );
    assert_eq!(
        client.push(b"token", PUSH_MAGIC).await,
        PushOutcome::Rejected {
            status: 410,
            reason: TokenRejection::Unregistered
        }
    );
    assert_eq!(apple.received.lock().expect("lock").len(), 2);
}
