//! A person leaves alone: the server takes the notices of the device, tells every ally, signs receipts, compares the
//! heartbeats and accepts a finished exit only if its own record supports it.

#[path = "support/channel_destination.rs"]
mod channel_destination;

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use channel_destination::Destination;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ExitNotice, ExitReceipt, ExitReport, ExitStep, HealthFlags, HeartbeatPayload,
    ModeratorKeypair, OfflineSecret, ProtectionTier, ServerKeypair, SignedExitMessage,
    StarterProfileKind, TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity,
    build_starter_policy, sign_device_request, sign_exit_notice, sign_heartbeat,
    verify_exit_receipt,
};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{
    AlertChannelRecord, AllyInvitation, Database, DbError, Inviter, ModeratorViews, NewDevice,
    PolicyRecord, QuorumRequestRecord, TamperEventRecord,
};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::AlertDispatcher;
use vigil_server::solo_exit::tell_what_is_due;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_552_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const WAIT: u64 = 14 * DAY;
const SAM: &str = "usr_sam";
const KIM: &str = "usr_kim";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const LAPTOP: &str = "dev_laptop";
const TABLET: &str = "dev_tablet";
/// Names that a person gave, which no alert may have.
const WRITTEN: [&str; 3] = ["Samantha", "Rainbow", "Unicorn"];

const EXITS_OF_SAM: &str = "/api/v1/mod/users/usr_sam/solo-exits";

const STARTED: &str = "A person has started to leave Vigil";
const STILL_RUNNING: &str = "Three days ago a person started to leave Vigil";
const HALF_TIME: &str = "Half of the wait is over";
const LAST_DAY: &str = "Protection on this device can end from";
const NOT_REPORTED: &str = "the device has not reported it";
const CANCELLED: &str = "The person cancelled leaving";
const LAPSED: &str = "did not confirm in time";
const FINISHED: &str = "left alone after a wait of 14 days";
const WITHOUT_SERVER: &str = "left without the server";
const REFUSED: &str = "does not support that";
const NO_NOTICE: &str = "this server has no notice of it";
const NO_RECEIPT: &str = "did not get the receipt";
const NO_REPORT: &str = "the device no longer says so";
const OTHER_STEP: &str = "do not agree about how far";
const NOT_FOLLOWING: &str = "does not follow from those before it";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    to: Destination,
    laptop: DeviceKeypair,
    tablet: DeviceKeypair,
    seq: Cell<u64>,
    /// Version and digest of the policy that the laptop says it has.
    policy: RefCell<(u64, String)>,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sam has an ally whose channel takes serious alerts only, and a viewer. Kim has neither.
async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let to = Destination::default();
    let url = to.start().await;
    for (id, min_severity) in [
        (ALLY, "CRITICAL_DEADMAN"),
        (VIEWER, "WARN"),
        (STRANGER, "INFO"),
    ] {
        let public = ModeratorKeypair::generate().public_key().clone();
        let (key, key_id) = (public.to_base64url(), public.key_id());
        db.create_moderator(id, id, id, &random(), &key, key_id, T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 1_000 * DAY)
            .expect("session");
        db.create_alert_channel(&AlertChannelRecord {
            id: id.to_owned(),
            moderator_id: id.to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(json!({ "base_url": url, "topic": id }).to_string()),
            min_severity: min_severity.to_owned(),
            enabled: true,
        })
        .expect("channel");
    }
    db.create_user(SAM, WRITTEN[0], None, T0).expect("user");
    db.create_user(KIM, WRITTEN[2], None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("assign");
    let (laptop, tablet) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    for (id, user_id, key) in [(LAPTOP, SAM, &laptop), (TABLET, KIM, &tablet)] {
        db.create_device(&NewDevice {
            id,
            user_id,
            name: WRITTEN[1],
            platform: "linux",
            device_pk_b64: &key.public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_1_STANDARD",
            heartbeat_grace_sec: HOUR,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let allowed = vec![url.parse().expect("destination")];
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        to,
        laptop,
        tablet,
        seq: Cell::new(0),
        policy: RefCell::new((0, String::new())),
    }
}

/// What a device remembers of an exit.
#[derive(Clone)]
struct Exit {
    id: String,
    device: &'static str,
    wait_secs: u64,
    last: Option<(ExitStep, String)>,
}

impl Exit {
    fn new(device: &'static str) -> Self {
        Self {
            id: format!("exit_{}", random()),
            device,
            wait_secs: WAIT,
            last: None,
        }
    }

    /// The next notice, which the device remembers whatever the server says.
    fn next(&mut self, step: ExitStep, now: u64) -> ExitNotice {
        let notice = ExitNotice {
            exit_id: self.id.clone(),
            device_id: self.device.to_owned(),
            step,
            wait_secs: self.wait_secs,
            device_unix_ts: now,
            previous_sha256: self.last.take().map(|(_, sha256)| sha256),
        };
        self.last = Some((step, notice.sha256().expect("digest")));
        notice
    }

    fn report(&self, receipt_missing: bool) -> ExitReport {
        ExitReport {
            exit_id: self.id.clone(),
            last_step: self.last.as_ref().expect("a notice").0,
            receipt_missing,
        }
    }
}

/// Status, and the body of the answer.
type Answer = (StatusCode, Value);

fn refusal(answer: &Answer) -> &str {
    assert_eq!(answer.0, StatusCode::CONFLICT);
    let text = answer.1["error"].as_str().expect("error");
    text.rsplit(": ").next().expect("reason")
}

impl Harness {
    fn now(&self) -> u64 {
        self.clock.now_unix_ts()
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        self.state.dispatcher.idle().await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn request(
        &self,
        device: &str,
        key: &DeviceKeypair,
        path: &str,
        body: Vec<u8>,
    ) -> Request<Body> {
        let now = self.now();
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", now.to_string())
            .header(
                "X-Device-Signature",
                sign_device_request(key, "POST", path, now, &body),
            )
            .body(Body::from(body))
            .expect("request")
    }

    async fn post_raw(&self, body: Vec<u8>) -> Answer {
        self.send(self.request(LAPTOP, &self.laptop, "/api/v1/solo-exit", body))
            .await
    }

    async fn post(&self, message: &SignedExitMessage) -> Answer {
        self.post_raw(serde_json::to_vec(message).expect("body"))
            .await
    }

    async fn post_notice(&self, notice: &ExitNotice) -> Answer {
        self.post(&sign_exit_notice(notice, &self.laptop).expect("sign"))
            .await
    }

    async fn step(&self, exit: &mut Exit, step: ExitStep) -> Answer {
        self.post_notice(&exit.next(step, self.now())).await
    }

    /// The receipt in an answer, checked as the device checks it.
    fn receipt(&self, notice: &ExitNotice, answer: &Answer) -> ExitReceipt {
        assert_eq!(answer.0, StatusCode::OK);
        let message = SignedExitMessage {
            payload_jcs: text(&answer.1["receipt"]["payload_jcs"]),
            signature_ed25519: text(&answer.1["receipt"]["signature_ed25519"]),
        };
        verify_exit_receipt(&message, notice, self.state.server_keypair.public_key())
            .expect("receipt")
    }

    async fn accepted(&self, exit: &mut Exit, step: ExitStep) -> ExitReceipt {
        let notice = exit.next(step, self.now());
        let answer = self.post_notice(&notice).await;
        self.receipt(&notice, &answer)
    }

    /// Publish a policy with these solo-exit fields, as an earlier version may have stored it, and return the digest.
    fn publish_solo(
        &self,
        version: u64,
        exit_wait_days: &Value,
        solo_exit_enabled: Option<bool>,
        solo_exit_without_server: Option<bool>,
    ) -> String {
        let kind = StarterProfileKind::Standard;
        let bundle = build_starter_policy(kind, format!("pol_{version}"), SAM, None, T0, 30);
        let mut payload = serde_json::to_value(bundle).expect("policy");
        payload["policy_version"] = json!(version);
        payload["exit_wait_days"] = exit_wait_days.clone();
        if let Some(enabled) = solo_exit_enabled {
            payload["solo_exit_enabled"] = json!(enabled);
        }
        if let Some(without_server) = solo_exit_without_server {
            payload["solo_exit_without_server"] = json!(without_server);
        }
        let sha256 = random() + &random();
        let policy = PolicyRecord {
            id: format!("pol_{version}"),
            user_id: SAM.to_owned(),
            device_id: None,
            version,
            payload_jcs: payload.to_string(),
            payload_sha256: sha256.clone(),
            moderator_key_id: "key".to_owned(),
            signature_b64: String::new(),
            created_at: self.now(),
        };
        self.state.db.insert_policy(&policy).expect("publish");
        sha256
    }

    /// Publish a policy with this value for the wait, as an earlier version may have stored it, and return the digest.
    fn publish(&self, version: u64, exit_wait_days: &Value) -> String {
        self.publish_solo(version, exit_wait_days, None, None)
    }

    async fn allow_without_server(&self) {
        let digest = self.publish_solo(1, &Value::Null, None, Some(true));
        self.use_policy(1, &digest).await;
    }

    /// The laptop has this policy from now on, and says so in a heartbeat.
    async fn use_policy(&self, version: u64, sha256: &str) {
        *self.policy.borrow_mut() = (version, sha256.to_owned());
        assert_eq!(self.beat(None, Vec::new()).await.0, StatusCode::OK);
    }

    /// Declare an exit with a wait of `days`, and return the answer and what the allies heard.
    async fn declare(&self, days: u64) -> (Exit, Answer, Vec<String>) {
        let mut exit = Exit::new(LAPTOP);
        exit.wait_secs = days * DAY;
        let answer = self.step(&mut exit, ExitStep::Declared).await;
        (exit, answer, self.heard())
    }

    /// Start an exit, and forget what the allies heard about it.
    async fn started(&self) -> Exit {
        let mut exit = Exit::new(LAPTOP);
        self.accepted(&mut exit, ExitStep::Declared).await;
        self.to.texts();
        exit
    }

    async fn beat(&self, report: Option<ExitReport>, events: Vec<TelemetryEvent>) -> Answer {
        self.seq.set(self.seq.get() + 1);
        let payload = HeartbeatPayload {
            device_id: LAPTOP.to_owned(),
            seq: self.seq.get(),
            device_unix_ts: self.now(),
            monotonic_uptime_sec: self.now() - T0,
            active_policy_version: self.policy.borrow().0,
            active_policy_sha256: self.policy.borrow().1.clone(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.3.0".to_owned(),
            protection_tier: ProtectionTier::Tier1Standard,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events,
            usage: None,
            one_use_grants: None,
            solo_exit: report,
        };
        let envelope = sign_heartbeat(payload, &self.laptop).expect("sign");
        let body = serde_json::to_vec(&envelope).expect("body");
        self.send(self.request(LAPTOP, &self.laptop, "/api/v1/heartbeat", body))
            .await
    }

    /// A heartbeat that the server takes, and what the ally heard of it.
    async fn beat_heard(&self, report: Option<ExitReport>) -> Vec<String> {
        let (status, answer) = self.beat(report, Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["reads_solo_exits"], true);
        self.heard()
    }

    /// The report with which a device says that it was released.
    async fn claim_release(&self, exit: &Exit) -> Answer {
        let event = TelemetryEvent {
            event_id: format!("evt_{}", random()),
            ts: self.now(),
            severity: TelemetrySeverity::Info,
            kind: TamperEventKind::CleanUnenroll,
            metadata: json!({ "mechanism": "solo_exit", "exit_id": exit.id, "note": WRITTEN[0] }),
        };
        self.beat(Some(exit.report(false)), vec![event]).await
    }

    /// What the ally heard since the last call. The viewer heard the same, a stranger nothing, and nobody a name.
    fn heard(&self) -> Vec<String> {
        let texts = self.to.texts();
        let of = |who: &str| {
            let own = texts.iter().filter(|(channel, _)| channel == who);
            own.map(|(_, text)| text.clone()).collect::<Vec<_>>()
        };
        let ally = of(ALLY);
        assert!(ally == of(VIEWER), "two allies heard different things");
        assert_eq!(of(STRANGER).len(), 0);
        for name in WRITTEN {
            assert!(
                !ally.iter().any(|text| text.contains(name)),
                "an alert has a name that somebody wrote"
            );
        }
        ally
    }

    /// What the allies hear about the next thing that is due after `secs`.
    async fn due_after(&self, secs: u64) -> Vec<String> {
        self.clock.advance(secs);
        tell_what_is_due(&self.state).await.expect("sweep");
        self.state.dispatcher.idle().await;
        self.heard()
    }

    async fn see(&self, session: Option<&str>, device: &str, exit_id: &str) -> StatusCode {
        let path = format!("/api/v1/mod/devices/{device}/solo-exit/seen");
        self.moderator_post(session, &path, &json!({ "exit_id": exit_id }))
            .await
    }

    /// `moderator` accepts an invitation that Sam made.
    fn bring_in_by_the_person(&self, moderator: &str) {
        let (now, session, secret) = (self.now(), random(), random());
        let db = &self.state.db;
        db.create_user_session(&session, SAM, now, now + DAY)
            .expect("session");
        let invitation = AllyInvitation {
            id: "inv_1".to_owned(),
            user_id: SAM.to_owned(),
            invited_by: Inviter::Person,
            invited_name: "Pat".to_owned(),
            role: "viewer".to_owned(),
            created_at: now,
            expires_at: now + DAY,
        };
        db.in_transaction(|tx| {
            tx.insert_invitation_of_person(&invitation, &secret, &session)?;
            let used = tx.use_moderator_invitation(&secret, now)?.expect("open");
            tx.give_invited_role(moderator, &used.role.expect("role"), now)
        })
        .expect("accepted");
    }

    async fn moderator_post(&self, session: Option<&str>, path: &str, body: &Value) -> StatusCode {
        let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        self.send(request).await.0
    }

    async fn get(&self, session: Option<&str>, path: &str) -> Answer {
        let mut request = Request::get(path);
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    /// What an ally sees of the exits of the laptop, or null if there is nothing to show.
    async fn seen_by_an_ally(&self) -> Value {
        let (status, body) = self.get(Some(ALLY), EXITS_OF_SAM).await;
        assert_eq!(status, StatusCode::OK);
        for name in WRITTEN {
            assert!(
                !body.to_string().contains(name),
                "the answer has a name that somebody wrote"
            );
        }
        let devices = body["devices"].as_array().expect("devices");
        assert!(devices.len() <= 1);
        devices.first().cloned().unwrap_or_default()
    }

    /// The state of the latest exit, as an ally sees it.
    async fn state_for_an_ally(&self) -> String {
        text(&self.seen_by_an_ally().await["exits"][0]["state"])
    }

    /// How the heartbeats and the notices compare, and the word for the difference.
    async fn comparison(&self) -> (String, Value) {
        let comparison = self.seen_by_an_ally().await["comparison"].clone();
        (
            text(&comparison["result"]),
            comparison["difference"].clone(),
        )
    }

    /// An exit that the server accepted as finished after the wait. The device still counts as enrolled.
    async fn finished(&self) -> Exit {
        let mut exit = self.started().await;
        self.clock.advance(13 * DAY);
        self.accepted(&mut exit, ExitStep::LastDay).await;
        self.clock.advance(DAY);
        self.accepted(&mut exit, ExitStep::Finished).await;
        exit
    }

    /// The category and severity of what the triage list says about the laptop.
    async fn triage(&self) -> Vec<(String, String)> {
        let (_, dashboard) = self.get(Some(ALLY), "/api/v1/mod/dashboard").await;
        let items = dashboard["triage"].as_array().expect("triage");
        items
            .iter()
            .map(|item| (text(&item["category"]), text(&item["severity"])))
            .collect()
    }

    fn events(&self, kind: &str) -> Vec<TamperEventRecord> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 1_000);
        let mut events = events.expect("events");
        events.retain(|event| event.kind == kind);
        events
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        let entries = entries.into_iter().filter(|entry| entry.action == action);
        entries
            .map(|entry| serde_json::from_str(&entry.details_json).expect("details"))
            .collect()
    }

    fn state_of_laptop(&self) -> (String, bool) {
        let device = self.state.db.get_device(LAPTOP).expect("db");
        let device = device.expect("device");
        (device.deadman_state, device.unenrolled_at.is_some())
    }

    /// The server took nothing for an exit that ended, and the laptop is an attempt to remove Vigil.
    fn assert_attempt(&self, attempts: usize) {
        assert_eq!(
            self.state_of_laptop(),
            ("tamper_suspected".to_owned(), false)
        );
        let events = self.events("UNINSTALL_ATTEMPT");
        assert_eq!(events.len(), attempts);
        assert!(events.iter().all(|event| event.severity == "HIGH_TAMPER"));
    }
}

fn text(value: &Value) -> String {
    value.as_str().expect("text").to_owned()
}

/// Exactly these messages came, in this order.
fn assert_heard(heard: &[String], expected: &[&str]) {
    assert_eq!(heard.len(), expected.len(), "number of messages");
    for (index, (text, part)) in heard.iter().zip(expected).enumerate() {
        assert!(text.contains(part), "message {index} is another one");
    }
}

#[tokio::test]
async fn a_person_leaves_after_the_wait() {
    let h = harness().await;
    assert_heard(&h.beat_heard(None).await, &[]);
    let mut exit = Exit::new(LAPTOP);
    let receipt = h.accepted(&mut exit, ExitStep::Declared).await;
    assert_eq!((receipt.received_at, receipt.allies_told), (T0, 2));
    let heard = h.heard();
    assert_heard(&heard, &[STARTED]);
    // Fourteen days after 2026-12-18 00:00 UTC.
    assert!(heard[0].contains("2027-01-01 00:00 UTC"));
    assert!(!heard[0].contains("started 1 times"));

    // Heartbeats, and what they carry, go on unchanged.
    for _ in 0..13 {
        h.clock.advance(DAY);
        assert_heard(&h.beat_heard(Some(exit.report(false))).await, &[]);
        assert_eq!(h.state_of_laptop(), ("healthy".to_owned(), false));
    }
    let receipt = h.accepted(&mut exit, ExitStep::LastDay).await;
    assert_eq!(receipt.received_at, T0 + 13 * DAY);
    assert_heard(&h.heard(), &[LAST_DAY]);
    h.clock.advance(DAY);
    assert_heard(&h.beat_heard(Some(exit.report(false))).await, &[]);
    h.accepted(&mut exit, ExitStep::Finished).await;
    assert_heard(&h.heard(), &[FINISHED]);
    assert!(!h.state_of_laptop().1);

    let (status, _) = h.claim_release(&exit).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.state_of_laptop(), ("unenrolled".to_owned(), true));
    // The allies have heard it already, and the record has the words of the server and not those of the device.
    assert_heard(&h.heard(), &[]);
    let events = h.events("CLEAN_UNENROLL");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].severity, "INFO");
    let details = json!({ "mechanism": "solo_exit", "exit_id": exit.id, "way": "after_the_wait" });
    assert_eq!(h.audited("CLEAN_UNENROLL"), [details]);
    assert!(!events[0].metadata_json.contains(WRITTEN[0]));
    assert_eq!(h.events("UNINSTALL_ATTEMPT").len(), 0);
    assert_eq!(h.events("EXIT_NOTICE_MISMATCH").len(), 0);

    // A released device can say nothing more.
    let mut again = Exit::new(LAPTOP);
    let status = h.step(&mut again, ExitStep::Declared).await.0;
    assert!(
        status == StatusCode::FORBIDDEN
            || status == StatusCode::GONE
            || status == StatusCode::UNAUTHORIZED
    );
    assert_heard(&h.heard(), &[]);
}

#[tokio::test]
async fn only_the_device_itself_can_give_notice() {
    let h = harness().await;
    let mut exit = Exit::new(LAPTOP);
    let notice = exit.next(ExitStep::Declared, T0);
    let signed = sign_exit_notice(&notice, &h.laptop).expect("sign");
    let body = serde_json::to_vec(&signed).expect("body");
    for path in ["/api/v1/solo-exit", "/api/v1/device/solo-exit"] {
        let anonymous = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.clone()))
            .expect("request");
        assert_eq!(h.send(anonymous).await.0, StatusCode::UNAUTHORIZED);
        let wrong_key = h.request(LAPTOP, &h.tablet, path, body.clone());
        assert_eq!(h.send(wrong_key).await.0, StatusCode::UNAUTHORIZED);
        // The tablet is itself, but the notice in the request is that of the laptop.
        let other = h.request(TABLET, &h.tablet, path, body.clone());
        assert_eq!(h.send(other).await.0, StatusCode::UNAUTHORIZED);
        let session = h.moderator_post(Some(ALLY), path, &json!({})).await;
        assert_eq!(session, StatusCode::UNAUTHORIZED);
    }
    // Signed by the tablet, about the laptop.
    let forged = sign_exit_notice(&notice, &h.tablet).expect("sign");
    let forged_body = serde_json::to_vec(&forged).expect("body");
    let request = h.request(TABLET, &h.tablet, "/api/v1/solo-exit", forged_body);
    assert_eq!(h.send(request).await.0, StatusCode::FORBIDDEN);
    assert_eq!(h.post(&forged).await.0, StatusCode::UNAUTHORIZED);
    assert_heard(&h.heard(), &[]);
    assert_eq!(h.audited("SOLO_EXIT_NOTICE_STORED").len(), 0);

    // The same notice on the other path is good.
    let request = h.request(LAPTOP, &h.laptop, "/api/v1/device/solo-exit", body);
    let answer = h.send(request).await;
    h.receipt(&notice, &answer);
}

#[tokio::test]
async fn unreadable_notices_and_unknown_fields_are_refused() {
    let h = harness().await;
    let signed = sign_exit_notice(&Exit::new(LAPTOP).next(ExitStep::Declared, T0), &h.laptop);
    let mut message = serde_json::to_value(signed.expect("sign")).expect("value");
    message["reason"] = json!("because");
    let with_field = message.to_string().into_bytes();
    for body in [Vec::new(), b"{}".to_vec(), with_field] {
        assert_eq!(h.post_raw(body).await.0, StatusCode::BAD_REQUEST);
    }
    assert_heard(&h.heard(), &[]);
    assert_eq!(h.audited("SOLO_EXIT_NOTICE_STORED").len(), 0);
}

#[tokio::test]
async fn a_repeated_notice_gets_the_same_receipt_and_an_old_one_gets_none() {
    let h = harness().await;
    let mut exit = Exit::new(LAPTOP);
    let declared = exit.next(ExitStep::Declared, T0);
    let first = h.post_notice(&declared).await;
    let first = h.receipt(&declared, &first);
    assert_heard(&h.heard(), &[STARTED]);

    // The answer was lost, so the device sends the notice again.
    h.clock.advance(HOUR);
    let again = h.post_notice(&declared).await;
    assert_eq!(h.receipt(&declared, &again), first);
    assert_heard(&h.heard(), &[]);

    let restored = exit.clone();
    h.accepted(&mut exit, ExitStep::Cancelled).await;
    assert_heard(&h.heard(), &[CANCELLED]);

    // Somebody puts back the state from before the cancellation.
    let old = h.post_notice(&declared).await;
    assert_eq!(refusal(&old), "older_notice");
    assert_heard(&h.heard(), &[NOT_FOLLOWING]);
    h.clock.advance(13 * DAY);
    let mut restored = restored;
    let later = h.step(&mut restored, ExitStep::LastDay).await;
    assert_eq!(refusal(&later), "older_notice");
    assert_heard(&h.heard(), &[NOT_FOLLOWING]);
    h.clock.advance(DAY);
    let finished = restored.next(ExitStep::Finished, h.now());
    assert_eq!(refusal(&h.post_notice(&finished).await), "broken_chain");
    assert_heard(&h.heard(), &[REFUSED]);
    h.assert_attempt(1);

    // Each refused notice is recorded and told once, however often it is sent.
    assert_eq!(refusal(&h.post_notice(&finished).await), "broken_chain");
    assert_heard(&h.heard(), &[]);
    h.assert_attempt(1);
    assert_eq!(h.events("EXIT_NOTICE_MISMATCH").len(), 2);
    assert_eq!(h.audited("SOLO_EXIT_NOTICE_REFUSED").len(), 3);
}

#[tokio::test]
async fn an_exit_that_was_cancelled_cannot_go_on() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.accepted(&mut exit, ExitStep::Cancelled).await;
    h.clock.advance(13 * DAY);
    let answer = h.step(&mut exit, ExitStep::LastDay).await;
    assert_eq!(refusal(&answer), "exit_ended");
    assert_eq!(h.claim_release(&exit).await.0, StatusCode::OK);
    h.assert_attempt(1);
}

#[tokio::test]
async fn the_last_day_does_not_come_early() {
    let h = harness().await;
    let mut exit = h.started().await;
    let declared = exit.clone();
    h.clock.advance(13 * DAY - 1);
    let answer = h.step(&mut exit, ExitStep::LastDay).await;
    assert_eq!(refusal(&answer), "too_early");
    assert_heard(&h.heard(), &[NOT_FOLLOWING]);
    h.clock.advance(1);
    exit = declared;
    h.accepted(&mut exit, ExitStep::LastDay).await;
}

#[tokio::test]
async fn a_finished_exit_without_the_steps_before_it_is_an_attempt() {
    let h = harness().await;
    let mut unknown = Exit::new(LAPTOP);
    unknown.next(ExitStep::Declared, T0);
    let answer = h.step(&mut unknown, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "unknown_exit");
    assert_heard(&h.heard(), &[REFUSED]);
    h.assert_attempt(1);
    assert_eq!(h.claim_release(&unknown).await.0, StatusCode::OK);
    h.assert_attempt(2);
    // An alert about a refused claim goes only to channels that take its severity.
    h.to.texts();

    // Without the last day, also when the wait is over.
    let mut exit = h.started().await;
    for _ in 0..15 {
        h.clock.advance(DAY);
        h.beat(Some(exit.report(false)), Vec::new()).await;
    }
    h.heard();
    let answer = h.step(&mut exit, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "too_early");
    assert_heard(&h.heard(), &[REFUSED]);
    h.assert_attempt(3);
}

#[tokio::test]
async fn an_exit_that_was_finished_too_early_never_counts() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(13 * DAY);
    h.beat(Some(exit.report(false)), Vec::new()).await;
    h.accepted(&mut exit, ExitStep::LastDay).await;
    let before = exit.clone();
    h.clock.advance(DAY - 1);
    h.heard();
    let answer = h.step(&mut exit, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "too_early");
    assert_heard(&h.heard(), &[REFUSED]);
    h.assert_attempt(1);
    h.clock.advance(1);
    exit = before;
    let answer = h.step(&mut exit, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "refused_before");
    h.claim_release(&exit).await;
    assert!(!h.state_of_laptop().1);
}

#[tokio::test]
async fn the_last_day_is_a_whole_one_and_the_time_to_confirm_ends() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(20 * DAY);
    h.beat(Some(exit.report(false)), Vec::new()).await;
    h.accepted(&mut exit, ExitStep::LastDay).await;
    let mut early = exit.clone();
    h.clock.advance(DAY - 1);
    assert_eq!(
        refusal(&h.step(&mut early, ExitStep::Finished).await),
        "too_early"
    );

    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(13 * DAY);
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(8 * DAY + HOUR);
    h.beat(Some(exit.report(false)), Vec::new()).await;
    assert_eq!(
        refusal(&h.step(&mut exit, ExitStep::Finished).await),
        "too_late"
    );
    h.assert_attempt(1);
}

#[tokio::test]
async fn a_shorter_wait_a_changed_wait_and_a_second_exit_are_refused() {
    let h = harness().await;
    let mut exit = Exit::new(LAPTOP);
    exit.wait_secs = 20 * DAY;
    h.accepted(&mut exit, ExitStep::Declared).await;
    let answer = h.step(&mut Exit::new(LAPTOP), ExitStep::Declared).await;
    assert_eq!(refusal(&answer), "another_exit");
    let mut shorter = exit.clone();
    shorter.wait_secs = WAIT;
    h.clock.advance(13 * DAY);
    let answer = h.step(&mut shorter, ExitStep::LastDay).await;
    assert_eq!(refusal(&answer), "wait_changed");
    let answer = h.step(&mut exit, ExitStep::LastDay).await;
    assert_eq!(refusal(&answer), "too_early");

    // Another device cannot use the ID, and learns only that it cannot.
    let mut foreign = exit.clone();
    (foreign.device, foreign.last) = (TABLET, None);
    let notice = foreign.next(ExitStep::Declared, h.now());
    let message = sign_exit_notice(&notice, &h.tablet).expect("sign");
    let body = serde_json::to_vec(&message).expect("body");
    let request = h.request(TABLET, &h.tablet, "/api/v1/solo-exit", body);
    assert_eq!(refusal(&h.send(request).await), "another_exit");
}

#[tokio::test]
async fn a_person_can_start_again_after_a_day_and_the_allies_read_how_often() {
    let h = harness().await;
    let mut first = h.started().await;
    h.clock.advance(HOUR);
    h.accepted(&mut first, ExitStep::Cancelled).await;
    h.clock.advance(22 * HOUR);
    h.heard();
    let mut second = Exit::new(LAPTOP);
    let declared = second.next(ExitStep::Declared, h.now());
    assert_eq!(
        refusal(&h.post_notice(&declared).await),
        "declared_recently"
    );
    // It is on the record. The heartbeats tell the allies, if the device goes on with this exit.
    assert_eq!(h.audited("SOLO_EXIT_NOTICE_REFUSED").len(), 1);
    assert_heard(&h.heard(), &[]);
    assert_heard(&h.beat_heard(Some(second.report(true))).await, &[NO_NOTICE]);

    h.clock.advance(HOUR);
    let answer = h.post_notice(&declared).await;
    h.receipt(&declared, &answer);
    let heard = h.heard();
    assert_heard(&heard, &[STARTED]);
    assert!(heard[0].contains("started 2 times in 30 days"));
    assert!(heard[0].contains("1 was cancelled and 0 were not used"));
}

#[tokio::test]
async fn a_lapsed_exit_is_told() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(13 * DAY);
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(9 * DAY);
    h.accepted(&mut exit, ExitStep::Lapsed).await;
    assert_heard(&h.heard(), &[LAST_DAY, LAPSED]);
    assert!(!h.state_of_laptop().1);
    assert_heard(&h.due_after(30 * DAY).await, &[]);
}

#[tokio::test]
async fn a_heartbeat_that_does_not_match_the_notices_is_told_at_once() {
    let h = harness().await;
    let mut hidden = Exit::new(LAPTOP);
    hidden.next(ExitStep::Declared, T0);
    // The notice never came, and the device says so.
    assert_heard(&h.beat_heard(Some(hidden.report(true))).await, &[NO_NOTICE]);
    assert_heard(&h.beat_heard(Some(hidden.report(true))).await, &[]);
    h.clock.advance(3 * DAY);
    assert_heard(&h.beat_heard(Some(hidden.report(true))).await, &[NO_NOTICE]);
    let events = h.events("EXIT_NOTICE_MISMATCH");
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.severity == "WARN"));

    let h = harness().await;
    let mut exit = h.started().await;
    assert_heard(&h.beat_heard(Some(exit.report(false))).await, &[]);
    assert_heard(&h.beat_heard(Some(exit.report(true))).await, &[NO_RECEIPT]);
    assert_heard(&h.beat_heard(None).await, &[NO_REPORT]);
    exit.next(ExitStep::Cancelled, T0);
    assert_heard(&h.beat_heard(Some(exit.report(true))).await, &[OTHER_STEP]);
    // An ID that is none may be something that a person wrote.
    let mut report = exit.report(false);
    report.exit_id = WRITTEN[0].to_owned();
    assert_heard(&h.beat_heard(Some(report)).await, &["cannot be read"]);
    let events = h.events("EXIT_NOTICE_MISMATCH");
    assert!(
        !events
            .iter()
            .any(|event| event.metadata_json.contains(WRITTEN[0]))
    );
}

#[tokio::test]
async fn a_device_cannot_report_a_mismatch_itself() {
    let h = harness().await;
    let event = TelemetryEvent {
        event_id: format!("evt_{}", random()),
        ts: T0,
        severity: TelemetrySeverity::Info,
        kind: TamperEventKind::ExitNoticeMismatch,
        metadata: json!({}),
    };
    assert_eq!(h.beat(None, vec![event]).await.0, StatusCode::OK);
    h.assert_attempt(1);
    assert_eq!(h.events("EXIT_NOTICE_MISMATCH").len(), 0);
}

#[tokio::test]
async fn a_claimed_exit_without_a_finished_notice_keeps_the_device_enrolled() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(13 * DAY);
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(DAY);
    h.heard();
    // The wait is over, but the server never got the last notice.
    assert_eq!(h.claim_release(&exit).await.0, StatusCode::OK);
    h.assert_attempt(1);
    assert_eq!(h.audited("CLEAN_UNENROLL").len(), 0);
    assert_eq!(h.audited("CLEAN_UNENROLL_REJECTED").len(), 1);
}

#[tokio::test]
async fn leaving_without_the_server_requires_policy_opt_in_and_is_recorded_as_that() {
    // Without policy opt-in, 30 days offline is refused as without_server_disabled.
    let h = harness().await;
    let mut exit = Exit::new(LAPTOP);
    h.clock.advance(30 * DAY);
    h.accepted(&mut exit, ExitStep::Declared).await;
    let answer = h.step(&mut exit, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "without_server_disabled");
    h.assert_attempt(1);

    // With policy opt-in, a device cut off for 30 days can finish via without_server.
    let h = harness().await;
    h.allow_without_server().await;
    let mut exit = Exit::new(LAPTOP);
    h.clock.advance(30 * DAY);
    h.accepted(&mut exit, ExitStep::Declared).await;
    let receipt = h.accepted(&mut exit, ExitStep::Finished).await;
    assert_eq!(receipt.allies_told, 2);
    assert_heard(&h.heard(), &[STARTED, WITHOUT_SERVER]);
    h.claim_release(&exit).await;
    assert!(h.state_of_laptop().1);
    let events = h.events("CLEAN_UNENROLL");
    assert_eq!(events[0].severity, "WARN");
    assert_eq!(h.audited("CLEAN_UNENROLL")[0]["way"], "without_server");

    // One second less is not enough even with opt-in.
    let h = harness().await;
    h.allow_without_server().await;
    let mut exit = Exit::new(LAPTOP);
    h.clock.advance(30 * DAY - 1);
    h.accepted(&mut exit, ExitStep::Declared).await;
    let answer = h.step(&mut exit, ExitStep::Finished).await;
    assert_eq!(refusal(&answer), "too_early");
    h.assert_attempt(1);
}

#[tokio::test]
async fn heartbeats_that_come_while_the_receipt_is_missing_count_for_the_way_without_the_server() {
    let h = harness().await;
    h.allow_without_server().await;
    let mut exit = Exit::new(LAPTOP);
    let declared = exit.next(ExitStep::Declared, T0);
    let mut told = 0;
    for _ in 0..=30 {
        told += h.beat_heard(Some(exit.report(true))).await.len();
        h.clock.advance(DAY);
    }
    // At once and every three days.
    assert_eq!(told, 11);
    let answer = h.post_notice(&declared).await;
    h.receipt(&declared, &answer);
    h.accepted(&mut exit, ExitStep::Finished).await;
    assert_heard(&h.heard(), &[STARTED, WITHOUT_SERVER]);
}

#[tokio::test]
async fn half_time_and_a_missing_last_day_are_told_while_the_device_is_silent() {
    let h = harness().await;
    let exit = h.started().await;
    assert_eq!(h.see(Some(ALLY), LAPTOP, &exit.id).await, StatusCode::OK);
    assert_heard(&h.due_after(7 * DAY - 1).await, &[]);
    let heard = h.due_after(1).await;
    assert_heard(&heard, &[HALF_TIME]);
    assert!(heard[0].contains("in 7 days"));
    assert_heard(&h.due_after(6 * DAY + HOUR - 1).await, &[]);
    assert_heard(&h.due_after(1).await, &[NOT_REPORTED]);
    assert_heard(&h.due_after(DAY).await, &[]);
}

#[tokio::test]
async fn the_start_is_told_once_more_unless_an_ally_has_seen_it() {
    let h = harness().await;
    let exit = h.started().await;
    assert_heard(&h.due_after(3 * DAY - 1).await, &[]);
    assert_heard(&h.due_after(1).await, &[STILL_RUNNING]);
    assert_heard(&h.due_after(DAY).await, &[]);
    assert_eq!(h.see(Some(VIEWER), LAPTOP, &exit.id).await, StatusCode::OK);

    let h = harness().await;
    let exit = h.started().await;
    assert_eq!(h.see(Some(VIEWER), LAPTOP, &exit.id).await, StatusCode::OK);
    assert_eq!(h.see(Some(VIEWER), LAPTOP, &exit.id).await, StatusCode::OK);
    assert_eq!(h.audited("SOLO_EXIT_SEEN").len(), 1);
    assert_heard(&h.due_after(4 * DAY).await, &[]);
}

#[tokio::test]
async fn only_an_ally_of_the_person_can_say_that_they_have_seen_it() {
    let h = harness().await;
    let exit = h.started().await;
    let see = |session, device, id| h.see(session, device, id);
    assert_eq!(see(None, LAPTOP, &exit.id).await, StatusCode::UNAUTHORIZED);
    let stranger = see(Some(STRANGER), LAPTOP, &exit.id).await;
    assert_eq!(stranger, StatusCode::FORBIDDEN);
    let foreign = see(Some(ALLY), TABLET, &exit.id).await;
    assert_eq!(foreign, StatusCode::FORBIDDEN);
    let unknown = see(Some(ALLY), LAPTOP, "exit_unknown").await;
    assert_eq!(unknown, StatusCode::NOT_FOUND);
    assert_eq!(h.audited("SOLO_EXIT_SEEN").len(), 0);
    assert_heard(&h.due_after(3 * DAY).await, &[STILL_RUNNING]);
}

/// The person could have made the account themselves, so it must not keep the others from hearing.
#[tokio::test]
async fn somebody_whom_only_the_person_invited_is_no_ally_who_was_told_or_has_seen_it() {
    let h = harness().await;
    h.bring_in_by_the_person(STRANGER);
    let mut exit = Exit::new(LAPTOP);
    let receipt = h.accepted(&mut exit, ExitStep::Declared).await;
    assert_eq!(receipt.allies_told, 2);
    // They still hear of it.
    assert!(h.to.texts().iter().any(|(channel, _)| channel == STRANGER));

    let seen = h.see(Some(STRANGER), LAPTOP, &exit.id).await;
    assert_eq!(seen, StatusCode::FORBIDDEN);
    assert_eq!(h.audited("SOLO_EXIT_SEEN").len(), 0);
    let (_, shown) = h.get(Some(ALLY), EXITS_OF_SAM).await;
    assert_eq!(shown["allies"].as_array().expect("allies").len(), 2);

    h.clock.advance(3 * DAY);
    tell_what_is_due(&h.state).await.expect("sweep");
    h.state.dispatcher.idle().await;
    let again = h.to.texts();
    assert!(
        again
            .iter()
            .any(|(to, text)| to == ALLY && text.contains(STILL_RUNNING))
    );
}

#[tokio::test]
async fn an_ally_cannot_cancel_or_shorten_the_wait() {
    let h = harness().await;
    let mut exit = h.started().await;
    // There is no such route, and that a notice was seen changes nothing.
    for action in ["cancel", "finish", "end"] {
        let path = format!("/api/v1/mod/devices/{LAPTOP}/solo-exit/{action}");
        let body = json!({ "exit_id": exit.id, "wait_secs": 0 });
        let status = h.moderator_post(Some(ALLY), &path, &body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let path = format!("/api/v1/mod/devices/{LAPTOP}/solo-exit/seen");
    let body = json!({ "exit_id": exit.id, "wait_secs": 0 });
    let status = h.moderator_post(Some(ALLY), &path, &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(h.see(Some(ALLY), LAPTOP, &exit.id).await, StatusCode::OK);

    // A notice signed by an ally is not one of the device.
    let notice = exit.clone().next(ExitStep::Cancelled, T0);
    let ally = DeviceKeypair::generate();
    let signed = sign_exit_notice(&notice, &ally).expect("sign");
    assert_eq!(h.post(&signed).await.0, StatusCode::UNAUTHORIZED);

    // The wait ends when it would have.
    h.clock.advance(13 * DAY);
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(DAY);
    h.accepted(&mut exit, ExitStep::Finished).await;
}

#[tokio::test]
async fn a_failed_notice_is_shown_and_sent_again() {
    let h = harness().await;
    h.to.refuse(ALLY, 1);
    let mut exit = Exit::new(LAPTOP);
    let receipt = h.accepted(&mut exit, ExitStep::Declared).await;
    assert_eq!(receipt.allies_told, 2);
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    assert_eq!(texts[0].0, VIEWER);
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 1);

    h.clock.advance(60);
    send_again(&h.state).expect("send again");
    h.state.dispatcher.idle().await;
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    assert_eq!(texts[0].0, ALLY);
    // A late alert says what kind it is, and none of the details.
    let late = h.audited("ALERT_DELIVERED_LATE");
    assert_eq!(late.len(), 1);
    assert_eq!(late[0]["alert"], "SOLO_EXIT_STARTED");
}

#[tokio::test]
async fn an_exit_runs_also_when_nobody_can_be_told() {
    let h = harness().await;
    let mut exit = Exit::new(TABLET);
    let notice = exit.next(ExitStep::Declared, T0);
    let message = sign_exit_notice(&notice, &h.tablet).expect("sign");
    let body = serde_json::to_vec(&message).expect("body");
    let request = h.request(TABLET, &h.tablet, "/api/v1/solo-exit", body);
    let answer = h.send(request).await;
    assert_eq!(h.receipt(&notice, &answer).allies_told, 0);
    assert_eq!(h.to.texts().len(), 0);
}

#[tokio::test]
async fn the_words_of_the_notices_are_the_same_in_the_record() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.accepted(&mut exit, ExitStep::Cancelled).await;
    let stored = h.audited("SOLO_EXIT_NOTICE_STORED");
    let mut steps: Vec<_> = stored.iter().map(|entry| text(&entry["step"])).collect();
    steps.sort();
    assert_eq!(steps, ["cancelled", "declared"]);
    assert!(stored.iter().all(|entry| entry["allies_told"] == 2));
}

const ASKS_FOR_30: &str = "The newest rules ask for a wait of 30 days";

#[tokio::test]
async fn a_declaration_has_at_least_the_wait_of_the_policy_in_use() {
    let h = harness().await;
    let digest = h.publish(1, &json!(20));
    h.use_policy(1, &digest).await;
    for days in [14, 19] {
        let (_, answer, heard) = h.declare(days).await;
        assert_eq!(refusal(&answer), "wait_too_short");
        assert_heard(&heard, &[NOT_FOLLOWING]);
    }
    let (_, answer, heard) = h.declare(20).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert_heard(&heard, &[STARTED]);
    assert!(!heard[0].contains("newest rules"));
    assert!(h.audited("SOLO_EXIT_NOTICE_STORED")[0]["policy_difference"].is_null());
}

#[tokio::test]
async fn a_policy_that_the_device_has_not_fetched_is_told_and_not_held_against_it() {
    let h = harness().await;
    let digest = h.publish(1, &json!(20));
    h.use_policy(1, &digest).await;
    h.publish(2, &json!(30));
    let (_, answer, _) = h.declare(19).await;
    assert_eq!(refusal(&answer), "wait_too_short");
    let (_, answer, heard) = h.declare(20).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert_heard(&heard, &[STARTED]);
    assert!(heard[0].contains(ASKS_FOR_30));
    let stored = &h.audited("SOLO_EXIT_NOTICE_STORED")[0];
    assert_eq!(stored["policy_difference"], "asks_for_more");
    assert_eq!(stored["policy_wait_secs"], 30 * DAY);

    // A device that said that it has no policy counts 14 days.
    let h = harness().await;
    h.publish(1, &json!(30));
    h.use_policy(0, "").await;
    let (_, answer, heard) = h.declare(14).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert!(heard[0].contains(ASKS_FOR_30));
}

#[tokio::test]
async fn a_shorter_wait_that_the_device_may_have_fetched_since_its_heartbeat_is_enough() {
    let h = harness().await;
    let digest = h.publish(1, &json!(30));
    h.use_policy(1, &digest).await;
    h.publish(2, &json!(20));
    let (_, answer, _) = h.declare(19).await;
    assert_eq!(refusal(&answer), "wait_too_short");
    let (_, answer, heard) = h.declare(20).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert!(!heard[0].contains("newest rules"));
}

#[tokio::test]
async fn an_older_wait_is_not_enough_once_the_device_reported_the_newer_policy() {
    let h = harness().await;
    h.publish(1, &json!(14));
    let digest = h.publish(2, &json!(30));
    h.use_policy(2, &digest).await;
    let (_, answer, _) = h.declare(29).await;
    assert_eq!(refusal(&answer), "wait_too_short");
    assert_eq!(h.declare(30).await.1.0, StatusCode::OK);
}

#[tokio::test]
async fn the_newest_policy_counts_if_nobody_knows_which_one_the_device_has() {
    let digest = random() + &random();
    // No heartbeat, a version that was never published, and another digest than that of the version.
    for reported in [None, Some(7), Some(1)] {
        let h = harness().await;
        h.publish(1, &json!(14));
        h.publish(2, &json!(30));
        if let Some(version) = reported {
            h.use_policy(version, &digest).await;
        }
        let (_, answer, _) = h.declare(29).await;
        assert_eq!(refusal(&answer), "wait_too_short");
        assert_eq!(h.declare(30).await.1.0, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_new_policy_during_the_wait_changes_nothing() {
    let h = harness().await;
    let digest = h.publish(1, &json!(14));
    h.use_policy(1, &digest).await;
    let (mut exit, answer, _) = h.declare(14).await;
    assert_eq!(answer.0, StatusCode::OK);
    let digest = h.publish(2, &json!(30));
    *h.policy.borrow_mut() = (2, digest);
    assert_heard(&h.beat_heard(Some(exit.report(false))).await, &[]);
    h.clock.advance(13 * DAY);
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(DAY);
    h.accepted(&mut exit, ExitStep::Finished).await;
    assert_heard(&h.heard(), &[LAST_DAY, FINISHED]);
}

#[tokio::test]
async fn a_notice_that_comes_after_a_newer_policy_keeps_the_wait_of_its_declaration() {
    let h = harness().await;
    let digest = h.publish(1, &json!(14));
    h.use_policy(1, &digest).await;
    // The notice does not get through, but a heartbeat does.
    let mut exit = Exit::new(LAPTOP);
    let notice = exit.next(ExitStep::Declared, T0);
    assert_heard(&h.beat_heard(Some(exit.report(true))).await, &[NO_NOTICE]);
    let digest = h.publish(2, &json!(30));
    *h.policy.borrow_mut() = (2, digest);
    assert_heard(&h.beat_heard(Some(exit.report(true))).await, &[]);
    let answer = h.post_notice(&notice).await;
    h.receipt(&notice, &answer);
    let heard = h.heard();
    assert_heard(&heard, &[STARTED]);
    assert!(heard[0].contains(ASKS_FOR_30));

    // This holds for that exit alone.
    h.accepted(&mut exit, ExitStep::Cancelled).await;
    h.clock.advance(DAY);
    h.heard();
    assert_eq!(refusal(&h.declare(14).await.1), "wait_too_short");
}

#[tokio::test]
async fn a_policy_outside_the_limits_counts_as_the_nearest_limit() {
    for (value, least) in [(0, 14), (13, 14), (90, 90), (366, 365), (9_999, 365)] {
        let h = harness().await;
        let digest = h.publish(1, &json!(value));
        h.use_policy(1, &digest).await;
        if least > 14 {
            let (_, answer, _) = h.declare(least - 1).await;
            assert_eq!(refusal(&answer), "wait_too_short");
        }
        let (_, answer, heard) = h.declare(least).await;
        assert_eq!(answer.0, StatusCode::OK, "{value}");
        assert!(!heard[0].contains("newest rules"));
    }
}

#[tokio::test]
async fn a_policy_that_disables_solo_exit_refuses_declarations() {
    let h = harness().await;
    let digest = h.publish_solo(1, &Value::Null, Some(false), None);
    h.use_policy(1, &digest).await;
    let (_, answer, heard) = h.declare(14).await;
    assert_eq!(refusal(&answer), "disabled_by_policy");
    assert_heard(&heard, &[NOT_FOLLOWING]);

    // If the device reported an older policy that allowed solo exit and a newer one disables it, the declaration is
    // accepted against the older policy and the allies are told.
    let h = harness().await;
    let older = h.publish_solo(1, &json!(20), Some(true), None);
    h.use_policy(1, &older).await;
    h.publish_solo(2, &Value::Null, Some(false), None);
    let (_, answer, heard) = h.declare(20).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert_heard(&heard, &[STARTED]);
    assert!(heard[0].contains("The newest rules disable leaving alone"));
    let stored = &h.audited("SOLO_EXIT_NOTICE_STORED")[0];
    assert_eq!(stored["policy_difference"], "disabled");
}

#[tokio::test]
async fn a_policy_that_cannot_be_read_is_told() {
    let h = harness().await;
    let digest = h.publish(1, &json!("never"));
    h.use_policy(1, &digest).await;
    let (_, answer, heard) = h.declare(14).await;
    assert_eq!(answer.0, StatusCode::OK);
    assert!(heard[0].contains("cannot read the newest rules"));
    let stored = &h.audited("SOLO_EXIT_NOTICE_STORED")[0];
    assert_eq!(stored["policy_difference"], "unreadable");
}

#[tokio::test]
async fn only_an_ally_of_the_person_sees_the_exits() {
    let h = harness().await;
    h.started().await;
    let days_viewed = || {
        let views = h.state.db.list_moderator_views(SAM, h.now());
        let views: Vec<ModeratorViews> = views.expect("views");
        views.iter().map(|ally| ally.days_viewed).sum::<u64>()
    };
    let (user, operator) = (random(), random());
    h.state
        .db
        .create_user_session(&user, SAM, T0, T0 + DAY)
        .expect("session");
    h.state
        .db
        .in_transaction(|tx| {
            tx.insert_operator("opr_1", "operator", &random(), T0)?;
            tx.insert_operator_session(&operator, "opr_1", T0, T0 + DAY)
        })
        .unwrap_or_else(|_: DbError| panic!("operator"));

    let of_kim = "/api/v1/mod/users/usr_kim/solo-exits";
    for session in [None, Some(user.as_str()), Some(operator.as_str())] {
        let answer = h.get(session, EXITS_OF_SAM).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
        assert!(answer.1["devices"].is_null());
    }
    for (session, path) in [
        (STRANGER, EXITS_OF_SAM),
        (ALLY, of_kim),
        (ALLY, "/api/v1/mod/users/usr_nobody/solo-exits"),
    ] {
        assert_eq!(h.get(Some(session), path).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(days_viewed(), 0);
    // Every role gets the notices, so every role may read them. The person sees that they did.
    for session in [ALLY, VIEWER] {
        assert_eq!(h.get(Some(session), EXITS_OF_SAM).await.0, StatusCode::OK);
    }
    assert_eq!(days_viewed(), 2);
    h.clock.advance(1_000 * DAY + 1);
    let expired = h.get(Some(ALLY), EXITS_OF_SAM).await.0;
    assert_eq!(expired, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_ally_sees_how_far_an_exit_is_and_who_has_seen_it() {
    let h = harness().await;
    h.beat(None, Vec::new()).await;
    assert!(h.seen_by_an_ally().await.is_null());
    let mut exit = h.started().await;
    let step = |step: &str, at: u64| json!({ "step": step, "received_at": at, "allies_told": 2 });
    assert_eq!(
        h.seen_by_an_ally().await,
        json!({
            "device_id": LAPTOP,
            "exits": [{
                "exit_id": exit.id,
                "state": "waiting",
                "wait_secs": WAIT,
                "ends_at": T0 + WAIT,
                "refused_at": null,
                "steps": [step("declared", T0)],
                "seen_by": [],
            }],
            "exits_not_shown": 0,
            // No heartbeat has come since.
            "comparison": { "result": "unknown", "difference": null, "without_server_since": null },
            "refused_notices": [],
            "refused_notices_not_shown": 0,
        })
    );
    h.clock.advance(HOUR);
    assert_eq!(h.see(Some(VIEWER), LAPTOP, &exit.id).await, StatusCode::OK);
    let entry = h.seen_by_an_ally().await;
    let seen = json!([{ "moderator_id": VIEWER, "display_name": VIEWER, "seen_at": T0 + HOUR }]);
    assert_eq!(entry["exits"][0]["seen_by"], seen);
    assert_eq!(entry["exits"][0]["ends_at"], T0 + WAIT);

    // A last day that comes later is still a whole one.
    h.clock.advance(13 * DAY);
    let last_day = h.now();
    h.accepted(&mut exit, ExitStep::LastDay).await;
    let entry = h.seen_by_an_ally().await;
    assert_eq!(entry["exits"][0]["state"], "last_day");
    assert_eq!(entry["exits"][0]["ends_at"], last_day + DAY);
    let steps = json!([step("declared", T0), step("last_day", last_day)]);
    assert_eq!(entry["exits"][0]["steps"], steps);

    let (_, body) = h.get(Some(VIEWER), EXITS_OF_SAM).await;
    let allies = body["allies"].as_array().expect("allies");
    let mut ids: Vec<_> = allies.iter().map(|a| text(&a["moderator_id"])).collect();
    ids.sort();
    assert_eq!(ids, [ALLY, VIEWER]);
}

#[tokio::test]
async fn an_exit_that_the_device_is_silent_about_is_unknown() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(13 * DAY + HOUR - 1);
    assert_eq!(h.state_for_an_ally().await, "waiting");
    h.clock.advance(1);
    assert_eq!(h.state_for_an_ally().await, "last_day_not_reported");
    h.accepted(&mut exit, ExitStep::LastDay).await;
    h.clock.advance(8 * DAY + HOUR - 1);
    assert_eq!(h.state_for_an_ally().await, "last_day");
    h.clock.advance(1);
    assert_eq!(h.state_for_an_ally().await, "end_not_reported");
    h.accepted(&mut exit, ExitStep::Lapsed).await;
    assert_eq!(h.state_for_an_ally().await, "lapsed");
}

#[tokio::test]
async fn earlier_exits_stay_visible() {
    let h = harness().await;
    let mut first = h.started().await;
    h.accepted(&mut first, ExitStep::Cancelled).await;
    assert_eq!(h.state_for_an_ally().await, "cancelled");
    h.clock.advance(2 * DAY);
    let second = h.started().await;
    let entry = h.seen_by_an_ally().await;
    let states = |entry: &Value| {
        let exits = entry["exits"].as_array().expect("exits").iter();
        exits
            .map(|exit| (text(&exit["exit_id"]), text(&exit["state"])))
            .collect::<Vec<_>>()
    };
    let expected = [(second.id, "waiting"), (first.id, "cancelled")];
    assert_eq!(states(&entry), expected.map(|(id, s)| (id, s.to_owned())));

    // Twenty are shown in full, and the rest is counted.
    let h = harness().await;
    for _ in 0..21 {
        let mut exit = h.started().await;
        h.accepted(&mut exit, ExitStep::Cancelled).await;
        h.clock.advance(2 * DAY);
    }
    let entry = h.seen_by_an_ally().await;
    assert_eq!(states(&entry).len(), 20);
    assert_eq!(entry["exits_not_shown"], 1);
}

#[tokio::test]
async fn an_ally_sees_where_the_device_and_the_server_differ() {
    let h = harness().await;
    let mut hidden = Exit::new(LAPTOP);
    hidden.next(ExitStep::Declared, T0);
    h.beat(Some(hidden.report(true)), Vec::new()).await;
    // There is no exit to show, and still the difference.
    assert_eq!(h.seen_by_an_ally().await["exits"], json!([]));
    let differs = |word: &str| ("differs".to_owned(), json!(word));
    assert_eq!(h.comparison().await, differs("no_notice"));

    let h = harness().await;
    let exit = h.started().await;
    h.beat(Some(exit.report(false)), Vec::new()).await;
    assert_eq!(h.comparison().await, ("agrees".to_owned(), Value::Null));
    h.beat(Some(exit.report(true)), Vec::new()).await;
    assert_eq!(h.comparison().await, differs("receipt_missing"));
    let entry = h.seen_by_an_ally().await;
    assert_eq!(entry["comparison"]["without_server_since"], T0);
    h.beat(None, Vec::new()).await;
    assert_eq!(h.comparison().await, differs("not_reported"));
    let mut report = exit.report(false);
    report.exit_id = WRITTEN[0].to_owned();
    h.beat(Some(report), Vec::new()).await;
    assert_eq!(h.comparison().await, differs("unreadable"));
}

#[tokio::test]
async fn a_device_that_somebody_left_alone_is_never_shown_as_an_ordinary_release() {
    let h = harness().await;
    let policy = h.publish(1, &Value::Null);
    h.use_policy(1, &policy).await;
    let ready = async || {
        let (_, body) = h.get(Some(ALLY), "/api/v1/mod/readiness").await;
        body[0]["ready"].clone()
    };
    assert_eq!(ready().await, true);
    h.state
        .db
        .create_quorum_request(&QuorumRequestRecord {
            id: "quorum_1".to_owned(),
            device_id: LAPTOP.to_owned(),
            user_id: SAM.to_owned(),
            action: "unenroll".to_owned(),
            reason: String::new(),
            requested_by: ALLY.to_owned(),
            required_approvals: 2,
            status: "approved".to_owned(),
            grant_id: None,
            created_at: T0,
            expires_at: T0 + DAY,
            resolved_at: Some(T0),
        })
        .expect("request");

    let exit = h.finished().await;
    // Protection may have ended before the device says that it has.
    h.beat(Some(exit.report(false)), Vec::new()).await;
    assert_eq!(h.state_of_laptop(), ("healthy".to_owned(), false));
    assert_eq!(ready().await, false);
    let left_alone = || ("left_alone".to_owned(), "warn".to_owned());
    assert!(h.triage().await.contains(&left_alone()));

    h.claim_release(&exit).await;
    assert!(h.state_of_laptop().1);
    assert_eq!(h.state_for_an_ally().await, "left_after_the_wait");
    assert_eq!(h.triage().await, [left_alone()]);
    let left = json!({ "way": "after_the_wait", "refused_at": null });
    let (_, dashboard) = h.get(Some(ALLY), "/api/v1/mod/dashboard").await;
    let (_, devices) = h.get(Some(ALLY), "/api/v1/mod/devices").await;
    let path = format!("/api/v1/mod/devices/{LAPTOP}");
    let (_, device) = h.get(Some(ALLY), &path).await;
    assert_eq!(dashboard["devices"][0]["left_alone"], left);
    assert_eq!(devices[0]["left_alone"], left);
    assert_eq!(device["left_alone"], left);
    // The signatures of the key holders are not why its protection ended.
    let path = format!("/api/v1/mod/users/{SAM}/key-checks");
    let (_, checks) = h.get(Some(ALLY), &path).await;
    assert_eq!(checks["requests"][0]["state"], "lapsed");
}

#[tokio::test]
async fn leaving_without_the_server_looks_worse_than_waiting() {
    let h = harness().await;
    h.allow_without_server().await;
    let mut exit = Exit::new(LAPTOP);
    h.clock.advance(30 * DAY);
    h.accepted(&mut exit, ExitStep::Declared).await;
    h.accepted(&mut exit, ExitStep::Finished).await;
    h.claim_release(&exit).await;
    assert_eq!(h.state_for_an_ally().await, "left_without_server");
    let left = ("left_alone".to_owned(), "high".to_owned());
    assert_eq!(h.triage().await, [left]);
}

#[tokio::test]
async fn a_refused_exit_is_shown_as_refused_and_not_as_left() {
    let h = harness().await;
    let mut exit = h.started().await;
    h.clock.advance(DAY);
    h.step(&mut exit, ExitStep::Finished).await;
    let mut unknown = Exit::new(LAPTOP);
    unknown.next(ExitStep::Declared, T0);
    h.step(&mut unknown, ExitStep::Finished).await;
    let entry = h.seen_by_an_ally().await;
    assert_eq!(entry["exits"].as_array().map(Vec::len), Some(1));
    assert_eq!(entry["exits"][0]["state"], "refused");
    assert_eq!(entry["exits"][0]["refused_at"], T0 + DAY);
    let refused = |id: &str, reason: &str| json!({ "exit_id": id, "step": "finished", "reason": reason, "refused_at": T0 + DAY });
    let newest = &entry["refused_notices"][0];
    assert_eq!(*newest, refused(&unknown.id, "unknown_exit"));
    assert_eq!(entry["refused_notices"][1]["exit_id"], exit.id.as_str());
    let (_, device) = h
        .get(Some(ALLY), &format!("/api/v1/mod/devices/{LAPTOP}"))
        .await;
    assert!(device["left_alone"]["way"].is_null());
    assert!(
        !h.triage()
            .await
            .iter()
            .any(|(kind, _)| kind == "left_alone")
    );
}

#[tokio::test]
async fn a_device_that_key_holders_released_during_the_wait_did_not_leave_alone() {
    let h = harness().await;
    h.started().await;
    let now = h.now();
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(now))
        .expect("release");
    assert_eq!(h.state_for_an_ally().await, "released");
    let released = ("unenrolled".to_owned(), "info".to_owned());
    assert_eq!(h.triage().await, [released]);
}
