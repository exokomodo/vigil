//! What the server keeps of a report: nothing is lost when storing fails, severe events stay visible,
//! the audit log holds no text from a device or user, releases and MDM commands are recorded for what
//! they are, and a released device stays released.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    Challenge, DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, OfflineSecret,
    ProtectionTier, ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, device_short_id, sign_device_request, sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice, TamperEventRecord, UnlockGrantRecord};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::dns_gateway::GatewayWitness;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::refusals::WINDOW_SECS;
use vigil_server::{AppState, build_app, generate_master_key};

/// The Apple device identity that signs every MDM request in these tests.
static DEVICE_IDENTITY: LazyLock<MdmSigner> = LazyLock::new(MdmSigner::new);
const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const UDID: &str = "00008130-0011223344556677";
const DAY: u64 = 86_400;

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
    /// A session of the backup moderator.
    session: String,
    db_path: PathBuf,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Random bytes for a challenge.
fn four_bytes() -> [u8; 4] {
    let id = Uuid::new_v4();
    *id.as_bytes().first_chunk().expect("sixteen bytes")
}

fn seed(db: &Database, keypair: &DeviceKeypair) {
    db.create_user(SAM, SAM, None, T0).expect("user");
    for (id, role) in [(PRIMARY, "primary"), (BACKUP, "backup")] {
        db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
            .expect("moderator");
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    for id in [LAPTOP, PHONE] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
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

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    let db = Database::open(&db_path, generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    seed(&db, &keypair);
    let session = random();
    db.create_moderator_session(&session, BACKUP, T0, T0 + 30 * DAY)
        .expect("session");
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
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
        notifier,
        keypair,
        session,
        db_path,
        _dir: dir,
    }
}

fn event(kind: TamperEventKind, severity: TelemetrySeverity, metadata: Value) -> TelemetryEvent {
    TelemetryEvent {
        event_id: random(),
        ts: T0,
        severity,
        kind,
        metadata,
    }
}

fn minor() -> TelemetryEvent {
    event(
        TamperEventKind::BypassQuicAttempt,
        TelemetrySeverity::Info,
        json!({}),
    )
}

fn severe() -> TelemetryEvent {
    event(
        TamperEventKind::FirewallRuleTamper,
        TelemetrySeverity::HighTamper,
        json!({}),
    )
}

/// What the daemon reports when it releases itself with an offline code.
fn offline_release(counter: u32) -> [TelemetryEvent; 2] {
    [
        event(
            TamperEventKind::OfflineUnlockUsed,
            TelemetrySeverity::Warn,
            json!({ "action": "clean_unenroll", "action_code": 9, "challenge_counter": counter }),
        ),
        event(
            TamperEventKind::CleanUnenroll,
            TelemetrySeverity::Info,
            json!({ "mechanism": "offline_action_9" }),
        ),
    ]
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, headers, body.to_vec())
    }

    async fn moderator(&self, method: Method, path: &str, body: &Value) -> (HeaderMap, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, headers, body) = self.send(request).await;
        assert!(status.is_success(), "moderator request failed: {status}");
        (headers, serde_json::from_slice(&body).expect("json"))
    }

    async fn device_post(&self, device: &str, path: &str, body: Vec<u8>) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await.0
    }

    async fn report(&self, device: &str, events: &[TelemetryEvent]) -> StatusCode {
        let body = serde_json::to_vec(&json!({ "events": events })).expect("body");
        self.device_post(device, "/api/v1/events", body).await
    }

    async fn heartbeat(&self, seq: u64, events: &[TelemetryEvent]) -> StatusCode {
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
        };
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        let body = serde_json::to_vec(&signed).expect("body");
        self.device_post(LAPTOP, "/api/v1/heartbeat", body).await
    }

    /// Ask for an offline code for `device` that answers a challenge of `issuer`.
    async fn request_code(&self, device: &str, issuer: &str, action: &str) -> StatusCode {
        let challenge = Challenge::new(device_short_id(issuer), 4, four_bytes());
        let body = json!({ "challenge": challenge.encode(), "action": action });
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/mod/devices/{device}/offline-code"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await.0
    }

    /// Release the laptop with an offline code.
    async fn release_laptop(&self) {
        self.generate_code(LAPTOP, "clean_unenroll", 4).await;
        let status = self.report(LAPTOP, &offline_release(4)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(self.device(LAPTOP).deadman_state, "unenrolled");
    }

    async fn generate_code(&self, device: &str, action: &str, counter: u32) {
        let challenge = Challenge::new(device_short_id(device), counter, four_bytes());
        self.moderator(
            Method::POST,
            &format!("mod/devices/{device}/offline-code"),
            &json!({ "challenge": challenge.encode(), "action": action }),
        )
        .await;
    }

    fn sql(&self, statement: &str) {
        let db = rusqlite::Connection::open(&self.db_path).expect("open");
        db.execute_batch(statement).expect("statement");
    }

    /// Everything stored, oldest first.
    fn stored(&self) -> Vec<TamperEventRecord> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 1_000);
        let mut events = events.expect("events");
        events.reverse();
        events
    }

    fn stored_kinds(&self) -> Vec<String> {
        self.stored().into_iter().map(|e| e.kind).collect()
    }

    fn device(&self, id: &str) -> vigil_server::db::DeviceRecord {
        self.state.db.get_device(id).expect("db").expect("device")
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries
            .iter()
            .filter(|e| e.action == action)
            .map(|e| serde_json::from_str(&e.details_json).expect("details"))
            .collect()
    }

    /// Enroll the phone in MDM and return the query that authenticates its requests.
    fn enroll_mdm(&self) -> String {
        let secret = random();
        let db = &self.state.db;
        db.create_mdm_enrollment_secret(&secret, PHONE, PRIMARY, T0)
            .expect("secret");
        let record = db
            .find_mdm_enrollment_secret(&secret, PHONE)
            .expect("find")
            .expect("record");
        db.authenticate_mdm_enrollment(&record, UDID, "topic", T0)
            .expect("enroll");
        format!("device_id={PHONE}&secret={secret}")
    }

    async fn mdm(&self, path: &str, query: &str, fields: &[(&str, &str)]) -> (StatusCode, String) {
        let mut body = "<plist version=\"1.0\"><dict>".to_owned();
        for (key, value) in fields {
            let _ = write!(body, "<key>{key}</key><string>{value}</string>");
        }
        body.push_str("</dict></plist>");
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/mdm/{path}?{query}"))
            .header(MDM_SIGNATURE, DEVICE_IDENTITY.sign(body.as_bytes()))
            .body(Body::from(body))
            .expect("request");
        let (status, _, body) = self.send(request).await;
        (status, String::from_utf8(body).expect("text"))
    }
}

/// Makes storing any event of this kind fail until [`REPAIR`] runs.
const BREAK: &str = "CREATE TRIGGER broken BEFORE INSERT ON tamper_events
    WHEN NEW.kind IN ('FIREWALL_RULE_TAMPER', 'CRITICAL_DEADMAN', 'MDM_PROFILE_REMOVED',
        'GATEWAY_WITNESS_MISSING')
    BEGIN SELECT RAISE(ABORT, 'broken'); END;";
const REPAIR: &str = "DROP TRIGGER broken;";

#[tokio::test]
async fn a_heartbeat_whose_events_cannot_all_be_stored_can_be_sent_again() {
    let h = harness();
    let batch = [minor(), severe(), minor()];
    h.sql(BREAK);
    let status = h.heartbeat(1, &batch).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(h.stored().len(), 0);
    assert_eq!(h.device(LAPTOP).last_heartbeat_seq, 0);
    assert_eq!(h.device(LAPTOP).last_heartbeat_at, None);
    assert_eq!(h.notifier.snapshot(), []);

    h.sql(REPAIR);
    assert_eq!(h.heartbeat(1, &batch).await, StatusCode::OK);
    assert_eq!(h.stored().len(), 3);
    assert_eq!(h.device(LAPTOP).last_heartbeat_seq, 1);
    assert_eq!(h.notifier.snapshot().len(), 1);

    // An accepted sequence number is still accepted only once.
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::CONFLICT);
    assert_eq!(h.stored_kinds()[3], "CLOCK_TAMPER");
    assert_eq!(h.device(LAPTOP).deadman_state, "tamper_suspected");
}

#[tokio::test]
async fn a_batch_of_events_is_stored_whole_or_not_at_all() {
    let h = harness();
    let warning = event(
        TamperEventKind::BypassDohAttempt,
        TelemetrySeverity::Warn,
        json!({}),
    );
    let batch = [warning, severe()];
    h.sql(BREAK);
    let status = h.report(LAPTOP, &batch).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(h.stored().len(), 0);
    assert_eq!(h.notifier.snapshot(), []);

    h.sql(REPAIR);
    assert_eq!(h.report(LAPTOP, &batch).await, StatusCode::OK);
    assert_eq!(h.stored().len(), 2);
    assert_eq!(h.notifier.snapshot().len(), 2);
}

#[tokio::test]
async fn an_overdue_device_is_reported_by_a_later_sweep_if_the_first_cannot_store_it() {
    let h = harness();
    h.clock.advance(3_601);
    h.sql(BREAK);
    sweep_deadman_switch(&h.state).await.expect_err("broken");
    assert_eq!(h.device(LAPTOP).deadman_state, "unknown");
    assert_eq!(h.notifier.snapshot(), []);

    h.sql(REPAIR);
    let transitions = sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(transitions.len(), 2);
    assert_eq!(h.stored_kinds(), ["CRITICAL_DEADMAN", "CRITICAL_DEADMAN"]);
    assert_eq!(h.notifier.snapshot().len(), 2);
}

#[tokio::test]
async fn an_mdm_check_out_that_cannot_be_stored_can_be_sent_again() {
    let h = harness();
    let query = h.enroll_mdm();
    let check_out = [("MessageType", "CheckOut"), ("UDID", UDID)];
    h.sql(BREAK);
    let (status, _) = h.mdm("checkin", &query, &check_out).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    h.sql(REPAIR);
    let (status, _) = h.mdm("checkin", &query, &check_out).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.stored_kinds(), ["MDM_PROFILE_REMOVED"]);
    assert_eq!(h.notifier.snapshot().len(), 1);
}

#[tokio::test]
async fn severe_events_stay_visible_whatever_number_of_minor_ones_follows() {
    let h = harness();
    let tamper = severe();
    let digest_path = format!("mod/users/{SAM}/digest");
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::OK);
    h.clock.set(T0 + DAY);
    assert_eq!(
        h.report(PHONE, std::slice::from_ref(&tamper)).await,
        StatusCode::OK
    );
    h.clock.set(T0 + 3 * DAY);
    let flood: Vec<_> = (0..600).map(|_| minor()).collect();
    assert_eq!(h.report(LAPTOP, &flood).await, StatusCode::OK);

    let shows_tamper = |events: &Value| {
        let events = events.as_array().expect("events");
        events
            .iter()
            .filter(|e| e["kind"] == "FIREWALL_RULE_TAMPER")
            .count()
    };
    let (headers, events) = h.moderator(Method::GET, "mod/events", &json!({})).await;
    assert_eq!(shows_tamper(&events), 1);
    assert_eq!(events.as_array().expect("events").len(), 201);
    assert_eq!(headers["x-events-not-shown"], "400");
    assert_eq!(headers["x-severe-events-not-shown"], "0");

    let (_, dashboard) = h.moderator(Method::GET, "mod/dashboard", &json!({})).await;
    assert_eq!(shows_tamper(&dashboard["recent_events"]), 1);
    assert_eq!(dashboard["events_not_shown"], 500);
    assert_eq!(dashboard["severe_events_not_shown"], 0);

    let (_, digest) = h.moderator(Method::GET, &digest_path, &json!({})).await;
    assert_eq!(digest["window"]["tamper_event_count"], 601);
    assert_eq!(digest["window"]["high_tamper_count"], 1);
    assert_eq!(digest["clean_streak_days"], 2);
}

#[tokio::test]
async fn severe_events_beyond_the_limit_are_counted() {
    let h = harness();
    let batch: Vec<_> = (0..250).map(|_| severe()).collect();
    assert_eq!(h.report(LAPTOP, &batch).await, StatusCode::OK);
    let (headers, events) = h.moderator(Method::GET, "mod/events", &json!({})).await;
    assert_eq!(events.as_array().expect("events").len(), 200);
    assert_eq!(headers["x-events-not-shown"], "50");
    assert_eq!(headers["x-severe-events-not-shown"], "50");
}

fn unenroll_grant(id: &str) -> UnlockGrantRecord {
    UnlockGrantRecord {
        id: id.to_owned(),
        device_id: LAPTOP.to_owned(),
        moderator_id: PRIMARY.to_owned(),
        scope_json: serde_json::to_string(&GrantScope::Unenroll).expect("scope"),
        reason: "test".to_owned(),
        not_before: T0,
        expires_at: T0 + 600,
        payload_jcs: "{}".to_owned(),
        moderator_key_id: random(),
        signature_b64: String::new(),
        revoked_at: None,
        created_at: T0,
    }
}

#[tokio::test]
async fn the_audit_log_holds_no_text_from_a_device_or_user() {
    let h = harness();
    // Spaces keep it from looking like an identifier.
    let typed = format!("typed {} text", random());
    let text = typed.as_str();

    h.moderator(Method::POST, "mod/users", &json!({ "display_name": text }))
        .await;
    let enrollment = random();
    h.state
        .db
        .create_enrollment_token(&enrollment, SAM, PRIMARY, "TIER_2_HARDENED", T0 + 60)
        .expect("token");
    let body = json!({
        "enrollment_token": enrollment,
        "device_name": text,
        "platform": text,
        "device_pk_b64": h.keypair.public_key().to_base64url(),
    });
    h.moderator(Method::POST, "enroll", &body).await;

    let request = json!({ "requested_scope": text, "requested_ttl_s": 60, "user_reason": text });
    let status = h
        .device_post(
            LAPTOP,
            "/api/v1/access-requests",
            request.to_string().into(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let query = h.enroll_mdm();
    let message = |kind| {
        [
            ("MessageType", kind),
            ("UDID", UDID),
            ("Topic", text),
            ("PushMagic", text),
            ("Token", text),
        ]
    };
    for kind in ["Authenticate", "TokenUpdate"] {
        let (status, _) = h.mdm("checkin", &query, &message(kind)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let answer = [
        ("Status", "Acknowledged"),
        ("UDID", UDID),
        ("CommandUUID", text),
    ];
    assert_eq!(h.mdm("connect", &query, &answer).await.0, StatusCode::OK);
    let (status, _) = h.mdm("checkin", &query, &message("CheckOut")).await;
    assert_eq!(status, StatusCode::OK);

    let grant = unenroll_grant("grt_1");
    h.state.db.insert_unlock_grant(&grant).expect("grant");
    let claim = |metadata| {
        event(
            TamperEventKind::CleanUnenroll,
            TelemetrySeverity::Info,
            metadata,
        )
    };
    let mut conflicting = severe();
    conflicting.metadata = json!({ "note": text });
    let mut first = severe();
    first.event_id.clone_from(&conflicting.event_id);
    let events = [
        claim(json!({ "grant_id": text, "note": text })),
        event(
            TamperEventKind::CriticalDeadman,
            TelemetrySeverity::Info,
            json!({ "note": text }),
        ),
        first,
        conflicting,
        claim(json!({ "grant_id": "grt_1", "note": text })),
    ];
    assert_eq!(h.report(LAPTOP, &events).await, StatusCode::OK);

    for action in [
        "USER_CREATED",
        "DEVICE_ENROLLED",
        "ACCESS_REQUEST_SUBMITTED",
        "MDM_AUTHENTICATE",
        "MDM_TOKEN_UPDATE",
        "MDM_COMMAND_RESPONSE",
        "MDM_PROFILE_REMOVED",
        "CLEAN_UNENROLL_REJECTED",
        "EVENT_KIND_REJECTED",
        "EVENT_ID_CONFLICT",
        "CLEAN_UNENROLL",
    ] {
        assert_eq!(h.audited(action).len(), 1, "{action}");
    }
    assert_eq!(h.audited("CLEAN_UNENROLL")[0]["grant_id"], "grt_1");
    for entry in h.state.db.list_audit_log(1_000).expect("audit") {
        let fields = [
            Some(&entry.details_json),
            entry.target_id.as_ref(),
            Some(&entry.actor_id),
        ];
        let clean = fields.into_iter().flatten().all(|f| !f.contains(text));
        assert!(clean, "{} holds supplied text", entry.action);
    }
}

#[tokio::test]
async fn a_release_by_a_generated_offline_code_is_accepted_once() {
    let h = harness();
    h.generate_code(LAPTOP, "clean_unenroll", 4).await;
    let report = offline_release(4);
    h.clock.advance(3_000);
    assert_eq!(h.report(LAPTOP, &report).await, StatusCode::OK);
    let laptop = h.device(LAPTOP);
    assert_eq!(laptop.deadman_state, "unenrolled");
    assert_eq!(laptop.unenrolled_at, Some(T0 + 3_000));
    let accepted = ["OFFLINE_UNLOCK_USED", "CLEAN_UNENROLL"];
    assert_eq!(h.stored_kinds(), accepted);
    let audited = h.audited("CLEAN_UNENROLL");
    assert_eq!(audited.len(), 1);
    assert!(audited[0]["offline_release_code_id"].is_string());

    // Repeating the report, or reporting another release, changes nothing.
    for later in [report, offline_release(4)] {
        assert_eq!(h.report(LAPTOP, &later).await, StatusCode::FORBIDDEN);
        assert_eq!(h.stored_kinds(), accepted);
    }
    assert_eq!(h.device(LAPTOP).deadman_state, "unenrolled");
}

#[tokio::test]
async fn a_generated_offline_code_supports_one_release_only() {
    let h = harness();
    h.generate_code(LAPTOP, "clean_unenroll", 4).await;
    let consume = || {
        h.state
            .db
            .in_transaction(|tx| tx.consume_offline_release_code(LAPTOP, T0, T0))
            .expect("consume")
    };
    let [used, _] = offline_release(4);
    assert_eq!(h.report(LAPTOP, &[used]).await, StatusCode::OK);
    assert!(consume().is_some());
    assert_eq!(consume(), None);
}

#[tokio::test]
async fn a_code_is_generated_only_for_a_challenge_of_the_same_device() {
    let h = harness();
    for action in ["clean_unenroll", "pause_1h"] {
        let status = h.request_code(LAPTOP, PHONE, action).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.audited("OFFLINE_CODE_GENERATED").len(), 0);
    // Nothing was recorded that could support a release.
    let release = offline_release(4);
    assert_eq!(h.report(LAPTOP, &release).await, StatusCode::OK);
    assert_eq!(h.device(LAPTOP).unenrolled_at, None);

    let status = h.request_code(LAPTOP, LAPTOP, "clean_unenroll").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.audited("OFFLINE_CODE_GENERATED").len(), 1);
}

#[tokio::test]
async fn a_released_device_stays_released_and_its_reports_are_recorded_once() {
    let h = harness();
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::OK);
    h.release_laptop().await;
    let released = h.device(LAPTOP);
    let (events, alerts) = (h.stored().len(), h.notifier.snapshot().len());

    // The second heartbeat repeats an accepted sequence number.
    for seq in [2, 1] {
        assert_eq!(h.heartbeat(seq, &[severe()]).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(h.report(LAPTOP, &[severe()]).await, StatusCode::FORBIDDEN);
    let laptop = h.device(LAPTOP);
    assert_eq!(laptop.deadman_state, "unenrolled");
    assert_eq!(laptop.unenrolled_at, released.unenrolled_at);
    assert_eq!(laptop.last_heartbeat_seq, 1);
    assert_eq!(h.stored().len(), events);
    assert_eq!(h.notifier.snapshot().len(), alerts);
    assert_eq!(h.audited("RELEASED_DEVICE_REFUSED"), [json!({})]);

    // The others are counted, and the count is recorded when the hour is over.
    h.state.refusals.summarize(&h.state.db, T0 + WINDOW_SECS);
    let audited = h.audited("RELEASED_DEVICE_REFUSED");
    assert_eq!(audited, [json!({ "further_refusals": 2 }), json!({})]);

    // Other devices of the same user still report.
    assert_eq!(h.report(PHONE, &[minor()]).await, StatusCode::OK);
}

#[tokio::test]
async fn nothing_but_enrolling_again_changes_the_state_of_a_released_device() {
    let h = harness();
    h.release_laptop().await;
    for state in ["healthy", "degraded", "travel", "missing"] {
        let changed = h.state.db.set_device_deadman_state(LAPTOP, state, None);
        assert!(!changed.expect("update"), "{state}");
    }
    h.clock.advance(DAY);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(h.device(LAPTOP).deadman_state, "unenrolled");
    assert_eq!(h.device(PHONE).deadman_state, "missing");
}

#[tokio::test]
async fn a_released_device_that_an_earlier_version_revived_is_released_after_an_upgrade() {
    let h = harness();
    h.release_laptop().await;
    let revived = format!("UPDATE devices SET deadman_state = 'healthy' WHERE id = '{LAPTOP}';");
    h.sql(&revived);
    let db = Database::open(&h.db_path, generate_master_key()).expect("reopen");
    let state = |id| {
        db.get_device(id)
            .expect("db")
            .expect("device")
            .deadman_state
    };
    assert_eq!(state(LAPTOP), "unenrolled");
    assert_eq!(state(PHONE), "unknown");
}

#[tokio::test]
async fn a_device_without_a_heartbeat_is_not_healthy_after_an_upgrade() {
    let h = harness();
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::OK);
    h.sql("UPDATE devices SET deadman_state = 'healthy';");
    let db = Database::open(&h.db_path, generate_master_key()).expect("reopen");
    let devices = db.list_devices(None).expect("devices");
    let state = |id| {
        let device = devices.iter().find(|d| d.id == id).expect("device");
        device.deadman_state.as_str()
    };
    assert_eq!(state(LAPTOP), "healthy");
    assert_eq!(state(PHONE), "unknown");
}

#[tokio::test]
async fn what_no_device_has_reported_is_unknown_in_the_digest() {
    let h = harness();
    let digest_path = format!("mod/users/{SAM}/digest");
    h.clock.set(T0 + 2 * DAY);
    let (_, digest) = h.moderator(Method::GET, &digest_path, &json!({})).await;
    assert_eq!(digest["clean_streak_days"], Value::Null);
    assert_eq!(digest["protection_score"], Value::Null);
    assert_eq!(digest["window"]["healthy_device_count"], 0);
    let triage = digest["triage"].as_array().expect("triage");
    assert_eq!(triage.len(), 2);
    for item in triage {
        let headline = item["headline"].as_str().expect("headline");
        assert!(
            headline.ends_with("has not reported since it was enrolled"),
            "{headline}"
        );
        assert_eq!(item["severity"], "warn");
    }

    // The phone still has not reported, so it lowers the score like a degraded device.
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::OK);
    let (_, digest) = h.moderator(Method::GET, &digest_path, &json!({})).await;
    assert_eq!(digest["clean_streak_days"], 2);
    assert_eq!(digest["protection_score"], 85);
    assert_eq!(digest["window"]["healthy_device_count"], 1);
    assert_eq!(digest["triage"].as_array().map(Vec::len), Some(1));

    // A streak of no days is a number, not an unknown.
    assert_eq!(h.report(PHONE, &[severe()]).await, StatusCode::OK);
    let (_, digest) = h.moderator(Method::GET, &digest_path, &json!({})).await;
    assert_eq!(digest["clean_streak_days"], 0);
    assert_eq!(digest["protection_score"], 75);
}

#[tokio::test]
async fn a_silent_gateway_device_is_reported_by_a_later_sweep_if_the_first_cannot_store_it() {
    let h = harness();
    GatewayWitness::enroll_home_device(&h.state.db, LAPTOP, 600, Some(T0)).expect("witness");
    h.clock.advance(1_200);
    assert_eq!(h.heartbeat(1, &[]).await, StatusCode::OK);
    let marked = || {
        let witness = h.state.db.get_gateway_witness(LAPTOP).expect("db");
        witness.expect("witness").last_alerted_at
    };
    h.sql(BREAK);
    GatewayWitness::sweep(&h.state).await.expect_err("broken");
    assert_eq!(marked(), None);
    assert_eq!(h.stored().len(), 0);
    assert_eq!(h.notifier.snapshot(), []);

    h.sql(REPAIR);
    assert_eq!(
        GatewayWitness::sweep(&h.state).await.expect("sweep").len(),
        1
    );
    assert_eq!(marked(), Some(T0 + 1_200));
    assert_eq!(h.stored_kinds(), ["GATEWAY_WITNESS_MISSING"]);
    assert_eq!(h.audited("GATEWAY_WITNESS_MISSING").len(), 1);
    assert_eq!(h.notifier.snapshot().len(), 1);
    // It is reported once.
    assert_eq!(
        GatewayWitness::sweep(&h.state).await.expect("sweep").len(),
        0
    );
}

#[tokio::test]
async fn an_offline_release_without_a_matching_recent_code_is_recorded_as_such() {
    // (device, action and counter of the generated code, seconds until the report, issuer's role then)
    let cases = [
        (LAPTOP, "pause_24h", 4, 60, "backup"),
        (LAPTOP, "clean_unenroll", 3, 60, "backup"),
        (PHONE, "clean_unenroll", 4, 60, "backup"),
        (LAPTOP, "clean_unenroll", 4, DAY + 1, "backup"),
        (LAPTOP, "clean_unenroll", 4, 60, "viewer"),
    ];
    for (device, action, counter, delay, role) in cases {
        let h = harness();
        h.generate_code(device, action, counter).await;
        h.state
            .db
            .assign_moderator(BACKUP, SAM, role, T0)
            .expect("assign");
        h.clock.advance(delay);
        let status = h.report(LAPTOP, &offline_release(4)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.device(LAPTOP).deadman_state, "tamper_suspected");
        assert_eq!(h.device(LAPTOP).unenrolled_at, None);

        let stored = h.stored();
        assert_eq!(stored[1].kind, "UNINSTALL_ATTEMPT");
        assert_eq!(stored[1].severity, "HIGH_TAMPER");
        let metadata: Value = serde_json::from_str(&stored[1].metadata_json).expect("metadata");
        let reason = "offline_release_without_matching_generated_code";
        assert_eq!(metadata["reason"], reason);
        assert_eq!(h.audited("CLEAN_UNENROLL_REJECTED")[0]["reason"], reason);
    }
}

#[tokio::test]
async fn a_generated_offline_code_supports_only_a_report_of_using_it() {
    let h = harness();
    h.generate_code(LAPTOP, "clean_unenroll", 4).await;
    let [used, release] = offline_release(4);
    // A release that names a grant is judged by that grant.
    let mut online = release.clone();
    online.event_id = random();
    online.metadata = json!({ "mechanism": "offline_action_9", "grant_id": "grt_unknown" });
    let status = h.report(LAPTOP, &[release, used, online]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.stored_kinds(),
        [
            "UNINSTALL_ATTEMPT",
            "OFFLINE_UNLOCK_USED",
            "UNINSTALL_ATTEMPT"
        ]
    );
    assert_eq!(h.device(LAPTOP).unenrolled_at, None);
}

#[tokio::test]
async fn a_database_from_before_offline_release_codes_gains_the_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let keypair = DeviceKeypair::generate();
    seed(&Database::open(&path, key).expect("db"), &keypair);
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute_batch("DROP TABLE offline_release_codes;")
        .expect("drop");

    let db = Database::open(&path, key).expect("reopen");
    let found = db.in_transaction(|tx| tx.consume_offline_release_code(LAPTOP, T0, T0));
    assert_eq!(found.expect("query"), None);
    assert!(db.get_device(LAPTOP).expect("db").is_some());
}

#[tokio::test]
async fn an_mdm_command_is_delivered_only_while_its_issuer_may_act() {
    let h = harness();
    let query = h.enroll_mdm();
    let commands = [("CMD-1", BACKUP), ("CMD-2", PRIMARY), ("CMD-3", BACKUP)];
    for (id, moderator) in commands {
        let payload = format!("<{id}/>");
        h.state
            .db
            .enqueue_mdm_command(id, UDID, "DeviceLock", &payload, Some(moderator), T0)
            .expect("queue");
    }
    let set_role = |role| {
        let assigned = h.state.db.assign_moderator(BACKUP, SAM, role, T0);
        assigned.expect("assign");
    };
    let idle = [("Status", "Idle"), ("UDID", UDID)];
    assert_eq!(h.mdm("connect", &query, &idle).await.1, "<CMD-1/>");
    // The device postpones the command, and the issuer loses the role before it asks again.
    let not_now = [
        ("Status", "NotNow"),
        ("UDID", UDID),
        ("CommandUUID", "CMD-1"),
    ];
    assert_eq!(h.mdm("connect", &query, &not_now).await.0, StatusCode::OK);
    set_role("viewer");

    assert_eq!(h.mdm("connect", &query, &idle).await.1, "<CMD-2/>");
    let nothing = (StatusCode::OK, String::new());
    assert_eq!(h.mdm("connect", &query, &idle).await, nothing);

    let commands = h.state.db.list_mdm_commands(UDID, 10).expect("commands");
    let states: Vec<_> = commands
        .iter()
        .rev()
        .map(|c| (c.status.as_str(), c.completed_at))
        .collect();
    let cancelled = ("cancelled", Some(T0));
    assert_eq!(states, [cancelled, ("sent", None), cancelled]);
    let audited = h.audited("MDM_COMMAND_NOT_DELIVERED");
    assert_eq!(audited.len(), 2);
    for details in audited {
        assert_eq!(details["queued_by"], BACKUP);
        assert_eq!(details["reason"], "issuer_has_no_acting_role");
    }

    // A command that was given up stays that way.
    set_role("backup");
    assert_eq!(h.mdm("connect", &query, &idle).await.1, "");
}
