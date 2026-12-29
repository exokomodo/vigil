//! No route that a device or a user can write to stores image data, and an event that carried some is
//! still recorded.

mod cosigned;
#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::path::Path;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HEARTBEAT_DOMAIN_PREFIX, HealthFlags, HeartbeatPayload, OfflineSecret,
    ProtectionTier, ServerKeypair, TamperEventKind, TelemetryCounters, TelemetryEvent,
    TelemetrySeverity, canonicalize_value, contains_signing_key, sign_device_request,
    sign_heartbeat,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, TamperEventRecord};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

/// The Apple device identity that signs every MDM request in these tests.
static DEVICE_IDENTITY: LazyLock<MdmSigner> = LazyLock::new(MdmSigner::new);
const T0: u64 = 1_797_600_000;
const ALLY: &str = "mod_ally";
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
const UDID: &str = "00008130-0011223344556677";

struct Harness {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    app: Router,
    session: String,
    mdm_secret: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    let (session, mdm_secret) = (random(), random());
    db.create_moderator(ALLY, ALLY, ALLY, &random(), &random(), &random(), T0)
        .expect("moderator");
    db.create_moderator_session(&session, ALLY, T0, T0 + 86_400)
        .expect("session");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    db.create_mdm_enrollment_secret(&mdm_secret, LAPTOP, ALLY, T0)
        .expect("mdm secret");

    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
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
        session,
        mdm_secret,
    }
}

/// The bytes of a picture that no other test uses: a PNG header, then noise.
fn picture() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    for _ in 0..8 {
        bytes.extend(Uuid::new_v4().into_bytes());
    }
    bytes
}

/// `picture` in every form that a client might plausibly send.
fn forms(picture: &[u8]) -> Vec<Value> {
    let base64 = STANDARD.encode(picture);
    let raw = &picture[18..];
    vec![
        json!({ "screenshot": base64 }),
        json!({ "nested": [{ "deeper": { "value": URL_SAFE_NO_PAD.encode(picture) } }] }),
        json!({ "url": format!("data:image/png;base64,{base64}") }),
        json!({ "lines": format!("{}\n{}", &base64[..76], &base64[76..]) }),
        json!({ "content_type": "image/png", "body": base64 }),
        json!({ "format_without_header": STANDARD.encode(raw.repeat(4)) }),
        json!({ "serialized_vec": picture }),
        json!({ base64.clone(): 1 }),
        Value::from(base64),
    ]
}

/// Whether `text` holds a piece of `picture` in base64, hex or as a list of numbers.
fn holds_piece_of(text: &str, picture: &[u8]) -> bool {
    let piece = &picture[96..114];
    let numbers = json!(piece).to_string();
    [
        STANDARD.encode(piece),
        URL_SAFE_NO_PAD.encode(piece),
        numbers.trim_matches(['[', ']']).to_owned(),
    ]
    .iter()
    .any(|form| text.contains(form.as_str()))
}

/// Every value in every table, as `table.column` and text.
fn dump(database: &Path) -> Vec<(String, String)> {
    let conn = Connection::open(database).expect("open");
    let mut tables = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .expect("tables");
    let tables: Vec<String> = tables
        .query_map([], |r| r.get(0))
        .expect("tables")
        .collect::<Result<_, _>>()
        .expect("tables");
    let mut values = Vec::new();
    for table in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .expect("select");
        let columns: Vec<String> = stmt
            .column_names()
            .map(|column| format!("{table}.{column}"))
            .collect();
        let mut rows = stmt.query([]).expect("rows");
        while let Some(row) = rows.next().expect("row") {
            for (i, column) in columns.iter().enumerate() {
                if let ValueRef::Text(bytes) | ValueRef::Blob(bytes) =
                    row.get_ref(i).expect("value")
                {
                    let text = String::from_utf8_lossy(bytes).into_owned();
                    values.push((column.clone(), text));
                }
            }
        }
    }
    values
}

fn event(id: &str, kind: TamperEventKind, metadata: Value) -> TelemetryEvent {
    TelemetryEvent {
        event_id: id.to_owned(),
        ts: T0,
        severity: TelemetrySeverity::Warn,
        kind,
        metadata,
    }
}

fn payload(seq: u64, events: Vec<TelemetryEvent>) -> HeartbeatPayload {
    HeartbeatPayload {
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
        health_flags: HealthFlags::default(),
        counters_since_last: TelemetryCounters::default(),
        events,
        usage: None,
        one_use_grants: None,
        solo_exit: None,
    }
}

fn metadata(record: &TamperEventRecord) -> Value {
    serde_json::from_str(&record.metadata_json).expect("metadata")
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, String) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn post_as_device(&self, path: &str, body: &Value) -> (StatusCode, String) {
        let body = serde_json::to_vec(body).expect("body");
        let signature = sign_device_request(&self.keypair, "POST", path, T0, &body);
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    async fn heartbeat(&self, payload: HeartbeatPayload) {
        let signed = sign_heartbeat(payload, &self.keypair).expect("sign");
        let body = serde_json::to_value(&signed).expect("json");
        let (status, answer) = self.post_as_device("/api/v1/heartbeat", &body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    async fn mdm(&self, route: &str, fields: &str) -> (StatusCode, String) {
        let xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
             <key>UDID</key><string>{UDID}</string>{fields}</dict></plist>"
        );
        let request = Request::put(format!(
            "/api/v1/mdm/{route}?device_id={LAPTOP}&secret={}",
            self.mdm_secret
        ))
        .header(MDM_SIGNATURE, DEVICE_IDENTITY.sign(xml.as_bytes()))
        .body(Body::from(xml))
        .expect("request");
        self.send(request).await
    }

    /// Everything stored, oldest first.
    fn stored(&self) -> Vec<TamperEventRecord> {
        let db = &self.state.db;
        let mut events = db.list_tamper_events_for_user(SAM, 100).expect("events");
        events.reverse();
        events
    }

    fn audited(&self) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(200).expect("audit");
        entries
            .iter()
            .filter(|e| e.action == "IMAGE_DATA_REMOVED")
            .map(|e| serde_json::from_str(&e.details_json).expect("details"))
            .collect()
    }

    fn assert_nothing_holds(&self, picture: &[u8]) {
        let values = dump(&self.dir.path().join("vigil.db"));
        assert!(values.iter().any(|(column, _)| column == "devices.id"));
        let columns: Vec<_> = values
            .iter()
            .filter(|(_, text)| holds_piece_of(text, picture))
            .map(|(column, _)| column)
            .collect();
        assert!(columns.is_empty(), "image data in {columns:?}");
        for alert in self.notifier.snapshot() {
            let sent = serde_json::to_string(&alert).expect("alert");
            assert!(!holds_piece_of(&sent, picture), "image data in an alert");
        }
    }
}

#[tokio::test]
async fn an_event_is_kept_and_alerted_without_the_image_it_carried() {
    let picture = picture();
    for form in forms(&picture) {
        assert!(holds_piece_of(&form.to_string(), &picture), "{form}");
        for by_heartbeat in [true, false] {
            let h = harness();
            let doh = |id, target| {
                let kind = TamperEventKind::BypassDohAttempt;
                event(id, kind, json!({ "target": target }))
            };
            let batch = vec![
                doh("evt_1", "first.example"),
                event("evt_2", TamperEventKind::FirewallRuleTamper, form.clone()),
                doh("evt_3", "last.example"),
            ];
            if by_heartbeat {
                h.heartbeat(payload(1, batch)).await;
            } else {
                let body = json!({ "events": batch });
                let (status, _) = h.post_as_device("/api/v1/events", &body).await;
                assert_eq!(status, StatusCode::OK);
            }

            let stored = h.stored();
            let kinds: Vec<_> = stored.iter().map(|e| e.kind.as_str()).collect();
            assert_eq!(
                kinds,
                [
                    "BYPASS_DOH_ATTEMPT",
                    "FIREWALL_RULE_TAMPER",
                    "BYPASS_DOH_ATTEMPT"
                ]
            );
            assert_eq!(stored[1].severity, "HIGH_TAMPER");
            assert!(
                stored[1]
                    .metadata_json
                    .contains(r#""removed":"image_data""#),
                "{form} became {}",
                stored[1].metadata_json
            );
            assert_eq!(metadata(&stored[0]), json!({ "target": "first.example" }));
            assert_eq!(metadata(&stored[2]), json!({ "target": "last.example" }));
            // The last event is of the same kind as the first, so its alert is counted and not sent.
            let alerts = h.notifier.snapshot();
            let alerted: Vec<_> = alerts.iter().map(|a| a.kind.as_str()).collect();
            assert_eq!(alerted, ["BYPASS_DOH_ATTEMPT", "FIREWALL_RULE_TAMPER"]);

            let audited = h.audited();
            assert_eq!(audited.len(), 1);
            assert_eq!(audited[0]["source"], "events");
            assert!(audited[0]["bytes"].as_u64() > Some(0));
            h.assert_nothing_holds(&picture);
        }
    }
}

#[tokio::test]
async fn no_way_of_recording_an_event_keeps_the_image() {
    let picture = picture();
    let base64 = STANDARD.encode(&picture);
    let with_image = json!({ "body": base64 });
    let h = harness();
    let doh = TamperEventKind::BypassDohAttempt;

    let mut unknown =
        serde_json::to_value(event("evt_new", doh, with_image.clone())).expect("json");
    unknown["kind"] = "FUTURE_KIND".into();
    let mut unknown_again = unknown.clone();
    unknown_again["ts"] = (T0 + 1).into();
    let known = |id: &str, kind, metadata: &Value| {
        serde_json::to_value(event(id, kind, metadata.clone())).expect("json")
    };
    let events = json!([
        unknown,
        unknown_again,
        known("evt_refused", TamperEventKind::CriticalDeadman, &with_image),
        known("evt_release", TamperEventKind::CleanUnenroll, &with_image),
        known("evt_same", doh, &json!({})),
        known("evt_same", doh, &with_image),
        known(&base64, doh, &json!({ "target": "first.example" })),
        known(&base64, doh, &json!({ "target": "first.example" })),
    ]);

    let mut heartbeat = serde_json::to_value(payload(1, Vec::new())).expect("json");
    heartbeat["events"] = events;
    let canonical = canonicalize_value(&heartbeat).expect("canonical");
    let digest = <sha2::Sha256 as sha2::Digest>::digest(canonical.as_bytes());
    let message = [HEARTBEAT_DOMAIN_PREFIX, &digest[..]].concat();
    heartbeat["signature_ed25519"] = h.keypair.sign_raw(&message).into();
    let (status, _) = h.post_as_device("/api/v1/heartbeat", &heartbeat).await;
    assert_eq!(status, StatusCode::OK);

    let stored = h.stored();
    let kinds: Vec<_> = stored.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "FUTURE_KIND",
            "FUTURE_KIND",
            "UNINSTALL_ATTEMPT",
            "UNINSTALL_ATTEMPT",
            "BYPASS_DOH_ATTEMPT",
            "BYPASS_DOH_ATTEMPT",
            "BYPASS_DOH_ATTEMPT",
            "BYPASS_DOH_ATTEMPT",
        ]
    );
    let audited = h.audited();
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["values"], 7);
    assert_eq!(audited[0]["bytes"], 7 * base64.len());
    h.assert_nothing_holds(&picture);
}

#[tokio::test]
async fn an_approved_release_still_works_when_its_report_carries_an_image() {
    let picture = picture();
    let h = harness();
    let release = cosigned::release(LAPTOP, (T0, T0 + 60));
    cosigned::approve_release(&h.state.db, SAM, &release, T0);
    let report = json!({ "release_id": release.release_id, "body": STANDARD.encode(&picture) });
    h.heartbeat(payload(
        1,
        vec![event("evt_1", TamperEventKind::CleanUnenroll, report)],
    ))
    .await;
    assert_eq!(h.stored()[0].kind, "CLEAN_UNENROLL");
    let device = h.state.db.get_device(LAPTOP).expect("db").expect("device");
    assert_eq!(device.deadman_state, "unenrolled");
    h.assert_nothing_holds(&picture);
}

#[tokio::test]
async fn ordinary_metadata_is_stored_unchanged() {
    let h = harness();
    let ordinary = json!({
        "policy_sha256": random() + &random(),
        "public_key": h.keypair.public_key().to_base64url(),
        "signature": h.keypair.sign_raw(b"message"),
        "url": format!("https://cdn.example/image/png/{}?q={}", random().repeat(3), random()),
        "error": "nft: Permission denied (os error 13)\nrun as root",
        "ports": [53, 443, 853],
    });
    let kind = TamperEventKind::FirewallRuleTamper;
    h.heartbeat(payload(1, vec![event("evt_1", kind, ordinary.clone())]))
        .await;
    assert_eq!(metadata(&h.stored()[0]), ordinary);
    assert_eq!(h.audited(), Vec::<Value>::new());
}

#[tokio::test]
async fn a_heartbeat_is_accepted_without_the_image_in_its_health_flags() {
    let picture = picture();
    let h = harness();
    let mut payload = payload(1, Vec::new());
    payload.health_flags.local_ai_state =
        serde_json::from_value(STANDARD.encode(&picture).into()).expect("state");
    h.heartbeat(payload).await;

    let device = h.state.db.get_device(LAPTOP).expect("db").expect("device");
    assert_eq!(device.last_heartbeat_seq, 1);
    assert_eq!(h.audited()[0]["source"], "health_flags");
    h.assert_nothing_holds(&picture);
}

#[tokio::test]
async fn an_image_with_a_part_that_looks_like_a_signing_key_is_refused_as_an_image() {
    let h = harness();
    // As long as a bare seed in base64, between two characters that end a word.
    let looks_like_a_key = format!("{}A", "Aa".repeat(21));
    let reason = format!(
        "{}/{looks_like_a_key}/{}",
        STANDARD.encode(&picture()[..18]),
        "Aa7".repeat(9)
    );
    assert!(contains_signing_key(&reason));
    let body = json!({ "requested_scope": "domain:a.example", "requested_ttl_s": 60, "user_reason": reason });
    let (status, answer) = h.post_as_device("/api/v1/access-requests", &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(answer.contains("image"), "{answer}");
}

#[tokio::test]
async fn text_that_a_person_writes_is_refused_when_it_holds_an_image() {
    let picture = picture();
    let base64 = STANDARD.encode(&picture);
    let h = harness();
    let requests = "/api/v1/access-requests";
    let check_ins = format!("/api/v1/user/{SAM}/check-ins");
    let request = |scope: &str, reason: &str| json!({ "requested_scope": scope, "requested_ttl_s": 60, "user_reason": reason });
    for (path, body) in [
        (requests, request("domain:a.example", &base64)),
        (requests, request(&base64, "homework")),
        (
            check_ins.as_str(),
            json!({ "mood": "note", "note": base64 }),
        ),
        (
            "/api/v1/release/sync",
            json!({ "version": 1, "threshold": 2, "holders": [base64], "release_not_before": 0 }),
        ),
    ] {
        let (status, answer) = h.post_as_device(path, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert!(!holds_piece_of(&answer, &picture));
    }
    for (path, body) in [
        (
            requests,
            request("domain:a.example", "an image/png for school"),
        ),
        (
            check_ins.as_str(),
            json!({ "mood": "note", "note": "a good day" }),
        ),
    ] {
        let (status, answer) = h.post_as_device(path, &body).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
    }

    let user_session = random();
    h.state
        .db
        .create_user_session(&user_session, SAM, T0, T0 + 86_400)
        .expect("session");
    let asked = json!({
        "device_id": LAPTOP,
        "domain": "a.example",
        "requested_ttl_s": 60,
        "user_reason": base64.clone(),
    });
    let suggested = json!({ "choice_id": "gambling", "note": base64 });
    for (route, body) in [("access-requests", asked), ("block-suggestions", suggested)] {
        let request = Request::post(format!("/api/v1/user/{SAM}/{route}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {user_session}"))
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, answer) = h.send(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route}");
        assert!(answer.contains("image"), "{route}: {answer}");
        assert!(!holds_piece_of(&answer, &picture));
    }

    for (route, body) in [
        ("check-ins", json!({ "note": base64 })),
        (
            "weekly-reviews",
            json!({ "to": "2026-01-04", "note": base64 }),
        ),
    ] {
        let request = Request::post(format!("/api/v1/mod/users/{SAM}/{route}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", h.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        assert_eq!(h.send(request).await.0, StatusCode::BAD_REQUEST, "{route}");
    }
    h.assert_nothing_holds(&picture);
}

#[tokio::test]
async fn enrollment_refuses_an_image_and_does_not_use_up_the_token() {
    let picture = picture();
    let base64 = STANDARD.encode(&picture);
    let h = harness();
    let token = random();
    h.state
        .db
        .create_enrollment_token(&token, SAM, ALLY, "TIER_1_STANDARD", T0 + 60)
        .expect("token");
    let public_key = DeviceKeypair::generate().public_key().to_base64url();
    for (name, platform, expected) in [
        (base64.as_str(), "linux", StatusCode::BAD_REQUEST),
        ("tablet", base64.as_str(), StatusCode::BAD_REQUEST),
        ("tablet", "linux", StatusCode::CREATED),
    ] {
        let body = json!({
            "enrollment_token": token,
            "device_name": name,
            "platform": platform,
            "device_pk_b64": public_key,
        });
        let request = Request::post("/api/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, answer) = h.send(request).await;
        assert_eq!(status, expected, "{answer}");
        assert!(!holds_piece_of(&answer, &picture));
    }
    h.assert_nothing_holds(&picture);
}

#[tokio::test]
async fn apple_mdm_messages_store_no_image() {
    let picture = picture();
    let base64 = STANDARD.encode(&picture);
    let h = harness();
    let message = |kind: &str, topic: &str| {
        format!(
            "<key>MessageType</key><string>{kind}</string><key>Topic</key><string>{topic}</string>"
        )
    };
    let tokens = |magic: &str, push: &str, unlock: &str| {
        format!(
            "{}<key>PushMagic</key><string>{magic}</string><key>Token</key><data>{push}</data>\
             <key>UnlockToken</key><data>{unlock}</data>",
            message("TokenUpdate", "com.apple.mgmt.test")
        )
    };
    let wrapped = format!("\n\t{}\n\t{}\n\t", &base64[..68], &base64[68..]);
    let unlock_token = STANDARD.encode(random().repeat(60));

    let refused = StatusCode::BAD_REQUEST;
    for (fields, expected) in [
        (message("Authenticate", &base64), refused),
        (
            message("Authenticate", "com.apple.mgmt.test"),
            StatusCode::OK,
        ),
        (tokens(&base64, "cHVzaA==", "dW5sb2Nr"), refused),
        (tokens("magic", &base64, "dW5sb2Nr"), refused),
        (tokens("magic", "cHVzaA==", &wrapped), refused),
        (tokens("magic", "cHVzaA==", &unlock_token), StatusCode::OK),
    ] {
        assert_eq!(h.mdm("checkin", &fields).await.0, expected, "{fields}");
    }

    for (id, response) in [
        ("CMD-1", wrapped.as_str()),
        ("CMD-2", unlock_token.as_str()),
    ] {
        h.state
            .db
            .enqueue_mdm_command(id, UDID, "InstalledApplicationList", "", None, T0)
            .expect("command");
        let fields = format!(
            "<key>Status</key><string>Acknowledged</string><key>CommandUUID</key>\
             <string>{id}</string><key>Icon</key><data>{response}</data>"
        );
        assert_eq!(h.mdm("connect", &fields).await.0, StatusCode::OK);
    }
    let commands = h.state.db.list_mdm_commands(UDID, 10).expect("commands");
    for command in &commands {
        assert_eq!(command.status, "acknowledged");
        let response = command.response_plist.as_deref().expect("response");
        assert_eq!(
            response.contains(&unlock_token),
            command.command_uuid == "CMD-2"
        );
    }

    let (status, _) = h.mdm("checkin", &message("CheckOut", &base64)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.stored()[0].kind, "MDM_PROFILE_REMOVED");
    assert_eq!(metadata(&h.stored()[0])["topic"]["removed"], "image_data");
    h.assert_nothing_holds(&picture);
}
