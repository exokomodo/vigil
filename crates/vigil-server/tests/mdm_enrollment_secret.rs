//! Authentication of the Apple MDM check-in and connect routes by the enrollment secret in the profile and
//! the device's `Mdm-Signature`.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use tower::ServiceExt;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, TamperEventKind, TelemetrySeverity, xml_unescape,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, NewDevice};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::refusals::WINDOW_SECS;
use vigil_server::{AppState, build_app, generate_master_key};

use mdm_signer::{MDM_SIGNATURE, MdmSigner};

const T0: u64 = 1_797_600_000;
const SAM_PHONE: &str = "dev_sam_phone";
const ALEX_PHONE: &str = "dev_alex_phone";
const SAM_UDID: &str = "00008130-0011223344556677";
const ALEX_UDID: &str = "00008130-1122334455667788";
const OTHER_UDID: &str = "00008130-7766554433221100";
const PUBLIC_URL: &str = "https://vigil.example.test";

struct Harness {
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    base_url: String,
    app: Router,
    signer: MdmSigner,
}

/// How a test request is signed.
#[derive(Clone, Copy)]
enum Signing<'a> {
    By(&'a MdmSigner),
    Unsigned,
    Header(&'a str),
    OverAnotherBody,
}

impl Harness {
    /// Requests go straight to the router, so nothing is sent over a socket.
    async fn send(&self, request: Request<Body>) -> axum::response::Response {
        self.app.clone().oneshot(request).await.expect("response")
    }
}

fn seed(db: &Database) {
    let password = uuid::Uuid::new_v4().simple().to_string();
    db.create_moderator("mod_ally", "ally", "ally", &password, "pk", "key", T0)
        .expect("moderator");
    db.create_moderator_session("mod_ally", "mod_ally", T0, T0 + 86_400)
        .expect("session");
    for (user_id, device_id) in [("usr_sam", SAM_PHONE), ("usr_alex", ALEX_PHONE)] {
        db.create_user(user_id, user_id, None, T0).expect("user");
        db.assign_moderator("mod_ally", user_id, "primary", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: device_id,
            user_id,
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
}

fn serve(db: Database) -> Harness {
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
        state,
        notifier,
        base_url: String::new(),
        app,
        signer: MdmSigner::new(),
    }
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    seed(&db);
    serve(db)
}

/// The check-in and connect URLs that an Apple device would read from the profile.
struct Profile {
    checkin_url: String,
    connect_url: String,
}

impl Profile {
    fn secret(&self) -> &str {
        self.checkin_url.split_once("&secret=").expect("secret").1
    }
}

impl Harness {
    async fn download_profile(&self, device_id: &str) -> Profile {
        let request = Request::builder()
            .uri(format!(
                "{}/api/v1/mdm/enroll-profile/{device_id}?server_url={PUBLIC_URL}",
                self.base_url
            ))
            .header(header::AUTHORIZATION, "Bearer mod_ally")
            .body(Body::empty())
            .expect("request");
        let response = self.send(request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("profile body");
        let xml = String::from_utf8(bytes.to_vec()).expect("utf8");
        let url = |key: &str| {
            let (_, rest) = xml
                .split_once(&format!("<key>{key}</key>\n\t\t\t<string>"))
                .expect("URL key");
            let (value, _) = rest.split_once("</string>").expect("URL value");
            xml_unescape(value).replace(PUBLIC_URL, &self.base_url)
        };
        Profile {
            checkin_url: url("CheckInURL"),
            connect_url: url("ServerURL"),
        }
    }

    async fn put(&self, url: &str, fields: &[(&str, &str)]) -> (StatusCode, String) {
        self.put_signed(url, fields, Signing::By(&self.signer))
            .await
    }

    async fn put_signed(
        &self,
        url: &str,
        fields: &[(&str, &str)],
        signing: Signing<'_>,
    ) -> (StatusCode, String) {
        let mut body = "<plist version=\"1.0\"><dict>".to_owned();
        for (key, value) in fields {
            body.push_str("<key>");
            body.push_str(key);
            body.push_str("</key><string>");
            body.push_str(value);
            body.push_str("</string>");
        }
        body.push_str("</dict></plist>");
        let signature = match signing {
            Signing::By(signer) => Some(signer.sign(body.as_bytes())),
            Signing::Unsigned => None,
            Signing::Header(header) => Some(header.to_owned()),
            Signing::OverAnotherBody => Some(self.signer.sign(b"<plist/>")),
        };
        let mut request = Request::builder().method("PUT").uri(url);
        if let Some(signature) = signature {
            request = request.header(MDM_SIGNATURE, signature);
        }
        let request = request.body(Body::from(body)).expect("request");
        let response = self.send(request).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
    }

    async fn checkin(&self, url: &str, message_type: &str, udid: &str) -> StatusCode {
        self.checkin_signed(url, message_type, udid, Signing::By(&self.signer))
            .await
    }

    async fn checkin_signed(
        &self,
        url: &str,
        message_type: &str,
        udid: &str,
        signing: Signing<'_>,
    ) -> StatusCode {
        self.put_signed(
            url,
            &[
                ("MessageType", message_type),
                ("Topic", "topic"),
                ("UDID", udid),
                ("PushMagic", "magic"),
                ("Token", "dG9rZW4="),
            ],
            signing,
        )
        .await
        .0
    }

    async fn connect(&self, url: &str, udid: &str) -> (StatusCode, String) {
        self.connect_signed(url, udid, Signing::By(&self.signer))
            .await
    }

    async fn connect_signed(
        &self,
        url: &str,
        udid: &str,
        signing: Signing<'_>,
    ) -> (StatusCode, String) {
        self.put_signed(url, &[("Status", "Idle"), ("UDID", udid)], signing)
            .await
    }

    async fn enroll(&self, device_id: &str, udid: &str) -> Profile {
        let profile = self.download_profile(device_id).await;
        for message_type in ["Authenticate", "TokenUpdate"] {
            assert_eq!(
                self.checkin(&profile.checkin_url, message_type, udid).await,
                StatusCode::OK
            );
        }
        profile
    }

    fn queue_command(&self, udid: &str) {
        self.state
            .db
            .enqueue_mdm_command("CMD-1", udid, "DeviceLock", "<queued/>", None, T0)
            .expect("queue");
    }

    /// Every message must be refused with `403`, and with no command in the response.
    async fn assert_all_refused(&self, checkin_url: &str, connect_url: &str, udid: &str) {
        self.assert_all_refused_signed(checkin_url, connect_url, udid, Signing::By(&self.signer))
            .await;
    }

    async fn assert_all_refused_signed(
        &self,
        checkin_url: &str,
        connect_url: &str,
        udid: &str,
        signing: Signing<'_>,
    ) {
        for message_type in ["Authenticate", "TokenUpdate", "CheckOut"] {
            assert_eq!(
                self.checkin_signed(checkin_url, message_type, udid, signing)
                    .await,
                StatusCode::FORBIDDEN,
                "{message_type}"
            );
        }
        let (status, body) = self.connect_signed(connect_url, udid, signing).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.contains("<queued/>"));
    }

    /// The enrollment and its queued command are as `enroll` and `queue_command` left them.
    fn assert_enrollment_untouched(&self) {
        let db = &self.state.db;
        let enrollment = db
            .get_mdm_enrollment(SAM_UDID)
            .expect("query")
            .expect("enrollment");
        assert_eq!(enrollment.device_id.as_deref(), Some(SAM_PHONE));
        assert_eq!(enrollment.status, "enrolled");
        assert_eq!(enrollment.push_magic.as_deref(), Some("magic"));
        let commands = db.list_mdm_commands(SAM_UDID, 10).expect("commands");
        assert_eq!(commands[0].status, "pending");
        assert_eq!(self.notifier.snapshot(), []);
    }

    fn refusal_reasons(&self) -> Vec<String> {
        let audit = self.state.db.list_audit_log(100).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == "MDM_REQUEST_REFUSED")
            .map(|entry| entry.details_json)
            .collect()
    }
}

#[tokio::test]
async fn enrolled_device_receives_commands_and_reports_checkout() {
    let h = harness();
    let profile = h.enroll(SAM_PHONE, SAM_UDID).await;
    h.queue_command(SAM_UDID);

    assert_eq!(
        h.connect(&profile.connect_url, SAM_UDID).await,
        (StatusCode::OK, "<queued/>".to_owned())
    );
    let (status, _) = h
        .put(
            &profile.connect_url,
            &[
                ("Status", "Acknowledged"),
                ("UDID", SAM_UDID),
                ("CommandUUID", "CMD-1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let commands = h.state.db.list_mdm_commands(SAM_UDID, 1).expect("commands");
    assert_eq!(commands[0].status, "acknowledged");

    // A device may repeat Authenticate, for example after a lost response.
    for message_type in ["Authenticate", "TokenUpdate", "CheckOut"] {
        assert_eq!(
            h.checkin(&profile.checkin_url, message_type, SAM_UDID)
                .await,
            StatusCode::OK
        );
    }
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, TamperEventKind::MdmProfileRemoved);
    assert_eq!(alerts[0].device_id, SAM_PHONE);
}

#[tokio::test]
async fn requests_without_the_right_secret_are_refused() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    let alex = h.download_profile(ALEX_PHONE).await;
    h.queue_command(SAM_UDID);

    let queries = [
        String::new(),
        format!("?device_id={SAM_PHONE}"),
        format!("?secret={}", sam.secret()),
        format!("?device_id={SAM_PHONE}&secret="),
        format!("?device_id={SAM_PHONE}&secret=wrong"),
        format!("?device_id={SAM_PHONE}&secret={}", alex.secret()),
        format!("?device_id={ALEX_PHONE}&secret={}", sam.secret()),
    ];
    for query in queries {
        let checkin_url = format!("{}/api/v1/mdm/checkin{query}", h.base_url);
        let connect_url = format!("{}/api/v1/mdm/connect{query}", h.base_url);
        h.assert_all_refused(&checkin_url, &connect_url, SAM_UDID)
            .await;
        h.assert_all_refused(&checkin_url, &connect_url, OTHER_UDID)
            .await;
    }
    h.assert_enrollment_untouched();
    let other = h.state.db.get_mdm_enrollment(OTHER_UDID).expect("query");
    assert!(other.is_none());
}

#[tokio::test]
async fn secret_is_bound_to_the_udid_that_authenticated() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    h.queue_command(SAM_UDID);

    h.assert_all_refused(&sam.checkin_url, &sam.connect_url, OTHER_UDID)
        .await;
    assert_eq!(
        h.refusal_reasons(),
        vec![r#"{"reason":"udid_mismatch"}"#; 4]
    );

    // Another device's valid secret cannot take over an enrolled UDID, and stays unused.
    let alex = h.download_profile(ALEX_PHONE).await;
    h.assert_all_refused(&alex.checkin_url, &alex.connect_url, SAM_UDID)
        .await;
    h.assert_enrollment_untouched();
    assert_eq!(
        h.checkin(&alex.checkin_url, "Authenticate", OTHER_UDID)
            .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn authenticate_must_come_first() {
    let h = harness();
    let sam = h.download_profile(SAM_PHONE).await;
    for message_type in ["TokenUpdate", "CheckOut"] {
        assert_eq!(
            h.checkin(&sam.checkin_url, message_type, SAM_UDID).await,
            StatusCode::FORBIDDEN
        );
    }
    let (status, _) = h.connect(&sam.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let enrollment = h.state.db.get_mdm_enrollment(SAM_UDID).expect("query");
    assert!(enrollment.is_none());
}

#[tokio::test]
async fn secret_stops_working_after_checkout() {
    let h = harness();
    let first = h.enroll(SAM_PHONE, SAM_UDID).await;
    assert_eq!(
        h.checkin(&first.checkin_url, "CheckOut", SAM_UDID).await,
        StatusCode::OK
    );

    h.assert_all_refused(&first.checkin_url, &first.connect_url, SAM_UDID)
        .await;
    assert_eq!(
        h.refusal_reasons(),
        vec![r#"{"reason":"secret_revoked"}"#; 4]
    );
    let enrollment = h.state.db.get_mdm_enrollment(SAM_UDID).expect("query");
    assert_eq!(enrollment.expect("enrollment").status, "checked_out");
    assert_eq!(h.notifier.snapshot().len(), 1);

    h.enroll(SAM_PHONE, SAM_UDID).await;
}

#[tokio::test]
async fn new_profile_replaces_unused_secrets_and_keeps_the_enrolled_one() {
    let h = harness();
    let unused = h.download_profile(SAM_PHONE).await;
    let current = h.enroll(SAM_PHONE, SAM_UDID).await;
    assert_eq!(
        h.checkin(&unused.checkin_url, "Authenticate", SAM_UDID)
            .await,
        StatusCode::FORBIDDEN
    );

    // Generating a profile must not silence the device that is already enrolled.
    let next = h.download_profile(SAM_PHONE).await;
    let (status, _) = h.connect(&current.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        h.checkin(&next.checkin_url, "Authenticate", SAM_UDID).await,
        StatusCode::OK
    );
    let (status, _) = h.connect(&current.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn secret_is_stored_as_a_hash_and_never_audited() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("db");
    seed(&db);
    let h = serve(db);
    let profile = h.enroll(SAM_PHONE, SAM_UDID).await;
    h.checkin(&profile.checkin_url, "Authenticate", OTHER_UDID)
        .await;

    let audit = h.state.db.list_audit_log(100).expect("audit");
    assert!(
        audit
            .iter()
            .any(|e| e.action == "MDM_ENROLL_PROFILE_GENERATED")
    );
    assert!(
        audit
            .iter()
            .all(|e| !e.details_json.contains(profile.secret()))
    );

    for entry in std::fs::read_dir(dir.path()).expect("read dir") {
        let bytes = std::fs::read(entry.expect("entry").path()).expect("read file");
        let secret = profile.secret().as_bytes();
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
    }
}

/// Turn the file at `path` into one written before enrollment secrets existed, with one enrollment linked to
/// a device and one that is not.
fn rewrite_as_old_database(path: &Path) {
    let conn = rusqlite::Connection::open(path).expect("open");
    conn.execute_batch(&format!(
        "DROP TABLE mdm_enrollment_secrets;
         INSERT INTO mdm_enrollments
             (udid, device_id, topic, push_magic, unlock_token_b64, status, enrolled_at, last_checkin_at)
         VALUES ('{SAM_UDID}', '{SAM_PHONE}', 'topic', 'magic', 'old', 'enrolled', {T0}, {T0}),
                ('{OTHER_UDID}', NULL, 'topic', 'magic', 'old', 'enrolled', {T0}, {T0});
         INSERT INTO mdm_commands (command_uuid, udid, request_type, payload_plist, created_at)
         VALUES ('CMD-1', '{SAM_UDID}', 'DeviceLock', '<queued/>', {T0}),
                ('CMD-2', '{OTHER_UDID}', 'DeviceLock', '<queued/>', {T0});"
    ))
    .expect("rewrite");
}

#[tokio::test]
async fn existing_database_requires_reenrollment_and_keeps_its_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    seed(&Database::open(&path, generate_master_key()).expect("create"));
    rewrite_as_old_database(&path);
    let h = serve(Database::open(&path, generate_master_key()).expect("upgrade"));

    // The URLs in a profile generated before the upgrade.
    let checkin_url = format!("{}/api/v1/mdm/checkin?device_id={SAM_PHONE}", h.base_url);
    let connect_url = format!("{}/api/v1/mdm/connect", h.base_url);
    h.assert_all_refused(&checkin_url, &connect_url, SAM_UDID)
        .await;
    h.assert_enrollment_untouched();

    // With a new profile, the same device resumes its enrollment and its queue.
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    assert_eq!(
        h.connect(&sam.connect_url, SAM_UDID).await,
        (StatusCode::OK, "<queued/>".to_owned())
    );

    // An enrollment that had no device can be claimed, without its old tokens or undelivered commands.
    let alex = h.enroll(ALEX_PHONE, OTHER_UDID).await;
    assert_eq!(
        h.connect(&alex.connect_url, OTHER_UDID).await,
        (StatusCode::OK, String::new())
    );
    let db = &h.state.db;
    let claimed = db.get_mdm_enrollment(OTHER_UDID).expect("query");
    let claimed = claimed.expect("enrollment");
    assert_eq!(claimed.device_id.as_deref(), Some(ALEX_PHONE));
    assert_eq!(claimed.unlock_token_b64, None);
    let commands = db.list_mdm_commands(OTHER_UDID, 10).expect("commands");
    assert_eq!(commands[0].status, "cancelled");
}

#[tokio::test]
async fn repeated_refusals_for_a_known_secret_are_recorded_a_few_times_and_then_counted() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    let refuse_four = || h.assert_all_refused(&sam.checkin_url, &sam.connect_url, OTHER_UDID);
    for _ in 0..3 {
        refuse_four().await;
    }
    let single = r#"{"reason":"udid_mismatch"}"#;
    assert_eq!(h.refusal_reasons(), vec![single; 5]);

    // The latest entry comes first.
    h.state
        .refusals
        .summarize(&h.state.db, T0 + WINDOW_SECS - 1);
    assert_eq!(h.refusal_reasons().len(), 5);
    h.state.refusals.summarize(&h.state.db, T0 + WINDOW_SECS);
    let reasons = h.refusal_reasons();
    assert_eq!(reasons.len(), 6);
    assert_eq!(
        reasons[0],
        r#"{"further_refusals":7,"reason":"udid_mismatch"}"#
    );

    refuse_four().await;
    assert_eq!(h.refusal_reasons().len(), 10);
}

#[tokio::test]
async fn refusals_for_one_device_do_not_use_up_the_records_of_another() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    let alex = h.enroll(ALEX_PHONE, ALEX_UDID).await;
    for _ in 0..2 {
        h.assert_all_refused(&sam.checkin_url, &sam.connect_url, OTHER_UDID)
            .await;
    }
    h.assert_all_refused(&alex.checkin_url, &alex.connect_url, OTHER_UDID)
        .await;
    assert_eq!(h.refusal_reasons().len(), 5 + 4);
}

#[tokio::test]
async fn requests_without_a_valid_signature_are_refused_and_recorded() {
    let cases = [
        (Signing::Unsigned, "signature_missing"),
        (Signing::Header(""), "signature_missing"),
        (Signing::Header("not base64!"), "signature_invalid"),
        (Signing::Header("MAA="), "signature_invalid"),
        (Signing::OverAnotherBody, "signature_invalid"),
    ];
    for (signing, reason) in cases {
        let h = harness();
        let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
        h.queue_command(SAM_UDID);
        h.assert_all_refused_signed(&sam.checkin_url, &sam.connect_url, SAM_UDID, signing)
            .await;
        h.assert_enrollment_untouched();
        assert_eq!(
            h.refusal_reasons(),
            vec![format!(r#"{{"reason":"{reason}"}}"#); 4]
        );
    }
}

#[tokio::test]
async fn unsigned_authenticate_does_not_bind_the_secret() {
    let h = harness();
    let sam = h.download_profile(SAM_PHONE).await;
    assert_eq!(
        h.checkin_signed(
            &sam.checkin_url,
            "Authenticate",
            SAM_UDID,
            Signing::Unsigned
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let enrollment = h.state.db.get_mdm_enrollment(SAM_UDID).expect("query");
    assert!(enrollment.is_none());
    h.enroll(SAM_PHONE, SAM_UDID).await;
}

#[tokio::test]
async fn secret_is_pinned_to_the_certificate_that_authenticated() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    h.queue_command(SAM_UDID);

    let impostor = MdmSigner::new();
    h.assert_all_refused_signed(
        &sam.checkin_url,
        &sam.connect_url,
        SAM_UDID,
        Signing::By(&impostor),
    )
    .await;
    h.assert_enrollment_untouched();
    assert_eq!(
        h.refusal_reasons(),
        vec![r#"{"reason":"certificate_mismatch"}"#; 4]
    );

    // A new identity needs a new profile, whose secret is pinned to it.
    let next = h.download_profile(SAM_PHONE).await;
    assert_eq!(
        h.checkin_signed(
            &next.checkin_url,
            "Authenticate",
            SAM_UDID,
            Signing::By(&impostor)
        )
        .await,
        StatusCode::OK
    );
    let (status, _) = h
        .connect_signed(&next.connect_url, SAM_UDID, Signing::By(&impostor))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.connect(&next.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn secret_bound_before_pinning_is_pinned_by_its_next_signed_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("db");
    seed(&db);
    let h = serve(db);
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute_batch("DELETE FROM mdm_signing_certificates")
        .expect("forget pins");
    let (status, _) = h.connect(&sam.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h
        .connect_signed(&sam.connect_url, SAM_UDID, Signing::By(&MdmSigner::new()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn indefinite_length_signature_is_accepted() {
    let h = harness();
    let sam = h.download_profile(SAM_PHONE).await;
    let body = "<plist version=\"1.0\"><dict><key>MessageType</key><string>Authenticate</string>\
                <key>Topic</key><string>topic</string><key>UDID</key><string>00008130-0011223344556677</string>\
                </dict></plist>";
    // Rewrite the outer SEQUENCE with an indefinite length, as Apple's encoder writes it.
    let der = h.signer.signature_der(body.as_bytes());
    assert_eq!(der[..2], [0x30, 0x82]);
    let ber = [&[0x30, 0x80][..], &der[4..], &[0, 0]].concat();
    let header = base64::engine::general_purpose::STANDARD.encode(ber);
    let request = Request::builder()
        .method("PUT")
        .uri(&sam.checkin_url)
        .header(MDM_SIGNATURE, header)
        .body(Body::from(body))
        .expect("request");
    assert_eq!(h.send(request).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn profile_without_request_signing_is_refused() {
    let h = harness();
    let request = Request::builder()
        .uri(format!(
            "/api/v1/mdm/enroll-profile/{SAM_PHONE}?server_url={PUBLIC_URL}&sign_message=false"
        ))
        .header(header::AUTHORIZATION, "Bearer mod_ally")
        .body(Body::empty())
        .expect("request");
    assert_eq!(h.send(request).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_check_in_opens_the_entry_of_a_closed_setup_again() {
    let h = harness();
    let close = |device: &str| {
        let closed: Result<bool, DbError> = h
            .state
            .db
            .in_transaction(|tx| tx.close_unfinished_setup(device, "mod_ally", T0));
        closed.expect("close")
    };
    let closed = |id: &str| {
        let device = h.state.db.get_device(id).expect("db").expect("device");
        device.is_setup_closed()
    };
    assert!(close(SAM_PHONE));
    assert!(close(ALEX_PHONE));

    // A request without the certificate of a device proves nothing, and the profile alone is no contact.
    let profile = h.download_profile(SAM_PHONE).await;
    assert!(closed(SAM_PHONE));
    let status = h
        .checkin(&profile.checkin_url, "Authenticate", SAM_UDID)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!closed(SAM_PHONE));
    assert!(closed(ALEX_PHONE));
    assert!(!close(SAM_PHONE));
}

impl Harness {
    fn change_role(&self, role: &str) {
        self.state
            .db
            .assign_moderator("mod_ally", "usr_sam", role, T0)
            .expect("role");
    }
}

#[tokio::test]
async fn an_unused_profile_needs_its_moderator_to_have_an_acting_role() {
    let h = harness();
    let sam = h.download_profile(SAM_PHONE).await;
    let alex = h.download_profile(ALEX_PHONE).await;
    h.change_role("viewer");

    let other_phone = MdmSigner::new();
    let refused = h
        .checkin_signed(
            &sam.checkin_url,
            "Authenticate",
            SAM_UDID,
            Signing::By(&other_phone),
        )
        .await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    assert_eq!(
        h.refusal_reasons(),
        [r#"{"reason":"issuer_role_ended"}"#.to_owned()]
    );
    let log = h.state.db.list_audit_log(100).expect("audit");
    assert!(log.iter().all(|e| !e.details_json.contains(sam.secret())));
    let enrollment = h.state.db.get_mdm_enrollment(SAM_UDID).expect("query");
    assert!(enrollment.is_none());
    // The role is the one for the user of the device.
    let status = h
        .checkin(&alex.checkin_url, "Authenticate", ALEX_UDID)
        .await;
    assert_eq!(status, StatusCode::OK);

    // The refused request bound the profile to no phone and to no certificate.
    for role in ["primary", "backup", "quorum_cosigner"] {
        h.change_role(role);
        for message_type in ["Authenticate", "TokenUpdate"] {
            let status = h.checkin(&sam.checkin_url, message_type, SAM_UDID).await;
            assert_eq!(status, StatusCode::OK, "{role} {message_type}");
        }
    }
}

#[tokio::test]
async fn an_unused_profile_ends_with_a_change_of_the_sign_in_and_an_enrolled_device_stays() {
    let h = harness();
    let current = h.enroll(SAM_PHONE, SAM_UDID).await;
    let unused = h.download_profile(SAM_PHONE).await;
    let ended = h
        .state
        .db
        .in_transaction(|tx| tx.end_unused_codes("mod_ally", T0));
    assert_eq!(ended.expect("ended"), 1);

    let status = h
        .checkin(&unused.checkin_url, "Authenticate", SAM_UDID)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let reasons = h.refusal_reasons();
    assert!(reasons.len() == 1 && reasons[0].contains("secret_revoked"));
    let (status, _) = h.connect(&current.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_enrolled_device_stays_managed_when_the_role_of_its_moderator_changes() {
    let h = harness();
    let sam = h.enroll(SAM_PHONE, SAM_UDID).await;
    h.change_role("viewer");
    for message_type in ["Authenticate", "TokenUpdate"] {
        let status = h.checkin(&sam.checkin_url, message_type, SAM_UDID).await;
        assert_eq!(status, StatusCode::OK, "{message_type}");
    }
    let (status, _) = h.connect(&sam.connect_url, SAM_UDID).await;
    assert_eq!(status, StatusCode::OK);
    let status = h.checkin(&sam.checkin_url, "CheckOut", SAM_UDID).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.refusal_reasons(), Vec::<String>::new());
}

/// The role changes after the request was matched to its secret, or after the certificate was pinned.
#[tokio::test]
async fn a_role_change_during_an_enrollment_is_seen_by_each_step() {
    let h = harness();
    let db = &h.state.db;
    let sam = h.download_profile(SAM_PHONE).await;
    let secret = db
        .find_mdm_enrollment_secret(sam.secret(), SAM_PHONE)
        .expect("query")
        .expect("secret");
    let pin =
        |certificate: &str| db.pin_mdm_signing_certificate(&secret.secret_hash, certificate, T0);
    let bind = || db.authenticate_mdm_enrollment(&secret, SAM_UDID, "topic", T0);

    h.change_role("viewer");
    assert!(matches!(pin("early"), Err(DbError::IssuerMayNotAct)));
    h.change_role("primary");
    assert_eq!(pin("phone").expect("pinned"), "phone");
    h.change_role("viewer");
    assert!(matches!(bind(), Err(DbError::IssuerMayNotAct)));
    assert!(db.get_mdm_enrollment(SAM_UDID).expect("query").is_none());

    h.change_role("primary");
    bind().expect("bound");
    h.change_role("viewer");
    assert_eq!(pin("phone").expect("still pinned"), "phone");
    bind().expect("still bound");
}
