//! Enrollment and management secrets travel in headers and bodies where the protocol allows, and the
//! server never repeats one in a response, an audit entry or its own log.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;
#[path = "support/test_log.rs"]
mod test_log;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use test_log::TestLog;
use tower::ServiceExt;
use vigil_core::{DeviceKeypair, ModeratorKeypair, ServerKeypair, xml_unescape};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::moderator_password::{
    RECOVERY_CODE_WAIT_SECS, announce_sign_in_changes, create_recovery_code,
};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
/// Logged at the start of every test, so that a log without it proves nothing.
const CAPTURING: &str = "capturing";
const SAM_PHONE: &str = "dev_sam_phone";
const SAM_UDID: &str = "00008130-0011223344556677";
const OTHER_UDID: &str = "00008130-7766554433221100";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    log: TestLog,
    /// Every response body, to search for a secret.
    responses: Mutex<Vec<String>>,
    /// The Apple device identity that signs MDM requests.
    signer: MdmSigner,
}

impl Harness {
    fn new(state: AppState) -> Self {
        let log = TestLog::start();
        tracing::info!("{CAPTURING}");
        let state = Arc::new(state);
        let app = build_app(Arc::clone(&state));
        Self {
            state,
            app,
            log,
            responses: Mutex::new(Vec::new()),
            signer: MdmSigner::new(),
        }
    }

    fn seeded() -> Self {
        Self::seeded_at(Arc::new(ManualServerClock::new(T0)))
    }

    fn seeded_at(clock: Arc<ManualServerClock>) -> Self {
        let harness = Self::new(server_state(clock));
        let db = &harness.state.db;
        db.create_moderator("mod_ally", "ally", "ally", &password(), "pk", "key", T0)
            .expect("moderator");
        db.create_moderator_session("mod_ally", "mod_ally", T0, T0 + 86_400)
            .expect("session");
        db.create_user("usr_sam", "Sam", None, T0).expect("user");
        db.assign_moderator("mod_ally", "usr_sam", "primary", T0)
            .expect("assign");
        harness
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, String) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&bytes).into_owned();
        self.responses.lock().expect("responses").push(body.clone());
        (status, body)
    }

    async fn post_json(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &serde_json::Value,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.send(request.body(Body::from(body.to_string())).expect("request"))
            .await
    }

    async fn put_plist(&self, uri: &str, fields: &[(&str, &str)]) -> (StatusCode, String) {
        let mut body = "<plist version=\"1.0\"><dict>".to_owned();
        for (key, value) in fields {
            body.push_str("<key>");
            body.push_str(key);
            body.push_str("</key><string>");
            body.push_str(value);
            body.push_str("</string>");
        }
        body.push_str("</dict></plist>");
        let request = Request::builder()
            .method("PUT")
            .uri(uri)
            .header(MDM_SIGNATURE, self.signer.sign(body.as_bytes()))
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    /// No response body, audit entry or log line contains `secret`.
    fn assert_never_repeated(&self, secret: &str) {
        assert!(secret.len() >= 16, "the value is too short to search for");
        for body in self.responses.lock().expect("responses").iter() {
            assert!(!body.contains(secret), "a response repeated the value");
        }
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        let audit = serde_json::to_string(&audit).expect("audit json");
        assert!(!audit.contains(secret), "the audit log holds the value");
        let log = self.log.with_other_threads();
        assert!(log.contains(CAPTURING), "the log capture saw nothing");
        assert!(!log.contains(secret), "the server log holds the value");
    }
}

fn server_state(clock: Arc<ManualServerClock>) -> AppState {
    AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        clock,
        AlertDispatcher::new(),
    )
}

/// A random password, different in every test.
fn password() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("json body")
}

#[tokio::test]
async fn bootstrap_token_is_read_from_a_header_and_never_repeated() {
    let (bootstrap, token) = BootstrapToken::generate();
    let h = Harness::new(
        server_state(Arc::new(ManualServerClock::new(T0))).with_bootstrap_token(bootstrap),
    );
    let password = password();
    let register = serde_json::json!({
        "email": "ally@example.test",
        "display_name": "Ally",
        "password": password,
        "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
    });
    let wrong = format!("{token}-wrong");

    let (status, _) = h
        .post_json(
            "/api/v1/mod/register",
            &[(BOOTSTRAP_TOKEN_HEADER, &wrong)],
            &register,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .post_json(
            &format!("/api/v1/mod/register?token={token}"),
            &[],
            &register,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a token in the URL is ignored"
    );
    let (status, _) = h
        .post_json(
            "/api/v1/mod/register",
            &[(BOOTSTRAP_TOKEN_HEADER, &token)],
            &register,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let log = h.log.take();
    assert!(log.contains("missing or invalid bootstrap token"), "{log}");

    h.assert_never_repeated(&token);
    h.assert_never_repeated(&wrong);
    h.assert_never_repeated(&password);
}

#[tokio::test]
async fn enrollment_token_is_read_from_the_body_and_never_repeated() {
    let h = Harness::seeded();
    let (status, body) = h
        .post_json(
            "/api/v1/mod/enrollment-tokens",
            &[("authorization", "Bearer mod_ally")],
            &serde_json::json!({ "user_id": "usr_sam" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = json(&body)["enrollment_token"]
        .as_str()
        .expect("token")
        .to_owned();
    // The moderator's own response is the one place the token is meant to appear.
    h.responses.lock().expect("responses").clear();

    let enroll = |token: &str| {
        serde_json::json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        })
    };
    let wrong = format!("{token}-wrong");
    let (status, _) = h.post_json("/api/v1/enroll", &[], &enroll(&wrong)).await;
    assert!(status.is_client_error(), "{status}");
    let (status, body) = h.post_json("/api/v1/enroll", &[], &enroll(&token)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let offline_secret = json(&body)["offline_secret_b64"]
        .as_str()
        .expect("offline secret")
        .to_owned();
    h.responses.lock().expect("responses").clear();
    let (status, _) = h.post_json("/api/v1/enroll", &[], &enroll(&token)).await;
    assert!(
        status.is_client_error(),
        "a used token is refused: {status}"
    );
    // A malformed body names the field, not the value next to it.
    let mut malformed = enroll(&token);
    malformed["device_pk_b64"] = serde_json::json!(7);
    let (status, _) = h.post_json("/api/v1/enroll", &[], &malformed).await;
    assert!(status.is_client_error(), "{status}");

    h.assert_never_repeated(&token);
    h.assert_never_repeated(&wrong);
    h.assert_never_repeated(&offline_secret);
}

#[tokio::test]
async fn login_secrets_are_read_from_the_body_and_never_repeated() {
    let h = Harness::seeded();
    let (status, body) = h
        .post_json(
            "/api/v1/mod/users/usr_sam/login-code",
            &[("authorization", "Bearer mod_ally")],
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let code = json(&body)["login_code"].as_str().expect("code").to_owned();
    h.responses.lock().expect("responses").clear();

    let wrong = format!("{code}-wrong");
    let (status, _) = h
        .post_json(
            "/api/v1/user/login",
            &[],
            &serde_json::json!({ "login_code": wrong }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = h
        .post_json(
            "/api/v1/user/login",
            &[],
            &serde_json::json!({ "login_code": code }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let session = json(&body)["token"].as_str().expect("session").to_owned();
    h.responses.lock().expect("responses").clear();
    let (status, _) = h
        .post_json(
            "/api/v1/user/login",
            &[],
            &serde_json::json!({ "login_code": code }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a used code is refused");

    let wrong_password = password();
    let (status, _) = h
        .post_json(
            "/api/v1/mod/login",
            &[],
            &serde_json::json!({ "email": "ally", "password": wrong_password }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The password was checked in another thread, and what is logged there is searched too.
    let elsewhere = "logged in another thread";
    tokio::task::spawn_blocking(move || tracing::info!("{elsewhere}"))
        .await
        .expect("log");
    assert!(!h.log.take().contains(elsewhere));
    assert!(h.log.with_other_threads().contains(elsewhere));

    h.assert_never_repeated(&code);
    h.assert_never_repeated(&wrong);
    h.assert_never_repeated(&session);
    h.assert_never_repeated(&wrong_password);
}

#[tokio::test]
async fn password_and_recovery_secrets_are_never_repeated() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let h = Harness::seeded_at(Arc::clone(&clock));
    let (wrong, new) = (password(), password());
    let change = serde_json::json!({ "current_password": wrong, "new_password": new });
    let session = [("authorization", "Bearer mod_ally")];
    let (status, _) = h.post_json("/api/v1/mod/password", &session, &change).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let db = &h.state.db;
    let code = create_recovery_code(db, "ally", T0).expect("code");
    announce_sign_in_changes(&h.state).await.expect("announce");
    clock.advance(RECOVERY_CODE_WAIT_SECS);
    let wrong_code = format!("{code}-wrong");
    for (code, expected) in [
        (&wrong_code, StatusCode::UNAUTHORIZED),
        (&code, StatusCode::OK),
        (&code, StatusCode::UNAUTHORIZED),
    ] {
        let recover = serde_json::json!({ "email": "ally", "code": code, "new_password": new });
        let (status, _) = h.post_json("/api/v1/mod/recover/code", &[], &recover).await;
        assert_eq!(status, expected);
    }
    for secret in [&wrong, &new, &code, &wrong_code] {
        h.assert_never_repeated(secret);
    }
}

/// The Apple MDM secret has to be in the URL, because Apple fixes the shape of `CheckInURL` and
/// `ServerURL`. It must still never come back out.
#[tokio::test]
async fn mdm_secret_is_never_repeated() {
    let h = Harness::seeded();
    h.state
        .db
        .create_device(&NewDevice {
            id: SAM_PHONE,
            user_id: "usr_sam",
            name: "phone",
            platform: "ios",
            device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
            offline_secret: &vigil_core::OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    let request = Request::builder()
        .uri(format!(
            "/api/v1/mdm/enroll-profile/{SAM_PHONE}?server_url=https://vigil.example.test"
        ))
        .header(header::AUTHORIZATION, "Bearer mod_ally")
        .body(Body::empty())
        .expect("request");
    let (status, profile) = h.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let checkin_url = {
        let (_, rest) = profile
            .split_once("<key>CheckInURL</key>")
            .expect("CheckInURL");
        let (_, rest) = rest.split_once("<string>").expect("value");
        let (value, _) = rest.split_once("</string>").expect("value end");
        xml_unescape(value).replace("https://vigil.example.test", "")
    };
    let secret = checkin_url
        .split_once("&secret=")
        .expect("secret")
        .1
        .to_owned();
    // The profile itself is the moderator's copy of the credential.
    h.responses.lock().expect("responses").clear();
    let connect_url = checkin_url.replace("/checkin?", "/connect?");
    let checkin = |udid: &'static str, message_type: &'static str| {
        [
            ("MessageType", message_type),
            ("Topic", "topic"),
            ("UDID", udid),
            ("PushMagic", "magic"),
            ("Token", "dG9rZW4="),
        ]
    };

    let (status, _) = h
        .put_plist(&checkin_url, &checkin(SAM_UDID, "Authenticate"))
        .await;
    assert_eq!(status, StatusCode::OK);
    // Bound to another UDID: refused, with an audit entry.
    let (status, _) = h
        .put_plist(&checkin_url, &checkin(OTHER_UDID, "TokenUpdate"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A wrong secret: refused, with a log line.
    let wrong = format!("{secret}-wrong");
    let wrong_url = checkin_url.replace(&secret, &wrong);
    let (status, _) = h
        .put_plist(&wrong_url, &checkin(SAM_UDID, "TokenUpdate"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A query string that cannot be read.
    let (status, _) = h
        .put_plist(
            &format!("{checkin_url}&secret={wrong}"),
            &checkin(SAM_UDID, "TokenUpdate"),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    // A body that cannot be read.
    let (status, _) = h.put_plist(&connect_url, &[("Status", "Idle")]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = h
        .put_plist(&connect_url, &[("Status", "Idle"), ("UDID", SAM_UDID)])
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h
        .put_plist(&checkin_url, &checkin(SAM_UDID, "CheckOut"))
        .await;
    assert_eq!(status, StatusCode::OK);
    // Revoked at check-out.
    let (status, _) = h
        .put_plist(&connect_url, &[("Status", "Idle"), ("UDID", SAM_UDID)])
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Later refusals that were only counted are summarized in the log.
    h.state
        .refusals
        .summarize(&h.state.db, T0 + vigil_server::refusals::WINDOW_SECS + 1);
    let log = h.log.take();
    assert!(
        log.contains("refused an MDM request"),
        "the log capture saw nothing: {log}"
    );

    h.assert_never_repeated(&secret);
    h.assert_never_repeated(&wrong);
}
