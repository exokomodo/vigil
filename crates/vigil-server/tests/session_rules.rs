//! How sessions end, and which requests the session cookie alone is enough for.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{OfflineSecret, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const HOUR: u64 = 3_600;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const ALLY: &str = "mod_ally";
const COLLEAGUE: &str = "mod_colleague";
const LAPTOP: &str = "dev_laptop";
const UDID: &str = "00008130-0011223344556677";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
}

/// How a request carries a session.
#[derive(Clone, Copy)]
enum Session<'a> {
    None,
    Bearer(&'a str),
    ModeratorHeader(&'a str),
    Cookie(&'a str),
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// `ALLY` may act for Sam, who has a laptop that is enrolled in MDM.
fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for id in [ALLY, COLLEAGUE] {
        db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
            .expect("moderator");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
    }
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &random(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: HOUR,
        enrolled_at: T0,
    })
    .expect("device");
    let mdm = random();
    db.create_mdm_enrollment_secret(&mdm, LAPTOP, ALLY, T0)
        .expect("secret");
    let mdm = db.find_mdm_enrollment_secret(&mdm, LAPTOP).expect("find");
    db.authenticate_mdm_enrollment(&mdm.expect("record"), UDID, "topic", T0)
        .expect("enroll");

    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
    }
}

impl Harness {
    fn moderator_session(&self, id: &str) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_moderator_session(&session, id, T0, T0 + 24 * HOUR)
            .expect("session");
        session
    }

    fn user_session(&self, id: &str) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_user_session(&session, id, T0, T0 + 24 * HOUR)
            .expect("session");
        session
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        session: Session<'_>,
        body: &Value,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        let request = match session {
            Session::None => request,
            Session::Bearer(token) => {
                request.header(header::AUTHORIZATION, format!("Bearer {token}"))
            }
            Session::ModeratorHeader(token) => request.header("X-Moderator-Token", token),
            Session::Cookie(token) => {
                request.header(header::COOKIE, format!("vigil_session={token}"))
            }
        };
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, headers, body.to_vec())
    }

    /// End sessions and return the answer, with the number that ended.
    async fn sign_out(&self, path: &str, session: Session<'_>) -> (StatusCode, Value) {
        let (status, _, body) = self.call(Method::POST, path, session, &json!({})).await;
        let body: Value = serde_json::from_slice(&body).expect("json");
        (status, body["sessions_ended"].clone())
    }

    async fn moderator_status(&self, token: &str) -> StatusCode {
        let session = Session::Bearer(token);
        self.call(Method::GET, "mod/dashboard", session, &json!({}))
            .await
            .0
    }

    async fn user_status(&self, user: &str, token: &str) -> StatusCode {
        let path = format!("user/{user}/summary");
        let session = Session::Bearer(token);
        self.call(Method::GET, &path, session, &json!({})).await.0
    }

    fn audited(&self, action: &str) -> Vec<(String, Value)> {
        let entries = self.state.db.list_audit_log(100).expect("audit");
        entries
            .into_iter()
            .filter(|e| e.action == action)
            .map(|e| {
                let details = serde_json::from_str(&e.details_json).expect("details");
                (e.actor_id, details)
            })
            .collect()
    }
}

#[tokio::test]
async fn a_moderator_ends_the_current_session_at_once_and_no_other() {
    let h = harness();
    let current = h.moderator_session(ALLY);
    let other = h.moderator_session(ALLY);
    let colleague = h.moderator_session(COLLEAGUE);

    let (status, headers, _) = h
        .call(
            Method::POST,
            "mod/logout",
            Session::Bearer(&current),
            &json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers[header::SET_COOKIE].to_str().expect("cookie");
    let expired = "vigil_session=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/";
    assert_eq!(cookie, expired);

    assert_eq!(h.moderator_status(&current).await, StatusCode::UNAUTHORIZED);
    assert_eq!(h.moderator_status(&other).await, StatusCode::OK);
    assert_eq!(h.moderator_status(&colleague).await, StatusCode::OK);
    let details = json!({ "sessions_ended": 1, "all": false });
    assert_eq!(
        h.audited("MODERATOR_LOGOUT"),
        [(ALLY.to_owned(), details.clone())]
    );

    // An ended session cannot end anything else, and X-Moderator-Token works like the bearer token.
    let again = h
        .sign_out("mod/logout-all", Session::Bearer(&current))
        .await;
    assert_eq!(again.0, StatusCode::UNAUTHORIZED);
    let last = h
        .sign_out("mod/logout", Session::ModeratorHeader(&other))
        .await;
    assert_eq!(last, (StatusCode::OK, json!(1)));
    assert_eq!(h.moderator_status(&other).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_moderator_ends_all_of_their_sessions_and_nobody_elses() {
    let h = harness();
    let sessions = [(); 3].map(|()| h.moderator_session(ALLY));
    let colleague = h.moderator_session(COLLEAGUE);
    let user = h.user_session(SAM);
    let ended = h
        .sign_out("mod/logout-all", Session::Bearer(&sessions[1]))
        .await;
    assert_eq!(ended, (StatusCode::OK, json!(3)));
    for session in &sessions {
        assert_eq!(h.moderator_status(session).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.moderator_status(&colleague).await, StatusCode::OK);
    assert_eq!(h.user_status(SAM, &user).await, StatusCode::OK);
    let details = json!({ "sessions_ended": 3, "all": true });
    assert_eq!(h.audited("MODERATOR_LOGOUT"), [(ALLY.to_owned(), details)]);
}

#[tokio::test]
async fn a_user_ends_the_current_session_or_all_of_theirs() {
    let h = harness();
    let sessions = [(); 3].map(|()| h.user_session(SAM));
    let alex = h.user_session(ALEX);
    let ended = h
        .sign_out("user/logout", Session::Bearer(&sessions[0]))
        .await;
    assert_eq!(ended, (StatusCode::OK, json!(1)));
    let statuses = [
        h.user_status(SAM, &sessions[0]).await,
        h.user_status(SAM, &sessions[1]).await,
    ];
    assert_eq!(statuses, [StatusCode::UNAUTHORIZED, StatusCode::OK]);

    let ended = h
        .sign_out("user/logout-all", Session::Bearer(&sessions[1]))
        .await;
    assert_eq!(ended, (StatusCode::OK, json!(2)));
    for session in &sessions {
        assert_eq!(h.user_status(SAM, session).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.user_status(ALEX, &alex).await, StatusCode::OK);
    assert_eq!(h.audited("USER_LOGOUT").len(), 2);
}

#[tokio::test]
async fn ending_a_session_needs_a_valid_one_of_the_right_kind() {
    let h = harness();
    let moderator = h.moderator_session(ALLY);
    let user = h.user_session(SAM);
    let unknown = random();
    for (path, wrong_kind) in [
        ("mod/logout", &user),
        ("mod/logout-all", &user),
        ("user/logout", &moderator),
        ("user/logout-all", &moderator),
    ] {
        for session in [
            Session::None,
            Session::Bearer(&unknown),
            Session::Bearer(wrong_kind),
            Session::Cookie(&moderator),
        ] {
            let (status, _) = h.sign_out(path, session).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }
    assert_eq!(h.moderator_status(&moderator).await, StatusCode::OK);
    assert_eq!(h.user_status(SAM, &user).await, StatusCode::OK);

    h.clock.advance(24 * HOUR + 1);
    let expired = h.sign_out("mod/logout", Session::Bearer(&moderator)).await;
    assert_eq!(expired.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_user_session_names_its_own_user_until_it_ends() {
    let h = harness();
    let ask = async |session: Session<'_>| {
        let (status, _, body) = h
            .call(Method::GET, "user/session", session, &json!({}))
            .await;
        let body: Value = serde_json::from_slice(&body).expect("json");
        (status, body)
    };
    let sam = h.user_session(SAM);
    let alex = h.user_session(ALEX);
    for (session, id) in [(&sam, SAM), (&alex, ALEX)] {
        let answer = ask(Session::Bearer(session)).await;
        assert_eq!(answer, (StatusCode::OK, json!({ "user_id": id })));
    }

    let moderator = h.moderator_session(ALLY);
    let unknown = random();
    for refused in [
        Session::None,
        Session::Bearer(&unknown),
        Session::Bearer(&moderator),
        Session::ModeratorHeader(&moderator),
        Session::Cookie(&moderator),
        Session::Cookie(&sam),
    ] {
        assert_eq!(ask(refused).await.0, StatusCode::UNAUTHORIZED);
    }

    h.sign_out("user/logout", Session::Bearer(&sam)).await;
    let signed_out = ask(Session::Bearer(&sam)).await;
    assert_eq!(signed_out.0, StatusCode::UNAUTHORIZED);
    h.clock.advance(24 * HOUR + 1);
    let expired = ask(Session::Bearer(&alex)).await;
    assert_eq!(expired.0, StatusCode::UNAUTHORIZED);
}

/// Every moderator route that changes something or creates a credential, with a body it can parse.
fn acting_routes() -> Vec<(Method, String, Value)> {
    let envelope = json!({
        "payload_jcs": "{}",
        "moderator_key_id": random(),
        "signature_ed25519": random(),
    });
    let cosigned = json!({ "envelope": { "payload_jcs": "{}", "signatures": [] } });
    let device = format!("mod/devices/{LAPTOP}");
    let user = json!({ "user_id": SAM });
    let post = |path: String, body: Value| (Method::POST, path, body);
    let empty = || json!({});
    vec![
        post(
            "mod/register".to_owned(),
            json!({
                "email": "new@example.test",
                "display_name": "New",
                "password": random(),
                "signing_pk_b64": random(),
            }),
        ),
        post("mod/logout".to_owned(), empty()),
        post("mod/logout-all".to_owned(), empty()),
        post("mod/users".to_owned(), json!({ "display_name": "Kim" })),
        post(
            format!("mod/users/{SAM}/check-ins"),
            json!({ "note": "hello" }),
        ),
        post(format!("mod/users/{SAM}/login-code"), empty()),
        post(
            "mod/assignments".to_owned(),
            json!({ "moderator_id": COLLEAGUE, "user_id": SAM, "role": "viewer" }),
        ),
        post("enroll/start".to_owned(), user.clone()),
        post("mod/enrollment-tokens".to_owned(), user),
        post("mod/policies".to_owned(), envelope.clone()),
        post(
            format!("{device}/offline-code"),
            json!({ "challenge": "", "action": "pause_1h" }),
        ),
        post(format!("{device}/unenroll-quorum"), cosigned.clone()),
        post(format!("{device}/key-holders"), cosigned.clone()),
        post(format!("{device}/grants"), envelope),
        post("mod/quorum/qrm_1/approve".to_owned(), cosigned),
        post(
            "mod/requests/req_1/resolve".to_owned(),
            json!({ "approve": false }),
        ),
        (
            Method::PUT,
            "mod/alerts/channels".to_owned(),
            json!({ "kind": "ntfy", "config": {} }),
        ),
        (Method::GET, format!("mdm/profile/{LAPTOP}"), empty()),
        (Method::GET, format!("mdm/enroll-profile/{LAPTOP}"), empty()),
        post(
            format!("mod/mdm/devices/{UDID}/commands"),
            json!({ "request_type": "Restrictions" }),
        ),
    ]
}

#[tokio::test]
async fn the_cookie_alone_changes_nothing_and_creates_no_credential() {
    let h = harness();
    let session = h.moderator_session(ALLY);
    for (method, path, body) in acting_routes() {
        let cookie = Session::Cookie(&session);
        let (status, _, _) = h.call(method, &path, cookie, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(h.state.db.list_audit_log(100).expect("audit").len(), 0);
    assert_eq!(h.moderator_status(&session).await, StatusCode::OK);
}

#[tokio::test]
async fn a_session_sent_in_a_header_creates_login_codes_and_profiles() {
    let h = harness();
    let session = h.moderator_session(ALLY);
    let code = format!("mod/users/{SAM}/login-code");
    let profile = format!("mdm/enroll-profile/{LAPTOP}");
    for sent in [
        Session::Bearer(&session),
        Session::ModeratorHeader(&session),
    ] {
        let created = h.call(Method::POST, &code, sent, &json!({})).await;
        assert_eq!(created.0, StatusCode::CREATED);
        let downloaded = h.call(Method::GET, &profile, sent, &json!({})).await;
        assert_eq!(downloaded.0, StatusCode::OK);
    }
}

#[tokio::test]
async fn the_cookie_alone_reads_no_user_record() {
    let h = harness();
    let session = h.moderator_session(ALLY);
    for path in ["mod/users", "mod/alerts/channels"] {
        let cookie = Session::Cookie(&session);
        let (status, _, _) = h.call(Method::GET, path, cookie, &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let (status, _, _) = h.call(Method::GET, path, Session::None, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    for path in [
        format!("mod/users/{SAM}/digest"),
        format!("mod/users/{SAM}/check-ins"),
        "mod/dashboard".to_owned(),
        "mod/devices".to_owned(),
        format!("mod/devices/{LAPTOP}"),
        "mod/quorum".to_owned(),
        "mod/requests".to_owned(),
        "mod/events".to_owned(),
        "mod/audit".to_owned(),
        format!("mod/mdm/devices/{UDID}"),
    ] {
        let cookie = Session::Cookie(&session);
        let (status, _, _) = h.call(Method::GET, &path, cookie, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(h.state.db.list_audit_log(100).expect("audit").len(), 0);
}

#[test]
fn a_sign_in_code_is_stored_only_while_its_moderator_may_act() {
    let h = harness();
    let db = &h.state.db;
    let store = || db.create_user_login_code("code", SAM, ALLY, T0, T0 + 900);
    db.assign_moderator(ALLY, SAM, "viewer", T0)
        .expect("viewer");
    assert!(matches!(store(), Err(DbError::IssuerMayNotAct)));
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("primary");
    store().expect("stored now, so not before");
}
