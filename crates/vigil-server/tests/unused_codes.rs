//! What a moderator handed out and nobody has used ends when their sign-in changes. What was used, and what comes from
//! others, stays.

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, OfflineSecret, RecoveryChallenge, ServerKeypair,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, NewDevice};
use vigil_server::moderator_password::{
    RECOVERY_CODE_WAIT_SECS, announce_sign_in_changes, create_recovery_code,
};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const CREATED: u64 = 1_797_753_600;
/// When a recovery code from [`CREATED`] works.
const T0: u64 = CREATED + RECOVERY_CODE_WAIT_SECS;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const COLLEAGUE: &str = "mod_colleague";
const PHONE: &str = "dev_phone";
const TABLET: &str = "dev_tablet";
const OPERATOR: &str = "opr_1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Password,
    RecoveredWithKey,
    RecoveredWithCode,
    TurnedOff,
}

impl Change {
    const ALL: [Self; 4] = [
        Self::Password,
        Self::RecoveredWithKey,
        Self::RecoveredWithCode,
        Self::TurnedOff,
    ];

    fn log_entry(self) -> &'static str {
        match self {
            Self::Password => "MODERATOR_PASSWORD_CHANGED",
            Self::RecoveredWithKey | Self::RecoveredWithCode => "MODERATOR_RECOVERED",
            Self::TurnedOff => "MODERATOR_SIGN_IN_TURNED_OFF",
        }
    }
}

struct Harness {
    state: Arc<AppState>,
    app: Router,
    password: String,
    signer: ModeratorKeypair,
    recovery_code: String,
    operator: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn email(id: &str) -> String {
    format!("{id}@example.test")
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let (password, signer) = (random(), ModeratorKeypair::generate());
    for id in [ALLY, COLLEAGUE] {
        let (key, password) = if id == ALLY {
            (&signer, password.clone())
        } else {
            (&ModeratorKeypair::generate(), random())
        };
        let public = key.public_key().to_base64url();
        let key_id = key.key_id();
        db.create_moderator(id, &email(id), id, &password, &public, key_id, CREATED)
            .expect("moderator");
    }
    db.create_user(SAM, SAM, None, CREATED).expect("user");
    for (id, role) in [(ALLY, "primary"), (COLLEAGUE, "backup")] {
        db.assign_moderator(id, SAM, role, CREATED).expect("assign");
    }
    for id in [PHONE, TABLET] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "ios",
            device_pk_b64: "",
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: CREATED,
        })
        .expect("device");
    }
    let operator = random();
    db.in_transaction(|tx| {
        tx.insert_operator(OPERATOR, "robin", "no password", CREATED)?;
        tx.insert_operator_session(&operator, OPERATOR, T0, T0 + 900)
    })
    .expect("operator");
    let clock = Arc::new(ManualServerClock::new(CREATED));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let recovery_code = create_recovery_code(&state.db, &email(ALLY), CREATED).expect("code");
    announce_sign_in_changes(&state).await.expect("announce");
    clock.set(T0);
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        password,
        signer,
        recovery_code,
        operator,
    }
}

impl Harness {
    fn db(&self) -> &Database {
        &self.state.db
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        session: Option<&str>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&bytes.expect("body")).unwrap_or_default();
        (status, body)
    }

    async fn post(&self, path: &str, session: Option<&str>, body: &Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, session, body).await
    }

    fn session(&self, id: &str) -> String {
        let session = random();
        self.db()
            .create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        session
    }

    async fn sign_in_code(&self, session: &str) -> String {
        let path = format!("mod/users/{SAM}/login-code");
        let (status, body) = self.post(&path, Some(session), &json!({})).await;
        assert_eq!(status, StatusCode::CREATED);
        body["login_code"].as_str().expect("code").to_owned()
    }

    async fn enrollment_token(&self, session: &str) -> String {
        let body = json!({ "user_id": SAM, "expected_tier": "TIER_2_HARDENED" });
        let (status, body) = self
            .post("mod/enrollment-tokens", Some(session), &body)
            .await;
        assert_eq!(status, StatusCode::CREATED);
        body["enrollment_token"].as_str().expect("token").to_owned()
    }

    fn profile(&self, moderator: &str, device: &str) -> String {
        let secret = random();
        self.db()
            .create_mdm_enrollment_secret(&secret, device, moderator, T0)
            .expect("profile");
        secret
    }

    fn profile_works(&self, secret: &str, device: &str) -> bool {
        let found = self.db().find_mdm_enrollment_secret(secret, device);
        found.expect("read").expect("profile").revoked_at.is_none()
    }

    /// The secret of an invitation to help Sam.
    async fn invitation(&self, session: &str) -> String {
        let path = format!("mod/users/{SAM}/invitations");
        let body = json!({ "invited_name": "Kim", "role": "viewer" });
        let (status, body) = self.post(&path, Some(session), &body).await;
        assert_eq!(status, StatusCode::CREATED);
        body["secret"].as_str().expect("secret").to_owned()
    }

    async fn accept(&self, secret: &str) -> StatusCode {
        let body = json!({
            "secret": secret,
            "email": email(&random()),
            "display_name": "Kim",
            "password": random(),
            "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
        });
        self.post("invitations/accept", None, &body).await.0
    }

    async fn use_code(&self, code: &str) -> (StatusCode, Value) {
        self.post("user/login", None, &json!({ "login_code": code }))
            .await
    }

    async fn enroll(&self, token: &str) -> (StatusCode, Value) {
        let body = json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        });
        self.post("enroll", None, &body).await
    }

    async fn is_person_signed_in(&self, session: &str) -> bool {
        let answer = self
            .send(Method::GET, "user/session", Some(session), &Value::Null)
            .await;
        answer.0 == StatusCode::OK
    }

    /// Change the sign-in of [`ALLY`], who is signed in with `session`.
    async fn change(&self, change: Change, session: &str) -> StatusCode {
        let new = random();
        match change {
            Change::Password => {
                let body = json!({ "current_password": self.password, "new_password": new });
                self.post("mod/password", Some(session), &body).await.0
            }
            Change::RecoveredWithKey => {
                let body = json!({ "email": email(ALLY) });
                let (_, answer) = self.post("mod/recover/challenge", None, &body).await;
                let text = answer["challenge"].as_str().expect("challenge");
                let challenge = RecoveryChallenge::parse(text).expect("challenge");
                let body = json!({
                    "challenge": text,
                    "signature_ed25519": challenge.sign(&self.signer).expect("signature"),
                    "new_password": new,
                });
                self.post("mod/recover/key", None, &body).await.0
            }
            Change::RecoveredWithCode => {
                let body = json!({
                    "email": email(ALLY),
                    "code": self.recovery_code,
                    "new_password": new,
                });
                self.post("mod/recover/code", None, &body).await.0
            }
            Change::TurnedOff => {
                let path = format!("operator/moderators/{ALLY}/sign-in");
                let body = json!({ "sign_in_on": false });
                self.send(Method::PUT, &path, Some(&self.operator), &body)
                    .await
                    .0
            }
        }
    }

    /// The numbers of unused codes in the entries with this action.
    fn logged(&self, action: &str) -> Vec<Value> {
        let log = self.db().list_audit_log(1_000).expect("log").into_iter();
        log.filter(|entry| entry.action == action)
            .map(|entry| {
                let details: Value = serde_json::from_str(&entry.details_json).expect("details");
                details["unused_codes_ended"].clone()
            })
            .collect()
    }
}

#[tokio::test]
async fn every_change_ends_what_nobody_used_and_nothing_else() {
    for change in Change::ALL {
        let h = harness().await;
        let (ally, colleague) = (h.session(ALLY), h.session(COLLEAGUE));
        let code = h.sign_in_code(&ally).await;
        let used_code = h.sign_in_code(&ally).await;
        let token = h.enrollment_token(&ally).await;
        let used_token = h.enrollment_token(&ally).await;
        let profile = h.profile(ALLY, PHONE);
        let used_profile = h.profile(ALLY, TABLET);
        let invitation = h.invitation(&ally).await;
        let used_invitation = h.invitation(&ally).await;
        assert_eq!(h.accept(&used_invitation).await, StatusCode::CREATED);
        let others_code = h.sign_in_code(&colleague).await;
        let others_token = h.enrollment_token(&colleague).await;

        let (status, person) = h.use_code(&used_code).await;
        assert_eq!(status, StatusCode::OK);
        let person = person["token"].as_str().expect("session");
        assert_eq!(h.enroll(&used_token).await.0, StatusCode::CREATED);
        let found = h.db().find_mdm_enrollment_secret(&used_profile, TABLET);
        let found = found.expect("read").expect("profile");
        h.db()
            .authenticate_mdm_enrollment(&found, "UDID-1", "topic", T0)
            .expect("enrolled");

        assert_eq!(h.change(change, &ally).await, StatusCode::OK, "{change:?}");

        assert_eq!(h.use_code(&code).await.0, StatusCode::UNAUTHORIZED);
        let (status, answer) = h.enroll(&token).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let says = answer["error"].as_str().expect("error");
        assert!(says.contains("ask the moderator for a new one"));
        assert!(!h.profile_works(&profile, PHONE));
        assert_eq!(h.accept(&invitation).await, StatusCode::UNAUTHORIZED);

        assert!(h.is_person_signed_in(person).await, "{change:?}");
        assert!(h.profile_works(&used_profile, TABLET));
        assert_eq!(h.enroll(&used_token).await.0, StatusCode::CONFLICT);
        assert_eq!(h.use_code(&others_code).await.0, StatusCode::OK);
        assert_eq!(h.enroll(&others_token).await.0, StatusCode::CREATED);
        assert_eq!(h.logged(change.log_entry()), [json!(4)], "{change:?}");
    }
}

#[tokio::test]
async fn a_refused_change_ends_nothing() {
    let h = harness().await;
    let ally = h.session(ALLY);
    let code = h.sign_in_code(&ally).await;
    let token = h.enrollment_token(&ally).await;
    let body = json!({ "current_password": random(), "new_password": random() });
    let (status, _) = h.post("mod/password", Some(&ally), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let path = format!("operator/moderators/{ALLY}/sign-in");
    let (status, _) = h
        .send(
            Method::PUT,
            &path,
            Some(&ally),
            &json!({ "sign_in_on": false }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.use_code(&code).await.0, StatusCode::OK);
    assert_eq!(h.enroll(&token).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn turning_a_sign_in_on_brings_no_code_back_and_ends_none() {
    let h = harness().await;
    let ally = h.session(ALLY);
    let code = h.sign_in_code(&ally).await;
    assert_eq!(h.change(Change::TurnedOff, &ally).await, StatusCode::OK);
    let others = h.sign_in_code(&h.session(COLLEAGUE)).await;
    h.db()
        .in_transaction(|tx| tx.switch_moderator_sign_in(ALLY, OPERATOR, true, T0))
        .expect("on");
    assert_eq!(h.use_code(&code).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.use_code(&others).await.0, StatusCode::OK);
    let new = h.sign_in_code(&h.session(ALLY)).await;
    assert_eq!(h.use_code(&new).await.0, StatusCode::OK);
}

/// Whichever of the two comes first, the other waits for it. A code that was used first counts as used, and one that ended
/// first opens nothing.
#[tokio::test]
async fn a_code_that_is_used_at_the_same_moment_is_used_or_ended() {
    for code_first in [true, false] {
        let h = harness().await;
        let ally = h.session(ALLY);
        let code = h.sign_in_code(&ally).await;
        let token = h.enrollment_token(&ally).await;
        let person = random();
        let turn_off = |state: &AppState| {
            state
                .db
                .in_transaction(|tx| tx.switch_moderator_sign_in(ALLY, OPERATOR, false, T0))
                .expect("off");
        };
        let (done, waiting) = mpsc::channel();
        let must_wait = || {
            let early = waiting.recv_timeout(Duration::from_millis(200));
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
        };
        if code_first {
            let other = h
                .db()
                .in_transaction(|tx| {
                    let redeemed = tx.redeem_user_login_code(&code, &person, T0, T0 + 900)?;
                    assert_eq!(redeemed.as_deref(), Some(SAM));
                    let state = Arc::clone(&h.state);
                    let other = thread::spawn(move || {
                        turn_off(&state);
                        done.send(()).expect("still waiting");
                    });
                    must_wait();
                    Ok::<_, DbError>(other)
                })
                .expect("signed in");
            other.join().expect("thread");
            // Only the enrollment token was left.
            assert_eq!(h.logged(Change::TurnedOff.log_entry()), [json!(1)]);
        } else {
            let other = h
                .db()
                .in_transaction(|tx| {
                    tx.switch_moderator_sign_in(ALLY, OPERATOR, false, T0)?;
                    let (state, code, person) =
                        (Arc::clone(&h.state), code.clone(), person.clone());
                    let other = thread::spawn(move || {
                        let redeemed = state.db.in_transaction(|tx| {
                            tx.redeem_user_login_code(&code, &person, T0, T0 + 900)
                        });
                        let consumed = state.db.consume_enrollment_token(&token, T0);
                        done.send(()).expect("still waiting");
                        assert_eq!(redeemed.expect("read"), None);
                        assert!(matches!(consumed, Err(DbError::NotFound(_))));
                    });
                    must_wait();
                    Ok::<_, DbError>(other)
                })
                .expect("off");
            other.join().expect("thread");
            assert_eq!(h.logged(Change::TurnedOff.log_entry()), [json!(2)]);
        }
        assert_eq!(h.is_person_signed_in(&person).await, code_first);
    }
}
