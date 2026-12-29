//! Changing a moderator's password, recovering an account with the signing key or with a code from the
//! operator, and who is told.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, RecoveryChallenge, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::login::SIGN_IN_LIMIT;
use vigil_server::moderator_password::{
    CHALLENGE_TTL_SECS, RECOVERY_CODE_TTL_SECS, RECOVERY_CODE_WAIT_SECS, announce_sign_in_changes,
    create_recovery_code,
};
use vigil_server::notify::{AlertDispatcher, AlertKind, MemoryNotifier, NoticeKind};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM: &str = "usr_sam";
/// Primary moderator of Sam.
const ALLY: &str = "mod_ally";
/// Reads Sam's record.
const VIEWER: &str = "mod_viewer";
/// Assigned to nobody.
const OUTSIDER: &str = "mod_outsider";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    alerts: Arc<MemoryNotifier>,
    ally_key: ModeratorKeypair,
    viewer_key: ModeratorKeypair,
    ally_password: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn email(id: &str) -> String {
    format!("{id}@example.test")
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let (ally_key, viewer_key) = (ModeratorKeypair::generate(), ModeratorKeypair::generate());
    let ally_password = random();
    for (id, key, password) in [
        (ALLY, &ally_key, ally_password.clone()),
        (VIEWER, &viewer_key, random()),
        (OUTSIDER, &ModeratorKeypair::generate(), random()),
    ] {
        let key = key.public_key();
        db.create_moderator(
            id,
            &email(id),
            id,
            &password,
            &key.to_base64url(),
            key.key_id(),
            T0,
        )
        .expect("moderator");
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    for (id, role) in [(ALLY, "primary"), (VIEWER, "viewer")] {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    let alerts = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, alerts.clone());
    let clock = Arc::new(ManualServerClock::new(T0));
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
        alerts,
        ally_key,
        viewer_key,
        ally_password,
    }
}

impl Harness {
    async fn call(
        &self,
        method: Method,
        path: &str,
        header: Option<(&str, String)>,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&body.expect("body")).unwrap_or(Value::Null);
        (status, body)
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, None, body).await
    }

    async fn get(&self, path: &str, session: &str) -> (StatusCode, Value) {
        let session = Some(("authorization", format!("Bearer {session}")));
        self.call(Method::GET, path, session, &Value::Null).await
    }

    fn session(&self, id: &str) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_moderator_session(&session, id, T0, T0 + 30 * DAY)
            .expect("session");
        session
    }

    fn user_session(&self) -> String {
        let session = random();
        let db = &self.state.db;
        db.create_user_session(&session, SAM, T0, T0 + 30 * DAY)
            .expect("session");
        session
    }

    async fn sign_in(&self, id: &str, password: &str) -> StatusCode {
        let body = json!({ "email": email(id), "password": password });
        self.post("mod/login", &body).await.0
    }

    async fn change(&self, session: &str, current: &str, new: &str) -> (StatusCode, Value) {
        let session = Some(("authorization", format!("Bearer {session}")));
        let body = json!({ "current_password": current, "new_password": new });
        self.call(Method::POST, "mod/password", session, &body)
            .await
    }

    async fn challenge(&self, email: &str) -> RecoveryChallenge {
        let (status, body) = self
            .post("mod/recover/challenge", &json!({ "email": email }))
            .await;
        assert_eq!(status, StatusCode::OK);
        RecoveryChallenge::parse(body["challenge"].as_str().expect("text")).expect("challenge")
    }

    async fn with_key(
        &self,
        challenge: &RecoveryChallenge,
        signature: &str,
    ) -> (StatusCode, Value) {
        let body = json!({
            "challenge": challenge.to_text().expect("text"),
            "signature_ed25519": signature,
            "new_password": random(),
        });
        self.post("mod/recover/key", &body).await
    }

    async fn with_code(&self, id: &str, code: &str, password: &str) -> StatusCode {
        let body = json!({ "email": email(id), "code": code, "new_password": password });
        self.post("mod/recover/code", &body).await.0
    }

    /// A code that the operator created for `id`, after the server sent the alerts about it.
    async fn announced_code(&self, id: &str) -> String {
        let now = self.now();
        let code = create_recovery_code(&self.state.db, &email(id), now).expect("code");
        announce_sign_in_changes(&self.state)
            .await
            .expect("announce");
        code
    }

    fn now(&self) -> u64 {
        use vigil_server::clock::ServerClock as _;
        self.clock.now_unix_ts()
    }

    fn password_hash(&self, id: &str) -> String {
        let found = self.state.db.get_moderator_by_id(id).expect("read");
        found.expect("moderator").password_hash
    }

    /// Changes that `alerts` got, with the moderator each is about.
    fn alerted(&self) -> Vec<(String, String, TelemetrySeverity)> {
        self.alerts
            .snapshot()
            .into_iter()
            .map(|alert| {
                assert_eq!(
                    alert.kind,
                    AlertKind::from(NoticeKind::ModeratorSignInChanged)
                );
                let field = |name: &str| alert.metadata[name].as_str().expect(name).to_owned();
                (field("moderator_id"), field("change"), alert.severity)
            })
            .collect()
    }

    fn audited(&self, action: &str) -> usize {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries.iter().filter(|e| e.action == action).count()
    }

    /// Wait for the audit entry that a refusal writes in the background.
    async fn refusal_recorded(&self, action: &str) {
        for _ in 0..1_000 {
            if self.audited(action) > 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        panic!("no {action} in the audit log");
    }
}

/// The kinds of change that a list of the API holds.
fn kinds(list: &Value) -> Vec<&str> {
    let list = list.as_array().expect("list");
    list.iter()
        .map(|change| change["change_kind"].as_str().expect("kind"))
        .collect()
}

#[tokio::test]
async fn a_changed_password_ends_the_other_sessions_and_replaces_the_old_one() {
    let h = harness();
    let (current, other) = (h.session(ALLY), h.session(ALLY));
    let colleague = h.session(VIEWER);
    let new = random();
    let (status, body) = h.change(&current, &h.ally_password, &new).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sessions_ended"], 1);

    for (session, expected) in [
        (&current, StatusCode::OK),
        (&other, StatusCode::UNAUTHORIZED),
        (&colleague, StatusCode::OK),
    ] {
        assert_eq!(h.get("mod/dashboard", session).await.0, expected);
    }
    let old = h.sign_in(ALLY, &h.ally_password).await;
    assert_eq!(old, StatusCode::UNAUTHORIZED);
    assert_eq!(h.sign_in(ALLY, &new).await, StatusCode::OK);
}

#[tokio::test]
async fn a_password_change_needs_a_moderator_session_in_a_header_and_the_current_password() {
    let h = harness();
    let before = h.password_hash(ALLY);
    let body = json!({ "current_password": h.ally_password, "new_password": random() });
    let session = h.session(ALLY);
    for header in [
        None,
        Some(("authorization", format!("Bearer {}", random()))),
        Some(("authorization", format!("Bearer {}", h.user_session()))),
        Some((header::COOKIE.as_str(), format!("vigil_session={session}"))),
    ] {
        let (status, _) = h.call(Method::POST, "mod/password", header, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // The session of another moderator says whose password it is, so the ally's does not fit.
    let (status, _) = h
        .change(&h.session(VIEWER), &h.ally_password, &random())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for (current, new, expected) in [
        (random(), random(), StatusCode::FORBIDDEN),
        (
            h.ally_password.clone(),
            "short".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            h.ally_password.clone(),
            email(ALLY),
            StatusCode::BAD_REQUEST,
        ),
        (
            h.ally_password.clone(),
            h.ally_password.clone(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(h.change(&session, &current, &new).await.0, expected);
    }
    h.refusal_recorded("MODERATOR_PASSWORD_CHANGE_FAILED").await;
    assert_eq!(h.password_hash(ALLY), before);
    assert_eq!(h.audited("MODERATOR_PASSWORD_CHANGED"), 0);
    assert_eq!(h.alerted().len(), 0);
}

#[tokio::test]
async fn a_stolen_session_cannot_guess_the_current_password_without_limit() {
    let h = harness();
    let session = h.session(ALLY);
    for _ in 0..SIGN_IN_LIMIT.max_requests {
        let (status, _) = h.change(&session, &random(), &random()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) = h.change(&session, &h.ally_password, &random()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    h.refusal_recorded("MODERATOR_PASSWORD_CHANGE_LIMITED")
        .await;
}

#[tokio::test]
async fn the_signing_key_gives_back_the_sign_in_and_changes_nothing_else() {
    let h = harness();
    let sessions = [h.session(ALLY), h.session(ALLY)];
    let before = h.state.db.get_moderator_by_id(ALLY).expect("read");
    let before = before.expect("moderator");

    let challenge = h.challenge(&email(ALLY).to_uppercase()).await;
    let new = random();
    let body = json!({
        "challenge": challenge.to_text().expect("text"),
        "signature_ed25519": challenge.sign(&h.ally_key).expect("sign"),
        "new_password": new,
    });
    let (status, body) = h.post("mod/recover/key", &body).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "sessions_ended": 2 }), "no session is given");

    for session in &sessions {
        let (status, _) = h.get("mod/dashboard", session).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        h.sign_in(ALLY, &h.ally_password).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.sign_in(ALLY, &new).await, StatusCode::OK);
    let after = h.state.db.get_moderator_by_id(ALLY).expect("read");
    let after = after.expect("moderator");
    assert_ne!(after.password_hash, before.password_hash);
    assert_eq!(
        (
            after.id,
            after.email,
            after.signing_pk_b64,
            after.signing_key_id
        ),
        (
            before.id,
            before.email,
            before.signing_pk_b64,
            before.signing_key_id
        )
    );
}

#[tokio::test]
async fn only_a_fresh_signature_by_the_key_of_the_account_recovers_it() {
    let h = harness();
    let before = h.password_hash(ALLY);
    let mine = h.challenge(&email(ALLY)).await;
    let signature = mine.sign(&h.ally_key).expect("sign");

    // Another moderator's key, for their own account or for this one.
    let wrong_key = mine.sign(&h.viewer_key).expect("sign");
    assert_eq!(
        h.with_key(&mine, &wrong_key).await.0,
        StatusCode::UNAUTHORIZED
    );
    let theirs = h.challenge(&email(VIEWER)).await;
    let for_theirs = theirs.sign(&h.ally_key).expect("sign");
    assert_eq!(
        h.with_key(&theirs, &for_theirs).await.0,
        StatusCode::UNAUTHORIZED
    );
    for malformed in ["", "AAAA"] {
        let (status, _) = h.with_key(&mine, malformed).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // Challenges that this server did not make, signed with the right key.
    let changes: [fn(&mut RecoveryChallenge); 4] = [
        |c| c.challenge_id = random(),
        |c| c.email = email(VIEWER),
        |c| c.expires_at += DAY,
        |c| c.issued_at += 1,
    ];
    for change in changes {
        let mut altered = mine.clone();
        change(&mut altered);
        let signature = altered.sign(&h.ally_key).expect("sign");
        let (status, _) = h.with_key(&altered, &signature).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let foreign = harness().challenge(&email(ALLY)).await;
    let foreign_signature = foreign.sign(&h.ally_key).expect("sign");
    let (status, _) = h.with_key(&foreign, &foreign_signature).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    h.clock.set(mine.expires_at);
    let (status, _) = h.with_key(&mine, &signature).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "expired");
    assert_eq!(mine.expires_at, T0 + CHALLENGE_TTL_SECS);

    h.refusal_recorded("MODERATOR_RECOVERY_FAILED").await;
    assert_eq!(h.password_hash(ALLY), before);
    assert_eq!(h.alerted().len(), 0);

    h.clock.set(mine.expires_at - 1);
    assert_eq!(h.with_key(&mine, &signature).await.0, StatusCode::OK);
    let recovered = h.password_hash(ALLY);
    let (status, _) = h.with_key(&mine, &signature).await;
    assert_eq!(status, StatusCode::CONFLICT, "replayed");
    assert_eq!(h.password_hash(ALLY), recovered);
    assert_eq!(h.audited("MODERATOR_RECOVERED"), 1);
}

#[tokio::test]
async fn a_challenge_from_before_a_password_change_is_refused() {
    let h = harness();
    let challenge = h.challenge(&email(ALLY)).await;
    let signature = challenge.sign(&h.ally_key).expect("sign");
    h.clock.advance(1);
    let (status, _) = h
        .change(&h.session(ALLY), &h.ally_password, &random())
        .await;
    assert_eq!(status, StatusCode::OK);
    let changed = h.password_hash(ALLY);
    let (status, _) = h.with_key(&challenge, &signature).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.password_hash(ALLY), changed);
}

#[tokio::test]
async fn nobody_learns_whether_an_address_has_an_account() {
    let h = harness();
    let mut answers = Vec::new();
    for address in [email(ALLY), "nobody@example.test".to_owned()] {
        let challenge = h.challenge(&address).await;
        assert_eq!(challenge.expires_at, T0 + CHALLENGE_TTL_SECS);
        let signature = challenge.sign(&ModeratorKeypair::generate()).expect("sign");
        let code = json!({ "email": address, "code": "mrc_x", "new_password": random() });
        answers.push((
            h.with_key(&challenge, &signature).await,
            h.post("mod/recover/code", &code).await,
        ));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0].0.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn failed_recoveries_are_limited_for_each_account_and_window() {
    let h = harness();
    let code = h.announced_code(ALLY).await;
    h.clock.advance(RECOVERY_CODE_WAIT_SECS);
    for _ in 0..SIGN_IN_LIMIT.max_requests {
        let status = h.with_code(ALLY, "mrc_wrong", &random()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let limited = h.with_code(ALLY, &code, &random()).await;
    assert_eq!(limited, StatusCode::TOO_MANY_REQUESTS);
    let challenge = h.challenge(&email(ALLY)).await;
    let signature = challenge.sign(&h.ally_key).expect("sign");
    let (status, _) = h.with_key(&challenge, &signature).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    h.refusal_recorded("MODERATOR_RECOVERY_LIMITED").await;

    // Neither the sign-in of the account nor the recovery of another one is affected.
    assert_eq!(h.sign_in(ALLY, &h.ally_password).await, StatusCode::OK);
    let other = h.challenge(&email(VIEWER)).await;
    let signature = other.sign(&h.viewer_key).expect("sign");
    assert_eq!(h.with_key(&other, &signature).await.0, StatusCode::OK);

    h.clock.advance(SIGN_IN_LIMIT.window_secs);
    assert_eq!(h.with_code(ALLY, &code, &random()).await, StatusCode::OK);
}

#[tokio::test]
async fn a_code_from_the_operator_works_once_and_only_a_day_after_the_alerts() {
    let h = harness();
    let session = h.session(ALLY);
    let code = create_recovery_code(&h.state.db, &email(ALLY), T0).expect("code");
    assert_eq!(h.audited("MODERATOR_RECOVERY_CODE_CREATED"), 1);
    let early = h.with_code(ALLY, &code, &random()).await;
    assert_eq!(early, StatusCode::CONFLICT);
    assert_eq!(h.alerted().len(), 0);
    h.clock.advance(RECOVERY_CODE_WAIT_SECS);
    let unannounced = h.with_code(ALLY, &code, &random()).await;
    assert_eq!(unannounced, StatusCode::CONFLICT);

    assert_eq!(announce_sign_in_changes(&h.state).await.expect("sent"), 1);
    assert_eq!(announce_sign_in_changes(&h.state).await.expect("sent"), 0);
    let created = (
        ALLY.to_owned(),
        "recovery_code_created".to_owned(),
        TelemetrySeverity::HighTamper,
    );
    assert_eq!(h.alerted(), [created]);

    // The day counts from the alerts and not from the creation of the code.
    h.clock.advance(RECOVERY_CODE_WAIT_SECS - 1);
    let early = h.with_code(ALLY, &code, &random()).await;
    assert_eq!(early, StatusCode::CONFLICT);
    h.clock.advance(1);

    let other_account = h.with_code(VIEWER, &code, &random()).await;
    assert_eq!(other_account, StatusCode::UNAUTHORIZED);
    let short = h.with_code(ALLY, &code, &random()[..14]).await;
    assert_eq!(short, StatusCode::BAD_REQUEST);

    let new = random();
    assert_eq!(h.with_code(ALLY, &code, &new).await, StatusCode::OK);
    let (status, _) = h.get("mod/dashboard", &session).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.sign_in(ALLY, &new).await, StatusCode::OK);
    let again = h.with_code(ALLY, &code, &random()).await;
    assert_eq!(again, StatusCode::UNAUTHORIZED);
    assert_eq!(h.alerted()[1].1, "recovered_with_code");
    assert_eq!(h.alerted()[1].2, TelemetrySeverity::HighTamper);
}

#[tokio::test]
async fn a_code_ends_when_it_expires_is_replaced_or_the_password_changes() {
    let h = harness();
    let replaced = h.announced_code(ALLY).await;
    h.clock.advance(RECOVERY_CODE_WAIT_SECS);
    let cancelled = h.announced_code(ALLY).await;
    let status = h.with_code(ALLY, &replaced, &random()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .change(&h.session(ALLY), &h.ally_password, &random())
        .await;
    assert_eq!(status, StatusCode::OK);
    h.clock.advance(RECOVERY_CODE_WAIT_SECS);
    let status = h.with_code(ALLY, &cancelled, &random()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let expired = h.announced_code(ALLY).await;
    h.clock.advance(RECOVERY_CODE_TTL_SECS);
    let status = h.with_code(ALLY, &expired, &random()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let unknown = create_recovery_code(&h.state.db, "nobody@example.test", T0);
    assert!(unknown.is_err());
}

#[tokio::test]
async fn the_user_and_the_other_moderators_are_told_and_nobody_else() {
    let h = harness();
    let (status, _) = h
        .change(&h.session(ALLY), &h.ally_password, &random())
        .await;
    assert_eq!(status, StatusCode::OK);
    let challenge = h.challenge(&email(ALLY)).await;
    let signature = challenge.sign(&h.ally_key).expect("sign");
    assert_eq!(h.with_key(&challenge, &signature).await.0, StatusCode::OK);
    h.announced_code(ALLY).await;

    let expected = [
        "recovery_code_created",
        "recovered_with_key",
        "password_changed",
    ];
    let (_, summary) = h
        .get(&format!("user/{SAM}/summary"), &h.user_session())
        .await;
    assert_eq!(kinds(&summary["moderator_sign_in_changes"]), expected);
    let actions = [
        "MODERATOR_PASSWORD_CHANGED",
        "MODERATOR_RECOVERED",
        "MODERATOR_RECOVERY_CODE_CREATED",
    ];
    for (id, seen) in [(ALLY, true), (VIEWER, true), (OUTSIDER, false)] {
        let session = h.session(id);
        let (_, dashboard) = h.get("mod/dashboard", &session).await;
        let own = dashboard["moderator_email"] == email(id);
        assert!(
            own,
            "the console needs the address of the signed-in account"
        );
        let shown = kinds(&dashboard["sign_in_changes"]);
        assert_eq!(shown, if seen { &expected[..] } else { &[] }, "{id}");
        let (_, audit) = h.get("mod/audit", &session).await;
        for action in actions {
            let entries = audit.as_array().expect("entries");
            let found = entries.iter().any(|entry| entry["action"] == action);
            assert_eq!(found, seen, "{id} {action}");
        }
    }
    let mut colleagues = h.state.db.list_colleagues(ALLY).expect("colleagues");
    colleagues.sort();
    assert_eq!(colleagues, [ALLY, VIEWER]);
    assert_eq!(
        h.state.db.list_colleagues(OUTSIDER).expect("colleagues"),
        [OUTSIDER]
    );
    let alerted: Vec<_> = h
        .alerted()
        .into_iter()
        .map(|(_, change, _)| change)
        .collect();
    assert_eq!(
        alerted,
        [
            "password_changed",
            "recovered_with_key",
            "recovery_code_created"
        ]
    );
}
