//! Moderator sign-in: the same answers whether or not an account exists, and a limit on attempts.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AuditLogRecord, Database};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

/// The start of a window of the attempt limit.
const T0: u64 = 1_797_600_000;
const ATTEMPTS: usize = 10;
const WINDOW_SECS: u64 = 300;
const ALLY: &str = "ally@example.test";
const COLLEAGUE: &str = "colleague@example.test";
const NOBODY: &str = "nobody@example.test";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    clock: Arc<ManualServerClock>,
    password: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let password = random();
    for email in [ALLY, COLLEAGUE] {
        let keypair = ModeratorKeypair::generate();
        let public_key = keypair.public_key();
        db.create_moderator(
            email,
            email,
            email,
            &password,
            &public_key.to_base64url(),
            public_key.key_id(),
            T0,
        )
        .expect("moderator");
    }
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
        password,
    }
}

impl Harness {
    async fn sign_in(&self, email: &str, password: &str) -> (StatusCode, Value) {
        let body = json!({ "email": email, "password": password });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/mod/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        // The audit entry is written by a task that was started before the response.
        tokio::task::yield_now().await;
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn status(&self, email: &str, password: &str) -> StatusCode {
        self.sign_in(email, password).await.0
    }

    fn audit(&self) -> Vec<AuditLogRecord> {
        self.state.db.list_audit_log(100).expect("audit")
    }
}

#[tokio::test]
async fn unknown_and_known_accounts_get_the_same_answers() {
    let h = harness();
    for attempt in 0..=ATTEMPTS {
        let known = h.sign_in(ALLY, &random()).await;
        let unknown = h.sign_in(NOBODY, &random()).await;
        assert_eq!(known, unknown);
        let expected = if attempt < ATTEMPTS {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(known.0, expected);
    }
}

#[tokio::test]
async fn attempts_are_limited_per_account_until_the_window_ends() {
    let h = harness();
    // Every spelling that finds the account counts against it.
    for email in [ALLY, "  Ally@Example.test "].iter().cycle().take(ATTEMPTS) {
        assert_eq!(h.status(email, &random()).await, StatusCode::UNAUTHORIZED);
    }
    let limited = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(h.status(ALLY, &h.password).await, limited);
    assert_eq!(h.status(COLLEAGUE, &h.password).await, StatusCode::OK);

    h.clock.advance(WINDOW_SECS - 1);
    assert_eq!(h.status(ALLY, &h.password).await, limited);
    h.clock.advance(1);
    assert_eq!(h.status(ALLY, &h.password).await, StatusCode::OK);
}

#[tokio::test]
async fn successful_sign_ins_are_recorded_and_do_not_use_up_the_limit() {
    let h = harness();
    for _ in 0..=ATTEMPTS {
        assert_eq!(h.status(ALLY, &h.password).await, StatusCode::OK);
    }
    let audit = h.audit();
    assert_eq!(audit.len(), ATTEMPTS + 1);
    let ally = h.state.db.get_moderator_by_email(ALLY).expect("query");
    let ally = ally.expect("moderator").id;
    for entry in audit {
        assert_eq!(entry.action, "MODERATOR_LOGIN");
        assert_eq!(entry.actor_type, "moderator");
        assert_eq!(entry.actor_id, ally);
    }
}

#[tokio::test]
async fn simultaneous_attempts_do_not_exceed_the_limit() {
    let h = Arc::new(harness());
    let attempts: Vec<_> = (0..ATTEMPTS * 2)
        .map(|_| {
            let h = Arc::clone(&h);
            tokio::spawn(async move { h.status(ALLY, &random()).await })
        })
        .collect();
    let mut checked = 0;
    for attempt in attempts {
        if attempt.await.expect("attempt") == StatusCode::UNAUTHORIZED {
            checked += 1;
        }
    }
    assert_eq!(checked, ATTEMPTS);
}

#[tokio::test]
async fn refused_sign_ins_are_recorded_once_per_window_and_without_the_password() {
    let h = harness();
    let guess = random();
    for _ in 0..ATTEMPTS * 2 {
        h.status(ALLY, &guess).await;
        h.status(NOBODY, &guess).await;
    }
    let audit = h.audit();
    let actions: Vec<&str> = audit.iter().map(|row| row.action.as_str()).collect();
    assert_eq!(
        actions,
        ["MODERATOR_LOGIN_LIMITED", "MODERATOR_LOGIN_FAILED"]
    );
    for row in &audit {
        assert_eq!(row.target_id.as_deref(), Some(ALLY));
        assert!(!row.details_json.contains(&guess), "audit holds a password");
    }

    h.clock.advance(WINDOW_SECS);
    h.status(ALLY, &guess).await;
    assert_eq!(h.audit().len(), 3);
}

#[tokio::test]
async fn attempts_for_many_other_addresses_do_not_restore_the_attempts_of_an_account() {
    let h = harness();
    for _ in 0..ATTEMPTS {
        assert_eq!(h.status(ALLY, &random()).await, StatusCode::UNAUTHORIZED);
    }
    let limited = StatusCode::TOO_MANY_REQUESTS;
    let mut sharing = 0;
    for _ in 0..50 {
        let status = h.status(&random(), &random()).await;
        assert!([StatusCode::UNAUTHORIZED, limited].contains(&status));
        sharing += usize::from(status == limited);
    }
    // Each has a chance of one in 65,536 to share the counter of the account.
    assert!(sharing <= 2, "{sharing} of 50 were limited");
    assert_eq!(h.status(ALLY, &h.password).await, limited);
    assert_eq!(h.status(COLLEAGUE, &h.password).await, StatusCode::OK);
}
