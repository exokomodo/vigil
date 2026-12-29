//! Who may register the first moderator, and that the bootstrap token opens nothing afterwards.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::{Client, RequestBuilder};
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;

struct Harness {
    state: Arc<AppState>,
    token: String,
    password: String,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn server_state() -> AppState {
    AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    )
}

impl Harness {
    async fn start() -> Self {
        let (bootstrap, token) = BootstrapToken::generate();
        Self::serve(server_state().with_bootstrap_token(bootstrap), token).await
    }

    async fn serve(state: AppState, token: String) -> Self {
        let state = Arc::new(state);
        let (addr, server) =
            spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("spawn server");
        Self {
            state,
            token,
            password: Uuid::new_v4().to_string(),
            base_url: format!("http://{addr}"),
            http: Client::new(),
            server,
        }
    }

    fn register(&self, name: &str) -> RequestBuilder {
        self.http
            .post(format!("{}/api/v1/mod/register", self.base_url))
            .json(&serde_json::json!({
                "email": format!("{name}@example.test"),
                "display_name": name,
                "password": self.password,
                "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
            }))
    }

    async fn sign_in(&self, name: &str) -> String {
        let session: serde_json::Value = self
            .http
            .post(format!("{}/api/v1/mod/login", self.base_url))
            .json(&serde_json::json!({
                "email": format!("{name}@example.test"),
                "password": self.password,
            }))
            .send()
            .await
            .expect("login")
            .json()
            .await
            .expect("session");
        session["token"].as_str().expect("token").to_owned()
    }

    fn moderators(&self) -> u64 {
        self.state.db.count_moderators().expect("count")
    }
}

async fn status(request: RequestBuilder) -> StatusCode {
    request.send().await.expect("response").status()
}

#[tokio::test]
async fn first_registration_is_refused_without_the_token() {
    let h = Harness::start().await;
    let attempts = [
        h.register("none"),
        h.register("empty").header(BOOTSTRAP_TOKEN_HEADER, ""),
        h.register("wrong")
            .header(BOOTSTRAP_TOKEN_HEADER, BootstrapToken::generate().1),
        h.register("prefix")
            .header(BOOTSTRAP_TOKEN_HEADER, &h.token[..h.token.len() - 1]),
        h.register("bearer").bearer_auth(&h.token),
    ];
    for request in attempts {
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.moderators(), 0);
}

#[tokio::test]
async fn a_server_without_a_token_registers_nobody() {
    let h = Harness::serve(server_state(), BootstrapToken::generate().1).await;
    for request in [
        h.register("none"),
        h.register("empty").header(BOOTSTRAP_TOKEN_HEADER, ""),
        h.register("guess").header(BOOTSTRAP_TOKEN_HEADER, &h.token),
    ] {
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.moderators(), 0);
}

#[tokio::test]
async fn the_token_registers_one_moderator_and_then_stops_working() {
    let h = Harness::start().await;
    let with_token = |name| h.register(name).header(BOOTSTRAP_TOKEN_HEADER, &h.token);

    assert_eq!(status(with_token("first")).await, StatusCode::CREATED);
    assert_eq!(status(with_token("again")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(h.register("nobody")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(h.moderators(), 1);

    let session = h.sign_in("first").await;
    // A moderator cannot make an account for somebody else, with or without the used token.
    let second = h.register("second").bearer_auth(&session);
    assert_eq!(status(second).await, StatusCode::FORBIDDEN);
    let second = with_token("second").bearer_auth(&session);
    assert_eq!(status(second).await, StatusCode::FORBIDDEN);
    assert_eq!(h.moderators(), 1);

    let audit = h.state.db.list_audit_log(100).expect("audit");
    let registered: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "MODERATOR_REGISTERED")
        .collect();
    assert_eq!(registered.len(), 1);
    assert_eq!(
        registered[0].target_id.as_ref(),
        Some(&registered[0].actor_id)
    );
    let audit = serde_json::to_string(&audit).expect("json");
    assert!(audit.contains("MODERATOR_REGISTERED"));
    assert!(!audit.contains(&h.token));
}

#[tokio::test]
async fn an_invalid_registration_does_not_use_up_the_token() {
    let h = Harness::start().await;
    let bad_key = h
        .register("first")
        .json(&serde_json::json!({
            "email": "first@example.test",
            "display_name": "first",
            "password": h.password,
            "signing_pk_b64": "not a key",
        }))
        .header(BOOTSTRAP_TOKEN_HEADER, &h.token);
    assert_eq!(status(bad_key).await, StatusCode::BAD_REQUEST);

    let retry = h.register("first").header(BOOTSTRAP_TOKEN_HEADER, &h.token);
    assert_eq!(status(retry).await, StatusCode::CREATED);
}

#[tokio::test]
async fn concurrent_registrations_with_the_token_create_one_moderator() {
    let h = Harness::start().await;
    let attempts: Vec<_> = (0..8)
        .map(|i| {
            let request = h.register(&format!("racer{i}"));
            tokio::spawn(status(request.header(BOOTSTRAP_TOKEN_HEADER, &h.token)))
        })
        .collect();
    let mut created = 0;
    for attempt in attempts {
        match attempt.await.expect("task") {
            StatusCode::CREATED => created += 1,
            status => assert!(
                matches!(status, StatusCode::CONFLICT | StatusCode::UNAUTHORIZED),
                "{status}"
            ),
        }
    }
    assert_eq!((created, h.moderators()), (1, 1));
}
