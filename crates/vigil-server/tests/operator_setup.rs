//! Who may set up a new server with the setup token, and that the token opens nothing afterwards.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::{create_operator, remove_operator};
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

fn new_database() -> Database {
    Database::open_in_memory(generate_master_key()).expect("db")
}

fn server_state(db: Database) -> AppState {
    AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    )
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn add_moderator(db: &Database) {
    db.create_moderator(
        "mod_ally",
        "ally@example.test",
        "Ally",
        &random(),
        "pk",
        "key",
        T0,
    )
    .expect("moderator");
}

/// What `vigil-server create-operator` does.
fn add_operator(db: &Database) {
    let dir = tempfile::tempdir().expect("tempdir");
    create_operator(db, "robin", &dir.path().join("password"), T0).expect("operator");
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(new_database()).await
    }

    async fn start_with(db: Database) -> Self {
        let (bootstrap, token) = BootstrapToken::generate();
        Self::serve(server_state(db).with_bootstrap_token(bootstrap), token).await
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
            password: random(),
            base_url: format!("http://{addr}"),
            http: Client::new(),
            server,
        }
    }

    fn post(&self, path: &str, body: &Value) -> RequestBuilder {
        self.http
            .post(format!("{}/api/v1/{path}", self.base_url))
            .json(body)
    }

    fn register(&self, name: &str) -> RequestBuilder {
        let body = json!({ "name": name, "password": self.password });
        self.post("operator/register", &body)
    }

    fn register_with_token(&self, name: &str) -> RequestBuilder {
        self.register(name)
            .header(BOOTSTRAP_TOKEN_HEADER, &self.token)
    }

    fn has_operator(&self, name: &str) -> bool {
        self.state.db.get_operator(name).expect("db").is_some()
    }
}

async fn status(request: RequestBuilder) -> StatusCode {
    request.send().await.expect("response").status()
}

async fn answer(request: RequestBuilder) -> Value {
    let response = request.send().await.expect("response");
    assert!(response.status().is_success());
    response.json().await.expect("json")
}

#[tokio::test]
async fn a_new_server_is_not_set_up_without_the_token() {
    let h = Harness::start().await;
    let attempts = [
        h.register("robin"),
        h.register("robin").header(BOOTSTRAP_TOKEN_HEADER, ""),
        h.register("robin")
            .header(BOOTSTRAP_TOKEN_HEADER, BootstrapToken::generate().1),
        h.register("robin")
            .header(BOOTSTRAP_TOKEN_HEADER, &h.token[..h.token.len() - 1]),
        h.register("robin").bearer_auth(&h.token),
    ];
    for request in attempts {
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }
    assert!(!h.has_operator("robin"));
}

#[tokio::test]
async fn a_server_without_a_token_is_set_up_by_nobody() {
    let h = Harness::serve(server_state(new_database()), BootstrapToken::generate().1).await;
    for request in [
        h.register("robin"),
        h.register("robin").header(BOOTSTRAP_TOKEN_HEADER, ""),
        h.register_with_token("robin"),
    ] {
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }
    assert!(!h.has_operator("robin"));
}

#[tokio::test]
async fn the_token_creates_an_operator_who_invites_the_first_moderator() {
    let h = Harness::start().await;
    let made = h.register_with_token("robin").send().await.expect("answer");
    assert_eq!(made.status(), StatusCode::CREATED);
    let made: Value = made.json().await.expect("json");
    let id = made["operator_id"].as_str().expect("id");
    assert_eq!(made.as_object().expect("object").len(), 1);

    // Once is once, also while there is no moderator yet.
    let again = h.register_with_token("kit");
    assert_eq!(status(again).await, StatusCode::UNAUTHORIZED);
    assert!(!h.has_operator("kit"));

    let credentials = json!({ "name": "robin", "password": h.password });
    let session = answer(h.post("operator/login", &credentials)).await;
    let session = session["token"].as_str().expect("session");
    let invitation = answer(
        h.post("operator/invitations", &json!({}))
            .bearer_auth(session),
    );
    let secret = invitation.await["secret"].clone();
    let password = random();
    let account = json!({
        "secret": secret,
        "email": "ally@example.test",
        "display_name": "Ally",
        "password": password,
        "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
    });
    answer(h.post("invitations/accept", &account)).await;
    let credentials = json!({ "email": "ally@example.test", "password": password });
    let moderator = answer(h.post("mod/login", &credentials)).await;

    // The two accounts are separate, also if one person has both.
    let users = json!({ "display_name": "Sam" });
    let as_operator = h.post("mod/users", &users).bearer_auth(session);
    assert_eq!(status(as_operator).await, StatusCode::UNAUTHORIZED);
    let as_moderator = h
        .post("operator/invitations", &json!({}))
        .bearer_auth(moderator["token"].as_str().expect("session"));
    assert_eq!(status(as_moderator).await, StatusCode::UNAUTHORIZED);

    let audit = h.state.db.list_audit_log(100).expect("audit");
    let created: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "OPERATOR_CREATED")
        .collect();
    assert_eq!(created.len(), 1);
    // The entry of an account that the command made names the program instead.
    assert_eq!(created[0].actor_id, id);
    assert_eq!(created[0].target_id, None);
    let audit = serde_json::to_string(&audit).expect("json");
    assert!(!audit.contains(&h.token), "the log has the token");
}

#[tokio::test]
async fn a_used_token_stays_used_when_the_operator_is_removed_and_the_server_starts_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let h = Harness::start_with(Database::open(&path, key).expect("db")).await;
    assert_eq!(
        status(h.register_with_token("robin")).await,
        StatusCode::CREATED
    );
    remove_operator(&h.state.db, "robin", T0).expect("removed");
    let again = h.register_with_token("robin");
    assert_eq!(status(again).await, StatusCode::UNAUTHORIZED);

    // The same file is given to the server when it starts again.
    let token = BootstrapToken::parse(&h.token).expect("token");
    let db = Database::open(&path, key).expect("db");
    let state = server_state(db).with_bootstrap_token(token);
    let restarted = Harness::serve(state, h.token.clone()).await;
    assert!(restarted.state.db.is_unclaimed().expect("db"));
    let again = restarted.register_with_token("robin");
    assert_eq!(status(again).await, StatusCode::UNAUTHORIZED);

    // A new one works, and the one before it does not.
    let (new, text) = BootstrapToken::generate();
    let db = Database::open(&path, key).expect("db");
    let restarted = Harness::serve(server_state(db).with_bootstrap_token(new), text).await;
    let old = restarted
        .register("robin")
        .header(BOOTSTRAP_TOKEN_HEADER, &h.token);
    assert_eq!(status(old).await, StatusCode::UNAUTHORIZED);
    let new = restarted.register_with_token("robin");
    assert_eq!(status(new).await, StatusCode::CREATED);
}

#[tokio::test]
async fn a_token_that_an_earlier_start_printed_has_expired() {
    let h = Harness::start().await;
    let earlier = h
        .register("robin")
        .header(BOOTSTRAP_TOKEN_HEADER, BootstrapToken::generate().1);
    assert_eq!(status(earlier).await, StatusCode::UNAUTHORIZED);
    assert!(h.state.db.is_unclaimed().expect("db"));
}

#[tokio::test]
async fn the_token_does_nothing_on_a_server_that_has_somebody() {
    for add in [add_moderator, add_operator] {
        let db = new_database();
        add(&db);
        let h = Harness::start_with(db).await;
        assert!(!h.state.db.is_unclaimed().expect("db"));
        let refused = h.register_with_token("kit");
        assert_eq!(status(refused).await, StatusCode::UNAUTHORIZED);
        assert!(!h.has_operator("kit"));
    }
}

#[tokio::test]
async fn somebody_who_comes_while_the_server_runs_ends_the_token() {
    let h = Harness::start().await;
    add_operator(&h.state.db);
    let refused = h.register_with_token("kit");
    assert_eq!(status(refused).await, StatusCode::UNAUTHORIZED);
    assert!(!h.has_operator("kit"));
}

#[tokio::test]
async fn an_account_that_cannot_be_created_does_not_use_up_the_token() {
    let h = Harness::start().await;
    let same = "robin-looks-after-the-server";
    for (name, password) in [
        ("", h.password.as_str()),
        ("robin the operator", &h.password),
        ("robin@example.test", &h.password),
        (&"n".repeat(65), &h.password),
        ("robin", &h.password[..14]),
        (same, &same.to_uppercase()),
    ] {
        let body = json!({ "name": name, "password": password });
        let refused = h
            .post("operator/register", &body)
            .header(BOOTSTRAP_TOKEN_HEADER, &h.token);
        assert_eq!(status(refused).await, StatusCode::BAD_REQUEST, "{name}");
    }
    let retry = h.register_with_token("robin");
    assert_eq!(status(retry).await, StatusCode::CREATED);
}

#[tokio::test]
async fn two_uses_at_the_same_moment_create_one_operator() {
    let h = Harness::start().await;
    let attempts: Vec<_> = (0..8)
        .map(|i| tokio::spawn(status(h.register_with_token(&format!("racer{i}")))))
        .collect();
    let mut created = 0;
    for attempt in attempts {
        match attempt.await.expect("task") {
            StatusCode::CREATED => created += 1,
            status => assert_eq!(status, StatusCode::UNAUTHORIZED),
        }
    }
    let operators = (0..8).filter(|i| h.has_operator(&format!("racer{i}")));
    assert_eq!((created, operators.count()), (1, 1));
}
