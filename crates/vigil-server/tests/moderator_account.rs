//! Which passwords a new moderator may choose, and how the session cookie is protected.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::login::MIN_PASSWORD_CHARS;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const ALLY: &str = "ally.of.sam@example.test";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    bootstrap: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// A random password with `chars` characters.
fn password_of(chars: usize) -> String {
    let source = format!("{}{}", random(), random());
    let mut password = String::new();
    for c in source.chars() {
        if password.chars().count() == chars {
            break;
        }
        password.push(c);
    }
    password
}

fn harness() -> Harness {
    let (token, bootstrap) = BootstrapToken::generate();
    let state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    );
    let state = Arc::new(state.with_bootstrap_token(token));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        bootstrap,
    }
}

fn post(path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.expect("response")
    }

    /// Register with the bootstrap token, or with `session` once a moderator exists.
    async fn register(&self, session: Option<&str>, email: &str, password: &str) -> StatusCode {
        let body = json!({
            "email": email,
            "display_name": "Ally",
            "password": password,
            "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
        });
        let request = post("/api/v1/mod/register");
        let request = match session {
            Some(session) => request.header(header::AUTHORIZATION, format!("Bearer {session}")),
            None => request.header(BOOTSTRAP_TOKEN_HEADER, &self.bootstrap),
        };
        let request = request.body(Body::from(body.to_string())).expect("request");
        self.send(request).await.status()
    }

    async fn sign_in(&self, email: &str, password: &str) -> Response {
        let body = json!({ "email": email, "password": password });
        let request = post("/api/v1/mod/login").body(Body::from(body.to_string()));
        self.send(request.expect("request")).await
    }

    /// Register a moderator and return the `Set-Cookie` header of their sign-in.
    async fn session_cookie(&self) -> String {
        let password = random();
        let status = self.register(None, ALLY, &password).await;
        assert_eq!(status, StatusCode::CREATED);
        let response = self.sign_in(ALLY, &password).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE].to_str();
        cookie.expect("cookie").to_owned()
    }

    async fn session_token(&self, password: &str) -> String {
        let response = self.sign_in(ALLY, password).await;
        let cookie = response.headers()[header::SET_COOKIE].to_str();
        let (_, token) = pair(cookie.expect("cookie")).split_once('=').expect("pair");
        token.to_owned()
    }

    fn moderators(&self) -> u64 {
        self.state.db.count_moderators().expect("count")
    }
}

/// The part of a `Set-Cookie` header that a browser sends back.
fn pair(cookie: &str) -> &str {
    cookie.split(';').next().expect("pair")
}

#[tokio::test]
async fn a_short_password_is_refused_for_the_first_and_for_later_moderators() {
    let h = harness();
    for chars in [0, 1, MIN_PASSWORD_CHARS - 1] {
        let status = h.register(None, ALLY, &password_of(chars)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{chars} characters");
    }
    assert_eq!(h.moderators(), 0);

    let password = password_of(MIN_PASSWORD_CHARS);
    let status = h.register(None, ALLY, &password).await;
    assert_eq!(status, StatusCode::CREATED);
    let session = h.session_token(&password).await;
    let short = password_of(MIN_PASSWORD_CHARS - 1);
    for (password, expected) in [
        (short, StatusCode::BAD_REQUEST),
        (random(), StatusCode::CREATED),
    ] {
        let status = h.register(Some(&session), &random(), &password).await;
        assert_eq!(status, expected);
    }
    assert_eq!(h.moderators(), 2);
}

#[tokio::test]
async fn length_is_counted_in_characters_and_not_bytes() {
    let h = harness();
    let wide = |chars| password_of(chars).replace(|_: char| true, "\u{e9}");
    let status = h.register(None, ALLY, &wide(MIN_PASSWORD_CHARS - 1)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = h.register(None, ALLY, &wide(MIN_PASSWORD_CHARS)).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_email_address_of_the_account_is_refused_as_its_password() {
    let h = harness();
    let email = format!("{}@example.test", random());
    for same in [email.clone(), email.to_uppercase(), format!(" {email} ")] {
        let status = h.register(None, &email, &same).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.moderators(), 0);
}

#[tokio::test]
async fn an_account_that_already_has_a_short_password_can_still_sign_in() {
    let h = harness();
    let password = password_of(6);
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key();
    h.state
        .db
        .create_moderator(
            "mod_1",
            ALLY,
            "Ally",
            &password,
            &key.to_base64url(),
            key.key_id(),
            T0,
        )
        .expect("moderator");
    assert_eq!(h.sign_in(ALLY, &password).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_session_cookie_has_every_protective_attribute() {
    let cookie = harness().session_cookie().await;
    let mut attributes: Vec<&str> = cookie.split("; ").skip(1).collect();
    attributes.sort_unstable();
    assert_eq!(
        attributes,
        ["HttpOnly", "Path=/", "SameSite=Strict", "Secure"]
    );
}

#[tokio::test]
async fn the_cookie_reads_and_a_post_with_it_alone_changes_nothing() {
    let h = harness();
    let cookie = h.session_cookie().await;
    let create_user = |content_type| {
        let body = json!({ "display_name": "Sam" }).to_string();
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/mod/users")
            .header(header::COOKIE, pair(&cookie))
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .expect("request")
    };
    // The content types that a browser sends to another origin without asking first.
    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
    ] {
        let status = h.send(create_user(content_type)).await.status();
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type}");
    }
    assert_eq!(h.state.db.list_users().expect("users").len(), 0);

    let status = h.send(create_user("application/json")).await.status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.state.db.list_users().expect("users").len(), 0);

    let read = Request::builder()
        .uri("/api/v1/mod/users")
        .header(header::COOKIE, pair(&cookie))
        .body(Body::empty())
        .expect("request");
    assert_eq!(h.send(read).await.status(), StatusCode::OK);
}
