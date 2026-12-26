//! A moderator gives a device another name. The user sees it, and no name goes into the audit log.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, ModeratorKeypair, OfflineSecret, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const LAPTOP: &str = "dev_laptop";
const OLD_NAME: &str = "linux-workstation";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    sessions: [(&'static str, String); 3],
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let sessions = [ALLY, VIEWER, STRANGER].map(|id| {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 3_600)
            .expect("session");
        (id, session)
    });
    for (user, moderator) in [(SAM, ALLY), (ALEX, STRANGER)] {
        db.create_user_with_primary(user, user, None, moderator, T0)
            .expect("user");
    }
    db.assign_moderator(VIEWER, SAM, "viewer", T0)
        .expect("viewer");
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: OLD_NAME,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        sessions,
    }
}

impl Harness {
    fn session(&self, moderator: &str) -> &str {
        let found = self.sessions.iter().find(|(id, _)| *id == moderator);
        &found.expect("session").1
    }

    async fn send(
        &self,
        (method, path): (&str, &str),
        session: Option<&str>,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn rename(&self, device: &str, session: Option<&str>, name: &str) -> (StatusCode, Value) {
        let path = format!("/api/v1/mod/devices/{device}/name");
        self.send(("POST", &path), session, Some(&json!({ "name": name })))
            .await
    }

    fn name(&self) -> String {
        let device = self.state.db.get_device(LAPTOP).expect("db");
        device.expect("device").name
    }

    /// The details of every entry about a rename.
    fn audited(&self) -> Vec<(String, Option<String>, String)> {
        let log = self.state.db.list_audit_log(1_000).expect("audit log");
        log.into_iter()
            .filter(|entry| entry.action == "DEVICE_RENAMED")
            .map(|entry| (entry.actor_id, entry.target_id, entry.details_json))
            .collect()
    }
}

#[tokio::test]
async fn the_user_sees_the_new_name_and_the_audit_log_has_none() {
    let h = harness();
    let (status, body) = h
        .rename(LAPTOP, Some(h.session(ALLY)), "  Sam's desk 🙂 ")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Sam's desk 🙂");

    let entry = (ALLY.to_owned(), Some(LAPTOP.to_owned()), "{}".to_owned());
    assert_eq!(h.audited(), [entry]);

    let session = random();
    h.state
        .db
        .create_user_session(&session, SAM, T0, T0 + 3_600)
        .expect("session");
    let (status, summary) = h
        .send(
            ("GET", &format!("/api/v1/user/{SAM}/summary")),
            Some(&session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["devices"][0]["name"], "Sam's desk 🙂");
    // The user cannot rename it.
    assert_eq!(
        h.rename(LAPTOP, Some(&session), "Other").await.0,
        StatusCode::UNAUTHORIZED
    );

    // The same name again changes nothing, so nothing is recorded.
    let again = h
        .rename(LAPTOP, Some(h.session(ALLY)), "Sam's desk 🙂")
        .await;
    assert_eq!(again.0, StatusCode::OK);
    assert_eq!(h.audited().len(), 1);
}

#[tokio::test]
async fn nobody_else_can_rename_a_device() {
    let h = harness();
    for (session, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(random()), StatusCode::UNAUTHORIZED),
        (Some(h.session(VIEWER).to_owned()), StatusCode::FORBIDDEN),
        (Some(h.session(STRANGER).to_owned()), StatusCode::FORBIDDEN),
    ] {
        let (answered, body) = h.rename(LAPTOP, session.as_deref(), "Other").await;
        assert_eq!(answered, status, "{body}");
    }
    let unknown = h.rename("dev_none", Some(h.session(ALLY)), "Other").await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    assert_eq!(h.name(), OLD_NAME);
    assert_eq!(h.audited(), []);
}

#[tokio::test]
async fn a_name_is_one_short_line_of_text() {
    let h = harness();
    let picture = format!("data:image/png;base64,{}", "A".repeat(40));
    for (index, name) in ["", "  ", "a\nb", "a\u{0}b", &"x".repeat(101), &picture]
        .into_iter()
        .enumerate()
    {
        let (status, _) = h.rename(LAPTOP, Some(h.session(ALLY)), name).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "name {index}");
    }
    assert_eq!(h.name(), OLD_NAME);
    assert_eq!(h.audited(), []);
    let longest = "é".repeat(100);
    let (status, _) = h.rename(LAPTOP, Some(h.session(ALLY)), &longest).await;
    assert_eq!(status, StatusCode::OK);
}
