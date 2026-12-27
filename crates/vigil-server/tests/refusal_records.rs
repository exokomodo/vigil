//! Requests that anyone can repeat leave a bounded number of records.

#[path = "support/test_log.rs"]
mod test_log;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use test_log::TestLog;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, ModeratorKeypair, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::refusals::{RECORDED_PER_WINDOW, WINDOW_SECS};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const FURTHER: u64 = 7;

/// The lines that this server wrote.
fn lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| line.contains("vigil_server"))
        .collect()
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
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
    async fn call(&self, method: Method, path: &str, body: &Value) -> StatusCode {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await;
        response.expect("response").status()
    }

    async fn register(&self) -> StatusCode {
        let body = json!({
            "email": random(),
            "display_name": random(),
            "password": random(),
            "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
        });
        self.call(Method::POST, "/api/v1/mod/register", &body).await
    }

    async fn mdm_checkin(&self) -> StatusCode {
        let path = format!("/api/v1/mdm/checkin?device_id=dev_1&secret={}", random());
        self.call(Method::PUT, &path, &json!({})).await
    }
}

#[tokio::test]
async fn refusals_are_logged_a_few_times_and_then_counted() {
    let log = TestLog::start();
    let h = harness();
    for _ in 0..RECORDED_PER_WINDOW + FURTHER {
        assert_eq!(h.register().await, StatusCode::UNAUTHORIZED);
        assert_eq!(h.mdm_checkin().await, StatusCode::FORBIDDEN);
    }
    let taken = log.take();
    let logged = lines(&taken);
    for kind in ["first moderator", "MDM request"] {
        let count = logged.iter().filter(|line| line.contains(kind)).count();
        assert_eq!(count as u64, RECORDED_PER_WINDOW, "{kind}");
    }

    let count = format!("count={FURTHER}");
    h.state
        .refusals
        .summarize(&h.state.db, T0 + WINDOW_SECS - 1);
    assert_eq!(lines(&log.take()).len(), 0);
    h.state.refusals.summarize(&h.state.db, T0 + WINDOW_SECS);
    let taken = log.take();
    let logged = lines(&taken);
    assert_eq!(logged.len(), 2);
    assert!(logged.iter().all(|line| line.contains(&count)));
    h.state
        .refusals
        .summarize(&h.state.db, T0 + 2 * WINDOW_SECS);
    assert_eq!(lines(&log.take()).len(), 0);
}

#[tokio::test]
async fn the_next_refusal_after_the_window_records_the_count_and_itself() {
    let log = TestLog::start();
    let h = harness();
    for _ in 0..RECORDED_PER_WINDOW + FURTHER {
        h.register().await;
    }
    log.take();
    h.clock.advance(WINDOW_SECS);
    h.register().await;
    let taken = log.take();
    let logged = lines(&taken);
    assert_eq!(logged.len(), 2);
    assert!(logged[0].contains(&format!("count={FURTHER}")));
    assert!(logged[1].contains("missing or invalid bootstrap token"));
}

#[tokio::test]
async fn other_public_routes_record_no_refusals() {
    let log = TestLog::start();
    let h = harness();
    let login = json!({ "email": random(), "password": random() });
    let code = json!({ "login_code": random() });
    let enrollment = json!({
        "enrollment_token": random(),
        "device_name": "laptop",
        "platform": "linux",
        "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
    });
    for (method, path, body, expected) in [
        (Method::POST, "/api/v1/mod/login", &login, 401),
        (Method::POST, "/api/v1/user/login", &code, 401),
        (Method::POST, "/api/v1/enroll", &enrollment, 404),
        (Method::POST, "/api/v1/heartbeat", &code, 401),
        (Method::GET, "/api/v1/mod/dashboard", &code, 401),
        (Method::GET, "/dns-query?dns=AAAA", &code, 400),
        (Method::GET, "/dns-query/unknown?dns=AAAA", &code, 400),
        (Method::GET, "/api/v1/health", &code, 200),
    ] {
        let status = h.call(method, path, body).await;
        assert_eq!(status.as_u16(), expected, "{path}");
    }
    tokio::task::yield_now().await;
    // Passwords are checked in another thread.
    assert_eq!(lines(&log.with_other_threads()), [""; 0]);
    assert_eq!(h.state.db.list_audit_log(10).expect("audit").len(), 0);
    // A refusal that is recorded would have been in that log.
    assert_eq!(h.register().await, StatusCode::UNAUTHORIZED);
    assert_eq!(lines(&log.with_other_threads()).len(), 1);
}
