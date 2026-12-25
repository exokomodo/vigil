//! Readiness checks and operational metrics for whoever runs the server. Neither shows anything a user
//! said or did: only states, counts and times.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;
use vigil_core::{OfflineSecret, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::metrics::MetricsToken;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SWEEP_SECS: u64 = 3_600;
const METRICS_TOKEN: &str = "a-metrics-token-long-enough-to-be-accepted-0123456789";

fn state(clock: &Arc<ManualServerClock>) -> AppState {
    AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::clone(clock) as _,
        AlertDispatcher::new(),
    )
}

async fn get(app: &Router, path: &str, bearer: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(path);
    if let Some(token) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).expect("json")
}

#[tokio::test]
async fn without_a_running_sweep_the_server_is_alive_but_not_ready() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let app = build_app(Arc::new(state(&clock)));

    let (status, body) = get(&app, "/api/v1/health", None).await;
    assert_eq!(status, StatusCode::OK);
    let body = json(&body);
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["checks"]["database"], "ok");
    assert_eq!(body["checks"]["server_keys"], "ok");
    assert_eq!(body["checks"]["deadman_sweep"], "unknown");
    assert_eq!(body["checks"]["alert_delivery"], "ok");
    assert!(body["server_pk_b64"].is_string());
    assert_eq!(body["server_unix_ts"], T0);

    let (status, body) = get(&app, "/api/v1/health/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json(&body)["checks"]["deadman_sweep"], "unknown");
}

#[tokio::test]
async fn a_sweep_that_stops_makes_the_server_not_ready() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(state(&clock));
    let scheduler = spawn_deadman_scheduler(Arc::clone(&state), Duration::from_secs(SWEEP_SECS));
    let app = build_app(Arc::clone(&state));

    let mut ready = None;
    for _ in 0..200 {
        let (status, body) = get(&app, "/api/v1/health/ready", None).await;
        if status == StatusCode::OK {
            ready = Some(json(&body));
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ready = ready.expect("ready after the first sweep");
    assert_eq!(ready["status"], "ok");
    assert_eq!(ready["checks"]["deadman_sweep"], "ok");

    // The next sweep is an hour away in real time; on the server's clock it is long overdue.
    clock.advance(3 * SWEEP_SECS);
    let (status, body) = get(&app, "/api/v1/health/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body = json(&body);
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["checks"]["deadman_sweep"], "failing");
    scheduler.abort();
}

#[tokio::test]
async fn keys_that_do_not_belong_to_the_database_fail_the_check() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = state(&clock);
    state
        .db
        .record_server_keys(&ServerKeypair::generate().public_key().to_base64url(), T0)
        .expect("record other keys");
    let app = build_app(Arc::new(state));

    let (status, body) = get(&app, "/api/v1/health", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["checks"]["server_keys"], "failing");
}

#[tokio::test]
async fn stopped_alert_delivery_fails_the_check() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(state(&clock));
    state.dispatcher.stop().await;
    let app = build_app(state);

    let (_, body) = get(&app, "/api/v1/health", None).await;
    assert_eq!(json(&body)["checks"]["alert_delivery"], "failing");
}

#[tokio::test]
async fn metrics_are_off_without_an_operator_token() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let app = build_app(Arc::new(state(&clock)));
    let (status, _) = get(&app, "/api/v1/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metrics_refuse_a_missing_or_wrong_token() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state =
        state(&clock).with_metrics_token(MetricsToken::parse(METRICS_TOKEN).expect("token"));
    let app = build_app(Arc::new(state));

    for bearer in [
        None,
        Some(""),
        Some("not-the-token"),
        Some(&METRICS_TOKEN[1..]),
    ] {
        let (status, body) = get(&app, "/api/v1/metrics", bearer).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{bearer:?}");
        assert!(!body.contains("vigil_"), "{bearer:?}");
    }
}

#[tokio::test]
async fn metrics_hold_counts_and_states_and_nothing_about_people() {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state =
        state(&clock).with_metrics_token(MetricsToken::parse(METRICS_TOKEN).expect("token"));
    state
        .db
        .create_user(
            "usr_private",
            "Private Person",
            Some("private@example.com"),
            T0,
        )
        .expect("user");
    for id in ["dev_kitchen_laptop", "dev_bedroom_phone"] {
        let keypair = vigil_core::DeviceKeypair::generate();
        state
            .db
            .create_device(&NewDevice {
                id,
                user_id: "usr_private",
                name: "Private Person's secret laptop",
                platform: "linux",
                device_pk_b64: &keypair.public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
    }
    clock.advance(90);
    let app = build_app(Arc::new(state));

    let (status, body) = get(&app, "/api/v1/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    for expected in [
        "vigil_uptime_seconds 90\n",
        "vigil_devices{deadman_state=\"unknown\"} 2\n",
        "vigil_devices{deadman_state=\"healthy\"} 0\n",
        "vigil_devices{deadman_state=\"missing\"} 0\n",
        "vigil_heartbeats_accepted_total 0\n",
        "vigil_deadman_sweeps_total 0\n",
        "vigil_deadman_sweep_failures_total 0\n",
        "vigil_alert_deliveries_total{result=\"delivered\"} 0\n",
        "vigil_alert_deliveries_total{result=\"failed\"} 0\n",
        "vigil_alert_deliveries_total{result=\"dropped\"} 0\n",
        "vigil_alert_deliveries_waiting 0\n",
        "vigil_dns_queries_rate_limited_total 0\n",
    ] {
        assert!(body.contains(expected), "{expected:?} in\n{body}");
    }
    for private in [
        "usr_private",
        "Private",
        "private@",
        "dev_",
        "laptop",
        "TIER_",
    ] {
        assert!(!body.contains(private), "{private:?} in\n{body}");
    }
    for line in body.lines() {
        let sample = line.starts_with("# HELP vigil_")
            || line.starts_with("# TYPE vigil_")
            || line.starts_with("vigil_");
        assert!(sample, "{line:?}");
    }
}
