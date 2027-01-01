//! Which DNS queries count as activity of a device on the gateway.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    ModeratorKeypair, OfflineSecret, ServerKeypair, StarterProfileKind, TYPE_A, build_query,
    build_starter_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, DbError, NewDevice};
use vigil_server::dns_gateway::{
    DOH_CONTENT_TYPE, DnsGateway, DnsGatewayError, GatewayProfile, GatewayUpstreamResolver,
    GatewayWitness, new_secret_profile_id,
};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_home";

/// Answers every query with the query itself, without a network.
struct Echo;

#[async_trait]
impl GatewayUpstreamResolver for Echo {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Ok(answer)
    }
}

struct Harness {
    state: Arc<AppState>,
    app: Router,
    /// Path of a profile that is bound to the device.
    bound: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_user("usr_1", "Sam", None, T0).expect("user");
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: "usr_1",
        name: DEVICE,
        platform: "linux",
        device_pk_b64: "pk",
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    GatewayWitness::enroll_home_device(&db, DEVICE, 1_800, None).expect("witness");

    let policy = build_starter_policy(StarterProfileKind::Standard, "pol_1", "usr_1", None, T0, 30);
    let gateway = DnsGateway::new(GatewayProfile::new(policy.clone()), Arc::new(Echo));
    let profile_id = new_secret_profile_id();
    gateway
        .register_profile(
            &profile_id,
            GatewayProfile::new(policy).with_device_id(DEVICE),
        )
        .expect("profile");
    let state = AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    );
    let state = Arc::new(state.with_gateway(Arc::new(gateway)));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        bound: format!("/dns-query/{profile_id}"),
    }
}

impl Harness {
    /// Resolve one name by GET and by POST, naming the device in headers if `with_header`.
    async fn resolve(&self, path: &str, with_header: bool) {
        let query = build_query(1, "docs.rs", TYPE_A).expect("query");
        let get = format!("{path}?dns={}", URL_SAFE_NO_PAD.encode(&query));
        for (method, uri, body) in [
            (Method::GET, get.as_str(), Body::empty()),
            (Method::POST, path, Body::from(query)),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, DOH_CONTENT_TYPE);
            if with_header {
                request = request
                    .header("X-Vigil-Device-Id", DEVICE)
                    .header("X-Device-Id", DEVICE);
            }
            let request = request.body(body).expect("request");
            let response = self.app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], DOH_CONTENT_TYPE);
        }
    }

    fn last_query(&self) -> Option<u64> {
        let witness = self.state.db.get_gateway_witness(DEVICE).expect("query");
        witness.expect("witness").last_dns_query_at
    }
}

#[tokio::test]
async fn a_header_that_names_a_device_is_not_evidence_of_its_activity() {
    let h = harness();
    h.resolve("/dns-query", true).await;
    assert_eq!(h.last_query(), None);
}

#[tokio::test]
async fn a_query_without_a_header_still_resolves() {
    let h = harness();
    h.resolve("/dns-query", false).await;
    assert_eq!(h.last_query(), None);
}

#[tokio::test]
async fn a_query_to_the_profile_of_a_device_is_recorded() {
    let h = harness();
    h.resolve(&h.bound, false).await;
    assert_eq!(h.last_query(), Some(T0));
}

#[tokio::test]
async fn a_query_of_the_device_opens_the_entry_of_a_closed_setup_again() {
    let h = harness();
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key();
    let db = &h.state.db;
    db.create_moderator(
        "mod_ally",
        "Ally",
        "ally",
        &random(),
        &key.to_base64url(),
        key.key_id(),
        T0,
    )
    .expect("moderator");
    let closed: Result<bool, DbError> =
        db.in_transaction(|tx| tx.close_unfinished_setup(DEVICE, "mod_ally", T0));
    assert!(closed.expect("close"));
    let is_closed = || {
        let device = db.get_device(DEVICE).expect("db").expect("device");
        device.is_setup_closed()
    };

    h.resolve("/dns-query", false).await;
    assert!(is_closed());
    h.resolve(&h.bound, false).await;
    assert!(!is_closed());
}
