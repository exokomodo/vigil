//! How many DNS queries the server answers for one source address.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tower::ServiceExt;
use vigil_core::{ServerKeypair, StarterProfileKind, TYPE_A, build_query, build_starter_policy};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::dns_gateway::{
    DEFAULT_QUERIES_PER_MINUTE, DOH_CONTENT_TYPE, DnsGateway, DnsGatewayError, GatewayProfile,
    GatewayUpstreamResolver,
};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

/// The start of a minute.
const T0: u64 = 1_797_600_000;
const HOME: &str = "203.0.113.10:50000";
const LIMITED: StatusCode = StatusCode::TOO_MANY_REQUESTS;

/// Answers every query with the query itself, without a network, and counts them.
#[derive(Default)]
struct Echo(AtomicUsize);

#[async_trait]
impl GatewayUpstreamResolver for Echo {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Ok(answer)
    }
}

struct Harness {
    app: Router,
    clock: Arc<ManualServerClock>,
    upstream: Arc<Echo>,
}

/// A server that allows `per_minute` queries, or as many as it does by default.
fn harness(per_minute: Option<u32>) -> Harness {
    let policy = || build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, T0, 30);
    let upstream = Arc::new(Echo::default());
    let gateway = DnsGateway::new(GatewayProfile::new(policy()), upstream.clone());
    gateway
        .register_profile("home", GatewayProfile::new(policy()))
        .expect("profile");
    let clock = Arc::new(ManualServerClock::new(T0));
    let mut state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    )
    .with_gateway(Arc::new(gateway));
    if let Some(per_minute) = per_minute {
        state = state.with_dns_queries_per_minute(per_minute);
    }
    Harness {
        app: build_app(Arc::new(state)),
        clock,
        upstream,
    }
}

impl Harness {
    async fn query(&self, method: Method, path: &str, source: Option<&str>) -> StatusCode {
        let query = build_query(1, "docs.rs", TYPE_A).expect("query");
        let (uri, body) = if method == Method::GET {
            let encoded = URL_SAFE_NO_PAD.encode(&query);
            (format!("{path}?dns={encoded}"), Body::empty())
        } else {
            (path.to_owned(), Body::from(query))
        };
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, DOH_CONTENT_TYPE);
        if let Some(source) = source {
            let address: SocketAddr = source.parse().expect("address");
            request = request.extension(ConnectInfo(address));
        }
        let request = request.body(body).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        response.status()
    }

    async fn from(&self, source: &str) -> StatusCode {
        self.query(Method::GET, "/dns-query", Some(source)).await
    }
}

#[tokio::test]
async fn queries_from_one_address_share_a_limit_until_the_minute_ends() {
    let h = harness(Some(4));
    for path in ["/dns-query", "/dns-query/home"] {
        for method in [Method::GET, Method::POST] {
            assert_eq!(h.query(method, path, Some(HOME)).await, StatusCode::OK);
        }
    }
    for path in ["/dns-query", "/dns-query/home"] {
        for method in [Method::GET, Method::POST] {
            assert_eq!(h.query(method, path, Some(HOME)).await, LIMITED);
        }
    }
    assert_eq!(h.from("203.0.113.10:50001").await, LIMITED);
    assert_eq!(h.from("[::ffff:203.0.113.10]:50000").await, LIMITED);
    assert_eq!(h.upstream.0.load(Ordering::Relaxed), 4);

    // Two addresses can share a counter, once in 65,536 times. Three others do not all share the one of `HOME`.
    let mut others = Vec::new();
    for source in ["203.0.113.11:1", "203.0.113.12:1", "203.0.113.13:1"] {
        others.push(h.from(source).await);
    }
    assert!(others.contains(&StatusCode::OK));
    h.clock.advance(59);
    assert_eq!(h.from(HOME).await, LIMITED);
    h.clock.advance(1);
    assert_eq!(h.from(HOME).await, StatusCode::OK);
}

#[tokio::test]
async fn ipv6_addresses_of_one_network_share_a_limit() {
    let h = harness(Some(1));
    assert_eq!(h.from("[2001:db8:0:1::1]:50000").await, StatusCode::OK);
    assert_eq!(h.from("[2001:db8:0:1:ffff::2]:50000").await, LIMITED);
    // As above, another network can share a counter.
    let mut others = Vec::new();
    for source in [
        "[2001:db8:0:2::1]:1",
        "[2001:db8:0:3::1]:1",
        "[2001:db8:0:4::1]:1",
    ] {
        others.push(h.from(source).await);
    }
    assert!(others.contains(&StatusCode::OK));
}

#[tokio::test]
async fn the_default_limit_leaves_room_for_a_household() {
    let h = harness(None);
    for _ in 0..DEFAULT_QUERIES_PER_MINUTE {
        assert_eq!(h.from(HOME).await, StatusCode::OK);
    }
    assert_eq!(h.from(HOME).await, LIMITED);
}

#[tokio::test]
async fn a_limit_of_zero_answers_nothing() {
    let h = harness(Some(0));
    assert_eq!(h.from(HOME).await, LIMITED);
    assert_eq!(h.upstream.0.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn queries_without_a_known_address_are_limited_together() {
    let h = harness(Some(1));
    let query = || h.query(Method::GET, "/dns-query", None);
    assert_eq!(query().await, StatusCode::OK);
    assert_eq!(query().await, LIMITED);
}
