//! A policy that names a compiled blocklist, which the daemon does not have, blocks undecided
//! domains on the live DNS proxy, and the report reaches the server.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use uuid::Uuid;
use vigil_core::{
    DnsMessage, ModeratorKeypair, ProtectionTier, RCODE_NOERROR, RCODE_NXDOMAIN, ServerKeypair,
    StarterProfileKind, TYPE_A, build_query, build_starter_policy, sign_policy,
};
use vigil_daemon::{
    DaemonAgent, DnsProxyError, EnrollOptions, InMemoryFirewallBackend, NftablesConfig,
    UpstreamResolver,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, PolicyRecord};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_798_200_000;
const USER: &str = "usr_1";

/// Answers every query with an empty `NOERROR` response.
struct EmptyUpstream;

#[async_trait]
impl UpstreamResolver for EmptyUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut message = DnsMessage::parse(query)?;
        message.header.flags = 0x8180;
        Ok(message.to_bytes()?)
    }
}

async fn resolve(dns: SocketAddr, domain: &str) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let query = build_query(1, domain, TYPE_A).expect("query");
    socket.send_to(&query, dns).await.expect("send");
    let mut buf = vec![0u8; 4096];
    let (len, _) = socket.recv_from(&mut buf).await.expect("receive");
    DnsMessage::parse(&buf[..len])
        .expect("parse")
        .header
        .rcode()
}

/// Store a signed `standard` policy that names a blocklist if `list_sha256` is set.
fn publish(db: &Database, key: &ModeratorKeypair, version: u64, list_sha256: Option<String>) {
    let mut policy = build_starter_policy(
        StarterProfileKind::Standard,
        format!("pol_{version}"),
        USER,
        None,
        T0,
        30,
    );
    policy.policy_version = version;
    policy.categories.list_bundle_sha256 = list_sha256;
    policy.domains.allow = vec!["allowed.test".to_owned()];
    let envelope = sign_policy(&policy, key).expect("sign");
    db.insert_policy(&PolicyRecord {
        id: policy.policy_id,
        user_id: USER.to_owned(),
        device_id: None,
        version,
        payload_jcs: envelope.payload_jcs,
        payload_sha256: String::new(),
        moderator_key_id: envelope.moderator_key_id,
        signature_b64: envelope.signature_ed25519,
        created_at: T0,
    })
    .expect("insert policy");
}

/// `(kind, severity, reason)` of every event that the server stored, newest first.
fn stored_events(db: &Database) -> Vec<(String, String, String)> {
    db.list_tamper_events_for_user(USER, 50)
        .expect("events")
        .into_iter()
        .map(|event| {
            let metadata: serde_json::Value =
                serde_json::from_str(&event.metadata_json).expect("metadata");
            let reason = metadata["reason"].as_str().unwrap_or_default().to_owned();
            (event.kind, event.severity, reason)
        })
        .collect()
}

#[tokio::test]
async fn daemon_blocks_undecided_domains_and_reports_a_blocklist_it_does_not_have() {
    let key = ModeratorKeypair::generate();
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_moderator(
        "mod_1",
        "ally",
        "Ally",
        &Uuid::new_v4().simple().to_string(),
        &key.public_key().to_base64url(),
        key.key_id(),
        T0,
    )
    .expect("moderator");
    db.create_user(USER, "Sam", None, T0).expect("user");
    db.assign_moderator("mod_1", USER, "primary", T0)
        .expect("assign");
    let enrollment_token = Uuid::new_v4().simple().to_string();
    db.create_enrollment_token(
        &enrollment_token,
        USER,
        "mod_1",
        "TIER_2_HARDENED",
        T0 + 3_600,
    )
    .expect("enrollment token");
    publish(&db, &key, 1, None);

    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");

    let mut agent = DaemonAgent::enroll(
        EnrollOptions {
            server_url: format!("http://localhost:{}", addr.port()),
            enrollment_token,
            device_name: "laptop".to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            pinned_moderator_pk: key.public_key().clone(),
            nft_config: NftablesConfig::default(),
        },
        100,
        T0,
        Arc::new(InMemoryFirewallBackend::new()),
        Arc::new(EmptyUpstream),
    )
    .await
    .expect("enroll");
    let (dns, dns_task) = agent
        .dns_proxy()
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("dns proxy");

    // Version 1 names no list: nothing is blocked by category, and that is reported.
    assert_eq!(resolve(dns, "undecided.test").await, RCODE_NOERROR);
    publish(&state.db, &key, 2, Some("0".repeat(64)));
    let first = agent
        .send_heartbeat(160, clock.advance(60))
        .await
        .expect("heartbeat 1");
    assert!(first.policy_updated);

    // Version 2 names a list. Only the allowed domain and the daemon's own server still resolve.
    assert_eq!(resolve(dns, "undecided.test").await, RCODE_NXDOMAIN);
    assert_eq!(resolve(dns, "allowed.test").await, RCODE_NOERROR);
    assert_eq!(resolve(dns, "localhost").await, RCODE_NOERROR);
    agent
        .send_heartbeat(220, clock.advance(60))
        .await
        .expect("heartbeat 2");
    agent
        .send_heartbeat(280, clock.advance(60))
        .await
        .expect("heartbeat 3");

    // The newest event comes first, and each policy is reported once.
    let expected = [
        ("FIREWALL_RULE_TAMPER", "HIGH_TAMPER", "blocklist_missing"),
        (
            "FIREWALL_RULE_TAMPER",
            "HIGH_TAMPER",
            "categories_unenforced",
        ),
    ]
    .map(|(kind, severity, reason)| (kind.to_owned(), severity.to_owned(), reason.to_owned()));
    assert_eq!(stored_events(&state.db), expected);

    dns_task.abort();
    server.abort();
}
