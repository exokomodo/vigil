//! The daemon on a server upgraded from the previous release, as `docs/upgrades.md` describes.
//!
//! The 0.2.0 daemon kept no state, so the device enrolls again. What matters is that the policy its
//! moderator signed under 0.2.0 reaches the new daemon, verifies against the pinned key, and is
//! enforced. The fixture is in `crates/vigil-server/tests/fixtures/v0.2.0/`.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use vigil_core::{ModeratorKeypair, ProtectionTier, ReleaseKeyHolders, TYPE_A, build_query};
use vigil_daemon::{
    DaemonAgent, DnsProxyError, EnrollOptions, InMemoryFirewallBackend, NftablesConfig, StateStore,
    UpstreamResolver,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::keys::{KeySource, open_database, replace_lost_keys};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, spawn_http_server};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vigil-server/tests/fixtures/v0.2.0"
);
/// After the fixture's last heartbeat.
const NOW: u64 = 1_797_610_000;

/// Answers every query with the query itself, so an answer with no error means "not blocked".
struct Echo;

#[async_trait]
impl UpstreamResolver for Echo {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Ok(answer)
    }
}

async fn opens(agent: &DaemonAgent, name: &str) -> bool {
    let query = build_query(7, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, NOW).await;
    answer.expect("answer")[3] % 16 == 0
}

#[tokio::test]
async fn a_new_daemon_enforces_the_policy_signed_under_the_previous_release() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    std::fs::copy(Path::new(FIXTURE).join("vigil.db"), &db_path).expect("copy fixture");
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(Path::new(FIXTURE).join("fixture.json")).expect("read"),
    )
    .expect("fixture.json");
    let at = |pointer: &str| {
        fixture
            .pointer(pointer)
            .and_then(Value::as_str)
            .expect(pointer)
    };

    let keys = KeySource::from_operator(None, None, &db_path).expect("key source");
    replace_lost_keys(&db_path, &keys, NOW)
        .expect("replace lost keys")
        .expect("keys were replaced");
    let (db, keypair) = open_database(&db_path, &keys, NOW).expect("start");
    db.create_enrollment_token(
        "token",
        at("/user_id"),
        at("/moderator/id"),
        "TIER_2_HARDENED",
        NOW + 600,
    )
    .expect("token");
    let clock = Arc::new(ManualServerClock::new(NOW));
    let state = Arc::new(AppState::with_components(
        db,
        keypair,
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let (addr, server) = spawn_http_server(state, "127.0.0.1:0".parse().expect("address"))
        .await
        .expect("server");

    let moderator =
        ModeratorKeypair::from_secret_base64url(at("/moderator/secret_b64")).expect("key");
    let state_dir = dir.path().join("daemon");
    std::fs::create_dir(&state_dir).expect("state dir");
    let mut agent = DaemonAgent::start(
        StateStore::open(&state_dir).expect("state"),
        EnrollOptions {
            server_url: format!("http://{addr}"),
            enrollment_token: "token".to_owned(),
            device_name: "laptop".to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            pinned_moderator_pk: moderator.public_key().clone(),
            release_holders: ReleaseKeyHolders::from_single_key(moderator.public_key().clone()),
            nft_config: NftablesConfig::default(),
            category_list: std::path::PathBuf::new(),
        },
        100,
        NOW,
        Arc::new(InMemoryFirewallBackend::new()),
        Arc::new(Echo),
    )
    .await
    .expect("enroll");

    let policy = agent.active_policy().expect("policy");
    assert_eq!(policy.policy_id, at("/policy/id"));
    assert!(!opens(&agent, "blocked.example.test").await, "blocked");
    assert!(opens(&agent, "docs.rs").await, "allowed");

    clock.set(NOW + 60);
    agent
        .send_heartbeat(160, NOW + 60)
        .await
        .expect("heartbeat");
    server.abort();
}
