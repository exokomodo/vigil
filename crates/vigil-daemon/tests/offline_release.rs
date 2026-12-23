//! The server recognizes what the daemon reports when an offline code releases it.

use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, OfflineAction, ProtectionTier, ServerKeypair};
use vigil_daemon::{
    DaemonAgent, DnsProxyError, EnrollOptions, InMemoryFirewallBackend, NftablesConfig,
    UpstreamResolver,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Random bytes for a challenge.
fn four_bytes() -> [u8; 4] {
    let id = Uuid::new_v4();
    *id.as_bytes().first_chunk().expect("sixteen bytes")
}

/// This test sends no DNS queries.
struct NoUpstream;

#[async_trait]
impl UpstreamResolver for NoUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        Ok(query.to_vec())
    }
}

#[tokio::test]
async fn release_by_a_code_from_the_server_is_recorded_as_a_clean_release() {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let key = ModeratorKeypair::generate();
    let public_key = key.public_key();
    db.create_moderator(
        "mod_ally",
        "mod_ally",
        "mod_ally",
        &random(),
        &public_key.to_base64url(),
        public_key.key_id(),
        T0,
    )
    .expect("moderator");
    let (session, enrollment_token) = (random(), random());
    db.create_moderator_session(&session, "mod_ally", T0, T0 + 600)
        .expect("session");
    db.create_user_with_primary("usr_sam", "usr_sam", None, "mod_ally", T0)
        .expect("user");
    db.create_enrollment_token(
        &enrollment_token,
        "usr_sam",
        "mod_ally",
        "TIER_2_HARDENED",
        T0 + 600,
    )
    .expect("token");
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("address"))
            .await
            .expect("server");

    let mut agent = DaemonAgent::enroll(
        EnrollOptions {
            server_url: format!("http://{addr}"),
            enrollment_token,
            device_name: "laptop".to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            pinned_moderator_pk: public_key.clone(),
            nft_config: NftablesConfig::default(),
        },
        100,
        T0,
        Arc::new(InMemoryFirewallBackend::new()),
        Arc::new(NoUpstream),
    )
    .await
    .expect("enroll");

    let challenge = agent.issue_offline_challenge(four_bytes());
    let device_id = agent.device_id().to_owned();
    let code: serde_json::Value = reqwest::Client::new()
        .post(format!(
            "http://{addr}/api/v1/mod/devices/{device_id}/offline-code"
        ))
        .bearer_auth(&session)
        .json(&serde_json::json!({
            "challenge": challenge.encode(),
            "action": "clean_unenroll",
        }))
        .send()
        .await
        .expect("offline code")
        .json()
        .await
        .expect("json");
    let code = code["response_code"].as_str().expect("code");
    let action = agent.redeem_offline_code(&challenge, code, T0).await;
    assert_eq!(action.expect("redeem"), OfflineAction::CleanUnenroll);

    let device = state.db.get_device(&device_id).expect("db");
    assert_eq!(device.expect("device").deadman_state, "unenrolled");
    server.abort();
}
