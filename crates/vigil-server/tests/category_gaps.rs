//! A policy whose denied categories cannot be checked is never silent: the DNS gateway blocks what
//! it cannot decide and reports it, and publishing records a warning that the digest shows.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, StatusCode};
use serde_json::Value;
use uuid::Uuid;
use vigil_core::{
    BlocklistBuilder, BlocklistRef, DeviceKeypair, DnsMessage, ModeratorKeypair, OfflineSecret,
    PolicyBundle, RCODE_NOERROR, RCODE_NXDOMAIN, ServerKeypair, StarterProfileKind, TYPE_A,
    TelemetrySeverity, build_query, build_starter_policy, sign_policy,
};
use vigil_server::AppState;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::dns_gateway::{
    DOH_CONTENT_TYPE, DnsGateway, DnsGatewayError, GatewayProfile, GatewayUpstreamResolver,
};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{generate_master_key, spawn_http_server};

const T0: u64 = 1_798_200_000;
const USER: &str = "usr_1";
const DEVICE: &str = "dev_1";
const OTHER_DEVICE: &str = "dev_2";

/// Answers every query with an empty `NOERROR` response.
struct EmptyUpstream;

#[async_trait]
impl GatewayUpstreamResolver for EmptyUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let mut message = DnsMessage::parse(query)?;
        message.header.flags = 0x8180;
        Ok(message.to_bytes()?)
    }
}

struct Harness {
    state: Arc<AppState>,
    notifier: Arc<MemoryNotifier>,
    moderator_key: ModeratorKeypair,
    moderator_token: String,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let moderator_key = ModeratorKeypair::generate();
    let moderator_token = Uuid::new_v4().simple().to_string();

    db.create_moderator(
        "mod_1",
        "ally",
        "Ally",
        &Uuid::new_v4().simple().to_string(),
        &moderator_key.public_key().to_base64url(),
        moderator_key.key_id(),
        T0,
    )
    .expect("moderator");
    db.create_moderator_session(&moderator_token, "mod_1", T0, T0 + 86_400)
        .expect("moderator session");
    db.create_user(USER, "Sam", None, T0).expect("user");
    db.assign_moderator("mod_1", USER, "primary", T0)
        .expect("assign");
    for id in [DEVICE, OTHER_DEVICE] {
        let secret: [u8; 32] = std::array::from_fn(|_| Uuid::new_v4().as_bytes()[0]);
        db.create_device(&NewDevice {
            id,
            user_id: USER,
            name: id,
            platform: "linux",
            device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes(secret),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }

    let gateway = DnsGateway::default_gateway();
    gateway.set_upstream(Arc::new(EmptyUpstream));
    let state = Arc::new(
        AppState::with_components(
            db,
            ServerKeypair::generate(),
            Arc::new(ManualServerClock::new(T0)),
            dispatcher,
        )
        .with_gateway(Arc::new(gateway)),
    );
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");

    Harness {
        state,
        notifier,
        moderator_key,
        moderator_token,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

impl Harness {
    async fn resolve(&self, profile: &str, domain: &str) -> u16 {
        let response = self
            .http
            .post(format!("{}/dns-query/{profile}", self.base_url))
            .header("Content-Type", DOH_CONTENT_TYPE)
            // Unauthenticated, so it must not decide which device a report is about.
            .header("X-Vigil-Device-Id", OTHER_DEVICE)
            .body(build_query(1, domain, TYPE_A).expect("query"))
            .send()
            .await
            .expect("doh");
        assert_eq!(response.status(), StatusCode::OK);
        DnsMessage::parse(&response.bytes().await.expect("body"))
            .expect("parse")
            .header
            .rcode()
    }

    async fn get(&self, path: &str) -> Value {
        self.http
            .get(format!("{}/api/v1/{path}", self.base_url))
            .bearer_auth(&self.moderator_token)
            .send()
            .await
            .expect("get")
            .json()
            .await
            .expect("json")
    }

    /// `(device, severity, reason)` of every stored event, once `count` of them have arrived.
    async fn events(&self, count: usize) -> Vec<(String, String, String)> {
        for _ in 0..100 {
            if self.notifier.snapshot().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let stored = self
            .state
            .db
            .list_tamper_events_for_user(USER, 50)
            .expect("events");
        assert_eq!(stored.len(), self.notifier.snapshot().len());
        stored
            .into_iter()
            .map(|event| {
                assert_eq!(event.kind, "FIREWALL_RULE_TAMPER");
                let metadata: Value = serde_json::from_str(&event.metadata_json).expect("metadata");
                let reason = metadata["reason"].as_str().expect("reason").to_owned();
                (event.device_id, event.severity, reason)
            })
            .collect()
    }
}

/// The `standard` profile, with one allowed and one denied domain.
fn policy(list_sha256: Option<String>) -> PolicyBundle {
    let mut policy =
        build_starter_policy(StarterProfileKind::Standard, "pol_1", USER, None, T0, 30);
    policy.categories.list_bundle_sha256 = list_sha256;
    policy.domains.allow = vec!["allowed.test".to_owned()];
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy
}

#[tokio::test]
async fn gateway_blocks_and_reports_once_when_the_named_blocklist_is_unusable() {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule("listed.test", "adult").expect("rule");
    let list = builder.build().expect("build");
    let digest = BlocklistRef::parse(&list)
        .expect("parse")
        .payload_sha256_hex();
    let named = GatewayProfile::new(policy(Some(digest))).with_device_id(DEVICE);
    let other_digest = GatewayProfile::new(policy(Some("0".repeat(64)))).with_device_id(DEVICE);
    let truncated = list[..list.len() - 1].to_vec();

    for (profile, expected_reason) in [
        (named.clone(), "blocklist_missing"),
        (named.clone().with_blocklist(truncated), "blocklist_invalid"),
        (
            other_digest.with_blocklist(list.clone()),
            "blocklist_invalid",
        ),
    ] {
        let h = harness().await;
        h.state.gateway.register_profile("home", profile);
        for (domain, expected) in [
            ("undecided.test", RCODE_NXDOMAIN),
            ("listed.test", RCODE_NXDOMAIN),
            ("denied.test", RCODE_NXDOMAIN),
            ("allowed.test", RCODE_NOERROR),
        ] {
            assert_eq!(h.resolve("home", domain).await, expected);
        }
        assert_eq!(
            h.events(1).await,
            [(
                DEVICE.to_owned(),
                "HIGH_TAMPER".to_owned(),
                expected_reason.to_owned()
            )]
        );

        // A profile that is replaced and still has the gap is reported again.
        h.state.gateway.register_profile("home", named.clone());
        assert_eq!(h.resolve("home", "undecided.test").await, RCODE_NXDOMAIN);
        assert_eq!(h.events(2).await.len(), 2);

        // With the right list, only what it covers is blocked, and nothing is reported.
        h.state
            .gateway
            .register_profile("home", named.clone().with_blocklist(list.clone()));
        assert_eq!(h.resolve("home", "undecided.test").await, RCODE_NOERROR);
        assert_eq!(h.resolve("home", "listed.test").await, RCODE_NXDOMAIN);
        assert_eq!(h.events(2).await.len(), 2);
    }
}

#[tokio::test]
async fn gateway_reports_denied_categories_without_a_named_blocklist() {
    let h = harness().await;
    h.state.gateway.register_profile(
        "home",
        GatewayProfile::new(policy(None)).with_device_id(DEVICE),
    );
    assert_eq!(h.resolve("home", "undecided.test").await, RCODE_NOERROR);
    assert_eq!(h.resolve("home", "denied.test").await, RCODE_NXDOMAIN);
    assert_eq!(
        h.events(1).await,
        [(
            DEVICE.to_owned(),
            "HIGH_TAMPER".to_owned(),
            "categories_unenforced".to_owned()
        )]
    );
    let audit = h.state.db.list_audit_log(50).expect("audit");
    assert!(
        audit
            .iter()
            .any(|entry| entry.action == "CATEGORY_RULES_NOT_ENFORCED")
    );
}

#[tokio::test]
async fn publishing_records_a_warning_that_the_digest_and_dashboard_show() {
    let h = harness().await;
    for (version, list_sha256, expected_warnings) in [
        (1, None, vec!["categories_unenforced"]),
        (2, Some("0".repeat(64)), Vec::new()),
    ] {
        let mut policy = policy(list_sha256);
        policy.policy_version = version;
        policy.policy_id = format!("pol_{version}");
        let response = h
            .http
            .post(format!("{}/api/v1/mod/policies", h.base_url))
            .bearer_auth(&h.moderator_token)
            .json(&sign_policy(&policy, &h.moderator_key).expect("sign"))
            .send()
            .await
            .expect("publish");
        assert_eq!(response.status(), StatusCode::CREATED);
        let published: Value = response.json().await.expect("json");
        assert_eq!(published["warnings"], serde_json::json!(expected_warnings));

        let audit = h.state.db.list_audit_log(50).expect("audit");
        let entry = audit
            .iter()
            .find(|entry| entry.target_id.as_deref() == Some(policy.policy_id.as_str()))
            .expect("audit entry");
        let details: Value = serde_json::from_str(&entry.details_json).expect("details");
        assert_eq!(details["warnings"], serde_json::json!(expected_warnings));

        // One item for each device that the policy applies to.
        let digest = h.get(&format!("mod/users/{USER}/digest")).await;
        let dashboard = h.get("mod/dashboard").await;
        for triage in [&digest["triage"], &dashboard["triage"]] {
            let items = triage
                .as_array()
                .expect("triage")
                .iter()
                .filter(|item| item["category"] == "policy" && item["severity"] == "warn")
                .count();
            assert_eq!(items, 2 * expected_warnings.len());
        }
    }
}
