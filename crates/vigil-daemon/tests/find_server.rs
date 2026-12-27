//! A computer that is set up again may already send its lookups to a proxy that does not run yet. The daemon then
//! asks the upstream resolver itself, for the name of its server and nothing else, until it is enrolled.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::{ALLY, T0, UPTIME, USER, World};
use vigil_core::{
    Blocklist, BlocklistBuilder, DnsMessage, DnsRecord, PolicyBundle, RCODE_NXDOMAIN,
    StarterProfileKind, TYPE_A, build_query, build_starter_policy,
};
use vigil_daemon::{
    DaemonAgent, DaemonError, DnsProxyError, EnrollOptions, StateStore, UpstreamResolver,
};

/// No system resolver knows a name that ends in `.invalid`.
const SERVER: &str = "vigil.invalid";

/// Knows the name of the server, or no name at all, and remembers what it was asked.
struct Upstream {
    knows_server: bool,
    asked: Mutex<Vec<String>>,
}

impl Upstream {
    fn new(knows_server: bool) -> Arc<Self> {
        Arc::new(Self {
            knows_server,
            asked: Mutex::default(),
        })
    }

    fn take_asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().expect("asked"))
    }
}

#[async_trait]
impl UpstreamResolver for Upstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut message = DnsMessage::parse(query)?;
        let question = message.questions[0].clone();
        self.asked
            .lock()
            .expect("asked")
            .push(question.name.clone());
        message.header.flags |= 0x8000;
        if self.knows_server && question.name == SERVER && question.qtype == TYPE_A {
            message.header.ancount = 1;
            message.answers.push(DnsRecord {
                name: question.name,
                rtype: TYPE_A,
                rclass: question.qclass,
                ttl: 60,
                rdata: vec![127, 0, 0, 1],
            });
        }
        Ok(message.to_bytes()?)
    }
}

/// The settings of a device whose server is called `host`.
fn options(world: &World, host: &str, token: String) -> EnrollOptions {
    let options = world.options(token);
    EnrollOptions {
        server_url: options.server_url.replace("127.0.0.1", host),
        ..options
    }
}

async fn start(
    world: &World,
    dir: &Path,
    options: EnrollOptions,
    upstream: &Arc<Upstream>,
) -> Result<DaemonAgent, DaemonError> {
    DaemonAgent::start(
        StateStore::open(dir)?,
        options,
        UPTIME,
        T0,
        world.firewall.clone(),
        upstream.clone(),
    )
    .await
}

async fn is_blocked(agent: &DaemonAgent, name: &str) -> bool {
    let query = build_query(1, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    let answer = DnsMessage::parse(&answer.expect("answer")).expect("parse");
    answer.header.rcode() == RCODE_NXDOMAIN
}

#[tokio::test]
async fn a_new_device_finds_its_server_and_its_first_list_without_the_system_resolver() {
    let world = World::new().await;
    let mut builder = BlocklistBuilder::new();
    builder.add_rule("listed.test", "adult").expect("rule");
    let list = builder.build().expect("build");
    let parsed = Blocklist::parse(list.clone()).expect("parse");
    let digest = parsed.view().payload_sha256_hex();
    let mut policy = PolicyBundle {
        policy_version: 1,
        ..build_starter_policy(StarterProfileKind::Standard, "pol", USER, None, T0, 10)
    };
    policy.categories.deny = vec!["adult".to_owned()];
    policy.categories.list_bundle_sha256 = Some(digest.clone());
    world.store_policy(&policy, &world.moderator);
    let stored = world
        .state
        .db
        .in_transaction(|tx| tx.insert_category_list(USER, &digest, (&list, 1), ALLY, T0));
    stored.expect("store the list");

    let dir = tempfile::tempdir().expect("tempdir");
    let upstream = Upstream::new(true);
    let options = options(&world, SERVER, world.enrollment_token());
    let mut agent = start(&world, dir.path(), options, &upstream)
        .await
        .expect("enroll");
    assert_eq!(agent.active_policy_version(), 1);
    let asked = upstream.take_asked();
    assert_ne!(asked.len(), 0);
    assert!(asked.iter().all(|name| name == SERVER));

    // From here on the daemon answers the lookups of the system, and its own go the same way. Nothing does here.
    let sent = agent.send_heartbeat(UPTIME + 60, T0 + 60).await;
    assert!(sent.is_err());
    assert_eq!(upstream.take_asked().len(), 0);

    // Without the list, the daemon would block both names.
    assert!(is_blocked(&agent, "listed.test").await);
    assert!(!is_blocked(&agent, "other.test").await);
}

#[tokio::test]
async fn a_device_that_is_enrolled_asks_nothing_at_its_start() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);

    let upstream = Upstream::new(true);
    let options = options(&world, SERVER, String::new());
    let agent = start(&world, dir.path(), options, &upstream)
        .await
        .expect("start");
    assert_eq!(agent.active_policy_version(), 1);
    assert_eq!(upstream.take_asked().len(), 0);
}

#[tokio::test]
async fn a_server_that_nobody_knows_leaves_the_token_unused() {
    let world = World::new().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let token = world.enrollment_token();
    let upstream = Upstream::new(false);
    let failed = start(
        &world,
        dir.path(),
        options(&world, SERVER, token.clone()),
        &upstream,
    )
    .await;
    assert!(matches!(failed, Err(DaemonError::Http(_))));
    let asked = upstream.take_asked();
    assert!(!asked.is_empty() && asked.iter().all(|name| name == SERVER));

    let options = options(&world, SERVER, token);
    let again = start(&world, dir.path(), options, &Upstream::new(true)).await;
    assert!(again.is_ok());
}

#[tokio::test]
async fn the_system_resolver_comes_first_and_an_address_needs_none() {
    for host in ["localhost", "127.0.0.1"] {
        let world = World::new().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let upstream = Upstream::new(true);
        let options = options(&world, host, world.enrollment_token());
        let enrolled = start(&world, dir.path(), options, &upstream).await;
        assert!(enrolled.is_ok());
        assert_eq!(upstream.take_asked().len(), 0);
    }
}
