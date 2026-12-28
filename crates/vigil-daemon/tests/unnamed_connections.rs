//! The daemon counts connections to addresses that no allowed DNS answer named, and never takes a failure for none.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use common::{Link, T0, UPTIME, World};
use serde_json::{Value, json};
use vigil_core::{GrantScope, TYPE_A, UnnamedConnections, build_query};
use vigil_daemon::connection_watch::InMemoryConnections;
use vigil_daemon::state::read_saved;
use vigil_daemon::{
    DaemonAgent, DnsProxyError, InMemoryFirewallBackend, StateStore, UpstreamResolver,
};

const DAY: u64 = 24 * 3_600;
const KIND: &str = "UNNAMED_CONNECTIONS";

/// Every name is at 198.51.100.7.
struct OneAddress;

#[async_trait]
impl UpstreamResolver for OneAddress {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer[7] = 1;
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
        Ok(answer)
    }
}

fn ip(address: &str) -> IpAddr {
    address.parse().expect("address")
}

struct Laptop {
    world: World,
    table: Arc<InMemoryConnections>,
    agent: Option<DaemonAgent>,
    dir: tempfile::TempDir,
    passed: u64,
    /// When the running daemon started.
    started: u64,
}

impl Laptop {
    async fn new() -> Self {
        let mut world = World::new().await;
        let table = Arc::new(InMemoryConnections::default());
        world.firewall = Arc::new(InMemoryFirewallBackend::recording(Arc::clone(&table)));
        world.publish_policy(1);
        let dir = tempfile::tempdir().expect("tempdir");
        let token = world.enrollment_token();
        let mut laptop = Self {
            world,
            table,
            agent: None,
            dir,
            passed: 0,
            started: 0,
        };
        laptop.start(token).await;
        laptop.beat(0).await;
        laptop
    }

    async fn start(&mut self, token: String) {
        let agent = DaemonAgent::start(
            StateStore::open(self.dir.path()).expect("store"),
            self.world.options(token),
            UPTIME,
            T0 + self.passed,
            self.world.firewall.clone(),
            Arc::new(OneAddress),
        );
        self.agent = Some(agent.await.expect("start"));
        self.started = self.passed;
    }

    fn agent(&mut self) -> &mut DaemonAgent {
        self.agent.as_mut().expect("running")
    }

    /// A look, then a heartbeat after `secs` more.
    async fn beat(&mut self, secs: u64) {
        self.passed += secs;
        let now = T0 + self.passed;
        self.world.clock.set(now);
        let uptime = UPTIME + self.passed - self.started;
        let sent = self.agent().send_heartbeat(uptime, now).await;
        sent.expect("heartbeat");
    }

    /// Looks every four minutes, and a heartbeat with each, for `secs`.
    async fn beat_for(&mut self, secs: u64) {
        for _ in 0..secs / 240 {
            self.beat(240).await;
        }
    }

    /// TCP and UDP so far.
    fn so_far(&self) -> Option<(u64, u64)> {
        let count = self.agent.as_ref()?.unnamed_connections()?;
        Some((count.connections(), count.udp()))
    }

    fn reports(&self) -> Vec<Value> {
        let events = self.world.events().into_iter();
        events
            .filter(|(kind, _)| kind == KIND)
            .map(|(_, metadata)| metadata)
            .collect()
    }

    /// The firewall reports about the table that counts.
    fn tampering(&self) -> Vec<Value> {
        let events = self.world.events().into_iter();
        events
            .filter(|(_, metadata)| metadata["target"] == "inet vigil_connections")
            .map(|(kind, metadata)| json!([kind, metadata["reapplied"]]))
            .collect()
    }
}

fn state_text(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("state.json")).expect("state")
}

#[tokio::test]
async fn an_address_that_no_answer_named_is_counted_and_a_normal_connection_is_not() {
    let mut laptop = Box::pin(Laptop::new()).await;
    assert_eq!(laptop.so_far(), Some((0, 0)));
    let query = build_query(1, "docs.example.org", TYPE_A).expect("query");
    let proxy = laptop.agent().dns_proxy();
    let answer = proxy.handle_query(&query, T0).await.expect("answer");
    assert_eq!(answer[3] & 15, 0);

    laptop.table.connect(ip("198.51.100.7"), 4_000, false);
    for left_out in [
        "192.168.1.1",
        "10.0.0.1",
        "169.254.1.1",
        "fe80::1",
        "fd00::1",
    ] {
        laptop.table.connect(ip(left_out), 4_000, false);
        laptop.table.connect(ip(left_out), 4_000, true);
    }
    laptop.beat(60).await;
    assert_eq!(laptop.so_far(), Some((0, 0)));

    laptop.table.connect(ip("8.8.4.77"), 4_001, false);
    laptop.table.connect(ip("8.8.4.77"), 4_001, true);
    laptop.table.connect(ip("2600::77"), 4_001, true);
    laptop.beat(60).await;
    assert_eq!(laptop.so_far(), Some((1, 2)));
    assert_eq!(laptop.reports(), [json!(null); 0], "once a day");

    laptop.beat_for(DAY).await;
    laptop.beat(60).await;
    let expected = json!({ "connections": 1, "udp": 2, "days": 1 });
    assert_eq!(laptop.reports(), [expected]);
    assert_eq!(laptop.so_far(), Some((0, 0)));
    assert!(!state_text(laptop.dir.path()).contains("8.8.4.77"));
}

#[tokio::test]
async fn a_name_that_the_rules_block_explains_no_connection() {
    let laptop = Box::pin(Laptop::new()).await;
    let proxy = laptop.agent.as_ref().expect("running").dns_proxy();
    let query = build_query(1, "dns.google", TYPE_A).expect("query");
    let answer = proxy.handle_query(&query, T0).await.expect("answer");
    assert_eq!(answer[3] & 15, 3);
    assert!(!proxy.has_named(ip("198.51.100.7")));
}

#[tokio::test]
async fn a_failure_is_reported_as_unknown_once_and_never_as_none() {
    let mut laptop = Box::pin(Laptop::new()).await;
    laptop.table.fail(true);
    laptop.beat_for(2 * DAY).await;
    assert_eq!(laptop.so_far(), None);
    assert_eq!(laptop.reports(), [json!({})]);

    laptop.table.fail(false);
    laptop.beat(240).await;
    laptop.beat(240).await;
    assert_eq!(laptop.so_far(), Some((0, 0)));
    let reports = laptop.reports();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1]["days"], 2);
    let missed = reports[1]["not_counted_secs"].as_u64();
    assert!(missed >= Some(2 * DAY));
}

#[tokio::test]
async fn an_older_server_gets_no_report_and_the_count_goes_on() {
    let mut laptop = Box::pin(Laptop::new()).await;
    laptop.world.set_link(Link::HidesUnnamedConnections).await;
    laptop.beat(60).await;
    laptop.table.connect(ip("8.8.4.77"), 4_001, false);
    laptop.beat_for(2 * DAY).await;
    assert_eq!(laptop.reports(), [json!(null); 0]);
    assert_eq!(laptop.so_far(), Some((1, 0)));

    laptop.world.set_link(Link::Up).await;
    laptop.beat(60).await;
    laptop.beat(60).await;
    let expected = json!({ "connections": 1, "udp": 0, "days": 2 });
    assert_eq!(laptop.reports(), [expected]);
}

#[tokio::test]
async fn a_restart_keeps_the_count_and_says_how_long_nobody_counted() {
    let mut laptop = Box::pin(Laptop::new()).await;
    laptop.table.connect(ip("8.8.4.77"), 4_001, false);
    laptop.beat(60).await;
    laptop.agent = None;
    let saved = read_saved(laptop.dir.path()).expect("state");
    let saved = saved.expect("a device").connection_count;
    assert_eq!(saved.so_far().map(UnnamedConnections::connections), Some(1));

    // The state is saved with the clock of this computer, which is not that of the test.
    let path = laptop.dir.path().join("state.json");
    let mut state: Value =
        serde_json::from_str(&state_text(laptop.dir.path())).expect("saved state");
    state["saved_at"] = json!(T0 + laptop.passed);
    std::fs::write(&path, state.to_string()).expect("write");
    laptop.passed += 3_600;
    laptop.start(String::new()).await;
    assert_eq!(laptop.so_far(), Some((1, 0)));
    laptop.agent().note_unwatched_before_start(Some(1_800));
    laptop.beat_for(DAY).await;
    let expected = json!({ "connections": 1, "udp": 0, "days": 1, "not_counted_secs": 1_800 });
    assert_eq!(laptop.reports(), [expected]);
}

#[tokio::test]
async fn a_pause_does_not_stop_the_count() {
    let mut laptop = Box::pin(Laptop::new()).await;
    let device_id = laptop.agent().device_id().to_owned();
    laptop
        .world
        .grant(&device_id, "grt_pause", GrantScope::PauseFiltering);
    laptop.beat(60).await;
    assert_eq!(laptop.agent().active_grants().len(), 1);
    laptop.table.connect(ip("8.8.4.77"), 4_001, false);
    laptop.beat(60).await;
    assert_eq!(laptop.so_far(), Some((1, 0)));
}

#[tokio::test]
async fn rules_that_were_removed_are_reported_and_put_back_until_the_release() {
    let mut laptop = Box::pin(Laptop::new()).await;
    laptop.table.remove();
    laptop.beat(60).await;
    assert!(laptop.table.is_loaded());
    assert_eq!(laptop.tampering(), [json!(["FIREWALL_RULE_TAMPER", true])]);

    laptop.table.remove();
    laptop.table.fail(true);
    laptop.beat(60).await;
    laptop.table.fail(false);
    laptop.beat(60).await;
    laptop.table.remove();
    laptop.beat(60).await;
    assert_eq!(
        laptop.tampering().len(),
        2,
        "a table that cannot be read is no finding"
    );

    let device_id = laptop.agent().device_id().to_owned();
    laptop.world.release(&device_id);
    laptop.beat(60).await;
    assert!(laptop.agent().is_released());
    assert!(!laptop.table.is_loaded());
    laptop.agent().checkpoint();
    assert!(!laptop.table.is_loaded(), "nobody counts any more");
}
