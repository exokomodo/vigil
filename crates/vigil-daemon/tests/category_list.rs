//! The daemon enforces the compiled category list that its signed policy names, and blocks and reports
//! when it does not have that list.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use common::{T0, UPTIME, World};
use serde_json::json;
use tokio::net::UdpSocket;
use vigil_core::{
    Blocklist, BlocklistBuilder, DnsMessage, GrantScope, RCODE_NOERROR, RCODE_NXDOMAIN,
    StarterProfileKind, TYPE_A, build_query, build_starter_policy,
};
use vigil_daemon::DaemonAgent;

const REPORT: &str = "FIREWALL_RULE_TAMPER";

fn compile(domain: &str) -> (Vec<u8>, String) {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule(domain, "adult").expect("rule");
    let bytes = builder.build().expect("build");
    let list = Blocklist::parse(bytes.clone()).expect("parse");
    (bytes, list.view().payload_sha256_hex())
}

fn publish(world: &World, version: u64, digest: Option<&str>) {
    let mut policy =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr_sam", None, T0, 10);
    policy.policy_version = version;
    policy.categories.deny = vec!["adult".to_owned()];
    policy.categories.list_bundle_sha256 = digest.map(str::to_owned);
    policy.domains.allow = vec!["allowed.test".to_owned()];
    world.store_policy(&policy, &world.moderator);
}

async fn world_with_list(dir: &Path) -> World {
    let mut world = World::new().await;
    world.category_list = dir.join("lists.blk");
    world
}

async fn listen(agent: &DaemonAgent) -> SocketAddr {
    let address = "127.0.0.1:0".parse().expect("address");
    let (bound, _) = agent
        .dns_proxy()
        .bind_and_serve(address)
        .await
        .expect("bind");
    bound
}

async fn blocked(dns: SocketAddr, domain: &str) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let query = build_query(1, domain, TYPE_A).expect("query");
    socket.send_to(&query, dns).await.expect("send");
    let mut buffer = [0; 4_096];
    let (length, _) = socket.recv_from(&mut buffer).await.expect("receive");
    let answer = DnsMessage::parse(&buffer[..length]).expect("parse");
    match answer.header.rcode() {
        RCODE_NXDOMAIN => true,
        RCODE_NOERROR => false,
        other => panic!("unexpected answer {other}"),
    }
}

async fn heartbeat(world: &World, agent: &mut DaemonAgent, uptime: u64) {
    let now = world.clock.advance(60);
    agent.send_heartbeat(uptime, now).await.expect("heartbeat");
}

/// What the server was told about the list, oldest first.
fn problems(world: &World) -> Vec<String> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, metadata)| kind == REPORT && metadata["reason"] == "blocklist_missing")
        .map(|(_, metadata)| metadata["problem"].as_str().expect("problem").to_owned())
        .collect()
}

#[tokio::test]
async fn a_new_digest_takes_effect_without_a_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = world_with_list(tmp.path()).await;
    let (first, first_digest) = compile("first.test");
    let (second, second_digest) = compile("second.test");
    fs::write(&world.category_list, first).expect("write");
    publish(&world, 1, Some(&first_digest));
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let dns = listen(&agent).await;
    assert!(blocked(dns, "first.test").await);
    assert!(!blocked(dns, "second.test").await);

    fs::write(&world.category_list, second).expect("write");
    agent.checkpoint();
    assert!(blocked(dns, "first.test").await);
    publish(&world, 2, Some(&second_digest));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    assert!(!blocked(dns, "first.test").await);
    assert!(blocked(dns, "second.test").await);
    assert_eq!(problems(&world).len(), 0);

    let (third, third_digest) = compile("third.test");
    publish(&world, 3, Some(&third_digest));
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    assert!(blocked(dns, "undecided.test").await);
    assert!(!blocked(dns, "allowed.test").await);
    for minute in 3..5 {
        agent.checkpoint();
        heartbeat(&world, &mut agent, UPTIME + 60 * minute).await;
    }
    assert_eq!(problems(&world), ["different"]);

    fs::write(&world.category_list, third).expect("write");
    agent.checkpoint();
    assert!(!blocked(dns, "undecided.test").await);
    assert!(blocked(dns, "third.test").await);

    publish(&world, 4, None);
    heartbeat(&world, &mut agent, UPTIME + 300).await;
    assert!(!blocked(dns, "third.test").await);
    assert_eq!(problems(&world), ["different"]);
}

#[tokio::test]
async fn a_list_that_is_gone_or_damaged_after_a_restart_blocks_and_is_reported() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let world = world_with_list(tmp.path()).await;
    let (bytes, digest) = compile("*.adult.test");
    fs::write(&world.category_list, &bytes).expect("write");
    publish(&world, 1, Some(&digest));
    let agent = world.enroll(&state).await;
    let device = agent.device_id().to_owned();
    drop(agent);

    for (minute, contents, problem) in [
        (1, None, "missing"),
        (2, Some(&bytes[..bytes.len() - 1]), "damaged"),
    ] {
        match contents {
            None => fs::remove_file(&world.category_list).expect("remove"),
            Some(contents) => fs::write(&world.category_list, contents).expect("write"),
        }
        let mut agent = world.restart(&state, T0 + 60 * minute).await;
        let agent = agent.as_mut().expect("restart");
        let dns = listen(agent).await;
        assert!(blocked(dns, "undecided.test").await);
        assert!(!blocked(dns, "allowed.test").await);
        heartbeat(&world, agent, 0).await;
        assert_eq!(problems(&world).last().expect("report"), problem);
    }

    world.grant(&device, "grt_pause", GrantScope::PauseFiltering);
    let mut agent = world.restart(&state, T0 + 180).await.expect("restart");
    let dns = listen(&agent).await;
    assert!(blocked(dns, "undecided.test").await);
    heartbeat(&world, &mut agent, 0).await;
    assert!(!blocked(dns, "undecided.test").await);
}

/// What the server was told about the denied categories, oldest first.
fn category_reports(world: &World) -> Vec<(String, serde_json::Value)> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, _)| kind == "CATEGORY_NOT_BLOCKED" || kind == "CATEGORIES_CHECKED")
        .collect()
}

#[tokio::test]
async fn a_denied_category_without_effect_is_reported_once_for_each_policy_and_list() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let world = world_with_list(tmp.path()).await;
    let mut other = BlocklistBuilder::new();
    other.add_rule("bets.test", "gambling").expect("rule");
    let without_adult = other.build().expect("build");
    let its_digest = Blocklist::parse(without_adult.clone())
        .expect("parse")
        .view()
        .payload_sha256_hex();
    let (with_adult, good_digest) = compile("adult.test");
    let report = |kind: &str, version: u64, list: &str, not_blocked: &[&str]| {
        let metadata =
            json!({ "policy_version": version, "list": list, "not_blocked": not_blocked });
        (kind.to_owned(), metadata)
    };

    publish(&world, 1, None);
    let mut agent = world.enroll(&state).await;
    // Until the server's first answer, it could be one that does not know these reports.
    agent.checkpoint();
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    assert_eq!(category_reports(&world), []);
    agent.checkpoint();
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    let mut expected = vec![report("CATEGORY_NOT_BLOCKED", 1, "not_named", &["adult"])];
    assert_eq!(category_reports(&world), expected);

    drop(agent);
    let mut agent = world.restart(&state, T0 + 180).await.expect("restart");
    agent.checkpoint();
    heartbeat(&world, &mut agent, 60).await;
    assert_eq!(category_reports(&world), expected);

    fs::write(&world.category_list, without_adult).expect("write");
    publish(&world, 2, Some(&its_digest));
    heartbeat(&world, &mut agent, 120).await;
    agent.checkpoint();
    publish(&world, 3, Some(&good_digest));
    heartbeat(&world, &mut agent, 180).await;
    agent.checkpoint();
    fs::write(&world.category_list, with_adult).expect("write");
    agent.checkpoint();
    agent.checkpoint();
    heartbeat(&world, &mut agent, 240).await;
    expected.extend([
        report("CATEGORY_NOT_BLOCKED", 2, "in_use", &["adult"]),
        report("CATEGORIES_CHECKED", 3, "unusable", &[]),
        report("CATEGORIES_CHECKED", 3, "in_use", &[]),
    ]);
    assert_eq!(category_reports(&world), expected);
}
