//! The daemon enforces the compiled category list that its signed policy names, and blocks and reports
//! when it does not have that list.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use common::{T0, UPTIME, World};
use serde_json::json;
use tokio::net::UdpSocket;
use vigil_core::{
    Blocklist, BlocklistBuilder, DnsMessage, GrantScope, ListSource, ListSources, RCODE_NOERROR,
    RCODE_NXDOMAIN, StarterProfileKind, TYPE_A, build_query, build_starter_policy,
};
use vigil_daemon::DaemonAgent;
use vigil_server::db::PolicyRecord;

const REPORT: &str = "FIREWALL_RULE_TAMPER";

fn compile(domain: &str) -> (Vec<u8>, String) {
    compile_all([domain.to_owned()])
}

fn compile_all(domains: impl IntoIterator<Item = String>) -> (Vec<u8>, String) {
    let mut builder = BlocklistBuilder::new();
    for domain in domains {
        builder.add_rule(&domain, "adult").expect("rule");
    }
    let bytes = builder.build().expect("build");
    let list = Blocklist::parse(bytes.clone()).expect("parse");
    (bytes, list.view().payload_sha256_hex())
}

/// A list with the well-known adult sites.
fn compile_well_known() -> (Vec<u8>, String) {
    let sources = ListSources::bundled().expect("valid").sources.into_iter();
    let is_adult = |source: &ListSource| source.categories.iter().any(|name| name == "adult");
    let sites = sources.filter(is_adult).flat_map(|source| source.must_have);
    compile_all(sites)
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
    // Without its list, the new policy waits and the old one stays in force with its own.
    for minute in 2..5 {
        heartbeat(&world, &mut agent, UPTIME + 60 * minute).await;
        agent.checkpoint();
        assert!(blocked(dns, "second.test").await);
        assert!(!blocked(dns, "undecided.test").await);
        assert_eq!(agent.active_policy_version(), 2);
    }

    fs::write(&world.category_list, third).expect("write");
    agent.checkpoint();
    assert_eq!(agent.active_policy_version(), 3);
    assert!(!blocked(dns, "second.test").await);
    assert!(blocked(dns, "third.test").await);

    publish(&world, 4, None);
    heartbeat(&world, &mut agent, UPTIME + 300).await;
    assert!(!blocked(dns, "third.test").await);
    assert_eq!(problems(&world).len(), 0);
}

/// Upload a list to the server as the moderator, under `digest`.
fn upload(world: &World, digest: &str, bytes: &[u8]) {
    let stored = world.state.db.in_transaction(|tx| {
        tx.insert_category_list("usr_sam", digest, (bytes, 1), common::ALLY, T0)
    });
    assert!(stored.expect("store"));
}

/// Give the download time to end, and take it over.
async fn wait_for_version(agent: &mut DaemonAgent, version: u64) {
    for _ in 0..200 {
        agent.checkpoint();
        if agent.active_policy_version() == version {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("version {version} was not applied");
}

#[tokio::test]
async fn the_server_delivers_lists_and_a_restart_keeps_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let world = world_with_list(tmp.path()).await;
    let (first, first_digest) = compile("first.test");
    let (second, second_digest) = compile("second.test");
    upload(&world, &first_digest, &first);
    publish(&world, 1, Some(&first_digest));
    // A new device has its list before it enforces anything.
    let mut agent = world.enroll(&state).await;
    let dns = listen(&agent).await;
    assert!(blocked(dns, "first.test").await);
    assert!(!blocked(dns, "second.test").await);

    upload(&world, &second_digest, &second);
    publish(&world, 2, Some(&second_digest.to_uppercase()));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    wait_for_version(&mut agent, 2).await;
    assert!(!blocked(dns, "first.test").await);
    assert!(blocked(dns, "second.test").await);
    let kept = || {
        let files = fs::read_dir(&state).expect("state").filter_map(Result::ok);
        let names = files.map(|file| file.file_name().into_string().expect("name"));
        Vec::from_iter(names.filter(|name| name.starts_with("category-list")))
    };
    assert_eq!(kept(), [format!("category-list-{second_digest}.blk")]);

    drop(agent);
    let mut agent = world.restart(&state, T0 + 180).await.expect("restart");
    let dns = listen(&agent).await;
    assert!(blocked(dns, "second.test").await);
    assert!(!blocked(dns, "undecided.test").await);

    publish(&world, 3, None);
    heartbeat(&world, &mut agent, 60).await;
    assert_eq!(kept(), Vec::<String>::new());
    assert_eq!(problems(&world).len(), 0);
}

/// Let a running download end, then let `secs` pass, and let the next download end.
async fn try_again_later(agent: &mut DaemonAgent, secs: u64) {
    for wait in [secs, 0] {
        for _ in 0..20 {
            agent.checkpoint();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(wait)).await;
        tokio::time::resume();
    }
}

#[tokio::test]
async fn a_policy_without_its_list_is_reported_until_it_is_applied() {
    const DAY: u64 = 86_400;
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = world_with_list(tmp.path()).await;
    let (first, first_digest) = compile("first.test");
    let (second, second_digest) = compile("second.test");
    upload(&world, &first_digest, &first);
    publish(&world, 1, Some(&first_digest));
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let dns = listen(&agent).await;

    publish(&world, 2, Some(&second_digest));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    agent.checkpoint();
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    assert_eq!(
        problems(&world).len(),
        0,
        "the first failure can be a bad moment"
    );
    try_again_later(&mut agent, 60).await;
    try_again_later(&mut agent, 60).await;
    heartbeat(&world, &mut agent, UPTIME + 180).await;
    assert_eq!(problems(&world), ["not_delivered"]);
    try_again_later(&mut agent, DAY).await;
    heartbeat(&world, &mut agent, UPTIME + 240).await;
    assert_eq!(problems(&world), ["not_delivered"; 2]);

    // A later policy that needs the same list is another one that is not in force.
    publish(&world, 3, Some(&second_digest));
    heartbeat(&world, &mut agent, UPTIME + 300).await;
    try_again_later(&mut agent, 60).await;
    heartbeat(&world, &mut agent, UPTIME + 360).await;
    assert_eq!(problems(&world), ["not_delivered"; 3]);
    assert_eq!(agent.active_policy_version(), 1);
    assert!(blocked(dns, "first.test").await);

    upload(&world, &second_digest, &second);
    try_again_later(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 3);
    assert!(blocked(dns, "second.test").await);

    // Nothing can deliver a list for this, so it does not wait.
    publish(&world, 4, Some("newest"));
    heartbeat(&world, &mut agent, UPTIME + 420).await;
    assert_eq!(agent.active_policy_version(), 4);
    assert!(blocked(dns, "undecided.test").await);
    // The policy in force has nothing to preserve now, so the next one does not wait either.
    let (_, third_digest) = compile("third.test");
    publish(&world, 5, Some(&third_digest));
    heartbeat(&world, &mut agent, UPTIME + 480).await;
    assert_eq!(agent.active_policy_version(), 5);
    assert!(blocked(dns, "undecided.test").await);
}

#[tokio::test]
async fn the_server_cannot_go_back_behind_a_policy_that_waits() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = world_with_list(tmp.path()).await;
    publish(&world, 1, None);
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    publish(&world, 2, None);
    let older = world.state.db.get_latest_policy("usr_sam", None);
    let older = older.expect("db").expect("policy");
    let (list, digest) = compile("second.test");
    publish(&world, 3, Some(&digest));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    assert_eq!(agent.active_policy_version(), 1);

    // The server now offers version 2, signed as it was, under a higher number of its own.
    let relabelled = PolicyRecord {
        id: "pol_again".to_owned(),
        version: 9,
        ..older
    };
    world.state.db.insert_policy(&relabelled).expect("policy");
    let now = world.clock.advance(60);
    let result = agent.send_heartbeat(UPTIME + 120, now).await;
    assert!(result.is_err());
    assert_eq!(agent.active_policy_version(), 1);
    heartbeat_ignoring_the_policy(&world, &mut agent, UPTIME + 180).await;
    let kinds = world.event_kinds();
    assert!(kinds.iter().any(|kind| kind == "POLICY_ROLLBACK_ATTEMPT"));

    upload(&world, &digest, &list);
    try_again_later(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 3);
}

/// A heartbeat whose events arrive although the policy offered with the answer is refused.
async fn heartbeat_ignoring_the_policy(world: &World, agent: &mut DaemonAgent, uptime: u64) {
    let now = world.clock.advance(60);
    let _ = agent.send_heartbeat(uptime, now).await;
}

#[tokio::test]
async fn a_list_that_the_moderator_did_not_sign_is_never_used() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = world_with_list(tmp.path()).await;
    let (first, first_digest) = compile("first.test");
    let (weaker, _) = compile("weaker.test");
    let (_, second_digest) = compile("second.test");
    upload(&world, &first_digest, &first);
    publish(&world, 1, Some(&first_digest));
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let dns = listen(&agent).await;

    // The server hands out another list than the one that it was asked for.
    upload(&world, &second_digest, &weaker);
    publish(&world, 2, Some(&second_digest));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    try_again_later(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 1);
    assert!(blocked(dns, "first.test").await);
    assert!(!blocked(dns, "weaker.test").await);
    heartbeat(&world, &mut agent, UPTIME + 120).await;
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
        // Places to get help stay open, and the problem is reported all the same.
        assert!(!blocked(dns, "988lifeline.org").await);
        assert!(blocked(dns, "not988lifeline.org").await);
        heartbeat(&world, agent, 0).await;
        assert_eq!(problems(&world).last().expect("report"), problem);
        agent.checkpoint();
        heartbeat(&world, agent, 60).await;
        let (kind, report) = category_reports(&world).pop().expect("report");
        assert_eq!(
            (kind.as_str(), &report["list"]),
            ("CATEGORIES_CHECKED", &json!("unusable"))
        );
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
    let complete = compile_well_known();
    let report = |kind: &str, version: u64, list: &str, not_blocked: &[&str]| {
        let mut metadata =
            json!({ "policy_version": version, "list": list, "not_blocked": not_blocked });
        if list == "in_use" {
            // The list for version 3 has only a made-up site.
            let incomplete: &[&str] = if version == 3 { &["adult"] } else { &[] };
            metadata["incomplete"] = json!(incomplete);
        }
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
        report("CATEGORY_NOT_BLOCKED", 3, "in_use", &[]),
    ]);
    assert_eq!(category_reports(&world), expected);

    // An incomplete list is reported, and still in use.
    let dns = listen(&agent).await;
    assert!(blocked(dns, "adult.test").await);

    fs::write(&world.category_list, complete.0).expect("write");
    publish(&world, 4, Some(&complete.1));
    heartbeat(&world, &mut agent, 300).await;
    agent.checkpoint();
    agent.checkpoint();
    heartbeat(&world, &mut agent, 360).await;
    expected.push(report("CATEGORIES_CHECKED", 4, "in_use", &[]));
    assert_eq!(category_reports(&world), expected);
}
