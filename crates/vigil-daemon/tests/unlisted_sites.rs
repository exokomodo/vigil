//! The daemon with a policy that blocks every site that nobody listed: enrollment, its two lists, restarts, and
//! versions before and after the one that enforces it.
//!
//! No server route stores such a policy yet, so these tests put it into the database.

// `policy_target.rs` tests that the daemon refuses such a policy elsewhere.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ALLY, Link, T0, UPTIME, USER, World};
use serde_json::{Value, json};
use vigil_core::{
    Blocklist, BlocklistBuilder, CATEGORY_KNOWN_SITE, CryptoError, GrantScope, ModeratorKeypair,
    PageHost, PolicyBundle, StarterProfileKind, TYPE_A, UnlistedSites, UnlistedSitesMode,
    build_query, build_starter_policy, sign_grant, sign_policy, verify_policy,
};
use vigil_daemon::learning_week::{Gap, LearningList};
use vigil_daemon::status::saved_policy_version;
use vigil_daemon::{DaemonAgent, StateStore};

/// A compiled list and its digest.
type List = (Vec<u8>, String);

fn compile(name: &str, category: &str) -> List {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule(name, category).expect("rule");
    let bytes = builder.build().expect("build");
    let list = Blocklist::parse(bytes.clone()).expect("parse");
    (bytes, list.view().payload_sha256_hex())
}

fn known(name: &str) -> List {
    compile(name, CATEGORY_KNOWN_SITE)
}

/// A policy that names `categories` for the denied category and blocks every site outside `known`, if given.
fn policy(version: u64, categories: Option<&List>, known: Option<&List>) -> PolicyBundle {
    let mut policy = build_starter_policy(StarterProfileKind::Standard, "pol", USER, None, T0, 10);
    policy.policy_version = version;
    policy.categories.deny = vec!["adult".to_owned()];
    policy.categories.list_bundle_sha256 = categories.map(|list| list.1.clone());
    policy.domains.allow = vec!["approved.test".to_owned()];
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy.unlisted_sites = known.map(|list| UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: list.1.clone(),
        starts_at: None,
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    policy
}

fn publish(world: &World, version: u64, categories: Option<&List>, known: Option<&List>) {
    world.store_policy(&policy(version, categories, known), &world.moderator);
}

fn upload(world: &World, list: &List) {
    let stored = world
        .state
        .db
        .in_transaction(|tx| tx.insert_category_list(USER, &list.1, (&list.0, 1), ALLY, T0));
    assert!(stored.expect("store"));
}

async fn opens(agent: &DaemonAgent, name: &str) -> bool {
    let query = build_query(7, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    answer.expect("answer")[3] % 16 == 0
}

/// Whether the daemon enforces a policy with `unlisted_sites`: what every such policy here opens and blocks.
async fn assert_blocks_the_rest(agent: &DaemonAgent) {
    for (name, expected) in [
        ("approved.test", true),
        ("988lifeline.org", true),
        ("unlisted.test", false),
        ("denied.test", false),
    ] {
        assert_eq!(opens(agent, name).await, expected, "{name}");
    }
}

async fn heartbeat(world: &World, agent: &mut DaemonAgent, uptime: u64) {
    let now = world.clock.advance(60);
    agent.send_heartbeat(uptime, now).await.expect("heartbeat");
}

/// Let downloads end, and take them over.
async fn deliver(agent: &mut DaemonAgent) {
    for _ in 0..30 {
        agent.checkpoint();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Let `secs` pass between two deliveries.
async fn deliver_after(agent: &mut DaemonAgent, secs: u64) {
    deliver(agent).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(secs)).await;
    tokio::time::resume();
    deliver(agent).await;
}

/// What the server was told about lists that cannot be used, oldest first.
fn problems(world: &World) -> Vec<(String, String, u64)> {
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let events = world.events().into_iter();
    events
        .filter(|(kind, _)| kind == "FIREWALL_RULE_TAMPER")
        .filter_map(|(_, metadata)| {
            let problem = text(&metadata["problem"])?;
            let version = metadata["policy_version"].as_u64()?;
            Some((text(&metadata["reason"])?, problem, version))
        })
        .collect()
}

fn problem(reason: &str, problem: &str, version: u64) -> (String, String, u64) {
    (reason.to_owned(), problem.to_owned(), version)
}

fn kept_lists(state: &Path) -> Vec<String> {
    let files = fs::read_dir(state).expect("state").filter_map(Result::ok);
    let names = files.map(|file| file.file_name().into_string().expect("name"));
    let mut lists = Vec::from_iter(names.filter(|name| name.starts_with("category-list")));
    lists.sort();
    lists
}

fn files_of(lists: &[&List]) -> Vec<String> {
    let names = lists.iter();
    let mut names = Vec::from_iter(names.map(|list| format!("category-list-{}.blk", list.1)));
    names.sort();
    names
}

fn refusals(world: &World) -> usize {
    let kinds = world.event_kinds().into_iter();
    kinds
        .filter(|kind| kind == "POLICY_ROLLBACK_ATTEMPT")
        .count()
}

#[tokio::test]
async fn a_new_device_says_that_it_enforces_the_policy_and_has_both_lists_from_the_start() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let (adult, sites) = (compile("adult.test", "adult"), known("known.test"));
    upload(&world, &adult);
    upload(&world, &sites);
    publish(&world, 1, Some(&adult), Some(&sites));
    let mut agent = world.enroll(tmp.path()).await;
    assert_blocks_the_rest(&agent).await;
    assert!(opens(&agent, "known.test").await);
    assert_eq!(kept_lists(tmp.path()), files_of(&[&adult, &sites]));

    // The heartbeat names the policy in force, so that the ally can see that the device enforces it.
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    let device = world.device(agent.device_id());
    assert_eq!(device.active_policy_version, 1);
    assert_eq!(problems(&world), []);
    assert_eq!(refusals(&world), 0);
}

#[tokio::test]
async fn a_new_device_without_the_lists_blocks_and_gets_them_later() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let (adult, sites) = (compile("adult.test", "adult"), known("known.test"));
    publish(&world, 1, Some(&adult), Some(&sites));
    let mut agent = world.enroll(tmp.path()).await;
    assert_blocks_the_rest(&agent).await;
    assert!(!opens(&agent, "known.test").await);
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    let mut reported = vec![
        problem("blocklist_missing", "missing", 1),
        problem("known_sites_missing", "missing", 1),
    ];
    assert_eq!(problems(&world), reported);

    // One of the two is not enough.
    upload(&world, &adult);
    deliver_after(&mut agent, 60).await;
    assert_eq!(kept_lists(tmp.path()), files_of(&[&adult]));
    assert!(!opens(&agent, "known.test").await);
    assert_blocks_the_rest(&agent).await;

    upload(&world, &sites);
    deliver_after(&mut agent, 60).await;
    assert!(opens(&agent, "known.test").await);
    assert_blocks_the_rest(&agent).await;
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    assert_eq!(problems(&world), reported);

    // Another list of known sites in a policy that waits for it: the old one stays, and both files.
    let newer = known("newer.test");
    publish(&world, 2, Some(&adult), Some(&newer));
    heartbeat(&world, &mut agent, UPTIME + 180).await;
    deliver_after(&mut agent, 60).await;
    deliver_after(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 1);
    assert!(opens(&agent, "known.test").await);
    assert_eq!(kept_lists(tmp.path()), files_of(&[&adult, &sites]));
    heartbeat(&world, &mut agent, UPTIME + 240).await;
    reported.push(problem("known_sites_missing", "not_delivered", 2));
    assert_eq!(problems(&world), reported);

    upload(&world, &newer);
    deliver_after(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 2);
    assert!(opens(&agent, "newer.test").await);
    assert!(!opens(&agent, "known.test").await);
    assert_eq!(kept_lists(tmp.path()), files_of(&[&adult, &newer]));
}

#[tokio::test]
async fn a_new_policy_waits_for_both_lists_and_the_old_one_stays() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    publish(&world, 1, None, None);
    let mut agent = world.enroll(tmp.path()).await;
    let (adult, sites) = (compile("adult.test", "adult"), known("known.test"));
    publish(&world, 2, Some(&adult), Some(&sites));
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    for list in [&adult, &sites] {
        deliver_after(&mut agent, 60).await;
        assert_eq!(agent.active_policy_version(), 1);
        assert!(opens(&agent, "unlisted.test").await);
        assert!(!opens(&agent, "denied.test").await);
        upload(&world, list);
    }
    deliver_after(&mut agent, 60).await;
    assert_eq!(agent.active_policy_version(), 2);
    assert_blocks_the_rest(&agent).await;
    assert!(opens(&agent, "known.test").await);

    // A policy without the section ends it, and its list goes.
    publish(&world, 3, Some(&adult), None);
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    assert!(opens(&agent, "unlisted.test").await);
    assert_eq!(kept_lists(tmp.path()), files_of(&[&adult]));
}

#[tokio::test]
async fn after_a_restart_without_the_server_the_saved_policy_and_lists_are_enforced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut world = World::new().await;
    let (adult, sites) = (compile("adult.test", "adult"), known("known.test"));
    upload(&world, &adult);
    upload(&world, &sites);
    publish(&world, 4, Some(&adult), Some(&sites));
    drop(world.enroll(tmp.path()).await);

    world.set_link(Link::Down).await;
    let mut agent = world.restart(tmp.path(), T0 + 60).await.expect("restart");
    assert!(agent.send_heartbeat(1, T0 + 61).await.is_err());
    assert_eq!(agent.active_policy_version(), 4);
    assert_blocks_the_rest(&agent).await;
    assert!(opens(&agent, "known.test").await);
    drop(agent);
    let store = StateStore::open(tmp.path()).expect("open");
    let state = store.load().expect("load").expect("state");
    assert_eq!(saved_policy_version(&state), Some(4));
}

#[tokio::test]
async fn a_list_of_known_sites_that_is_gone_or_changed_blocks_and_is_reported_once() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut world = World::new().await;
    let sites = known("known.test");
    // More than the list that the ally signed.
    let another = known("unlisted.test");
    upload(&world, &sites);
    publish(&world, 1, None, Some(&sites));
    drop(world.enroll(tmp.path()).await);
    let path = tmp.path().join(&files_of(&[&sites])[0]);
    // Also none of the bytes that make up a list.
    let cut = &sites.0[..sites.0.len() - 1];
    let mut expected = Vec::new();
    for (bytes, name) in [
        (None, "missing"),
        (Some(cut), "damaged"),
        (Some(&b""[..]), "damaged"),
        (Some(&another.0[..]), "different"),
    ] {
        match bytes {
            None => fs::remove_file(&path).expect("remove"),
            Some(bytes) => fs::write(&path, bytes).expect("write"),
        }
        // The server cannot be reached, so nothing replaces the file.
        world.set_link(Link::Down).await;
        let mut agent = world.restart(tmp.path(), T0 + 60).await.expect("restart");
        for _ in 0..3 {
            agent.checkpoint();
            assert_blocks_the_rest(&agent).await;
            assert!(!opens(&agent, "known.test").await, "{name}");
            // The device's own server.
            assert!(opens(&agent, "127.0.0.1").await, "{name}");
        }
        world.set_link(Link::Up).await;
        heartbeat(&world, &mut agent, 60).await;
        expected.push(problem("known_sites_missing", name, 1));
        assert_eq!(problems(&world), expected);

        // Once the server can be asked, the right list comes back.
        deliver_after(&mut agent, 60).await;
        assert!(opens(&agent, "known.test").await, "{name}");
        assert_eq!(fs::read(&path).expect("list"), sites.0);
        assert_blocks_the_rest(&agent).await;
    }
}

#[tokio::test]
async fn a_policy_that_the_ally_did_not_sign_like_this_is_refused_and_the_old_one_stays() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let (first, second) = (known("known.test"), known("unlisted.test"));
    upload(&world, &first);
    upload(&world, &second);
    publish(&world, 5, None, Some(&first));
    let mut agent = world.enroll(tmp.path()).await;

    let older = policy(4, None, Some(&second));
    let mut with_a_bad_digest = policy(6, None, Some(&second));
    let section = with_a_bad_digest.unlisted_sites.as_mut();
    section.expect("section").list_sha256 = "known".to_owned();
    let mut for_another = policy(6, None, Some(&second));
    for_another.device_id = Some("dev_other".to_owned());
    let stranger = ModeratorKeypair::generate();
    let own = &world.moderator;
    let mut uptime = UPTIME;
    for (offered, signer) in [
        (&policy(6, None, Some(&second)), &stranger),
        (&with_a_bad_digest, own),
        (&for_another, own),
        (&older, own),
    ] {
        // The server claims that each of them is the newest.
        let envelope = sign_policy(offered, signer).expect("sign");
        let record = vigil_server::db::PolicyRecord {
            id: common::random(),
            user_id: USER.to_owned(),
            device_id: None,
            version: 10 + uptime,
            payload_jcs: envelope.payload_jcs,
            payload_sha256: String::new(),
            moderator_key_id: own.key_id().to_owned(),
            signature_b64: envelope.signature_ed25519,
            created_at: T0,
        };
        world.state.db.insert_policy(&record).expect("policy");
        uptime += 60;
        let now = world.clock.advance(60);
        assert!(agent.send_heartbeat(uptime, now).await.is_err());
        assert_eq!(agent.active_policy_version(), 5);
        assert_blocks_the_rest(&agent).await;
        assert!(opens(&agent, "known.test").await);
    }
    // The events go out with the next heartbeat.
    let now = world.clock.advance(60);
    let _ = agent.send_heartbeat(uptime + 60, now).await;
    assert!(refusals(&world) >= 4);
}

#[tokio::test]
async fn an_updated_daemon_takes_the_policy_that_the_version_before_refused() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    publish(&world, 1, None, None);
    drop(world.enroll(tmp.path()).await);
    let sites = known("known.test");
    upload(&world, &sites);
    publish(&world, 2, None, Some(&sites));
    // The version before kept version 1 in force and noted that it refused the other.
    let path = tmp.path().join("state.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
    state["refused_policy"] = json!("ab".repeat(32));
    fs::write(&path, state.to_string()).expect("write");

    let mut agent = world.restart(tmp.path(), T0 + 60).await.expect("restart");
    assert_eq!(agent.active_policy_version(), 1);
    heartbeat(&world, &mut agent, 60).await;
    deliver(&mut agent).await;
    assert_eq!(agent.active_policy_version(), 2);
    assert_blocks_the_rest(&agent).await;
    assert!(opens(&agent, "known.test").await);
}

#[tokio::test]
async fn an_older_daemon_cannot_start_with_the_saved_policy_and_changes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let sites = known("known.test");
    upload(&world, &sites);
    publish(&world, 1, None, Some(&sites));
    drop(world.enroll(tmp.path()).await);
    let store = StateStore::open(tmp.path()).expect("open");
    let state = store.load().expect("load").expect("state");
    // What the version before does with the saved policy at its start. It ends there, before it answers a lookup.
    let saved = state.policy.expect("policy");
    let refused = verify_policy(&saved, world.moderator.public_key());
    assert!(matches!(
        refused,
        Err(CryptoError::UnlistedSitesNotEnforced)
    ));
    drop(store);

    // Installed again, this version goes on where it was.
    let agent = world.restart(tmp.path(), T0 + 60).await.expect("restart");
    assert_blocks_the_rest(&agent).await;
    assert!(opens(&agent, "known.test").await);
}

/// Everything that is written to it.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The files in `dir` and below it that contain one of `names`.
fn files_with(dir: &Path, names: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for file in fs::read_dir(dir).expect("directory") {
        let file = file.expect("file");
        if file.file_type().expect("type").is_dir() {
            found.extend(files_with(&file.path(), names));
            continue;
        }
        let bytes = fs::read(file.path()).expect("read");
        let text = String::from_utf8_lossy(&bytes);
        if names.iter().any(|name| text.contains(name)) {
            found.push(file.file_name().into_string().expect("name"));
        }
    }
    found
}

/// A policy whose learning week ends a day after `T0`.
fn learning_policy(known: &List) -> PolicyBundle {
    let mut policy = policy(1, None, Some(known));
    policy.unlisted_sites.as_mut().expect("section").starts_at = Some(T0 + 86_400);
    policy
}

/// A look of the daemon `secs` after the start.
fn look_at(agent: &mut DaemonAgent, secs: u64) {
    agent.follow_learning_week(None, None, UPTIME + secs, T0 + secs);
}

/// Let the ally approve `scope` for the first hour.
fn approve_for_an_hour(world: &World, agent: &DaemonAgent, id: &str, scope: GrantScope) {
    let mut grant = World::unsigned_grant(agent.device_id(), id, scope);
    grant.expires_at = T0 + 3_600;
    let envelope = sign_grant(&grant, &world.moderator).expect("sign");
    world.store_grant(grant, envelope);
}

fn learned(agent: &DaemonAgent) -> LearningList {
    let week = agent.dns_proxy().learning().week().expect("week");
    LearningList::new(&week, false)
}

#[tokio::test]
async fn the_names_of_a_learning_week_stay_in_a_file_of_their_own_and_end_with_the_policy() {
    const NAMES: [&str; 2] = ["opened-site", "looked-up-name"];
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _logging = tracing::subscriber::set_default(subscriber);

    let tmp = tempfile::tempdir().expect("tempdir");
    // The daemon makes this one itself.
    let state = tmp.path().join("state");
    let server = tempfile::tempdir().expect("server");
    let world = World::on_disk(&server.path().join("vigil.db"), &server.path().join("keys")).await;
    let sites = known("known.test");
    upload(&world, &sites);
    world.store_policy(&learning_policy(&sites), &world.moderator);

    let mut agent = world.enroll(&state).await;
    for uptime in [60, 120] {
        assert!(opens(&agent, "looked-up-name.test").await);
        assert!(!opens(&agent, "denied.test").await);
        let _ = agent.dns_proxy().page_host("opened-site.test");
        agent.checkpoint();
        look_at(&mut agent, uptime - 30);
        heartbeat(&world, &mut agent, UPTIME + uptime).await;
    }
    agent.stop();
    drop(agent);
    assert_eq!(files_with(&state, &NAMES), ["learning-week.json"]);

    // They are there after a restart.
    let mut agent = world.restart(&state, T0 + 180).await.expect("restart");
    let list = learned(&agent);
    assert_eq!(list.sites[0].name, "opened-site.test");
    assert_eq!(list.lookups[0].name, "looked-up-name.test");
    heartbeat(&world, &mut agent, 60).await;
    agent.stop();
    drop(agent);

    // A parser would quote a name that stands where a number belongs.
    let file = state.join("learning-week.json");
    let notes = fs::read_to_string(&file).expect("notes");
    let damaged = notes.replacen(
        "\"starts_at\":",
        "\"starts_at\":\"opened-site.test\",\"x\":",
        1,
    );
    assert_ne!(damaged, notes);
    fs::write(&file, damaged).expect("write");
    let mut agent = world.restart(&state, T0 + 240).await.expect("restart");
    let list = learned(&agent);
    assert!(list.sites.is_empty() && list.gaps.contains(&Gap::NotesLost));
    // The first look replaces the damaged file.
    agent.follow_learning_week(None, None, 30, T0 + 270);
    let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!((mode(&file), mode(&state)), (0o600, 0o700));
    assert_eq!(files_with(&state, &NAMES), [""; 0]);
    let _ = agent.dns_proxy().page_host("opened-site.test");
    heartbeat(&world, &mut agent, 60).await;

    publish(&world, 2, None, None);
    heartbeat(&world, &mut agent, 120).await;
    deliver(&mut agent).await;
    assert_eq!(agent.active_policy_version(), 2);
    assert!(agent.dns_proxy().learning().week().is_none());
    assert_eq!(files_with(&state, &NAMES), [""; 0]);
    assert_eq!(files_with(server.path(), &NAMES), [""; 0]);
    let log = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
    assert!(
        log.contains("notes of the learning week cannot be read")
            && !NAMES.iter().any(|name| log.contains(name)),
        "{log}"
    );
}

#[tokio::test]
async fn a_release_deletes_the_notes_of_the_learning_week() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    world.store_policy(&learning_policy(&known("known.test")), &world.moderator);
    let mut agent = world.enroll(tmp.path()).await;
    let file = tmp.path().join("learning-week.json");
    assert!(file.exists());
    world.release(agent.device_id());
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    assert!(agent.is_released());
    assert!(agent.dns_proxy().learning().week().is_none() && !file.exists());
}

#[tokio::test]
async fn the_learning_week_ends_on_time_without_a_heartbeat() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let sites = known("known.test");
    upload(&world, &sites);
    world.store_policy(&learning_policy(&sites), &world.moderator);
    let mut agent = world.enroll(tmp.path()).await;
    look_at(&mut agent, 86_370);
    assert!(opens(&agent, "used.test").await);
    look_at(&mut agent, 86_430);
    assert!(!opens(&agent, "used.test").await);
    let page = agent.dns_proxy().page_host("used.test");
    assert_eq!(page, Some(PageHost::NotListed));
    let list = learned(&agent);
    assert_eq!(list.lookups[0].name, "used.test", "it is needed now");
    assert!(list.complete, "{:?}", list.gaps);

    // The time of the last look counts after a restart, and not that of the last heartbeat.
    agent.stop();
    drop(agent);
    let agent = world.restart(tmp.path(), T0 + 86_460).await;
    assert!(!opens(&agent.expect("restart"), "used.test").await);

    // A clock that jumps ahead ends the week too, and that is a gap.
    let other = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(other.path()).await;
    assert!(opens(&agent, "used.test").await);
    agent.follow_learning_week(None, None, UPTIME + 60, T0 + 43_200);
    assert!(!opens(&agent, "used.test").await);
    assert!(learned(&agent).gaps.contains(&Gap::ClockNotTrusted));
}

#[tokio::test]
async fn a_pause_is_a_gap_in_the_learning_week() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let sites = known("known.test");
    upload(&world, &sites);
    world.store_policy(&learning_policy(&sites), &world.moderator);
    let mut agent = world.enroll(tmp.path()).await;
    let site = GrantScope::AllowDomain("a.test".to_owned());
    approve_for_an_hour(&world, &agent, "grt_site", site);
    heartbeat(&world, &mut agent, UPTIME + 60).await;
    look_at(&mut agent, 60);
    assert!(learned(&agent).complete, "one site is no pause");
    approve_for_an_hour(&world, &agent, "grt_pause", GrantScope::PauseFiltering);
    heartbeat(&world, &mut agent, UPTIME + 120).await;
    look_at(&mut agent, 120);
    assert_eq!(learned(&agent).gaps, [Gap::Paused].into());
    // What is opened under an approval that ends before the week does is noted.
    let _ = agent.dns_proxy().page_host("a.test");
    assert_eq!(learned(&agent).sites[0].name, "a.test");
}
