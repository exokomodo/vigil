//! What one use of a single-use grant is, across heartbeats, restarts and failures to save.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::time::Instant;

use common::{ALLY, Link, T0, UPTIME, World};
use vigil_core::{
    GrantScope, PolicyBundle, StarterProfileKind, TYPE_A, UnlockGrant, build_query,
    build_starter_policy, parse_query, sign_grant,
};
use vigil_daemon::DaemonAgent;

const HOUR: u64 = 3_600;
const SITE: &str = "docs.example.test";

fn grant(agent: &DaemonAgent, id: &str, scope: GrantScope) -> UnlockGrant {
    UnlockGrant {
        single_use: true,
        ..World::unsigned_grant(agent.device_id(), id, scope)
    }
}

fn site() -> GrantScope {
    GrantScope::AllowDomain(SITE.to_owned())
}

fn store(world: &World, grant: UnlockGrant) {
    let envelope = sign_grant(&grant, &world.moderator).expect("sign");
    world.store_grant(grant, envelope);
}

/// A daemon that blocks [`SITE`] and has not had a heartbeat yet.
async fn blocking_daemon(world: &World, dir: &Path) -> DaemonAgent {
    let mut policy: PolicyBundle =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr_sam", None, T0, 10);
    policy.policy_version = 1;
    policy.domains.deny = vec![SITE.to_owned(), "other.example.test".to_owned()];
    world.store_policy(&policy, &world.moderator);
    world.enroll(dir).await
}

async fn beat(world: &World, agent: &mut DaemonAgent, uptime: u64, now: u64) {
    world.clock.set(now);
    agent.send_heartbeat(uptime, now).await.expect("heartbeat");
}

async fn opens(agent: &DaemonAgent, name: &str) -> bool {
    let query = build_query(7, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    let answer = answer.expect("answer");
    parse_query(&answer).expect("question");
    answer[3] % 16 == 0
}

#[tokio::test]
async fn a_domain_opens_for_one_hour_and_a_restart_does_not_open_it_again() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    store(&world, grant(&agent, "grt_once", site()));

    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    let later = T0 + 2 * HOUR;
    beat(&world, &mut agent, UPTIME + 2 * HOUR, later).await;
    assert!(opens(&agent, SITE).await, "waiting is not a use");

    let end = later + HOUR;
    beat(&world, &mut agent, UPTIME + 3 * HOUR - 60, end - 60).await;
    assert!(opens(&agent, SITE).await, "relayed again during the use");

    drop(agent);
    let mut agent = world.restart(tmp.path(), end - 30).await.expect("restart");
    beat(&world, &mut agent, 1, end - 29).await;
    assert!(
        opens(&agent, SITE).await,
        "a restart does not cut the use short"
    );

    beat(&world, &mut agent, 60, end + 30).await;
    assert!(!opens(&agent, SITE).await, "the use is over");
    drop(agent);
    let mut agent = world.restart(tmp.path(), end + 60).await.expect("restart");
    beat(&world, &mut agent, 1, end + 61).await;
    assert_eq!(agent.active_grants().len(), 1, "the server still relays it");
    assert!(
        !opens(&agent, SITE).await,
        "a restart does not start another"
    );
}

#[tokio::test]
async fn a_restart_with_a_fast_clock_is_set_right_by_the_server_and_lengthens_no_use() {
    for ahead in [30, 2 * HOUR] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut agent = blocking_daemon(&world, tmp.path()).await;
        store(&world, grant(&agent, "grt_once", site()));
        beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
        assert!(opens(&agent, SITE).await);
        let end = vigil_state(tmp.path())["grant_uses"]["grt_once"].clone();
        drop(agent);

        // Started twice, so that the time of the fast clock has been saved.
        for _ in 0..2 {
            let restarted = world.restart(tmp.path(), T0 + 60 + ahead).await;
            drop(restarted.expect("restart"));
        }
        let state = vigil_state(tmp.path());
        assert_eq!(state["clock_high_water"], T0 + 60 + ahead);
        let confirmed = state["clock_confirmed"].as_u64().expect("number");
        assert!((T0..=T0 + 10).contains(&confirmed), "{confirmed}");

        let wall = T0 + 60 + ahead;
        let mut agent = world.restart(tmp.path(), wall).await.expect("restart");
        world.clock.set(T0 + 70);
        // The server refuses a request that is hours off, so that clock has to be set right first.
        let wall = if ahead == 30 { wall + 10 } else { T0 + 70 };
        let asked = Instant::now();
        agent.send_heartbeat(10, wall).await.expect("answer");
        let waited = asked.elapsed().as_secs();
        let state = vigil_state(tmp.path());
        assert_eq!(state["clock_high_water"], T0 + 70);
        assert_eq!(state["clock_confirmed"], T0 + 70);
        // The use is as far from its end as it was by the fast clock when the answer came. That clock went on during
        // the wait, and the server's stands still here. So a slow computer shortens the use by the wait, and nothing
        // may lengthen it.
        let ends_at = state["grant_uses"]["grt_once"].as_u64().expect("number");
        let latest = end.as_u64().expect("number") - ahead;
        assert!(
            (latest - waited..=latest).contains(&ends_at),
            "{ends_at} is not {latest}, or up to {waited} s sooner"
        );
        assert_eq!(opens(&agent, SITE).await, ahead == 30);

        // Nothing is wrong from now on.
        let before = world.event_kinds().len();
        for minute in 1..4 {
            beat(&world, &mut agent, 10 + 60 * minute, T0 + 70 + 60 * minute).await;
        }
        assert_eq!(world.event_kinds().len(), before, "{:?}", world.events());
    }
}

#[tokio::test]
async fn a_use_ends_without_the_server() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    store(&world, grant(&agent, "grt_once", site()));
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    assert!(opens(&agent, SITE).await);

    world.set_link(Link::Down).await;
    let failed = agent
        .send_heartbeat(UPTIME + HOUR + 60, T0 + HOUR + 60)
        .await;
    failed.expect_err("offline");
    assert!(!opens(&agent, SITE).await);
}

#[tokio::test]
async fn only_a_lookup_that_needs_the_grant_uses_it() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    store(&world, grant(&agent, "grt_once", site()));
    let allowed = GrantScope::AllowDomain("allowed.example.test".to_owned());
    store(&world, grant(&agent, "grt_unneeded", allowed));
    let mut always = grant(&agent, "grt_always", GrantScope::PauseFiltering);
    always.single_use = false;
    always.expires_at = T0 + 1_000;
    store(&world, always);

    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    assert!(opens(&agent, "allowed.example.test").await);
    assert!(opens(&agent, "other.example.test").await, "paused");
    assert!(opens(&agent, SITE).await, "paused");

    beat(&world, &mut agent, UPTIME + 2 * HOUR, T0 + 2 * HOUR).await;
    assert!(!opens(&agent, "other.example.test").await);
    let state = vigil_state(tmp.path());
    assert_eq!(state["grant_uses"], serde_json::json!({}));
    assert!(opens(&agent, SITE).await);
    let state = vigil_state(tmp.path());
    assert_eq!(
        state["grant_uses"],
        serde_json::json!({ "grt_once": T0 + 3 * HOUR })
    );
}

fn vigil_state(dir: &Path) -> serde_json::Value {
    let raw = std::fs::read(dir.join("state.json")).expect("read");
    serde_json::from_slice(&raw).expect("json")
}

#[tokio::test]
async fn a_single_use_pause_lasts_until_it_expires() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    let mut pause = grant(&agent, "grt_pause", GrantScope::PauseFiltering);
    pause.expires_at = T0 + 3 * HOUR;
    store(&world, pause);
    for hours in 0..3 {
        let passed = 10 + hours * HOUR;
        beat(&world, &mut agent, UPTIME + passed, T0 + passed).await;
        assert!(opens(&agent, SITE).await);
    }
    beat(
        &world,
        &mut agent,
        UPTIME + 3 * HOUR + 60,
        T0 + 3 * HOUR + 60,
    )
    .await;
    assert!(!opens(&agent, SITE).await);
}

#[tokio::test]
async fn a_use_that_cannot_be_saved_does_not_start() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    store(&world, grant(&agent, "grt_once", site()));
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;

    let blocker = tmp.path().join("state.json.tmp");
    std::fs::create_dir(&blocker).expect("block the file");
    assert!(!opens(&agent, SITE).await);
    std::fs::remove_dir(&blocker).expect("unblock");
    assert!(opens(&agent, SITE).await);
}

#[tokio::test]
async fn a_use_that_began_in_a_browser_ends_for_the_whole_device() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    store(&world, grant(&agent, "grt_once", site()));
    let mut ended = grant(&agent, "grt_ended", site());
    ended.expires_at = T0 + 20;
    store(&world, ended);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    beat(&world, &mut agent, UPTIME + 60, T0 + 60).await;
    let proxy = agent.dns_proxy();
    assert!(!proxy.begun_in_browser("grt_ended", T0 + 600));
    assert!(!proxy.begun_in_browser("grt_unknown", T0 + 600));

    let blocker = tmp.path().join("state.json.tmp");
    std::fs::create_dir(&blocker).expect("block the file");
    assert!(!proxy.begun_in_browser("grt_once", T0 + 120), "not saved");
    std::fs::remove_dir(&blocker).expect("unblock");
    assert!(proxy.begun_in_browser("grt_once", T0 + 120));
    assert!(proxy.begun_in_browser("grt_once", T0 + 600));
    let uses = &vigil_state(tmp.path())["grant_uses"];
    assert_eq!(*uses, serde_json::json!({ "grt_once": T0 + 120 }));
    assert!(opens(&agent, SITE).await);
    beat(&world, &mut agent, UPTIME + 130, T0 + 130).await;
    assert!(!opens(&agent, SITE).await);
}

#[tokio::test]
async fn state_saved_before_uses_were_recorded_still_loads() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    agent.stop();
    drop(agent);
    let mut state = vigil_state(tmp.path());
    let removed = state.as_object_mut().expect("object").remove("grant_uses");
    assert!(removed.is_some());
    std::fs::write(tmp.path().join("state.json"), state.to_string()).expect("write");

    let mut agent = world.restart(tmp.path(), T0 + 10).await.expect("restart");
    assert_eq!(agent.device_id(), device_id);
    store(&world, grant(&agent, "grt_once", site()));
    beat(&world, &mut agent, 1, T0 + 11).await;
    assert!(opens(&agent, SITE).await);
}

/// What the server knows of the use of [`SITE`]'s grant: when it last heard of it, and when the use ends.
fn reported(world: &World) -> Option<(u64, Option<u64>)> {
    let found = world.state.db.find_assigned_request("grt_once", ALLY);
    let granted = found.expect("read").expect("request").granted;
    let reported = granted.expect("granted").reported_use;
    reported.map(|r| (r.reported_at, r.ends_at))
}

fn approve(world: &World, agent: &DaemonAgent, expires_at: u64) {
    let mut grant = grant(agent, "grt_once", site());
    grant.expires_at = expires_at;
    let envelope = sign_grant(&grant, &world.moderator).expect("sign");
    world.ask(agent.device_id(), "grt_once");
    world.approve_request("grt_once", grant, envelope);
}

#[tokio::test]
async fn the_server_hears_whether_a_grant_was_used_and_when_its_use_ends() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    approve(&world, &agent, T0 + 5 * HOUR);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    assert_eq!(reported(&world), None, "fetched with this heartbeat");
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert_eq!(reported(&world), Some((T0 + 70, None)));

    assert!(opens(&agent, SITE).await);
    let end = Some(T0 + 70 + HOUR);
    beat(&world, &mut agent, UPTIME + 130, T0 + 130).await;
    assert_eq!(reported(&world), Some((T0 + 130, end)));
    assert!(
        world
            .events()
            .iter()
            .all(|(_, event)| !event.to_string().contains("grt_once")),
        "no event names it"
    );
}

#[tokio::test]
async fn an_unused_grant_is_reported_until_the_server_heard_of_it_after_its_end() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    let expires_at = T0 + 600;
    approve(&world, &agent, expires_at);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert_eq!(reported(&world), Some((T0 + 70, None)));

    // The grant ends while there is no server, and the daemon restarts before there is one again.
    world.set_link(Link::Down).await;
    let failed = agent.send_heartbeat(UPTIME + 700, T0 + 700).await;
    failed.expect_err("offline");
    drop(agent);
    let held = &vigil_state(tmp.path())["grant_reports"]["grants"];
    assert_eq!(held["grt_once"]["expires_at"], expires_at);
    world.set_link(Link::Up).await;
    let restarted = world.restart(tmp.path(), T0 + 800).await;
    let mut agent = restarted.expect("restart");
    beat(&world, &mut agent, 10, T0 + 810).await;
    assert_eq!(
        reported(&world),
        Some((T0 + 70, None)),
        "a daemon that started asks first what the server reads"
    );
    beat(&world, &mut agent, 70, T0 + 870).await;
    assert_eq!(reported(&world), Some((T0 + 870, None)));
    let held = &vigil_state(tmp.path())["grant_reports"]["grants"];
    assert_eq!(*held, serde_json::json!({}));
    beat(&world, &mut agent, 130, T0 + 930).await;
    assert_eq!(reported(&world), Some((T0 + 870, None)), "no longer named");
}

#[tokio::test]
async fn an_older_server_is_not_told_about_uses_and_still_accepts_every_heartbeat() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    approve(&world, &agent, T0 + 5 * HOUR);
    world.set_link(Link::HidesGrantUses).await;
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    assert!(opens(&agent, SITE).await);
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    beat(&world, &mut agent, UPTIME + 130, T0 + 130).await;
    assert_eq!(reported(&world), None, "it would refuse the heartbeat");

    // Once the server is updated, it hears of the use that began before.
    world.set_link(Link::Up).await;
    beat(&world, &mut agent, UPTIME + 190, T0 + 190).await;
    beat(&world, &mut agent, UPTIME + 250, T0 + 250).await;
    let end = Some(T0 + 10 + HOUR);
    assert_eq!(reported(&world), Some((T0 + 250, end)));
}

#[tokio::test]
async fn a_server_that_was_downgraded_gets_the_field_at_most_once_more() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    approve(&world, &agent, T0 + 5 * HOUR);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert_eq!(reported(&world), Some((T0 + 70, None)));

    world.set_link(Link::HidesGrantUses).await;
    for passed in [130, 190, 250] {
        world.clock.set(T0 + passed);
        // It does not matter here whether the daemon takes the answer of such a server.
        let _ = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
        assert_eq!(reported(&world), Some((T0 + 130, None)));
    }
}

#[tokio::test]
async fn a_use_that_a_browser_began_and_that_was_not_saved_is_not_reported_as_unused() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = blocking_daemon(&world, tmp.path()).await;
    approve(&world, &agent, T0 + 5 * HOUR);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;

    let blocker = tmp.path().join("state.json.tmp");
    std::fs::create_dir(&blocker).expect("block the file");
    let end = T0 + 600;
    assert!(!agent.dns_proxy().begun_in_browser("grt_once", end));
    std::fs::remove_dir(&blocker).expect("unblock");
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert_eq!(reported(&world), None);

    drop(agent);
    let restarted = world.restart(tmp.path(), T0 + 80).await;
    let mut agent = restarted.expect("restart");
    beat(&world, &mut agent, 10, T0 + 90).await;
    beat(&world, &mut agent, 70, T0 + 150).await;
    assert_eq!(reported(&world), None, "also after a restart");

    // The browser says it again.
    assert!(agent.dns_proxy().begun_in_browser("grt_once", end));
    beat(&world, &mut agent, 130, T0 + 210).await;
    assert_eq!(reported(&world), Some((T0 + 210, Some(end))));
}

#[tokio::test]
async fn a_grant_from_before_an_upgrade_is_not_reported_as_unused() {
    // What earlier daemons kept: neither uses nor reports, uses only, or both with the reports in another shape.
    let kept: [&[&str]; 3] = [&[], &["grant_uses"], &["grant_uses", "use_reports"]];
    for kept in kept {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut agent = blocking_daemon(&world, tmp.path()).await;
        approve(&world, &agent, T0 + 5 * HOUR);
        beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
        drop(agent);
        let mut state = vigil_state(tmp.path());
        let fields = state.as_object_mut().expect("object");
        fields.remove("grant_reports").expect("the reports");
        let old_shape = serde_json::json!({ "grt_once": T0 + 5 * HOUR });
        fields.insert("use_reports".to_owned(), old_shape);
        for field in ["grant_uses", "use_reports"] {
            if !kept.contains(&field) {
                fields.remove(field).expect(field);
            }
        }
        std::fs::write(tmp.path().join("state.json"), state.to_string()).expect("write");

        let restarted = world.restart(tmp.path(), T0 + 20).await;
        let mut agent = restarted.expect("restart");
        beat(&world, &mut agent, 10, T0 + 30).await;
        beat(&world, &mut agent, 70, T0 + 90).await;
        assert_eq!(reported(&world), None, "{kept:?}");
        assert!(opens(&agent, SITE).await);
        beat(&world, &mut agent, 130, T0 + 150).await;
        assert_eq!(reported(&world), Some((T0 + 150, Some(T0 + 90 + HOUR))));
    }
}
