//! What one use of a single-use grant is, across heartbeats, restarts and failures to save.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::time::Instant;

use common::{Link, T0, UPTIME, World};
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
