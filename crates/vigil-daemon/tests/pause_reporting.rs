//! A pause opens the filter and nothing else: heartbeats, events and the gap ledger go on.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use common::{Link, T0, UPTIME, World};
use vigil_core::{GrantScope, OfflineAction, TYPE_A, build_query, compute_response_code};
use vigil_daemon::DaemonAgent;
use vigil_daemon::state::{PauseState, read_saved};
use vigil_server::gaps::GapCover;

const INTERVAL: u64 = 900;
const USER: &str = "usr_sam";

fn random_bytes() -> [u8; 4] {
    let [a, b, c, d, ..] = *uuid::Uuid::new_v4().as_bytes();
    [a, b, c, d]
}

fn redeem(world: &World, agent: &mut DaemonAgent, action: OfflineAction, now: u64) {
    let device = world.device(agent.device_id());
    let secret = world.state.db.decrypt_device_offline_secret(&device);
    let challenge = agent.issue_offline_challenge(random_bytes());
    let code = compute_response_code(&secret.expect("secret"), &device.id, &challenge, action);
    let redeemed = agent.redeem_offline_code(&challenge, &code, now, 0);
    assert_eq!(redeemed.expect("redeem"), action);
}

async fn is_paused(agent: &DaemonAgent, now: u64) -> bool {
    let query = build_query(7, "blocked.example.test", TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, now).await;
    answer.expect("answer")[3] % 16 == 0
}

fn block_a_domain(world: &World) {
    let mut policy = vigil_core::build_starter_policy(
        vigil_core::StarterProfileKind::Standard,
        "pol",
        USER,
        None,
        T0,
        10,
    );
    policy.policy_version = 1;
    policy.domains.deny = vec!["blocked.example.test".to_owned()];
    world.store_policy(&policy, &world.moderator);
}

/// Heartbeats at the usual interval, each of which the server accepts.
async fn beat_during(world: &World, agent: &mut DaemonAgent, passed: std::ops::Range<u64>) {
    for passed in passed.step_by(usize::try_from(INTERVAL).expect("interval")) {
        let now = T0 + passed;
        world.clock.set(now);
        agent
            .send_heartbeat(UPTIME + passed, now)
            .await
            .expect("heartbeat");
        assert!(is_paused(agent, now).await, "{passed}");
        assert_eq!(world.device(agent.device_id()).last_heartbeat_at, Some(now));
    }
}

#[tokio::test]
async fn heartbeats_go_on_during_a_signed_pause_and_a_travel_window() {
    let world = World::new().await;
    block_a_domain(&world);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    world.grant(agent.device_id(), "grt_pause", GrantScope::PauseFiltering);
    world.grant(agent.device_id(), "grt_travel", GrantScope::TravelWindow);
    beat_during(&world, &mut agent, INTERVAL..12 * INTERVAL).await;

    let now = T0 + 11 * INTERVAL;
    let gaps = world.state.db.list_gaps_for_user(USER, None, 10, now);
    assert_eq!(gaps.expect("gaps").gaps, []);
    let pauses = world.state.db.summarize_pauses(USER, T0, now);
    let pauses = pauses.expect("pauses");
    assert_eq!((pauses.paused_sec, pauses.travel_sec), (now - T0, now - T0));
}

#[tokio::test]
async fn an_offline_pause_is_reported_with_the_next_heartbeat_and_does_not_stop_them() {
    let mut world = World::new().await;
    block_a_domain(&world);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    world.clock.set(T0 + 10);
    let first = agent.send_heartbeat(UPTIME + 10, T0 + 10).await;
    first.expect("heartbeat");

    world.set_link(Link::Down).await;
    let paused_at = T0 + 1_000;
    assert!(!is_paused(&agent, paused_at).await);
    redeem(&world, &mut agent, OfflineAction::Pause24h, paused_at);
    for passed in [1_810, 2_710, 3_610] {
        let sent = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
        sent.expect_err("the daemon tries, and nobody answers");
        assert!(is_paused(&agent, T0 + passed).await);
    }

    world.set_link(Link::Up).await;
    beat_during(&world, &mut agent, 4_510..4_510 + 6 * INTERVAL).await;
    let reported: Vec<_> = world
        .events()
        .into_iter()
        .filter(|(kind, _)| kind == "OFFLINE_UNLOCK_USED")
        .collect();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].1["action"], "pause_24h");

    let now = T0 + 4_510 + 5 * INTERVAL;
    let gaps = world.state.db.list_gaps_for_user(USER, None, 10, now);
    let gaps = gaps.expect("gaps").gaps;
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].duration_sec, gaps[0].covered_by), (4_500, None));
    let grants = &gaps[0].grants;
    assert_eq!(grants.len(), 1);
    assert_eq!(
        (grants[0].kind, grants[0].covered_sec),
        (GapCover::Pause, 3_510)
    );
    let pauses = world.state.db.summarize_pauses(USER, T0, now);
    assert_eq!(pauses.expect("pauses").paused_sec, now - paused_at);
}

/// What `vigil-daemon status` finds is saved with every change, and goes by the grants that the device checked.
#[tokio::test]
async fn a_pause_is_saved_when_it_begins_and_ends_and_is_unknown_after_a_restart() {
    let mut world = World::new().await;
    block_a_domain(&world);
    let tmp = tempfile::tempdir().expect("tempdir");
    let saved = || {
        let state = read_saved(tmp.path()).expect("read").expect("state");
        state.pause
    };
    let mut agent = world.enroll(tmp.path()).await;
    agent.follow_pause(UPTIME, T0);
    assert_eq!(saved(), PauseState::Unknown);

    // A grant for one website is no pause, and neither is one that somebody else signed.
    let site = GrantScope::AllowDomain("blocked.example.test".to_owned());
    world.grant(agent.device_id(), "grt_site", site);
    let forged = World::unsigned_grant(agent.device_id(), "grt_forged", GrantScope::PauseFiltering);
    let envelope = vigil_core::sign_grant(&forged, &world.cosigner).expect("sign");
    world.store_grant(forged, envelope);
    world.clock.set(T0 + 10);
    agent
        .send_heartbeat(UPTIME + 10, T0 + 10)
        .await
        .expect("heartbeat");
    assert_eq!(saved(), PauseState::None);

    world.grant(agent.device_id(), "grt_pause", GrantScope::PauseFiltering);
    world.clock.set(T0 + 20);
    agent
        .send_heartbeat(UPTIME + 20, T0 + 20)
        .await
        .expect("heartbeat");
    let end = T0 + 100_000;
    assert_eq!(saved(), PauseState::Until(end));
    assert_eq!(agent.pause(), PauseState::Until(end));
    agent.stop();
    drop(agent);

    // Without the server, nobody knows whether there is a pause.
    world.set_link(Link::Down).await;
    let mut agent = world.restart(tmp.path(), T0 + 30).await.expect("restart");
    assert_eq!(saved(), PauseState::Unknown);
    agent.follow_pause(UPTIME + 30, T0 + 30);
    assert_eq!(saved(), PauseState::Unknown);
}

#[tokio::test]
async fn a_pause_ends_by_trusted_time_without_the_server() {
    let world = World::new().await;
    block_a_domain(&world);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    world.grant(agent.device_id(), "grt_pause", GrantScope::PauseFiltering);
    world.clock.set(T0 + 10);
    agent
        .send_heartbeat(UPTIME + 10, T0 + 10)
        .await
        .expect("heartbeat");
    // Trusted time is never ahead of the server, so it can be a second or two behind.
    agent.follow_pause(UPTIME + 99_990, T0 + 99_990);
    assert_eq!(agent.pause(), PauseState::Until(T0 + 100_000));
    agent.follow_pause(UPTIME + 100_010, T0 + 100_010);
    let state = read_saved(tmp.path()).expect("read").expect("state");
    assert_eq!(state.pause, PauseState::None);
}
