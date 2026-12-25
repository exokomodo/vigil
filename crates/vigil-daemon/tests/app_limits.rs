//! App limits of a signed policy, enforced by a daemon against a real server: strict blocks, the
//! moderator's grants, soft overrides reported to the server, and counters that survive a restart.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;

use common::{T0, UPTIME, World};
use vigil_core::{
    AppId, AppLimit, Decision, DecisionReason, GrantScope, LimitKind, LimitMode, PolicyBundle,
    StarterProfileKind, build_starter_policy,
};
use vigil_daemon::DaemonAgent;
use vigil_daemon::usage::ForegroundSample;
use vigil_server::clock::ServerClock as _;
use vigil_server::db::UsageQuery;

const GAME: &str = "org.example.game";
const MIN: u64 = 60;
const UTC: Option<i32> = Some(0);

fn game() -> AppId {
    AppId::try_from(GAME.to_owned()).expect("app id")
}

fn limit(mode: LimitMode) -> AppLimit {
    AppLimit {
        id: "games".to_owned(),
        apps: vec!["category:games".to_owned()],
        daily_budget_minutes: None,
        blocked_schedules: Vec::new(),
        max_opens_per_day: None,
        cool_down_minutes: None,
        mode,
    }
}

async fn daemon_with(world: &World, dir: &Path, limit: AppLimit) -> DaemonAgent {
    let mut policy: PolicyBundle =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr_sam", None, T0, 10);
    policy.policy_version = 1;
    policy.apps.schedules.clear();
    policy.apps.limits = vec![limit];
    world.store_policy(&policy, &world.moderator);
    world.enroll(dir).await
}

fn open(agent: &mut DaemonAgent, uptime: u64, now: u64) -> Decision {
    agent.open_app(&game(), &["games"], UTC, uptime, now)
}

fn close(agent: &mut DaemonAgent, uptime: u64, now: u64) {
    agent.close_app(&game(), UTC, uptime, now);
}

async fn beat(world: &World, agent: &mut DaemonAgent, uptime: u64, now: u64) {
    world.clock.set(now);
    agent.send_heartbeat(uptime, now).await.expect("heartbeat");
}

fn stored(world: &World) -> vigil_server::db::UsageSummary {
    world
        .state
        .db
        .read_usage("usr_sam", &UsageQuery::default(), world.clock.now_unix_ts())
        .expect("usage")
        .expect("user")
}

/// Names of the usage events the server stored, in alphabetical order.
fn stored_events(world: &World) -> Vec<String> {
    let mut names: Vec<String> = stored(world).events.into_iter().map(|e| e.name).collect();
    names.sort();
    names
}

fn reached(kind: LimitKind) -> DecisionReason {
    DecisionReason::LimitReached {
        limit_id: "games".to_owned(),
        kind,
    }
}

#[tokio::test]
async fn a_strict_limit_blocks_until_the_moderator_grants_the_app() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(
        &world,
        tmp.path(),
        AppLimit {
            max_opens_per_day: Some(1),
            ..limit(LimitMode::Strict)
        },
    )
    .await;

    assert!(open(&mut agent, UPTIME + 10, T0 + 10).is_allowed());
    close(&mut agent, UPTIME + 20, T0 + 20);
    assert_eq!(
        open(&mut agent, UPTIME + 30, T0 + 30),
        Decision::Deny(reached(LimitKind::MaxOpens))
    );

    world.grant(
        agent.device_id(),
        "grt_game",
        GrantScope::AllowApp(GAME.to_owned()),
    );
    beat(&world, &mut agent, UPTIME + 40, T0 + 40).await;
    assert_eq!(
        open(&mut agent, UPTIME + 50, T0 + 50),
        Decision::Allow(DecisionReason::ActiveGrant {
            grant_id: "grt_game".to_owned()
        })
    );
}

#[tokio::test]
async fn a_soft_override_reaches_the_server() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(
        &world,
        tmp.path(),
        AppLimit {
            daily_budget_minutes: Some(1),
            ..limit(LimitMode::Soft)
        },
    )
    .await;

    open(&mut agent, UPTIME + 10, T0 + 10);
    close(&mut agent, UPTIME + 2 * MIN, T0 + 2 * MIN);
    assert_eq!(
        open(&mut agent, UPTIME + 3 * MIN, T0 + 3 * MIN),
        Decision::Allow(reached(LimitKind::DailyBudget)),
        "a soft limit warns and lets the user carry on"
    );

    beat(&world, &mut agent, UPTIME + 4 * MIN, T0 + 4 * MIN).await;
    assert!(
        stored_events(&world).is_empty(),
        "not sent before the server said that it stores usage"
    );
    assert!(agent.has_unsent_events());
    // The foreground sampler's time goes in the same report as the events.
    let focused = ForegroundSample {
        app: Some(game()),
        idle: false,
        utc_offset_min: 0,
    };
    agent.record_usage(Some(&focused), UPTIME + 5 * MIN - 1, T0 + 5 * MIN - 1);
    beat(&world, &mut agent, UPTIME + 5 * MIN, T0 + 5 * MIN).await;
    assert_eq!(
        stored_events(&world),
        ["vigil.limit.overridden", "vigil.limit.reached"]
    );
    let apps: Vec<String> = stored(&world).apps.into_iter().map(|a| a.app_id).collect();
    assert_eq!(apps, [GAME]);
    assert!(!agent.has_unsent_events());
    beat(&world, &mut agent, UPTIME + 6 * MIN, T0 + 6 * MIN).await;
    assert_eq!(stored_events(&world).len(), 2, "sent once");
}

#[tokio::test]
async fn a_restart_keeps_the_day_and_the_unsent_events() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(
        &world,
        tmp.path(),
        AppLimit {
            daily_budget_minutes: Some(1),
            ..limit(LimitMode::Strict)
        },
    )
    .await;
    open(&mut agent, UPTIME + 10, T0 + 10);
    let stopped = agent.recheck_apps(UTC, UPTIME + 2 * MIN, T0 + 2 * MIN);
    assert_eq!(
        stopped,
        [(game(), Decision::Deny(reached(LimitKind::DailyBudget)))]
    );
    drop(agent);

    let later = T0 + 3 * MIN;
    let mut agent = world.restart(tmp.path(), later).await.expect("restart");
    assert_eq!(
        open(&mut agent, 1, later),
        Decision::Deny(reached(LimitKind::DailyBudget)),
        "a restart gives no new budget"
    );
    beat(&world, &mut agent, 2, later + 1).await;
    beat(&world, &mut agent, 3, later + 2).await;
    assert_eq!(stored_events(&world), ["vigil.limit.reached"]);
}
