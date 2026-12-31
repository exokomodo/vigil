//! App limits of a signed policy, enforced by a daemon against a real server: strict blocks, the
//! moderator's grants, soft overrides reported to the server, and counters that survive a restart. The
//! last tests drive them with samples of the foreground, as `vigil-daemon run` does.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;

use common::{T0, UPTIME, World};
use vigil_core::{
    AppCategory, AppId, AppLimit, Decision, DecisionReason, GrantScope, LimitKind, LimitMode,
    LimitProblemReason, PolicyBundle, StarterProfileKind, build_starter_policy,
};
use vigil_daemon::DaemonAgent;
use vigil_daemon::usage::ForegroundSample;
use vigil_daemon::usage_today::render_usage_lines;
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
        include_websites: false,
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
        package: None,
        window_class: None,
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

#[tokio::test]
async fn the_day_counter_follows_a_clock_that_the_server_sets_right() {
    const DAY: u64 = 1_440 * MIN;
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let budget = AppLimit {
        daily_budget_minutes: Some(1),
        ..limit(LimitMode::Strict)
    };
    let agent = daemon_with(&world, tmp.path(), budget).await;
    drop(agent);

    let ahead = T0 + 2 * DAY;
    let mut agent = world.restart(tmp.path(), ahead).await.expect("restart");
    assert!(open(&mut agent, 1, ahead + 1).is_allowed());
    close(&mut agent, 1 + 2 * MIN, ahead + 1 + 2 * MIN);
    let spent = Decision::Deny(reached(LimitKind::DailyBudget));
    assert_eq!(open(&mut agent, 3 * MIN, ahead + 3 * MIN), spent);

    beat(&world, &mut agent, 4 * MIN, T0 + 4 * MIN).await;
    beat(&world, &mut agent, 5 * MIN, T0 + 5 * MIN).await;
    assert_eq!(stored_events(&world), ["vigil.limit.reached"]);
    assert_eq!(
        open(&mut agent, 6 * MIN, T0 + 6 * MIN),
        spent,
        "what was used today still counts"
    );

    // Past the next midnight, a new day begins, and the limit is reported again.
    assert!(open(&mut agent, DAY, T0 + DAY).is_allowed());
    close(&mut agent, DAY + 2 * MIN, T0 + DAY + 2 * MIN);
    assert_eq!(open(&mut agent, DAY + 3 * MIN, T0 + DAY + 3 * MIN), spent);
    beat(&world, &mut agent, DAY + 4 * MIN, T0 + DAY + 4 * MIN).await;
    assert_eq!(stored_events(&world).len(), 2);
}

#[tokio::test]
async fn before_the_server_answers_a_clock_that_is_ahead_gives_no_new_budget() {
    const DAY: u64 = 1_440 * MIN;
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let budget = AppLimit {
        daily_budget_minutes: Some(1),
        ..limit(LimitMode::Strict)
    };
    let mut agent = daemon_with(&world, tmp.path(), budget).await;
    open(&mut agent, UPTIME + 10, T0 + 10);
    close(&mut agent, UPTIME + 2 * MIN, T0 + 2 * MIN);
    drop(agent);

    let spent = Decision::Deny(reached(LimitKind::DailyBudget));
    let mut agent = world.restart(tmp.path(), T0 + DAY).await.expect("restart");
    assert_eq!(open(&mut agent, 1, T0 + DAY + 1), spent);
    beat(&world, &mut agent, 10, T0 + 3 * MIN).await;
    assert_eq!(open(&mut agent, 11, T0 + 3 * MIN + 1), spent);
}

#[tokio::test]
async fn a_device_that_starts_without_the_server_on_a_new_day_counts_that_day_alone() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    beat(&world, &mut agent, UPTIME, T0).await;
    let play = |agent: &mut DaemonAgent, samples: std::ops::RangeInclusive<u64>, start: u64| {
        for passed in samples.map(|sample| sample * 15) {
            agent.record_usage(Some(&focused()), passed, start + passed);
        }
        agent.checkpoint();
    };
    for passed in (15..=90).step_by(15) {
        agent.record_usage(Some(&focused()), UPTIME + passed, T0 + passed);
    }
    let idle = ForegroundSample {
        idle: true,
        ..focused()
    };
    agent.record_usage(Some(&idle), UPTIME + 95, T0 + 95);
    beat(&world, &mut agent, UPTIME + 100, T0 + 100).await;
    let both = ["vigil.limit.overridden", "vigil.limit.reached"];
    assert_eq!(stored_events(&world), both);
    drop(agent);

    // 08:00 on the next day.
    let start = T0 + 1_120 * MIN;
    let used = |agent: &mut DaemonAgent, uptime: u64| {
        let today = agent.usage_today(UTC, uptime, start + uptime);
        today.expect("the local day is known").budgets[0].used_secs
    };
    let mut agent = world.restart(tmp.path(), start).await.expect("restart");
    play(&mut agent, 1..=2, start);
    assert_eq!(used(&mut agent, 30), None, "unknown, and not zero");
    beat(&world, &mut agent, 31, start + 31).await;
    assert_eq!(used(&mut agent, 32), Some(30));
    beat(&world, &mut agent, 33, start + 33).await;
    assert_eq!(stored_events(&world), both, "nothing was reached today");

    play(&mut agent, 3..=6, start);
    assert_eq!(used(&mut agent, 90), Some(90));
    beat(&world, &mut agent, 91, start + 91).await;
    assert_eq!(stored_events(&world).len(), 4);
}

#[tokio::test]
async fn a_limit_covers_an_app_by_the_class_of_its_window() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    beat(&world, &mut agent, UPTIME, T0).await;
    let runtime = ForegroundSample {
        app: Some(AppId::try_from("python3".to_owned()).expect("app id")),
        package: None,
        window_class: Some(game()),
        ..focused()
    };
    for step in 1..=6 {
        agent.record_usage(Some(&runtime), UPTIME + step * 15, T0 + step * 15);
    }
    beat(&world, &mut agent, UPTIME + 100, T0 + 100).await;
    assert_eq!(
        stored_events(&world),
        ["vigil.limit.overridden", "vigil.limit.reached"]
    );
    let apps: Vec<String> = stored(&world).apps.into_iter().map(|a| a.app_id).collect();
    assert_eq!(apps, [GAME]);
}

fn focused() -> ForegroundSample {
    ForegroundSample {
        package: None,
        window_class: None,
        app: Some(game()),
        idle: false,
        utc_offset_min: 0,
    }
}

/// A budget of one minute for the game by its ID, because the daemon knows no category for it.
fn sampled_budget() -> AppLimit {
    AppLimit {
        apps: vec![GAME.to_owned()],
        daily_budget_minutes: Some(1),
        ..limit(LimitMode::Strict)
    }
}

#[tokio::test]
async fn sampled_use_past_a_strict_limit_reaches_the_server_and_survives_a_restart() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    for step in 1..=3 {
        let passed = step * 15;
        agent.record_usage(Some(&focused()), UPTIME + passed, T0 + passed);
        agent.checkpoint();
    }
    assert!(!agent.has_unsent_events());
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0 + 60).await.expect("restart");
    beat(&world, &mut agent, 1, T0 + 61).await;
    for passed in (15..=150).step_by(15) {
        agent.record_usage(Some(&focused()), passed, T0 + 60 + passed);
        agent.checkpoint();
    }
    beat(&world, &mut agent, 151, T0 + 211).await;
    assert_eq!(
        stored_events(&world),
        ["vigil.limit.overridden", "vigil.limit.reached"]
    );
    let seconds: Vec<u64> = stored(&world)
        .apps
        .into_iter()
        .map(|a| a.foreground_seconds)
        .collect();
    assert_eq!(seconds, [45 + 150], "the use after the limit is reported");
}

/// What the console shows about enforcing limits: the limit and the reason. It must never be that they are enforced.
fn shown_problem(
    world: &World,
    agent: &DaemonAgent,
) -> Option<(Option<String>, LimitProblemReason)> {
    let device = world.device(agent.device_id());
    let shown = world.state.db.limit_enforcement(&[device]).expect("shown");
    let report = shown.into_iter().next()?.report.expect("readable");
    Some((report.limit_id, report.problem.expect("never enforced")))
}

/// How many reports about enforcing limits the server has.
fn limit_reports(world: &World) -> usize {
    let kinds = world.event_kinds().into_iter();
    kinds.filter(|kind| kind.starts_with("APP_LIMIT")).count()
}

#[tokio::test]
async fn what_keeps_a_strict_limit_from_being_enforced_reaches_the_server() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    assert!(agent.is_closer_test_due());
    agent.note_closer_test(Err(LimitProblemReason::HelperMissing));
    assert!(!agent.is_closer_test_due());
    agent.checkpoint();
    assert!(
        !agent.has_unsent_events(),
        "not before the server says that it reads these reports"
    );

    beat(&world, &mut agent, UPTIME + 1, T0 + 1).await;
    agent.checkpoint();
    beat(&world, &mut agent, UPTIME + 2, T0 + 2).await;
    let missing = Some((None, LimitProblemReason::HelperMissing));
    assert_eq!(shown_problem(&world, &agent), missing);

    // The app runs on for as long as nothing closes it, although the helper works by now.
    agent.note_closer_test(Ok(()));
    for passed in (15..=150).step_by(15) {
        agent.record_usage(Some(&focused()), UPTIME + passed, T0 + passed);
        agent.checkpoint();
    }
    beat(&world, &mut agent, UPTIME + 151, T0 + 151).await;
    let ran_on = Some((Some("games".to_owned()), LimitProblemReason::StillRunning));
    assert_eq!(shown_problem(&world, &agent), ran_on);
    assert_eq!(limit_reports(&world), 2, "each problem once");
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0 + 160).await.expect("restart");
    assert!(agent.is_closer_test_due(), "after each start");
    agent.note_closer_test(Ok(()));
    agent.record_usage(Some(&focused()), 1, T0 + 161);
    agent.checkpoint();
    beat(&world, &mut agent, 2, T0 + 162).await;
    assert_eq!(limit_reports(&world), 2, "a restart repeats nothing");
    assert_eq!(shown_problem(&world, &agent), ran_on);
}

#[tokio::test]
async fn a_helper_that_works_does_not_hide_that_the_foreground_is_unknown() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    beat(&world, &mut agent, UPTIME + 1, T0 + 1).await;
    agent.note_closer_test(Ok(()));
    for passed in (15..=300).step_by(15) {
        agent.record_usage(None, UPTIME + passed, T0 + passed);
        agent.checkpoint();
    }
    beat(&world, &mut agent, UPTIME + 301, T0 + 301).await;
    assert_eq!(shown_problem(&world, &agent), None, "it may be a short gap");
    agent.record_usage(None, UPTIME + 315, T0 + 315);
    agent.checkpoint();
    beat(&world, &mut agent, UPTIME + 316, T0 + 316).await;
    let unknown = Some((None, LimitProblemReason::ForegroundUnknown));
    assert_eq!(shown_problem(&world, &agent), unknown);
}

#[tokio::test]
async fn a_policy_without_strict_rules_needs_no_report() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let soft = AppLimit {
        mode: LimitMode::Soft,
        ..sampled_budget()
    };
    let mut agent = daemon_with(&world, tmp.path(), soft).await;
    beat(&world, &mut agent, UPTIME + 1, T0 + 1).await;
    assert!(!agent.is_closer_test_due());
    agent.note_closer_test(Err(LimitProblemReason::HelperMissing));
    for passed in (15..=600).step_by(15) {
        agent.record_usage(None, UPTIME + passed, T0 + passed);
        agent.checkpoint();
    }
    beat(&world, &mut agent, UPTIME + 601, T0 + 601).await;
    assert_eq!(limit_reports(&world), 0);
}

#[tokio::test]
async fn use_of_websites_past_a_limit_reaches_the_server_without_naming_one() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let video = AppLimit {
        apps: vec!["category:video".to_owned()],
        daily_budget_minutes: Some(1),
        include_websites: true,
        ..limit(LimitMode::Strict)
    };
    let mut agent = daemon_with(&world, tmp.path(), video).await;
    beat(&world, &mut agent, UPTIME, T0).await;
    let firefox = ForegroundSample {
        app: Some(AppId::try_from("firefox".to_owned()).expect("app id")),
        ..focused()
    };
    // Where the app in front cannot be told, the extension still says what the website is for.
    for (step, sample) in [None, None, Some(&firefox), Some(&firefox), Some(&firefox)]
        .into_iter()
        .enumerate()
    {
        let passed = 15 * (step as u64 + 1);
        let browsing = Some(AppCategory::Video);
        agent.record_usage_beside(sample, browsing, UTC, UPTIME + passed, T0 + passed);
    }
    let today = agent.usage_today(UTC, UPTIME + 75, T0 + 75).expect("today");
    assert_eq!(today.budgets[0].used_secs, Some(75));
    beat(&world, &mut agent, UPTIME + 80, T0 + 80).await;
    assert_eq!(
        stored_events(&world),
        ["vigil.limit.overridden", "vigil.limit.reached"]
    );
    for event in stored(&world).events {
        assert_eq!(event.app_id, None);
    }
}

#[tokio::test]
async fn a_limit_on_browsers_counts_where_only_the_extension_says_that_one_is_in_front() {
    for (target, used, events) in [
        (
            "category:browsers",
            Some(75),
            &["vigil.limit.overridden", "vigil.limit.reached"][..],
        ),
        ("firefox", None, &[]),
    ] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let browsers = AppLimit {
            apps: vec![target.to_owned()],
            daily_budget_minutes: Some(1),
            ..limit(LimitMode::Strict)
        };
        let mut agent = daemon_with(&world, tmp.path(), browsers).await;
        beat(&world, &mut agent, UPTIME, T0).await;
        let (unlisted, video) = (Some(AppCategory::Browsers), Some(AppCategory::Video));
        for (step, browsing) in [unlisted, video, unlisted, video, unlisted]
            .into_iter()
            .enumerate()
        {
            let passed = 15 * (step as u64 + 1);
            agent.record_usage_beside(None, browsing, UTC, UPTIME + passed, T0 + passed);
        }
        let today = agent.usage_today(UTC, UPTIME + 75, T0 + 75).expect("today");
        assert_eq!(today.budgets[0].used_secs, used, "{target}");
        let lines = render_usage_lines(&today, T0 + 75, UTC);
        let left = if used.is_some() { "0 min" } else { "unknown" };
        let line = format!("Limit games: {left} left of 1 min");
        assert!(lines.contains(&line), "{lines:?}");
        beat(&world, &mut agent, UPTIME + 80, T0 + 80).await;
        assert_eq!(stored_events(&world), events, "{target}");
        for event in stored(&world).events {
            assert_eq!(event.app_id.as_deref(), Some("web-browser"));
        }
        let kinds = world.event_kinds();
        assert!(
            !kinds.iter().any(|kind| kind.starts_with("APP_LIMIT")),
            "nothing says that the limit was enforced: {kinds:?}"
        );
    }
}

#[tokio::test]
async fn what_is_left_of_a_budget_is_a_bound_after_time_that_nobody_measured() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let hour = AppLimit {
        apps: vec![GAME.to_owned()],
        daily_budget_minutes: Some(60),
        ..limit(LimitMode::Strict)
    };
    let mut agent = daemon_with(&world, tmp.path(), hour).await;
    beat(&world, &mut agent, UPTIME, T0).await;
    agent.note_start(Some(0), 0, T0);
    let line = |agent: &mut DaemonAgent, uptime, now| {
        let today = agent.usage_today(UTC, uptime, now).expect("today");
        let lines = render_usage_lines(&today, now, UTC);
        let line = lines.into_iter().find(|line| line.starts_with("Limit"));
        line.expect("the limit")
    };
    let mut passed = 0;
    let mut samples = |agent: &mut DaemonAgent, sample: Option<&ForegroundSample>, count| {
        for _ in 0..count {
            passed += 15;
            agent.record_usage_beside(sample, None, UTC, UPTIME + passed, T0 + passed);
        }
        passed
    };
    // Nothing could be read so far.
    let at = samples(&mut agent, None, 4);
    let left = line(&mut agent, UPTIME + at, T0 + at);
    assert_eq!(left, "Limit games: unknown left of 1 h 00 min");
    let at = samples(&mut agent, Some(&focused()), 4);
    let left = line(&mut agent, UPTIME + at, T0 + at);
    let one_minute = "Limit games: at most 59 min left of 1 h 00 min (1 min not measured)";
    assert_eq!(left, one_minute);

    // The daemon was held up for two minutes, and then did not run for ten.
    let at = at + 135;
    agent.record_usage(Some(&focused()), UPTIME + at, T0 + at);
    let left = line(&mut agent, UPTIME + at, T0 + at);
    assert!(left.ends_with("(2 min not measured)"), "{left}");
    agent.checkpoint();
    drop(agent);
    let now = T0 + at + 600;
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    for _ in 0..2 {
        // Only the first one is the start.
        agent.note_start(Some(300_000), 0, now);
    }
    beat(&world, &mut agent, 1, now).await;
    let left = line(&mut agent, 1, now);
    assert!(left.ends_with("(12 min not measured)"), "{left}");
}

#[tokio::test]
async fn a_wrong_clock_between_heartbeats_is_reported_once_with_the_next() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = daemon_with(&world, tmp.path(), sampled_budget()).await;
    beat(&world, &mut agent, UPTIME + 5, T0 + 5).await;
    for passed in [15, 30, 45] {
        agent.record_usage(Some(&focused()), UPTIME + passed, T0 + passed + 3_600);
    }
    agent.record_usage(Some(&focused()), UPTIME + 60, T0 + 60);
    let tampered = |world: &World| {
        let kinds = world.event_kinds();
        kinds.iter().filter(|k| *k == "CLOCK_TAMPER").count()
    };
    assert_eq!(tampered(&world), 0);
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert_eq!(tampered(&world), 1);

    agent.record_usage(Some(&focused()), UPTIME + 85, T0 + 85);
    agent.record_usage(Some(&focused()), UPTIME + 100, T0 + 100);
    beat(&world, &mut agent, UPTIME + 110, T0 + 110).await;
    assert_eq!(tampered(&world), 1);
    assert_eq!(
        stored_events(&world),
        ["vigil.limit.overridden", "vigil.limit.reached"],
        "the time under the wrong clock counted"
    );
}
