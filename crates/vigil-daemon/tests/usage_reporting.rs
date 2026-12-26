//! Samples of the foreground app reach the server as usage, and nothing is claimed that was not measured.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use common::{T0, UPTIME, World};
use vigil_core::{AppCategory, AppId};
use vigil_daemon::DaemonAgent;
use vigil_daemon::usage::ForegroundSample;
use vigil_server::db::{UsageQuery, UsageSummary};

const USER: &str = "usr_sam";

fn sample(app: &str) -> ForegroundSample {
    ForegroundSample {
        window_class: None,
        app: Some(AppId::try_from(app.to_owned()).expect("app")),
        idle: false,
        utc_offset_min: 0,
    }
}

fn usage(world: &World, now: u64) -> UsageSummary {
    let query = UsageQuery {
        from: None,
        to: None,
        device_id: None,
        category: None,
    };
    let summary = world.state.db.read_usage(USER, &query, now);
    summary.expect("usage").expect("user")
}

fn apps(summary: &UsageSummary) -> Vec<(String, String, u64)> {
    summary
        .apps
        .iter()
        .map(|a| {
            (
                a.app_id.clone(),
                a.app_category.clone(),
                a.foreground_seconds,
            )
        })
        .collect()
}

async fn beat(world: &World, agent: &mut DaemonAgent, passed: u64) {
    world.clock.set(T0 + passed);
    let sent = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
    sent.expect("heartbeat");
}

#[tokio::test]
async fn sampled_usage_reaches_the_server_once_it_says_it_reads_usage() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;

    agent.record_usage(Some(&sample("firefox")), UPTIME + 30, T0 + 30);
    // Until the server has said that it reads usage, a report could make it refuse the heartbeat.
    beat(&world, &mut agent, 40).await;
    assert_eq!(usage(&world, T0 + 40).devices[0].last_report_at, None);

    agent.record_usage(Some(&sample("firefox")), UPTIME + 60, T0 + 60);
    agent.record_usage(Some(&sample("keepassxc")), UPTIME + 80, T0 + 80);
    let idle = ForegroundSample {
        idle: true,
        ..sample("firefox")
    };
    agent.record_usage(Some(&idle), UPTIME + 95, T0 + 95);
    beat(&world, &mut agent, 100).await;
    let summary = usage(&world, T0 + 100);
    assert_eq!(summary.devices[0].last_report_at, Some(T0 + 100));
    assert_eq!(summary.devices[0].refused_items, 0);
    let mut reported = apps(&summary);
    reported.sort();
    assert_eq!(
        reported,
        [
            ("firefox".to_owned(), "browsers".to_owned(), 60),
            ("vigil.sensitive".to_owned(), "system".to_owned(), 20),
        ]
    );
}

#[tokio::test]
async fn time_that_could_not_be_read_is_reported_as_that() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;

    agent.record_usage(Some(&sample("firefox")), UPTIME + 20, T0 + 20);
    beat(&world, &mut agent, 30).await;
    assert_eq!(
        usage(&world, T0 + 30).devices[0].last_report_at,
        Some(T0 + 30)
    );

    assert_eq!(today(&world, T0 + 30), (Some(0), false));

    agent.record_usage(None, UPTIME + 40, T0 + 40);
    agent.record_usage(None, UPTIME + 45, T0 + 45);
    beat(&world, &mut agent, 50).await;
    let summary = usage(&world, T0 + 50);
    assert_eq!(summary.devices[0].last_report_at, Some(T0 + 50));
    assert_eq!(summary.devices[0].refused_items, 0);
    let expected = ("firefox".to_owned(), "browsers".to_owned(), 20);
    assert_eq!(apps(&summary), [expected]);
    assert_eq!(today(&world, T0 + 50), (Some(25), false));

    // Nothing new was sampled, so nothing is said.
    beat(&world, &mut agent, 60).await;
    let summary = usage(&world, T0 + 60);
    assert_eq!(summary.devices[0].last_report_at, Some(T0 + 50));
}

/// Seconds of today that could not be read, and whether a device left that out.
fn today(world: &World, now: u64) -> (Option<u64>, bool) {
    let week = world.state.db.weekly_time_use(USER, None, now);
    let week = week.expect("week").expect("user");
    let today = week.days.last().expect("today");
    (today.unread_seconds, today.unread_not_stated)
}

#[tokio::test]
async fn what_a_browser_says_fills_in_the_day_of_the_user_and_nothing_else() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;
    agent.record_usage_beside(
        None,
        Some(AppCategory::Video),
        Some(0),
        UPTIME + 20,
        T0 + 20,
    );
    agent.record_usage_beside(None, None, Some(0), UPTIME + 25, T0 + 25);
    beat(&world, &mut agent, 30).await;
    assert_eq!(apps(&usage(&world, T0 + 30)), []);
    // Where the foreground can be read, that decides.
    let editor = sample("editor");
    let games = Some(AppCategory::Games);
    agent.record_usage_beside(Some(&editor), games, Some(0), UPTIME + 32, T0 + 32);
    beat(&world, &mut agent, 40).await;
    let reported = apps(&usage(&world, T0 + 40));
    let expected = ("editor".to_owned(), "uncategorized".to_owned(), 7);
    assert_eq!(reported, [expected]);
    // To the ally, the time that only the browser knows of is time that could not be read.
    assert_eq!(today(&world, T0 + 40), (Some(25), false));

    let shown = agent.usage_today(Some(0), UPTIME + 40, T0 + 40);
    let shown = shown.expect("the day is known");
    let times = shown.categories.iter();
    let times: Vec<_> = times.map(|time| (time.category, time.seconds)).collect();
    assert_eq!(
        times,
        [(AppCategory::Video, 20), (AppCategory::Uncategorized, 7)]
    );
    assert_eq!(shown.unknown_secs, 5);
}

#[tokio::test]
async fn time_in_a_browser_is_reported_for_what_the_website_is_for() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;
    let firefox = sample("firefox");
    let away = ForegroundSample {
        idle: true,
        ..firefox.clone()
    };
    let video = Some(AppCategory::Video);
    for (sample, browsing, at) in [
        (&firefox, video, 20),
        (&firefox, None, 25),
        (&away, video, 40),
    ] {
        agent.record_usage_beside(Some(sample), browsing, Some(0), UPTIME + at, T0 + at);
    }
    beat(&world, &mut agent, 50).await;
    let mut reported = apps(&usage(&world, T0 + 50));
    reported.sort();
    let firefox = |category: &str, seconds| ("firefox".to_owned(), category.to_owned(), seconds);
    assert_eq!(reported, [firefox("browsers", 5), firefox("video", 20)]);
    let shown = agent.usage_today(Some(0), UPTIME + 50, T0 + 50);
    let shown = shown.expect("the day is known").categories;
    let mut times: Vec<_> = shown.iter().map(|t| (t.category, t.seconds)).collect();
    times.sort_unstable();
    assert_eq!(
        times,
        [(AppCategory::Browsers, 5), (AppCategory::Video, 20)]
    );
}

#[tokio::test]
async fn usage_not_yet_sent_survives_a_restart() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;
    // Forty seconds since the last sample is more than twice the interval, so only thirty count.
    agent.record_usage(Some(&sample("firefox")), UPTIME + 40, T0 + 40);
    agent.checkpoint();
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0 + 50).await.expect("restart");
    // A new process does not know yet whether the server reads usage.
    beat(&world, &mut agent, 60).await;
    agent.record_usage(Some(&sample("firefox")), 20, T0 + 70);
    beat(&world, &mut agent, 80).await;
    let summary = usage(&world, T0 + 80);
    assert_eq!(
        apps(&summary),
        [("firefox".to_owned(), "browsers".to_owned(), 50)]
    );
    assert_eq!(today(&world, T0 + 80), (Some(10), false));
}
