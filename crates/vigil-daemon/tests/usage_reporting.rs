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
async fn nothing_is_reported_when_the_foreground_could_not_be_read() {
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

    // An empty report would say that the device measured and nothing happened.
    agent.record_usage(None, UPTIME + 40, T0 + 40);
    beat(&world, &mut agent, 50).await;
    assert_eq!(
        usage(&world, T0 + 50).devices[0].last_report_at,
        Some(T0 + 30)
    );
}

#[tokio::test]
async fn what_a_browser_says_fills_in_the_day_of_the_user_and_nothing_else() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;
    agent.record_usage_beside(None, Some(0), UPTIME + 20, T0 + 20);
    agent.record_usage_beside(None, None, UPTIME + 25, T0 + 25);
    // Where the foreground can be read, that decides.
    let editor = sample("editor");
    beat(&world, &mut agent, 30).await;
    assert_eq!(usage(&world, T0 + 30).devices[0].last_report_at, None);
    agent.record_usage_beside(Some(&editor), Some(0), UPTIME + 32, T0 + 32);
    beat(&world, &mut agent, 40).await;
    let reported = apps(&usage(&world, T0 + 40));
    let expected = ("editor".to_owned(), "uncategorized".to_owned(), 7);
    assert_eq!(reported, [expected]);

    let today = agent.usage_today(Some(0), UPTIME + 40, T0 + 40);
    let today = today.expect("the day is known");
    let times = today.categories.iter();
    let times: Vec<_> = times.map(|time| (time.category, time.seconds)).collect();
    assert_eq!(
        times,
        [(AppCategory::Browsers, 20), (AppCategory::Uncategorized, 7)]
    );
    assert_eq!(today.unknown_secs, 5);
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
}
