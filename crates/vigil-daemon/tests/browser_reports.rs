//! The server learns once which browsers are not covered, and once when that changes.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use common::{Link, T0, UPTIME, World};
use serde_json::json;
use vigil_core::{BrowserProblem, TelemetrySeverity};
use vigil_daemon::DaemonAgent;
use vigil_daemon::browsers::BrowserSurvey;

const NOT_COVERED: &str = "BROWSER_NOT_COVERED";
const COVERED: &str = "BROWSERS_COVERED";

async fn beat(world: &World, agent: &mut DaemonAgent, passed: u64) {
    world.clock.set(T0 + passed);
    let sent = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
    sent.expect("heartbeat");
}

fn reports(world: &World) -> Vec<(String, serde_json::Value)> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, _)| kind == NOT_COVERED || kind == COVERED)
        .collect()
}

fn opera_uncovered() -> BrowserSurvey {
    BrowserSurvey::from([
        ("Firefox", None),
        ("Opera", Some(BrowserProblem::SettingsMissing)),
    ])
}

#[tokio::test]
async fn a_problem_is_reported_once_even_across_a_restart_and_so_is_its_end() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;

    // Until the server's first answer, it could be one that does not know these reports.
    agent.report_browsers(opera_uncovered(), None);
    beat(&world, &mut agent, 10).await;
    assert_eq!(reports(&world), []);

    agent.report_browsers(opera_uncovered(), None);
    beat(&world, &mut agent, 20).await;
    let first = (
        NOT_COVERED.to_owned(),
        json!({ "not_covered": { "Opera": "settings_missing" } }),
    );
    assert_eq!(reports(&world), std::slice::from_ref(&first));

    agent.report_browsers(opera_uncovered(), None);
    beat(&world, &mut agent, 30).await;
    drop(agent);
    let mut agent = world.restart(tmp.path(), T0 + 40).await.expect("restart");
    agent.report_browsers(opera_uncovered(), None);
    beat(&world, &mut agent, 50).await;
    assert_eq!(reports(&world), std::slice::from_ref(&first));

    agent.report_browsers(BrowserSurvey::from([("Firefox", None)]), None);
    beat(&world, &mut agent, 60).await;
    let fixed = (
        COVERED.to_owned(),
        json!({ "not_covered": {}, "resolved": { "Opera": "removed" } }),
    );
    assert_eq!(reports(&world), [first, fixed]);
}

#[tokio::test]
async fn a_problem_that_ends_before_the_server_can_be_reached_is_still_reported() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 10).await;
    agent.report_browsers(BrowserSurvey::new(), None);
    beat(&world, &mut agent, 20).await;
    drop(agent);

    // The new process has not heard from the server yet, and must not wait for that.
    let mut agent = world.restart(tmp.path(), T0 + 30).await.expect("restart");
    agent.report_browsers(opera_uncovered(), None);
    agent.report_browsers(BrowserSurvey::new(), None);
    beat(&world, &mut agent, 40).await;
    let kinds: Vec<String> = reports(&world).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(kinds, [COVERED, NOT_COVERED, COVERED]);
    let severity = |kind: vigil_core::TamperEventKind| kind.report_rule().min_severity;
    assert_eq!(
        severity(vigil_core::TamperEventKind::BrowserNotCovered),
        TelemetrySeverity::Warn
    );
}

#[tokio::test]
async fn a_server_learns_that_a_browser_is_too_old_once_it_reads_that() {
    let old = || BrowserSurvey::from([("Firefox", Some(BrowserProblem::VersionTooOld))]);
    let report = |problem: &str| {
        let metadata = json!({ "not_covered": { "Firefox": problem } });
        (NOT_COVERED.to_owned(), metadata)
    };
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;

    // An older server hears that the browser is not known to be covered, in words that it knows.
    world.set_link(Link::HidesBrowserVersions).await;
    beat(&world, &mut agent, 10).await;
    agent.report_browsers(old(), None);
    beat(&world, &mut agent, 20).await;
    assert_eq!(reports(&world), [report("unknown")]);

    world.set_link(Link::Up).await;
    beat(&world, &mut agent, 30).await;
    agent.report_browsers(old(), None);
    beat(&world, &mut agent, 40).await;
    let both = [report("unknown"), report("version_too_old")];
    assert_eq!(reports(&world), both);

    // A new process does not take its words back before the first answer.
    drop(agent);
    let mut agent = world.restart(tmp.path(), T0 + 50).await.expect("restart");
    agent.report_browsers(old(), None);
    beat(&world, &mut agent, 60).await;
    agent.report_browsers(old(), None);
    beat(&world, &mut agent, 70).await;
    assert_eq!(reports(&world), both);
}
