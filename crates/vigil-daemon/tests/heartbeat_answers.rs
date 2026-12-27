//! Which answers to a heartbeat the daemon takes, and what it does when the server's clock was set back.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;

use common::{Link, T0, UPTIME, World};
use serde_json::Value;
use vigil_core::{
    GrantScope, PolicyBundle, StarterProfileKind, TYPE_A, UnlockGrant, build_query,
    build_starter_policy, parse_query, sign_grant,
};
use vigil_daemon::DaemonAgent;

const SITE: &str = "docs.example.test";
const HOUR: u64 = 3_600;

async fn beat(world: &World, agent: &mut DaemonAgent, after: u64) {
    world.clock.set(T0 + after);
    let report = agent.send_heartbeat(UPTIME + after, T0 + after).await;
    assert!(report.expect("heartbeat").acknowledged);
}

/// The reports about the clock that the server has, by their reason.
fn clock_reports(world: &World) -> Vec<Value> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, _)| kind == "CLOCK_TAMPER")
        .map(|(_, metadata)| metadata)
        .collect()
}

fn state(dir: &Path) -> Value {
    let text = std::fs::read_to_string(dir.join("state.json")).expect("state");
    serde_json::from_str(&text).expect("json")
}

async fn opens(agent: &DaemonAgent) -> bool {
    let query = build_query(7, SITE, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    let answer = answer.expect("answer");
    parse_query(&answer).expect("question");
    answer[3] % 16 == 0
}

#[tokio::test]
async fn an_answer_that_was_changed_or_is_to_another_heartbeat_is_refused() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 60).await;
    let before = state(tmp.path());

    // The server's clock stands still, so the time in the repeated answer is not what gives it away.
    for link in [Link::RepeatsHeartbeatAnswer, Link::ChangesAnswers] {
        world.set_link(link).await;
        let refused = agent.send_heartbeat(UPTIME + 61, T0 + 61).await;
        refused.expect_err("refused");
        let after = state(tmp.path());
        assert_eq!(
            after["last_heartbeat_ack_at"],
            before["last_heartbeat_ack_at"]
        );
        assert_eq!(after["answer_record"], before["answer_record"]);
    }
    world.set_link(Link::Up).await;
    beat(&world, &mut agent, 120).await;
}

#[tokio::test]
async fn a_server_that_stops_signing_its_answers_is_reported_once() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, 60).await;
    assert_eq!(state(tmp.path())["answer_record"]["signs_answers"], true);

    world.set_link(Link::HidesAnswerSignature).await;
    // The first one finds it, and the second one reports it.
    for after in [120, 180, 240, 300] {
        beat(&world, &mut agent, after).await;
    }
    let reports = clock_reports(&world);
    assert_eq!(reports.len(), 1, "{reports:?}");
    let reason = reports[0]["reason"].as_str().expect("reason");
    assert!(reason.contains("no longer signs"), "{reason}");

    // By the rules of before, a time from before the request acknowledges nothing, and no clock goes back.
    world.clock.set(T0 + 200);
    let report = agent.send_heartbeat(UPTIME + 360, T0 + 360).await;
    assert!(!report.expect("heartbeat").acknowledged);
    assert_eq!(state(tmp.path())["answer_record"]["followed_back_secs"], 0);
}

#[tokio::test]
async fn a_server_that_never_signed_its_answers_is_no_finding() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    world.set_link(Link::HidesAnswerSignature).await;
    for after in [60, 120, 180] {
        beat(&world, &mut agent, after).await;
    }
    assert_eq!(clock_reports(&world), Vec::<Value>::new());
}

#[tokio::test]
async fn a_server_clock_that_is_set_back_opens_nothing_again() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut policy: PolicyBundle =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr_sam", None, T0, 10);
    policy.policy_version = 1;
    policy.domains.deny = vec![SITE.to_owned()];
    world.store_policy(&policy, &world.moderator);
    let mut agent = world.enroll(tmp.path()).await;
    let site = GrantScope::AllowDomain(SITE.to_owned());
    let grant = UnlockGrant {
        expires_at: T0 + HOUR,
        ..World::unsigned_grant(agent.device_id(), "grt_hour", site)
    };
    let envelope = sign_grant(&grant, &world.moderator).expect("sign");
    world.store_grant(grant, envelope);
    beat(&world, &mut agent, 60).await;
    assert!(opens(&agent).await);
    beat(&world, &mut agent, HOUR + 30).await;
    assert!(!opens(&agent).await, "it has ended");

    // By the server's clock, the grant runs again.
    world.clock.set(T0 + HOUR - 180);
    for uptime in (UPTIME + HOUR + 60..).take(3) {
        let report = agent.send_heartbeat(uptime, T0 + HOUR - 180).await;
        assert!(report.expect("heartbeat").acknowledged);
        assert!(!opens(&agent).await);
    }
    assert!(state(tmp.path())["clock_high_water"].as_u64() >= Some(T0 + HOUR));
    let followed = state(tmp.path())["answer_record"]["followed_back_secs"].clone();
    assert!(
        (200..=300).contains(&followed.as_u64().expect("number")),
        "{followed}"
    );
    let reports = clock_reports(&world);
    let stepped = |report: &&Value| report.get("set_back_secs").is_some();
    assert!(reports.iter().any(|report| stepped(&report)), "{reports:?}");

    // What was followed is not forgotten by a restart, and the grant stays closed.
    drop(agent);
    let mut agent = world
        .restart(tmp.path(), T0 + HOUR - 170)
        .await
        .expect("restart");
    assert!(!opens(&agent).await);
    world.clock.set(T0 + HOUR - 170);
    let report = agent.send_heartbeat(1, T0 + HOUR - 169).await;
    assert!(report.expect("heartbeat").acknowledged);
    assert!(!opens(&agent).await);
    let now_followed = state(tmp.path())["answer_record"]["followed_back_secs"].as_u64();
    assert!(now_followed >= followed.as_u64());
}
