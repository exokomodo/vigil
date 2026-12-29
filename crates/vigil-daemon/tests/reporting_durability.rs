//! What the daemon reports survives a lost connection, a lost answer and a restart, and none of these
//! looks like tampering.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{ALLY, Link, T0, UPTIME, World};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use vigil_core::{
    AppId, DeviceKeypair, GRANT_DOMAIN_PREFIX, GrantScope, ModeratorKeypair, OfflineAction,
    OfflineError, OfflineSecret, SignedEnvelope, TYPE_A, TamperEventKind, UnlockGrant, build_query,
    canonicalize_json_str, compute_response_code, sign_grant,
};
use vigil_daemon::journal::JOURNAL_FILE;
use vigil_daemon::usage::ForegroundSample;
use vigil_daemon::{
    DaemonAgent, DaemonError, FirewallBackend, FirewallError, InMemoryFirewallBackend, StateError,
    StateStore,
};
use vigil_server::clock::ManualServerClock;

const FIREWALL: &str = "FIREWALL_RULE_TAMPER";
/// The policy of these tests denies categories and names no list.
const CATEGORY: &str = "CATEGORY_NOT_BLOCKED";
const DOH: &str = "BYPASS_DOH_ATTEMPT";
const RESTARTED: &str = "DAEMON_KILLED_RESTARTED";
const CLOCK: &str = "CLOCK_TAMPER";

fn random_bytes<const N: usize>() -> [u8; N] {
    std::array::from_fn(|_| Uuid::new_v4().as_bytes()[0])
}

/// Look up a DNS-over-HTTPS resolver, which is blocked and reported.
async fn look_up_a_resolver(agent: &DaemonAgent) {
    let query = build_query(1, "dns.google", TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    answer.expect("answer");
}

#[tokio::test]
async fn an_outage_loses_no_event_and_reuses_the_sequence_number() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();

    world.set_link(Link::Down).await;
    world.firewall.simulate_tamper_flush();
    for minute in 1..=3 {
        look_up_a_resolver(&agent).await;
        let now = world.clock.advance(60);
        let result = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
        assert!(matches!(result, Err(DaemonError::Http(_))));
    }

    world.set_link(Link::Up).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 240, now).await;
    let report = report.expect("heartbeat");
    assert_eq!(report.seq, 1);
    assert!(!report.more_to_report);
    assert_eq!(world.event_kinds(), [FIREWALL, DOH, DOH, DOH]);
    assert_eq!(world.device(&device_id).last_heartbeat_seq, 1);
}

#[tokio::test]
async fn a_lost_answer_is_not_a_replay_and_stores_each_event_once() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();

    world.set_link(Link::LosesAnswers).await;
    look_up_a_resolver(&agent).await;
    let now = world.clock.advance(60);
    let result = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(matches!(result, Err(DaemonError::Http(_))));
    assert_eq!(world.device(&device_id).last_heartbeat_seq, 1);

    world.set_link(Link::Up).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 120, now).await;
    assert_eq!(report.expect("heartbeat").seq, 2);
    assert_eq!(world.event_kinds(), [DOH]);
}

#[tokio::test]
async fn an_answer_with_a_time_from_before_the_heartbeat_acknowledges_nothing() {
    let mut world = World::new().await;
    // A server that signs its whole answers acknowledges whatever its clock says: `heartbeat_answers.rs`.
    world.set_link(Link::HidesAnswerSignature).await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let game = ForegroundSample {
        app: Some(AppId::try_from("steam".to_owned()).expect("app id")),
        package: None,
        window_class: None,
        idle: false,
        utc_offset_min: 0,
    };
    let acked = world.clock.advance(60);
    let sent = agent.send_heartbeat(UPTIME + 60, acked).await;
    sent.expect("heartbeat");
    let saved = || {
        let state = StateStore::open(tmp.path()).expect("open").load();
        state.expect("load").expect("state")
    };
    let journal = || {
        let text = std::fs::read_to_string(tmp.path().join(JOURNAL_FILE)).expect("journal");
        text.lines().count()
    };
    let empty_journal = journal();

    let browsers = agent.browser_state();
    look_up_a_resolver(&agent).await;
    agent.record_usage(Some(&game), UPTIME + 75, T0 + 75);
    world.clock.set(T0 + 30);
    let report = agent.send_heartbeat(UPTIME + 120, T0 + 120).await;
    let report = report.expect("the server took it");
    assert!(!report.more_to_report, "the next one goes out as usual");
    assert_eq!(agent.last_heartbeat_ack_at(), Some(acked));
    assert!(agent.has_unsent_events());
    assert!(journal() > empty_journal);
    assert!(!browsers.has_changed().expect("the agent runs"));
    drop(agent);
    let kept = saved();
    assert_eq!(kept.last_heartbeat_ack_at, Some(acked));
    assert_eq!(kept.outbox.counters().dns_queries_total, 1);
    assert_eq!(kept.usage.report(T0 + 120).records.len(), 1);

    let mut agent = world.restart(tmp.path(), T0 + 180).await.expect("restart");
    for passed in [180, 185] {
        world.clock.set(T0 + passed);
        let report = agent.send_heartbeat(passed - 180, T0 + passed).await;
        assert!(!report.expect("heartbeat").more_to_report || passed == 180);
    }
    assert_eq!(agent.last_heartbeat_ack_at(), Some(T0 + 185));
    assert!(!agent.has_unsent_events());
    assert_eq!(journal(), empty_journal);
    let kinds = world.event_kinds();
    assert_eq!(kinds.iter().filter(|kind| *kind == DOH).count(), 1);
}

/// How many events of `kind` the server has.
fn count(world: &World, kind: &str) -> usize {
    let kinds = world.event_kinds();
    kinds.iter().filter(|stored| *stored == kind).count()
}

/// The DNS lookups that each heartbeat of the device reported, by the time the server received it.
fn lookups(world: &World, device_id: &str) -> Vec<u64> {
    let timeline = world.state.db.cross_check_timeline(device_id, T0, false);
    let mut heartbeats = timeline.expect("timeline").heartbeats;
    heartbeats.sort_by_key(|heartbeat| heartbeat.received_at);
    heartbeats
        .iter()
        .map(|heartbeat| heartbeat.dns_queries)
        .collect()
}

#[tokio::test]
async fn more_events_than_one_heartbeat_carries_follow_at_once() {
    let world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    for _ in 0..300 {
        look_up_a_resolver(&agent).await;
    }
    for (passed, arrived) in [(60, 250), (61, 300)] {
        world.clock.set(T0 + passed);
        let report = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
        let report = report.expect("heartbeat");
        assert!(report.acknowledged);
        // The first answer also confirms the policy, whose own reports follow.
        assert_eq!(report.more_to_report, passed == 60);
        assert_eq!(count(&world, DOH), arrived);
    }
    assert!(!agent.has_unsent_events());
    assert_eq!(lookups(&world, &device_id), [300, 0]);
}

#[tokio::test]
async fn while_the_clock_of_the_server_is_behind_every_event_arrives_and_a_restart_ends_it() {
    let mut world = World::new().await;
    // A server that signs its whole answers acknowledges whatever its clock says: `heartbeat_answers.rs`.
    world.set_link(Link::HidesAnswerSignature).await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    report.expect("heartbeat");
    let before = lookups(&world, &device_id).len();
    let any_port = "127.0.0.1:0".parse().expect("address");
    let serving = agent.dns_proxy().bind_and_serve(any_port).await;
    let _serving = serving.expect("bind");

    for _ in 0..300 {
        look_up_a_resolver(&agent).await;
    }
    let mut clock_reports = 0;
    let mut health = Vec::new();
    for (passed, more, arrived) in [(120, true, 250), (121, false, 300), (180, false, 300)] {
        if passed == 180 {
            // What happens now does not wait behind the events that went out before.
            world.firewall.simulate_tamper_flush();
            look_up_a_resolver(&agent).await;
        }
        world.clock.set(T0 + passed - 10);
        let report = agent.send_heartbeat(UPTIME + passed, T0 + passed).await;
        let report = report.expect("the server took it");
        assert!(!report.acknowledged);
        assert_eq!(report.more_to_report, more);
        assert_eq!(count(&world, DOH), arrived + usize::from(passed == 180));
        assert!(count(&world, CLOCK) >= clock_reports);
        clock_reports = count(&world, CLOCK);
        health.push(world.device(&device_id).deadman_state);
    }
    assert_eq!(count(&world, FIREWALL), 1);
    // The first heartbeat went out before anything was wrong. From then on, each one says so.
    assert_eq!(health, ["healthy", "degraded", "degraded"]);
    assert_eq!(clock_reports, 2);
    assert_eq!(lookups(&world, &device_id)[before..], [300, 0, 1]);
    assert!(agent.has_unsent_events());
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0 + 240).await.expect("restart");
    for passed in 240..245 {
        world.clock.set(T0 + passed - 10);
        let report = agent.send_heartbeat(passed - 240, T0 + passed).await;
        let report = report.expect("heartbeat");
        assert!(report.acknowledged);
        if !report.more_to_report {
            break;
        }
    }
    assert!(!agent.has_unsent_events());
    assert_eq!(count(&world, DOH), 301, "each is stored once");
    let twice_at_most: u64 = lookups(&world, &device_id)[before..].iter().sum();
    assert_eq!(twice_at_most, 2 * 301);
}

#[tokio::test]
async fn a_restart_continues_as_the_same_device() {
    let mut world = World::new().await;
    world.publish_policy(3);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    for minute in 1..=2 {
        let now = world.clock.advance(60);
        let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
        report.expect("heartbeat");
    }

    // The events of a failed heartbeat and those seen after it are still unsent at the restart.
    world.set_link(Link::Down).await;
    look_up_a_resolver(&agent).await;
    let now = world.clock.advance(60);
    let result = agent.send_heartbeat(UPTIME + 180, now).await;
    result.expect_err("server is down");
    look_up_a_resolver(&agent).await;
    agent.checkpoint();
    let applied = world.firewall.apply_count();
    drop(agent);
    let saved = StateStore::open(tmp.path()).expect("open").load();
    let saved = saved.expect("load").expect("state");
    assert_eq!(saved.outbox.counters().dns_queries_total, 2);
    assert_eq!(saved.last_seq, 2);

    // The policy is enforced before the server can be reached.
    let now = world.clock.advance(60);
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    assert_eq!(agent.device_id(), device_id);
    assert_eq!(agent.active_policy_version(), 3);
    assert_eq!(world.firewall.apply_count(), applied + 1);

    world.set_link(Link::Up).await;
    let report = agent.send_heartbeat(0, now).await.expect("heartbeat");
    assert_eq!(report.seq, 3);
    assert_eq!(world.event_kinds(), [DOH, CATEGORY, DOH, RESTARTED]);
    assert_eq!(world.events()[3].1["stopped_cleanly"], false);

    // A crash after a heartbeat was sent and before it was answered.
    world.set_link(Link::LosesAnswers).await;
    let now = world.clock.advance(60);
    let result = agent.send_heartbeat(60, now).await;
    result.expect_err("answer is lost");
    agent.stop();
    drop(agent);
    world.set_link(Link::Up).await;
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    let report = agent.send_heartbeat(0, now).await.expect("heartbeat");
    assert_eq!(report.seq, 5);
    assert_eq!(
        world.event_kinds(),
        [DOH, CATEGORY, DOH, RESTARTED, RESTARTED]
    );
    assert_eq!(world.events()[4].1["stopped_cleanly"], true);
}

#[tokio::test]
async fn a_device_is_healthy_only_while_every_part_is_measured_to_work() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    let uptime = Cell::new(UPTIME);
    let state_after_heartbeat = async |agent: &mut DaemonAgent| {
        let now = world.clock.advance(60);
        uptime.set(uptime.get() + 60);
        let report = agent.send_heartbeat(uptime.get(), now).await;
        (
            world.device(&device_id).deadman_state,
            report.expect("heartbeat").more_to_report,
        )
    };
    let healthy = ("healthy".to_owned(), false);
    let degraded = ("degraded".to_owned(), false);
    let any_port = "127.0.0.1:0".parse().expect("address");

    // Without a policy there are no firewall rules, and no proxy is bound yet.
    assert_eq!(state_after_heartbeat(&mut agent).await, degraded);
    world.publish_policy(1);
    let (_, dns) = agent
        .dns_proxy()
        .bind_and_serve(any_port)
        .await
        .expect("bind");
    // This heartbeat fetches the policy, so only the next one can report its rules.
    assert_eq!(state_after_heartbeat(&mut agent).await, degraded);
    assert_eq!(state_after_heartbeat(&mut agent).await, healthy);

    dns.abort();
    let _ = dns.await;
    assert_eq!(state_after_heartbeat(&mut agent).await, degraded);
    let (_, _dns) = agent
        .dns_proxy()
        .bind_and_serve(any_port)
        .await
        .expect("bind");
    assert_eq!(state_after_heartbeat(&mut agent).await, healthy);

    // After a restart, the first heartbeat cannot vouch for the time, and asks for a second one.
    drop(agent);
    let now = world.clock.advance(60);
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    let (_, _dns) = agent
        .dns_proxy()
        .bind_and_serve(any_port)
        .await
        .expect("bind");
    uptime.set(0);
    let unconfirmed = ("degraded".to_owned(), true);
    assert_eq!(state_after_heartbeat(&mut agent).await, unconfirmed);
    assert_eq!(state_after_heartbeat(&mut agent).await, healthy);
}

#[tokio::test]
async fn a_restart_keeps_what_protects_the_device() {
    let world = World::new().await;
    world.publish_policy(3);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    let challenge = agent.issue_offline_challenge(random_bytes());
    let any_secret = OfflineSecret::from_bytes(random_bytes());
    let code = compute_response_code(
        &any_secret,
        &device_id,
        &challenge,
        OfflineAction::Captive15m,
    );

    // Two daemons cannot run as the same device.
    let second = world.restart(tmp.path(), T0).await;
    assert!(matches!(
        second,
        Err(DaemonError::State(StateError::InUse(_)))
    ));
    drop(agent);

    // The keys stay the ones pinned at enrollment, whatever the command line says.
    let mut options = world.options(String::new());
    let others = [ModeratorKeypair::generate(), ModeratorKeypair::generate()];
    options.pinned_moderator_pk = others[0].public_key().clone();
    options.release_holders = common::cosigned::holders(&[&others[0], &others[1]], 2);
    let agent = world.start_with(tmp.path(), options, 0, T0 + 60).await;
    let mut agent = agent.expect("restart");
    assert_eq!(agent.device_id(), device_id);
    assert_eq!(agent.release_holders(), &world.holders());
    world.publish_policy(4);
    let updated = agent.poll_and_apply_latest_policy(T0 + 60).await;
    assert!(updated.expect("policy signed with the pinned key"));

    // A challenge from before the restart is used up.
    let again = agent.redeem_offline_code(&challenge, &code, T0, 0);
    assert!(matches!(
        again,
        Err(DaemonError::Offline(OfflineError::ReplayDetected { .. }))
    ));

    // A clock set back while the daemon was stopped is noticed.
    drop(agent);
    let mut agent = world
        .restart(tmp.path(), T0 - 5_000)
        .await
        .expect("restart");
    assert!(agent.check_clock(0, T0 - 5_000).is_tampered());
}

#[tokio::test]
async fn a_restart_keeps_the_tries_of_offline_codes() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device = world.device(agent.device_id());
    let secret = world.state.db.decrypt_device_offline_secret(&device);
    let secret = secret.expect("secret");
    let challenge = agent.issue_offline_challenge(random_bytes());
    for _ in 0..5 {
        let refused = agent.redeem_offline_code(&challenge, "9-0000-0000", T0, 0);
        assert!(matches!(refused, Err(DaemonError::Offline(_))));
    }
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    let challenge = agent.issue_offline_challenge(random_bytes());
    let code = compute_response_code(&secret, &device.id, &challenge, OfflineAction::Pause1h);
    let limited = agent.redeem_offline_code(&challenge, &code, T0, 3_599);
    assert!(matches!(
        limited,
        Err(DaemonError::Offline(OfflineError::RateLimited { .. }))
    ));
    let accepted = agent.redeem_offline_code(&challenge, &code, T0, 3_600);
    assert!(matches!(accepted, Ok(OfflineAction::Pause1h)));
}

#[tokio::test]
async fn without_a_saved_device_a_token_is_needed() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let result = world.restart(tmp.path(), T0).await;
    assert!(matches!(result, Err(DaemonError::InvalidState(_))));
}

#[tokio::test]
async fn rounding_to_whole_seconds_is_not_taken_for_a_clock_that_went_back() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    // The server counts 59 seconds where the device counts 60.
    for minute in 1..=30 {
        let now = world.clock.advance(if minute % 2 == 0 { 61 } else { 59 });
        let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
        assert!(!report.expect("heartbeat").clock_tamper_detected);
    }
    assert!(!world.event_kinds().contains(&CLOCK.to_owned()));
}

/// A firewall that can take four seconds to answer, as on a computer that is busy.
struct SlowFirewall {
    rules: InMemoryFirewallBackend,
    server_clock: Arc<ManualServerClock>,
    slow: AtomicBool,
}

impl FirewallBackend for SlowFirewall {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        self.rules.apply_ruleset(ruleset)
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        if self.slow.swap(false, Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(4));
            self.server_clock.advance(4);
        }
        self.rules.read_active_ruleset()
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        self.rules.expected_listing(ruleset)
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        self.rules.flush_vigil_table()
    }
}

#[tokio::test]
async fn slow_work_before_a_heartbeat_does_not_put_the_clock_ahead_of_the_server() {
    let world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let firewall = Arc::new(SlowFirewall {
        rules: InMemoryFirewallBackend::new(),
        server_clock: world.clock.clone(),
        slow: AtomicBool::new(false),
    });
    let mut agent = DaemonAgent::start(
        StateStore::open(tmp.path()).expect("store"),
        world.options(world.enrollment_token()),
        UPTIME,
        T0,
        firewall.clone(),
        Arc::new(common::NoUpstream),
    )
    .await
    .expect("enroll");

    let now = world.clock.advance(60);
    firewall.slow.store(true, Ordering::Relaxed);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(report.expect("heartbeat").acknowledged);
    assert!(!firewall.slow.load(Ordering::Relaxed), "it was slow");

    // Four of the 60 seconds until the next heartbeat went by in the slow one.
    let now = world.clock.advance(56);
    let report = agent.send_heartbeat(UPTIME + 120, now).await;
    let report = report.expect("heartbeat");
    assert!(report.acknowledged);
    assert!(!report.clock_tamper_detected);
    assert_eq!(count(&world, CLOCK), 0);
}

#[tokio::test]
async fn an_unreadable_grant_is_reported_once_and_stops_no_other() {
    let world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();

    // One that nobody the device trusts signed, one that a newer version signed, and one between them.
    let forged = World::unsigned_grant(&device_id, "grt_a_forged", GrantScope::PauseFiltering);
    let envelope = sign_grant(&forged, &ModeratorKeypair::generate()).expect("sign");
    world.store_grant(forged, envelope);
    let scope = GrantScope::AllowDomain("docs.example".to_owned());
    world.grant(&device_id, "grt_b_good", scope);
    let newer = World::unsigned_grant(&device_id, "grt_c_newer", GrantScope::PauseFiltering);
    let envelope = sign_newer_grant(&newer, &world.moderator);
    world.store_grant(newer, envelope);

    let mut uptime = UPTIME;
    for _ in 0..3 {
        uptime += 60;
        let now = world.clock.advance(60);
        let report = agent.send_heartbeat(uptime, now).await.expect("heartbeat");
        assert_eq!(report.active_grants_count, 1);
    }
    assert_eq!(agent.active_grants()[0].grant_id, "grt_b_good");

    let mut reported: Vec<_> = world.events();
    reported.sort_by_key(|(_, metadata)| metadata["signed_by_moderator"] == true);
    assert_eq!(reported.len(), 2);
    for (kind, metadata) in &reported {
        assert_eq!(kind, "POLICY_ROLLBACK_ATTEMPT");
        assert_eq!(metadata["reason"], "grant_not_applied");
    }
    assert!(reported[0].1["grant_id"].is_null());
    assert_eq!(reported[1].1["grant_id"], "grt_c_newer");

    // The release applies too, even if the newest policy cannot be read either.
    world.release(&device_id);
    world.publish_policy_signed_by(2, &ModeratorKeypair::generate());
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(uptime + 60, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    assert_eq!(world.device(&device_id).deadman_state, "unenrolled");
}

#[tokio::test]
async fn the_ally_of_a_request_sees_whether_the_device_fetched_or_refused_the_grant() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    let mut uptime = UPTIME;
    let mut heartbeat = async |world: &World| {
        uptime += 60;
        let now = world.clock.advance(60);
        let report = agent.send_heartbeat(uptime, now).await.expect("heartbeat");
        (now, report.next_heartbeat_sec)
    };
    assert_eq!(heartbeat(&world).await.1, None);

    let good = World::unsigned_grant(
        &device_id,
        "grt_good",
        GrantScope::AllowDomain("docs.example".to_owned()),
    );
    let forged = World::unsigned_grant(&device_id, "grt_forged", GrantScope::PauseFiltering);
    world.ask(&device_id, "grt_good");
    world.ask(&device_id, "grt_forged");
    assert_eq!(heartbeat(&world).await.1, Some(60));
    for (grant, signer) in [
        (&good, &world.moderator),
        (&forged, &ModeratorKeypair::generate()),
    ] {
        let envelope = sign_grant(grant, signer).expect("sign");
        world.approve_request(&grant.grant_id, grant.clone(), envelope);
    }
    let pickup = |request: &str| {
        let found = world.state.db.find_assigned_request(request, ALLY);
        let granted = found.expect("read").expect("request").granted;
        let granted = granted.expect("granted");
        (granted.fetched_at, granted.refused_at)
    };
    assert_eq!(pickup("grt_good"), (None, None));

    let (fetched, _) = heartbeat(&world).await;
    // The refusal is queued now, and goes out with the next heartbeat.
    assert_eq!(pickup("grt_forged"), (Some(fetched), None));
    let (refused, _) = heartbeat(&world).await;
    assert_eq!(pickup("grt_good"), (Some(fetched), None));
    assert_eq!(pickup("grt_forged"), (Some(fetched), Some(refused)));
}

/// Sign `grant` with a scope that does not exist in this version.
fn sign_newer_grant(grant: &UnlockGrant, moderator: &ModeratorKeypair) -> SignedEnvelope {
    let mut payload = serde_json::to_value(grant).expect("json");
    payload["scope"] = serde_json::json!({ "type": "scope_from_the_future" });
    let payload_jcs = canonicalize_json_str(&payload.to_string()).expect("canonical");
    let mut message = GRANT_DOMAIN_PREFIX.to_vec();
    message.extend_from_slice(&Sha256::digest(payload_jcs.as_bytes()));
    // A device key signs any bytes, and both kinds are Ed25519.
    let signer = DeviceKeypair::from_secret_base64url(&moderator.secret_base64url());
    SignedEnvelope {
        payload_jcs,
        moderator_key_id: moderator.key_id().to_owned(),
        signature_ed25519: signer.expect("key").sign_raw(&message),
    }
}

#[tokio::test]
async fn a_release_that_cannot_be_reported_is_reported_after_a_restart() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    world.release(&device_id);

    world.set_link(Link::LosesEvents).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    assert!(agent.is_released() && agent.has_unsent_events());
    assert_eq!(world.firewall.active_ruleset(), None);
    assert!(world.device(&device_id).unenrolled_at.is_none());
    agent.finish_release(now).await.expect_err("still cut off");
    drop(agent);

    world.set_link(Link::Up).await;
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    assert!(agent.is_released());
    assert_eq!(world.firewall.active_ruleset(), None);
    agent.finish_release(now).await.expect("reported");
    assert_eq!(world.device(&device_id).deadman_state, "unenrolled");
    assert_eq!(
        world.event_kinds(),
        [TamperEventKind::CleanUnenroll.as_str()]
    );

    // The device is gone, so the next start is not a restart.
    drop(agent);
    let result = world.restart(tmp.path(), now).await;
    assert!(matches!(result, Err(DaemonError::InvalidState(_))));
}

#[tokio::test]
async fn a_release_whose_answer_was_lost_is_not_reported_forever() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    world.release(&device_id);

    world.set_link(Link::LosesEventAnswers).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    assert!(agent.has_unsent_events());
    assert_eq!(world.device(&device_id).deadman_state, "unenrolled");

    world.set_link(Link::Up).await;
    agent.finish_release(now).await.expect("already reported");
    assert_eq!(world.event_kinds(), ["CLEAN_UNENROLL"]);
}

/// Release the device while its reports do not arrive, and let the release expire.
async fn released_without_a_report(world: &mut World, dir: &std::path::Path) -> (String, u64) {
    world.publish_policy(1);
    let mut agent = world.enroll(dir).await;
    let device_id = agent.device_id().to_owned();
    world.release(&device_id);
    world.set_link(Link::LosesEvents).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    drop(agent);
    world.set_link(Link::Up).await;
    (device_id, world.clock.advance(30 * 86_400))
}

#[tokio::test]
async fn a_release_that_is_reported_after_it_expired_counts() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (device_id, now) = released_without_a_report(&mut world, tmp.path()).await;
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    agent.finish_release(now).await.expect("reported");
    assert_eq!(world.device(&device_id).deadman_state, "unenrolled");
    let (kind, metadata) = world.events().remove(0);
    assert_eq!(kind, "CLEAN_UNENROLL");
    assert_eq!(metadata["reported_late"], true);
    assert_eq!(
        std::fs::read_dir(tmp.path())
            .expect("dir")
            .filter(|entry| {
                entry
                    .as_ref()
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .starts_with("state")
            })
            .count(),
        0
    );
}

#[tokio::test]
async fn a_release_that_the_server_does_not_count_is_reported_once_and_the_key_is_kept() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (device_id, now) = released_without_a_report(&mut world, tmp.path()).await;
    // As with a server that was updated only after it had handed over the release.
    world
        .state
        .db
        .in_transaction(|tx| tx.record_release_handover(&device_id, None, now))
        .expect("forget");
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    for _ in 0..2 {
        agent.finish_release(now).await.expect("answered");
        agent.stop();
    }
    assert_eq!(world.event_kinds(), ["UNINSTALL_ATTEMPT"]);
    assert_eq!(world.device(&device_id).deadman_state, "tamper_suspected");
    assert!(agent.is_unenrolled());
    assert_eq!(world.firewall.active_ruleset(), None);
    drop(agent);

    let kept = std::fs::read(tmp.path().join("state.json.release-not-counted")).expect("kept");
    let kept: serde_json::Value = serde_json::from_slice(&kept).expect("json");
    assert_eq!(kept["device_id"], device_id);
    assert!(kept["device_key_b64"].is_string());
    // Nothing is left that would be continued or reported, so root can restore the system.
    assert!(!vigil_daemon::state::holds_device(tmp.path()));
    #[cfg(target_os = "linux")]
    vigil_daemon::system_restore::CheckedEnd::read(tmp.path(), tmp.path()).expect("released");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
        .args(["status", "--state-dir"])
        .arg(tmp.path())
        .output()
        .expect("status");
    let status = String::from_utf8_lossy(&status.stdout);
    // Other systems have no report.
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(status.contains("the server did not count the release"));
        assert!(status.contains("Tell your ally"));
    }
    let result = world.restart(tmp.path(), now).await;
    assert!(matches!(result, Err(DaemonError::InvalidState(_))));
    assert_eq!(world.event_kinds(), ["UNINSTALL_ATTEMPT"]);
}

#[tokio::test]
async fn a_daemon_that_was_ended_after_the_server_refused_the_release_does_not_report_it_again() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_, now) = released_without_a_report(&mut world, tmp.path()).await;
    // What it saved once the answer was there.
    let path = tmp.path().join("state.json");
    let saved = std::fs::read(&path).expect("read");
    let mut saved: serde_json::Value = serde_json::from_slice(&saved).expect("json");
    saved["outbox"]["events"] = serde_json::json!([]);
    saved["release_not_counted"] = true.into();
    std::fs::write(&path, saved.to_string()).expect("write");

    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    assert!(agent.is_released());
    agent.finish_release(now).await.expect("nothing to send");
    assert_eq!(world.event_kinds(), [""; 0]);
    assert!(tmp.path().join("state.json.release-not-counted").exists());
}

#[tokio::test]
async fn an_earlier_server_says_nothing_about_a_release_and_the_device_is_forgotten() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_, now) = released_without_a_report(&mut world, tmp.path()).await;
    let app = axum::Router::new().route(
        "/api/v1/events",
        axum::routing::post(|| async {
            axum::Json(serde_json::json!({ "ingested": 1, "server_unix_ts": T0 }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("listener");
    let mut options = world.options(String::new());
    options.server_url = format!("http://{}", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let agent = world.start_with(tmp.path(), options, 0, now).await;
    let mut agent = agent.expect("restart");
    agent.finish_release(now).await.expect("reported");
    server.abort();
    assert!(!tmp.path().join("state.json").exists());
    assert!(!tmp.path().join("state.json.release-not-counted").exists());
}

#[tokio::test]
async fn the_last_acknowledged_heartbeat_and_firewall_check_are_known_only_once_measured() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    assert_eq!(agent.last_heartbeat_ack_at(), None);
    assert_eq!(agent.last_firewall_check(), None);

    // Without a policy there are no rules to check.
    let acked = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 60, acked)
        .await
        .expect("heartbeat");
    assert_eq!(agent.last_heartbeat_ack_at(), Some(acked));
    assert_eq!(agent.last_firewall_check(), None);

    world.publish_policy(1);
    let acked = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 120, acked)
        .await
        .expect("heartbeat");
    let acked = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 180, acked)
        .await
        .expect("heartbeat");
    assert_eq!(agent.last_firewall_check(), Some(true));

    // A heartbeat that was not acknowledged leaves the time as it was.
    world.set_link(Link::Down).await;
    let now = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 240, now)
        .await
        .expect_err("server is down");
    assert_eq!(agent.last_heartbeat_ack_at(), Some(acked));

    agent.stop();
    drop(agent);
    let saved = StateStore::open(tmp.path()).expect("open").load();
    let saved = saved.expect("load").expect("state");
    assert_eq!(saved.last_heartbeat_ack_at, Some(acked));
    let agent = world.restart(tmp.path(), now).await.expect("restart");
    assert_eq!(agent.last_heartbeat_ack_at(), Some(acked));
}
