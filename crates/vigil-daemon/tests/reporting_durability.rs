//! What the daemon reports survives a lost connection, a lost answer and a restart, and none of these
//! looks like tampering.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::cell::Cell;

use common::{ALLY, Link, T0, UPTIME, World};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GRANT_DOMAIN_PREFIX, GrantScope, ModeratorKeypair, OfflineAction, OfflineError,
    OfflineSecret, SignedEnvelope, TYPE_A, TamperEventKind, UnlockGrant, build_query,
    canonicalize_json_str, compute_response_code, sign_grant,
};
use vigil_daemon::{DaemonAgent, DaemonError, StateError, StateStore};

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
    let again = agent.redeem_offline_code(&challenge, &code, T0);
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
