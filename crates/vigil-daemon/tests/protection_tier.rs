//! The daemon reports the protection tier that follows from what it finds, and says so again when that changes.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::time::Duration;

use common::{T0, UPTIME, World};

const PASSWD: &str = "root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n";

#[tokio::test]
async fn the_tier_follows_the_administrator_rights_on_the_computer() {
    let mut world = World::new().await;
    let etc = tempfile::tempdir().expect("tempdir");
    let state = tempfile::tempdir().expect("tempdir");
    world.etc = etc.path().to_owned();
    fs::write(etc.path().join("passwd"), PASSWD).expect("write");
    fs::write(etc.path().join("group"), "sudo:x:27:\n").expect("write");
    let mut agent = world.enroll(state.path()).await;
    let device_id = agent.device_id().to_owned();
    let tier = || world.device(&device_id).protection_tier;
    let rights = || {
        let health = world.state.db.last_health_flags(&device_id).expect("db");
        health.expect("a heartbeat").device_owner_or_mdm_active
    };
    assert_eq!(tier(), "TIER_2_HARDENED");
    agent.send_heartbeat(UPTIME + 1, T0).await.expect("sent");
    assert_eq!((tier().as_str(), rights()), ("TIER_2_HARDENED", Some(true)));

    fs::write(etc.path().join("group"), "sudo:x:27:sam\n").expect("write");
    agent.send_heartbeat(UPTIME + 2, T0).await.expect("sent");
    assert_eq!(
        (tier().as_str(), rights()),
        ("TIER_1_STANDARD", Some(false))
    );
    let falls = || {
        let kinds = world.event_kinds().into_iter();
        kinds
            .filter(|kind| kind == "PROTECTION_TIER_LOWERED")
            .count()
    };
    assert_eq!(falls(), 1);

    fs::remove_file(etc.path().join("group")).expect("remove");
    agent.send_heartbeat(UPTIME + 3, T0).await.expect("sent");
    assert_eq!((tier().as_str(), rights()), ("TIER_1_STANDARD", None));
    assert_eq!(falls(), 1);
}

#[tokio::test]
async fn a_computer_that_says_nothing_is_not_hardened_at_enrollment() {
    let world = World::new().await;
    let state = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(state.path()).await;
    let device = world.device(agent.device_id());
    assert_eq!(device.protection_tier, "TIER_1_STANDARD");
}

#[tokio::test]
async fn an_answer_of_the_helper_counts_only_while_it_is_fresh() {
    let mut world = World::new().await;
    let etc = tempfile::tempdir().expect("tempdir");
    let state = tempfile::tempdir().expect("tempdir");
    world.etc = etc.path().to_owned();
    fs::write(etc.path().join("passwd"), PASSWD).expect("write");
    fs::write(etc.path().join("group"), "sudo:x:27:\n").expect("write");
    // The daemon cannot tell what this gives to whom.
    fs::write(etc.path().join("sudoers"), "%family ALL=(ALL) ALL\n").expect("write");
    let mut agent = world.enroll(state.path()).await;
    let device_id = agent.device_id().to_owned();
    let hour = Duration::from_hours(1);
    for (step, answer, valid_for, tier) in [
        (1, None, hour, "TIER_1_STANDARD"),
        (2, Some(true), hour, "TIER_2_HARDENED"),
        (3, Some(true), Duration::ZERO, "TIER_1_STANDARD"),
        (4, Some(true), hour, "TIER_2_HARDENED"),
        // It could not be asked. The answer from before does not stay.
        (5, None, hour, "TIER_1_STANDARD"),
        (6, Some(false), hour, "TIER_1_STANDARD"),
    ] {
        agent.note_rights_check(answer, valid_for);
        agent.send_heartbeat(UPTIME + step, T0).await.expect("sent");
        assert_eq!(world.device(&device_id).protection_tier, tier, "{step}");
    }

    // What the daemon finds itself wins.
    fs::write(etc.path().join("group"), "sudo:x:27:sam\n").expect("write");
    agent.note_rights_check(Some(true), hour);
    agent.send_heartbeat(UPTIME + 7, T0).await.expect("sent");
    assert_eq!(world.device(&device_id).protection_tier, "TIER_1_STANDARD");
}
