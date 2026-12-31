//! `vigil-daemon load-rules` puts the rules of the saved policy in force without the server and without the daemon, and only
//! those of a device that is still enrolled.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use common::{Link, T0, UPTIME, World};
use serde_json::Value;
use vigil_core::ModeratorKeypair;
use vigil_daemon::saved_rules::{SavedRules, load_saved_rules};
use vigil_daemon::{
    DaemonError, FirewallError, InMemoryFirewallBackend, NftablesConfig, StateError, StateStore,
};

/// What the command does after a restart of the computer, whose kernel has no rules yet.
fn load(
    dir: &Path,
) -> (
    Result<SavedRules, DaemonError>,
    Arc<InMemoryFirewallBackend>,
) {
    let kernel = Arc::new(InMemoryFirewallBackend::new());
    let loaded = load_saved_rules(dir, &NftablesConfig::default(), kernel.clone());
    (loaded, kernel)
}

fn change_state(dir: &Path, change: impl FnOnce(&mut Value)) {
    let file = dir.join("state.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&file).expect("read")).expect("json");
    change(&mut state);
    fs::write(&file, state.to_string()).expect("write");
}

#[tokio::test]
async fn the_saved_rules_are_those_of_the_daemon_and_need_no_server() {
    let mut world = World::new().await;
    world.publish_policy(3);
    let dir = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(dir.path()).await;
    let by_daemon = world.firewall.active_ruleset();
    assert!(by_daemon.is_some());
    drop(agent);
    world.set_link(Link::Down).await;

    let before = fs::read(dir.path().join("state.json")).expect("state");
    let (loaded, kernel) = load(dir.path());
    assert_eq!(
        loaded.expect("rules"),
        SavedRules::Loaded { policy_version: 3 }
    );
    assert_eq!(kernel.active_ruleset(), by_daemon);
    let after = fs::read(dir.path().join("state.json")).expect("state");
    assert!(before == after, "the state was changed");
}

/// systemd starts the daemon after the command, but nobody may depend on that.
#[tokio::test]
async fn a_daemon_that_runs_does_not_stop_it() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    let _agent = world.enroll(dir.path()).await;
    let (loaded, kernel) = load(dir.path());
    assert!(matches!(loaded, Ok(SavedRules::Loaded { .. })));
    assert!(kernel.active_ruleset().is_some());
}

#[tokio::test]
async fn without_a_device_there_are_no_rules() {
    let dir = tempfile::tempdir().expect("tempdir");
    for dir in [dir.path(), &dir.path().join("missing")] {
        let (loaded, kernel) = load(dir);
        assert_eq!(loaded.expect("nothing to do"), SavedRules::NoDevice);
        assert_eq!(kernel.apply_count(), 0);
        // It must not look afterwards as if there had been one.
        assert!(!dir.join("state.json").exists());
    }
}

#[tokio::test]
async fn a_device_without_a_policy_has_no_rules() {
    let world = World::new().await;
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    let (loaded, kernel) = load(dir.path());
    assert_eq!(loaded.expect("nothing to do"), SavedRules::NoPolicy);
    assert_eq!(kernel.apply_count(), 0);
}

#[tokio::test]
async fn after_a_release_there_are_no_rules_also_while_its_report_waits() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(dir.path()).await;
    world.release(agent.device_id());
    world.set_link(Link::Up).await;
    let now = world.clock.advance(60);
    let _ = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(agent.is_released());
    drop(agent);
    if let Some(state) = StateStore::open(dir.path())
        .expect("store")
        .load()
        .expect("state")
    {
        assert!(state.released);
    }
    let (loaded, kernel) = load(dir.path());
    assert!(matches!(
        loaded.expect("nothing to do"),
        SavedRules::Ended | SavedRules::NoDevice
    ));
    assert_eq!(kernel.apply_count(), 0);

    // With a report that the server has not taken, the state stays.
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    change_state(dir.path(), |state| state["released"] = true.into());
    let (loaded, kernel) = load(dir.path());
    assert_eq!(loaded.expect("nothing to do"), SavedRules::Ended);
    assert_eq!(kernel.apply_count(), 0);
}

#[tokio::test]
async fn a_state_that_cannot_be_used_is_an_error_and_loads_nothing() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    let whole = fs::read(dir.path().join("state.json")).expect("state");

    for broken in [&whole[..whole.len() / 2], b"", b"{}"] {
        fs::write(dir.path().join("state.json"), broken).expect("write");
        let (loaded, kernel) = load(dir.path());
        assert!(matches!(
            loaded,
            Err(DaemonError::State(StateError::Unreadable { .. }))
        ));
        assert_eq!(kernel.apply_count(), 0);
    }

    // A directory in place of the file cannot be read by anybody.
    fs::remove_file(dir.path().join("state.json")).expect("remove");
    fs::create_dir(dir.path().join("state.json")).expect("directory");
    let (loaded, kernel) = load(dir.path());
    assert!(matches!(
        loaded,
        Err(DaemonError::State(StateError::Io { .. }))
    ));
    assert_eq!(kernel.apply_count(), 0);
}

#[tokio::test]
async fn a_policy_that_the_pinned_key_did_not_sign_is_refused() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    let other = ModeratorKeypair::generate().public_key().to_base64url();
    change_state(dir.path(), |state| state["moderator_pk_b64"] = other.into());
    let (loaded, kernel) = load(dir.path());
    assert!(matches!(loaded, Err(DaemonError::Crypto(_))));
    assert_eq!(kernel.apply_count(), 0);
}

#[tokio::test]
async fn a_policy_whose_validity_ended_stays_in_force() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    // The daemon keeps it too, however long the computer was off.
    let years_later = T0 + 10 * 365 * 86_400;
    let agent = world.restart(dir.path(), years_later).await;
    drop(agent.expect("restart"));
    let (loaded, kernel) = load(dir.path());
    assert!(matches!(loaded, Ok(SavedRules::Loaded { .. })));
    assert_eq!(kernel.active_ruleset(), world.firewall.active_ruleset());
}

#[tokio::test]
async fn rules_that_the_kernel_refuses_are_an_error() {
    let world = World::new().await;
    world.publish_policy(1);
    let dir = tempfile::tempdir().expect("tempdir");
    drop(world.enroll(dir.path()).await);
    let config = NftablesConfig {
        daemon_user: "no account".to_owned(),
        ..NftablesConfig::default()
    };
    let loaded = load_saved_rules(dir.path(), &config, world.firewall.clone());
    assert!(matches!(
        loaded,
        Err(DaemonError::Firewall(FirewallError::InvalidConfig(_)))
    ));
}
