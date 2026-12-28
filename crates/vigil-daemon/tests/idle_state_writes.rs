//! The daemon writes its state for what happened, and rarely while nothing does. A sudden end then loses no more time
//! that was used, and time that nobody could measure is never lost.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::path::Path;

use common::{T0, UPTIME, USER, World};
use vigil_core::AppId;
use vigil_daemon::DaemonAgent;
use vigil_daemon::usage::ForegroundSample;

const LOOK: u64 = 15;
const HOUR: u64 = 3_600;
/// The most writes in an hour in which nothing happens.
const FEW: usize = 13;

fn sample(app: &str, idle: bool) -> ForegroundSample {
    ForegroundSample {
        package: None,
        window_class: None,
        app: Some(AppId::try_from(app.to_owned()).expect("app")),
        idle,
        utc_offset_min: 0,
    }
}

/// Look every 15 seconds from `from` to `to`. Returns how often the state was written, and how many bytes in all.
fn look(
    agent: &mut DaemonAgent,
    dir: &Path,
    found: Option<&ForegroundSample>,
    from: u64,
    to: u64,
) -> (usize, u64) {
    let (state, kept) = (dir.join("state.json"), dir.join("kept"));
    let (mut writes, mut bytes) = (0, 0);
    for at in (from + LOOK..=to).step_by(15) {
        // The daemon only ever replaces the file, so one that is back was written.
        fs::rename(&state, &kept).expect("take the state away");
        agent.record_usage_beside(found, None, Some(0), UPTIME + at, T0 + at);
        agent.checkpoint();
        if state.exists() {
            writes += 1;
            bytes += fs::metadata(&state).expect("state").len();
        } else {
            fs::rename(&kept, &state).expect("put the state back");
        }
    }
    (writes, bytes)
}

async fn beat(world: &World, agent: &mut DaemonAgent, uptime: u64, passed: u64) {
    world.clock.set(T0 + passed);
    let sent = agent.send_heartbeat(uptime, T0 + passed).await;
    sent.expect("heartbeat");
}

/// Seconds that the ally sees as unknown, over all days that a test covers.
fn unread(world: &World, now: u64) -> u64 {
    let week = world.state.db.weekly_time_use(USER, None, now);
    let week = week.expect("week").expect("user");
    week.days.iter().filter_map(|day| day.unread_seconds).sum()
}

/// Start the daemon at `now`, look once after 15 seconds, and report.
async fn start_again(world: &World, dir: &Path, now: u64, up: u64) -> DaemonAgent {
    let mut agent = world.restart(dir, T0 + now).await.expect("restart");
    beat(world, &mut agent, 0, now).await;
    agent.note_unread_before_start(Some(up), Some(0), T0 + now);
    agent.note_start(Some(up), 0, T0 + now);
    let idle = sample("editor", true);
    agent.record_usage(Some(&idle), LOOK, T0 + now + LOOK);
    agent.checkpoint();
    beat(world, &mut agent, 20, now + 20).await;
    agent
}

#[tokio::test]
async fn an_hour_in_which_nobody_uses_the_computer_causes_few_writes() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let idle = sample("editor", true);
    let (writes, bytes) = look(&mut agent, tmp.path(), Some(&idle), 0, HOUR);
    println!("idle: {writes} writes, {bytes} bytes");
    assert!(writes <= FEW, "{writes} writes");
}

#[tokio::test]
async fn an_hour_that_cannot_be_read_causes_few_writes() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let (writes, bytes) = look(&mut agent, tmp.path(), None, 0, HOUR);
    println!("unread: {writes} writes, {bytes} bytes");
    assert!(writes <= FEW, "{writes} writes");
}

#[tokio::test]
async fn time_that_is_used_is_saved_at_every_look() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let editor = sample("editor", false);
    let (writes, bytes) = look(&mut agent, tmp.path(), Some(&editor), 0, HOUR);
    println!("used: {writes} writes, {bytes} bytes");
    assert_eq!(writes, 240);
    // So is the first look at which the use has ended, and the first at which it goes on.
    let idle = sample("editor", true);
    let look = |agent: &mut DaemonAgent, found, from, to| {
        self::look(agent, tmp.path(), Some(found), from, to).0
    };
    assert_eq!(look(&mut agent, &idle, HOUR, HOUR + 15), 1);
    assert_eq!(look(&mut agent, &idle, HOUR + 15, HOUR + 60), 0);
    assert_eq!(look(&mut agent, &editor, HOUR + 60, HOUR + 75), 1);
}

#[tokio::test]
async fn time_that_could_not_be_read_outlives_a_sudden_end() {
    // The computer stayed on, or was off for eight hours.
    for (off, up) in [(20, 100_000), (8 * HOUR, 10)] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut agent = world.enroll(tmp.path()).await;
        beat(&world, &mut agent, UPTIME, 0).await;
        // The last looks were not written.
        let ended = 2 * HOUR + 285;
        look(&mut agent, tmp.path(), None, 0, ended);
        let now = ended + off;
        drop(agent);
        let _agent = start_again(&world, tmp.path(), now, up).await;
        let unread = unread(&world, T0 + now + 20);
        assert!(unread >= ended, "{unread} of {ended}");
        // What is added is bounded, although the computer was off for longer.
        assert!(unread <= ended + 360, "{unread} of {ended}");
    }
}

#[tokio::test]
async fn a_second_sudden_end_does_not_lose_the_unread_time() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, UPTIME, 0).await;
    look(&mut agent, tmp.path(), None, 0, 285);
    drop(agent);
    // This one ends before its first look, once suddenly and once because it was asked to.
    drop(world.restart(tmp.path(), T0 + 290).await.expect("restart"));
    let mut agent = world.restart(tmp.path(), T0 + 295).await.expect("restart");
    agent.stop();
    drop(agent);
    let _agent = start_again(&world, tmp.path(), 300, 100_000).await;
    assert_eq!(unread(&world, T0 + 320), 300);
}

#[tokio::test]
async fn a_stop_that_was_asked_for_leaves_nothing_to_guess() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, UPTIME, 0).await;
    look(&mut agent, tmp.path(), None, 0, 285);
    agent.stop();
    drop(agent);
    let _agent = start_again(&world, tmp.path(), 8 * HOUR, 10).await;
    assert_eq!(unread(&world, T0 + 8 * HOUR + 20), 285);
}

#[tokio::test]
async fn a_clock_that_was_set_back_does_not_hide_unread_time() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    beat(&world, &mut agent, UPTIME + HOUR, HOUR).await;
    // Only the first look is written, and the clock says later that this has not come yet.
    look(&mut agent, tmp.path(), None, HOUR + 600, HOUR + 885);
    drop(agent);
    let _agent = start_again(&world, tmp.path(), HOUR + 60, 600).await;
    let unread = unread(&world, T0 + HOUR + 80);
    assert!(unread >= 885, "{unread}");
}

#[tokio::test]
async fn a_write_that_failed_is_tried_again_at_the_next_look() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    look(&mut agent, tmp.path(), Some(&sample("editor", true)), 0, 60);
    // Nothing can replace a directory that holds something.
    let (state, kept) = (tmp.path().join("state.json"), tmp.path().join("kept"));
    fs::rename(&state, &kept).expect("take the state away");
    fs::create_dir_all(state.join("in the way")).expect("directory");
    agent.record_usage(Some(&sample("editor", false)), UPTIME + 75, T0 + 75);
    agent.checkpoint();
    fs::remove_dir_all(&state).expect("remove the directory");
    agent.record_usage(Some(&sample("editor", true)), UPTIME + 90, T0 + 90);
    agent.checkpoint();
    assert!(state.exists());
}
