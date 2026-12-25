//! The daemon keeps a signed journal while the server cannot be reached, keeps it across a crash, and
//! sends it in order when the server can be reached again. The server then shows the silence as time
//! offline with the journal intact, and records no tampering.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::time::Duration;

use common::{Link, UPTIME, World};
use vigil_core::JournalEntry;
use vigil_daemon::journal::JOURNAL_FILE;
use vigil_server::clock::ServerClock as _;
use vigil_server::deadman::update_gap_ledger;
use vigil_server::gaps::GapCause;

const USER: &str = "usr_sam";
const BROKEN: &str = "JOURNAL_CHAIN_BROKEN";
const MINUTE: u64 = 60;

/// The entries in the journal in `dir` that the server has not acknowledged.
fn unacknowledged(dir: &Path) -> Vec<JournalEntry> {
    let text = std::fs::read_to_string(dir.join(JOURNAL_FILE)).expect("journal");
    let lines = text.lines().skip(1);
    lines
        .map(|line| serde_json::from_str(line).expect("entry"))
        .collect()
}

fn kinds(entries: &[JournalEntry]) -> Vec<&'static str> {
    entries.iter().map(|e| e.body.record.kind()).collect()
}

/// The server's last stored journal entry for the device: its number and hash.
fn server_head(world: &World, device_id: &str) -> Option<(u64, String)> {
    world
        .state
        .db
        .in_transaction(|tx| tx.journal_head(device_id))
        .expect("head")
}

/// Let `secs` pass on the server, sweeping the gap ledger each minute.
fn run_for(world: &World, secs: u64) -> u64 {
    for _ in 0..secs / MINUTE {
        world.clock.advance(MINUTE);
        update_gap_ledger(&world.state, Duration::from_mins(1)).expect("ledger");
    }
    world.clock.now_unix_ts()
}

#[tokio::test]
async fn a_journal_kept_through_an_outage_and_a_crash_is_sent_in_order_and_explains_the_gap() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();

    // Online, each heartbeat's journal entries are acknowledged at once.
    let now = run_for(&world, MINUTE);
    agent
        .send_heartbeat(UPTIME + MINUTE, now)
        .await
        .expect("heartbeat");
    assert_eq!(unacknowledged(tmp.path()), Vec::<JournalEntry>::new());
    let (online_seq, _) = server_head(&world, &device_id).expect("stored");

    // Offline for two hours, with tampering, and a crash in the middle.
    world.set_link(Link::Down).await;
    world.firewall.simulate_tamper_flush();
    let mut uptime = UPTIME + MINUTE;
    for _ in 0..60 {
        let now = run_for(&world, MINUTE);
        uptime += MINUTE;
        agent
            .send_heartbeat(uptime, now)
            .await
            .expect_err("offline");
    }
    let before_crash = unacknowledged(tmp.path());
    assert_eq!(before_crash.len(), 61, "{:?}", kinds(&before_crash));
    assert_eq!(kinds(&before_crash)[0], "tamper_event");
    drop(agent);

    let now = run_for(&world, MINUTE);
    let mut agent = world.restart(tmp.path(), now).await.expect("restart");
    for minute in 1..=60 {
        let now = run_for(&world, MINUTE);
        agent
            .send_heartbeat(minute * MINUTE, now)
            .await
            .expect_err("offline");
    }
    let kept = unacknowledged(tmp.path());
    assert_eq!(&kept[..before_crash.len()], before_crash.as_slice());
    let seqs: Vec<u64> = kept.iter().map(|e| e.body.seq).collect();
    let expected: Vec<u64> = (online_seq + 1..=online_seq + kept.len() as u64).collect();
    assert_eq!(seqs, expected);
    assert_eq!(
        kinds(&kept)
            .iter()
            .filter(|k| **k == "tamper_event")
            .count(),
        2
    );

    // Back online: the backlog goes up in order, is acknowledged, and leaves the disk.
    world.set_link(Link::Up).await;
    let now = run_for(&world, MINUTE);
    agent
        .send_heartbeat(61 * MINUTE, now)
        .await
        .expect("heartbeat");
    let (head_seq, head_hash) = server_head(&world, &device_id).expect("stored");
    assert!(head_seq > kept.last().expect("entries").body.seq);
    assert_eq!(unacknowledged(tmp.path()), Vec::<JournalEntry>::new());
    let stored_hash = |seq| {
        world
            .state
            .db
            .in_transaction(|tx| tx.journal_entry_hash(&device_id, seq))
            .expect("hash")
    };
    for entry in &kept {
        assert_eq!(stored_hash(entry.body.seq), Some(entry.entry_hash.clone()));
    }
    assert_eq!(stored_hash(head_seq), Some(head_hash));

    assert!(!world.event_kinds().iter().any(|kind| kind == BROKEN));
    let gaps = world
        .state
        .db
        .list_gaps_for_user(USER, None, 100, now)
        .expect("gaps")
        .gaps;
    assert!(!gaps.is_empty(), "the outage should have opened a gap");
    assert!(
        gaps.iter()
            .all(|g| g.cause == GapCause::OfflineJournalIntact),
        "{gaps:?}"
    );
}

#[tokio::test]
async fn a_lost_answer_to_an_upload_sends_the_same_entries_again_without_tampering() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();

    world.set_link(Link::Down).await;
    for minute in 1..=3 {
        let now = run_for(&world, MINUTE);
        agent
            .send_heartbeat(UPTIME + minute * MINUTE, now)
            .await
            .expect_err("offline");
    }
    world.set_link(Link::Up).await;
    let now = run_for(&world, MINUTE);
    agent
        .send_heartbeat(UPTIME + 4 * MINUTE, now)
        .await
        .expect("heartbeat");
    let stored = server_head(&world, &device_id).expect("stored");

    // The server already holds every entry; sending them again stores nothing new and breaks nothing.
    world.set_link(Link::LosesAnswers).await;
    let now = run_for(&world, MINUTE);
    agent
        .send_heartbeat(UPTIME + 5 * MINUTE, now)
        .await
        .expect_err("answer lost");
    world.set_link(Link::Up).await;
    let now = run_for(&world, MINUTE);
    agent
        .send_heartbeat(UPTIME + 6 * MINUTE, now)
        .await
        .expect("heartbeat");
    let (head_seq, _) = server_head(&world, &device_id).expect("stored");
    assert!(head_seq > stored.0);
    assert_eq!(unacknowledged(tmp.path()), Vec::<JournalEntry>::new());
    assert!(!world.event_kinds().iter().any(|kind| kind == BROKEN));
}
