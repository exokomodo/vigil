//! A server on disk and an enrolled daemon survive restarts of both and a restore from backup: the keys,
//! the encrypted records, the enrolled device, what it reports and what it blocks all carry on.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::{Path, PathBuf};

use common::{Link, T0, UPTIME, World};
use vigil_core::{TYPE_A, build_query};
use vigil_daemon::DaemonAgent;
use vigil_server::clock::ServerClock as _;
use vigil_server::db::AlertChannelRecord;
use vigil_server::keys::{KeyError, KeySource, open_database};

/// The policy of this test denies categories and names no list.
const CATEGORY: &str = "CATEGORY_NOT_BLOCKED";
const DOH: &str = "BYPASS_DOH_ATTEMPT";
const RESTARTED: &str = "DAEMON_KILLED_RESTARTED";
const ALLY: &str = "mod_ally";
const USER: &str = "usr_sam";

/// Whether the daemon answers a lookup of `name` without an error, so does not block it.
async fn opens(agent: &DaemonAgent, name: &str) -> bool {
    let query = build_query(7, name, TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, T0).await;
    answer.expect("answer")[3] % 16 == 0
}

fn files(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("vigil.db"), dir.join("vigil.db.keys"))
}

fn add_alert_channel(world: &World) {
    world
        .state
        .db
        .create_alert_channel(&AlertChannelRecord {
            id: "chn_ally".to_owned(),
            moderator_id: ALLY.to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(r#"{"topic":"ally"}"#.to_owned()),
            min_severity: "WARN".to_owned(),
            enabled: true,
        })
        .expect("channel");
}

fn alert_channel_settings(world: &World) -> Vec<Option<String>> {
    let channels = world.state.db.list_alert_channels(ALLY).expect("channels");
    channels.into_iter().map(|c| c.config_json).collect()
}

/// Copy a database that a server has open with `SQLite`'s online backup, which includes what is
/// still only in its write-ahead log.
fn back_up(db: &Path, to: &Path) {
    let live = rusqlite::Connection::open(db).expect("open live database");
    let mut copy = rusqlite::Connection::open(to).expect("open backup");
    let backup = rusqlite::backup::Backup::new(&live, &mut copy).expect("backup");
    backup
        .run_to_completion(64, std::time::Duration::ZERO, None)
        .expect("back up");
}

#[tokio::test]
async fn restarting_the_server_and_the_daemon_loses_nothing() {
    let server_dir = tempfile::tempdir().expect("tempdir");
    let (db_path, keys_path) = files(server_dir.path());
    let mut world = World::on_disk(&db_path, &keys_path).await;
    world.publish_policy(1);
    add_alert_channel(&world);
    let server_pk = world.state.server_keypair.public_key().to_base64url();
    let state_dir = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(state_dir.path()).await;
    let device_id = agent.device_id().to_owned();
    let offline_secret = world
        .state
        .db
        .decrypt_device_offline_secret(&world.device(&device_id))
        .expect("offline secret");
    for minute in 1..=2 {
        let now = world.clock.advance(60);
        let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
        assert_eq!(report.expect("heartbeat").seq, minute);
    }

    // The server stops while the daemon has events to send, and the daemon is killed too.
    world.set_link(Link::Down).await;
    look_up_a_resolver(&agent).await;
    let now = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 180, now)
        .await
        .expect_err("server is down");
    look_up_a_resolver(&agent).await;
    agent.checkpoint();
    drop(agent);
    world.restart_server(3_000).await;
    world.set_link(Link::Up).await;

    // The new server has the same keys and can read what it encrypted.
    assert_eq!(
        world.state.server_keypair.public_key().to_base64url(),
        server_pk
    );
    assert_eq!(
        alert_channel_settings(&world),
        [Some(r#"{"topic":"ally"}"#.to_owned())]
    );
    let after = world
        .state
        .db
        .decrypt_device_offline_secret(&world.device(&device_id));
    assert_eq!(after.expect("offline secret"), offline_secret);

    // The daemon enforces its policy again before it reaches the server, then reports everything once.
    let now = world.clock.now_unix_ts();
    let mut agent = world.restart(state_dir.path(), now).await.expect("restart");
    assert_eq!(agent.device_id(), device_id);
    assert!(!opens(&agent, "dns.google").await, "a resolver is blocked");
    assert!(opens(&agent, "example.com").await);
    let report = agent.send_heartbeat(0, now).await.expect("heartbeat");
    assert_eq!(report.seq, 3);
    assert_eq!(world.event_kinds(), [DOH, CATEGORY, DOH, RESTARTED, DOH]);
    assert_eq!(world.events()[3].1["stopped_cleanly"], false);
    assert_eq!(world.device(&device_id).last_heartbeat_seq, 3);

    // The silence is in the gap ledger, with the time the server was down.
    let gaps = world
        .state
        .db
        .list_gaps_for_user(USER, None, 10, now)
        .expect("gaps")
        .gaps;
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].server_down_sec, 3_000);

    // A second restart of the server alone, while the daemon runs.
    world.restart_server(60).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(120, now).await.expect("heartbeat");
    assert_eq!(report.seq, 4);
    assert!(!report.more_to_report);
    assert_eq!(world.event_kinds(), [DOH, CATEGORY, DOH, RESTARTED, DOH]);
}

/// Look up a DNS-over-HTTPS resolver, which is blocked and reported.
async fn look_up_a_resolver(agent: &DaemonAgent) {
    assert!(!opens(agent, "dns.google").await);
}

#[tokio::test]
async fn a_restored_backup_takes_back_the_enrolled_device() {
    let server_dir = tempfile::tempdir().expect("tempdir");
    let (db_path, keys_path) = files(server_dir.path());
    let mut world = World::on_disk(&db_path, &keys_path).await;
    world.publish_policy(1);
    let state_dir = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(state_dir.path()).await;
    let device_id = agent.device_id().to_owned();
    let now = world.clock.advance(60);
    agent
        .send_heartbeat(UPTIME + 60, now)
        .await
        .expect("heartbeat");

    // Back up while the server runs, then lose the server's directory.
    let backup_dir = tempfile::tempdir().expect("tempdir");
    let backup = files(backup_dir.path());
    let wal = std::fs::metadata(server_dir.path().join("vigil.db-wal")).expect("wal");
    assert!(
        wal.len() > 0,
        "the latest changes are only in the write-ahead log"
    );
    back_up(&db_path, &backup.0);
    std::fs::copy(&keys_path, &backup.1).expect("copy keys");
    world.set_link(Link::Down).await;
    let server_pk = world.state.server_keypair.public_key().to_base64url();
    drop(server_dir);

    // Without its own key file, the restored database is refused.
    let restore_dir = tempfile::tempdir().expect("tempdir");
    let restored = files(restore_dir.path());
    std::fs::copy(&backup.0, &restored.0).expect("restore database");
    let refused = open_database(&restored.0, &KeySource::File(restored.1.clone()), now);
    assert!(matches!(refused, Err(KeyError::Missing { .. })));
    assert!(!restored.1.exists(), "no keys are made for a used database");
    let other_dir = tempfile::tempdir().expect("tempdir");
    let other = files(other_dir.path());
    drop(open_database(&other.0, &KeySource::File(other.1.clone()), now).expect("other"));
    let refused = open_database(&restored.0, &KeySource::File(other.1), now);
    assert!(refused.is_err(), "keys of another database are refused");

    // With it, the device carries on where it was, without enrolling again.
    std::fs::copy(&backup.1, &restored.1).expect("restore keys");
    world.clock.advance(600);
    world.start_server_on(&restored).await;
    world.set_link(Link::Up).await;
    assert_eq!(
        world.state.server_keypair.public_key().to_base64url(),
        server_pk
    );
    let now = world.clock.now_unix_ts();
    let report = agent
        .send_heartbeat(UPTIME + 660, now)
        .await
        .expect("heartbeat");
    assert_eq!(report.seq, 2);
    assert_eq!(agent.device_id(), device_id);
    assert_eq!(world.device(&device_id).last_heartbeat_seq, 2);
    assert!(world.event_kinds().is_empty(), "{:?}", world.event_kinds());
}
