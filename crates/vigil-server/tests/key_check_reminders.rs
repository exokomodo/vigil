//! A moderator whose key check-up is due is reminded a few times, and nobody else is told.

#[path = "support/channel_destination.rs"]
mod channel_destination;

use std::sync::Arc;
use std::time::Duration;

use channel_destination::Destination;
use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, KEY_CHECK_INTERVAL_SECS, OfflineSecret, ServerKeypair};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, LONGEST_RETRY_WAIT_SECS, NewDevice};
use vigil_server::deadman::{spawn_deadman_scheduler, sweep_deadman_switch};
use vigil_server::destination::DestinationPolicy;
use vigil_server::key_checks::REMIND_EVERY_SECS;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
/// When the first check-up is due.
const DUE: u64 = T0 + KEY_CHECK_INTERVAL_SECS;

const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";

/// Responsible for Sam and Alex.
const ALLY: &str = "mod_ally";
/// Also responsible for Sam.
const COSIGNER: &str = "mod_cosigner";
const VIEWER: &str = "mod_viewer";
/// Supports nobody.
const STRANGER: &str = "mod_stranger";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn key_of(moderator: &str) -> String {
    format!("key_of_{moderator}")
}

/// The files that outlive a server, and where its messages go. Each moderator has a channel with their own ID.
struct World {
    dir: TempDir,
    key: [u8; 32],
    to: Destination,
    url: String,
}

struct Server {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
}

impl World {
    async fn new() -> Self {
        let to = Destination::default();
        let url = to.start().await;
        let world = Self {
            dir: TempDir::new().expect("dir"),
            key: generate_master_key(),
            to,
            url,
        };
        let db = world.database();
        for user in [SAM, ALEX] {
            db.create_user(user, user, None, T0).expect("user");
        }
        for id in [ALLY, COSIGNER, VIEWER, STRANGER] {
            Self::add_moderator(&db, id, &key_of(id), T0);
            world.add_channel(&db, id, id, "WARN");
        }
        for (id, user, role) in [
            (ALLY, SAM, "primary"),
            (ALLY, ALEX, "backup"),
            (COSIGNER, SAM, "quorum_cosigner"),
            (VIEWER, SAM, "viewer"),
        ] {
            db.assign_moderator(id, user, role, T0).expect("assign");
        }
        world
    }

    fn database(&self) -> Database {
        Database::open(&self.dir.path().join("vigil.db"), self.key).expect("db")
    }

    fn add_moderator(db: &Database, id: &str, key_id: &str, at: u64) {
        db.create_moderator(id, id, id, &random(), &random(), key_id, at)
            .expect("moderator");
    }

    fn add_channel(&self, db: &Database, id: &str, moderator: &str, min_severity: &str) {
        db.create_alert_channel(&AlertChannelRecord {
            id: id.to_owned(),
            moderator_id: moderator.to_owned(),
            kind: "ntfy".to_owned(),
            config_json: Some(json!({ "base_url": self.url, "topic": id }).to_string()),
            min_severity: min_severity.to_owned(),
            enabled: true,
        })
        .expect("channel");
    }

    /// A server on the same database, as after a restart.
    fn start(&self, now: u64) -> Server {
        let clock = Arc::new(ManualServerClock::new(now));
        let allowed = vec![self.url.parse().expect("destination")];
        let state = AppState::with_components(
            self.database(),
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
        );
        Server {
            state: Arc::new(state),
            clock,
        }
    }

    /// Check that exactly these channels got one reminder each.
    fn assert_reminded(&self, channels: &[&str]) {
        let texts = self.to.texts();
        let told: Vec<_> = texts.iter().map(|(channel, _)| channel.as_str()).collect();
        assert_eq!(told, channels, "{texts:?}");
        for (_, text) in &texts {
            assert!(text.contains("Kind: KEY_CHECK_DUE"), "{text}");
        }
    }
}

impl Server {
    fn queue(&self) -> usize {
        let now = self.state.clock.now_unix_ts();
        self.state.db.queue_key_check_reminders(now).expect("queue")
    }

    async fn send(&self) {
        send_again(&self.state).expect("send");
        self.state.dispatcher.idle().await;
    }

    /// Store and send what is due, as the scheduler does.
    async fn sweep(&self) {
        self.queue();
        self.send().await;
    }

    async fn sweep_at(&self, at: u64) {
        self.clock.advance(at - self.state.clock.now_unix_ts());
        self.sweep().await;
    }

    fn prove(&self, moderator: &str, at: u64) {
        self.state
            .db
            .in_transaction(|tx| tx.record_key_proof(&key_of(moderator), at))
            .expect("proof");
    }

    /// The colleague did their check-up just now, so that a test is about the ally alone.
    fn only_the_ally_is_due(&self) {
        self.prove(COSIGNER, self.state.clock.now_unix_ts());
    }
}

#[tokio::test]
async fn the_holders_who_may_act_are_reminded_three_times_and_then_left_alone() {
    let world = World::new().await;
    let server = world.start(T0);
    server.sweep().await;
    server.sweep_at(DUE - 1).await;
    world.assert_reminded(&[]);

    // The ally supports two people and gets one message. The viewer and the stranger get none.
    for number in 0..3 {
        server.sweep_at(DUE + number * REMIND_EVERY_SECS).await;
        world.assert_reminded(&[ALLY, COSIGNER]);
        server
            .sweep_at(DUE + (number + 1) * REMIND_EVERY_SECS - 1)
            .await;
        world.assert_reminded(&[]);
    }
    for month in 3..15 {
        server.sweep_at(DUE + month * REMIND_EVERY_SECS).await;
    }
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn a_proof_ends_the_reminders_until_the_next_check_up_is_due() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.only_the_ally_is_due();
    server.sweep().await;
    world.assert_reminded(&[ALLY]);
    let proven = DUE + DAY;
    server.prove(ALLY, proven);
    server.prove(COSIGNER, proven + 80 * DAY);
    server.sweep_at(proven + KEY_CHECK_INTERVAL_SECS - 1).await;
    world.assert_reminded(&[]);
    // The count starts again.
    for number in 0..3 {
        let at = proven + KEY_CHECK_INTERVAL_SECS + number * REMIND_EVERY_SECS;
        server.prove(COSIGNER, at);
        server.sweep_at(at).await;
        world.assert_reminded(&[ALLY]);
    }
}

#[tokio::test]
async fn the_message_is_routine_and_names_no_person_device_or_key() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.sweep().await;
    let texts = world.to.texts();
    assert_eq!(texts.len(), 2);
    for (_, text) in &texts {
        assert!(
            text.starts_with(
                "This is a routine reminder about your own signing key, not about a person or a device."
            ),
            "{text}"
        );
        assert!(text.contains("press Start a Check-Up"), "{text}");
        assert!(text.contains("Device: none | User: none"), "{text}");
        for named in ["usr_", "mod_", "dev_", "key_of_"] {
            assert!(!text.contains(named), "{text}");
        }
    }
}

#[tokio::test]
async fn it_does_not_look_like_tampering() {
    let world = World::new().await;
    let server = world.start(DUE);
    let db = &server.state.db;
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: DAY,
        enrolled_at: DUE,
    })
    .expect("device");
    // A channel for severe alerts only does not get it, nor does it count as told.
    world.add_channel(db, "severe-only", ALLY, "HIGH_TAMPER");
    let state_of = || {
        let device = db.get_device(LAPTOP).expect("read").expect("device");
        (device.deadman_state, device.last_heartbeat_at)
    };
    let before = state_of();
    world.to.refuse(ALLY, 1);
    server.sweep().await;
    world.assert_reminded(&[COSIGNER]);
    assert_eq!(state_of(), before);
    let events = db.list_tamper_events_for_user(SAM, 100).expect("events");
    assert!(events.is_empty());

    // An alert about a device is not held up by a reminder that still waits.
    server.clock.advance(DAY + 1);
    sweep_deadman_switch(&server.state).await.expect("sweep");
    server.state.dispatcher.idle().await;
    let texts = world.to.texts();
    let told: Vec<_> = texts.iter().map(|(channel, _)| channel.as_str()).collect();
    assert_eq!(told, [ALLY, COSIGNER, VIEWER, "severe-only"]);
    assert!(texts.iter().all(|(_, t)| t.contains("CRITICAL_DEADMAN")));
}

#[tokio::test]
async fn a_role_that_ended_ends_the_reminders() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.only_the_ally_is_due();
    let db = &server.state.db;
    // Still responsible for Alex.
    db.assign_moderator(ALLY, SAM, "viewer", DUE)
        .expect("assign");
    server.sweep().await;
    world.assert_reminded(&[ALLY]);
    db.assign_moderator(ALLY, ALEX, "viewer", DUE)
        .expect("assign");
    server.clock.advance(REMIND_EVERY_SECS);
    server.only_the_ally_is_due();
    server.sweep().await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn a_reminder_that_waits_is_dropped_after_a_proof_or_the_end_of_the_role() {
    let world = World::new().await;
    let server = world.start(DUE);
    world.to.refuse(ALLY, 1);
    world.to.refuse(COSIGNER, 1);
    server.sweep().await;
    world.assert_reminded(&[]);
    server.prove(ALLY, DUE);
    server
        .state
        .db
        .assign_moderator(COSIGNER, SAM, "viewer", DUE)
        .expect("assign");
    server.sweep_at(DUE + LONGEST_RETRY_WAIT_SECS).await;
    world.assert_reminded(&[]);
    let left = server
        .state
        .db
        .claim_alert_retries(DUE + DAY)
        .expect("retries");
    assert_eq!(left, []);
}

#[tokio::test]
async fn a_restart_neither_repeats_nor_loses_a_reminder() {
    let world = World::new().await;
    assert_eq!(world.start(DUE).queue(), 2);
    let server = world.start(DUE);
    assert_eq!(server.queue(), 0);
    server.send().await;
    world.assert_reminded(&[ALLY, COSIGNER]);
    world.start(DUE + DAY).sweep().await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn the_count_and_the_messages_are_stored_together_or_not_at_all() {
    let world = World::new().await;
    let server = world.start(DUE);
    let raw = rusqlite::Connection::open(world.dir.path().join("vigil.db")).expect("open");
    let stored = |table: &str| -> i64 {
        raw.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    };
    for (table, other) in [
        ("key_check_reminders", "alert_retries"),
        ("alert_retries", "key_check_reminders"),
    ] {
        raw.execute_batch(&format!(
            "CREATE TRIGGER broken BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'broken'); END"
        ))
        .expect("trigger");
        assert!(server.state.db.queue_key_check_reminders(DUE).is_err());
        assert_eq!(stored(other), 0);
        raw.execute_batch("DROP TRIGGER broken").expect("drop");
    }
    server.sweep().await;
    world.assert_reminded(&[ALLY, COSIGNER]);
}

#[tokio::test]
async fn a_channel_that_refuses_gets_the_same_text_later() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.only_the_ally_is_due();
    world.to.refuse(ALLY, 1);
    server.sweep().await;
    world.assert_reminded(&[]);
    server.sweep_at(DUE + 60).await;
    let texts = world.to.texts();
    assert_eq!(texts.len(), 1);
    assert!(texts[0].1.starts_with("This is a routine reminder"));
}

#[tokio::test]
async fn a_reminder_that_no_channel_takes_does_not_count() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.only_the_ally_is_due();
    let db = &server.state.db;
    db.change_alert_channel(ALLY, ALLY, None, Some(false))
        .expect("switch off");
    server.sweep().await;
    server.sweep_at(DUE + DAY).await;
    world.assert_reminded(&[]);
    db.change_alert_channel(ALLY, ALLY, None, Some(true))
        .expect("switch on");
    server.sweep().await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn an_account_without_a_key_gets_none() {
    let world = World::new().await;
    let server = world.start(DUE);
    server.prove(ALLY, DUE);
    server.prove(COSIGNER, DUE);
    let db = &server.state.db;
    World::add_moderator(db, "mod_keyless", "", T0);
    world.add_channel(db, "keyless", "mod_keyless", "INFO");
    db.assign_moderator("mod_keyless", SAM, "primary", T0)
        .expect("assign");
    server.sweep().await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn a_clock_that_was_wrong_neither_hides_a_check_up_nor_asks_right_after_one() {
    let world = World::new().await;
    let server = world.start(DUE);
    // Set back by an hour after a proof.
    server.prove(ALLY, DUE + 3_600);
    server.prove(COSIGNER, DUE + 3_600);
    server.sweep().await;
    world.assert_reminded(&[]);
    // A proof from a year ahead, with a reminder from even later.
    server.prove(ALLY, DUE + 365 * DAY);
    let ahead = DUE + 800 * DAY;
    server.prove(COSIGNER, ahead);
    assert_eq!(
        server.state.db.queue_key_check_reminders(ahead).ok(),
        Some(1)
    );
    server.prove(COSIGNER, DUE);
    server.sweep().await;
    // One from the wrong time still waited, and one is new.
    let texts = world.to.texts();
    assert!(texts.iter().all(|(channel, _)| channel == ALLY));
    assert_eq!(texts.len(), 2);
}

#[tokio::test]
async fn the_scheduler_sends_the_reminders() {
    let world = World::new().await;
    let server = world.start(DUE);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&server.state), Duration::from_millis(10));
    let told = async {
        let mut channels = Vec::new();
        while channels.len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            channels.extend(world.to.texts().into_iter().map(|(channel, _)| channel));
        }
        channels.sort();
        assert_eq!(channels, [ALLY, COSIGNER]);
    };
    tokio::time::timeout(Duration::from_secs(20), told)
        .await
        .expect("reminders");
    scheduler.abort();
}
