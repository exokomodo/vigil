//! A moderator who missed a weekly review is reminded once, and nobody else is told.

#[path = "support/channel_destination.rs"]
mod channel_destination;

use std::sync::Arc;
use std::time::Duration;

use channel_destination::Destination;
use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair, UsageReport};
use vigil_server::alert_retries::send_again;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, LONGEST_RETRY_WAIT_SECS, NewDevice};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
/// 2026-12-21 00:00 UTC. The week before it ends on 2026-12-20 and can be reviewed now.
const MONDAY: u64 = 1_797_811_200;
/// When that week becomes a missed one.
const MISSED: u64 = MONDAY + WEEK;
const ENROLLED: u64 = MONDAY - 60 * DAY;

const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";

/// Responsible for Sam and Alex.
const ALLY: &str = "mod_ally";
/// Also responsible for Sam.
const BACKUP: &str = "mod_backup";
const VIEWER: &str = "mod_viewer";
/// Supports nobody.
const STRANGER: &str = "mod_stranger";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn laptop_of(user: &str) -> String {
    format!("dev_{user}")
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
        for id in [ALLY, BACKUP, VIEWER, STRANGER] {
            db.create_moderator(id, id, id, &random(), &random(), id, ENROLLED)
                .expect("moderator");
            world.add_channel(&db, id, id, "WARN");
        }
        for user in [SAM, ALEX] {
            db.create_user(user, user, None, ENROLLED).expect("user");
            db.create_device(&NewDevice {
                id: &laptop_of(user),
                user_id: user,
                name: "laptop",
                platform: "linux",
                device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
                offline_secret: &OfflineSecret::parse_encoded(&(random() + &random()))
                    .expect("secret"),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: DAY,
                enrolled_at: ENROLLED,
            })
            .expect("device");
        }
        for (id, user, role) in [
            (ALLY, SAM, "primary"),
            (ALLY, ALEX, "primary"),
            (BACKUP, SAM, "backup"),
            (VIEWER, SAM, "viewer"),
        ] {
            db.assign_moderator(id, user, role, ENROLLED)
                .expect("assign");
        }
        world
    }

    fn database(&self) -> Database {
        Database::open(&self.dir.path().join("vigil.db"), self.key).expect("db")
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

    /// A server that was there when the week began to wait for reviews, at the time when it becomes missed.
    async fn after_the_week(&self) -> Server {
        let server = self.start(MONDAY + HOUR);
        server.sweep().await;
        self.assert_reminded(&[]);
        server.clock.advance(WEEK - HOUR);
        server
    }

    /// Check that exactly these channels got one reminder each.
    fn assert_reminded(&self, channels: &[&str]) {
        let texts = self.to.texts();
        let told: Vec<_> = texts.iter().map(|(channel, _)| channel.as_str()).collect();
        assert_eq!(told, channels, "{texts:?}");
        for (_, text) in &texts {
            assert!(text.contains("Kind: WEEKLY_REVIEW_MISSED"), "{text}");
        }
    }
}

impl Server {
    fn now(&self) -> u64 {
        self.state.clock.now_unix_ts()
    }

    fn queue(&self) -> usize {
        let db = &self.state.db;
        db.expect_weekly_reviews(self.now()).expect("expect");
        db.queue_review_reminders(self.now()).expect("queue")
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
        self.clock.advance(at - self.now());
        self.sweep().await;
    }

    fn review(&self, moderator: &str, user: &str, to: &str, note: Option<&str>) {
        let now = self.now();
        self.state
            .db
            .in_transaction(|tx| tx.sign_weekly_review(moderator, user, to, note, now))
            .expect("review");
    }

    fn assign(&self, moderator: &str, user: &str, role: &str) {
        let db = &self.state.db;
        db.assign_moderator(moderator, user, role, self.now())
            .expect("assign");
    }
}

#[tokio::test]
async fn each_ally_who_missed_a_week_is_reminded_once_and_nobody_else() {
    let world = World::new().await;
    let server = world.start(MONDAY + HOUR);
    server.sweep().await;
    server.sweep_at(MISSED - 1).await;
    world.assert_reminded(&[]);
    // The ally missed it for two people and gets one message.
    server.sweep_at(MISSED).await;
    world.assert_reminded(&[ALLY, BACKUP]);
    for day in 0..7 {
        server.sweep_at(MISSED + day * DAY + 1).await;
        world.assert_reminded(&[]);
    }
    // The next missed week is another one.
    server.sweep_at(MISSED + WEEK).await;
    world.assert_reminded(&[ALLY, BACKUP]);
}

#[tokio::test]
async fn a_review_at_the_last_moment_is_not_a_missed_one() {
    let world = World::new().await;
    let server = world.start(MONDAY + HOUR);
    server.sweep().await;
    server.clock.advance(MISSED - 1 - server.now());
    server.review(BACKUP, SAM, "2026-12-20", None);
    server.sweep_at(MISSED).await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn a_week_reviewed_for_one_person_only_is_still_missed_for_the_other() {
    let world = World::new().await;
    let server = world.start(MONDAY + HOUR);
    server.review(ALLY, SAM, "2026-12-20", None);
    server.review(BACKUP, SAM, "2026-12-20", None);
    server.sweep().await;
    server.sweep_at(MISSED).await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn the_message_names_no_person_or_device_and_no_note() {
    let world = World::new().await;
    let server = world.start(MONDAY - WEEK + HOUR);
    let note = random();
    server.review(BACKUP, SAM, "2026-12-13", Some(&note));
    server.sweep_at(MONDAY + HOUR).await;
    world.to.texts();
    server.sweep_at(MISSED).await;
    let texts = world.to.texts();
    assert_eq!(texts.len(), 2);
    for (_, text) in &texts {
        assert!(
            text.starts_with("This is a friendly reminder, not an alarm."),
            "{text}"
        );
        assert!(text.contains("press I Reviewed This Week"), "{text}");
        assert!(text.contains("Device: none | User: none"), "{text}");
        for named in ["usr_", "mod_", "dev_", "note", &note] {
            assert!(!text.to_lowercase().contains(named), "{text}");
        }
    }
    for entry in server.state.db.list_audit_log(1_000).expect("audit") {
        assert!(!entry.details_json.contains(&note));
    }
    let events = server.state.db.list_tamper_events_for_user(SAM, 100);
    assert_eq!(events.expect("events").len(), 0);
}

#[tokio::test]
async fn a_viewer_and_a_former_moderator_get_none() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    server.assign(BACKUP, SAM, "viewer");
    server.assign(ALLY, SAM, "viewer");
    // Still responsible for Alex, whose week was missed too.
    server.sweep().await;
    world.assert_reminded(&[ALLY]);
    server.assign(ALLY, ALEX, "viewer");
    server.sweep_at(MISSED + WEEK).await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn an_address_of_somebody_else_gets_none() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    let db = &server.state.db;
    world.add_channel(db, "of-the-stranger", STRANGER, "INFO");
    world.add_channel(db, "of-the-viewer", VIEWER, "INFO");
    world.add_channel(db, "second-of-the-ally", ALLY, "INFO");
    world.add_channel(db, "severe-only", ALLY, "HIGH_TAMPER");
    server.sweep().await;
    world.assert_reminded(&[ALLY, BACKUP, "second-of-the-ally"]);
}

#[tokio::test]
async fn who_reviewed_the_week_after_needs_no_reminder() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    server.review(BACKUP, SAM, "2026-12-27", None);
    server.sweep().await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn a_reminder_that_waits_is_dropped_when_it_is_no_longer_right() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    world.to.refuse(ALLY, 1);
    world.to.refuse(BACKUP, 1);
    server.sweep().await;
    world.assert_reminded(&[]);
    server.review(BACKUP, SAM, "2026-12-27", None);
    server.assign(ALLY, SAM, "viewer");
    server.assign(ALLY, ALEX, "viewer");
    server.sweep_at(MISSED + LONGEST_RETRY_WAIT_SECS).await;
    world.assert_reminded(&[]);
    let left = server.state.db.claim_alert_retries(MISSED + DAY);
    assert_eq!(left.expect("retries"), []);
}

#[tokio::test]
async fn a_reminder_that_is_overtaken_by_the_next_one_is_not_sent_as_well() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    server.review(BACKUP, SAM, "2026-12-27", None);
    let db = &server.state.db;
    db.change_alert_channel(ALLY, ALLY, None, Some(false))
        .expect("switch off");
    server.clock.advance(WEEK - 60);
    server.sweep().await;
    db.change_alert_channel(ALLY, ALLY, None, Some(true))
        .expect("switch on");
    // It is stored in the last minute of the week and refused, then the next week is missed too.
    world.to.refuse(ALLY, 1);
    server.sweep().await;
    world.assert_reminded(&[]);
    server.sweep_at(MISSED + WEEK + HOUR).await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn a_reminder_that_no_channel_takes_does_not_count() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    let db = &server.state.db;
    for id in [ALLY, BACKUP] {
        db.change_alert_channel(id, id, None, Some(false))
            .expect("switch off");
    }
    assert_eq!(server.queue(), 0);
    db.change_alert_channel(ALLY, ALLY, None, Some(true))
        .expect("switch on");
    server.sweep_at(MISSED + DAY).await;
    world.assert_reminded(&[ALLY]);
}

#[tokio::test]
async fn a_restart_neither_repeats_nor_loses_a_reminder() {
    let world = World::new().await;
    assert_eq!(world.after_the_week().await.queue(), 2);
    let server = world.start(MISSED);
    assert_eq!(server.queue(), 0);
    server.send().await;
    world.assert_reminded(&[ALLY, BACKUP]);
    world.start(MISSED + DAY).sweep().await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn a_week_missed_long_ago_causes_none() {
    let world = World::new().await;
    world.start(MONDAY + HOUR).sweep().await;
    // The server was off for three weeks.
    world.start(MONDAY + 3 * WEEK).sweep().await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn the_time_and_the_messages_are_stored_together_or_not_at_all() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    let raw = rusqlite::Connection::open(world.dir.path().join("vigil.db")).expect("open");
    let count = |sql: &str| -> i64 { raw.query_row(sql, [], |r| r.get(0)).expect("count") };
    let reminded = "SELECT COUNT(*) FROM weekly_reviews WHERE reminded_at IS NOT NULL";
    let queued = "SELECT COUNT(*) FROM alert_retries";
    for write in [
        "UPDATE OF reminded_at ON weekly_reviews",
        "INSERT ON alert_retries",
    ] {
        raw.execute_batch(&format!(
            "CREATE TRIGGER broken BEFORE {write} BEGIN SELECT RAISE(ABORT, 'broken'); END"
        ))
        .expect("trigger");
        let failed = server.state.db.queue_review_reminders(MISSED);
        assert!(failed.is_err(), "{write}");
        assert_eq!((count(reminded), count(queued)), (0, 0), "{write}");
        raw.execute_batch("DROP TRIGGER broken").expect("drop");
    }
    server.queue();
    // Both people of the ally, and the one of the backup.
    assert_eq!((count(reminded), count(queued)), (3, 2));
}

#[tokio::test]
async fn people_in_different_time_zones_cause_one_reminder() {
    let world = World::new().await;
    let server = world.start(MONDAY - DAY);
    // Alex is ten hours behind UTC.
    let report: UsageReport = serde_json::from_value(json!({ "records": [{
        "start_unix_ts": MONDAY - 2 * DAY,
        "utc_offset_min": -600,
        "foreground_seconds": HOUR,
        "attributes": { "vigil.app.id": "some.app", "vigil.app.category": "video" },
    }] }))
    .expect("report");
    server
        .state
        .db
        .in_transaction(|tx| tx.store_usage(&laptop_of(ALEX), &report, 0, MONDAY - DAY))
        .expect("store");
    server.sweep_at(MONDAY + 12 * HOUR).await;
    world.to.texts();
    server.sweep_at(MISSED).await;
    world.assert_reminded(&[ALLY, BACKUP]);
    server.sweep_at(MISSED + 10 * HOUR).await;
    world.assert_reminded(&[]);
}

#[tokio::test]
async fn the_scheduler_sends_the_reminders() {
    let world = World::new().await;
    let server = world.after_the_week().await;
    let scheduler = spawn_deadman_scheduler(Arc::clone(&server.state), Duration::from_millis(10));
    let told = async {
        let mut channels = Vec::new();
        while channels.len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let reminders = world.to.texts().into_iter();
            channels.extend(
                reminders
                    .filter(|(_, text)| text.contains("WEEKLY_REVIEW_MISSED"))
                    .map(|(channel, _)| channel),
            );
        }
        channels.sort();
        assert_eq!(channels, [ALLY, BACKUP]);
    };
    tokio::time::timeout(Duration::from_secs(20), told)
        .await
        .expect("reminders");
    scheduler.abort();
}
