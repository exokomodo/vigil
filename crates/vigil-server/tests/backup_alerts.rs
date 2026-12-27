//! Moderators are told once when backups of the server stop, and once when they run again.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::http::{StatusCode, Uri};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair};
use vigil_server::alert_retries::send_again;
use vigil_server::backups::{self, BackupDir};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AlertChannelRecord, Database, LONGEST_RETRY_WAIT_SECS, NewDevice};
use vigil_server::deadman::{spawn_deadman_scheduler, sweep_deadman_switch};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key};

/// 2026-12-18 at 13:20 UTC.
const T0: u64 = 1_797_600_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const FEW_DAYS: u64 = 4 * DAY;

/// Copies made at [`T0`], and five and six days later.
const FIRST: (&str, u64) = ("vigil-20261218T132000Z.db", T0);
const DAY_5: (&str, u64) = ("vigil-20261223T132000Z.db", T0 + 5 * DAY);
const DAY_6: (&str, u64) = ("vigil-20261224T132000Z.db", T0 + 6 * DAY);

const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const STOPPED: &str = "BACKUPS_STOPPED";
const RUN_AGAIN: &str = "BACKUPS_RUN_AGAIN";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// A web server on loopback, on which each channel has a path of its own.
#[derive(Clone, Default)]
struct Destination {
    /// How many more messages a channel refuses.
    refusals: Arc<Mutex<HashMap<String, usize>>>,
    got: Arc<Mutex<Vec<(String, String)>>>,
}

impl Destination {
    async fn start(&self) -> String {
        let this = self.clone();
        let router = Router::new().fallback(move |uri: Uri, text: String| {
            std::future::ready(this.answer(uri.path().trim_start_matches('/'), text))
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, router).await });
        url
    }

    fn answer(&self, channel: &str, text: String) -> StatusCode {
        if let Some(left) = self.refusals.lock().expect("refusals").get_mut(channel)
            && *left > 0
        {
            *left -= 1;
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let entry = (channel.to_owned(), text);
        self.got.lock().expect("got").push(entry);
        StatusCode::OK
    }

    fn refuse(&self, channel: &str, times: usize) {
        let mut refusals = self.refusals.lock().expect("refusals");
        refusals.insert(channel.to_owned(), times);
    }

    /// Channel and text of what arrived since the last call.
    fn texts(&self) -> Vec<(String, String)> {
        let mut got = std::mem::take(&mut *self.got.lock().expect("got"));
        got.sort();
        got
    }
}

/// The files that outlive a server, and where its messages go.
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
        fs::create_dir(world.backups()).expect("backup directory");
        let db = world.database();
        // The ally supports two people, the colleague one of them, and the newcomer nobody yet.
        for id in ["mod_ally", "mod_colleague", "mod_newcomer"] {
            db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
                .expect("moderator");
        }
        for (user, moderator) in [
            (SAM, "mod_ally"),
            (ALEX, "mod_ally"),
            (ALEX, "mod_colleague"),
        ] {
            db.create_user(user, user, None, T0).ok();
            db.assign_moderator(moderator, user, "primary", T0)
                .expect("assign");
        }
        for (channel, moderator, min_severity, enabled) in [
            ("ally", "mod_ally", "WARN", true),
            ("colleague", "mod_colleague", "INFO", true),
            ("newcomer", "mod_newcomer", "WARN", true),
            ("off", "mod_ally", "WARN", false),
            ("severe-only", "mod_ally", "HIGH_TAMPER", true),
        ] {
            db.create_alert_channel(&AlertChannelRecord {
                id: channel.to_owned(),
                moderator_id: moderator.to_owned(),
                kind: "ntfy".to_owned(),
                config_json: Some(json!({ "base_url": world.url, "topic": channel }).to_string()),
                min_severity: min_severity.to_owned(),
                enabled,
            })
            .expect("channel");
        }
        world
    }

    fn backups(&self) -> PathBuf {
        self.dir.path().join("backups")
    }

    fn database(&self) -> Database {
        Database::open(&self.dir.path().join("vigil.db"), self.key).expect("db")
    }

    fn copy(&self, (name, at): (&str, u64)) {
        let path = self.backups().join(name);
        fs::write(&path, b"copy").expect("write");
        File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(UNIX_EPOCH + Duration::from_secs(at)))
            .expect("set the time");
    }

    fn start(&self, now: u64) -> Server {
        self.start_with(now, Some(&self.backups()))
    }

    /// A server on the same database, as after a restart.
    fn start_with(&self, now: u64, backup_dir: Option<&Path>) -> Server {
        let clock = Arc::new(ManualServerClock::new(now));
        let allowed = vec![self.url.parse().expect("destination")];
        let mut state = AppState::with_components(
            self.database(),
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
        );
        if let Some(dir) = backup_dir {
            state = state.with_backup_dir(BackupDir::new(dir.to_owned()));
        }
        Server {
            state: Arc::new(state),
            clock,
        }
    }

    /// Check that exactly these channels got one message each, of this kind.
    fn assert_told(&self, kind: &str, channels: &[&str]) {
        let texts = self.to.texts();
        let told: Vec<_> = texts.iter().map(|(channel, _)| channel.as_str()).collect();
        assert_eq!(told, channels, "{texts:?}");
        for (_, text) in &texts {
            assert!(text.contains(&format!("Kind: {kind}")), "{text}");
        }
    }

    fn assert_quiet(&self) {
        assert_eq!(self.to.texts(), []);
    }
}

const EVERYONE: [&str; 3] = ["ally", "colleague", "newcomer"];

impl Server {
    /// Look at the backups and send what is due, as the scheduler does.
    async fn look(&self) {
        backups::watch(&self.state).await.expect("watch");
        send_again(&self.state).expect("send");
        self.state.dispatcher.idle().await;
    }

    async fn look_at(&self, at: u64) {
        self.clock.advance(at - self.state.clock.now_unix_ts());
        self.look().await;
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let log = self.state.db.list_audit_log(1_000).expect("audit log");
        log.into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| serde_json::to_value(entry).expect("entry"))
            .collect()
    }
}

#[tokio::test]
async fn each_moderator_is_told_once_that_backups_stopped_and_once_that_they_run_again() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0);
    for at in [T0, T0 + 3 * DAY, T0 + FEW_DAYS] {
        server.look_at(at).await;
    }
    world.assert_quiet();

    server.look_at(T0 + FEW_DAYS + 1).await;
    world.assert_told(STOPPED, &EVERYONE);
    for days in 5..30 {
        server.look_at(T0 + days * DAY).await;
    }
    world.assert_quiet();

    let now = T0 + 30 * DAY;
    // A copy that is itself too old does not mean that they run again.
    world.copy(DAY_5);
    server.look_at(now).await;
    world.assert_quiet();
    world.copy(("vigil-20270117T132000Z.db", now));
    server.look().await;
    world.assert_told(RUN_AGAIN, &EVERYONE);
    server.look_at(now + DAY).await;
    world.assert_quiet();

    // The next time counts anew.
    server.look_at(now + FEW_DAYS + 1).await;
    world.assert_told(STOPPED, &EVERYONE);
}

#[tokio::test]
async fn the_message_is_about_the_server_and_names_no_person_device_or_path() {
    let world = World::new().await;
    let server = world.start(T0);
    server.look().await;
    server.look_at(T0 + 5 * DAY).await;
    let stopped = world.to.texts();
    world.copy(DAY_5);
    server.look().await;
    let run_again = world.to.texts();
    assert_eq!((stopped.len(), run_again.len()), (3, 3));
    assert!(stopped[0].1.contains("tell the person who runs the server"));
    for (_, text) in stopped.iter().chain(&run_again) {
        assert!(
            text.starts_with("This is about the server, not about a person or a device."),
            "{text}"
        );
        assert!(text.contains("Device: none | User: none"), "{text}");
        for secret in [
            world.dir.path().to_str().expect("path"),
            "backups/",
            "usr_",
            "mod_",
            "vigil-2026",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[tokio::test]
async fn a_restart_repeats_neither_message() {
    let world = World::new().await;
    world.copy(FIRST);
    world.start(T0).look().await;
    let now = T0 + 5 * DAY;
    world.start(now).look().await;
    world.assert_told(STOPPED, &EVERYONE);
    for _ in 0..2 {
        world.start(now + HOUR).look().await;
        world.assert_quiet();
    }
    world.copy(DAY_5);
    world.start(now + HOUR).look().await;
    world.assert_told(RUN_AGAIN, &EVERYONE);
    world.start(now + 2 * HOUR).look().await;
    world.assert_quiet();
}

#[tokio::test]
async fn a_restart_before_the_message_is_sent_does_not_lose_it() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0 + 5 * DAY);
    backups::watch(&server.state).await.expect("watch");
    drop(server);
    let server = world.start(T0 + 5 * DAY);
    server.look().await;
    world.assert_told(STOPPED, &EVERYONE);
    assert_eq!(server.audited("ALERT_DELIVERED_LATE"), Vec::<Value>::new());
}

#[tokio::test]
async fn a_channel_that_refuses_gets_the_message_later_and_the_others_no_second_one() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0 + 5 * DAY);
    world.to.refuse("ally", 1);
    server.look().await;
    world.assert_told(STOPPED, &["colleague", "newcomer"]);
    assert_eq!(server.audited("ALERT_DELIVERY_FAILED").len(), 1);

    let server = world.start(T0 + 5 * DAY + 60);
    server.look().await;
    let texts = world.to.texts();
    assert_eq!(texts.len(), 1);
    assert_eq!(texts[0].0, "ally");
    assert!(texts[0].1.starts_with("This is about the server"));
    assert_eq!(server.audited("ALERT_DELIVERED_LATE").len(), 1);
}

#[tokio::test]
async fn a_message_that_is_out_of_date_is_not_sent_any_more() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0 + 5 * DAY);
    world.to.refuse("ally", 1);
    server.look().await;
    world.to.texts();
    world.copy(DAY_5);
    server.look().await;
    world.assert_told(RUN_AGAIN, &EVERYONE);
    server.look_at(T0 + 5 * DAY + LONGEST_RETRY_WAIT_SECS).await;
    world.assert_quiet();
}

#[tokio::test]
async fn a_new_server_has_a_few_days_for_its_first_copy_across_restarts() {
    let world = World::new().await;
    for days in 0..=4 {
        world.start(T0 + days * DAY).look().await;
    }
    world.assert_quiet();
    world.start(T0 + FEW_DAYS + 1).look().await;
    world.assert_told(STOPPED, &EVERYONE);
}

#[tokio::test]
async fn a_directory_that_cannot_be_read_counts_only_after_days() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0);
    server.look().await;
    let away = world.dir.path().join("away");
    fs::rename(world.backups(), &away).expect("move away");
    server.look_at(T0 + HOUR).await;
    fs::rename(&away, world.backups()).expect("move back");
    server.look_at(T0 + 2 * HOUR).await;
    world.assert_quiet();

    fs::rename(world.backups(), &away).expect("move away");
    server.look_at(T0 + FEW_DAYS).await;
    world.assert_quiet();
    server.look_at(T0 + FEW_DAYS + 1).await;
    world.assert_told(STOPPED, &EVERYONE);
    // It can be read again, and has nothing new.
    fs::rename(&away, world.backups()).expect("move back");
    server.look_at(T0 + 5 * DAY).await;
    world.assert_quiet();

    world.copy(DAY_5);
    server.look().await;
    world.assert_told(RUN_AGAIN, &EVERYONE);
    // An hour without the drive says nothing after that either.
    fs::rename(world.backups(), &away).expect("move away");
    server.look_at(T0 + 5 * DAY + HOUR).await;
    world.assert_quiet();
}

#[tokio::test]
async fn copies_that_vanish_do_not_mean_at_once_that_backups_stopped_or_run_again() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0);
    server.look().await;
    fs::remove_file(world.backups().join(FIRST.0)).expect("remove");
    server.look_at(T0 + DAY).await;
    world.assert_quiet();
    server.look_at(T0 + 5 * DAY).await;
    world.assert_told(STOPPED, &EVERYONE);
    // Also with a clock that is set back, only a copy says that they run again.
    world.start(T0 + DAY).look().await;
    world.assert_quiet();
}

#[tokio::test]
async fn a_clock_that_was_ahead_does_not_put_the_message_off() {
    let world = World::new().await;
    world.start(T0 + 365 * DAY).look().await;
    world.start(T0).look().await;
    world.start(T0 + FEW_DAYS).look().await;
    world.assert_quiet();
    world.start(T0 + FEW_DAYS + 1).look().await;
    world.assert_told(STOPPED, &EVERYONE);
}

#[tokio::test]
async fn a_server_without_the_option_sends_nothing() {
    let world = World::new().await;
    world.copy(FIRST);
    for days in [0, 5, 30] {
        world.start_with(T0 + days * DAY, None).look().await;
    }
    world.assert_quiet();

    // Nor does it send what one with the option left behind.
    let server = world.start(T0 + 5 * DAY);
    backups::watch(&server.state).await.expect("watch");
    drop(server);
    world.start_with(T0 + 5 * DAY, None).look().await;
    world.assert_quiet();
}

#[tokio::test]
async fn days_without_the_option_do_not_count() {
    let world = World::new().await;
    world.start(T0).look().await;
    world.start_with(T0 + DAY, None).look().await;
    world.start(T0 + 30 * DAY).look().await;
    world.assert_quiet();
}

#[tokio::test]
async fn channels_that_are_off_or_changed_since_get_nothing() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0 + 5 * DAY);
    for channel in EVERYONE {
        world.to.refuse(channel, 1);
    }
    server.look().await;
    let db = &server.state.db;
    db.change_alert_channel("mod_ally", "ally", None, Some(false))
        .expect("switch off");
    db.change_alert_channel("mod_colleague", "colleague", Some("HIGH_TAMPER"), None)
        .expect("raise the level");
    server.look_at(T0 + 5 * DAY + 60).await;
    world.assert_told(STOPPED, &["newcomer"]);
}

#[tokio::test]
async fn an_alert_about_a_device_is_neither_changed_nor_held_up() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(T0);
    let db = &server.state.db;
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 6 * DAY,
        enrolled_at: T0,
    })
    .expect("device");
    let state_of = || {
        let device = db.get_device(LAPTOP).expect("read").expect("device");
        (device.deadman_state, device.last_heartbeat_at)
    };
    let before = state_of();
    world.to.refuse("ally", 2);
    server.look_at(T0 + 5 * DAY).await;
    assert_eq!(state_of(), before);
    let events = db.list_tamper_events_for_user(SAM, 100).expect("events");
    assert!(events.is_empty());
    world.assert_told(STOPPED, &["colleague", "newcomer"]);

    // The message about backups still waits for the ally's channel when the device goes missing.
    world.to.refuse("ally", 0);
    server.clock.advance(DAY + 1);
    sweep_deadman_switch(&server.state).await.expect("sweep");
    server.state.dispatcher.idle().await;
    world.assert_told("CRITICAL_DEADMAN", &["ally", "severe-only"]);
    send_again(&server.state).expect("send");
    server.state.dispatcher.idle().await;
    world.assert_told(STOPPED, &["ally"]);
}

#[tokio::test]
async fn the_scheduler_looks_at_the_backups() {
    let world = World::new().await;
    world.copy(FIRST);
    let server = world.start(DAY_6.1);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&server.state), Duration::from_millis(10));
    let told = async |kind: &str| {
        let mut channels = Vec::new();
        while channels.len() < EVERYONE.len() {
            tokio::time::sleep(Duration::from_millis(10)).await;
            for (channel, text) in world.to.texts() {
                assert!(text.contains(kind), "{text}");
                channels.push(channel);
            }
        }
        channels.sort();
        assert_eq!(channels, EVERYONE);
    };
    tokio::time::timeout(Duration::from_secs(20), told(STOPPED))
        .await
        .expect("stopped");
    world.copy(DAY_6);
    tokio::time::timeout(Duration::from_secs(20), told(RUN_AGAIN))
        .await
        .expect("run again");
    scheduler.abort();
}
