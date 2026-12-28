//! An alert that is raised only once is sent again to each channel that did not take it, until the channel
//! has it or it is of no use any more.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::time::{Duration, sleep, timeout};
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair, TamperEventKind, TelemetrySeverity};
use vigil_server::alert_retries::{RETRIED_KINDS, send_again};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{
    ALERT_ATTEMPTS, AlertChannelRecord, Database, LONGEST_RETRY_WAIT_SECS, NewDevice, NewHeartbeat,
};
use vigil_server::deadman::{spawn_deadman_scheduler, sweep_deadman_switch};
use vigil_server::destination::DestinationPolicy;
use vigil_server::moderator_password::{announce_sign_in_changes, create_recovery_code};
use vigil_server::notify::{AlertDetails, AlertDispatcher, AlertKind, AlertMessage, NoticeKind};
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const COLLEAGUE: &str = "mod_colleague";
const LAPTOP: &str = "dev_laptop";
const GRACE: u64 = 3_600;
/// When the laptop is first reported missing.
const MISSED: u64 = T0 + GRACE + 1;

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// A status, and the `Retry-After` with it.
type Answer = (StatusCode, Option<&'static str>);

/// A web server on loopback. Each channel has a path of its own and gets the answers planned for it, then
/// success.
#[derive(Clone, Default)]
struct Destination {
    planned: Arc<Mutex<HashMap<String, VecDeque<Answer>>>>,
    /// Channel, whether it was accepted, and text.
    got: Arc<Mutex<Vec<(String, bool, String)>>>,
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

    fn answer(&self, channel: &str, text: String) -> Response {
        let mut planned = self.planned.lock().expect("planned");
        let next = planned.get_mut(channel).and_then(VecDeque::pop_front);
        let (status, retry_after) = next.unwrap_or((StatusCode::OK, None));
        let entry = (channel.to_owned(), status.is_success(), text);
        self.got.lock().expect("got").push(entry);
        match retry_after {
            Some(after) => (status, [(header::RETRY_AFTER, after)]).into_response(),
            None => status.into_response(),
        }
    }

    fn refuse(&self, channel: &str, times: usize, retry_after: Option<&'static str>) {
        let answer = (StatusCode::TOO_MANY_REQUESTS, retry_after);
        let mut planned = self.planned.lock().expect("planned");
        planned.insert(channel.to_owned(), vec![answer; times].into());
    }

    /// Channel and outcome of each delivery since the last call.
    fn outcomes(&self) -> Vec<(String, bool)> {
        let mut got: Vec<_> = self.texts().into_iter().map(|(c, ok, _)| (c, ok)).collect();
        got.sort();
        got
    }

    fn texts(&self) -> Vec<(String, bool, String)> {
        std::mem::take(&mut *self.got.lock().expect("got"))
    }
}

fn pair(channel: &str, accepted: bool) -> (String, bool) {
    (channel.to_owned(), accepted)
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    to: Destination,
    url: String,
}

fn seed(db: &Database) {
    for id in [ALLY, COLLEAGUE] {
        db.create_moderator(id, id, id, &random(), &random(), &random(), T0)
            .expect("moderator");
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    for id in [ALLY, COLLEAGUE] {
        db.assign_moderator(id, SAM, "primary", T0).expect("assign");
    }
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: GRACE,
        enrolled_at: T0,
    })
    .expect("device");
}

fn serve(db: Database, now: u64, to: Destination, url: String) -> Harness {
    let clock = Arc::new(ManualServerClock::new(now));
    let allowed = vec![url.parse().expect("destination")];
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_destinations(DestinationPolicy::new(allowed)),
    ));
    Harness {
        state,
        clock,
        to,
        url,
    }
}

/// The ally and a colleague have a channel each, and the laptop was never heard from.
async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    seed(&db);
    let to = Destination::default();
    let url = to.start().await;
    let h = serve(db, MISSED, to, url);
    h.save_channel("ally", ALLY, true);
    h.save_channel("colleague", COLLEAGUE, true);
    h
}

impl Harness {
    fn save_channel(&self, id: &str, moderator: &str, enabled: bool) {
        self.state
            .db
            .create_alert_channel(&AlertChannelRecord {
                id: id.to_owned(),
                moderator_id: moderator.to_owned(),
                kind: "ntfy".to_owned(),
                config_json: Some(json!({ "base_url": self.url, "topic": id }).to_string()),
                min_severity: "WARN".to_owned(),
                enabled,
            })
            .expect("channel");
    }

    /// The dead-man's switch, waiting for the deliveries.
    async fn sweep(&self) {
        sweep_deadman_switch(&self.state).await.expect("sweep");
        self.state.dispatcher.idle().await;
    }

    /// Move the clock, then send what is due again.
    async fn after(&self, secs: u64) {
        self.clock.advance(secs);
        self.again().await;
    }

    async fn again(&self) {
        send_again(&self.state).expect("send again");
        self.state.dispatcher.idle().await;
    }

    async fn raise(&self, kind: AlertKind) {
        let now = self.state.clock.now_unix_ts();
        let severity = TelemetrySeverity::Warn;
        let alert = AlertMessage::new(severity, kind, LAPTOP, SAM, now, &AlertDetails::None);
        let _ = self
            .state
            .dispatcher
            .dispatch_for_user(&self.state.db, SAM, &alert)
            .await;
        self.state.dispatcher.idle().await;
    }

    fn heartbeat(&self) {
        let heartbeat = NewHeartbeat {
            device_id: LAPTOP,
            seq: 1,
            device_unix_ts: T0,
            received_at: self.state.clock.now_unix_ts(),
            monotonic_uptime_sec: 1,
            active_policy_version: 0,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: Some(GRACE),
        };
        let recorded = self
            .state
            .db
            .in_transaction(|tx| tx.record_heartbeat(&heartbeat));
        assert!(recorded.expect("heartbeat"));
    }

    fn release(&self) {
        let now = self.state.clock.now_unix_ts();
        self.state
            .db
            .set_device_deadman_state(LAPTOP, "unenrolled", Some(now))
            .expect("release");
    }

    /// The channel and details of each audit entry for `action`.
    fn audited(&self, action: &str) -> Vec<(String, Value)> {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| {
                let details = serde_json::from_str(&entry.details_json).expect("details");
                (entry.target_id.expect("target"), details)
            })
            .collect()
    }
}

#[tokio::test]
async fn an_alert_is_sent_again_only_to_the_channel_that_lacks_it() {
    let h = harness().await;
    h.to.refuse("ally", 2, None);
    h.sweep().await;
    assert_eq!(
        h.to.outcomes(),
        [pair("ally", false), pair("colleague", true)]
    );
    h.after(59).await;
    assert_eq!(h.to.outcomes(), []);
    h.after(1).await;
    assert_eq!(h.to.outcomes(), [pair("ally", false)]);
    h.after(119).await;
    assert_eq!(h.to.outcomes(), []);
    h.after(1).await;

    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    let (channel, accepted, text) = &texts[0];
    assert_eq!((channel.as_str(), *accepted), ("ally", true));
    assert!(text.starts_with(
        "This alert could not be delivered when it was raised. The device has not reported since then."
    ));
    assert!(text.contains("Kind: CRITICAL_DEADMAN"), "{text}");
    // The time is that of the alert, not of the attempt.
    let first = AlertMessage::new(
        TelemetrySeverity::CriticalDeadman,
        TamperEventKind::CriticalDeadman,
        LAPTOP,
        SAM,
        MISSED,
        &AlertDetails::None,
    );
    let line = vigil_server::notify::ntfy_body(&first);
    assert!(text.ends_with(line.lines().last().expect("line")), "{text}");

    h.after(LONGEST_RETRY_WAIT_SECS).await;
    assert_eq!(h.to.outcomes(), []);
    // One entry for the failure and one for the delivery, however many attempts there were.
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 1);
    assert_eq!(
        h.audited("ALERT_DELIVERED_LATE"),
        [(
            "ally".to_owned(),
            json!({
                "alert": "CRITICAL_DEADMAN",
                "severity": "CRITICAL_DEADMAN",
                "device_id": LAPTOP,
                "raised_at": MISSED,
                "attempts": 3,
            })
        )]
    );
}

#[tokio::test]
async fn a_destination_can_ask_for_a_longer_wait_within_a_limit() {
    for (asked, waits) in [
        ("600", 600),
        ("10", 60),
        ("999999999", LONGEST_RETRY_WAIT_SECS),
        ("Fri, 31 Dec 2027 23:59:59 GMT", 60),
    ] {
        let h = harness().await;
        h.to.refuse("ally", 1, Some(asked));
        h.sweep().await;
        h.to.outcomes();
        h.after(waits - 1).await;
        assert_eq!(h.to.outcomes(), [], "{asked}");
        h.after(1).await;
        assert_eq!(h.to.outcomes(), [pair("ally", true)], "{asked}");
    }
}

#[tokio::test]
async fn an_ally_learns_about_a_silence_that_is_over() {
    let h = harness().await;
    h.to.refuse("ally", 1, None);
    h.sweep().await;
    h.to.outcomes();
    h.clock.advance(30);
    h.heartbeat();
    h.after(30).await;
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0]
            .2
            .contains("The device has reported again since then."),
        "{}",
        texts[0].2
    );
}

#[tokio::test]
async fn a_second_silence_does_not_replace_the_first_but_a_reminder_does() {
    let h = harness().await;
    h.to.refuse("ally", 1, None);
    h.sweep().await;
    h.clock.advance(30);
    h.heartbeat();
    h.clock.advance(GRACE + 1);
    h.to.refuse("ally", 1, None);
    h.sweep().await;
    h.to.outcomes();
    h.after(60).await;
    assert_eq!(h.to.outcomes(), [pair("ally", true), pair("ally", true)]);

    // Still silent a day later, twice.
    for _ in 0..2 {
        h.clock.advance(86_400);
        h.to.refuse("ally", 1, None);
        h.sweep().await;
        h.to.outcomes();
    }
    h.after(60).await;
    assert_eq!(h.to.outcomes(), [pair("ally", true)]);
}

/// The daily alert that several marked devices share.
#[tokio::test]
async fn a_shared_reminder_replaces_the_one_before_it_and_names_each_device_also_when_it_is_late() {
    let h = harness().await;
    let db = &h.state.db;
    for (id, enrolled_at) in [("dev_phone", T0), ("dev_new", MISSED)] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: GRACE,
            enrolled_at,
        })
        .expect("device");
    }
    h.sweep().await;
    for old in [LAPTOP, "dev_phone"] {
        let marked = db.in_transaction(|tx| tx.mark_set_up_again(old, "dev_new", ALLY, MISSED));
        assert!(marked.expect("mark"));
    }
    // So that it is not reported as missing itself.
    db.set_device_deadman_state("dev_new", "unenrolled", Some(MISSED))
        .expect("state");
    h.to.outcomes();

    for _ in 0..2 {
        h.clock.advance(86_400);
        h.to.refuse("ally", 1, None);
        h.sweep().await;
        assert_eq!(h.to.outcomes().len(), 2);
    }
    h.after(60).await;
    let late = h.to.texts();
    assert_eq!(late.len(), 1);
    assert_eq!((&*late[0].0, late[0].1), ("ally", true));
    assert!(
        late[0]
            .2
            .contains("could not be delivered when it was raised")
    );
    for (index, id) in [LAPTOP, "dev_phone"].into_iter().enumerate() {
        assert!(late[0].2.contains(id), "device {index}");
    }
    assert!(!late[0].2.contains("since then"));
    h.after(3_600).await;
    assert_eq!(h.to.outcomes(), []);
}

#[tokio::test]
async fn nothing_is_sent_again_about_the_silence_of_a_released_device() {
    let h = harness().await;
    h.to.refuse("ally", 9, None);
    h.sweep().await;
    h.raise(NoticeKind::ReleaseSigned.into()).await;
    h.release();
    h.to.texts();
    h.after(60).await;
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    assert!(texts[0].2.contains("RELEASE_SIGNED"), "{}", texts[0].2);
}

#[tokio::test]
async fn nothing_is_sent_again_to_a_channel_that_is_off_or_takes_only_more_severe_alerts() {
    let h = harness().await;
    for channel in ["ally", "colleague"] {
        h.to.refuse(channel, 1, None);
    }
    h.raise(NoticeKind::RulesLoosened.into()).await;
    h.to.outcomes();
    let change = |moderator, channel, min_severity, enabled| {
        h.state
            .db
            .change_alert_channel(moderator, channel, min_severity, enabled)
            .expect("change");
    };
    change(ALLY, "ally", None, Some(false));
    change(COLLEAGUE, "colleague", Some("HIGH_TAMPER"), None);
    h.after(60).await;
    assert_eq!(h.to.outcomes(), []);

    // They are dropped, not kept for later.
    change(ALLY, "ally", None, Some(true));
    change(COLLEAGUE, "colleague", Some("WARN"), None);
    h.after(LONGEST_RETRY_WAIT_SECS).await;
    assert_eq!(h.to.outcomes(), []);
}

fn reopen(path: &Path, key: [u8; 32]) -> Database {
    Database::open(path, key).expect("db")
}

#[tokio::test]
async fn an_undelivered_alert_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let key = generate_master_key();
    let db = reopen(&path, key);
    seed(&db);
    let to = Destination::default();
    let url = to.start().await;
    let h = serve(db, MISSED, to, url);
    h.save_channel("ally", ALLY, true);
    h.save_channel("colleague", COLLEAGUE, true);
    h.to.refuse("ally", 1, None);
    h.sweep().await;
    // This one never begins, because the server stops.
    h.state.dispatcher.stop().await;
    h.raise(NoticeKind::RulesLoosened.into()).await;
    h.to.outcomes();
    let Harness { state, to, url, .. } = h;
    drop(state);

    let h = serve(reopen(&path, key), MISSED + 60, to, url);
    h.again().await;
    assert_eq!(
        h.to.outcomes(),
        [
            pair("ally", true),
            pair("ally", true),
            pair("colleague", true)
        ]
    );
    h.after(LONGEST_RETRY_WAIT_SECS).await;
    assert_eq!(h.to.outcomes(), []);
}

#[tokio::test]
async fn the_scheduler_sends_alerts_again() {
    let h = harness().await;
    h.to.refuse("ally", 1, None);
    h.raise(NoticeKind::ReleaseSigned.into()).await;
    h.to.outcomes();
    h.clock.advance(60);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&h.state), Duration::from_millis(10));
    let arrived = async {
        while !h.to.texts().iter().any(|(channel, accepted, text)| {
            channel == "ally" && *accepted && text.contains("RELEASE_SIGNED")
        }) {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(20), arrived)
        .await
        .expect("sent again");
    scheduler.abort();
}

#[tokio::test]
async fn giving_up_is_recorded_once() {
    let h = harness().await;
    h.to.refuse("ally", 1_000, None);
    h.raise(NoticeKind::ReleaseRequested.into()).await;
    for _ in 0..ALERT_ATTEMPTS + 5 {
        h.after(LONGEST_RETRY_WAIT_SECS).await;
    }
    let tried = h.to.outcomes().into_iter().filter(|(c, _)| c == "ally");
    assert_eq!(tried.count(), ALERT_ATTEMPTS as usize);
    assert_eq!(h.audited("ALERT_DELIVERY_FAILED").len(), 1);
    let given_up = h.audited("ALERT_GIVEN_UP");
    assert_eq!(given_up.len(), 1);
    assert_eq!(given_up[0].1["alert"], "RELEASE_REQUESTED");
    assert_eq!(given_up[0].1["attempts"], ALERT_ATTEMPTS);
}

#[tokio::test]
async fn an_alert_is_sent_again_when_the_clock_was_set_back() {
    let h = harness().await;
    h.to.refuse("ally", 1, None);
    h.sweep().await;
    h.to.outcomes();
    h.clock.set(T0 - 86_400);
    h.again().await;
    assert_eq!(h.to.outcomes(), [pair("ally", true)]);
}

#[tokio::test]
async fn only_alerts_that_are_raised_once_are_sent_again() {
    let h = harness().await;
    let others = [
        AlertKind::from(TamperEventKind::ClockTamper),
        TamperEventKind::BypassDohAttempt.into(),
        NoticeKind::UserCheckInCreated.into(),
        NoticeKind::HeldPasscodeCheckDue.into(),
    ];
    for (kinds, sent_again) in [(&RETRIED_KINDS[..], 1), (&others[..], 0)] {
        for kind in kinds {
            h.to.refuse("ally", 1, None);
            h.raise(*kind).await;
            h.to.outcomes();
            h.after(60).await;
            assert_eq!(h.to.outcomes().len(), sent_again, "{kind:?}");
        }
    }
    // The same kind, but reported by a device.
    h.to.refuse("ally", 1, None);
    let alert = AlertMessage::new(
        TelemetrySeverity::HighTamper,
        TamperEventKind::MdmProfileRemoved,
        LAPTOP,
        SAM,
        h.state.clock.now_unix_ts(),
        &AlertDetails::None,
    );
    let _ = h
        .state
        .dispatcher
        .dispatch_reported(&h.state.db, SAM, &alert)
        .await;
    h.state.dispatcher.idle().await;
    h.to.outcomes();
    h.after(60).await;
    assert_eq!(h.to.outcomes(), []);
}

#[tokio::test]
async fn a_changed_sign_in_reaches_a_channel_that_did_not_take_it_at_first() {
    let h = harness().await;
    h.to.refuse("colleague", 2, None);
    create_recovery_code(&h.state.db, ALLY, MISSED).expect("code");
    announce_sign_in_changes(&h.state).await.expect("announce");
    h.state.dispatcher.idle().await;
    assert_eq!(
        h.to.outcomes(),
        [pair("ally", true), pair("colleague", false)]
    );

    h.after(60).await;
    assert_eq!(h.to.outcomes(), [pair("colleague", false)]);
    h.after(120).await;
    let texts = h.to.texts();
    assert_eq!(texts.len(), 1);
    let (channel, accepted, text) = &texts[0];
    assert!(channel == "colleague" && *accepted);
    assert!(text.contains("could not be delivered when it was raised"));
    // It is not told which moderator it was: the channel's owner may share nobody with them any more.
    assert!(!text.contains(ALLY));

    h.after(LONGEST_RETRY_WAIT_SECS).await;
    assert_eq!(h.to.outcomes(), []);
    assert_eq!(h.audited("ALERT_DELIVERED_LATE").len(), 1);
}
