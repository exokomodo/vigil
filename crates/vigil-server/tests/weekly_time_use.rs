//! The weekly time-use digest: who may read it, what it says about unknown days, and that the weekly alert
//! goes out once per week, survives a restart and is tried again where it failed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, StarterProfileKind, TelemetrySeverity,
    UsageReport, build_starter_policy, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{
    Database, MAX_UNCATEGORIZED_APPS, NewDevice, NewHeartbeat, PolicyRecord,
    WEEKLY_DIGEST_GIVE_UP_SECS, WEEKLY_DIGEST_RETRY_SECS,
};
use vigil_server::notify::{AlertDispatcher, AlertMessage, MemoryNotifier, Notifier, NotifyError};
use vigil_server::time_use::{digest_text, send_weekly_digests};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
/// 2026-12-21 00:00 UTC, the Monday after the week from 2026-12-14 to 2026-12-20.
const MONDAY: u64 = 1_797_811_200;
const WEEK_START: u64 = MONDAY - 7 * DAY;
const ENROLLED: u64 = MONDAY - 60 * DAY;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";

/// Fails the first `failures` deliveries.
struct Flaky {
    failures: Mutex<usize>,
    sent: AtomicUsize,
}

#[async_trait]
impl Notifier for Flaky {
    fn name(&self) -> &'static str {
        "flaky"
    }

    async fn send(&self, _alert: &AlertMessage) -> Result<(), NotifyError> {
        {
            let mut failures = self.failures.lock().expect("failures");
            if *failures > 0 {
                *failures -= 1;
                return Err(NotifyError::TimedOut);
            }
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    memory: Arc<MemoryNotifier>,
    flaky: Arc<Flaky>,
    keypair: DeviceKeypair,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness(flaky_failures: usize) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(MONDAY + HOUR));
    let memory = Arc::new(MemoryNotifier::new());
    let flaky = Arc::new(Flaky {
        failures: Mutex::new(flaky_failures),
        sent: AtomicUsize::new(0),
    });
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, memory.clone());
    dispatcher.add_notifier(TelemetrySeverity::Info, flaky.clone());
    let keypair = DeviceKeypair::generate();

    for id in ["mod_ally", "mod_stranger"] {
        db.create_moderator(
            id,
            id,
            id,
            &Uuid::new_v4().simple().to_string(),
            id,
            id,
            ENROLLED,
        )
        .expect("moderator");
        db.create_moderator_session(id, id, ENROLLED, MONDAY + 30 * DAY)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, ENROLLED).expect("user");
        db.create_user_session(&format!("session_{id}"), id, ENROLLED, MONDAY + 30 * DAY)
            .expect("user session");
    }
    db.assign_moderator("mod_ally", SAM, "primary", ENROLLED)
        .expect("assign");
    db.assign_moderator("mod_stranger", ALEX, "primary", ENROLLED)
        .expect("assign");
    for id in [LAPTOP, PHONE] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: ENROLLED,
        })
        .expect("device");
    }

    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    Harness {
        state,
        clock,
        memory,
        flaky,
        keypair,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

impl Harness {
    /// Store `hours` hours of `category` on `device`, from the start of the day that begins at `day`.
    fn store(&self, device: &str, day: u64, category: &str, hours: u64) {
        self.store_for("some.app", device, day, category, hours);
    }

    fn store_for(&self, app: &str, device: &str, day: u64, category: &str, hours: u64) {
        let records: Vec<Value> = (0..hours)
            .map(|hour| {
                json!({
                    "start_unix_ts": day + hour * HOUR,
                    "utc_offset_min": 0,
                    "foreground_seconds": HOUR,
                    "attributes": { "vigil.app.id": app, "vigil.app.category": category },
                })
            })
            .collect();
        let report: UsageReport =
            serde_json::from_value(json!({ "records": records })).expect("report");
        self.state
            .db
            .in_transaction(|tx| tx.store_usage(device, &report, 0, day + DAY))
            .expect("store");
    }

    /// Ten days of an hour of social before the week, and a week with four hours on Tuesday from two
    /// devices, nothing on Wednesday, and a gap on Thursday.
    fn seed_usage(&self) {
        for back in 1..=10 {
            self.store(LAPTOP, WEEK_START - back * DAY, "social", 1);
        }
        self.store(LAPTOP, WEEK_START, "video", 1);
        self.store(LAPTOP, WEEK_START + DAY, "social", 3);
        self.store(PHONE, WEEK_START + DAY, "social", 1);
        for day in 3..7 {
            self.store(LAPTOP, WEEK_START + day * DAY, "reading", 1);
        }
        let thursday = WEEK_START + 3 * DAY;
        let silent = thursday + 10 * HOUR + 1..thursday + 12 * HOUR;
        let times = (WEEK_START - HOUR..MONDAY).step_by(900);
        for (seq, at) in times.filter(|at| !silent.contains(at)).enumerate() {
            self.heartbeat(LAPTOP, seq as u64 + 1, at);
        }
    }

    fn heartbeat(&self, device_id: &str, seq: u64, at: u64) {
        let heartbeat = NewHeartbeat {
            device_id,
            seq,
            device_unix_ts: at,
            received_at: at,
            monotonic_uptime_sec: at - ENROLLED,
            active_policy_version: 0,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: None,
        };
        self.state
            .db
            .in_transaction(|tx| {
                assert!(tx.record_heartbeat(&heartbeat)?);
                tx.record_heartbeat_gap(&heartbeat, 900)
            })
            .expect("heartbeat");
    }

    async fn get(&self, path: &str, auth: Auth<'_>) -> (StatusCode, Value) {
        let url = format!("{}{path}", self.base_url);
        let request = self.http.get(&url);
        let request = match auth {
            Auth::None => request,
            Auth::Bearer(token) => request.bearer_auth(token),
            Auth::Device => {
                let now = self.clock_now();
                request
                    .header("X-Device-Id", LAPTOP)
                    .header("X-Device-Timestamp", now.to_string())
                    .header(
                        "X-Device-Signature",
                        sign_device_request(&self.keypair, "GET", path, now, &[]),
                    )
            }
        };
        let response = request.send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    fn clock_now(&self) -> u64 {
        use vigil_server::clock::ServerClock;
        self.clock.now_unix_ts()
    }

    fn digests_sent(&self) -> Vec<AlertMessage> {
        self.memory
            .snapshot()
            .into_iter()
            .filter(|alert| alert.kind.as_str() == "WEEKLY_TIME_USE_DIGEST")
            .collect()
    }

    fn audit_actions(&self) -> Vec<String> {
        self.state
            .db
            .list_audit_log(200)
            .expect("audit")
            .into_iter()
            .map(|entry| entry.action)
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Bearer(&'a str),
    Device,
}

const MOD_PATH: &str = "/api/v1/mod/users/usr_sam/time-use";
const USER_PATH: &str = "/api/v1/user/usr_sam/time-use";

#[tokio::test]
async fn only_the_user_their_devices_and_assigned_moderators_may_read_it() {
    let h = harness(0).await;
    assert_eq!(
        h.get(MOD_PATH, Auth::Bearer("mod_ally")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        h.get(USER_PATH, Auth::Bearer("session_usr_sam")).await.0,
        StatusCode::OK
    );
    assert_eq!(h.get(USER_PATH, Auth::Device).await.0, StatusCode::OK);

    for (path, auth, status) in [
        (MOD_PATH, Auth::None, StatusCode::UNAUTHORIZED),
        (
            MOD_PATH,
            Auth::Bearer("mod_stranger"),
            StatusCode::FORBIDDEN,
        ),
        (
            MOD_PATH,
            Auth::Bearer("session_usr_sam"),
            StatusCode::UNAUTHORIZED,
        ),
        (USER_PATH, Auth::None, StatusCode::UNAUTHORIZED),
        (
            USER_PATH,
            Auth::Bearer("session_usr_alex"),
            StatusCode::FORBIDDEN,
        ),
        (
            USER_PATH,
            Auth::Bearer("mod_ally"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/api/v1/user/usr_alex/time-use",
            Auth::Device,
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(h.get(path, auth).await.0, status, "{path}");
    }

    let viewed: Vec<_> = h
        .state
        .db
        .list_audit_log(50)
        .expect("audit")
        .into_iter()
        .filter(|entry| entry.action == "USER_TIME_USE_VIEWED")
        .map(|entry| (entry.actor_type, entry.target_id))
        .collect();
    assert_eq!(viewed.len(), 3);
    assert!(
        viewed
            .iter()
            .all(|(_, target)| target.as_deref() == Some(SAM))
    );
}

#[tokio::test]
async fn a_moderator_needs_the_session_in_a_header() {
    let h = harness(0).await;
    let response = h
        .http
        .get(format!("{}{MOD_PATH}", h.base_url))
        .header("Cookie", "vigil_session=mod_ally")
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_week_shows_unknown_days_outliers_gaps_and_no_limits() {
    let h = harness(0).await;
    h.seed_usage();
    let week = h
        .state
        .db
        .weekly_time_use(SAM, Some(20_807), MONDAY + HOUR)
        .expect("week")
        .expect("user");

    assert_eq!(
        (week.from.as_str(), week.to.as_str()),
        ("2026-12-14", "2026-12-20")
    );
    assert_eq!(week.baseline_days, 10);
    let tuesday = week.days[1].categories.as_ref().expect("reported");
    assert_eq!(tuesday["social"], 4 * HOUR, "both devices are added up");
    assert_eq!(
        week.days[2].categories, None,
        "nothing reported is unknown, not zero"
    );
    assert_eq!(
        week.outliers,
        ["Tuesday: 4h 0m social, about four times your usual"]
    );
    assert_eq!((week.limits_reached, week.limits_overridden), (None, None));

    let json = serde_json::to_value(&week).expect("json");
    assert_eq!(json["days"][2]["categories"], Value::Null);
    assert_eq!(json["limits_reached"], Value::Null);
}

#[tokio::test]
async fn the_week_names_the_signed_limits_and_says_unknown_for_a_policy_it_cannot_read() {
    let h = harness(0).await;
    let limits = json!([{"id": "social", "apps": ["category:social"],
                         "daily_budget_minutes": 90, "mode": "soft"}]);
    let mut bundle = serde_json::to_value(build_starter_policy(
        StarterProfileKind::Standard,
        "pol",
        SAM,
        None,
        MONDAY,
        30,
    ))
    .expect("json");
    bundle["apps"]["limits"] = limits.clone();
    let store = |id: &str, device_id: Option<&str>, version, payload_jcs: String| {
        h.state
            .db
            .insert_policy(&PolicyRecord {
                id: id.to_owned(),
                user_id: SAM.to_owned(),
                device_id: device_id.map(str::to_owned),
                version,
                payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: "mod_ally".to_owned(),
                signature_b64: String::new(),
                created_at: MONDAY,
            })
            .expect("policy");
    };
    let signed = async || {
        let (status, week) = h.get(MOD_PATH, Auth::Bearer("mod_ally")).await;
        assert_eq!(status, StatusCode::OK);
        let of = |id: &str| {
            let device = week["signed_limits"]
                .as_array()
                .expect("devices")
                .iter()
                .find(|device| device["device_id"] == id)
                .expect("device");
            (device["policy_version"].clone(), device["limits"].clone())
        };
        (of(LAPTOP), of(PHONE))
    };

    let none = (Value::Null, Value::Null);
    assert_eq!(signed().await, (none.clone(), none));

    store("pol_all", None, 1, bundle.to_string());
    store("pol_phone", Some(PHONE), 2, "not a policy".to_owned());
    assert_eq!(
        signed().await,
        ((json!(1), limits), (json!(2), Value::Null))
    );
}

#[tokio::test]
async fn the_week_names_apps_without_a_category_to_the_ally_but_not_in_the_alert() {
    let h = harness(0).await;
    h.seed_usage();
    let store = |device_id: &str, bucket_start: u64, app: &str, category: &str, secs: u64| {
        let report = serde_json::from_value(json!({ "records": [{
            "start_unix_ts": bucket_start,
            "utc_offset_min": 0,
            "foreground_seconds": secs,
            "attributes": { "vigil.app.id": app, "vigil.app.category": category },
        }], "events": [] }))
        .expect("report");
        h.state
            .db
            .in_transaction(|tx| tx.store_usage(device_id, &report, 0, MONDAY))
            .expect("usage");
    };
    let evening = WEEK_START + 20 * HOUR;
    store(LAPTOP, evening, "org.example.Feed", "uncategorized", 600);
    store(
        PHONE,
        evening + DAY,
        "org.example.Feed",
        "uncategorized",
        300,
    );
    store(LAPTOP, evening + DAY, "vlc", "video", 900);
    store(LAPTOP, evening - 7 * DAY, "last-week", "uncategorized", 900);
    for n in 0..MAX_UNCATEGORIZED_APPS {
        let app = format!("app{n}");
        store(LAPTOP, evening + 2 * DAY, &app, "uncategorized", 60);
    }

    let week = h
        .state
        .db
        .weekly_time_use(SAM, Some(20_807), MONDAY + HOUR)
        .expect("week")
        .expect("user");
    assert_eq!(week.uncategorized_apps.len(), MAX_UNCATEGORIZED_APPS);
    assert_eq!(week.uncategorized_apps_not_shown, 1);
    assert_eq!(week.uncategorized_apps[0].app_id, "org.example.Feed");
    assert_eq!(week.uncategorized_apps[0].foreground_seconds, 900);
    let named = |id: &str| week.uncategorized_apps.iter().any(|app| app.app_id == id);
    assert!(!named("vlc") && !named("last-week"));
    assert!(!digest_text(&week).contains("org.example"));
}

#[tokio::test]
async fn a_day_says_how_much_of_it_was_not_measured() {
    let h = harness(0).await;
    let day = |n: u64| WEEK_START + n * DAY;
    let hours = |device: &str, hours: &[(u64, u64)]| {
        let hours: Vec<Value> = hours
            .iter()
            .map(|(start, unread)| {
                json!({ "start_unix_ts": start, "utc_offset_min": 0, "unread_seconds": unread })
            })
            .collect();
        let report = serde_json::from_value(json!({ "hours": hours })).expect("report");
        let stored = h
            .state
            .db
            .in_transaction(|tx| tx.store_usage(device, &report, 0, MONDAY));
        stored.expect("store");
    };
    // Monday was measured, Tuesday in part, on Wednesday only one of two devices says, and on Thursday nothing
    // could be read.
    for n in 0..3 {
        h.store(LAPTOP, day(n), "social", 2);
    }
    h.store(PHONE, day(2), "video", 1);
    hours(LAPTOP, &[(day(0), 0), (day(0) + HOUR, 0)]);
    hours(
        LAPTOP,
        &[(day(1), 0), (day(1) + HOUR, 0), (day(1) + 2 * HOUR, 600)],
    );
    hours(LAPTOP, &[(day(1) + 2 * HOUR, 500), (day(1) + 3 * HOUR, 60)]);
    hours(LAPTOP, &[(day(2), 0), (day(2) + HOUR, 0)]);
    hours(LAPTOP, &[(day(3), 3_600)]);
    hours(PHONE, &[(day(3), 1_800)]);

    let week = h.state.db.weekly_time_use(SAM, Some(20_807), MONDAY + HOUR);
    let week = week.expect("week").expect("user");
    let found: Vec<_> = week.days[..5]
        .iter()
        .map(|d| {
            (
                d.categories.is_some(),
                d.unread_seconds,
                d.unread_not_stated,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (true, Some(0), false),
            (true, Some(660), false),
            (true, Some(0), true),
            (false, Some(5_400), false),
            (false, None, false),
        ]
    );
}

#[tokio::test]
async fn a_day_says_how_much_of_it_only_a_browser_reported() {
    let h = harness(0).await;
    let browser = "web-browser";
    h.store(LAPTOP, WEEK_START, "video", 2);
    h.store_for(browser, LAPTOP, WEEK_START + DAY, "video", 2);
    h.store_for(browser, PHONE, WEEK_START + DAY, "browsers", 1);
    h.store(LAPTOP, WEEK_START + DAY + 2 * HOUR, "video", 1);
    // Before the week.
    h.store_for(browser, LAPTOP, WEEK_START - DAY, "video", 1);

    let week = h.state.db.weekly_time_use(SAM, Some(20_807), MONDAY + HOUR);
    let week = week.expect("week").expect("user");
    let found: Vec<_> = week.days[..3]
        .iter()
        .map(|d| {
            let total = d.categories.as_ref().map(|c| c.values().sum::<u64>());
            (total, d.browser_reported_seconds)
        })
        .collect();
    assert_eq!(
        found,
        [
            (Some(2 * HOUR), Some(0)),
            (Some(4 * HOUR), Some(3 * HOUR)),
            (None, None),
        ]
    );
    let shown = serde_json::to_string(&week).expect("json");
    assert!(
        !shown.contains(browser),
        "the summary does not name the browser"
    );
}

#[tokio::test]
async fn a_user_without_measured_time_has_the_calendar_of_where_they_are() {
    let h = harness(0).await;
    // At UTC+10 it is already Tuesday.
    let now = MONDAY + 15 * HOUR;
    let hour = json!({ "start_unix_ts": now - HOUR, "utc_offset_min": 600, "unread_seconds": 90 });
    let report = serde_json::from_value(json!({ "hours": [hour] })).expect("report");
    let stored = h
        .state
        .db
        .in_transaction(|tx| tx.store_usage(LAPTOP, &report, 0, now));
    stored.expect("store");
    let week = h.state.db.weekly_time_use(SAM, None, now);
    let week = week.expect("week").expect("user");
    assert_eq!(week.utc_offset_min, 600);
    let today = week.days.last().expect("today");
    assert_eq!(
        (today.weekday.as_str(), today.unread_seconds),
        ("Tuesday", Some(90))
    );
}

#[tokio::test]
async fn a_day_with_a_gap_is_incomplete() {
    let h = harness(0).await;
    h.seed_usage();
    let week = h
        .state
        .db
        .weekly_time_use(SAM, Some(20_807), MONDAY + HOUR)
        .expect("week")
        .expect("user");
    let incomplete: Vec<_> = week
        .days
        .iter()
        .filter(|day| day.incomplete)
        .map(|day| day.weekday.as_str())
        .collect();
    assert_eq!(incomplete, ["Thursday"]);
    assert_eq!(week.silence.gap_count, 1);
    assert_eq!(week.silence.silent_sec, 2 * HOUR);
}

#[tokio::test]
async fn the_digest_goes_out_once_a_week_with_categories_only() {
    let h = harness(0).await;
    h.seed_usage();

    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 1);
    let sent = h.digests_sent();
    assert_eq!(sent.len(), 1, "Alex has no device, so no digest");
    assert_eq!(sent[0].user_id, SAM);
    assert_eq!(sent[0].severity, TelemetrySeverity::Info);
    assert!(sent[0].body.contains("Tuesday 2026-12-15: social 4h 0m"));
    assert!(
        sent[0]
            .body
            .contains("Wednesday 2026-12-16: unknown, no usage reported")
    );
    assert!(!sent[0].body.contains("some.app"));
    assert_eq!(
        sent[0].metadata,
        json!({ "from": "2026-12-14", "to": "2026-12-20" })
    );

    h.clock.advance(6 * DAY);
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 0);
    assert_eq!(h.digests_sent().len(), 1, "not again in the same week");

    h.clock.advance(DAY);
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 1);
    assert_eq!(h.digests_sent().len(), 2, "the next week");
    assert!(h.audit_actions().iter().any(|a| a == "WEEKLY_DIGEST_SENT"));
}

#[tokio::test]
async fn a_server_that_was_down_sends_the_weeks_it_missed() {
    let h = harness(0).await;
    send_weekly_digests(&h.state).await.expect("send");
    h.clock.advance(14 * DAY);
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 2);
    let weeks: Vec<_> = h
        .digests_sent()
        .iter()
        .map(|alert| alert.metadata["to"].clone())
        .collect();
    assert_eq!(weeks, ["2026-12-20", "2026-12-27", "2027-01-03"]);
}

#[tokio::test]
async fn a_failed_delivery_is_tried_again_only_where_it_failed() {
    let h = harness(1).await;
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 0);
    assert_eq!(h.digests_sent().len(), 1);
    assert_eq!(h.flaky.sent.load(Ordering::SeqCst), 0);
    assert!(
        h.audit_actions()
            .iter()
            .any(|a| a == "WEEKLY_DIGEST_DELIVERY_FAILED")
    );

    h.clock.advance(WEEKLY_DIGEST_RETRY_SECS - 1);
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 0);
    h.clock.advance(1);
    assert_eq!(send_weekly_digests(&h.state).await.expect("send"), 1);
    assert_eq!(h.flaky.sent.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.digests_sent().len(),
        1,
        "a channel that has it gets it once"
    );
}

#[tokio::test]
async fn a_digest_that_never_gets_through_is_recorded_as_not_sent() {
    let h = harness(usize::MAX).await;
    send_weekly_digests(&h.state).await.expect("send");
    h.clock.advance(WEEKLY_DIGEST_GIVE_UP_SECS);
    send_weekly_digests(&h.state).await.expect("send");
    assert!(
        h.audit_actions()
            .iter()
            .any(|a| a == "WEEKLY_DIGEST_NOT_SENT")
    );
}
