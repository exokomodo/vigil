//! A person's time by day and week, and their goals: only the person gets to either, a day that was not measured in full
//! never counts as a goal met, and no answer or alert tells an ally that there is a goal.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::end_dates::delete_on_schedule;
use vigil_server::holds::{EndStatements, HoldKind, end_as_operator, set_as_operator};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::operators::create_operator;
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
/// 2026-12-21 00:00 UTC, a Monday.
const MONDAY: u64 = 1_797_811_200;
/// Thursday at noon.
const NOW: u64 = MONDAY + 3 * DAY + 12 * HOUR;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const ALLY: &str = "mod_ally";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    keypair: DeviceKeypair,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("create");
    let keypair = DeviceKeypair::generate();
    let enrolled = MONDAY - 20 * DAY;
    db.create_moderator(ALLY, ALLY, ALLY, &random(), ALLY, ALLY, enrolled)
        .expect("moderator");
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, enrolled).expect("user");
    }
    db.assign_moderator(ALLY, SAM, "primary", enrolled)
        .expect("assign");
    let clock = Arc::new(ManualServerClock::new(NOW));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    let h = Harness {
        state,
        clock,
        notifier,
        keypair,
        path,
        _dir: dir,
    };
    h.enroll(LAPTOP, enrolled);
    h
}

fn number(value: u64) -> i64 {
    i64::try_from(value).expect("number")
}

impl Harness {
    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn enroll(&self, device: &str, at: u64) {
        self.state
            .db
            .create_device(&NewDevice {
                id: device,
                user_id: SAM,
                name: device,
                platform: "linux",
                device_pk_b64: &self.keypair.public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: 3_600,
                enrolled_at: at,
            })
            .expect("device");
    }

    /// Hours of `device` from `start` on, each with this UTC offset, and a report that arrived now.
    fn hours(&self, device: &str, start: u64, count: u64, offset: i32) {
        let conn = self.sql();
        for bucket in (0..count).map(|n| number(start + n * HOUR)) {
            let day = (bucket + i64::from(offset) * 60).div_euclid(86_400);
            conn.execute(
                "INSERT INTO usage_hours VALUES (?1, ?2, ?3, ?4, 0)",
                params![device, bucket, offset, day],
            )
            .expect("hour");
        }
        conn.execute(
            "INSERT OR REPLACE INTO usage_status VALUES (?1, ?2, 0)",
            params![device, number(self.state.clock.now_unix_ts())],
        )
        .expect("status");
    }

    fn time(&self, device: &str, start: u64, offset: i32, category: &str, secs: u32) {
        let day = (number(start) + i64::from(offset) * 60).div_euclid(86_400);
        self.sql()
            .execute(
                "INSERT INTO usage_records VALUES (?1, ?2, 'app', '', ?3, ?4, ?5, ?6)",
                params![device, number(start), category, offset, day, secs],
            )
            .expect("time");
    }

    fn session(&self, caller: &str) -> String {
        let session = random();
        let (db, now) = (&self.state.db, self.state.clock.now_unix_ts());
        if caller == ALLY {
            db.create_moderator_session(&session, caller, now, now + HOUR)
        } else {
            db.create_user_session(&session, caller, now, now + HOUR)
        }
        .expect("session");
        session
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = build_app(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        self.send(request.body(Body::from(body.to_string())).expect("request"))
            .await
    }

    async fn trends(&self) -> Value {
        let session = self.session(SAM);
        let (status, trends) = self
            .call(
                Some(&session),
                Method::GET,
                "user/usr_sam/trends",
                &Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        trends
    }

    async fn set_goal(&self, category: &str, minutes: u32) -> (StatusCode, Value) {
        let session = self.session(SAM);
        let body = json!({ "app_category": category, "daily_minutes": minutes });
        self.call(Some(&session), Method::POST, "user/usr_sam/goals", &body)
            .await
    }

    async fn remove_goal(&self, id: &str) -> (StatusCode, Value) {
        let session = self.session(SAM);
        let path = format!("user/usr_sam/goals/{id}");
        self.call(Some(&session), Method::DELETE, &path, &Value::Null)
            .await
    }

    fn count(&self, table: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }
}

fn states(week: &Value) -> Vec<&str> {
    let days = week["days"].as_array().expect("days");
    days.iter()
        .map(|day| day["state"].as_str().expect("state"))
        .collect()
}

fn outcomes(trends: &Value) -> Vec<&str> {
    let days = trends["goals"][0]["days"].as_array().expect("days");
    days.iter()
        .map(|day| day["outcome"].as_str().expect("outcome"))
        .collect()
}

async fn outcomes_of(h: &Harness) -> Vec<String> {
    let trends = h.trends().await;
    outcomes(&trends).into_iter().map(str::to_owned).collect()
}

#[tokio::test]
async fn only_the_persons_own_session_opens_trends_and_goals() {
    let h = harness();
    let (_, goal) = h.set_goal("social", 60).await;
    let goal_path = format!("user/usr_sam/goals/{}", goal["id"].as_str().expect("id"));
    let body = json!({ "app_category": "social", "daily_minutes": 5 });
    let routes = [
        (Method::GET, "user/usr_sam/trends"),
        (Method::POST, "user/usr_sam/goals"),
        (Method::DELETE, goal_path.as_str()),
    ];
    let password_file = h.path.with_file_name("operator-password");
    create_operator(&h.state.db, "robin", &password_file, NOW).expect("operator");
    let password = std::fs::read_to_string(&password_file).expect("password");
    let login = json!({ "name": "robin", "password": password.trim() });
    let (_, signed_in) = h.call(None, Method::POST, "operator/login", &login).await;
    let operator = signed_in["token"].as_str().expect("operator's token");
    let expired = random();
    h.state
        .db
        .create_user_session(&expired, SAM, NOW - DAY, NOW - 1)
        .expect("session");
    for (method, path) in routes {
        let another = h.session(ALEX);
        let (status, _) = h.call(Some(&another), method.clone(), path, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for refused in [
            None,
            Some(h.session(ALLY).as_str()),
            Some(operator),
            Some(&expired),
        ] {
            let (status, _) = h.call(refused, method.clone(), path, &body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        // A device of the person is not the person.
        let uri = format!("/api/v1/{path}");
        let bytes = body.to_string().into_bytes();
        let signature = sign_device_request(&h.keypair, method.as_str(), &uri, NOW, &bytes);
        let request = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", NOW)
            .header("X-Device-Signature", signature)
            .body(Body::from(bytes))
            .expect("request");
        assert_eq!(h.send(request).await.0, StatusCode::UNAUTHORIZED);
    }
    let trends = h.trends().await;
    assert_eq!(trends["goals"][0]["daily_minutes"], 60);

    // Another person cannot remove the goal through their own path either.
    let another = h.session(ALEX);
    let path = goal_path.replace(SAM, ALEX);
    let (status, _) = h
        .call(Some(&another), Method::DELETE, &path, &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.count("habit_goals"), 1);
}

#[tokio::test]
async fn days_that_were_not_measured_in_full_are_never_a_goal_met() {
    let h = harness();
    h.clock.set(MONDAY - 14 * DAY + HOUR);
    h.set_goal("social", 60).await;
    h.clock.set(NOW);
    // The week before: all of it. This week: Monday in full, Tuesday with a silent period, nothing on Wednesday.
    h.hours(LAPTOP, MONDAY - 7 * DAY, 9 * 24, 0);
    h.hours(LAPTOP, MONDAY + 3 * DAY, 11, 0);
    h.time(LAPTOP, MONDAY - 7 * DAY, 0, "social", 3_600);
    h.time(LAPTOP, MONDAY - 7 * DAY + HOUR, 0, "social", 1_200);
    h.time(LAPTOP, MONDAY + HOUR, 0, "social", 3_600);
    h.time(LAPTOP, MONDAY + DAY, 0, "social", 60);
    h.sql()
        .execute(
            "INSERT INTO gaps (device_id, kind, started_at, ended_at, detected_at, after_seq)
             VALUES (?1, 'silence', ?2, ?3, ?3, 1)",
            params![
                LAPTOP,
                number(MONDAY + DAY + 5 * HOUR),
                number(MONDAY + DAY + 7 * HOUR)
            ],
        )
        .expect("gap");

    let trends = h.trends().await;
    let weeks = trends["weeks"].as_array().expect("weeks");
    assert_eq!(weeks.len(), 4);
    assert_eq!(weeks[0]["from"], "2026-12-21");
    assert_eq!(
        states(&weeks[0]),
        [
            "full", "partial", "unknown", "today", "future", "future", "future"
        ]
    );
    assert_eq!(states(&weeks[1]), ["full"; 7]);
    assert_eq!(states(&weeks[2]), ["unknown"; 7]);
    assert_eq!(weeks[0]["days"][2]["categories"], Value::Null);
    // Measured, without any time in an app.
    assert_eq!(weeks[1]["days"][3]["categories"], json!({}));
    assert_eq!(
        weeks[0]["change"],
        json!({ "days": 2, "incomplete": true, "categories": { "social": 3_660 - 4_800 } })
    );
    assert_eq!(weeks[1]["change"], Value::Null);

    let outcomes = outcomes(&trends);
    assert_eq!(outcomes[..7], ["unknown"; 7]);
    assert_eq!(outcomes[7], "over");
    assert_eq!(outcomes[8..14], ["met"; 6]);
    assert_eq!(outcomes[14..], ["met", "within", "unknown", "today"]);
    // A device that slept: time for a few hours, and no report for the others.
    h.hours(LAPTOP, MONDAY + 2 * DAY + 8 * HOUR, 5, 0);
    assert_eq!(outcomes_of(&h).await[16], "unknown");
    h.time(LAPTOP, MONDAY + 2 * DAY + 8 * HOUR, 0, "video", 9_000);
    assert_eq!(outcomes_of(&h).await[16], "within");
    let days = &h.trends().await["weeks"][0]["days"];
    assert_eq!(days[2]["hours_measured"], 5);
    assert_eq!(days[0]["hours_measured"], 24);
    assert_eq!(days[4]["hours_measured"], Value::Null);
    h.time(LAPTOP, MONDAY + 2 * DAY + 9 * HOUR, 0, "social", 3_601);
    assert_eq!(outcomes_of(&h).await[16], "over");
}

#[tokio::test]
async fn every_enrolled_device_has_to_measure_a_day() {
    let h = harness();
    h.hours(LAPTOP, MONDAY, 48, 0);
    assert_eq!(states(&h.trends().await["weeks"][0])[..2], ["full"; 2]);
    // Enrolled on Tuesday, and it never reported time.
    h.enroll(PHONE, MONDAY + DAY + 12 * HOUR);
    let trends = h.trends().await;
    assert_eq!(states(&trends["weeks"][0])[..2], ["full", "unknown"]);
    assert_eq!(trends["devices_without_reports"], json!([PHONE]));
}

#[tokio::test]
async fn devices_in_different_time_zones_each_have_their_own_midnight() {
    let h = harness();
    h.enroll(PHONE, MONDAY - 20 * DAY);
    // Monday of the laptop in UTC, and of the phone nine hours further east.
    h.hours(LAPTOP, MONDAY, 24, 0);
    h.hours(PHONE, MONDAY - 9 * HOUR, 24, 540);
    h.time(LAPTOP, MONDAY + 23 * HOUR, 0, "video", 600);
    h.time(PHONE, MONDAY - 9 * HOUR, 540, "video", 900);
    let trends = h.trends().await;
    assert_eq!(states(&trends["weeks"][0])[0], "full");
    assert_eq!(trends["weeks"][0]["days"][0]["categories"]["video"], 1_500);

    // Without the last hour of the phone's day it is not measured in full.
    h.sql()
        .execute(
            "DELETE FROM usage_hours WHERE device_id = ?1 AND bucket_start = ?2",
            params![PHONE, number(MONDAY + 14 * HOUR)],
        )
        .expect("delete");
    assert_eq!(states(&h.trends().await["weeks"][0])[0], "partial");
}

#[tokio::test]
async fn the_last_hour_of_a_day_counts_only_when_a_report_came_after_midnight() {
    let h = harness();
    h.clock.set(MONDAY + DAY - HOUR / 2);
    h.hours(LAPTOP, MONDAY, 24, 0);
    h.clock.set(MONDAY + DAY + 60);
    assert_eq!(states(&h.trends().await["weeks"][0])[0], "unknown");
    h.hours(LAPTOP, MONDAY + DAY, 1, 0);
    assert_eq!(states(&h.trends().await["weeks"][0])[0], "full");
}

#[tokio::test]
async fn nothing_from_before_the_end_date_is_shown() {
    let h = harness();
    h.hours(LAPTOP, MONDAY - 14 * DAY, 24, 0);
    h.time(LAPTOP, MONDAY - 14 * DAY, 0, "social", 60);
    assert_eq!(h.trends().await["weeks"].as_array().map(Vec::len), Some(4));
    h.clock.advance(60 * DAY);
    let trends = h.trends().await;
    let weeks = trends["weeks"].as_array().expect("weeks");
    let kept_from = trends["kept_from"].as_str().expect("date");
    assert!(
        weeks
            .iter()
            .all(|week| week["from"].as_str() >= Some(kept_from))
    );
}

#[tokio::test]
async fn a_goal_can_be_changed_and_a_wrong_one_is_refused() {
    let h = harness();
    let (status, first) = h.set_goal("social", 60).await;
    assert_eq!(status, StatusCode::CREATED);
    h.clock.advance(DAY);
    let (_, second) = h.set_goal("social", 30).await;
    // It is the same goal, so the days so far still count.
    assert_eq!(
        (&second["id"], &second["set_at"]),
        (&first["id"], &first["set_at"])
    );
    assert_eq!(second["daily_minutes"], 30);
    for (category, minutes) in [("social", 0), ("social", 1_441), ("nothing-known", 60)] {
        assert_eq!(
            h.set_goal(category, minutes).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let id = first["id"].as_str().expect("id");
    // The console reads every answer as JSON, so an empty one would look like a failure there.
    let removed = (StatusCode::OK, json!({ "removed": true }));
    assert_eq!(h.remove_goal(id).await, removed);
    assert_eq!(h.remove_goal(id).await.0, StatusCode::NOT_FOUND);
    assert_eq!(h.trends().await["goals"], json!([]));
}

#[tokio::test]
async fn no_ally_learns_of_a_goal() {
    let h = harness();
    h.hours(LAPTOP, MONDAY, 24, 0);
    h.time(LAPTOP, MONDAY, 0, "gambling", 3_600);
    let (_, goal) = h.set_goal("gambling", 7).await;
    h.set_goal("gambling", 11).await;
    h.trends().await;
    let id = goal["id"].as_str().expect("id");
    let ally = h.session(ALLY);
    for path in [
        "mod/audit",
        "mod/dashboard",
        "mod/users/usr_sam/digest",
        "mod/users/usr_sam/time-use",
        "mod/users/usr_sam/weekly-reviews",
        "mod/users/usr_sam/usage",
    ] {
        let (status, answer) = h.call(Some(&ally), Method::GET, path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let text = answer.to_string();
        assert!(
            !text.contains(id) && !text.contains("GOAL") && !text.contains("daily_minutes"),
            "{path}"
        );
    }
    assert_eq!(h.notifier.snapshot().len(), 0);

    // The entries are in the log, and say neither the category nor the minutes.
    let audit = h.state.db.list_audit_log(100).expect("audit");
    let about: Vec<_> = audit.iter().filter(|e| e.action.contains("GOAL")).collect();
    assert_eq!(about.len(), 3);
    assert!(about.iter().all(|e| e.action.starts_with("HIDDEN_")));
    assert!(about.iter().all(|e| !e.details_json.contains("gambling")));
}

#[tokio::test]
async fn a_hold_keeps_a_goal_that_was_changed_or_removed() {
    let h = harness();
    let (_, goal) = h.set_goal("social", 60).await;
    let id = goal["id"].as_str().expect("id");
    h.set_goal("social", 50).await;
    assert_eq!(h.count("kept_rows"), 0);
    let hold = set_as_operator(&h.state.db, SAM, HoldKind::Case, NOW).expect("hold");
    h.set_goal("social", 40).await;
    // The same minutes again change nothing.
    h.set_goal("social", 40).await;
    assert_eq!(h.remove_goal(id).await.0, StatusCode::OK);
    assert_eq!(h.count("habit_goals"), 0);
    let kept: Vec<i64> = h
        .sql()
        .prepare(
            "SELECT json_extract(row_json, '$.daily_minutes') FROM kept_rows
              WHERE source = 'habit_goals' AND user_id = 'usr_sam' ORDER BY id",
        )
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(kept, [50, 40]);

    end_as_operator(&h.state.db, &hold.id, EndStatements::default(), NOW).expect("end");
    h.clock.advance(31 * DAY);
    assert!(delete_on_schedule(&h.state));
    assert_eq!(h.count("kept_rows"), 0);
}
