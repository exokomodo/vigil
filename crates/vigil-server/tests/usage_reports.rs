//! Usage in heartbeats: it is counted once, cannot harm the heartbeat, is deleted in time, and is shown only
//! to the user and their moderators.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HEARTBEAT_DOMAIN_PREFIX, OfflineSecret, sign_device_request, to_canonical_string,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, sha256_hex};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::usage::prune_usage;
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// 2026-12-20 08:00 UTC, a Sunday.
const T0: u64 = 1_797_753_600;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const ALEX_DEVICE: &str = "dev_alex";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
    db_path: PathBuf,
    _dir: tempfile::TempDir,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn seed(db: &Database, keypair: &DeviceKeypair) {
    for id in ["mod_ally", "mod_viewer", "mod_stranger"] {
        let password = Uuid::new_v4().to_string();
        db.create_moderator(id, id, id, &password, id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + DAY)
            .expect("session");
    }
    for (user, devices) in [(SAM, vec![LAPTOP, PHONE]), (ALEX, vec![ALEX_DEVICE])] {
        db.create_user(user, user, None, T0).expect("user");
        db.create_user_session(&session(user), user, T0, T0 + DAY)
            .expect("session");
        for id in devices {
            db.create_device(&NewDevice {
                id,
                user_id: user,
                name: id,
                platform: "linux",
                device_pk_b64: &keypair.public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
        }
    }
    db.assign_moderator("mod_ally", SAM, "primary", T0)
        .expect("assign");
    db.assign_moderator("mod_viewer", SAM, "viewer", T0)
        .expect("assign");
    db.assign_moderator("mod_stranger", ALEX, "primary", T0)
        .expect("assign");
}

fn harness_with(retention_days: u32, prepare: impl FnOnce(&PathBuf)) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    let keypair = DeviceKeypair::generate();
    seed(
        &Database::open(&db_path, generate_master_key()).expect("create"),
        &keypair,
    );
    prepare(&db_path);
    let clock = Arc::new(ManualServerClock::new(T0));
    let mut state = AppState::new(Database::open(&db_path, generate_master_key()).expect("open"))
        .with_usage_retention_days(retention_days);
    state.clock = clock.clone();
    let state = Arc::new(state);
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        keypair,
        db_path,
        _dir: dir,
    }
}

fn harness() -> Harness {
    harness_with(90, |_| {})
}

fn record(start: u64, offset: i32, category: &str, app: &str, seconds: u32) -> Value {
    json!({
        "start_unix_ts": start,
        "utc_offset_min": offset,
        "foreground_seconds": seconds,
        "attributes": { "vigil.app.id": app, "vigil.app.category": category },
    })
}

fn website(start: u64, domain: &str, seconds: u32) -> Value {
    let mut record = record(start, 0, "browsers", "firefox", seconds);
    record["attributes"]["url.registered_domain"] = domain.into();
    record
}

fn limit_event(digit: char, ts: u64) -> Value {
    json!({
        "event_id": format!("evt_{}", digit.to_string().repeat(32)),
        "ts": ts,
        "utc_offset_min": 0,
        "name": "vigil.limit.reached",
        "attributes": { "vigil.app.category": "social" },
    })
}

fn tamper_event(id: &str, kind: &str) -> Value {
    json!({ "event_id": id, "ts": T0, "severity": "HIGH_TAMPER", "kind": kind, "metadata": {} })
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn device_request(
        &self,
        device: &str,
        method: &str,
        path: &str,
        query: &str,
        body: Vec<u8>,
    ) -> Request<Body> {
        let signature = sign_device_request(&self.keypair, method, path, T0, &body);
        Request::builder()
            .method(method)
            .uri(format!("{path}{query}"))
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request")
    }

    async fn heartbeat(
        &self,
        device: &str,
        seq: u64,
        events: &[Value],
        usage: Option<Value>,
    ) -> (StatusCode, Value) {
        let heartbeat = self.signed_heartbeat(device, seq, events, usage);
        self.post_heartbeat(device, &heartbeat).await
    }

    /// A heartbeat as any client could sign it, whatever `usage` is. Without it, this is what a daemon up
    /// to 0.2.0 sends.
    fn signed_heartbeat(
        &self,
        device: &str,
        seq: u64,
        events: &[Value],
        usage: Option<Value>,
    ) -> Value {
        let mut heartbeat = json!({
            "device_id": device,
            "seq": seq,
            "device_unix_ts": T0,
            "monotonic_uptime_sec": 100,
            "active_policy_version": 0,
            "active_policy_sha256": "",
            "platform": "linux",
            "os_version": "6.12",
            "client_version": "0.2.0",
            "protection_tier": "TIER_2_HARDENED",
            "health_flags": {
                "dns_proxy_active": true,
                "network_filter_active": true,
                "device_owner_or_mdm_active": true,
                "clock_verified": true,
                "local_ai_state": "disabled",
            },
            "counters_since_last": {
                "dns_queries_total": 0,
                "dns_blocked": 0,
                "sni_blocked": 0,
                "bypass_attempts_blocked": 0,
            },
            "events": events,
        });
        if let Some(usage) = usage {
            heartbeat["usage"] = usage;
        }
        let canonical = to_canonical_string(&heartbeat).expect("canonical");
        let digest = sha256_hex(canonical.as_bytes());
        let mut message = HEARTBEAT_DOMAIN_PREFIX.to_vec();
        message.extend(
            (0..32).map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).expect("hex")),
        );
        heartbeat["signature_ed25519"] = self.keypair.sign_raw(&message).into();
        heartbeat
    }

    async fn post_heartbeat(&self, device: &str, heartbeat: &Value) -> (StatusCode, Value) {
        let body = heartbeat.to_string().into_bytes();
        self.send(self.device_request(device, "POST", "/api/v1/heartbeat", "", body))
            .await
    }

    async fn report(&self, device: &str, seq: u64, records: &[Value], events: &[Value]) {
        let usage = json!({ "records": records, "events": events });
        let (status, answer) = self.heartbeat(device, seq, &[], Some(usage)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["usage_schema_version"], 2);
        assert_eq!(answer["reads_limit_reports"], true);
        assert_eq!(answer["reads_denied_app_reports"], true);
        assert_eq!(answer["reads_unnamed_connections"], true);
    }

    async fn get(&self, token: Option<&str>, path: &str) -> (StatusCode, Value) {
        let mut request = Request::builder().uri(format!("/api/v1/{path}"));
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn usage(&self, query: &str) -> Value {
        let path = format!("mod/users/{SAM}/usage{query}");
        let (status, usage) = self.get(Some(&session("mod_ally")), &path).await;
        assert_eq!(status, StatusCode::OK, "{usage}");
        usage
    }

    async fn seconds(&self, query: &str) -> Vec<(String, String, String, u64)> {
        let usage = self.usage(query).await;
        let text = |total: &Value, field: &str| total[field].as_str().expect("text").to_owned();
        usage["totals"]
            .as_array()
            .expect("totals")
            .iter()
            .map(|t| {
                (
                    text(t, "day"),
                    text(t, "device_id"),
                    text(t, "app_category"),
                    t["foreground_seconds"].as_u64().expect("seconds"),
                )
            })
            .collect()
    }

    /// How much of the laptop's reports was refused.
    async fn refused(&self) -> u64 {
        let usage = self.usage(&format!("?device_id={LAPTOP}")).await;
        usage["devices"][0]["refused_items"]
            .as_u64()
            .expect("number")
    }

    fn count(&self, table: &str) -> u32 {
        let db = rusqlite::Connection::open(&self.db_path).expect("open");
        db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }

    fn sql(&self, statement: &str) {
        let db = rusqlite::Connection::open(&self.db_path).expect("open");
        db.execute_batch(statement).expect("statement");
    }

    fn event_kinds(&self) -> Vec<String> {
        let events = self.state.db.list_tamper_events_for_user(SAM, 100);
        events
            .expect("events")
            .into_iter()
            .map(|e| e.kind)
            .collect()
    }
}

fn row(day: &str, device: &str, category: &str, seconds: u64) -> (String, String, String, u64) {
    (
        day.to_owned(),
        device.to_owned(),
        category.to_owned(),
        seconds,
    )
}

#[tokio::test]
async fn a_repeated_report_is_counted_once_and_a_total_only_grows() {
    let h = harness();
    let hour = T0 - HOUR;
    let games = |seconds| record(hour, 0, "games", "org.example.game", seconds);
    let events = [limit_event('a', T0 - 5)];
    h.report(LAPTOP, 1, &[games(600), games(600)], &events)
        .await;
    h.report(LAPTOP, 2, &[games(600)], &events).await;
    assert_eq!(
        h.seconds("").await,
        [row("2026-12-20", LAPTOP, "games", 600)]
    );

    h.report(LAPTOP, 3, &[games(900)], &[]).await;
    h.report(LAPTOP, 4, &[games(700)], &[]).await;
    assert_eq!(
        h.seconds("").await,
        [row("2026-12-20", LAPTOP, "games", 900)]
    );
    assert_eq!(
        h.usage("").await["events"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(h.refused().await, 0);

    // The other device has its own totals and event IDs.
    h.report(PHONE, 1, &[games(60)], &events).await;
    assert_eq!(h.seconds("").await.len(), 2);
    assert_eq!(h.count("usage_events"), 2);
}

#[tokio::test]
async fn categories_that_share_an_app_id_keep_their_own_time() {
    let h = harness();
    let hour = T0 - HOUR;
    let private = |category, seconds| record(hour, 0, category, "vigil.sensitive", seconds);
    let both = [private("finance", 300), private("health", 500)];
    h.report(LAPTOP, 1, &both, &[]).await;
    h.report(LAPTOP, 2, &both, &[]).await;
    h.report(LAPTOP, 3, &[private("finance", 400)], &[]).await;
    h.report(LAPTOP, 4, &[private("system", 2_701)], &[]).await;
    assert_eq!(h.refused().await, 1, "more than an hour");
    assert_eq!(
        h.seconds("").await,
        [
            row("2026-12-20", LAPTOP, "finance", 400),
            row("2026-12-20", LAPTOP, "health", 500),
        ]
    );
}

#[tokio::test]
async fn the_records_of_an_hour_cannot_add_up_to_more_than_an_hour() {
    let h = harness();
    let hour = T0 - HOUR;
    let first = [
        website(hour, "example.com", 2_000),
        website(hour, "example.org", 1_000),
        record(hour, 0, "browsers", "firefox", 600),
    ];
    h.report(LAPTOP, 1, &first, &[]).await;
    assert_eq!(h.refused().await, 0);
    let more = [
        record(hour, 0, "games", "chess", 1),
        website(hour, "example.com", 2_001),
        record(hour - HOUR, 0, "games", "chess", 1),
    ];
    h.report(LAPTOP, 2, &more, &[]).await;
    assert_eq!(h.refused().await, 2);
    assert_eq!(
        h.seconds("").await,
        [
            row("2026-12-20", LAPTOP, "browsers", 3_600),
            row("2026-12-20", LAPTOP, "games", 1),
        ]
    );
    let usage = h.usage("").await;
    let domains: Vec<_> = usage["apps"]
        .as_array()
        .expect("apps")
        .iter()
        .map(|app| (app["domain"].clone(), app["foreground_seconds"].clone()))
        .collect();
    assert_eq!(
        domains,
        [
            (json!("example.com"), json!(2_000)),
            (json!("example.org"), json!(1_000)),
            (Value::Null, json!(600)),
            (Value::Null, json!(1)),
        ]
    );
}

#[tokio::test]
async fn bad_usage_never_costs_the_heartbeat_or_its_events() {
    let h = harness();
    let good = record(T0 - HOUR, 0, "games", "chess", 5);
    let title = {
        let mut bad = good.clone();
        bad["attributes"]["window.title"] = json!("My diary");
        bad
    };
    let reports = [
        (Value::Null, 1),
        (json!("My diary"), 1),
        (json!([1, 2]), 1),
        (json!({ "records": "My diary", "events": 7 }), 2),
        (json!({ "records": [title, good], "titles": [] }), 2),
        (json!({ "records": vec![good.clone(); 501] }), 1),
        (json!({ "events": [{ "event_id": "My diary" }] }), 1),
    ];
    let mut refused = 0;
    for (i, (usage, bad)) in reports.into_iter().enumerate() {
        let seq = i as u64 + 1;
        let events = [
            tamper_event(&format!("evt_{seq}"), "FIREWALL_RULE_TAMPER"),
            tamper_event(&format!("evt_new_{seq}"), "KIND_FROM_THE_FUTURE"),
        ];
        let events = &events[..=i % 2];
        let stored = h.event_kinds().len();
        let (status, answer) = h.heartbeat(LAPTOP, seq, events, Some(usage)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["usage_schema_version"], 2);
        assert_eq!(h.event_kinds().len(), stored + events.len());
        refused += bad;
        assert_eq!(h.refused().await, refused);
    }
    assert_eq!(h.seconds("").await, [row("2026-12-20", LAPTOP, "games", 5)]);
    h.sql("PRAGMA wal_checkpoint(TRUNCATE)");
    let file = std::fs::read(&h.db_path).expect("database");
    assert!(!file.windows(8).any(|bytes| bytes == b"My diary"));
}

#[tokio::test]
async fn usage_that_cannot_be_stored_does_not_cost_the_heartbeat_and_is_not_confirmed() {
    let h = harness();
    h.sql("DROP TABLE usage_events");
    let usage = json!({
        "records": [record(T0 - HOUR, 0, "games", "chess", 5)],
        "events": [limit_event('a', T0)],
    });
    let events = [tamper_event("evt_1", "FIREWALL_RULE_TAMPER")];
    let (status, answer) = h.heartbeat(LAPTOP, 1, &events, Some(usage)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer.get("usage_schema_version"), None);
    assert_eq!(h.event_kinds(), ["FIREWALL_RULE_TAMPER"]);
    assert_eq!(h.count("heartbeats"), 1);
    assert_eq!(h.count("usage_records"), 0);
}

#[tokio::test]
async fn usage_is_covered_by_the_signature_of_the_heartbeat() {
    let h = harness();
    let report = |seconds| json!({ "records": [record(T0 - HOUR, 0, "games", "chess", seconds)] });
    let signed = h.signed_heartbeat(LAPTOP, 1, &[], Some(report(5)));
    for usage in [report(6), json!("text"), Value::Null] {
        let mut altered = signed.clone();
        altered["usage"] = usage;
        let (status, _) = h.post_heartbeat(LAPTOP, &altered).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let mut without = signed.clone();
    without.as_object_mut().expect("object").remove("usage");
    let (status, _) = h.post_heartbeat(LAPTOP, &without).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.count("heartbeats"), 0);
    let (status, _) = h.post_heartbeat(LAPTOP, &signed).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_heartbeat_from_an_older_daemon_is_accepted_and_says_nothing_about_usage() {
    let h = harness();
    let events = [tamper_event("evt_1", "FIREWALL_RULE_TAMPER")];
    let (status, _) = h.heartbeat(LAPTOP, 1, &events, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.event_kinds(), ["FIREWALL_RULE_TAMPER"]);
    let devices = |usage: &Value| {
        let devices = usage["devices"].as_array().expect("devices").clone();
        let laptop = devices.into_iter().find(|d| d["device_id"] == LAPTOP);
        laptop.expect("laptop")["last_report_at"].clone()
    };
    assert_eq!(devices(&h.usage("").await), Value::Null);

    h.report(LAPTOP, 2, &[], &[]).await;
    let usage = h.usage("").await;
    assert_eq!(devices(&usage), json!(T0));
    assert_eq!(usage["totals"], json!([]));
}

#[tokio::test]
async fn time_belongs_to_the_day_on_the_users_calendar() {
    let h = harness();
    // Sunday 20 December begins at 11:00 UTC on Saturday in Auckland, and at 05:00 UTC on Sunday in New York.
    let auckland = T0 - 21 * HOUR;
    let new_york = T0 - 3 * HOUR;
    let laptop = [
        record(auckland - HOUR, 780, "games", "chess", 1),
        record(auckland, 780, "games", "chess", 10),
        record(new_york - HOUR, -300, "social", "chat", 100),
        record(new_york, -300, "social", "chat", 1_000),
    ];
    h.report(LAPTOP, 1, &laptop, &[]).await;
    h.report(PHONE, 1, &[record(T0 - HOUR, 0, "social", "chat", 7)], &[])
        .await;
    let all = [
        row("2026-12-19", LAPTOP, "games", 1),
        row("2026-12-19", LAPTOP, "social", 100),
        row("2026-12-20", LAPTOP, "games", 10),
        row("2026-12-20", LAPTOP, "social", 1_000),
        row("2026-12-20", PHONE, "social", 7),
    ];
    assert_eq!(h.seconds("").await, all);
    assert_eq!(h.seconds("?from=2026-12-20&to=2026-12-20").await, all[2..]);
    assert_eq!(h.seconds("?to=2026-12-19").await, all[..2]);
    assert_eq!(
        h.seconds("?category=games").await,
        [all[0].clone(), all[2].clone()]
    );
    assert_eq!(h.seconds("?device_id=dev_phone").await, all[4..]);
    assert_eq!(h.seconds("?from=2026-12-21&to=2026-12-31").await, all[..0]);
}

#[tokio::test]
async fn today_is_the_day_where_the_user_is() {
    let h = harness();
    assert_eq!(h.usage("").await["to"], "2026-12-20");
    let auckland = record(T0 - HOUR, 780, "games", "chess", 1);
    h.report(LAPTOP, 1, &[auckland], &[]).await;
    h.clock.advance(4 * HOUR);
    let usage = h.usage("").await;
    assert_eq!(usage["from"], "2026-12-15");
    assert_eq!(usage["to"], "2026-12-21");
}

#[tokio::test]
async fn a_query_that_makes_no_sense_is_refused() {
    let h = harness();
    for (query, expected) in [
        ("?from=2026-12-21&to=2026-12-20", StatusCode::BAD_REQUEST),
        ("?from=2026-02-30", StatusCode::BAD_REQUEST),
        ("?to=now", StatusCode::BAD_REQUEST),
        ("?category=secrets", StatusCode::BAD_REQUEST),
        ("?day=2026-12-20", StatusCode::BAD_REQUEST),
        ("?device_id=dev_alex", StatusCode::NOT_FOUND),
        ("?device_id=dev_none", StatusCode::NOT_FOUND),
    ] {
        let path = format!("mod/users/{SAM}/usage{query}");
        let (status, _) = h.get(Some(&session("mod_ally")), &path).await;
        assert_eq!(status, expected, "{query}");
    }
}

#[tokio::test]
async fn usage_is_deleted_after_the_retention_period_and_nothing_else_is() {
    let h = harness_with(7, |_| {});
    let records: Vec<_> = (0..10)
        .map(|day| record(T0 - day * DAY - HOUR, 0, "games", "chess", 60))
        .collect();
    let events = [limit_event('a', T0 - 7 * DAY), limit_event('b', T0)];
    let hours = [0, 7].map(|day| {
        json!({
            "start_unix_ts": T0 - day * DAY - HOUR,
            "utc_offset_min": 0,
            "unread_seconds": 5,
        })
    });
    let tamper = [tamper_event("evt_1", "FIREWALL_RULE_TAMPER")];
    let usage = json!({ "records": records, "events": events, "hours": hours });
    h.heartbeat(LAPTOP, 1, &tamper, Some(usage)).await;
    // Today and the seven days before it. The two older ones were refused.
    assert_eq!(h.count("usage_records"), 8);
    assert_eq!(h.count("usage_hours"), 2);
    assert_eq!(h.refused().await, 2);
    assert_eq!(prune_usage(&h.state).expect("prune"), 0);

    h.clock.advance(DAY);
    let kept = ["tamper_events", "audit_log", "heartbeats", "usage_status"];
    let before = kept.map(|table| h.count(table));
    assert_eq!(prune_usage(&h.state).expect("prune"), 3);
    assert_eq!(h.count("usage_hours"), 1);
    assert_eq!(h.count("usage_records"), 7);
    assert_eq!(h.count("usage_events"), 1);

    h.clock.advance(400 * DAY);
    assert_eq!(prune_usage(&h.state).expect("prune"), 9);
    assert_eq!(kept.map(|table| h.count(table)), before);
}

#[tokio::test]
async fn the_server_deletes_old_usage_by_itself() {
    let h = harness_with(1, |_| {});
    h.report(
        LAPTOP,
        1,
        &[record(T0 - HOUR, 0, "games", "chess", 60)],
        &[],
    )
    .await;
    h.clock.advance(3 * DAY);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&h.state), Duration::from_hours(1));
    let deleted = async {
        while h.count("usage_records") > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(20), deleted).await;
    scheduler.abort();
    result.expect("the scheduler deletes old usage");
}

#[tokio::test]
async fn a_database_from_an_earlier_version_gains_the_tables() {
    let h = harness_with(90, |path| {
        let db = rusqlite::Connection::open(path).expect("open");
        db.execute_batch(
            "DROP TABLE usage_records; DROP TABLE usage_events; DROP TABLE usage_status;
             INSERT INTO heartbeats (
                device_id, seq, device_unix_ts, received_at, monotonic_uptime_sec,
                active_policy_version, protection_tier, health_flags_json, counters_json
             ) VALUES ('dev_laptop', 1, 1, 1, 1, 0, 'TIER_2_HARDENED', '{}', '{}');",
        )
        .expect("old schema");
    });
    h.report(
        LAPTOP,
        2,
        &[record(T0 - HOUR, 0, "games", "chess", 60)],
        &[],
    )
    .await;
    assert_eq!(h.count("heartbeats"), 2);
    assert_eq!(
        h.seconds("").await,
        [row("2026-12-20", LAPTOP, "games", 60)]
    );
}

#[tokio::test]
async fn only_a_moderator_of_the_user_can_read_their_usage() {
    let h = harness();
    let path = format!("mod/users/{SAM}/usage");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(session("nobody")), StatusCode::UNAUTHORIZED),
        (Some(session(SAM)), StatusCode::UNAUTHORIZED),
        (Some(session("mod_stranger")), StatusCode::FORBIDDEN),
        (Some(session("mod_ally")), StatusCode::OK),
        (Some(session("mod_viewer")), StatusCode::OK),
    ] {
        let (status, body) = h.get(token.as_deref(), &path).await;
        assert_eq!(status, expected, "{token:?}");
        assert_eq!(body.get("totals").is_some(), expected == StatusCode::OK);
    }
    let missing = h
        .get(Some(&session("mod_ally")), "mod/users/usr_none/usage")
        .await;
    assert_eq!(missing.0, StatusCode::FORBIDDEN);
    let cookie = Request::builder()
        .uri(format!("/api/v1/{path}"))
        .header(
            header::COOKIE,
            format!("vigil_session={}", session("mod_ally")),
        )
        .body(Body::empty())
        .expect("request");
    assert_eq!(h.send(cookie).await.0, StatusCode::UNAUTHORIZED);
    let as_device = h.device_request(LAPTOP, "GET", &format!("/api/v1/{path}"), "", Vec::new());
    assert_eq!(h.send(as_device).await.0, StatusCode::UNAUTHORIZED);

    h.clock.advance(DAY + 1);
    let expired = h.get(Some(&session("mod_ally")), &path).await;
    assert_eq!(expired.0, StatusCode::UNAUTHORIZED);

    let audit = h.state.db.list_audit_log(20).expect("audit");
    let mut readers: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "USER_USAGE_VIEWED")
        .map(|entry| (entry.actor_type.as_str(), entry.actor_id.as_str()))
        .collect();
    readers.sort_unstable();
    assert_eq!(
        readers,
        [("moderator", "mod_ally"), ("moderator", "mod_viewer")]
    );
}

#[tokio::test]
async fn a_user_can_read_their_own_usage_and_nobody_elses() {
    let h = harness();
    h.report(
        LAPTOP,
        1,
        &[record(T0 - HOUR, 0, "games", "chess", 60)],
        &[],
    )
    .await;
    let path = format!("user/{SAM}/usage");
    let (status, own) = h.get(Some(&session(SAM)), &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own, h.usage("").await);
    let (status, _) = h
        .get(Some(&session(SAM)), &format!("{path}?category=social"))
        .await;
    assert_eq!(status, StatusCode::OK);

    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(session("mod_ally")), StatusCode::UNAUTHORIZED),
        (Some(session(ALEX)), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = h.get(token.as_deref(), &path).await;
        assert_eq!(status, expected, "{token:?}");
    }

    let path = format!("/api/v1/{path}");
    let get = |device, query| h.device_request(device, "GET", &path, query, Vec::new());
    assert_eq!(h.send(get(LAPTOP, "")).await.0, StatusCode::OK);
    assert_eq!(h.send(get(ALEX_DEVICE, "")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        h.send(get(LAPTOP, "?category=social")).await.0,
        StatusCode::BAD_REQUEST
    );
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(T0))
        .expect("release");
    assert_eq!(h.send(get(LAPTOP, "")).await.0, StatusCode::FORBIDDEN);

    h.clock.advance(DAY + 1);
    let expired = h
        .get(Some(&session(SAM)), &format!("user/{SAM}/usage"))
        .await;
    assert_eq!(expired.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reading_ones_own_usage_is_rate_limited() {
    let h = harness();
    let path = format!("user/{SAM}/usage");
    let token = session(SAM);
    for _ in 0..30 {
        assert_eq!(h.get(Some(&token), &path).await.0, StatusCode::OK);
    }
    let (status, _) = h.get(Some(&token), &path).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_released_device_cannot_report_usage() {
    let h = harness();
    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(T0))
        .expect("release");
    let usage = json!({ "records": [record(T0 - HOUR, 0, "games", "chess", 60)] });
    let (status, _) = h.heartbeat(LAPTOP, 1, &[], Some(usage)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.count("usage_records"), 0);
    assert_eq!(h.count("usage_status"), 0);
}
