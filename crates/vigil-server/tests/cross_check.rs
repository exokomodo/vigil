//! Cross-checks: disagreements between the signals of a device are found once, attached to the silent
//! period they help explain, shown with the gap ledger, and never removed.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HEARTBEAT_DOMAIN_PREFIX, OfflineSecret, sign_device_request, to_canonical_string,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::cross_check::sweep;
use vigil_server::db::{Database, NewDevice, sha256_hex};
use vigil_server::deadman::update_gap_ledger;
use vigil_server::dns_gateway::GatewayWitness;
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
/// 2026-12-20 08:00 UTC.
const T0: u64 = 1_797_753_600;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
const ALEX_DEVICE: &str = "dev_alex";
const SWEEP: Duration = Duration::from_mins(10);

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
    db_path: PathBuf,
    seq: std::cell::Cell<u64>,
    _dir: tempfile::TempDir,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    let db = Database::open(&db_path, generate_master_key()).expect("db");
    let keypair = DeviceKeypair::generate();
    for id in ["mod_ally", "mod_stranger"] {
        db.create_moderator(id, id, id, &Uuid::new_v4().to_string(), id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 30 * HOUR)
            .expect("session");
    }
    for (user, device) in [(SAM, LAPTOP), (ALEX, ALEX_DEVICE)] {
        db.create_user(user, user, None, T0).expect("user");
        db.create_user_session(&session(user), user, T0, T0 + 30 * HOUR)
            .expect("session");
        db.create_device(&NewDevice {
            id: device,
            user_id: user,
            name: device,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: HOUR,
            enrolled_at: T0,
        })
        .expect("device");
    }
    db.assign_moderator("mod_ally", SAM, "primary", T0)
        .expect("assign");
    db.assign_moderator("mod_stranger", ALEX, "primary", T0)
        .expect("assign");
    let clock = Arc::new(ManualServerClock::new(T0));
    let mut state = AppState::new(db);
    state.clock = clock.clone();
    let state = Arc::new(state);
    let h = Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        keypair,
        db_path,
        seq: std::cell::Cell::new(0),
        _dir: dir,
    };
    h.sweep_ledger();
    h
}

fn record(start: u64, category: &str, seconds: u32) -> Value {
    json!({
        "start_unix_ts": start,
        "utc_offset_min": 0,
        "foreground_seconds": seconds,
        "attributes": { "vigil.app.id": format!("app.{category}"), "vigil.app.category": category },
    })
}

impl Harness {
    fn sweep_ledger(&self) {
        update_gap_ledger(&self.state, SWEEP).expect("ledger");
    }

    /// Let time pass while the server runs, as its scheduler would.
    fn run_until(&self, at: u64) {
        while self.clock.now_unix_ts() < at {
            let left = at - self.clock.now_unix_ts();
            self.clock.advance(left.min(SWEEP.as_secs()));
            self.sweep_ledger();
        }
    }

    async fn heartbeat(&self, dns_queries: u64, records: &[Value]) {
        let now = self.clock.now_unix_ts();
        let seq = self.seq.get() + 1;
        self.seq.set(seq);
        let mut heartbeat = json!({
            "device_id": LAPTOP,
            "seq": seq,
            "device_unix_ts": now,
            "monotonic_uptime_sec": now - T0 + 100,
            "active_policy_version": 0,
            "active_policy_sha256": "",
            "platform": "linux",
            "os_version": "6.12",
            "client_version": "0.2.0",
            "protection_tier": "TIER_2_HARDENED",
            "health_flags": {},
            "counters_since_last": {
                "dns_queries_total": dns_queries,
                "dns_blocked": 0,
                "sni_blocked": 0,
                "bypass_attempts_blocked": 0,
            },
            "events": [],
        });
        if !records.is_empty() {
            heartbeat["usage"] = json!({ "records": records, "events": [] });
        }
        let canonical = to_canonical_string(&heartbeat).expect("canonical");
        let digest = sha256_hex(canonical.as_bytes());
        let mut message = HEARTBEAT_DOMAIN_PREFIX.to_vec();
        message.extend(
            (0..32).map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).expect("hex")),
        );
        heartbeat["signature_ed25519"] = self.keypair.sign_raw(&message).into();
        let body = heartbeat.to_string().into_bytes();
        let path = "/api/v1/heartbeat";
        let signature = sign_device_request(&self.keypair, "POST", path, now, &body);
        let request = Request::post(path)
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let (status, answer) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        if !records.is_empty() {
            assert_eq!(answer["usage_schema_version"], 2, "{answer}");
        }
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri(format!("/api/v1/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", session(token)))
            .body(Body::empty())
            .expect("request");
        self.send(request).await
    }

    async fn gap_page(&self) -> Value {
        let (status, page) = self.get("mod_ally", &format!("mod/users/{SAM}/gaps")).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let (status, own) = self.get(SAM, &format!("user/{SAM}/gaps")).await;
        assert_eq!(status, StatusCode::OK, "{own}");
        assert_eq!(own, page);
        page
    }

    fn findings(&self) -> i64 {
        Connection::open(&self.db_path)
            .expect("open")
            .query_row("SELECT COUNT(*) FROM cross_check_findings", [], |r| {
                r.get(0)
            })
            .expect("count")
    }
}

fn rules_of(findings: &Value) -> Vec<&str> {
    findings
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["rule"].as_str().expect("rule"))
        .collect()
}

#[tokio::test]
async fn a_silence_is_explained_by_the_gateway_and_by_usage_reported_for_it() {
    let h = harness();
    h.clock.advance(60);
    h.heartbeat(50, &[]).await;
    GatewayWitness::enroll_home_device(&h.state.db, LAPTOP, HOUR, None).expect("witness");

    h.run_until(T0 + 2 * HOUR);
    GatewayWitness::record_query(&h.state.db, LAPTOP, T0 + 2 * HOUR).expect("query");
    assert_eq!(sweep(&h.state).expect("sweep"), 1);

    let page = h.gap_page().await;
    let gap = &page["gaps"][0];
    assert_eq!(gap["ended_at"], Value::Null, "{page}");
    assert_eq!(
        gap["findings"],
        json!([{
            "id": 1,
            "device_id": LAPTOP,
            "gap_id": gap["id"],
            "rule": "gateway_saw_silent_device",
            "rules_version": 1,
            "confidence": "high",
            "started_at": T0 + 60,
            "ended_at": T0 + 2 * HOUR,
            "detected_at": T0 + 2 * HOUR,
            "summary": "The home network filter saw the device while it sent no heartbeats. The Vigil app or its tunnel may have been off.",
            "confidence_label": "high confidence",
            "evidence": [
                { "signal": "Heartbeats", "said": "No heartbeat had arrived since one was due." },
                {
                    "signal": "Home network filter",
                    "said": "Answered a lookup from the device 1h 43m after a heartbeat was due.",
                },
            ],
            "unavailable": ["Usage", "Content analysis", "Battery level", "Screen lock and unlock"],
        }])
    );

    h.run_until(T0 + 4 * HOUR + 60);
    h.heartbeat(
        80,
        &[
            record(T0 + HOUR, "games", 1_800),
            record(T0 + 2 * HOUR, "video", 600),
        ],
    )
    .await;
    assert_eq!(sweep(&h.state).expect("sweep"), 1);
    assert_eq!(sweep(&h.state).expect("again"), 0);

    let page = h.gap_page().await;
    let gap = &page["gaps"][0];
    assert_ne!(gap["ended_at"], Value::Null, "{page}");
    assert_eq!(
        rules_of(&gap["findings"]),
        ["gateway_saw_silent_device", "use_during_silence"]
    );
    let usage = &gap["findings"][1];
    assert_eq!(
        (
            &usage["started_at"],
            &usage["ended_at"],
            &usage["confidence"]
        ),
        (&json!(T0 + HOUR), &json!(T0 + 3 * HOUR), &json!("high"))
    );
    assert_eq!(
        usage["evidence"][1]["said"],
        "In use for 40m. The rule looks for at least 5m."
    );
    assert_eq!(usage["evidence"][0]["signal"], "Heartbeats");
    assert_eq!(page["findings"], json!([]));
    assert_eq!(h.findings(), 2);

    let (status, _) = h
        .get("mod_stranger", &format!("mod/users/{SAM}/gaps"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, alex) = h
        .get("mod_stranger", &format!("mod/users/{ALEX}/gaps"))
        .await;
    assert_eq!(alex["findings"], json!([]));
}

#[tokio::test]
async fn time_in_a_browser_is_browsing_whatever_the_website_is_for() {
    let h = harness();
    h.clock.set(T0 + HOUR);
    let mut on_video_site = record(T0, "video", 100);
    on_video_site["attributes"]["vigil.app.id"] = json!("firefox");
    let records = [
        on_video_site,
        record(T0, "browsers", 20),
        record(T0, "video", 3),
    ];
    h.heartbeat(0, &records).await;
    let timeline = h.state.db.cross_check_timeline(LAPTOP, T0, false);
    let usage = timeline.expect("timeline").usage;
    let secs = |in_browser| -> u32 {
        let some = usage.iter().filter(|u| u.in_browser == in_browser);
        some.map(|u| u.foreground_seconds).sum()
    };
    assert_eq!((secs(true), secs(false)), (120, 3));
}

#[tokio::test]
async fn heavy_use_without_lookups_is_found_once_and_kept() {
    let h = harness();
    for quarter in 1..=4 {
        h.clock.set(T0 + quarter * 900);
        h.sweep_ledger();
        h.heartbeat(0, &[]).await;
    }
    h.clock.set(T0 + HOUR + 300);
    h.sweep_ledger();
    h.heartbeat(0, &[record(T0, "video", 2_000)]).await;

    assert_eq!(sweep(&h.state).expect("sweep"), 1);
    assert_eq!(sweep(&h.state).expect("again"), 0);

    let page = h.gap_page().await;
    assert_eq!(page["gaps"], json!([]), "{page}");
    assert_eq!(rules_of(&page["findings"]), ["use_without_lookups"]);
    let finding = &page["findings"][0];
    assert_eq!(finding["gap_id"], Value::Null);
    assert_eq!(finding["confidence"], "medium");
    assert_eq!(
        finding["evidence"],
        json!([
            { "signal": "Usage", "said": "In use for 33m. The rule looks for at least 30m." },
            {
                "signal": "DNS lookups",
                "said": "4 heartbeats counted 0 lookups together. The rule allows at most 5.",
            },
        ])
    );
    assert_eq!(
        (&finding["started_at"], &finding["ended_at"]),
        (&json!(T0), &json!(T0 + HOUR))
    );
    for (token, path) in [
        ("mod_ally", format!("mod/users/{SAM}/time-use")),
        (SAM, format!("user/{SAM}/time-use")),
    ] {
        let (status, week) = h.get(token, &path).await;
        assert_eq!(status, StatusCode::OK, "{week}");
        assert_eq!(week["findings"], page["findings"], "{path}");
    }
    let (_, older) = h
        .get("mod_ally", &format!("mod/users/{SAM}/gaps?before=1"))
        .await;
    assert_eq!(older["findings"], json!([]));

    let conn = Connection::open(&h.db_path).expect("open");
    for sql in [
        "DELETE FROM cross_check_findings",
        "UPDATE cross_check_findings SET confidence = 'low'",
        "INSERT OR REPLACE INTO cross_check_findings
            (id, device_id, rule, rules_version, confidence, started_at, ended_at, detected_at)
         VALUES (1, 'dev_laptop', 'use_without_lookups', 1, 'low', 0, 0, 0)",
    ] {
        let err = conn.execute(sql, []).expect_err(sql);
        assert!(err.to_string().contains("permanent"), "{sql}: {err}");
    }
    assert_eq!(h.findings(), 1);
}

#[tokio::test]
async fn a_finding_without_stored_evidence_says_so_and_an_unknown_rule_is_named() {
    let h = harness();
    let conn = Connection::open(&h.db_path).expect("open");
    conn.execute_batch(
        "INSERT INTO cross_check_findings
            (device_id, rule, rules_version, confidence, started_at, ended_at, detected_at)
         VALUES ('dev_laptop', 'use_without_lookups', 1, 'medium', 0, 3600, 3600),
                ('dev_laptop', 'battery_fell_while_idle', 9, 'sure', 0, 3600, 3600);
         INSERT INTO cross_check_findings
            (device_id, rule, rules_version, confidence, started_at, ended_at, detected_at,
             evidence_json)
         VALUES ('dev_laptop', 'use_during_silence', 1, 'high', 7200, 10800, 10800, 'not json');",
    )
    .expect("old findings");

    let page = h.gap_page().await;
    let findings = page["findings"].as_array().expect("findings");
    let unreadable = &findings[0];
    assert_eq!(unreadable["rule"], "use_during_silence");
    assert_eq!(
        unreadable["evidence"],
        json!([{ "signal": "Evidence", "said": "The evidence stored with this finding could not be read." }])
    );
    assert_eq!(unreadable["unavailable"], Value::Null);
    let newer = &findings[1];
    assert_eq!(
        newer["summary"],
        "The signals of the device disagree, by a rule that this server does not know (\"battery_fell_while_idle\")."
    );
    assert_eq!(newer["confidence_label"], "unknown confidence");
    let old = &findings[2];
    assert_eq!(
        old["summary"],
        "The device was in use for most of an hour, but its filter saw almost no lookups. The filter may have been bypassed."
    );
    assert_eq!(
        (&old["evidence"], &old["unavailable"]),
        (&Value::Null, &Value::Null)
    );
}
