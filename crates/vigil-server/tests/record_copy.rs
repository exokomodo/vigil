//! A person takes a copy of their record: nobody else can, it has everything or says what is missing, and it never has a
//! secret, the text of a private note, or a trace of a hidden hold.

#[path = "support/test_log.rs"]
mod test_log;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use test_log::TestLog;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity, sign_device_request,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, NewHeartbeat, RecordKind};
use vigil_server::end_dates::{delete_on_schedule, prune_heartbeats};
use vigil_server::holds::{HoldKind, set_as_operator};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::operators::create_operator;
use vigil_server::record_copy::{COPY_START_LIMIT, COPY_TIME_SECS};
use vigil_server::{AppState, build_app, generate_master_key};

const DAY: u64 = 86_400;
/// 2026-12-20 08:00 UTC.
const T0: u64 = 1_797_753_600;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_LAPTOP: &str = "dev_sam_laptop";
const ALEX_LAPTOP: &str = "dev_alex_laptop";
const PAT: &str = "mod_pat";
const KIM: &str = "mod_kim";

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
    for (id, name) in [(PAT, "Pat"), (KIM, "Kim")] {
        let email = format!("{id}@allies.example");
        db.create_moderator(id, &email, name, &random(), &format!("pk_{id}"), id, T0)
            .expect("moderator");
    }
    for (user, device, ally) in [(SAM, SAM_LAPTOP, PAT), (ALEX, ALEX_LAPTOP, KIM)] {
        db.create_user(user, user, None, T0).expect("user");
        db.assign_moderator(ally, user, "primary", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: device,
            user_id: user,
            name: device,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    Harness {
        state,
        clock,
        notifier,
        keypair,
        path,
        _dir: dir,
    }
}

type Copy = BTreeMap<String, Vec<Value>>;

impl Harness {
    fn sql(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    fn now(&self) -> u64 {
        self.state.clock.now_unix_ts()
    }

    fn user_session(&self, user: &str) -> String {
        let session = random();
        let now = self.now();
        self.state
            .db
            .create_user_session(&session, user, now, now + DAY)
            .expect("session");
        session
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = build_app(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn call(&self, method: &Method, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn start(&self, session: &str) -> Value {
        let (status, start) = self
            .call(&Method::POST, &copy_path(SAM), Some(session))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        start
    }

    async fn page(&self, session: &str, part: &str, after: Option<&str>) -> (StatusCode, Value) {
        let query = after.map_or_else(String::new, |after| {
            after.bytes().fold("?after=".to_owned(), |query, byte| {
                format!("{query}%{byte:02X}")
            })
        });
        let path = format!("{}/{part}{query}", copy_path(SAM));
        self.call(&Method::GET, &path, Some(session)).await
    }

    /// Everything that Sam gets, by part.
    async fn copy(&self) -> Copy {
        let session = self.user_session(SAM);
        let start = self.start(&session).await;
        let mut copy = Copy::from([("start".to_owned(), vec![start.clone()])]);
        for part in start["parts"].as_array().expect("parts") {
            let part = part.as_str().expect("name");
            let mut rows = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let (status, page) = self.page(&session, part, after.as_deref()).await;
                assert_eq!(status, StatusCode::OK, "{part}");
                rows.extend(page["rows"].as_array().expect("rows").clone());
                let Some(next) = page["next"].as_str() else {
                    break;
                };
                after = Some(next.to_owned());
            }
            copy.insert(part.to_owned(), rows);
        }
        copy
    }

    fn heartbeats(&self, device: &str, seqs: std::ops::RangeInclusive<u64>) {
        let now = self.now();
        self.state
            .db
            .in_transaction(|tx| {
                for seq in seqs {
                    tx.record_heartbeat(&NewHeartbeat {
                        device_id: device,
                        seq,
                        device_unix_ts: now,
                        received_at: now,
                        monotonic_uptime_sec: seq,
                        active_policy_version: 0,
                        protection_tier: "TIER_2_HARDENED",
                        health_flags_json: "{\"clock_verified\":true}",
                        counters_json: "{}",
                        deadman_state: "healthy",
                        heartbeat_grace_sec: None,
                    })?;
                }
                Ok::<_, vigil_server::db::DbError>(())
            })
            .expect("heartbeats");
    }

    fn copies_in_the_log(&self) -> usize {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit
            .iter()
            .filter(|entry| entry.action == "RECORD_COPY_STARTED")
            .count()
    }
}

fn copy_path(user: &str) -> String {
    format!("/api/v1/user/{user}/copy")
}

#[tokio::test]
async fn only_the_persons_own_session_gets_a_copy() {
    let h = harness();
    // A copy is under way, so that only the credentials can be the reason for a refusal.
    let own = h.user_session(SAM);
    h.start(&own).await;

    let ended = random();
    let ally = random();
    h.state
        .db
        .create_user_session(&ended, SAM, T0 - DAY, T0 - 1)
        .expect("ended session");
    h.state
        .db
        .create_moderator_session(&ally, PAT, T0, T0 + DAY)
        .expect("ally's session");
    let directory = tempfile::tempdir().expect("tempdir");
    let file = directory.path().join("password");
    create_operator(&h.state.db, "root", &file, T0).expect("operator");
    let password = std::fs::read_to_string(file).expect("password");
    let login = Request::post("/api/v1/operator/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "root", "password": password.trim() }).to_string(),
        ))
        .expect("request");
    let (status, answer) = h.send(login).await;
    assert_eq!(status, StatusCode::OK);
    let operator = answer["token"].as_str().expect("token").to_owned();
    let alex = h.user_session(ALEX);

    for (method, path) in [
        (Method::POST, copy_path(SAM)),
        (Method::GET, format!("{}/person", copy_path(SAM))),
        (
            Method::GET,
            format!("{}/deleted_on_schedule", copy_path(SAM)),
        ),
    ] {
        for (token, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(&ended), StatusCode::UNAUTHORIZED),
            (Some(&ally), StatusCode::UNAUTHORIZED),
            (Some(&operator), StatusCode::UNAUTHORIZED),
            (Some(&alex), StatusCode::FORBIDDEN),
        ] {
            let (status, answer) = h.call(&method, &path, token.map(String::as_str)).await;
            assert_eq!(status, expected);
            assert_eq!(answer["rows"], Value::Null);
        }
        // A device's own signature is for the device and not for the person.
        let signature = sign_device_request(&h.keypair, method.as_str(), &path, T0, &[]);
        let request = Request::builder()
            .method(&method)
            .uri(&path)
            .header("X-Device-Id", SAM_LAPTOP)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::empty())
            .expect("request");
        let (status, _) = h.send(request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.copies_in_the_log(), 1);
}

#[tokio::test]
async fn no_page_is_sent_unless_the_log_has_the_copy() {
    let h = harness();
    let session = h.user_session(SAM);
    let alex = h.user_session(ALEX);
    let (status, _) = h.call(&Method::POST, &copy_path(ALEX), Some(&alex)).await;
    assert_eq!(status, StatusCode::CREATED);
    for part in ["person", "deleted_on_schedule"] {
        let (status, _) = h.page(&session, part, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{part}");
    }
    h.start(&session).await;
    h.clock.advance(COPY_TIME_SECS);
    assert_eq!(h.page(&session, "person", None).await.0, StatusCode::OK);
    h.clock.advance(1);
    let (status, _) = h.page(&session, "person", None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let audit = h.state.db.list_audit_log(1_000).expect("audit");
    let entry = audit
        .iter()
        .find(|entry| entry.action == "RECORD_COPY_STARTED")
        .expect("entry");
    assert_eq!(entry.actor_type, "user");
    assert_eq!(entry.target_id.as_deref(), Some(SAM));
    assert_eq!(entry.details_json, "{}");
    assert!(h.notifier.snapshot().is_empty(), "a copy sent an alert");
}

#[tokio::test]
async fn a_part_or_page_that_does_not_exist_is_not_found_and_starts_are_limited() {
    let h = harness();
    let session = h.user_session(SAM);
    h.start(&session).await;
    for (part, after) in [
        ("kept_rows", None),
        ("moderators", None),
        ("person", Some("[1,2]")),
        ("person", Some("x")),
    ] {
        let (status, _) = h.page(&session, part, after).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{part}");
    }
    for _ in 1..COPY_START_LIMIT.max_requests {
        h.start(&session).await;
    }
    let (status, _) = h.call(&Method::POST, &copy_path(SAM), Some(&session)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// A row in most tables for one person and their device. Every text of the person has `mark` in it.
fn fill(h: &Harness, user: &str, device: &str, ally: &str, mark: &str) {
    let conn = h.sql();
    let day = i64::try_from(T0 / DAY).expect("day");
    let now = i64::try_from(T0).expect("time");
    let run = |sql: &str, values: &[&dyn rusqlite::ToSql]| {
        conn.execute(sql, values).expect("insert");
    };
    let id = |kind: &str| format!("{kind}_{mark}");
    run(
        "INSERT INTO check_ins VALUES (?1, ?2, 'user', ?2, 'struggled', ?3, ?4)",
        &[&id("chk"), &user, &id("checkin_note"), &now],
    );
    run(
        "INSERT INTO access_requests (id, device_id, user_id, requested_scope, requested_ttl_s, user_reason, created_at)
         VALUES (?1, ?2, ?3, ?4, 60, ?5, ?6)",
        &[&id("req"), &device, &user, &id("domain:asked"), &id("reason"), &now],
    );
    run(
        "INSERT INTO block_suggestions (id, user_id, choice_id, note, created_at) VALUES (?1, ?2, 'games', ?3, ?4)",
        &[&id("sug"), &user, &id("suggestion_note"), &now],
    );
    run(
        "INSERT INTO habit_goals VALUES (?1, ?2, 'games', 45, ?3)",
        &[&id("goal"), &user, &now],
    );
    run(
        "INSERT INTO quorum_requests (id, device_id, user_id, reason, requested_by, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        &[&id("quo"), &device, &user, &id("release_reason"), &ally, &now],
    );
    run(
        "INSERT INTO unlock_grants VALUES (?1, ?2, ?3, '{\"kind\":\"x\"}', ?4, ?5, ?5, 'grant_payload_secret', 'k',
             'grant_signature_secret', NULL, ?5)",
        &[&id("gra"), &device, &ally, &id("grant_reason"), &now],
    );
    run(
        "INSERT INTO usage_records VALUES (?1, ?2, ?3, '', 'games', 0, ?4, 600)",
        &[&device, &now, &id("app"), &day],
    );
    run(
        "INSERT INTO gaps (device_id, kind, started_at, detected_at, after_seq) VALUES (?1, 'silence', ?2, ?2, 1)",
        &[&device, &now],
    );
    run(
        "INSERT INTO mdm_enrollments (udid, device_id, topic, push_magic, push_token_b64, unlock_token_b64, enrolled_at,
             last_checkin_at)
         VALUES (?1, ?2, 'topic_secret', 'magic_secret', 'push_secret', 'unlock_secret', ?3, ?3)",
        &[&id("udid"), &device, &now],
    );
    run(
        "INSERT INTO mdm_commands (command_uuid, udid, request_type, payload_plist, response_plist, queued_by, created_at)
         VALUES (?1, ?2, 'DeviceLock', 'pin_secret', ?3, ?4, ?5)",
        &[&id("cmd"), &id("udid"), &id("apple_answer"), &ally, &now],
    );
    run(
        "INSERT INTO weekly_reviews (moderator_id, user_id, week_end_day, reviewed_at, note)
         VALUES (?1, ?2, ?3, ?4, 'private_note_secret'), (?1, ?2, ?3 - 7, ?4, NULL), (?1, ?2, ?3 - 14, ?4, 'x_secret')",
        &[&ally, &user, &day, &now],
    );
    run(
        "INSERT INTO alert_channels (id, moderator_id, kind, config_enc) VALUES (?1, ?2, 'ntfy_secret', x'00')",
        &[&id("chn_secret"), &ally],
    );
    run(
        "INSERT INTO moderator_sign_in_changes (moderator_id, change_kind, changed_at, proof_hash)
         VALUES (?1, 'recovery_code_created', ?2, ?3)",
        &[&ally, &now, &id("proof_secret")],
    );
    run(
        "INSERT INTO moderator_recovery_codes (moderator_id, code_hash, change_id, expires_at)
         SELECT moderator_id, ?2, id, ?3 FROM moderator_sign_in_changes WHERE moderator_id = ?1",
        &[&ally, &id("recovery_secret"), &now],
    );
    h.state
        .db
        .create_user_login_code(&id("code_secret"), user, ally, T0, T0 + 60)
        .expect("code");
}

#[tokio::test]
async fn a_copy_has_everything_of_one_person_and_no_secret() {
    let h = harness();
    fill(&h, SAM, SAM_LAPTOP, PAT, "ofsam");
    fill(&h, ALEX, ALEX_LAPTOP, KIM, "ofalex");
    h.heartbeats(SAM_LAPTOP, 1..=2);
    h.heartbeats(ALEX_LAPTOP, 1..=2);
    let copy = h.copy().await;
    let text = serde_json::to_string(&copy).expect("text");
    for stored in [
        "checkin_note",
        "domain:asked",
        "reason",
        "suggestion_note",
        "release_reason",
        "grant_reason",
        "app",
        "apple_answer",
    ] {
        assert!(text.contains(&format!("{stored}_ofsam")), "{stored}");
    }
    assert_eq!(copy["silent_periods"].len(), 1);
    assert_eq!(copy["heartbeats"].len(), 2);
    assert_eq!(copy["heartbeats"][0]["health"]["clock_verified"], true);
    assert_eq!(copy["time_in_apps"][0]["used_sec"], 600);
    assert_eq!(copy["time_in_apps"][0]["day"], "2026-12-20");
    assert_eq!(
        copy["goals"],
        [
            json!({ "id": "goal_ofsam", "category": "games", "most_minutes_a_day": 45, "set_at": T0 })
        ]
    );
    assert_eq!(copy["allies"][0]["name"], "Pat");
    assert_eq!(copy["allies"][0]["awaits_approval"], false);
    assert_eq!(
        copy["ally_sign_in_changes"],
        [json!({ "ally": "Pat", "kind": "recovery_code_created", "changed_at": T0 })]
    );

    for other in ["ofalex", ALEX, ALEX_LAPTOP, KIM, "Kim"] {
        assert!(!text.contains(other), "something of another person");
    }
    assert!(!text.contains("_secret"), "a secret is in the copy");
    assert!(!text.contains("allies.example"), "an ally's address");
    let conn = h.sql();
    for secret in [
        "SELECT password_hash FROM moderators",
        "SELECT signing_pk_b64 FROM moderators",
        "SELECT device_pk_b64 FROM devices",
        "SELECT hex(offline_secret_enc) FROM devices",
        "SELECT token_hash FROM user_sessions",
        "SELECT code_hash FROM user_login_codes",
    ] {
        let mut stmt = conn.prepare(secret).expect("prepare");
        let values = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("values");
        assert_ne!(values.len(), 0, "there is nothing to look for");
        assert!(!values.iter().any(|value| text.contains(value)), "a secret");
    }

    // How many private notes there are and by whom, and that a review without one is no different.
    assert_eq!(
        copy["start"][0]["private_notes"],
        json!([{ "ally": "Pat", "notes": 2 }])
    );
    assert_eq!(copy["weekly_reviews"].len(), 3);
    let fields = |n: usize| {
        let review = copy["weekly_reviews"][n].as_object().expect("review");
        review.keys().cloned().collect::<Vec<_>>()
    };
    assert_eq!(fields(0), fields(1));
}

#[tokio::test]
async fn every_heartbeat_is_in_the_copy_once_also_when_some_come_or_go_meanwhile() {
    let h = harness();
    h.heartbeats(SAM_LAPTOP, 1..=1_500);
    h.clock.advance(80 * DAY);
    h.heartbeats(SAM_LAPTOP, 1_501..=2_500);
    let session = h.user_session(SAM);
    h.start(&session).await;
    let (_, first) = h.page(&session, "heartbeats", None).await;
    assert_eq!(first["rows"].as_array().expect("rows").len(), 1_000);
    // The first 1,499 come to their end date, and another one arrives.
    h.clock.advance(11 * DAY);
    assert_eq!(prune_heartbeats(&h.state).expect("prune"), 1_499);
    h.heartbeats(SAM_LAPTOP, 2_501..=2_501);
    let session = h.user_session(SAM);
    h.start(&session).await;
    let (_, second) = h.page(&session, "heartbeats", first["next"].as_str()).await;
    let (_, third) = h
        .page(&session, "heartbeats", second["next"].as_str())
        .await;
    assert_eq!(third["next"], Value::Null);
    let numbers: Vec<u64> = [&first, &second, &third]
        .into_iter()
        .flat_map(|page| page["rows"].as_array().expect("rows"))
        .map(|row| row["number"].as_u64().expect("number"))
        .collect();
    let expected: Vec<u64> = (1..=1_000).chain(1_500..=2_501).collect();
    assert!(numbers == expected, "{} heartbeats", numbers.len());

    // What was deleted is said after all rows were sent, with the date.
    let (_, deleted) = h.page(&session, "deleted_on_schedule", None).await;
    let before = h.now() - 90 * DAY;
    assert_eq!(
        deleted["rows"][0],
        json!({ "what": "heartbeats", "device_id": SAM_LAPTOP, "is_known": true, "before_at": before })
    );
}

#[tokio::test]
async fn what_was_deleted_is_named_with_its_dates_or_is_unknown() {
    let h = harness();
    let rows = h.copy().await.remove("deleted_on_schedule").expect("part");
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[0]["is_known"], true);
    assert_eq!(rows[0]["before_at"], Value::Null);
    let kinds = [
        "events",
        "check_ins",
        "access_requests",
        "suggestions",
        "log_entries",
    ];
    for (row, what) in rows[1..6].iter().zip(kinds) {
        assert_eq!(
            *row,
            json!({ "what": what, "is_known": true, "before_at": null })
        );
    }
    assert_eq!(
        rows[6],
        json!({ "what": "time_in_apps", "is_known": true, "before_day": null })
    );
    assert_eq!(
        rows[7],
        json!({ "what": "sign_ins", "before_at": T0 - 30 * DAY })
    );
    assert_eq!(
        rows[8],
        json!({ "what": "use_times", "before_at": T0 - DAY })
    );

    h.sql()
        .execute_batch(&format!(
            "DELETE FROM heartbeat_deletions;
             DELETE FROM entry_deletions WHERE kind = 'events';
             UPDATE entry_deletions SET deleted_before = {T0};"
        ))
        .expect("forget");
    let rows = h.copy().await.remove("deleted_on_schedule").expect("part");
    assert_eq!(rows[0]["is_known"], false);
    assert_eq!(rows[1]["is_known"], false);
    assert_eq!(rows[2]["before_at"], T0);
    assert_eq!(rows[6]["before_day"], "2026-12-20");
}

#[tokio::test]
async fn what_cannot_be_read_is_named() {
    let h = harness();
    h.heartbeats(SAM_LAPTOP, 1..=2);
    let conn = h.sql();
    conn.execute(
        "UPDATE heartbeats SET health_flags_json = '{broken', protection_tier = x'ff' WHERE seq = 1",
        [],
    )
    .expect("break");
    let copy = h.copy().await;
    let rows = &copy["heartbeats"];
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0]["could_not_be_read"],
        json!(["protection_tier", "health"])
    );
    assert_eq!(rows[0]["health"], Value::Null);
    assert_eq!(rows[0]["number"], 1);
    assert_eq!(rows[1]["could_not_be_read"], Value::Null);

    // A part that cannot be read at all is an error and not an empty list.
    conn.execute_batch("ALTER TABLE check_ins RENAME TO lost")
        .expect("lose the table");
    let session = h.user_session(SAM);
    h.start(&session).await;
    let (status, _) = h.page(&session, "check_ins", None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn visits_and_reviews_of_an_ally_have_a_day_and_no_time() {
    let h = harness();
    h.clock.advance(3_723);
    let now = h.now();
    let db = &h.state.db;
    db.record_view(PAT, Some(SAM), RecordKind::Gaps, now)
        .expect("view");
    for action in ["USER_USAGE_VIEWED", "WEEKLY_REVIEW_SIGNED"] {
        db.append_audit_log("moderator", PAT, action, Some(SAM), &json!({}), now)
            .expect("entry");
    }
    db.append_audit_log("user", SAM, "USER_USAGE_VIEWED", Some(SAM), &json!({}), now)
        .expect("entry");
    let copy = h.copy().await;
    let day = T0 / DAY * DAY;
    let mut of_the_ally = 0;
    for entry in &copy["log"] {
        let is_ally = entry["by"] == "moderator";
        of_the_ally += u32::from(is_ally);
        assert_eq!(entry["day_only"], is_ally);
        assert_eq!(entry["at"], if is_ally { day } else { now });
    }
    assert_eq!(of_the_ally, 3);
    assert_eq!(copy["record_views"][0]["day"], "2026-12-20");
    assert_eq!(copy["record_views"][0]["opened_by"], "Pat");
    // The number of an entry would show that others are missing.
    for field in ["id", "chain_number", "entry_hash"] {
        assert_eq!(copy["log"][0].get(field), None, "{field}");
    }
}

/// Hidden holds, the rows that they keep and their log entries, as the server stores them.
async fn hide_a_hold(h: &Harness) {
    set_as_operator(&h.state.db, SAM, HoldKind::Order, h.now()).expect("order");
    let session = h.user_session(SAM);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/user/{SAM}/holds"))
        .header(header::AUTHORIZATION, format!("Bearer {session}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "kind": "case" }).to_string()))
        .expect("request");
    let (status, answer) = h.send(request).await;
    assert!(status.is_success(), "the person's own hold is not set");
    let code = answer["code"].as_str().expect("code").to_owned();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/user/{SAM}/holds/private"))
        .header(header::AUTHORIZATION, format!("Bearer {session}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "code": code, "action": "show" }).to_string(),
        ))
        .expect("request");
    let (status, _) = h.send(request).await;
    assert!(status.is_success(), "the person's own hold does not open");
}

#[tokio::test]
async fn a_copy_is_the_same_with_and_without_a_hidden_hold() {
    let mut copies = Vec::new();
    for is_held in [false, true] {
        let h = harness();
        h.heartbeats(SAM_LAPTOP, 1..=3);
        fill(&h, SAM, SAM_LAPTOP, PAT, "ofsam");
        // Between other entries, so that a missing number would be seen. There are enough of them for a second page,
        // so that what a page says about the next one is compared too.
        for n in 0..1_100 {
            if is_held && n == 500 {
                hide_a_hold(&h).await;
            }
            h.state
                .db
                .append_audit_log("user", SAM, "USER_GAPS_VIEWED", Some(SAM), &json!({}), T0)
                .expect("entry");
        }
        h.clock.advance(100 * DAY);
        assert!(delete_on_schedule(&h.state));
        let kept: i64 = h
            .sql()
            .query_row("SELECT COUNT(*) FROM kept_rows", [], |row| row.get(0))
            .expect("count");
        assert_eq!(kept > 0, is_held, "only the hold keeps rows");

        let session = h.user_session(SAM);
        let start = h.start(&session).await;
        let mut answers = vec![start.clone()];
        for part in start["parts"].as_array().expect("parts") {
            let part = part.as_str().expect("name");
            let (_, page) = h.page(&session, part, None).await;
            if let Some(next) = page["next"].as_str() {
                answers.push(h.page(&session, part, Some(next)).await.1);
            }
            answers.push(page);
        }
        assert!(answers.iter().any(|answer| answer["next"].is_string()));
        copies.push(answers);
    }
    assert!(copies[0] == copies[1], "a copy shows that there is a hold");
    let text = serde_json::to_string(&copies[1]).expect("text");
    assert!(!text.contains("HIDDEN") && !text.contains("hold_id"));
}

#[tokio::test]
async fn nothing_of_the_record_is_in_the_log_of_the_server() {
    let log = TestLog::start();
    let h = harness();
    fill(&h, SAM, SAM_LAPTOP, PAT, "ofsam");
    h.copy().await;
    let session = h.user_session(SAM);
    h.start(&session).await;
    h.sql()
        .execute_batch("ALTER TABLE check_ins RENAME TO lost")
        .expect("lose the table");
    h.page(&session, "check_ins", None).await;
    assert!(!log.take().is_empty(), "the failure is not logged");
    let logged = log.with_other_threads();
    assert!(!logged.contains("ofsam"), "content is in the server log");
    assert!(!logged.contains(&session), "a session is in the server log");
}
