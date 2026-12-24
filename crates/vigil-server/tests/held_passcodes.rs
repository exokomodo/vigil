//! Records of partner-held passcodes: who may change them, handover, reminders and upgrades.

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use reqwest::Client;
use rusqlite::Connection;
use serde_json::{Value, json};
use vigil_core::{OfflineSecret, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AuditLogRecord, Database, NewDevice};
use vigil_server::held_passcodes::{CHECK_AFTER_SECS, REMIND_EVERY_SECS, send_reminders};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const PHONE: &str = "dev_phone";
const SCREEN_TIME: &str = "screen_time_passcode";
const ADMINISTRATOR: &str = "administrator_password";
const PASSCODE: &str = "7391";

const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const COSIGNER: &str = "mod_cosigner";
const VIEWER: &str = "mod_viewer";
/// Primary for another user.
const OTHER: &str = "mod_other";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    alerts: Arc<MemoryNotifier>,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn session(moderator: &str) -> String {
    format!("session-{moderator}")
}

fn add_device(db: &Database, id: &str, user: &str, platform: &str) {
    db.create_device(&NewDevice {
        id,
        user_id: user,
        name: id,
        platform,
        device_pk_b64: id,
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_1_STANDARD",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
}

fn seed(db: &Database) {
    for id in [PRIMARY, BACKUP, COSIGNER, VIEWER, OTHER] {
        let password = uuid::Uuid::new_v4().to_string();
        db.create_moderator(id, id, &format!("Name of {id}"), &password, id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 2 * CHECK_AFTER_SECS)
            .expect("session");
    }
    for user in [SAM, "usr_alex"] {
        db.create_user(user, user, None, T0).expect("user");
    }
    for (id, role) in [
        (PRIMARY, "primary"),
        (BACKUP, "backup"),
        (COSIGNER, "quorum_cosigner"),
        (VIEWER, "viewer"),
    ] {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    db.assign_moderator(OTHER, "usr_alex", "primary", T0)
        .expect("assign other");
    for (id, platform) in [
        (PHONE, "ios"),
        ("dev_windows", "windows"),
        ("dev_macos", "macos"),
        ("dev_linux", "linux"),
        ("dev_android", "android"),
    ] {
        add_device(db, id, SAM, platform);
    }
}

impl Harness {
    async fn start() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("open db");
        seed(&db);
        let clock = Arc::new(ManualServerClock::new(T0));
        let alerts = Arc::new(MemoryNotifier::new());
        let dispatcher = AlertDispatcher::new();
        dispatcher.add_notifier(TelemetrySeverity::Info, alerts.clone());
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            dispatcher,
        ));
        let (addr, server) =
            spawn_http_server(state.clone(), "127.0.0.1:0".parse().expect("address"))
                .await
                .expect("server");
        Self {
            state,
            clock,
            alerts,
            base_url: format!("http://{addr}"),
            http: Client::new(),
            server,
        }
    }

    async fn send(
        &self,
        moderator: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}/api/v1/mod/{path}", self.base_url));
        if let Some(moderator) = moderator {
            request = request.bearer_auth(session(moderator));
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let text = response.text().await.expect("body");
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn record(&self, moderator: &str, device: &str, kind: &str) -> StatusCode {
        let path = format!("devices/{device}/held-passcodes/{kind}");
        self.send(Some(moderator), Method::POST, &path, None)
            .await
            .0
    }

    async fn confirm(&self, moderator: &str) -> StatusCode {
        let path = format!("devices/{PHONE}/held-passcodes/{SCREEN_TIME}/confirm");
        self.send(Some(moderator), Method::POST, &path, None)
            .await
            .0
    }

    async fn hand_over(&self, moderator: &str, to: &str) -> StatusCode {
        let path = format!("devices/{PHONE}/held-passcodes/{SCREEN_TIME}/handover");
        let body = json!({ "to_moderator_id": to });
        self.send(Some(moderator), Method::PUT, &path, Some(body))
            .await
            .0
    }

    async fn end(&self, moderator: &str) -> StatusCode {
        let path = format!("devices/{PHONE}/held-passcodes/{SCREEN_TIME}");
        self.send(Some(moderator), Method::DELETE, &path, None)
            .await
            .0
    }

    async fn list(&self, moderator: &str) -> Value {
        let path = format!("users/{SAM}/held-passcodes");
        let (status, body) = self.send(Some(moderator), Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    fn audit(&self) -> Vec<AuditLogRecord> {
        let mut log = self.state.db.list_audit_log(100).expect("audit log");
        log.retain(|entry| entry.action.starts_with("HELD_PASSCODE"));
        log.reverse();
        log
    }

    fn audited_actions(&self) -> Vec<String> {
        self.audit().into_iter().map(|entry| entry.action).collect()
    }
}

#[tokio::test]
async fn a_record_says_who_holds_what_for_which_device_and_since_when() {
    let h = Harness::start().await;
    h.clock.set(T0 + 50);
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );

    let listed = h.list(VIEWER).await;
    let held = &listed["passcodes"][0];
    for (field, expected) in [
        ("device_id", json!(PHONE)),
        ("kind", json!(SCREEN_TIME)),
        ("holder_id", json!(BACKUP)),
        ("holder_name", json!("Name of mod_backup")),
        ("held_since", json!(T0 + 50)),
        ("confirmed_at", json!(T0 + 50)),
        ("handover_to", Value::Null),
        ("holder_may_act", json!(true)),
        ("check_due", json!(false)),
    ] {
        assert_eq!(held[field], expected, "{field}");
    }
    assert_eq!(listed["partners"], json!([]));
    let partners = h.list(PRIMARY).await["partners"].clone();
    assert_eq!(partners.as_array().expect("partners").len(), 3);

    for (caller, may_manage) in [
        (BACKUP, true),
        (PRIMARY, true),
        (COSIGNER, false),
        (VIEWER, false),
    ] {
        let held = h.list(caller).await["passcodes"][0].clone();
        assert_eq!(held["may_manage"], may_manage, "{caller}");
    }

    let entry = &h.audit()[0];
    assert_eq!(entry.action, "HELD_PASSCODE_RECORDED");
    assert_eq!(entry.actor_id, BACKUP);
    assert_eq!(entry.target_id.as_deref(), Some(PHONE));
}

#[tokio::test]
async fn each_platform_has_only_its_own_kind() {
    let h = Harness::start().await;
    for (device, kind, expected) in [
        (PHONE, SCREEN_TIME, StatusCode::CREATED),
        (PHONE, ADMINISTRATOR, StatusCode::BAD_REQUEST),
        ("dev_windows", ADMINISTRATOR, StatusCode::CREATED),
        ("dev_macos", ADMINISTRATOR, StatusCode::CREATED),
        ("dev_linux", ADMINISTRATOR, StatusCode::CREATED),
        ("dev_linux", SCREEN_TIME, StatusCode::BAD_REQUEST),
        ("dev_android", SCREEN_TIME, StatusCode::BAD_REQUEST),
        ("dev_android", ADMINISTRATOR, StatusCode::BAD_REQUEST),
        (PHONE, "something_else", StatusCode::NOT_FOUND),
        ("dev_unknown", SCREEN_TIME, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            h.record(PRIMARY, device, kind).await,
            expected,
            "{device} {kind}"
        );
    }
}

#[tokio::test]
async fn a_passcode_sent_by_mistake_is_refused_and_not_stored_or_repeated() {
    let h = Harness::start().await;
    let base = format!("devices/{PHONE}/held-passcodes/{SCREEN_TIME}");
    for path in [base.clone(), format!("{base}/confirm")] {
        let body = Some(json!({ "passcode": PASSCODE }));
        let (status, answer) = h.send(Some(PRIMARY), Method::POST, &path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!answer.to_string().contains(PASSCODE));
    }
    assert_eq!(
        h.record(PRIMARY, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    let body = json!({ "to_moderator_id": BACKUP, "passcode": PASSCODE });
    let path = format!("{base}/handover");
    let (status, answer) = h.send(Some(PRIMARY), Method::PUT, &path, Some(body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!answer.to_string().contains(PASSCODE));
    assert_eq!(h.audited_actions(), ["HELD_PASSCODE_RECORDED"]);
}

#[tokio::test]
async fn every_route_refuses_callers_who_may_not_act_for_the_user() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(PRIMARY, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    let before = h.list(PRIMARY).await;
    let base = format!("devices/{PHONE}/held-passcodes/{SCREEN_TIME}");
    let to = json!({ "to_moderator_id": BACKUP });
    let list = format!("users/{SAM}/held-passcodes");
    for (method, path, body) in [
        (Method::POST, base.clone(), None),
        (Method::POST, format!("{base}/confirm"), None),
        (Method::PUT, format!("{base}/handover"), Some(to)),
        (Method::DELETE, base, None),
        (Method::GET, list, None),
    ] {
        let reads = method == Method::GET;
        for (caller, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("mod_nobody"), StatusCode::UNAUTHORIZED),
            (Some(OTHER), StatusCode::FORBIDDEN),
            (
                Some(VIEWER),
                if reads {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                },
            ),
        ] {
            let (status, _) = h.send(caller, method.clone(), &path, body.clone()).await;
            assert_eq!(status, expected, "{method} {path} as {caller:?}");
        }
        let cookie = h
            .http
            .request(method.clone(), format!("{}/api/v1/mod/{path}", h.base_url))
            .header("Cookie", format!("vigil_session={}", session(PRIMARY)))
            .json(&body)
            .send()
            .await
            .expect("response");
        let expected = if reads {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(
            cookie.status(),
            expected,
            "{method} {path} with only a cookie"
        );
    }
    assert_eq!(h.list(PRIMARY).await, before);

    h.clock.set(T0 + 2 * CHECK_AFTER_SECS + 1);
    assert_eq!(
        h.confirm(PRIMARY).await,
        StatusCode::UNAUTHORIZED,
        "expired session"
    );
}

#[tokio::test]
async fn nobody_takes_a_record_over_without_a_handover() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    assert_eq!(
        h.record(COSIGNER, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.record(PRIMARY, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );
    assert_eq!(h.confirm(PRIMARY).await, StatusCode::FORBIDDEN);
    assert_eq!(h.hand_over(COSIGNER, COSIGNER).await, StatusCode::FORBIDDEN);
    assert_eq!(h.end(COSIGNER).await, StatusCode::FORBIDDEN);
    assert_eq!(h.list(PRIMARY).await["passcodes"][0]["holder_id"], BACKUP);
    let refused = h
        .audited_actions()
        .iter()
        .filter(|action| *action == "HELD_PASSCODE_CHANGE_REFUSED")
        .count();
    assert_eq!(refused, 5);
}

#[tokio::test]
async fn the_old_holder_stays_on_record_until_the_new_one_sets_a_passcode() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    for not_a_partner in [VIEWER, OTHER, "mod_nobody"] {
        assert_eq!(
            h.hand_over(BACKUP, not_a_partner).await,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(h.hand_over(BACKUP, COSIGNER).await, StatusCode::OK);
    let held = h.list(COSIGNER).await["passcodes"][0].clone();
    assert_eq!(
        (&held["holder_id"], &held["handover_to"]),
        (&json!(BACKUP), &json!(COSIGNER))
    );
    assert_eq!(
        h.record(PRIMARY, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );

    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    assert_eq!(
        h.list(COSIGNER).await["passcodes"][0]["handover_to"],
        COSIGNER
    );

    h.clock.advance(100);
    assert_eq!(
        h.record(COSIGNER, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    let listed = h.list(COSIGNER).await;
    assert_eq!(listed["passcodes"].as_array().expect("list").len(), 1);
    let held = &listed["passcodes"][0];
    assert_eq!(held["holder_id"], COSIGNER);
    assert_eq!(held["held_since"], T0 + 100);
    assert_eq!(held["handover_to"], Value::Null);
    let last = h.audit().pop().expect("entry");
    assert!(
        last.details_json
            .contains(r#""previous_holder_id":"mod_backup""#)
    );
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_handover_can_be_withdrawn() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    assert_eq!(h.hand_over(BACKUP, COSIGNER).await, StatusCode::OK);
    assert_eq!(h.hand_over(BACKUP, BACKUP).await, StatusCode::OK);
    assert_eq!(
        h.record(COSIGNER, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_primary_moderator_replaces_a_holder_who_lost_their_role() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    h.state
        .db
        .change_assignment(PRIMARY, BACKUP, SAM, "viewer", T0)
        .expect("demote");
    assert_eq!(h.confirm(BACKUP).await, StatusCode::FORBIDDEN);
    assert_eq!(
        h.list(PRIMARY).await["passcodes"][0]["holder_may_act"],
        false
    );
    assert_eq!(h.hand_over(PRIMARY, PRIMARY).await, StatusCode::OK);
    assert_eq!(
        h.record(PRIMARY, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_new_holder_who_lost_their_role_cannot_take_over() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    assert_eq!(h.hand_over(BACKUP, COSIGNER).await, StatusCode::OK);
    h.state
        .db
        .change_assignment(PRIMARY, COSIGNER, SAM, "viewer", T0)
        .expect("demote");
    assert_eq!(
        h.record(COSIGNER, PHONE, SCREEN_TIME).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_ended_record_is_gone_from_the_list_and_can_be_made_again() {
    let h = Harness::start().await;
    assert_eq!(h.end(BACKUP).await, StatusCode::NOT_FOUND);
    assert_eq!(h.confirm(BACKUP).await, StatusCode::NOT_FOUND);
    assert_eq!(h.hand_over(BACKUP, PRIMARY).await, StatusCode::NOT_FOUND);
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    assert_eq!(h.end(PRIMARY).await, StatusCode::OK);
    assert_eq!(h.list(PRIMARY).await["passcodes"], json!([]));
    assert_eq!(
        h.record(COSIGNER, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_released_device_gets_no_new_record_and_no_reminder() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    h.state
        .db
        .set_device_deadman_state(PHONE, "unenrolled", Some(T0))
        .expect("release");
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CONFLICT
    );
    h.clock.advance(CHECK_AFTER_SECS);
    assert_eq!(send_reminders(&h.state).await.expect("reminders"), 0);
    assert_eq!(h.end(BACKUP).await, StatusCode::OK);
}

#[tokio::test]
async fn an_old_record_causes_a_reminder_until_the_holder_confirms() {
    let h = Harness::start().await;
    let sent = async || send_reminders(&h.state).await.expect("reminders");
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );

    h.clock.advance(CHECK_AFTER_SECS - 1);
    assert_eq!(sent().await, 0);
    assert_eq!(h.list(BACKUP).await["passcodes"][0]["check_due"], false);
    h.clock.advance(1);
    assert_eq!(h.list(BACKUP).await["passcodes"][0]["check_due"], true);
    assert_eq!(sent().await, 1);
    assert_eq!(sent().await, 0);
    h.clock.advance(REMIND_EVERY_SECS - 1);
    assert_eq!(sent().await, 0);
    h.clock.advance(1);
    assert_eq!(sent().await, 1);

    let alerts = h.alerts.snapshot();
    assert_eq!(alerts.len(), 2);
    let alert = &alerts[0];
    assert_eq!(alert.kind.as_str(), "HELD_PASSCODE_CHECK_DUE");
    assert_eq!(
        serde_json::to_value(alert.kind).expect("kind"),
        alert.kind.as_str()
    );
    assert_eq!(alert.severity, TelemetrySeverity::Warn);
    assert_eq!(
        (alert.device_id.as_str(), alert.user_id.as_str()),
        (PHONE, SAM)
    );
    assert_eq!(
        alert.metadata,
        json!({ "holder_id": BACKUP, "confirmed_at": T0 })
    );

    assert_eq!(h.confirm(BACKUP).await, StatusCode::OK);
    let held = h.list(BACKUP).await["passcodes"][0].clone();
    assert_eq!(held["held_since"], T0);
    assert_eq!(held["check_due"], false);
    h.clock.advance(CHECK_AFTER_SECS - 1);
    assert_eq!(sent().await, 0);
    h.clock.advance(1);
    assert_eq!(sent().await, 1);
    assert_eq!(
        h.audited_actions(),
        [
            "HELD_PASSCODE_RECORDED",
            "HELD_PASSCODE_REMINDER_SENT",
            "HELD_PASSCODE_REMINDER_SENT",
            "HELD_PASSCODE_CONFIRMED",
            "HELD_PASSCODE_REMINDER_SENT",
        ]
    );
}

#[tokio::test]
async fn the_scheduler_sends_the_reminders() {
    let h = Harness::start().await;
    assert_eq!(
        h.record(BACKUP, PHONE, SCREEN_TIME).await,
        StatusCode::CREATED
    );
    h.clock.advance(CHECK_AFTER_SECS);
    let scheduler = vigil_server::deadman::spawn_deadman_scheduler(
        h.state.clone(),
        std::time::Duration::from_millis(10),
    );
    let reminded = async {
        while !h
            .audited_actions()
            .contains(&"HELD_PASSCODE_REMINDER_SENT".to_owned())
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), reminded).await;
    scheduler.abort();
    result.expect("reminder");
}

#[test]
fn a_database_from_before_this_table_gains_it_and_keeps_its_rows() {
    let path = std::env::temp_dir().join(format!("vigil-{}.db", uuid::Uuid::new_v4().simple()));
    let key = generate_master_key();
    seed(&Database::open(&path, key).expect("create"));
    Connection::open(&path)
        .expect("open directly")
        .execute_batch("DROP TABLE held_passcodes;")
        .expect("old schema");

    let db = Database::open(&path, key).expect("upgrade");
    assert_eq!(db.list_devices(None).expect("devices").len(), 5);
    assert_eq!(db.list_held_passcodes(SAM).expect("list"), []);
    let record = vigil_server::db::HeldPasscodeRecord {
        id: "hpc_1".to_owned(),
        device_id: PHONE.to_owned(),
        kind: SCREEN_TIME.to_owned(),
        holder_id: BACKUP.to_owned(),
        held_since: T0,
        confirmed_at: T0,
        handover_to: None,
    };
    db.in_transaction(|tx| tx.insert_held_passcode(&record))
        .expect("insert");
    drop(db);
    let db = Database::open(&path, key).expect("open again");
    assert_eq!(
        db.list_held_passcodes(SAM).expect("list"),
        std::slice::from_ref(&record)
    );
    let second = vigil_server::db::HeldPasscodeRecord {
        id: "hpc_2".to_owned(),
        ..record
    };
    assert!(
        db.in_transaction(|tx| tx.insert_held_passcode(&second))
            .is_err()
    );
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
