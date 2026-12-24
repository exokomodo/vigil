//! The log chain advances only with the row it covers, and its signed head is in every digest.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    LogCheckpoint, OfflineSecret, ServerKeypair, SignedLogCheckpoint, verify_log_checkpoint,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{CHECKPOINT_INTERVAL_SECS, Database, DbError, NewDevice, TamperEventRecord};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
static MASTER_KEY: LazyLock<[u8; 32]> = LazyLock::new(generate_master_key);
const SAM: &str = "usr_sam";
const MOD: &str = "mod_primary";
const LAPTOP: &str = "dev_laptop";

fn memory() -> Database {
    Database::open_in_memory(*MASTER_KEY).expect("db")
}

fn audit(db: &Database) {
    db.append_audit_log("system", "test", "TESTED", None, &json!({}), T0)
        .expect("audit");
}

fn sign(db: &Database, keypair: &ServerKeypair, now: u64) -> bool {
    db.sign_log_checkpoint_if_due(keypair, now).expect("sign")
}

fn latest(db: &Database, keypair: &ServerKeypair) -> LogCheckpoint {
    let signed = db.latest_log_checkpoint().expect("read").expect("signed");
    verify_log_checkpoint(&signed, keypair.public_key()).expect("valid")
}

fn head(db: &Database) -> (u64, String) {
    let keypair = ServerKeypair::generate();
    assert!(sign(db, &keypair, T0));
    let checkpoint = latest(db, &keypair);
    (checkpoint.entries, checkpoint.head_hash)
}

fn event(id: &str) -> TamperEventRecord {
    TamperEventRecord {
        id: id.to_owned(),
        device_id: LAPTOP.to_owned(),
        seq: 1,
        event_ts: T0,
        received_at: T0,
        severity: "WARN".to_owned(),
        kind: "CLOCK_TAMPER".to_owned(),
        metadata_json: "{}".to_owned(),
    }
}

fn seed(db: &Database) {
    db.create_user(SAM, SAM, None, T0).expect("user");
    let password = Uuid::new_v4().to_string();
    db.create_moderator(MOD, MOD, MOD, &password, "pk", "kid", T0)
        .expect("moderator");
    db.assign_moderator(MOD, SAM, "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: "",
        offline_secret: &OfflineSecret::parse_encoded(&"ab".repeat(32)).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
}

#[test]
fn a_change_that_is_undone_leaves_the_chain_as_it_was() {
    let db = memory();
    audit(&db);
    let before = head(&db);

    let undone = db.in_transaction(|tx| {
        tx.append_audit_log("system", "test", "UNDONE", None, &json!({}), T0)?;
        Err::<(), _>(DbError::NotFound("undo".to_owned()))
    });
    assert!(undone.is_err());
    assert_eq!(head(&db), before);
}

#[test]
fn a_refused_row_does_not_advance_the_chain() {
    let db = memory();
    seed(&db);
    db.insert_tamper_event(&event("evt_1")).expect("event");
    let before = head(&db);

    assert!(db.insert_tamper_event(&event("evt_1")).is_err());
    db.in_transaction(|tx| {
        assert!(tx.insert_tamper_event(&event("evt_1")).is_err());
        Ok::<_, DbError>(())
    })
    .expect("commit");
    assert_eq!(head(&db), before);
}

#[test]
fn checkpoints_are_signed_at_most_once_per_interval_and_only_when_the_log_grew() {
    let db = memory();
    let keypair = ServerKeypair::generate();
    assert!(db.latest_log_checkpoint().expect("read").is_none());
    assert!(!sign(&db, &keypair, T0));
    audit(&db);
    assert!(sign(&db, &keypair, T0));
    assert_eq!(latest(&db, &keypair).entries, 1);

    assert!(!sign(&db, &keypair, T0 + CHECKPOINT_INTERVAL_SECS));
    audit(&db);
    assert!(!sign(&db, &keypair, T0 + CHECKPOINT_INTERVAL_SECS - 1));
    assert!(sign(&db, &keypair, T0 + CHECKPOINT_INTERVAL_SECS));
    let second = latest(&db, &keypair);
    assert_eq!(second.entries, 2);
    assert_eq!(second.signed_at, T0 + CHECKPOINT_INTERVAL_SECS);

    let replacement = ServerKeypair::generate();
    assert!(sign(&db, &replacement, T0 + CHECKPOINT_INTERVAL_SECS));
    assert_eq!(latest(&db, &replacement), second);
}

#[test]
fn a_database_whose_chain_record_is_gone_is_not_opened() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    audit(&Database::open(&path, *MASTER_KEY).expect("open"));
    Connection::open(&path)
        .expect("second connection")
        .execute_batch("DROP TABLE log_chain")
        .expect("drop");
    assert!(matches!(
        Database::open(&path, *MASTER_KEY),
        Err(DbError::LogChainLost)
    ));
}

async fn get(app: &Router, path: &str, token: &str) -> Value {
    let request = Request::get(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("json")
}

#[tokio::test]
async fn moderators_and_users_get_the_signed_head_with_the_digest() {
    let db = memory();
    seed(&db);
    db.create_moderator_session("mod_token", MOD, T0, T0 + 60)
        .expect("session");
    db.create_user_session("user_token", SAM, T0, T0 + 60)
        .expect("session");
    let keypair = ServerKeypair::generate();
    let state = Arc::new(AppState::with_components(
        db,
        keypair.clone(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let app = build_app(Arc::clone(&state));
    let digest = format!("/api/v1/mod/users/{SAM}/digest");
    let summary = format!("/api/v1/user/{SAM}/summary");
    assert!(get(&app, &digest, "mod_token").await["log_checkpoint"].is_null());

    audit(&state.db);
    let scheduler = spawn_deadman_scheduler(Arc::clone(&state), Duration::from_secs(3_600));
    while state.db.latest_log_checkpoint().expect("read").is_none() {
        tokio::task::yield_now().await;
    }
    scheduler.abort();

    let dashboard = get(&app, "/api/v1/mod/dashboard", "mod_token").await;
    for found in [
        &get(&app, &digest, "mod_token").await["log_checkpoint"],
        &dashboard["digests"][0]["log_checkpoint"],
        &get(&app, &summary, "user_token").await["log_checkpoint"],
    ] {
        let signed: SignedLogCheckpoint =
            serde_json::from_value(found.clone()).expect("checkpoint");
        let checkpoint = verify_log_checkpoint(&signed, keypair.public_key()).expect("valid");
        assert_eq!(checkpoint.signed_at, T0);
        assert!(checkpoint.entries >= 1);
    }
}
