//! A database that the previous release wrote, as `docs/upgrades.md` says to upgrade it.
//!
//! The fixture in `tests/fixtures/v0.2.0/` was written by release 0.2.0 itself, through
//! `scripts/generate-upgrade-fixtures.bash`. That release kept no key file, so the server refuses the
//! database until `replace-lost-keys` ties it to new keys. After that every row is kept, the device
//! that 0.2.0 enrolled is still authenticated, its next heartbeat is accepted, and it is still served
//! the policy its moderator signed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use serde_json::Value;
use tower::ServiceExt;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, SignedEnvelope, sign_device_request, verify_heartbeat_answer,
    verify_policy,
};
use vigil_server::clock::{ManualServerClock, ServerClock as _};
use vigil_server::keys::{KeyError, KeySource, open_database, replace_lost_keys};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v0.2.0");

/// Tables whose rows the previous release wrote and people rely on.
const KEPT: [&str; 7] = [
    "users",
    "moderators",
    "devices",
    "policies",
    "heartbeats",
    "tamper_events",
    "audit_log",
];

struct Upgraded {
    _dir: tempfile::TempDir,
    db: PathBuf,
    /// A second copy that nothing upgrades. Even a read-only connection to a WAL database writes
    /// beside it, so the committed file is never opened.
    original: PathBuf,
    fixture: Value,
}

impl Upgraded {
    fn copy() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("vigil.db");
        let original = dir.path().join("original.db");
        for copy in [&db, &original] {
            std::fs::copy(Path::new(FIXTURE).join("vigil.db"), copy).expect("copy fixture");
        }
        let fixture =
            std::fs::read_to_string(Path::new(FIXTURE).join("fixture.json")).expect("read");
        Self {
            _dir: dir,
            db,
            original,
            fixture: serde_json::from_str(&fixture).expect("fixture.json"),
        }
    }

    fn keys(&self) -> KeySource {
        KeySource::from_operator(None, None, &self.db).expect("key source")
    }

    fn at(&self, pointer: &str) -> &str {
        self.fixture
            .pointer(pointer)
            .and_then(Value::as_str)
            .expect(pointer)
    }

    fn number(&self, pointer: &str) -> u64 {
        self.fixture
            .pointer(pointer)
            .and_then(Value::as_u64)
            .expect(pointer)
    }

    fn device(&self) -> DeviceKeypair {
        DeviceKeypair::from_secret_base64url(self.at("/device/secret_b64")).expect("device key")
    }

    /// Replace the lost keys, then start as the server does.
    fn start(&self) -> (axum::Router, Arc<ManualServerClock>) {
        replace_lost_keys(&self.db, &self.keys(), self.number("/last_heartbeat_at"))
            .expect("replace lost keys")
            .expect("keys were replaced");
        let now = self.number("/next_heartbeat/timestamp");
        let (db, keypair) = open_database(&self.db, &self.keys(), now).expect("start");
        let clock = Arc::new(ManualServerClock::new(now));
        let state = AppState::with_components(db, keypair, clock.clone(), AlertDispatcher::new());
        (build_app(Arc::new(state)), clock)
    }
}

/// Every row of `table`, in the columns that `old` has, oldest first.
fn rows(conn: &Connection, old: &Connection, table: &str) -> Vec<Vec<Sql>> {
    let mut columns = old
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .expect("columns");
    let columns: Vec<String> = columns
        .query_map([], |r| r.get(0))
        .expect("columns")
        .collect::<Result<_, _>>()
        .expect("columns");
    let sql = format!("SELECT {} FROM {table} ORDER BY rowid", columns.join(", "));
    let mut statement = conn.prepare(&sql).expect(&sql);
    statement
        .query_map([], |r| {
            (0..columns.len()).map(|i| r.get::<_, Sql>(i)).collect()
        })
        .expect(&sql)
        .collect::<Result<_, _>>()
        .expect(&sql)
}

async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[test]
fn the_server_refuses_the_database_until_its_lost_keys_are_replaced() {
    let upgraded = Upgraded::copy();
    for _ in 0..2 {
        assert!(matches!(
            open_database(&upgraded.db, &upgraded.keys(), 0),
            Err(KeyError::Unrecorded)
        ));
    }
    assert!(
        !upgraded.db.with_extension("db.keys").exists(),
        "no keys were made"
    );
}

#[tokio::test]
async fn every_row_is_kept_and_the_device_stays_connected() {
    let upgraded = Upgraded::copy();
    let (app, clock) = upgraded.start();

    let old = Connection::open(&upgraded.original).expect("fixture");
    let conn = Connection::open(&upgraded.db).expect("upgraded");
    for table in KEPT {
        let before = rows(&old, &old, table);
        let after = rows(&conn, &old, table);
        assert!(!before.is_empty(), "the fixture has rows in {table}");
        assert_eq!(
            after[..before.len()],
            before[..],
            "{table} kept every row as it was"
        );
    }

    // The next heartbeat of the 0.2.0 daemon, signed by 0.2.0 and replayed byte for byte.
    let device_id = upgraded.at("/device/id");
    let next = |field: &str| upgraded.at(&format!("/next_heartbeat/{field}")).to_owned();
    let request = Request::builder()
        .method(Method::POST)
        .uri(next("path"))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", device_id)
        .header(
            "X-Device-Timestamp",
            upgraded.number("/next_heartbeat/timestamp"),
        )
        .header("X-Device-Signature", next("signature"))
        .body(Body::from(next("body")))
        .expect("request");
    let (status, answer) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["latest_policy_version"],
        upgraded.number("/policy/version")
    );
    // The 0.2.0 daemon ignores the signature of the whole answer. A newer one finds it valid.
    let (_, keypair) = open_database(&upgraded.db, &upgraded.keys(), clock.now_unix_ts())
        .expect("the server's key");
    let read = verify_heartbeat_answer(
        keypair.public_key(),
        device_id,
        next("body").as_bytes(),
        answer.to_string().as_bytes(),
    );
    assert!(read.expect("signed answer").answers_request);
    let (last_seq, heartbeats, gaps): (i64, i64, i64) = conn
        .query_row(
            "SELECT (SELECT last_heartbeat_seq FROM devices WHERE id = ?1),
                    (SELECT COUNT(*) FROM heartbeats WHERE device_id = ?1),
                    (SELECT COUNT(*) FROM gaps WHERE device_id = ?1)",
            [device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("device");
    assert_eq!((last_seq, heartbeats, gaps), (4, 4, 0));

    // The policy that the moderator signed under 0.2.0 is still served, and still verifies.
    let now = clock.now_unix_ts();
    let path = "/api/v1/policy/latest";
    let request = Request::builder()
        .uri(path)
        .header("X-Device-Id", device_id)
        .header("X-Device-Timestamp", now)
        .header(
            "X-Device-Signature",
            sign_device_request(&upgraded.device(), "GET", path, now, &[]),
        )
        .body(Body::empty())
        .expect("request");
    let (status, answer) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let envelope: SignedEnvelope = serde_json::from_value(answer).expect("envelope");
    let moderator =
        ModeratorKeypair::from_secret_base64url(upgraded.at("/moderator/secret_b64")).expect("key");
    let policy = verify_policy(&envelope, moderator.public_key())
        .expect("signature")
        .policy;
    assert_eq!(policy.policy_id, upgraded.at("/policy/id"));
    assert_eq!(policy.policy_version, upgraded.number("/policy/version"));
}
