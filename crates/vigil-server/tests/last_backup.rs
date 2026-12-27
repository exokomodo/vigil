//! What moderators and the operator's monitor learn about the last copy of the database, and what they do not.

use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_server::backups::BackupDir;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::metrics::MetricsToken;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

/// 2026-12-18 at 13:20 UTC.
const T0: u64 = 1_797_600_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const ROUTE: &str = "/api/v1/mod/last-backup";

/// A copy begun an hour before [`T0`].
const HOUR_OLD: &str = "vigil-20261218T122000Z.db";
/// A copy begun nine days before [`T0`].
const NINE_DAYS_OLD: &str = "vigil-20261209T132000Z.db";

struct Server {
    app: Router,
    moderator: String,
    user: String,
    metrics_token: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn server(backup_dir: Option<&Path>) -> Server {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key();
    db.create_moderator(
        "mod_ally",
        "ally@example.test",
        "Ally",
        &random(),
        &key.to_base64url(),
        key.key_id(),
        T0,
    )
    .expect("moderator");
    db.create_user("usr_sam", "Sam", None, T0).expect("user");
    let (moderator, user, metrics_token) = (random(), random(), random());
    db.create_moderator_session(&moderator, "mod_ally", T0, T0 + HOUR)
        .expect("moderator session");
    db.create_user_session(&user, "usr_sam", T0, T0 + HOUR)
        .expect("user session");
    let mut state = AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    )
    .with_metrics_token(MetricsToken::parse(&metrics_token).expect("token"));
    if let Some(dir) = backup_dir {
        state = state.with_backup_dir(BackupDir::new(dir.to_owned()));
    }
    Server {
        app: build_app(Arc::new(state)),
        moderator,
        user,
        metrics_token,
    }
}

async fn get(server: &Server, path: &str, bearer: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(path);
    if let Some(token) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = request.body(Body::empty()).expect("request");
    let response = server.app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// What a moderator gets for `dir`, after checking that the metrics have the same time or none.
async fn answer_for(dir: Option<&Path>) -> Value {
    let server = server(dir);
    let (status, body) = get(&server, ROUTE, Some(&server.moderator)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: Value = serde_json::from_str(&body).expect("json");

    let (status, metrics) = get(&server, "/api/v1/metrics", Some(&server.metrics_token)).await;
    assert_eq!(status, StatusCode::OK);
    let sample = metrics
        .lines()
        .find_map(|line| line.strip_prefix("vigil_last_backup_timestamp_seconds "));
    let expected = answer.get("made_at").map(Value::to_string);
    assert_eq!(sample, expected.as_deref());
    if let Some(dir) = dir {
        let dir = dir.to_str().expect("path");
        assert!(!body.contains(dir) && !metrics.contains(dir));
    }
    answer
}

fn write(dir: &TempDir, name: &str, content: &[u8], modified_at: u64) {
    let path = dir.path().join(name);
    fs::write(&path, content).expect("write");
    File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(UNIX_EPOCH + Duration::from_secs(modified_at)))
        .expect("set the time");
}

fn nothing(state: &str) -> Value {
    json!({ "state": state, "server_unix_ts": T0 })
}

fn made(state: &str, at: u64) -> Value {
    json!({ "state": state, "made_at": at, "server_unix_ts": T0 })
}

#[tokio::test]
async fn without_the_option_no_backup_is_known() {
    assert_eq!(answer_for(None).await, nothing("not_set_up"));
}

#[tokio::test]
async fn the_newest_copy_counts() {
    let dir = TempDir::new().expect("dir");
    write(&dir, NINE_DAYS_OLD, b"copy", T0 - 9 * DAY);
    assert_eq!(
        answer_for(Some(dir.path())).await,
        made("old", T0 - 9 * DAY)
    );
    write(&dir, HOUR_OLD, b"copy", T0 - HOUR + 5);
    assert_eq!(
        answer_for(Some(dir.path())).await,
        made("recent", T0 - HOUR)
    );
}

#[tokio::test]
async fn unfinished_and_foreign_files_do_not_count() {
    let dir = TempDir::new().expect("dir");
    assert_eq!(answer_for(Some(dir.path())).await, nothing("none_found"));
    write(&dir, &format!("{HOUR_OLD}.partial"), b"half", T0 - HOUR);
    write(&dir, HOUR_OLD, b"", T0 - HOUR);
    write(&dir, "vigil.db", b"copy", T0 - HOUR);
    write(&dir, "notes.txt", b"copy", T0 - HOUR);
    fs::create_dir(dir.path().join("vigil-20261218T120000Z.db")).expect("directory");
    assert_eq!(answer_for(Some(dir.path())).await, nothing("none_found"));
}

#[tokio::test]
async fn neither_a_new_file_time_nor_a_wrong_clock_makes_a_copy_recent() {
    let dir = TempDir::new().expect("dir");
    // Copied again today: the name still says when the database was read.
    write(&dir, NINE_DAYS_OLD, b"copy", T0);
    // Made while the clock was a year ahead.
    write(&dir, "vigil-20271218T132000Z.db", b"copy", T0 + 365 * DAY);
    assert_eq!(
        answer_for(Some(dir.path())).await,
        made("old", T0 - 9 * DAY)
    );
}

#[tokio::test]
async fn a_directory_that_cannot_be_read_is_unknown() {
    let dir = TempDir::new().expect("dir");
    let missing = dir.path().join("missing");
    assert_eq!(answer_for(Some(&missing)).await, nothing("unreadable"));
    write(&dir, "file", b"not a directory", T0);
    let file = dir.path().join("file");
    assert_eq!(answer_for(Some(&file)).await, nothing("unreadable"));
}

#[cfg(unix)]
#[tokio::test]
async fn the_content_of_a_copy_is_never_read() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("dir");
    write(&dir, HOUR_OLD, b"copy", T0 - HOUR);
    let no_access = fs::Permissions::from_mode(0o000);
    fs::set_permissions(dir.path().join(HOUR_OLD), no_access).expect("permissions");
    assert_eq!(
        answer_for(Some(dir.path())).await,
        made("recent", T0 - HOUR)
    );
}

#[tokio::test]
async fn only_a_signed_in_moderator_may_ask() {
    let dir = TempDir::new().expect("dir");
    write(&dir, HOUR_OLD, b"copy", T0 - HOUR);
    let server = server(Some(dir.path()));
    let wrong = random();
    for bearer in [
        None,
        Some(&server.user),
        Some(&server.metrics_token),
        Some(&wrong),
    ] {
        let (status, body) = get(&server, ROUTE, bearer.map(String::as_str)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("made_at") && !body.contains("recent"));
    }
    // The routes that need no session say nothing about it.
    for path in ["/api/v1/health", "/api/v1/health/ready"] {
        assert!(!get(&server, path, None).await.1.contains("backup"));
    }
}
