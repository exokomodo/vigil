//! `vigilctl verify-log` on a database that the previous release wrote, after the upgrade that
//! `docs/upgrades.md` describes. Its fixture is in `crates/vigil-server/tests/fixtures/v0.2.0/`.

use std::process::Command;

use serde_json::{Value, json};
use vigil_server::keys::{KeySource, open_database, replace_lost_keys};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vigil-server/tests/fixtures/v0.2.0/vigil.db"
);
/// After the fixture's last heartbeat.
const NOW: u64 = 1_797_610_000;

#[test]
fn the_log_of_an_upgraded_database_verifies_and_counts_the_older_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vigil.db");
    // Even a read-only connection to a WAL database writes beside it, so the committed file is
    // never opened.
    let original = dir.path().join("original.db");
    for copy in [&db_path, &original] {
        std::fs::copy(FIXTURE, copy).expect("copy fixture");
    }
    let keys = KeySource::from_operator(None, None, &db_path).expect("key source");
    replace_lost_keys(&db_path, &keys, NOW)
        .expect("replace lost keys")
        .expect("keys were replaced");
    let (db, keypair) = open_database(&db_path, &keys, NOW).expect("start");

    db.append_audit_log("system", "test", "BEFORE_CHECKPOINT", None, &json!({}), NOW)
        .expect("audit");
    assert!(db.sign_log_checkpoint_if_due(&keypair, NOW).expect("sign"));
    let held = db.latest_log_checkpoint().expect("read").expect("signed");
    db.append_audit_log("system", "test", "AFTER_CHECKPOINT", None, &json!({}), NOW)
        .expect("audit");

    let checkpoint = dir.path().join("checkpoint.json");
    std::fs::write(&checkpoint, serde_json::to_string(&held).expect("json")).expect("write");
    let output = Command::new(env!("CARGO_BIN_EXE_vigilctl"))
        .arg("verify-log")
        .arg("--db")
        .arg(&db_path)
        .arg("--checkpoint")
        .arg(&checkpoint)
        .arg("--server-key")
        .arg(keypair.public_key().to_base64url())
        .output()
        .expect("run vigilctl verify-log");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary");
    assert_eq!(summary["valid"], true);
    assert_eq!(summary["entries_after_checkpoint"], 1);

    // The rows 0.2.0 wrote come before the chain, and are counted rather than dropped.
    let old = rusqlite::Connection::open(&original).expect("fixture");
    let count = |table: &str| -> i64 {
        old.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect(table)
    };
    assert_eq!(summary["older_audit_rows_not_covered"], count("audit_log"));
    assert_eq!(
        summary["older_event_rows_not_covered"],
        count("tamper_events")
    );
}
