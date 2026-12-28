//! `vigilctl verify-log` against databases that the server wrote and someone else changed.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Barrier, LazyLock};
use std::thread;

use rusqlite::Connection;
use serde_json::{Value, json};
use vigil_core::{
    LogCheckpoint, OfflineSecret, ServerKeypair, ServerPublicKey, SignedLogCheckpoint,
};
use vigil_server::db::{CHECKPOINT_INTERVAL_SECS, Database, DbError, NewDevice, TamperEventRecord};
use vigil_server::generate_master_key;
use vigil_server::holds::{HoldKind, set_as_operator};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
static MASTER_KEY: LazyLock<[u8; 32]> = LazyLock::new(generate_master_key);

/// The two tables as version 0.2.0 created them, each with rows.
const VERSION_0_2_0: &str = "
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = OFF;
    CREATE TABLE tamper_events (
        id              TEXT PRIMARY KEY,
        device_id       TEXT NOT NULL REFERENCES devices(id),
        seq             INTEGER NOT NULL,
        event_ts        INTEGER NOT NULL,
        received_at     INTEGER NOT NULL,
        severity        TEXT NOT NULL,
        kind            TEXT NOT NULL,
        metadata_json   TEXT NOT NULL
    );
    CREATE TABLE audit_log (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_type      TEXT NOT NULL,
        actor_id        TEXT NOT NULL,
        action          TEXT NOT NULL,
        target_id       TEXT,
        details_json    TEXT NOT NULL,
        created_at      INTEGER NOT NULL
    );
    INSERT INTO tamper_events VALUES
        ('evt_old', 'dev_laptop', 1, 1797000000, 1797000001, 'WARN', 'CLOCK_TAMPER', '{}');
    INSERT INTO audit_log (actor_type, actor_id, action, target_id, details_json, created_at) VALUES
        ('system', 'old', 'FIRST', NULL, '{}', 1797000000),
        ('system', 'old', 'SECOND', 'dev_laptop', '{}', 1797000001),
        ('system', 'old', 'THIRD', NULL, '{}', 1797000002);
    DELETE FROM audit_log WHERE id = 3;";

struct Server {
    dir: tempfile::TempDir,
    db: Database,
    keypair: ServerKeypair,
}

impl Server {
    fn new() -> Self {
        Self::open(tempfile::tempdir().expect("tempdir"))
    }

    fn open(dir: tempfile::TempDir) -> Self {
        let db = Database::open(&dir.path().join("vigil.db"), *MASTER_KEY).expect("open");
        db.create_user(SAM, SAM, None, T0).expect("user");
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
        Self {
            dir,
            db,
            keypair: ServerKeypair::generate(),
        }
    }

    /// Six entries: audit, event, audit, event, audit, event.
    fn with_entries() -> Self {
        let server = Self::new();
        for n in 1..=3 {
            audit(&server.db, &format!("audit_{n}")).expect("audit");
            server
                .db
                .insert_tamper_event(&event(&format!("evt_{n}")))
                .expect("event");
        }
        server
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("vigil.db")
    }

    fn checkpoint(&self, now: u64) -> SignedLogCheckpoint {
        assert!(
            self.db
                .sign_log_checkpoint_if_due(&self.keypair, now)
                .expect("sign")
        );
        self.db
            .latest_log_checkpoint()
            .expect("read")
            .expect("signed")
    }

    fn tamper(&self, sql: &str) {
        let conn = Connection::open(self.path()).expect("second connection");
        conn.execute_batch("PRAGMA foreign_keys = OFF;")
            .expect("pragma");
        conn.execute_batch(sql).expect("tamper");
    }

    fn run(&self, held: &SignedLogCheckpoint, key: &ServerPublicKey) -> Output {
        let file = self.dir.path().join("checkpoint.json");
        fs::write(&file, serde_json::to_string(held).expect("json")).expect("write");
        Command::new(env!("CARGO_BIN_EXE_vigilctl"))
            .arg("verify-log")
            .arg("--db")
            .arg(self.path())
            .arg("--checkpoint")
            .arg(file)
            .arg("--server-key")
            .arg(key.to_base64url())
            .output()
            .expect("run vigilctl verify-log")
    }

    fn accepted(&self, held: &SignedLogCheckpoint) -> Value {
        let output = self.run(held, self.keypair.public_key());
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("summary")
    }

    fn refused(&self, held: &SignedLogCheckpoint, reason: &str) {
        refusal(&self.run(held, self.keypair.public_key()), reason);
    }
}

fn refusal(output: &Output, reason: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "accepted, expected: {reason}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    assert!(stderr.contains(reason), "{stderr} does not say: {reason}");
}

fn audit(db: &Database, action: &str) -> Result<(), DbError> {
    db.append_audit_log("system", "test", action, None, &json!({}), T0)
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

fn payload(signed: &SignedLogCheckpoint) -> LogCheckpoint {
    serde_json::from_str(&signed.payload_jcs).expect("payload")
}

#[test]
fn a_valid_log_is_accepted_while_the_server_has_it_open() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    audit(&server.db, "later").expect("audit");

    let summary = server.accepted(&held);
    assert_eq!(summary["valid"], true);
    assert_eq!(summary["checkpoint_signed_at"], T0);
    assert_eq!(summary["entries_covered_by_checkpoint"], 6);
    assert_eq!(summary["entries_after_checkpoint"], 1);
    assert_eq!(summary["older_audit_rows_not_covered"], 0);
    assert_eq!(summary["older_event_rows_not_covered"], 0);
}

#[test]
fn a_server_key_that_starts_with_a_hyphen_is_accepted() {
    let mut server = Server::with_entries();
    while !server.keypair.public_key().to_base64url().starts_with('-') {
        server.keypair = ServerKeypair::generate();
    }
    let held = server.checkpoint(T0);
    server.accepted(&held);
}

#[test]
fn an_edited_row_is_refused_whichever_column_was_edited() {
    for (table, chain_number, columns) in [
        (
            "audit_log",
            3,
            &[
                "id = 99",
                "actor_type = 'user'",
                "actor_id = 'other'",
                "action = 'OTHER'",
                "target_id = 'other'",
                r#"details_json = '{"n":1}'"#,
                "created_at = 1",
            ][..],
        ),
        (
            "tamper_events",
            4,
            &[
                "id = 'evt_other'",
                "device_id = 'dev_other'",
                "seq = 2",
                "event_ts = 1",
                "received_at = 1",
                "severity = 'INFO'",
                "kind = 'OTHER'",
                "metadata_json = '[]'",
            ][..],
        ),
    ] {
        for edit in columns {
            let server = Server::with_entries();
            let held = server.checkpoint(T0);
            server.tamper(&format!(
                "UPDATE {table} SET {edit} WHERE chain_number = {chain_number}"
            ));
            server.refused(&held, &format!("entry {chain_number} was changed"));
        }
    }
}

#[test]
fn a_value_of_another_type_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.tamper("UPDATE audit_log SET action = x'00' WHERE chain_number = 1");
    server.refused(&held, "cannot be read as written");
}

#[test]
fn a_deleted_row_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.tamper("DELETE FROM tamper_events WHERE id = 'evt_2'");
    server.refused(&held, "entry 4 is missing");
}

#[test]
fn an_entry_that_no_ally_sees_is_checked_like_every_other() {
    let server = Server::new();
    let order = set_as_operator(&server.db, SAM, HoldKind::Order, T0).expect("hold");
    audit(&server.db, "later").expect("audit");
    let held = server.checkpoint(T0);
    let summary = server.accepted(&held);
    assert_eq!(summary["entries_covered_by_checkpoint"], 2);
    server.tamper(&format!(
        "DELETE FROM audit_log WHERE target_id = '{}'",
        order.id
    ));
    server.refused(&held, "entry 1 is missing");
}

#[test]
fn a_row_moved_out_of_the_chain_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.tamper(
        "UPDATE tamper_events SET chain_number = NULL, prev_hash = NULL, entry_hash = NULL
         WHERE id = 'evt_2'",
    );
    server.refused(&held, "entry 4 is missing");
}

#[test]
fn a_row_added_outside_the_chain_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.tamper(
        "INSERT INTO audit_log (actor_type, actor_id, action, details_json, created_at)
         VALUES ('system', 'test', 'FORGED', '{}', 1)",
    );
    server.refused(&held, "audit_log has 1 rows outside the chain");
}

#[test]
fn reordered_rows_are_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.tamper(
        "UPDATE audit_log SET chain_number = -1 WHERE chain_number = 1;
         UPDATE audit_log SET chain_number = 1 WHERE chain_number = 3;
         UPDATE audit_log SET chain_number = 3 WHERE chain_number = -1;",
    );
    server.refused(&held, "entry 1 does not follow the entry before it");

    let swapped = Server::with_entries();
    let held = swapped.checkpoint(T0);
    swapped.tamper(
        "UPDATE audit_log SET id = -1 WHERE id = 1;
         UPDATE audit_log SET id = 1 WHERE id = 2;
         UPDATE audit_log SET id = 2 WHERE id = -1;",
    );
    swapped.refused(&held, "entry 1 was changed");
}

#[test]
fn a_truncated_tail_is_refused_only_by_a_checkpoint_that_covers_it() {
    let server = Server::with_entries();
    let early = server.checkpoint(T0);
    audit(&server.db, "SEVENTH").expect("audit");
    let late = server.checkpoint(T0 + CHECKPOINT_INTERVAL_SECS);

    server.tamper("DELETE FROM audit_log WHERE chain_number = 7");
    server.refused(
        &late,
        "ends at entry 6, but the checkpoint covers 7 entries",
    );
    server.refused(&early, "ends at entry 6, but the database recorded 7");

    server.tamper(
        "UPDATE log_chain SET entries = 6,
             head_hash = (SELECT entry_hash FROM tamper_events WHERE chain_number = 6)",
    );
    server.refused(
        &late,
        "ends at entry 6, but the checkpoint covers 7 entries",
    );
    server.accepted(&early);

    audit(&server.db, "REPLACED").expect("audit");
    server.refused(&late, "not the one the checkpoint was signed for");
}

#[test]
fn a_wrong_key_or_an_edited_checkpoint_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    let other = ServerKeypair::generate();
    refusal(
        &server.run(&held, other.public_key()),
        "signed with another server key",
    );

    let mut renamed = held.clone();
    renamed.server_pk_b64 = other.public_key().to_base64url();
    refusal(
        &server.run(&renamed, other.public_key()),
        "signature verification failed",
    );

    let mut edited = held;
    edited.payload_jcs = edited.payload_jcs.replace("\"entries\":6", "\"entries\":5");
    server.refused(&edited, "signature verification failed");
}

#[test]
fn a_checkpoint_of_another_database_is_refused() {
    let server = Server::with_entries();
    let mut other = Server::with_entries();
    other.keypair = server.keypair.clone();
    server.refused(&other.checkpoint(T0), "but this database holds log");
}

#[test]
fn a_database_without_a_chain_is_refused() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    let old = tempfile::tempdir().expect("tempdir");
    Connection::open(old.path().join("vigil.db"))
        .expect("create")
        .execute_batch(VERSION_0_2_0)
        .expect("schema");
    let output = Command::new(env!("CARGO_BIN_EXE_vigilctl"))
        .arg("verify-log")
        .arg("--db")
        .arg(old.path().join("vigil.db"))
        .arg("--checkpoint")
        .arg({
            let file = old.path().join("checkpoint.json");
            fs::write(&file, serde_json::to_string(&held).expect("json")).expect("write");
            file
        })
        .arg("--server-key")
        .arg(server.keypair.public_key().to_base64url())
        .output()
        .expect("run");
    refusal(&output, "holds no readable log chain");
}

#[test]
fn an_existing_database_keeps_its_rows_and_says_that_they_are_not_covered() {
    let dir = tempfile::tempdir().expect("tempdir");
    Connection::open(dir.path().join("vigil.db"))
        .expect("create")
        .execute_batch(VERSION_0_2_0)
        .expect("old schema");

    let server = Server::open(dir);
    audit(&server.db, "NEW").expect("audit");
    server
        .db
        .insert_tamper_event(&event("evt_new"))
        .expect("event");
    drop(Database::open(&server.path(), *MASTER_KEY).expect("open again"));

    let log = server.db.list_audit_log(10).expect("audit log");
    let rows: Vec<_> = log.iter().map(|r| (r.id, r.action.as_str())).collect();
    assert_eq!(rows, [(4, "NEW"), (2, "SECOND"), (1, "FIRST")]);

    let held = server.checkpoint(T0);
    let summary = server.accepted(&held);
    assert_eq!(summary["entries_covered_by_checkpoint"], 2);
    assert_eq!(summary["older_audit_rows_not_covered"], 2);
    assert_eq!(summary["older_event_rows_not_covered"], 1);

    server.tamper("UPDATE audit_log SET action = 'EDITED' WHERE id = 1");
    server.accepted(&held);
    server.tamper("DELETE FROM audit_log WHERE id = 1");
    server.refused(
        &held,
        "audit_log has 1 rows outside the chain, but it had 2",
    );
    server.tamper("UPDATE log_chain SET older_audit_rows = 1");
    server.refused(&held, "entry 1 does not follow the entry before it");
}

#[test]
fn writers_on_two_connections_extend_one_chain() {
    const WRITERS: usize = 6;
    const ROUNDS: usize = 25;
    let server = Server::new();
    let second = Database::open(&server.path(), *MASTER_KEY).expect("second connection");
    let barrier = Barrier::new(WRITERS);
    thread::scope(|scope| {
        for writer in 0..WRITERS {
            let db = if writer % 2 == 0 { &server.db } else { &second };
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for round in 0..ROUNDS {
                    audit(db, "CONCURRENT").expect("audit");
                    db.in_transaction(|tx| {
                        tx.insert_tamper_event(&event(&format!("evt_{writer}_{round}")))?;
                        tx.append_audit_log("system", "test", "PAIRED", None, &json!({}), T0)
                    })
                    .expect("pair");
                    let undone = db.in_transaction(|tx| {
                        tx.append_audit_log("system", "test", "UNDONE", None, &json!({}), T0)?;
                        Err::<(), _>(DbError::NotFound("undo".to_owned()))
                    });
                    assert!(matches!(undone, Err(DbError::NotFound(_))));
                }
            });
        }
    });

    let held = server.checkpoint(T0);
    assert_eq!(payload(&held).entries, (WRITERS * ROUNDS * 3) as u64);
    server.accepted(&held);
}

#[test]
fn a_backup_of_a_running_server_restores_a_log_that_verifies() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    audit(&server.db, "after the checkpoint").expect("audit");
    let wal = server.dir.path().join("vigil.db-wal");
    assert!(
        fs::metadata(wal).expect("wal").len() > 0,
        "entries wait in the log"
    );

    // SQLite's online backup, while the server still has the database open.
    let restore_dir = tempfile::tempdir().expect("tempdir");
    let live = Connection::open(server.path()).expect("open live database");
    let mut copy = Connection::open(restore_dir.path().join("vigil.db")).expect("open copy");
    rusqlite::backup::Backup::new(&live, &mut copy)
        .expect("backup")
        .run_to_completion(64, std::time::Duration::ZERO, None)
        .expect("back up");
    drop((live, copy));

    let Server { keypair, .. } = server;
    let restored = Server {
        db: Database::open(&restore_dir.path().join("vigil.db"), *MASTER_KEY).expect("open"),
        dir: restore_dir,
        keypair,
    };
    let summary = restored.accepted(&held);
    assert_eq!(summary["entries_covered_by_checkpoint"], 6);
    assert_eq!(summary["entries_after_checkpoint"], 1);
}
