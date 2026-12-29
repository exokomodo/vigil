//! `vigilctl verify-log` against databases that the server wrote and someone else changed.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Barrier, LazyLock};
use std::thread;

use rusqlite::Connection;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    LogCheckpoint, ModeratorKeypair, OfflineSecret, RemovalList, RemovalStarter, ServerKeypair,
    ServerPublicKey, SignedLogCheckpoint,
};
use vigil_server::ally_deletion;
use vigil_server::db::{
    AllySettled, CHECKPOINT_INTERVAL_SECS, Database, DbError, NewDevice, Settled, TamperEventRecord,
};
use vigil_server::generate_master_key;
use vigil_server::holds::{HoldKind, set_as_operator};
use vigil_server::record_deletion::ask;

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

    /// Take out the rows of `numbers` and keep their place in the chain, as a deletion has to.
    fn take_out(&self, numbers: &[u64]) {
        for n in numbers {
            self.tamper(&format!(
                "INSERT INTO removed_log_entries
                     SELECT chain_number, prev_hash, entry_hash FROM audit_log WHERE chain_number = {n}
                     UNION ALL
                     SELECT chain_number, prev_hash, entry_hash FROM tamper_events WHERE chain_number = {n};
                 DELETE FROM audit_log WHERE chain_number = {n};
                 DELETE FROM tamper_events WHERE chain_number = {n};"
            ));
        }
    }

    /// Write the entry of a deletion that removed `numbers`, and rows from before the chain.
    fn list(&self, numbers: &[u64], older_audit_rows: u64, older_event_rows: u64) {
        let list = RemovalList::new(
            &numbers.iter().copied().collect::<BTreeSet<_>>(),
            older_audit_rows,
            older_event_rows,
            RemovalStarter::Person,
        );
        self.append_list(&serde_json::to_value(list).expect("list"));
    }

    fn append_list(&self, details: &Value) {
        let id = format!("del_{}", Uuid::new_v4().simple());
        self.db
            .append_audit_log("system", "server", "RECORD_DELETED", Some(&id), details, T0)
            .expect("list");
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
    assert_eq!(
        summary["result"],
        "No entry is missing, and no deletion is listed."
    );
    assert_eq!(summary["removed_entries"], 0);
    assert_eq!(summary["deletions"], json!([]));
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

const LATER: u64 = T0 + CHECKPOINT_INTERVAL_SECS;

#[test]
fn a_listed_removal_is_accepted_and_said_plainly() {
    let server = Server::with_entries();
    let early = server.checkpoint(T0);
    server.take_out(&[2, 3, 6]);
    server.list(&[2, 3, 6], 0, 0);
    let late = server.checkpoint(LATER);

    let summary = server.accepted(&late);
    let result = summary["result"].as_str().expect("text");
    assert!(result.starts_with(
        "THE LOG IS NOT COMPLETE: 3 entries were removed by 1 deletion, on 2026-12-18."
    ));
    assert!(!result.contains("newer than your checkpoint"));
    assert_eq!(summary["removed_entries"], 3);
    assert_eq!(summary["removed_entries_covered_by_checkpoint"], 3);
    assert_eq!(summary["entries_covered_by_checkpoint"], 7);
    let deletion = &summary["deletions"][0];
    assert_eq!(deletion["entries"], 3);
    assert_eq!(deletion["removed_at"], T0);
    assert_eq!(deletion["listed_in_entry"], 7);
    assert_eq!(deletion["started_by"], "person");
    assert_eq!(deletion["covered_by_checkpoint"], true);

    // The checkpoint from before the deletion still fits, and does not vouch for the deletion.
    let summary = server.accepted(&early);
    assert_eq!(summary["entries_covered_by_checkpoint"], 6);
    assert_eq!(summary["removed_entries"], 3);
    assert_eq!(summary["deletions"][0]["covered_by_checkpoint"], false);
    let result = summary["result"].as_str().expect("text");
    assert!(result.contains("1 of the deletions is newer than your checkpoint"));
}

#[test]
fn the_report_of_a_removal_names_nobody_and_no_kind_of_entry() {
    let server = Server::with_entries();
    server.take_out(&[1, 2]);
    server.list(&[1, 2], 0, 0);
    let held = server.checkpoint(T0);
    let mut summary = server.accepted(&held);
    let names: BTreeSet<_> = summary["deletions"][0]
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let expected = [
        "covered_by_checkpoint",
        "deletion_id",
        "entries",
        "kind",
        "listed_in_entry",
        "older_audit_rows",
        "older_event_rows",
        "removed_at",
        "started_by",
    ];
    assert_eq!(names, expected.map(str::to_owned).into());
    summary["deletions"] = Value::Null;
    let text = summary.to_string();
    assert!(!text.contains(SAM) && !text.contains(LAPTOP));
}

#[test]
fn a_removal_that_no_deletion_lists_is_refused_also_by_an_old_checkpoint() {
    let server = Server::with_entries();
    let early = server.checkpoint(T0);
    server.take_out(&[2, 4]);
    server.refused(&early, "entry 2 was removed, and no deletion lists it");
    server.list(&[2], 0, 0);
    let late = server.checkpoint(LATER);
    for held in [&early, &late] {
        server.refused(held, "entry 4 was removed, and no deletion lists it");
    }
}

#[test]
fn an_entry_that_is_listed_and_still_there_is_refused() {
    let server = Server::with_entries();
    server.take_out(&[2]);
    server.list(&[2, 3], 0, 0);
    let held = server.checkpoint(T0);
    server.refused(&held, "entry 3 is still there");

    // Also if its place is among the removed ones as well.
    server.tamper(
        "INSERT INTO removed_log_entries
             SELECT chain_number, prev_hash, entry_hash FROM audit_log WHERE chain_number = 3",
    );
    server.refused(&held, "entry 3 appears more than once");
}

#[test]
fn a_listed_entry_whose_place_is_gone_too_is_refused() {
    let server = Server::with_entries();
    server.take_out(&[2]);
    server.list(&[2], 0, 0);
    let held = server.checkpoint(T0);
    server.tamper("DELETE FROM removed_log_entries");
    server.refused(&held, "entry 2 is missing");
    server.tamper("DROP TABLE removed_log_entries");
    server.refused(&held, "entry 2 is missing");
}

#[test]
fn a_count_that_does_not_fit_the_list_is_refused() {
    let server = Server::with_entries();
    server.take_out(&[2]);
    server.append_list(&json!({
        "entries": 2, "older_audit_rows": 0, "older_event_rows": 0,
        "removed": [[2, 2]], "started_by": "person",
    }));
    let held = server.checkpoint(T0);
    server.refused(&held, "it counts 2 entries, but lists 1");
}

#[test]
fn a_list_that_was_changed_or_is_outside_the_chain_is_refused() {
    let server = Server::with_entries();
    server.take_out(&[2]);
    server.list(&[2], 0, 0);
    let held = server.checkpoint(T0);
    server.take_out(&[3]);
    server.tamper(
        r#"UPDATE audit_log SET details_json = replace(replace(details_json, '[2,2]', '[2,3]'),
             '"entries":1', '"entries":2') WHERE action = 'RECORD_DELETED'"#,
    );
    server.refused(&held, "entry 7 was changed after it was written");

    let outside = Server::with_entries();
    let held = outside.checkpoint(T0);
    outside.take_out(&[2]);
    outside.tamper(
        r#"INSERT INTO audit_log (actor_type, actor_id, action, target_id, details_json, created_at)
         VALUES ('system', 'server', 'RECORD_DELETED', 'del_0123456789abcdef0123456789abcdef',
             '{"entries":1,"older_audit_rows":0,"older_event_rows":0,"removed":[[2,2]],"started_by":"person"}', 1)"#,
    );
    outside.refused(&held, "entry 2 was removed, and no deletion lists it");
}

#[test]
fn a_list_that_the_server_has_not_signed_is_refused_until_it_has() {
    let server = Server::with_entries();
    let held = server.checkpoint(T0);
    server.take_out(&[2]);
    server.list(&[2], 0, 0);
    let unsigned = "entry 7 lists removed entries, but no signed checkpoint covers it";
    server.refused(&held, unsigned);

    // Signed with a key that is not the one of the checkpoint that was kept.
    let other = ServerKeypair::generate();
    assert!(
        server
            .db
            .sign_log_checkpoint_if_due(&other, LATER)
            .expect("sign")
    );
    server.refused(&held, unsigned);

    server.checkpoint(LATER);
    server.accepted(&held);
}

#[test]
fn a_log_with_a_removal_still_shows_an_edited_reordered_or_cut_off_entry() {
    for (change, reason) in [
        (
            "UPDATE audit_log SET actor_id = 'other' WHERE chain_number = 5",
            "entry 5 was changed",
        ),
        (
            "UPDATE removed_log_entries SET entry_hash = prev_hash WHERE chain_number = 2",
            "entry 3 does not follow the entry before it",
        ),
        (
            "UPDATE removed_log_entries SET chain_number = 4 - chain_number + 100;
             UPDATE removed_log_entries SET chain_number = chain_number - 99",
            "entry 2 does not follow the entry before it",
        ),
        (
            "DELETE FROM audit_log WHERE chain_number = 8;
             UPDATE log_chain SET entries = 7,
                 head_hash = (SELECT entry_hash FROM audit_log WHERE chain_number = 7)",
            "ends at entry 7, but the checkpoint covers 8 entries",
        ),
        (
            "INSERT INTO removed_log_entries
                 SELECT chain_number, prev_hash, entry_hash FROM audit_log WHERE chain_number = 8;
             DELETE FROM audit_log WHERE chain_number = 8",
            "entry 8 was removed, and no deletion lists it",
        ),
    ] {
        let server = Server::with_entries();
        server.take_out(&[2, 3]);
        server.list(&[2, 3], 0, 0);
        audit(&server.db, "AFTER").expect("audit");
        let held = server.checkpoint(T0);
        server.accepted(&held);
        server.tamper(change);
        server.refused(&held, reason);
    }
}

#[test]
fn a_removal_among_the_rows_from_before_the_chain_is_counted() {
    let dir = tempfile::tempdir().expect("tempdir");
    Connection::open(dir.path().join("vigil.db"))
        .expect("create")
        .execute_batch(VERSION_0_2_0)
        .expect("old schema");
    let server = Server::open(dir);
    audit(&server.db, "NEW").expect("audit");
    server.tamper("DELETE FROM audit_log WHERE id = 1; DELETE FROM tamper_events");
    server.list(&[], 1, 1);
    let held = server.checkpoint(T0);

    let summary = server.accepted(&held);
    let result = summary["result"].as_str().expect("text");
    assert!(result.contains("2 entries were removed by 1 deletion"));
    assert_eq!(summary["removed_entries"], 0);
    assert_eq!(summary["removed_older_audit_rows"], 1);
    assert_eq!(summary["removed_older_event_rows"], 1);
    assert_eq!(summary["older_audit_rows_not_covered"], 1);
    assert_eq!(summary["older_event_rows_not_covered"], 0);

    // One more than the deletion lists.
    server.tamper("DELETE FROM audit_log WHERE id = 2");
    server.refused(
        &held,
        "audit_log has 0 rows outside the chain, but it had 2 when the chain started, \
         and deletions list 1 of them",
    );
    // An entry of the chain does not make up for it.
    server.tamper(
        "INSERT INTO removed_log_entries
             SELECT chain_number, prev_hash, entry_hash FROM audit_log WHERE action = 'NEW';
         UPDATE audit_log SET chain_number = NULL, prev_hash = NULL, entry_hash = NULL
             WHERE action = 'NEW'",
    );
    server.refused(&held, "entry 1 was removed, and no deletion lists it");
}

#[test]
fn a_deletion_that_lists_more_older_rows_than_are_gone_is_refused() {
    for listed in [1, u64::MAX] {
        let server = Server::with_entries();
        server.list(&[], listed, 0);
        let held = server.checkpoint(T0);
        server.refused(
            &held,
            if listed == 1 {
                "audit_log has 0 rows outside the chain, but it had 0"
            } else {
                "more entries than a log can have"
            },
        );
    }
}

#[test]
fn a_deletion_that_the_server_carried_out_is_accepted_and_hides_no_other_removal() {
    const ALEX: &str = "usr_alex";
    let server = Server::with_entries();
    server
        .db
        .create_user(ALEX, ALEX, None, T0)
        .expect("other user");
    for n in 1..=2 {
        server
            .db
            .append_audit_log("user", SAM, "USER_LOGOUT", None, &json!({}), T0 + n)
            .expect("Sam's entry");
        server
            .db
            .append_audit_log("user", ALEX, "USER_LOGOUT", None, &json!({}), T0 + n)
            .expect("Alex's entry");
    }
    let early = server.checkpoint(T0);
    server.tamper(&format!("UPDATE devices SET unenrolled_at = {T0}"));
    let deletion = ask(&server.db, SAM, RemovalStarter::Person, T0 + 1).expect("ask");
    let done = server
        .db
        .settle_record_deletion(&deletion.id, &server.keypair, deletion.due_at)
        .expect("settle");
    assert_eq!(done, Settled::Deleted(None));
    let late = server
        .db
        .latest_log_checkpoint()
        .expect("read")
        .expect("signed with the deletion");

    // Three events and two entries of Sam, and that Sam asked.
    for (held, covered) in [(&early, 5), (&late, 6)] {
        let summary = server.accepted(held);
        assert_eq!(summary["removed_entries"], 6);
        assert_eq!(summary["removed_entries_covered_by_checkpoint"], covered);
        assert_eq!(summary["deletions"][0]["started_by"], "person");
    }

    server.take_out(&[8]);
    for held in [&early, &late] {
        server.refused(held, "entry 8 was removed, and no deletion lists it");
    }
}

#[test]
fn deleting_the_account_of_an_ally_removes_no_entry() {
    let server = Server::with_entries();
    for id in ["mod_leaves", "mod_stays"] {
        let key = ModeratorKeypair::generate();
        server
            .db
            .create_moderator(
                id,
                &format!("{id}@example.test"),
                id,
                &Uuid::new_v4().simple().to_string(),
                &key.public_key().to_base64url(),
                key.key_id(),
                T0,
            )
            .expect("moderator");
        server
            .db
            .assign_moderator(id, SAM, "viewer", T0)
            .expect("assign");
        server
            .db
            .append_audit_log("moderator", id, "MODERATOR_LOGOUT", None, &json!({}), T0)
            .expect("entry");
    }
    server.tamper(&format!("UPDATE devices SET unenrolled_at = {T0}"));
    let held = server.checkpoint(T0);
    let deletion = ally_deletion::ask(&server.db, "mod_leaves", RemovalStarter::Person, T0 + 1)
        .expect("nothing stands in the way");
    let settled = server
        .db
        .settle_ally_deletion(&deletion.id, deletion.due_at)
        .expect("settle");
    assert!(matches!(settled, AllySettled::Deleted(_)));

    let summary = server.accepted(&held);
    assert_eq!(summary["removed_entries"], 0);
}

#[test]
fn entries_whose_time_was_over_are_accepted_and_hide_no_other_removal() {
    let server = Server::with_entries();
    let early = server.checkpoint(T0);
    let year_later = LATER + 365 * 86_400;
    server
        .db
        .append_audit_log("user", SAM, "USER_LOGOUT", None, &json!({}), year_later)
        .expect("entry of today");
    assert!(
        server
            .db
            .delete_entries_before(LATER, &server.keypair, year_later)
            .expect("end")
    );
    let late = server
        .db
        .latest_log_checkpoint()
        .expect("read")
        .expect("signed with the list");
    for (held, covered) in [(&early, false), (&late, true)] {
        let summary = server.accepted(held);
        // The last event stays: the device never sent a heartbeat, and it shows that something arrived from it.
        assert_eq!(summary["removed_entries"], 5);
        assert_eq!(summary["deletions"][0]["started_by"], "schedule");
        assert_eq!(summary["deletions"][0]["covered_by_checkpoint"], covered);
    }
    server.take_out(&[7]);
    for held in [&early, &late] {
        server.refused(held, "entry 7 was removed, and no deletion lists it");
    }
}
