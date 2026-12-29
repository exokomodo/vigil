//! Deleting the record of one person: it never removes the silence of an enrolled device, it takes everything of that
//! person and nothing of anybody else, it tells nobody of a hidden hold, and a restored backup does not undo it.

#[path = "support/test_log.rs"]
mod test_log;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::types::Value as Sql;
use rusqlite::{Connection, params_from_iter};
use serde_json::{Value, json};
use test_log::TestLog;
use uuid::Uuid;
use vigil_core::{OfflineSecret, RemovalStarter, ServerKeypair};
use vigil_server::db::{
    DEFAULT_ORGANIZATION, Database, DbError, NewDevice, Obstacle, Settled, TamperEventRecord,
};
use vigil_server::generate_master_key;
use vigil_server::holds::{HOLD_GRACE_SECS, HoldKind, set_as_operator};
use vigil_server::record_deletion::{
    AskError, DeletionListState, DeletionLists, KEPT_AFTER_RELEASE_SECS, SettleReport, WAIT_SECS,
    ask, cancel, settle,
};

const DAY: u64 = 86_400;
const T0: u64 = 1_797_753_600;
const ASKED: u64 = T0 + 10 * DAY;
const DUE: u64 = ASKED + WAIT_SECS;
/// When the record of a person ends by itself after [`Server::release`].
const ENDS: u64 = T0 + DAY + KEPT_AFTER_RELEASE_SECS;
/// Every text about one person has their mark, so that a search finds what is left of them.
const SAM: &str = "usr_zqsam";
const ALEX: &str = "usr_zqalex";
const SAM_LAPTOP: &str = "dev_zqsam";
const ALEX_LAPTOP: &str = "dev_zqalex";
const PAT: &str = "mod_pat";

struct Server {
    db: Database,
    keypair: ServerKeypair,
    key: [u8; 32],
    dir: tempfile::TempDir,
}

fn device(db: &Database, id: &str, user_id: &str, enrolled_at: u64) {
    db.create_device(&NewDevice {
        id,
        user_id,
        name: &format!("name_{id}"),
        platform: "linux",
        device_pk_b64: "",
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at,
    })
    .expect("device");
}

fn server() -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("backups")).expect("folder");
    let key = generate_master_key();
    let db = Database::open(&dir.path().join("vigil.db"), key).expect("create");
    let password = Uuid::new_v4().simple().to_string();
    db.create_moderator(PAT, "pat@allies.example", "Pat", &password, "pk", "kid", T0)
        .expect("moderator");
    for (user, laptop) in [(SAM, SAM_LAPTOP), (ALEX, ALEX_LAPTOP)] {
        db.create_user(user, &format!("name_{user}"), None, T0)
            .expect("user");
        db.assign_moderator(PAT, user, "primary", T0)
            .expect("assign");
        device(&db, laptop, user, T0);
    }
    Server {
        db,
        keypair: ServerKeypair::generate(),
        key,
        dir,
    }
}

impl Server {
    fn path(&self) -> PathBuf {
        self.dir.path().join("vigil.db")
    }

    fn beside(&self) -> PathBuf {
        self.dir.path().join("vigil.db.deletions")
    }

    fn backups(&self) -> PathBuf {
        self.dir.path().join("backups")
    }

    fn in_backups(&self) -> PathBuf {
        self.backups().join("vigil.db.deletions")
    }

    fn sql(&self) -> Connection {
        let conn = Connection::open(self.path()).expect("open directly");
        // As the server does, so that a search of the file finds only what the server left there.
        conn.pragma_update(None, "secure_delete", "ON")
            .expect("pragma");
        conn
    }

    fn run(&self, sql: &str) {
        self.sql().execute_batch(sql).expect("statement");
    }

    /// Release every device of `user`.
    fn release(&self, user: &str) {
        self.run(&format!(
            "UPDATE devices SET unenrolled_at = {T0} + 86400, deadman_state = 'unenrolled' WHERE user_id = '{user}'"
        ));
    }

    /// The list after a start of the server.
    fn lists(&self, now: u64) -> DeletionLists {
        let lists = DeletionLists::new(&self.path(), Some(&self.backups()));
        lists.repeat(&self.db, &self.keypair, now).expect("start");
        lists
    }

    fn settle(&self, now: u64) -> SettleReport {
        let lists = self.lists(now);
        settle(&self.db, &self.keypair, &lists, now).expect("settle")
    }

    fn obstacles(&self, starter: RemovalStarter, now: u64) -> Vec<Obstacle> {
        match ask(&self.db, SAM, starter, now) {
            Err(AskError::Refused(obstacles)) => obstacles,
            Err(AskError::Db(_)) => panic!("the database failed"),
            Ok(_) => panic!("it was accepted"),
        }
    }

    fn state(&self) -> String {
        self.sql()
            .query_row(
                "SELECT state FROM record_deletions WHERE user_id = ?1 ORDER BY rowid DESC LIMIT 1",
                [SAM],
                |r| r.get(0),
            )
            .expect("state")
    }

    fn count(&self, table: &str, condition: &str) -> i64 {
        self.sql()
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE {condition}"),
                [],
                |r| r.get(0),
            )
            .expect("count")
    }

    fn sam_exists(&self) -> bool {
        self.db.get_user(SAM).expect("read").is_some()
    }

    /// What an ally of Sam sees of the log, without the IDs and times.
    fn seen_by_ally(&self) -> Vec<(String, Option<String>, String)> {
        self.db
            .list_audit_log_for_moderator(PAT, 100)
            .expect("log")
            .into_iter()
            .map(|entry| (entry.action, entry.target_id, entry.details_json))
            .collect()
    }

    /// A copy of the database as it is now, as a backup makes it.
    fn back_up(&self) -> PathBuf {
        let copy = self.dir.path().join(format!("{}.copy", Uuid::new_v4()));
        self.sql()
            .execute("VACUUM INTO ?1", [copy.to_str().expect("path")])
            .expect("backup");
        copy
    }

    /// Put `copy` in the place of the database. The server is stopped meanwhile.
    fn restore(self, copy: &Path) -> Self {
        let Self {
            db,
            keypair,
            key,
            dir,
        } = self;
        drop(db);
        let path = dir.path().join("vigil.db");
        for ending in ["-wal", "-shm"] {
            let _ = fs::remove_file(dir.path().join(format!("vigil.db{ending}")));
        }
        fs::copy(copy, &path).expect("restore");
        let db = Database::open(&path, key).expect("open");
        Self {
            db,
            keypair,
            key,
            dir,
        }
    }

    /// Delete Sam's record, and return a backup from before.
    fn with_deletion() -> (Self, PathBuf) {
        let server = server();
        server.lists(T0);
        let copy = server.back_up();
        server.release(SAM);
        ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
        assert_eq!(server.settle(DUE).deleted, 1);
        (server, copy)
    }

    fn restart_lists(&self, now: u64) -> DeletionListState {
        self.lists(now).state()
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("file")).expect("json")
}

/// Set a hold that no ally may know of: an order, or one of the person.
fn hidden_hold(server: &Server, by_person: bool, now: u64) {
    if by_person {
        server.run(&format!(
            "INSERT INTO record_holds (id, user_id, kind, set_by, code_hash, set_at, confirmed_at)
             VALUES ('hold_own', '{SAM}', 'case', 'person', 'hash', {now}, {now})"
        ));
    } else {
        set_as_operator(&server.db, SAM, HoldKind::Order, now).expect("order");
    }
}

#[test]
fn a_record_is_deleted_after_14_days_and_not_before() {
    let server = server();
    server.release(SAM);
    let deletion = ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    assert_eq!((deletion.asked_at, deletion.due_at), (ASKED, DUE));
    assert!(matches!(
        ask(&server.db, SAM, RemovalStarter::Person, ASKED),
        Err(AskError::Db(DbError::Conflict(_)))
    ));
    let early = server.settle(DUE - 1);
    assert_eq!((early.deleted, early.stopped, early.all_done), (0, 0, true));
    assert!(server.sam_exists());
    let done = server.settle(DUE);
    assert_eq!((done.deleted, done.stopped, done.all_done), (1, 0, true));
    assert!(!server.sam_exists());
    assert!(server.db.get_user(ALEX).expect("read").is_some());
}

#[test]
fn nobody_asks_for_an_unknown_person_or_too_early_in_the_name_of_the_schedule() {
    let server = server();
    server.release(SAM);
    assert!(matches!(
        ask(&server.db, "usr_other", RemovalStarter::Person, ASKED),
        Err(AskError::Db(DbError::NotFound(_)))
    ));
    assert!(matches!(
        ask(&server.db, SAM, RemovalStarter::Schedule, ASKED),
        Err(AskError::Db(DbError::Conflict(_)))
    ));
    assert_eq!(server.count("record_deletions", "1"), 0);
}

#[test]
fn a_record_ends_by_itself_a_year_after_the_last_release_and_only_then() {
    let server = server();
    let ends = || {
        server
            .db
            .in_transaction(|tx| tx.record_ends_at(SAM))
            .expect("read")
    };
    let people = |now| server.db.people_whose_record_ends(now).expect("read");
    let is_too_early = |now| {
        matches!(
            ask(&server.db, SAM, RemovalStarter::Schedule, now),
            Err(AskError::Db(DbError::Conflict(_)))
        )
    };
    // A device that is enrolled, however silent, is no reason to delete anything.
    assert_eq!(ends(), None);
    assert!(is_too_early(ENDS + 1_000 * DAY));
    // One of two is released.
    device(&server.db, "dev_second", SAM, T0);
    server.run(&format!(
        "UPDATE devices SET unenrolled_at = {T0}, deadman_state = 'unenrolled' WHERE id = 'dev_second'"
    ));
    assert_eq!(ends(), None);
    assert_eq!(people(ENDS + 1_000 * DAY).len(), 0);
    server.release(SAM);
    assert_eq!(ends(), Some(ENDS));
    assert_eq!(people(ENDS - 1).len(), 0);
    assert!(is_too_early(ENDS - 1));
    assert_eq!(people(ENDS), [SAM]);
    let deletion = ask(&server.db, SAM, RemovalStarter::Schedule, ENDS).expect("ask");
    assert_eq!(deletion.due_at, ENDS + WAIT_SECS);
    // While it waits there is no second one.
    assert_eq!(ends(), None);
    assert_eq!(people(ENDS + DAY).len(), 0);
    assert_eq!(server.settle(deletion.due_at - 1).deleted, 0);
    assert_eq!(server.settle(deletion.due_at).deleted, 1);
    assert!(!server.sam_exists());
    assert!(server.db.get_user(ALEX).expect("read").is_some());
}

#[test]
fn a_person_who_never_had_a_device_is_never_deleted_on_schedule() {
    let server = server();
    server
        .db
        .create_user("usr_new", "New", None, T0)
        .expect("user");
    let far = ENDS + 1_000 * DAY;
    let ends = server.db.in_transaction(|tx| tx.record_ends_at("usr_new"));
    assert_eq!(ends.expect("read"), None);
    let people = server.db.people_whose_record_ends(far).expect("read");
    assert_eq!(people.len(), 0);
    assert!(matches!(
        ask(&server.db, "usr_new", RemovalStarter::Schedule, far),
        Err(AskError::Db(DbError::Conflict(_)))
    ));
}

#[test]
fn what_stands_in_the_way_of_a_deletion_stops_the_schedule_too() {
    let server = server();
    server.release(SAM);
    let hold = set_as_operator(&server.db, SAM, HoldKind::Case, ENDS).expect("hold");
    let refused = |now| server.obstacles(RemovalStarter::Schedule, now);
    assert_eq!(refused(ENDS), [Obstacle::Hold]);
    let ended = ENDS + DAY;
    server.run(&format!(
        "UPDATE record_holds SET ended_at = {ended} WHERE id = '{}'",
        hold.id
    ));
    assert_eq!(refused(ended + HOLD_GRACE_SECS - 1), [Obstacle::Hold]);
    ask(
        &server.db,
        SAM,
        RemovalStarter::Schedule,
        ended + HOLD_GRACE_SECS,
    )
    .expect("ask");
    // A device that is set up meanwhile stops it at once.
    device(&server.db, "dev_new", SAM, ended + HOLD_GRACE_SECS);
    assert_eq!(server.settle(ended + HOLD_GRACE_SECS + DAY).stopped, 1);
    assert!(server.sam_exists());
}

#[test]
fn a_restored_backup_does_not_undo_a_deletion_on_schedule() {
    let server = server();
    server.lists(T0);
    let copy = server.back_up();
    server.release(SAM);
    ask(&server.db, SAM, RemovalStarter::Schedule, ENDS).expect("ask");
    assert_eq!(server.settle(ENDS + WAIT_SECS).deleted, 1);
    let server = server.restore(&copy);
    assert!(server.sam_exists());
    assert_eq!(
        server.restart_lists(ENDS + WAIT_SECS + DAY),
        DeletionListState::Complete
    );
    assert!(!server.sam_exists());
}

#[test]
fn a_cancelled_deletion_deletes_nothing_and_can_be_asked_for_again() {
    let server = server();
    server.release(SAM);
    assert!(matches!(
        cancel(&server.db, SAM, RemovalStarter::Person, ASKED),
        Err(DbError::NotFound(_))
    ));
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    cancel(&server.db, SAM, RemovalStarter::Person, ASKED + DAY).expect("cancel");
    assert_eq!(server.settle(DUE).deleted, 0);
    assert_eq!(server.state(), "cancelled");
    let again = ask(&server.db, SAM, RemovalStarter::Operator, DUE).expect("ask");
    assert_eq!(again.due_at, DUE + WAIT_SECS);
}

#[test]
fn a_device_that_is_enrolled_or_missing_an_open_token_and_a_waiting_request_stand_in_the_way() {
    let server = server();
    let asked = |now| server.obstacles(RemovalStarter::Person, now);
    assert_eq!(asked(ASKED), [Obstacle::DeviceNotReleased]);
    // The device is missing. It is no less enrolled.
    server.run("UPDATE devices SET deadman_state = 'critical', last_heartbeat_at = enrolled_at");
    assert_eq!(asked(ASKED), [Obstacle::DeviceNotReleased]);
    server.release(SAM);
    server.run(&format!(
        "INSERT INTO enrollment_tokens (token_hash, user_id, moderator_id, expected_tier, expires_at)
         VALUES ('hash', '{SAM}', '{PAT}', 'TIER_2_HARDENED', {ASKED});
         INSERT INTO quorum_requests (id, device_id, user_id, reason, requested_by, created_at, expires_at)
         VALUES ('quo_1', '{SAM_LAPTOP}', '{SAM}', '', '{PAT}', {T0}, {ASKED} + 1);"
    ));
    assert_eq!(
        asked(ASKED),
        [Obstacle::EnrollmentOpen, Obstacle::RequestWaiting]
    );
    assert_eq!(asked(ASKED + 1), [Obstacle::RequestWaiting]);
    assert_eq!(server.count("record_deletions", "1"), 0);
    ask(&server.db, SAM, RemovalStarter::Person, ASKED + 2).expect("nothing is left in the way");
}

#[test]
fn every_condition_is_checked_again_when_the_time_has_come() {
    for change in [
        format!("UPDATE devices SET unenrolled_at = NULL WHERE id = '{SAM_LAPTOP}'"),
        format!(
            "INSERT INTO enrollment_tokens (token_hash, user_id, moderator_id, expected_tier, expires_at)
             VALUES ('hash', '{SAM}', '{PAT}', 'TIER_2_HARDENED', {DUE})"
        ),
        format!(
            "INSERT INTO quorum_requests (id, device_id, user_id, reason, requested_by, created_at, expires_at)
             VALUES ('quo_1', '{SAM_LAPTOP}', '{SAM}', '', '{PAT}', {T0}, {DUE})"
        ),
        format!(
            "INSERT INTO record_holds (id, user_id, kind, set_by, moderator_id, set_at, ends_at, confirmed_at)
             VALUES ('hold_1', '{SAM}', 'precaution', 'ally', '{PAT}', {ASKED}, {DUE} - 2592000 + 1, {ASKED})"
        ),
    ] {
        let server = server();
        server.release(SAM);
        ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
        server.run(&change);
        let report = server.settle(DUE);
        assert_eq!((report.deleted, report.stopped), (0, 1));
        assert_eq!(server.state(), "stopped");
        assert!(server.sam_exists());
        // It does not go on by itself.
        assert_eq!(server.settle(DUE + 400 * DAY).deleted, 0);
    }
}

#[test]
fn a_device_that_is_enrolled_while_a_deletion_waits_stops_it_at_once() {
    let server = server();
    server.release(SAM);
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    device(&server.db, "dev_zqsam_new", SAM, ASKED + 1);
    server.release(SAM);
    assert_eq!(server.settle(ASKED + 2).stopped, 1);
    assert_eq!(server.state(), "stopped");
}

#[test]
fn a_hold_and_the_30_days_after_it_stop_a_deletion() {
    let server = server();
    server.release(SAM);
    server.run(&format!(
        "INSERT INTO record_holds (id, user_id, kind, set_by, moderator_id, set_at, confirmed_at)
         VALUES ('hold_1', '{SAM}', 'case', 'ally', '{PAT}', {T0}, {T0})"
    ));
    assert_eq!(
        server.obstacles(RemovalStarter::Person, ASKED),
        [Obstacle::Hold]
    );
    server.run(&format!("UPDATE record_holds SET ended_at = {ASKED}"));
    let free = ASKED + HOLD_GRACE_SECS;
    assert_eq!(
        server.obstacles(RemovalStarter::Person, free - 1),
        [Obstacle::Hold]
    );
    ask(&server.db, SAM, RemovalStarter::Person, free).expect("30 days are over");
}

#[test]
fn an_ally_cannot_tell_a_hidden_hold_from_any_other_reason() {
    let seen = |prepare: &dyn Fn(&Server), meanwhile: &dyn Fn(&Server)| {
        let server = server();
        server.release(SAM);
        prepare(&server);
        let hold_entries = server.seen_by_ally();
        let asked = ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
        assert_eq!(asked.state, "waiting");
        let after_ask = server.seen_by_ally();
        meanwhile(&server);
        let early = server.settle(DUE - 1);
        let last = server.settle(DUE);
        assert!(server.sam_exists());
        assert_eq!(early.stopped + last.stopped, 1);
        assert_eq!(server.state(), "stopped");
        let hidden = "action = 'HIDDEN_RECORD_DELETION_ENDED'";
        assert_eq!(server.count("audit_log", hidden), 1);
        (
            (hold_entries, after_ask, server.seen_by_ally()),
            early.stopped,
        )
    };
    let nothing = |_: &Server| {};
    // Something that is no secret, and that stops it only when the time has come.
    let (open, early) = seen(&nothing, &|server| {
        server.run(&format!(
            "UPDATE devices SET unenrolled_at = NULL WHERE user_id = '{SAM}'"
        ));
    });
    assert_eq!(early, 0);
    for by_person in [true, false] {
        // The end is before the date. Always on the date would tell it from a deletion that somebody cancelled.
        for set_before in [true, false] {
            let hold = |server: &Server| hidden_hold(server, by_person, T0);
            let (hidden, early) = if set_before {
                seen(&hold, &nothing)
            } else {
                seen(&nothing, &hold)
            };
            assert_eq!(early, 1);
            assert_eq!(hidden, open);
        }
    }
}

/// Otherwise the time would show an ally that nobody cancelled it.
#[test]
fn a_hidden_hold_ends_each_deletion_at_another_time() {
    let mut ends = Vec::new();
    for _ in 0..6 {
        let server = server();
        server.release(SAM);
        hidden_hold(&server, false, T0);
        ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
        let lists = server.lists(ASKED);
        let hour = (1..=WAIT_SECS / 3_600).find(|hour| {
            let now = ASKED + hour * 3_600;
            let report = settle(&server.db, &server.keypair, &lists, now).expect("settle");
            report.stopped == 1
        });
        ends.push(hour.expect("an end before the date"));
    }
    ends.sort_unstable();
    ends.dedup();
    assert!(ends.len() > 1);
}

#[test]
fn the_operator_is_told_of_a_hidden_hold() {
    let server = server();
    server.release(SAM);
    hidden_hold(&server, false, T0);
    assert_eq!(
        server.obstacles(RemovalStarter::Operator, ASKED),
        [Obstacle::Hold]
    );
}

/// Statements that would remove or change a silent period of an enrolled device.
#[test]
fn no_path_deletes_a_silent_period_of_an_enrolled_device() {
    let server = server();
    server.run(&format!(
        "INSERT INTO gaps (device_id, kind, started_at, detected_at, ended_at, after_seq)
         VALUES ('{SAM_LAPTOP}', 'silence', {T0}, {T0}, {T0} + 60, 1);
         INSERT INTO analysis_gaps (device_id, state, started_at, ended_at)
         VALUES ('{SAM_LAPTOP}', 'off', {T0}, {T0} + 60);
         INSERT INTO gap_journals SELECT id, 1, 2, {T0} FROM gaps;
         INSERT INTO journal_entries VALUES ('{SAM_LAPTOP}', 1, {T0}, 'k', 'a', 'b', {T0});
         INSERT INTO cross_check_findings (device_id, rule, rules_version, confidence, started_at, ended_at, detected_at)
         VALUES ('{SAM_LAPTOP}', 'r', 1, 'medium', {T0}, {T0}, {T0});
         INSERT INTO server_outages (started_at, ended_at) VALUES ({T0}, {T0} + 1);"
    ));
    let tables = [
        "gaps",
        "analysis_gaps",
        "gap_journals",
        "journal_entries",
        "cross_check_findings",
        "server_outages",
    ];
    let forged = |state: &str, ended_at: u64| {
        format!(
            "INSERT INTO record_deletions VALUES ('del_1', '{SAM}', 'person', {ASKED}, {DUE}, 'waiting', NULL);
             UPDATE record_deletions SET state = '{state}', ended_at = {ended_at};"
        )
    };
    let attempt = |before: &str, table: &str, statement: &str| {
        let mut conn = server.sql();
        let tx = conn.transaction().expect("transaction");
        tx.execute_batch(before).expect("prepare");
        let refused = tx
            .execute_batch(&statement.replace("{table}", table))
            .is_err();
        // Whatever this did is undone, so that the next attempt starts from the same rows.
        drop(tx);
        refused
    };
    for table in tables {
        for statement in [
            "DELETE FROM {table}",
            "INSERT OR REPLACE INTO {table} SELECT * FROM {table}",
        ] {
            for before in [
                String::new(),
                // Nobody has to have released the device, for the ledger to refuse without a deletion.
                format!("UPDATE devices SET unenrolled_at = {T0} WHERE id = '{SAM_LAPTOP}'"),
                forged("cancelled", DUE),
                forged("stopped", DUE),
                // Released, deletion started, and then a device is enrolled in the same transaction.
                format!(
                    "UPDATE devices SET unenrolled_at = {T0} WHERE id = '{SAM_LAPTOP}';
                     {}
                     UPDATE devices SET unenrolled_at = NULL WHERE id = '{SAM_LAPTOP}';",
                    forged("running", DUE)
                ),
            ] {
                assert!(attempt(&before, table, statement), "{table}: {statement}");
            }
        }
    }
    // A deletion does not start while the device is enrolled, however it is written down.
    let released = format!("UPDATE devices SET unenrolled_at = {T0} WHERE id = '{SAM_LAPTOP}'");
    let hold = format!(
        "{released};
         INSERT INTO record_holds (id, user_id, kind, set_by, set_at, confirmed_at)
         VALUES ('hold_1', '{SAM}', 'order', 'operator', {T0}, {T0})"
    );
    for (before, statement) in [
        (String::new(), forged("running", DUE)),
        (released.clone(), forged("running", DUE - 1)),
        (hold, forged("running", DUE)),
        (
            released.clone(),
            format!(
                "INSERT INTO record_deletions VALUES ('del_1', '{SAM}', 'person', {ASKED}, {DUE}, 'running', {DUE})"
            ),
        ),
        (
            released.clone(),
            format!(
                "INSERT INTO record_deletions VALUES ('del_1', '{SAM}', 'person', {ASKED}, {DUE} - 1, 'waiting', NULL)"
            ),
        ),
    ] {
        assert!(attempt(&before, "", &statement));
    }
    // It can be started for a person with released devices, but then takes nobody else's rows and no outage.
    server.run(&format!(
        "INSERT INTO gaps (device_id, kind, started_at, detected_at, ended_at, after_seq)
         VALUES ('{ALEX_LAPTOP}', 'silence', {T0}, {T0}, {T0} + 60, 1)"
    ));
    let running = format!("{released}; {}", forged("running", DUE));
    let of_alex = format!("DELETE FROM gaps WHERE device_id = '{ALEX_LAPTOP}'");
    assert!(attempt(&running, "", &of_alex));
    assert!(attempt(&running, "", "DELETE FROM server_outages"));
    assert!(!attempt(&running, "", "DELETE FROM gap_journals"));
    for table in tables {
        assert!(server.count(table, "1") > 0, "{table}");
    }
}

#[test]
fn a_closed_setup_and_a_device_that_was_set_up_again_do_not_stand_in_the_way() {
    let server = server();
    device(&server.db, "dev_zqsam_new", SAM, T0);
    device(&server.db, "dev_zqsam_unused", SAM, T0);
    server.run(&format!(
        "INSERT INTO set_up_again_marks (device_id, new_device_id, marked_at, marked_by)
         VALUES ('{SAM_LAPTOP}', 'dev_zqsam_new', {T0}, '{PAT}');
         INSERT INTO closed_setups VALUES ('dev_zqsam_unused', {T0}, '{PAT}', NULL);"
    ));
    let asked = || server.obstacles(RemovalStarter::Person, ASKED);
    assert_eq!(asked(), [Obstacle::DeviceNotReleased]);
    server.run(&format!(
        "UPDATE devices SET unenrolled_at = {T0} WHERE id = 'dev_zqsam_new';
         UPDATE devices SET last_heartbeat_at = {T0} WHERE id = 'dev_zqsam_unused'"
    ));
    // Something arrived from the closed one, so it is a device like any other.
    assert_eq!(asked(), [Obstacle::DeviceNotReleased]);
    server.run("UPDATE devices SET last_heartbeat_at = NULL WHERE id = 'dev_zqsam_unused'");
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    assert_eq!(server.settle(DUE).deleted, 1);
    assert_eq!(server.count("devices", "id LIKE 'dev_zqsam%'"), 0);
}

/// Columns that lead to a person, with what they have in the rows of this test.
fn leads_to(column: &str) -> Option<&'static str> {
    Some(match column {
        "user_id" => "usr",
        "device_id" | "new_device_id" => "dev",
        "udid" => "udid",
        "grant_id" => "grant",
        "quorum_id" => "quorum",
        "check_in_id" => "checkin",
        "exit_id" => "exit",
        "secret_hash" => "secret",
        "gap_id" => "number",
        _ => return None,
    })
}

/// Put a row about `person` in every table that leads to one. A new table gets one as well, without a change here.
fn fill(server: &Server, person: &str, number: i64) -> Vec<String> {
    let conn = server.sql();
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;")
        .expect("pragma");
    let mut filled = Vec::new();
    let mut tables = tables(&conn);
    // A signature is only taken for a request that waits.
    tables.sort_by_key(|table| table != "quorum_requests");
    for table in tables {
        let columns: Vec<(String, String)> = conn
            .prepare("SELECT name, type FROM pragma_table_info(?1)")
            .expect("prepare")
            .query_map([&table], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("columns");
        let there_already = [
            "devices",
            "moderator_assignments",
            "record_deletions",
            "deleted_records",
            "tamper_events",
        ];
        if there_already.contains(&table.as_str())
            || !columns.iter().any(|(name, _)| leads_to(name).is_some())
        {
            continue;
        }
        let values = columns.iter().map(|(name, kind)| {
            let own_id = match table.as_str() {
                "unlock_grants" => "grant",
                "quorum_requests" => "quorum",
                "check_ins" => "checkin",
                _ => "mark",
            };
            match (leads_to(name), kind.as_str()) {
                (_, "INTEGER") => Sql::Integer(number),
                _ if table == "quorum_requests" && name == "status" => {
                    Sql::Text("pending".to_owned())
                }
                _ if table == "record_holds" && name == "kind" => Sql::Text("case".to_owned()),
                _ if table == "record_holds" && name == "set_by" => {
                    Sql::Text("operator".to_owned())
                }
                // The account of somebody else, which stays without the person.
                _ if table == "unapproved_allies" && name == "moderator_id" => {
                    Sql::Text(format!("mod_waits_{number}"))
                }
                _ if name == "organization_id" => Sql::Text(DEFAULT_ORGANIZATION.to_owned()),
                (Some(start), _) => Sql::Text(format!("{start}_{person}")),
                (None, _) if name == "id" => Sql::Text(format!("{own_id}_{person}")),
                (None, "BLOB") => Sql::Blob(format!("mark_{person}").into_bytes()),
                (None, _) => Sql::Text(format!("mark_{person}_{table}_{name}")),
            }
        });
        let places = vec!["?"; columns.len()].join(", ");
        conn.execute(
            &format!("INSERT OR IGNORE INTO {table} VALUES ({places})"),
            params_from_iter(values),
        )
        .unwrap_or_else(|err| panic!("could not fill {table}: {err}"));
        filled.push(table);
    }
    filled
}

fn tables(conn: &Connection) -> Vec<String> {
    conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("tables")
}

/// How many rows of each table have `mark` in any column.
fn rows_with(conn: &Connection, mark: &str) -> BTreeMap<String, i64> {
    tables(conn)
        .into_iter()
        .filter_map(|table| {
            let columns: Vec<String> = conn
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .expect("prepare")
                .query_map([&table], |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("columns");
            let any = columns
                .iter()
                .map(|name| format!("instr(CAST(\"{name}\" AS TEXT), '{mark}') > 0"))
                .collect::<Vec<_>>()
                .join(" OR ");
            let rows: i64 = conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {any}"),
                    [],
                    |r| r.get(0),
                )
                .expect("count");
            (rows > 0).then_some((table, rows))
        })
        .collect()
}

fn times_in(bytes: &[u8], mark: &str) -> usize {
    bytes
        .windows(mark.len())
        .filter(|part| *part == mark.as_bytes())
        .count()
}

#[test]
fn everything_about_the_person_goes_and_nothing_about_anybody_else() {
    let server = server();
    for (person, number) in [("zqsam", 1_001), ("zqalex", 2_002)] {
        let filled = fill(&server, person, number);
        assert!(filled.len() > 40);
        let there = rows_with(&server.sql(), person);
        for table in filled {
            // This one has only numbers, and is looked at by the number of the silent period.
            assert!(
                there.contains_key(&table) || table == "gap_journals",
                "{table} has no row"
            );
        }
    }
    for (user, laptop) in [(SAM, SAM_LAPTOP), (ALEX, ALEX_LAPTOP)] {
        let log = |actor: (&str, &str), action: &str, target: Option<&str>, details: Value| {
            // A development build checks the names of the details, so this goes past it.
            let conn = server.sql();
            conn.execute(
                "INSERT INTO audit_log (actor_type, actor_id, action, target_id, details_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                (actor.0, actor.1, action, target, details.to_string()),
            )
            .expect("entry");
        };
        let person = user.trim_start_matches("usr_");
        log(("user", user), "A", None, json!({}));
        log(("device", laptop), "B", None, json!({}));
        for target in [
            user.to_owned(),
            laptop.to_owned(),
            format!("quorum_{person}"),
        ] {
            log(("moderator", PAT), "C", Some(&target), json!({}));
        }
        let grant = format!("grant_{person}");
        log(
            ("moderator", PAT),
            "GRANT_ISSUED",
            Some(&grant),
            json!({ "device_id": laptop }),
        );
        log(("system", "s"), "D", None, json!({ "user_id": user }));
        server
            .db
            .append_audit_log("user", user, "USER_LOGOUT", None, &json!({}), T0)
            .expect("entry in the chain");
        server
            .db
            .insert_tamper_event(&TamperEventRecord {
                id: format!("evt_{person}"),
                device_id: laptop.to_owned(),
                seq: 1,
                event_ts: T0,
                received_at: T0,
                severity: "WARN".to_owned(),
                kind: "CLOCK_TAMPER".to_owned(),
                metadata_json: "{}".to_owned(),
            })
            .expect("event");
    }
    server.release(SAM);
    // An entry of somebody else that names Sam is theirs, and stays with them.
    server.run(&format!(
        "INSERT INTO audit_log (actor_type, actor_id, action, target_id, details_json, created_at)
         VALUES ('user', '{ALEX}', 'E', '{SAM_LAPTOP}', '{{}}', 1)"
    ));
    let alex_before = rows_with(&server.sql(), "zqalex");
    assert!(alex_before.len() > 40);
    // The holds of the filled rows ended long ago.
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    let report = server.settle(DUE);
    assert_eq!((report.deleted, report.all_done), (1, true));

    assert_eq!(rows_with(&server.sql(), "zqalex"), alex_before);
    let left = rows_with(&server.sql(), "zqsam");
    let expected = [("audit_log", 1), ("deleted_records", 1)];
    assert_eq!(
        left,
        expected
            .map(|(table, rows)| (table.to_owned(), rows))
            .into()
    );
    let waits = "moderator_id = 'mod_waits_1001' AND user_id IS NULL";
    assert_eq!(server.count("unapproved_allies", waits), 1);
    assert_eq!(server.count("gap_journals", "gap_id = 1001"), 0);
    assert_eq!(server.count("gap_journals", "gap_id = 2002"), 1);

    // Nor is it in the free space of the file or in the write-ahead log.
    let mut bytes = fs::read(server.path()).expect("database");
    bytes.extend(fs::read(server.dir.path().join("vigil.db-wal")).unwrap_or_default());
    assert!(times_in(&bytes, "mark_zqalex") > 40);
    assert_eq!(times_in(&bytes, "mark_zqsam"), 0);
    assert_eq!(times_in(&bytes, "name_usr_zqsam"), 0);
    assert_eq!(times_in(&bytes, "evt_zqsam"), 0);
    assert_eq!(times_in(&bytes, SAM_LAPTOP), 1);
}

#[test]
fn a_backup_from_before_is_deleted_from_again_at_the_start() {
    let (server, copy) = Server::with_deletion();
    for file in [server.beside(), server.in_backups()] {
        let list = read_json(&file);
        assert_eq!(list["deletions"].as_array().expect("lines").len(), 1);
        assert!(list.get("incomplete_since").is_none());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(server.beside())
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }
    // One of the two files is enough.
    fs::remove_file(server.beside()).expect("lost");
    let server = server.restore(&copy);
    assert!(server.sam_exists());
    assert_eq!(server.restart_lists(DUE + DAY), DeletionListState::Complete);
    assert!(!server.sam_exists());
    assert_eq!(read_json(&server.beside()), read_json(&server.in_backups()));
    assert_eq!(server.count("audit_log", "action = 'RECORD_DELETED'"), 1);
    // The next start has nothing more to do.
    assert_eq!(
        server.restart_lists(DUE + 2 * DAY),
        DeletionListState::Complete
    );
    assert_eq!(server.count("audit_log", "action = 'RECORD_DELETED'"), 1);
}

#[test]
fn a_hold_that_was_set_later_is_stronger_than_the_list() {
    let log = TestLog::start();
    let (server, copy) = Server::with_deletion();
    let server = server.restore(&copy);
    hidden_hold(&server, false, DUE + DAY);
    log.take();
    assert_eq!(
        server.restart_lists(DUE + DAY),
        DeletionListState::NotRepeated
    );
    assert!(server.sam_exists());
    assert_eq!(server.count("devices", "unenrolled_at IS NOT NULL"), 0);
    let said = log.take();
    assert!(said.contains("is back and was not deleted again"));
    assert!(!log.with_other_threads().contains(SAM));
    // The line stays, so the next start tries again.
    assert_eq!(
        read_json(&server.beside())["deletions"]
            .as_array()
            .expect("lines")
            .len(),
        1
    );
}

#[test]
fn a_line_that_this_server_did_not_write_deletes_nobody() {
    let (server, _) = Server::with_deletion();
    let alex = fs::read_to_string(server.in_backups())
        .expect("list")
        .replace(SAM, ALEX)
        .replace("\"id\": \"del_", "\"id\": \"del_f");
    fs::write(server.in_backups(), alex).expect("forge");
    assert_eq!(server.restart_lists(DUE), DeletionListState::NotRepeated);
    assert!(server.db.get_user(ALEX).expect("read").is_some());
    assert_eq!(server.count("deleted_records", "1"), 1);
    // It is kept for whoever has to look at it, beside the real one.
    let lines = read_json(&server.beside());
    assert_eq!(lines["deletions"].as_array().expect("lines").len(), 2);
}

#[test]
fn a_list_that_was_lost_is_said_at_every_start_until_it_is_back() {
    let log = TestLog::start();
    let (server, copy) = Server::with_deletion();
    let good = fs::read(server.beside()).expect("list");
    fs::remove_file(server.beside()).expect("lost");
    fs::remove_file(server.in_backups()).expect("lost");
    let server = server.restore(&copy);
    for now in [DUE, DUE + DAY] {
        log.take();
        assert_eq!(server.restart_lists(now), DeletionListState::Incomplete);
        assert!(log.take().contains("the list of deletions was lost"));
        assert_eq!(read_json(&server.beside())["incomplete_since"], DUE);
    }
    assert!(server.sam_exists());
    fs::write(server.beside(), good).expect("found again");
    assert_eq!(server.restart_lists(DUE + DAY), DeletionListState::Complete);
    assert!(!server.sam_exists());
}

#[test]
fn a_first_start_says_nothing_of_a_lost_list() {
    let server = server();
    assert_eq!(server.restart_lists(T0), DeletionListState::Complete);
    let lists = DeletionLists::new(&server.path(), None);
    assert_eq!(lists.state(), DeletionListState::Unknown);
    lists
        .repeat(&server.db, &server.keypair, T0)
        .expect("start");
    assert_eq!(lists.state(), DeletionListState::OnlyBesideDatabase);
}

#[test]
fn a_damaged_list_is_kept_and_nothing_is_deleted_meanwhile() {
    let server = server();
    server.lists(T0);
    server.release(SAM);
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    for damage in ["", "{", r#"{"version":2,"deletions":[]}"#] {
        fs::write(server.beside(), damage).expect("damage");
        let lists = server.lists(DUE);
        assert_eq!(lists.state(), DeletionListState::Damaged);
        let report = settle(&server.db, &server.keypair, &lists, DUE).expect("settle");
        assert_eq!((report.deleted, report.all_done), (0, false));
        assert!(server.sam_exists());
        assert_eq!(fs::read_to_string(server.beside()).expect("file"), damage);
    }
    fs::remove_file(server.beside()).expect("remove");
    assert_eq!(server.settle(DUE).deleted, 1);
}

#[test]
fn a_folder_for_backups_that_is_gone_is_said_and_made_up_for() {
    let server = server();
    fs::remove_dir_all(server.backups()).expect("gone");
    server.release(SAM);
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    let lists = server.lists(DUE);
    assert_eq!(lists.state(), DeletionListState::NotInBackupFolder);
    let report = settle(&server.db, &server.keypair, &lists, DUE).expect("settle");
    assert_eq!((report.deleted, report.all_done), (1, false));
    fs::create_dir(server.backups()).expect("back");
    let report = settle(&server.db, &server.keypair, &lists, DUE + 60).expect("settle");
    assert!(report.all_done);
    assert_eq!(lists.state(), DeletionListState::Complete);
    assert_eq!(read_json(&server.beside()), read_json(&server.in_backups()));
}

#[test]
fn a_list_that_comes_back_while_the_server_runs_is_not_overwritten() {
    let (server, copy) = Server::with_deletion();
    let good = fs::read(server.in_backups()).expect("list");
    fs::remove_file(server.beside()).expect("lost");
    fs::remove_dir_all(server.backups()).expect("gone");
    let server = server.restore(&copy);
    let lists = server.lists(DUE);
    assert_eq!(lists.state(), DeletionListState::Incomplete);
    fs::create_dir(server.backups()).expect("back");
    fs::write(server.in_backups(), good).expect("back");
    settle(&server.db, &server.keypair, &lists, DUE).expect("settle");
    assert_eq!(lists.state(), DeletionListState::NotRepeated);
    let file = read_json(&server.in_backups());
    assert_eq!(file["deletions"].as_array().expect("lines").len(), 1);
    assert_eq!(server.restart_lists(DUE), DeletionListState::Complete);
    assert!(!server.sam_exists());
}

#[test]
fn a_reader_of_the_database_only_delays_the_emptying_of_the_write_ahead_log() {
    let server = server();
    server.release(SAM);
    ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    let lists = server.lists(DUE);
    let reader = server.sql();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM users;")
        .expect("read");
    let report = settle(&server.db, &server.keypair, &lists, DUE).expect("settle");
    assert_eq!((report.deleted, report.all_done), (1, false));
    reader.execute_batch("COMMIT").expect("done");
    assert!(
        settle(&server.db, &server.keypair, &lists, DUE)
            .expect("settle")
            .all_done
    );
}

#[test]
fn a_failure_part_way_deletes_nothing() {
    let server = server();
    server.release(SAM);
    let deletion = ask(&server.db, SAM, RemovalStarter::Person, ASKED).expect("ask");
    server
        .run("CREATE TRIGGER obstacle BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'no'); END");
    let before = rows_with(&server.sql(), "zqsam");
    let failed = server.settle(DUE);
    assert_eq!((failed.deleted, failed.all_done), (0, false));
    assert_eq!(rows_with(&server.sql(), "zqsam"), before);
    assert_eq!(server.state(), "waiting");
    server.run("DROP TRIGGER obstacle");
    assert_eq!(
        server
            .db
            .settle_record_deletion(&deletion.id, &server.keypair, DUE)
            .expect("settle"),
        Settled::Deleted(None)
    );
}
