//! Deleting everything about one person, and the only exception to the triggers that keep silent periods for ever.
//!
//! [`GOES`] and [`STAYS`] together name every table. A test fails when a new table is in neither.
//!
//! The database guards itself: the triggers on the gap ledger, the journals and the findings let a row go only while a
//! deletion of that person is `running`, and a trigger refuses to start one while a device of theirs is not released. So a
//! mistake in the code cannot delete the silence of an enrolled device.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension as _, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{RemovalKind, RemovalList, RemovalStarter, ServerKeypair};

use super::{
    Database, DbError, HmacSha256, PersonAddress, WriteTransaction, from_i64, log_chain, to_i64,
};
use crate::holds::HOLD_GRACE_SECS;
use crate::record_deletion::{KEPT_AFTER_RELEASE_SECS, WAIT_SECS};
use hmac::{KeyInit as _, Mac as _};

/// A deletion is `running` only inside the transaction that deletes, which ends with its own row. `ended_at` is when it
/// was cancelled, stopped or carried out.
///
/// `unreleased_devices` has every device that stands in the way, so a missing one as well. Two kinds of entries cannot be
/// released and are left out: a closed setup from which nothing ever arrived, and a device that is marked as set up again
/// under an entry that was released.
///
/// `deleted_records` is the list for backups. It has the random ID of the person, and nothing else about them.
/// `deletion_list` has one row once this server keeps that list in a file.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS record_deletions (
        id          TEXT PRIMARY KEY,
        user_id     TEXT NOT NULL REFERENCES users(id),
        started_by  TEXT NOT NULL CHECK (started_by IN ('person', 'operator', 'schedule')),
        asked_at    INTEGER NOT NULL,
        due_at      INTEGER NOT NULL CHECK (due_at >= asked_at + 1209600),
        state       TEXT NOT NULL CHECK (state IN ('waiting', 'cancelled', 'stopped', 'running')),
        ended_at    INTEGER,
        CHECK ((state = 'waiting') = (ended_at IS NULL))
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_record_deletions_one_open
        ON record_deletions (user_id) WHERE state IN ('waiting', 'running');

    CREATE TRIGGER IF NOT EXISTS record_deletions_begin_waiting BEFORE INSERT ON record_deletions
    WHEN NEW.state <> 'waiting'
    BEGIN SELECT RAISE(ABORT, 'a deletion has to wait first'); END;

    CREATE TRIGGER IF NOT EXISTS record_deletions_end_once BEFORE UPDATE ON record_deletions
    WHEN OLD.state <> 'waiting'
      OR NEW.id IS NOT OLD.id
      OR NEW.user_id IS NOT OLD.user_id
      OR NEW.started_by IS NOT OLD.started_by
      OR NEW.asked_at IS NOT OLD.asked_at
      OR NEW.due_at IS NOT OLD.due_at
    BEGIN SELECT RAISE(ABORT, 'a deletion ends once and is not changed'); END;

    CREATE VIEW IF NOT EXISTS unreleased_devices AS
    WITH RECURSIVE released (id) AS (
        SELECT id FROM devices WHERE unenrolled_at IS NOT NULL
        UNION
        SELECT s.device_id FROM set_up_again_marks s JOIN released r ON r.id = s.new_device_id
         WHERE s.ended_at IS NULL
    )
    SELECT d.id, d.user_id FROM devices d
     WHERE d.id NOT IN (SELECT id FROM released)
       AND NOT (d.last_heartbeat_at IS NULL
                AND EXISTS (SELECT 1 FROM closed_setups c WHERE c.device_id = d.id AND c.reopened_at IS NULL));

    CREATE VIEW IF NOT EXISTS people_being_deleted AS
    SELECT user_id FROM record_deletions WHERE state = 'running';

    CREATE VIEW IF NOT EXISTS devices_being_deleted AS
    SELECT d.id FROM devices d JOIN people_being_deleted p ON p.user_id = d.user_id
     WHERE d.user_id NOT IN (SELECT user_id FROM unreleased_devices);

    CREATE TABLE IF NOT EXISTS deleted_records (
        id          TEXT PRIMARY KEY,
        user_id     TEXT NOT NULL,
        asked_at    INTEGER NOT NULL,
        deleted_at  INTEGER NOT NULL,
        started_by  TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS deletion_list (
        id          INTEGER PRIMARY KEY CHECK (id = 1),
        started_at  INTEGER NOT NULL
    );
";

/// `ended_at` is the time of the deletion. If the table of the holds is lost, this fails, and nothing is deleted.
const START_GUARD: &str = "
    CREATE TRIGGER record_deletions_start_guard BEFORE UPDATE ON record_deletions
    WHEN NEW.state = 'running' AND (
        NEW.ended_at < OLD.due_at
        OR EXISTS (SELECT 1 FROM unreleased_devices WHERE user_id = OLD.user_id)
        OR EXISTS (SELECT 1 FROM record_holds
                    WHERE user_id = OLD.user_id
                      AND (COALESCE(ended_at, ends_at) IS NULL
                           OR COALESCE(ended_at, ends_at) > NEW.ended_at - 2592000)))
    BEGIN SELECT RAISE(ABORT, 'this record may not be deleted'); END;
";

/// Schema version 12: a deletion can be `schedule`. `SQLite` cannot change a constraint, so the table is made again with its
/// rows, their order and its triggers. No table refers to it.
pub(super) fn allow_schedule(tx: &Transaction<'_>) -> Result<(), DbError> {
    const COPIED: &str = "id, user_id, started_by, asked_at, due_at, state, ended_at";

    let is_old: bool = tx.query_row(
        "SELECT sql NOT LIKE '%''schedule''%' FROM sqlite_master WHERE type = 'table' AND name = 'record_deletions'",
        [],
        |r| r.get(0),
    )?;
    if !is_old {
        return Ok(());
    }
    tx.execute_batch(&format!(
        "CREATE TEMP TABLE earlier_deletions AS SELECT rowid AS number, {COPIED} FROM record_deletions;
         DROP TABLE record_deletions;"
    ))?;
    tx.execute_batch(SCHEMA)?;
    // It would refuse the rows of deletions that ended, so it is made again after them.
    tx.execute_batch(&format!(
        "DROP TRIGGER record_deletions_begin_waiting;
         INSERT INTO record_deletions (rowid, {COPIED}) SELECT number, {COPIED} FROM earlier_deletions;
         DROP TABLE earlier_deletions;"
    ))?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(START_GUARD)?;
    Ok(())
}

/// Triggers that let nothing go before version 8.
const REPLACED: [&str; 9] = [
    "gaps_never_deleted",
    "analysis_gaps_never_deleted",
    "journal_entries_never_deleted",
    "gap_journals_never_deleted",
    "cross_check_findings_never_deleted",
    "closed_setups_never_deleted",
    "set_up_again_marks_never_deleted",
    "weekly_reviews_kept",
    "record_holds_kept",
];

/// Schema version 8: the triggers get their one exception. It is a step of its own because an existing trigger is not
/// replaced otherwise, and because an older server must not open a database whose deletions it does not repeat.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    // The names are constants of this file, so formatting them into the statement is safe.
    for name in REPLACED {
        tx.execute_batch(&format!("DROP TRIGGER IF EXISTS {name}"))?;
    }
    for schema in [
        super::gaps::SCHEMA,
        super::journal::SCHEMA,
        super::cross_check::SCHEMA,
        super::closed_setups::SCHEMA,
        super::set_up_again::SCHEMA,
        super::weekly_reviews::SCHEMA,
        super::holds::KEPT,
        "DROP TRIGGER IF EXISTS record_deletions_start_guard",
        START_GUARD,
    ] {
        tx.execute_batch(schema)?;
    }
    Ok(())
}

const OF_USER: &str = "user_id = ?1";
const OF_DEVICE: &str = "device_id IN (SELECT id FROM devices WHERE user_id = ?1)";
const OF_BOTH: &str = "user_id = ?1 OR device_id IN (SELECT id FROM devices WHERE user_id = ?1)";
const OF_GRANT: &str =
    "grant_id IN (SELECT g.id FROM unlock_grants g JOIN devices d ON d.id = g.device_id
                                      WHERE d.user_id = ?1)";
const OF_EXIT: &str =
    "exit_id IN (SELECT x.exit_id FROM solo_exits x JOIN devices d ON d.id = x.device_id
                                    WHERE d.user_id = ?1)";
/// An Apple device that no entry is linked to can still be known by the secret that it used.
const OF_APPLE_DEVICE: &str = "udid IN (
    SELECT e.udid FROM mdm_enrollments e JOIN devices d ON d.id = e.device_id WHERE d.user_id = ?1
    UNION
    SELECT s.udid FROM mdm_enrollment_secrets s JOIN devices d ON d.id = s.device_id
     WHERE d.user_id = ?1 AND s.udid IS NOT NULL)";

/// Every table with rows about a person, and which rows those are. `?1` is the person. A table comes before those that it
/// refers to, or the database refuses. The two tables of the log are not here, because
/// [`remove_log_entries`] has to keep the places of their rows.
const GOES: &[(&str, &str)] = &[
    ("kept_rows", OF_USER),
    ("record_views", OF_USER),
    ("weekly_reviews", OF_USER),
    ("weekly_digests", OF_USER),
    ("category_lists", OF_USER),
    ("block_suggestions", OF_USER),
    ("habit_goals", OF_USER),
    (
        "check_in_asks",
        "check_in_id IN (SELECT id FROM check_ins WHERE user_id = ?1)
         OR device_id IN (SELECT id FROM devices WHERE user_id = ?1)",
    ),
    ("check_ins", OF_USER),
    ("alert_retries", OF_BOTH),
    ("alert_groups", OF_DEVICE),
    ("grant_uses", OF_GRANT),
    ("grant_pickups", OF_GRANT),
    (
        "quorum_approvals",
        "quorum_id IN (SELECT id FROM quorum_requests WHERE user_id = ?1)",
    ),
    ("access_requests", OF_BOTH),
    ("quorum_requests", OF_BOTH),
    ("unlock_grants", OF_DEVICE),
    ("policies", OF_BOTH),
    ("held_passcodes", OF_DEVICE),
    ("user_sessions", OF_USER),
    ("user_login_codes", OF_USER),
    ("enrollment_tokens", OF_USER),
    ("mdm_pushes", OF_APPLE_DEVICE),
    ("mdm_commands", OF_APPLE_DEVICE),
    ("mdm_enrollments", OF_APPLE_DEVICE),
    (
        "mdm_signing_certificates",
        "secret_hash IN (SELECT s.secret_hash FROM mdm_enrollment_secrets s JOIN devices d ON d.id = s.device_id
                          WHERE d.user_id = ?1)",
    ),
    ("mdm_enrollment_secrets", OF_DEVICE),
    ("usage_records", OF_DEVICE),
    ("usage_hours", OF_DEVICE),
    ("usage_events", OF_DEVICE),
    ("usage_status", OF_DEVICE),
    ("device_policy_reports", OF_DEVICE),
    ("gateway_witness", OF_DEVICE),
    ("gateway_profiles", OF_DEVICE),
    ("heartbeat_schedules", OF_DEVICE),
    ("heartbeat_deletions", OF_DEVICE),
    ("entry_deletions", OF_USER),
    ("heartbeats", OF_DEVICE),
    ("device_contacts", OF_DEVICE),
    ("device_moderator_pins", OF_DEVICE),
    ("device_release_holders", OF_DEVICE),
    ("device_release_handovers", OF_DEVICE),
    ("cross_check_findings", OF_DEVICE),
    (
        "gap_journals",
        "gap_id IN (SELECT g.id FROM gaps g JOIN devices d ON d.id = g.device_id WHERE d.user_id = ?1)",
    ),
    ("gaps", OF_DEVICE),
    ("analysis_gaps", OF_DEVICE),
    ("journal_entries", OF_DEVICE),
    (
        "set_up_again_marks",
        "device_id IN (SELECT id FROM devices WHERE user_id = ?1)
         OR new_device_id IN (SELECT id FROM devices WHERE user_id = ?1)",
    ),
    ("closed_setups", OF_DEVICE),
    ("solo_exit_notices", OF_EXIT),
    ("solo_exit_seen", OF_EXIT),
    ("solo_exit_reports", OF_DEVICE),
    ("solo_exits", OF_DEVICE),
    ("record_holds", OF_USER),
    ("devices", OF_USER),
    ("moderator_invitations", OF_USER),
    ("moderator_assignments", OF_USER),
    ("ally_deletion_people", OF_USER),
    ("record_deletion_told", OF_USER),
    ("record_deletions", OF_USER),
    ("users", "id = ?1"),
];

/// A table of early versions, which nothing reads and a new database does not have.
const FROM_EARLY_VERSIONS: &str = "offline_release_codes";

/// Which rows of `audit_log` are about the person `?1`.
///
/// An entry of another person or their device is never one of them, whatever it names. IDs that a client chose count only
/// for the one action that they belong to, and of the details only what the server looked up itself. Otherwise somebody
/// could word an entry about themselves so that it goes with the record of another person.
pub(super) const ENTRIES: &str = "
    SELECT id, chain_number FROM audit_log
     WHERE CASE actor_type
               WHEN 'user' THEN actor_id = ?1
               WHEN 'device' THEN actor_id IN (SELECT id FROM devices WHERE user_id = ?1)
               ELSE CASE action
                        WHEN 'POLICY_PUBLISHED' THEN target_id IN (
                            SELECT id FROM policies
                             WHERE user_id = ?1 OR device_id IN (SELECT id FROM devices WHERE user_id = ?1))
                        WHEN 'GRANT_ISSUED' THEN target_id IN (
                            SELECT g.id FROM unlock_grants g JOIN devices d ON d.id = g.device_id
                             WHERE d.user_id = ?1)
                        WHEN 'MDM_COMMAND_QUEUED' THEN target_id IN (
                            SELECT command_uuid FROM mdm_commands
                             WHERE udid IN (
                                 SELECT e.udid FROM mdm_enrollments e JOIN devices d ON d.id = e.device_id
                                  WHERE d.user_id = ?1
                                 UNION
                                 SELECT s.udid FROM mdm_enrollment_secrets s JOIN devices d ON d.id = s.device_id
                                  WHERE d.user_id = ?1 AND s.udid IS NOT NULL))
                        ELSE target_id = ?1
                          OR target_id IN (SELECT id FROM devices WHERE user_id = ?1)
                          OR target_id IN (SELECT id FROM access_requests WHERE user_id = ?1)
                          OR target_id IN (SELECT id FROM quorum_requests WHERE user_id = ?1)
                          OR target_id IN (SELECT id FROM record_holds WHERE user_id = ?1)
                    END
                    OR CASE WHEN json_valid(details_json) THEN
                           json_extract(details_json, '$.user_id') = ?1
                           OR json_extract(details_json, '$.device_id') IN (SELECT id FROM devices WHERE user_id = ?1)
                       END
           END";

const COLUMNS: &str = "id, user_id, started_by, asked_at, due_at, state, ended_at";

/// A deletion that somebody asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordDeletion {
    /// Its random ID (`del_...`).
    pub id: String,
    /// The person.
    pub user_id: String,
    /// Who asked: the person or the operator.
    pub started_by: RemovalStarter,
    /// When.
    pub asked_at: u64,
    /// From when it can be carried out if the server was never off. See [`WriteTransaction::deletion_due_at`].
    pub due_at: u64,
    /// `waiting`, `cancelled` or `stopped`.
    pub state: String,
    /// When it was cancelled or stopped.
    pub ended_at: Option<u64>,
}

/// Why a record cannot be deleted now. None of them ever tells of a hold that not everybody may know of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Obstacle {
    /// A device is not released. One that is missing counts as well.
    DeviceNotReleased,
    /// Somebody could still set up a device with an enrollment token.
    EnrollmentOpen,
    /// A release or a change of the key holders is waiting for signatures.
    RequestWaiting,
    /// A hold is on, or ended less than 30 days ago.
    Hold,
}

impl Obstacle {
    /// What it is, in words that everybody concerned may read.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::DeviceNotReleased => {
                "a device is not released, and one that is silent or missing counts as well"
            }
            Self::EnrollmentOpen => "a code to set up a device is still open",
            Self::RequestWaiting => {
                "a request for a release or a change of key holders waits for signatures"
            }
            Self::Hold => "a hold is on, or ended less than 30 days ago",
        }
    }
}

/// What became of a deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// It is not yet time.
    Waiting,
    /// A condition is no longer met. The person has to ask anew.
    Stopped,
    /// The record is gone. This is where the person can be told, and nothing else has the address any more.
    Deleted(Option<PersonAddress>),
}

/// What a deletion in the list for backups deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListedKind {
    /// Everything about one person.
    #[default]
    Record,
    /// The account of an ally.
    AllyAccount,
}

impl ListedKind {
    /// Whether it is a record, as every line of a list was before accounts could be deleted.
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // `serde` passes a reference.
    pub fn is_record(&self) -> bool {
        *self == Self::Record
    }

    /// What the check value of a line begins with, so that a line of one kind is never genuine as the other.
    const fn check_label(self) -> &'static [u8] {
        match self {
            Self::Record => b"exokomodo-vigil:record-deletion-v1:",
            Self::AllyAccount => b"exokomodo-vigil:ally-account-deletion-v1:",
        }
    }
}

/// A deletion that was carried out, as the list for backups has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedDeletion {
    /// What was deleted.
    pub kind: ListedKind,
    /// Its random ID (`del_...` or `ald_...`).
    pub id: String,
    /// The random ID that the person or the ally had.
    pub subject_id: String,
    /// When it was asked for.
    pub asked_at: u64,
    /// When the record was deleted.
    pub deleted_at: u64,
    /// Who asked for it.
    pub started_by: RemovalStarter,
}

pub(super) const fn starter_name(starter: RemovalStarter) -> &'static str {
    match starter {
        RemovalStarter::Person => "person",
        RemovalStarter::Operator => "operator",
        RemovalStarter::Schedule => "schedule",
    }
}

pub(super) fn read_starter(row: &Row<'_>, column: usize) -> rusqlite::Result<RemovalStarter> {
    let name: String = row.get(column)?;
    [
        RemovalStarter::Person,
        RemovalStarter::Operator,
        RemovalStarter::Schedule,
    ]
    .into_iter()
    .find(|starter| starter_name(*starter) == name)
    .ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(
            column,
            "started_by".to_owned(),
            rusqlite::types::Type::Text,
        )
    })
}

fn read_deletion(row: &Row<'_>) -> rusqlite::Result<RecordDeletion> {
    Ok(RecordDeletion {
        id: row.get(0)?,
        user_id: row.get(1)?,
        started_by: read_starter(row, 2)?,
        asked_at: from_i64(row.get(3)?),
        due_at: from_i64(row.get(4)?),
        state: row.get(5)?,
        ended_at: row.get::<_, Option<i64>>(6)?.map(from_i64),
    })
}

/// A row of the log: its ID, and its number in the chain unless it is from before that.
pub(super) type LoggedRow = (rusqlite::types::Value, Option<i64>);

/// Take rows out of `audit_log` and `tamper_events`, and keep the place of each in the chain.
///
/// The caller writes the list to the log and signs a checkpoint in the same transaction.
pub(super) fn take_out_of_log(
    tx: &Transaction<'_>,
    audit_rows: &[LoggedRow],
    event_rows: &[LoggedRow],
    started_by: RemovalStarter,
) -> Result<RemovalList, DbError> {
    let mut numbers = BTreeSet::new();
    let mut older = [0; 2];
    for (n, (table, rows)) in [("audit_log", audit_rows), ("tamper_events", event_rows)]
        .into_iter()
        .enumerate()
    {
        let mut keep = tx.prepare(&format!(
            "INSERT INTO removed_log_entries (chain_number, prev_hash, entry_hash)
             SELECT chain_number, prev_hash, entry_hash FROM {table} WHERE id = ?1"
        ))?;
        let mut remove = tx.prepare(&format!("DELETE FROM {table} WHERE id = ?1"))?;
        for (id, number) in rows {
            if let Some(number) = number {
                keep.execute([id])?;
                numbers.insert(from_i64(*number));
            } else {
                older[n] += 1;
            }
            remove.execute([id])?;
        }
    }
    Ok(RemovalList::new(&numbers, older[0], older[1], started_by))
}

/// Take the entries about `user_id` out of the log.
fn remove_log_entries(
    tx: &Transaction<'_>,
    user_id: &str,
    started_by: RemovalStarter,
) -> Result<RemovalList, DbError> {
    let rows = |query: &str| {
        tx.prepare(query)?
            .query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<LoggedRow>, _>>()
    };
    let events = format!("SELECT id, chain_number FROM tamper_events WHERE {OF_DEVICE}");
    take_out_of_log(tx, &rows(ENTRIES)?, &rows(&events)?, started_by)
}

/// Delete everything about the person of a waiting deletion, as of `deleted_at`. The triggers check the conditions as well,
/// and any refusal undoes the whole transaction.
fn delete_everything(
    tx: &WriteTransaction<'_>,
    deletion: &RecordDeletion,
    deleted_at: u64,
    keypair: &ServerKeypair,
    now: u64,
) -> Result<(), DbError> {
    let conn = &tx.0;
    let user_id = &deletion.user_id;
    let started = conn.execute(
        "UPDATE record_deletions SET state = 'running', ended_at = ?2 WHERE id = ?1",
        params![deletion.id, to_i64(deleted_at)],
    )?;
    if started != 1 {
        return Err(DbError::NotFound("no such deletion".to_owned()));
    }
    let removed = remove_log_entries(conn, user_id, deletion.started_by)?;
    if conn.table_exists(None, FROM_EARLY_VERSIONS)? {
        conn.execute(
            &format!("DELETE FROM {FROM_EARLY_VERSIONS} WHERE {OF_DEVICE}"),
            [user_id],
        )?;
    }
    tx.add_deletion_notices(user_id, deleted_at)?;
    for (table, condition) in GOES {
        conn.execute(&format!("DELETE FROM {table} WHERE {condition}"), [user_id])?;
    }
    conn.execute(
        "INSERT INTO deleted_records (id, user_id, asked_at, deleted_at, started_by) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            deletion.id,
            user_id,
            to_i64(deletion.asked_at),
            to_i64(deleted_at),
            starter_name(deletion.started_by),
        ],
    )?;
    tx.append_audit_log(
        "system",
        "vigil-server",
        RemovalKind::RecordDeleted.action(),
        Some(&deletion.id),
        &serde_json::to_value(&removed)?,
        now,
    )?;
    // `verify-log` accepts the list only if a checkpoint covers it.
    log_chain::sign_head(conn, keypair, now)
}

impl WriteTransaction<'_> {
    /// Everything that stands in the way of deleting the record of `user_id` and that everybody concerned may know.
    ///
    /// A hold that is hidden is never in it. Only [`Self::may_delete_data_of`] knows of those.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn deletion_obstacles(&self, user_id: &str, now: u64) -> Result<Vec<Obstacle>, DbError> {
        let mut found = Vec::new();
        for (obstacle, sql) in [
            (
                Obstacle::DeviceNotReleased,
                "SELECT EXISTS (SELECT 1 FROM unreleased_devices WHERE user_id = ?1 AND ?2 = ?2)",
            ),
            (
                Obstacle::EnrollmentOpen,
                "SELECT EXISTS (SELECT 1 FROM enrollment_tokens
                                 WHERE user_id = ?1 AND consumed_at IS NULL AND expires_at >= ?2)",
            ),
            (
                Obstacle::RequestWaiting,
                "SELECT EXISTS (SELECT 1 FROM quorum_requests
                                 WHERE user_id = ?1 AND status = 'pending' AND expires_at >= ?2)",
            ),
        ] {
            if self
                .0
                .query_row(sql, params![user_id, to_i64(now)], |r| r.get(0))?
            {
                found.push(obstacle);
            }
        }
        let since = now.saturating_sub(HOLD_GRACE_SECS);
        if self
            .visible_holds(user_id)?
            .iter()
            .any(|hold| hold.end().is_none_or(|end| end > since))
        {
            found.push(Obstacle::Hold);
        }
        Ok(found)
    }

    /// From when on the server starts the deletion of the record of `user_id` by itself: [`KEPT_AFTER_RELEASE_SECS`] after
    /// their last device was released, or after everybody was told that the last deletion was called off. `None` while a
    /// device is not released, a deletion waits or nobody was told yet, and for a person who never had a device.
    ///
    /// It counts from the message and not from the end of that deletion, which would show whether somebody cancelled it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_ends_at(&self, user_id: &str) -> Result<Option<u64>, DbError> {
        let since: Option<i64> = self.0.query_row(
            "SELECT CASE
                 WHEN EXISTS (SELECT 1 FROM unreleased_devices WHERE user_id = ?1)
                   OR EXISTS (SELECT 1 FROM record_deletions d
                               WHERE d.user_id = ?1
                                 AND NOT EXISTS (SELECT 1 FROM record_deletion_told t
                                                  WHERE t.deletion_id = d.id AND t.what = 'called_off'))
                 THEN NULL
                 ELSE (SELECT MAX(unenrolled_at) FROM devices WHERE user_id = ?1) END",
            [user_id],
            |r| r.get(0),
        )?;
        let Some(released_at) = since else {
            return Ok(None);
        };
        let called_off: Option<i64> = self.0.query_row(
            "SELECT MAX(told_at) FROM record_deletion_told WHERE user_id = ?1 AND what = 'called_off'",
            [user_id],
            |r| r.get(0),
        )?;
        let since = from_i64(released_at.max(called_off.unwrap_or(0)));
        Ok(Some(since.saturating_add(KEPT_AFTER_RELEASE_SECS)))
    }

    /// Store that `started_by` asked for the deletion of the record of `user_id`. It waits for [`WAIT_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if one is waiting already.
    pub fn insert_record_deletion(
        &self,
        user_id: &str,
        started_by: RemovalStarter,
        now: u64,
    ) -> Result<RecordDeletion, DbError> {
        let deletion = RecordDeletion {
            id: format!("del_{}", Uuid::new_v4().simple()),
            user_id: user_id.to_owned(),
            started_by,
            asked_at: now,
            due_at: now.saturating_add(WAIT_SECS),
            state: "waiting".to_owned(),
            ended_at: None,
        };
        self.store_deletion(&deletion)?;
        Ok(deletion)
    }

    fn store_deletion(&self, deletion: &RecordDeletion) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO record_deletions (id, user_id, started_by, asked_at, due_at, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'waiting')",
            params![
                deletion.id,
                deletion.user_id,
                starter_name(deletion.started_by),
                to_i64(deletion.asked_at),
                to_i64(deletion.due_at),
            ],
        )?;
        // Nobody new is to see a record that is about to go. If the deletion is called off, an ally invites again.
        self.0.execute(
            "DELETE FROM moderator_invitations WHERE user_id = ?1",
            [&deletion.user_id],
        )?;
        Ok(())
    }

    /// The deletion of the record of `user_id` that is waiting.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn waiting_record_deletion(
        &self,
        user_id: &str,
    ) -> Result<Option<RecordDeletion>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_deletions WHERE user_id = ?1 AND state = 'waiting'"
                ),
                [user_id],
                read_deletion,
            )
            .optional()?)
    }

    /// The deletion of the record of `user_id` that the pages show as waiting: one that waits, or one that was called off and
    /// of which nobody was told yet. Everybody hears of the end at the same time, with the message about it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn shown_record_deletion(&self, user_id: &str) -> Result<Option<RecordDeletion>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_deletions d WHERE user_id = ?1
                        AND (state = 'waiting'
                             OR NOT EXISTS (SELECT 1 FROM record_deletion_told t
                                             WHERE t.deletion_id = d.id AND t.what = 'called_off'))
                      ORDER BY state = 'waiting' DESC, asked_at DESC, rowid DESC LIMIT 1"
                ),
                [user_id],
                read_deletion,
            )
            .optional()?)
    }

    /// The latest deletion of the record of `user_id` that somebody asked for, whatever became of it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn latest_record_deletion(&self, user_id: &str) -> Result<Option<RecordDeletion>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_deletions WHERE user_id = ?1
                      ORDER BY state = 'waiting' DESC, asked_at DESC, rowid DESC LIMIT 1"
                ),
                [user_id],
                read_deletion,
            )
            .optional()?)
    }

    pub(super) fn record_deletion_asked_at(
        &self,
        user_id: &str,
        asked_at: u64,
    ) -> Result<Option<RecordDeletion>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_deletions WHERE user_id = ?1 AND asked_at = ?2
                      ORDER BY rowid DESC LIMIT 1"
                ),
                params![user_id, to_i64(asked_at)],
                read_deletion,
            )
            .optional()?)
    }

    /// From when a waiting deletion can be carried out, as far as is known now. Time in which the server was off does not
    /// count, because it told nobody then and nobody could cancel.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn deletion_due_at(&self, deletion: &RecordDeletion, now: u64) -> Result<u64, DbError> {
        self.due_after_outages(deletion.asked_at, deletion.due_at, now)
    }

    /// `due_at`, moved by the time in which the server was off since `asked_at`.
    pub(super) fn due_after_outages(
        &self,
        asked_at: u64,
        due_at: u64,
        now: u64,
    ) -> Result<u64, DbError> {
        let off: u64 = super::gaps::outages_within(&self.0, (asked_at, now))?
            .into_iter()
            .map(|(from, to)| to.min(now).saturating_sub(from.max(asked_at)))
            .sum();
        Ok(due_at.saturating_add(off))
    }

    /// When a deletion ends because of a hold that allies may not know of, or `None` if there is none that will still keep
    /// the record at `due_at`.
    ///
    /// It is some moment between the hold and `due_at`, which `share` picks. If it always were `due_at`, an ally could tell
    /// it from a deletion that somebody cancelled.
    fn hidden_end(
        &self,
        deletion: &RecordDeletion,
        due_at: u64,
        share: u32,
    ) -> Result<Option<u64>, DbError> {
        let since = self
            .all_holds(Some(&deletion.user_id))?
            .into_iter()
            .filter(|hold| {
                hold.is_hidden()
                    && hold
                        .end()
                        .is_none_or(|end| end.saturating_add(HOLD_GRACE_SECS) > due_at)
            })
            .map(|hold| hold.set_at.max(deletion.asked_at))
            .min();
        Ok(since.map(|since| {
            let left = u128::from(due_at.saturating_sub(since));
            let part = (left * u128::from(share)) >> u32::BITS;
            since.saturating_add(u64::try_from(part).unwrap_or(u64::MAX))
        }))
    }

    /// Write in the log who ended a deletion, in an entry that no list for allies and no copy has. Its action is the same
    /// for everybody. The scheduler then tells the allies, in the same way for every reason.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_hidden_end(
        &self,
        actor: (&str, &str),
        user_id: &str,
        now: u64,
    ) -> Result<(), DbError> {
        self.append_audit_log(
            actor.0,
            actor.1,
            "HIDDEN_RECORD_DELETION_ENDED",
            Some(user_id),
            &serde_json::json!({}),
            now,
        )
    }

    /// End a waiting deletion without deleting anything: `cancelled` by somebody, or `stopped` by a condition.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if it ended before.
    pub fn end_record_deletion(&self, id: &str, cancelled: bool, now: u64) -> Result<(), DbError> {
        let state = if cancelled { "cancelled" } else { "stopped" };
        self.0.execute(
            "UPDATE record_deletions SET state = ?2, ended_at = ?3 WHERE id = ?1",
            params![id, state, to_i64(now)],
        )?;
        Ok(())
    }
}

impl Database {
    /// Everybody whose record [ends by itself](WriteTransaction::record_ends_at) by `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn people_whose_record_ends(&self, now: u64) -> Result<Vec<String>, DbError> {
        self.in_transaction(|tx| {
            let people = tx
                .0
                .prepare("SELECT DISTINCT user_id FROM devices WHERE unenrolled_at <= ?1 ORDER BY user_id")?
                .query_map([to_i64(now.saturating_sub(KEPT_AFTER_RELEASE_SECS))], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            let mut ended = Vec::new();
            for user_id in people {
                if tx.record_ends_at(&user_id)?.is_some_and(|at| at <= now) {
                    ended.push(user_id);
                }
            }
            Ok(ended)
        })
    }

    /// The IDs of all deletions that are waiting, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn waiting_record_deletions(&self) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id FROM record_deletions WHERE state = 'waiting' ORDER BY asked_at, id",
        )?;
        let ids = stmt.query_map([], |r| r.get(0))?;
        ids.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Carry out the deletion `id` if it is time and every condition is still met, and stop it if one is not. The
    /// conditions, the deletion, its entry in the log and a checkpoint of the log are one transaction.
    ///
    /// A device that was enrolled since the deletion was asked for stops it at once, even if it was released again. A hidden
    /// hold stops it at some moment before the time has come. Why a deletion was stopped is written nowhere, because it can
    /// be a hold that nobody may know of.
    ///
    /// The last message to the allies is stored in the same transaction as the deletion.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing is deleted then, and the deletion waits on.
    pub fn settle_record_deletion(
        &self,
        id: &str,
        keypair: &ServerKeypair,
        now: u64,
    ) -> Result<Settled, DbError> {
        self.in_flushed_transaction(|tx| {
            let deletion = tx.0.query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_deletions WHERE id = ?1 AND state = 'waiting'"
                ),
                [id],
                read_deletion,
            )?;
            let user_id = &deletion.user_id;
            let has_new_device: bool = tx.0.query_row(
                "SELECT EXISTS (SELECT 1 FROM devices WHERE user_id = ?1 AND enrolled_at >= ?2)",
                params![user_id, to_i64(deletion.asked_at)],
                |r| r.get(0),
            )?;
            let due_at = tx.deletion_due_at(&deletion, now)?;
            let is_held = tx
                .hidden_end(&deletion, due_at, self.share_of_wait(id))?
                .is_some_and(|end| end <= now);
            if !has_new_device && !is_held && now < due_at {
                return Ok(Settled::Waiting);
            }
            if has_new_device
                || is_held
                || !tx.deletion_obstacles(user_id, now)?.is_empty()
                || !tx.may_delete_data_of(user_id, now)?
            {
                tx.end_record_deletion(id, false, now)?;
                tx.record_hidden_end(("system", "vigil-server"), user_id, now)?;
                return Ok(Settled::Stopped);
            }
            let address = tx.person_address(user_id)?;
            let channels = tx.ally_channels(user_id)?;
            delete_everything(tx, &deletion, now, keypair, now)?;
            tx.queue_record_deleted(&channels, now)?;
            Ok(Settled::Deleted(address))
        })
    }

    /// Repeat a deletion after a backup from before it was restored. Returns whether the person was there.
    ///
    /// The conditions were met when the record was deleted, which the restored database cannot know. So its devices are
    /// first marked as released, and its holds as ended, by that time. Then the same triggers decide. They refuse if a hold
    /// was set later, or if anything in the database cannot be from before the deletion.
    ///
    /// The caller has to know that `listed` is genuine.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure or refusal. Nothing has changed then.
    pub fn repeat_record_deletion(
        &self,
        listed: &ListedDeletion,
        keypair: &ServerKeypair,
        now: u64,
    ) -> Result<bool, DbError> {
        self.in_flushed_transaction(|tx| {
            let conn = &tx.0;
            let exists: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1)",
                [&listed.subject_id],
                |r| r.get(0),
            )?;
            if !exists {
                conn.execute(
                    "INSERT INTO deleted_records (id, user_id, asked_at, deleted_at, started_by)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        listed.id,
                        listed.subject_id,
                        to_i64(listed.asked_at),
                        to_i64(listed.deleted_at),
                        starter_name(listed.started_by),
                    ],
                )?;
                return Ok(false);
            }
            let deleted_at = to_i64(listed.deleted_at);
            conn.execute(
                "UPDATE devices SET deadman_state = 'unenrolled', unenrolled_at = ?2
                  WHERE user_id = ?1 AND unenrolled_at IS NULL AND enrolled_at <= ?2",
                params![listed.subject_id, deleted_at],
            )?;
            let holds_ended_by = to_i64(listed.deleted_at.saturating_sub(HOLD_GRACE_SECS));
            conn.execute(
                "UPDATE record_holds SET ended_at = ?2
                  WHERE user_id = ?1 AND ended_at IS NULL AND set_at <= ?2",
                params![listed.subject_id, holds_ended_by],
            )?;
            for table in ["record_deletion_told", "record_deletions"] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE user_id = ?1"),
                    [&listed.subject_id],
                )?;
            }
            let deletion = RecordDeletion {
                id: listed.id.clone(),
                user_id: listed.subject_id.clone(),
                started_by: listed.started_by,
                asked_at: listed.asked_at,
                due_at: listed.asked_at.saturating_add(WAIT_SECS),
                state: "waiting".to_owned(),
                ended_at: None,
            };
            tx.store_deletion(&deletion)?;
            delete_everything(tx, &deletion, listed.deleted_at, keypair, now)?;
            Ok(true)
        })
    }

    /// Like [`Self::in_transaction`], and on the disk when it returns. A checkpoint of the log that anybody can read must
    /// never be ahead of the log.
    #[allow(clippy::missing_panics_doc)]
    pub(super) fn in_flushed_transaction<T>(
        &self,
        work: impl FnOnce(&WriteTransaction<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        conn.pragma_update(None, "synchronous", "FULL")?;
        let done = (|| {
            let tx = WriteTransaction(conn.transaction()?);
            let done = work(&tx)?;
            tx.0.commit()?;
            Ok(done)
        })();
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        done
    }

    /// Move everything from the write-ahead log into the database file, and empty the log. It still has what was deleted.
    /// Returns `false` if somebody else, such as a backup, reads the database just now. Then it has to be tried again.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn empty_write_ahead_log(&self) -> Result<bool, DbError> {
        let busy: bool = self.conn.lock().expect("db lock").query_row(
            "PRAGMA wal_checkpoint(TRUNCATE)",
            [],
            |r| r.get(0),
        )?;
        Ok(!busy)
    }

    /// Every deletion that was carried out, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn listed_deletions(&self) -> Result<Vec<ListedDeletion>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, user_id, asked_at, deleted_at, started_by, 0 FROM deleted_records
             UNION ALL
             SELECT id, moderator_id, asked_at, deleted_at, started_by, 1 FROM deleted_ally_accounts
             ORDER BY 4, 1",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ListedDeletion {
                kind: if r.get(5)? {
                    ListedKind::AllyAccount
                } else {
                    ListedKind::Record
                },
                id: r.get(0)?,
                subject_id: r.get(1)?,
                asked_at: from_i64(r.get(2)?),
                deleted_at: from_i64(r.get(3)?),
                started_by: read_starter(r, 4)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Note that this server keeps the list of deletions in a file from now on. Returns whether it did before.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn begin_deletion_list(&self, now: u64) -> Result<bool, DbError> {
        let added = self.conn.lock().expect("db lock").execute(
            "INSERT OR IGNORE INTO deletion_list (id, started_at) VALUES (1, ?1)",
            [to_i64(now)],
        )?;
        Ok(added == 0)
    }

    /// Which share of the wait passes before a hidden hold ends the deletion `id`, in parts of 2^32. It looks random, stays
    /// the same, and nobody without the master key can compute it.
    #[allow(clippy::missing_panics_doc)]
    fn share_of_wait(&self, id: &str) -> u32 {
        let mut mac =
            HmacSha256::new_from_slice(&self.master_key).expect("HMAC accepts 32-byte key");
        mac.update(b"exokomodo-vigil:record-deletion-end-v1:");
        mac.update(id.as_bytes());
        let bytes = mac.finalize().into_bytes();
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// The check value of a line in the list, made with the server's master key. Without it, whoever can write to the
    /// folder of the backups could have any record deleted.
    #[must_use]
    pub fn deletion_check(&self, listed: &ListedDeletion) -> String {
        self.deletion_mac(listed)
            .finalize()
            .into_bytes()
            .iter()
            .fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"))
    }

    /// Whether `check` is the check value of `listed`.
    #[must_use]
    pub fn is_genuine_deletion(&self, listed: &ListedDeletion, check: &str) -> bool {
        crate::notify::constant_time_str_eq(&self.deletion_check(listed), check)
    }

    #[allow(clippy::missing_panics_doc)]
    fn deletion_mac(&self, listed: &ListedDeletion) -> HmacSha256 {
        let mut mac =
            HmacSha256::new_from_slice(&self.master_key).expect("HMAC accepts 32-byte key");
        mac.update(listed.kind.check_label());
        // The length keeps two different lines from having the same bytes.
        for part in [
            listed.id.as_str(),
            &listed.subject_id,
            &listed.asked_at.to_string(),
            &listed.deleted_at.to_string(),
            starter_name(listed.started_by),
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        mac
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tables that a deletion leaves alone, and why nothing in them is about the person.
    const STAYS: &[(&str, &str)] = &[
        ("alert_channels", "belongs to an ally"),
        ("ally_deletion_told", "about the account of an ally"),
        ("ally_deletions", "about the account of an ally"),
        ("backup_watch", "about the server"),
        (
            "deleted_ally_accounts",
            "the list for backups, with a random ID",
        ),
        (
            "unapproved_allies",
            "about the account of an ally, and loses the person with their row",
        ),
        ("deleted_records", "the list for backups, with a random ID"),
        ("deletion_list", "about the server"),
        ("deletion_notices", "names an ally, and has only a date"),
        ("fetched_list_changes", "the same for everybody"),
        ("fetched_list_texts", "the same for everybody"),
        ("fetched_lists", "the same for everybody"),
        ("key_check_challenges", "belongs to an ally"),
        ("key_check_reminders", "belongs to an ally"),
        ("key_proofs", "belongs to an ally"),
        ("kept_times", "about the server"),
        ("list_source_failures", "the same for everybody"),
        ("list_sources", "the same for everybody"),
        ("list_texts", "the same for everybody"),
        ("log_chain", "hashes of the whole log"),
        ("log_checkpoint", "hashes of the whole log"),
        ("moderator_recovery_codes", "belongs to an ally"),
        ("moderator_sessions", "belongs to an ally"),
        ("moderator_sign_in_changes", "belongs to an ally"),
        ("moderator_sign_in_off", "belongs to an ally"),
        ("moderators", "an ally, who may help others too"),
        ("operator_sessions", "belongs to an operator"),
        ("operators", "an operator"),
        ("organizations", "about an organization"),
        ("removed_log_entries", "numbers and hashes that name nobody"),
        ("server_key_identity", "about the server"),
        ("server_outages", "about the server"),
        ("server_presence", "about the server"),
        ("used_setup_tokens", "about the server"),
    ];

    /// The tables of the log, whose rows [`remove_log_entries`] takes out.
    const LOG: [&str; 2] = ["audit_log", "tamper_events"];

    #[test]
    fn every_table_goes_with_the_record_or_has_a_reason_to_stay() {
        let db = Database::open_in_memory([7; 32]).expect("db");
        let conn = db.conn.lock().expect("db lock");
        let stored: BTreeSet<String> = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("tables");
        let listed: Vec<&str> = GOES
            .iter()
            .chain(STAYS)
            .map(|(table, _)| *table)
            .chain(LOG)
            .collect();
        for table in &stored {
            let times = listed.iter().filter(|name| *name == table).count();
            assert_eq!(
                times, 1,
                "{table} has to be once in GOES, or in STAYS with a reason"
            );
        }
        assert_eq!(listed.len(), stored.len(), "a table that does not exist");

        // A column that leads to a person or a device cannot be in a table that stays.
        for (table, _) in STAYS
            .iter()
            .filter(|(table, _)| *table != "deleted_records")
        {
            for column in ["user_id", "device_id", "udid", "grant_id", "exit_id"] {
                // One that is emptied when the row of the person goes does not lead to them.
                let is_emptied: bool = conn
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM pragma_foreign_key_list(?1)
                                         WHERE \"from\" = ?2 AND \"table\" = 'users' AND on_delete = 'SET NULL')",
                        [table, column],
                        |r| r.get(0),
                    )
                    .expect("keys");
                assert!(
                    is_emptied || !conn.column_exists(None, *table, column).expect("column"),
                    "{table}.{column}"
                );
            }
        }
    }

    #[test]
    fn the_times_in_the_schema_are_those_of_the_code() {
        assert!(SCHEMA.contains(&format!("asked_at + {WAIT_SECS})")));
        assert!(START_GUARD.contains(&format!("ended_at - {HOLD_GRACE_SECS})")));
    }

    #[test]
    fn a_check_value_covers_every_part_of_a_line_and_the_key() {
        let db = Database::open_in_memory([7; 32]).expect("db");
        let line = ListedDeletion {
            kind: ListedKind::Record,
            id: "del_1".to_owned(),
            subject_id: "usr_1".to_owned(),
            asked_at: 1,
            deleted_at: 2,
            started_by: RemovalStarter::Person,
        };
        let check = db.deletion_check(&line);
        assert!(db.is_genuine_deletion(&line, &check));
        let changed = |change: fn(&mut ListedDeletion)| {
            let mut other = line.clone();
            change(&mut other);
            other
        };
        for other in [
            changed(|l| l.id = "del_2".to_owned()),
            changed(|l| l.subject_id = "usr_2".to_owned()),
            changed(|l| l.kind = ListedKind::AllyAccount),
            changed(|l| l.asked_at = 3),
            changed(|l| l.deleted_at = 3),
            changed(|l| l.started_by = RemovalStarter::Operator),
        ] {
            assert!(!db.is_genuine_deletion(&other, &check));
        }
        let other_key = Database::open_in_memory([8; 32]).expect("db");
        assert!(!other_key.is_genuine_deletion(&line, &check));
        assert!(!db.is_genuine_deletion(&line, ""));
    }
}
