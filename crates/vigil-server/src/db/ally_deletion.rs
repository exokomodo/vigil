//! Deleting the account of an ally. What they did for a person stays in the record of that person, under another name.
//!
//! An ally who goes must not weaken anybody's protection. So [`AllyObstacle`] lists everything that others still need the
//! account for, and the database checks the most important part again on its own: a trigger refuses to close an account that
//! may act for somebody, whose key a device trusts, or that keeps a passcode. Other triggers keep a closed account closed.
//!
//! The row in `moderators` stays, because the records of people refer to it. It keeps the random ID and the public key,
//! without which nobody could check an old signature.

use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, params};
use serde::Serialize;
use uuid::Uuid;

use super::record_deletion::{ListedDeletion, ListedKind, starter_name};
use super::{Database, DbError, PersonAddress, WriteTransaction, from_i64, to_i64};
use crate::ally_deletion_alerts::{CALLED_OFF, DELETED, OWN_STARTED, SEVERITY, STARTED};
use crate::holds::HOLD_GRACE_SECS;
use crate::notify::{ABOUT_NOTHING, AlertKind};
use crate::record_deletion::WAIT_SECS;
use vigil_core::{RemovalStarter, TelemetrySeverity};

/// The name that everybody sees in place of the name of an ally whose account was deleted.
pub const FORMER_ALLY: &str = "Former ally";

/// `ally_deletion_people` has whom an ally helped, for the messages and for the lists of those concerned. An assignment goes
/// with the account, so nothing else says it afterwards.
///
/// `deleted_ally_accounts` is the list for backups and marks an account as closed. The triggers need it.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS ally_deletions (
        id            TEXT PRIMARY KEY,
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        started_by    TEXT NOT NULL CHECK (started_by IN ('person', 'operator')),
        asked_at      INTEGER NOT NULL,
        due_at        INTEGER NOT NULL CHECK (due_at >= asked_at + 1209600),
        state         TEXT NOT NULL CHECK (state IN ('waiting', 'cancelled', 'stopped', 'done')),
        ended_at      INTEGER,
        CHECK ((state = 'waiting') = (ended_at IS NULL))
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_ally_deletions_one_open
        ON ally_deletions (moderator_id) WHERE state = 'waiting';

    CREATE TRIGGER IF NOT EXISTS ally_deletions_begin_waiting BEFORE INSERT ON ally_deletions
    WHEN NEW.state <> 'waiting'
    BEGIN SELECT RAISE(ABORT, 'a deletion has to wait first'); END;

    CREATE TRIGGER IF NOT EXISTS ally_deletions_end_once BEFORE UPDATE ON ally_deletions
    WHEN OLD.state <> 'waiting'
      OR NEW.id IS NOT OLD.id
      OR NEW.moderator_id IS NOT OLD.moderator_id
      OR NEW.started_by IS NOT OLD.started_by
      OR NEW.asked_at IS NOT OLD.asked_at
      OR NEW.due_at IS NOT OLD.due_at
      OR (NEW.state = 'done' AND NEW.ended_at < OLD.due_at)
    BEGIN SELECT RAISE(ABORT, 'a deletion ends once and is not changed'); END;

    CREATE TABLE IF NOT EXISTS ally_deletion_people (
        deletion_id   TEXT NOT NULL,
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        user_id       TEXT NOT NULL REFERENCES users(id),
        PRIMARY KEY (deletion_id, user_id)
    );

    CREATE INDEX IF NOT EXISTS idx_ally_deletion_people_user ON ally_deletion_people (user_id);

    CREATE TABLE IF NOT EXISTS ally_deletion_told (
        deletion_id  TEXT NOT NULL,
        what         TEXT NOT NULL CHECK (what IN ('start', 'called_off')),
        told_at      INTEGER NOT NULL,
        PRIMARY KEY (deletion_id, what)
    );

    CREATE TABLE IF NOT EXISTS deleted_ally_accounts (
        id            TEXT PRIMARY KEY,
        moderator_id  TEXT NOT NULL UNIQUE,
        asked_at      INTEGER NOT NULL,
        deleted_at    INTEGER NOT NULL,
        started_by    TEXT NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS ally_accounts_close_guard BEFORE INSERT ON deleted_ally_accounts
    WHEN EXISTS (SELECT 1 FROM moderator_assignments
                  WHERE moderator_id = NEW.moderator_id AND role <> 'viewer')
      OR EXISTS (SELECT 1 FROM held_passcodes
                  WHERE ended_at IS NULL AND NEW.moderator_id IN (holder_id, handover_to))
      OR EXISTS (SELECT 1 FROM device_moderator_pins p JOIN moderators m ON m.id = NEW.moderator_id
                  WHERE (p.moderator_id = m.id OR p.moderator_key_id = m.signing_key_id)
                    AND p.device_id IN (SELECT id FROM unreleased_devices))
      OR EXISTS (SELECT 1 FROM device_release_holders h JOIN moderators m ON m.id = NEW.moderator_id
                  WHERE instr(h.holders_json, trim(m.signing_pk_b64)) > 0
                    AND h.device_id IN (SELECT id FROM unreleased_devices))
    BEGIN SELECT RAISE(ABORT, 'others still need this account'); END;

    CREATE TRIGGER IF NOT EXISTS ally_accounts_stay_closed BEFORE DELETE ON deleted_ally_accounts
    BEGIN SELECT RAISE(ABORT, 'a closed account stays closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_not_changed BEFORE UPDATE ON moderators
    WHEN OLD.id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_not_assigned BEFORE INSERT ON moderator_assignments
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_no_session BEFORE INSERT ON moderator_sessions
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_no_recovery BEFORE INSERT ON moderator_recovery_codes
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_no_channel BEFORE INSERT ON alert_channels
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_not_pinned BEFORE INSERT ON device_moderator_pins
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;

    CREATE TRIGGER IF NOT EXISTS closed_accounts_keep_nothing BEFORE INSERT ON held_passcodes
    WHEN NEW.holder_id IN (SELECT moderator_id FROM deleted_ally_accounts)
    BEGIN SELECT RAISE(ABORT, 'the account is closed'); END;
";

/// Schema version 10: a review that was made can lose its private note, once the account of its writer is closed. An
/// existing trigger is not replaced otherwise. The new version also keeps an older server away, which would let somebody
/// sign in to a closed account of a restored backup.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    tx.execute_batch("DROP TRIGGER IF EXISTS weekly_reviews_made_once")?;
    tx.execute_batch(super::weekly_reviews::SCHEMA)?;
    Ok(())
}

/// Whether the account with this ID was deleted.
pub(super) fn is_closed(conn: &Connection, moderator_id: &str) -> Result<bool, DbError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM deleted_ally_accounts WHERE moderator_id = ?1)",
        [moderator_id],
        |r| r.get(0),
    )?)
}

/// What others still need the account of an ally for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AllyObstacle {
    /// The ally may act for somebody.
    StillActs,
    /// A device that is not released obeys their key, or needs it for a release, or may be about to.
    KeyTrusted,
    /// A device of somebody they help is not released, and it is unknown which keys it trusts.
    KeysUnknown,
    /// They keep a passcode, or are to take one over.
    KeepsPasscode,
    /// Nobody else is left for a person or for the people of the organization. Somebody whose sign-in is turned off does
    /// not count, because they can do nothing for them.
    LastAlly,
    /// Nobody else who helps a person with a device gets alerts.
    OnlyAlerts,
    /// A hold is on for somebody they help, or ended less than 30 days ago.
    Hold,
}

impl AllyObstacle {
    /// What it is, in words that the ally may read.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::StillActs => {
                "the account may still act for somebody. Another ally has to take over, and the role has to become viewer"
            }
            Self::KeyTrusted => {
                "a device that is not released still trusts the key of the account. The device needs another key first"
            }
            Self::KeysUnknown => {
                "it is unknown which keys a device trusts that is not released, so it may be the key of this account"
            }
            Self::KeepsPasscode => {
                "the account keeps a passcode, or is to take one over. Somebody else has to do that first"
            }
            Self::LastAlly => "nobody else is left to help somebody",
            Self::OnlyAlerts => "nobody else who helps a person with a device gets alerts",
            Self::Hold => {
                "a hold is on for a person whom the account helps, or ended less than 30 days ago"
            }
        }
    }
}

/// One obstacle, and the people whom it is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InTheWay {
    /// What it is.
    pub what: AllyObstacle,
    /// Their IDs. Empty if it is about the whole organization, or about somebody whom the ally does not help.
    pub user_ids: Vec<String>,
}

/// Each names the person, or `NULL`. `?1` is the ally and `?2` the time.
const OBSTACLES: [(AllyObstacle, &str); 6] = [
    (
        AllyObstacle::StillActs,
        "SELECT user_id FROM moderator_assignments WHERE moderator_id = ?1 AND role <> 'viewer' AND ?2 = ?2",
    ),
    (
        AllyObstacle::KeyTrusted,
        "SELECT d.user_id FROM unreleased_devices d JOIN moderators m ON m.id = ?1
           LEFT JOIN device_release_holders h ON h.device_id = d.id
          WHERE EXISTS (SELECT 1 FROM device_moderator_pins p
                         WHERE p.device_id = d.id AND (p.moderator_id = m.id OR p.moderator_key_id = m.signing_key_id))
             OR instr(h.holders_json, trim(m.signing_pk_b64)) > 0
             OR EXISTS (SELECT 1 FROM quorum_requests q JOIN quorum_approvals a ON a.quorum_id = q.id
                         WHERE q.device_id = d.id AND q.action = 'change_key_holders'
                           AND instr(a.grant_payload_jcs, trim(m.signing_pk_b64)) > 0
                           AND ((q.status IN ('pending', 'approved') AND q.expires_at >= ?2)
                                OR (q.status = 'approved' AND COALESCE(h.reported_at, 0) <= q.expires_at)))",
    ),
    (
        AllyObstacle::KeysUnknown,
        "SELECT d.user_id FROM unreleased_devices d JOIN moderator_assignments a ON a.user_id = d.user_id
          WHERE a.moderator_id = ?1 AND ?2 = ?2
            AND d.id NOT IN (SELECT device_id FROM mdm_enrollments WHERE device_id IS NOT NULL)
            AND (d.id NOT IN (SELECT device_id FROM device_moderator_pins)
                 OR d.id NOT IN (SELECT device_id FROM device_release_holders))",
    ),
    (
        AllyObstacle::KeepsPasscode,
        "SELECT d.user_id FROM held_passcodes h JOIN devices d ON d.id = h.device_id
          WHERE h.ended_at IS NULL AND ?1 IN (h.holder_id, h.handover_to) AND ?2 = ?2",
    ),
    (
        AllyObstacle::LastAlly,
        "SELECT NULL FROM moderators m
          WHERE m.id = ?1 AND ?2 = ?2
            AND EXISTS (SELECT 1 FROM users u WHERE u.organization_id = m.organization_id)
            AND NOT EXISTS (SELECT 1 FROM moderators o
                             WHERE o.organization_id = m.organization_id AND o.id <> m.id
                               AND o.id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)
                               AND o.id NOT IN (SELECT moderator_id FROM moderator_sign_in_off)
                               AND o.id NOT IN (SELECT moderator_id FROM unapproved_allies))
         UNION ALL
         SELECT a.user_id FROM moderator_assignments a
          WHERE a.moderator_id = ?1
            AND NOT EXISTS (SELECT 1 FROM moderator_assignments o
                             WHERE o.user_id = a.user_id AND o.moderator_id <> ?1
                               AND o.moderator_id NOT IN (SELECT moderator_id FROM moderator_sign_in_off)
                               AND o.moderator_id NOT IN (
                                   SELECT moderator_id FROM unapproved_allies WHERE user_id = a.user_id))",
    ),
    (
        AllyObstacle::OnlyAlerts,
        "SELECT a.user_id FROM moderator_assignments a
          WHERE a.moderator_id = ?1 AND ?2 = ?2
            AND a.user_id IN (SELECT user_id FROM unreleased_devices)
            AND EXISTS (SELECT 1 FROM alert_channels c WHERE c.moderator_id = ?1 AND c.enabled = 1)
            AND NOT EXISTS (SELECT 1 FROM moderator_assignments o JOIN alert_channels c ON c.moderator_id = o.moderator_id
                             WHERE o.user_id = a.user_id AND o.moderator_id <> ?1 AND c.enabled = 1
                               AND o.moderator_id NOT IN (
                                   SELECT moderator_id FROM unapproved_allies WHERE user_id = a.user_id))",
    ),
];

const COLUMNS: &str = "id, moderator_id, started_by, asked_at, due_at, state, ended_at";

/// A deletion of an account that somebody asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllyDeletion {
    /// Its random ID (`ald_...`).
    pub id: String,
    /// The ally.
    pub moderator_id: String,
    /// Who asked: the ally ([`RemovalStarter::Person`]) or the operator.
    pub started_by: RemovalStarter,
    /// When.
    pub asked_at: u64,
    /// From when it can be carried out if the server was never off.
    pub due_at: u64,
    /// `waiting`, `cancelled`, `stopped` or `done`.
    pub state: String,
}

/// What became of a deletion that waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllySettled {
    /// It is not yet time.
    Waiting,
    /// Others need the account again. The ally has to ask anew.
    Stopped,
    /// The account is gone.
    Deleted(AllyAddresses),
}

/// What the scheduler tells once for each deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToTell {
    /// Somebody asked. The channels were told with the request, and this is for the emails.
    Start,
    /// It ended without deleting anything.
    CalledOff,
}

impl ToTell {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::CalledOff => "called_off",
        }
    }
}

/// Where those concerned can get an email.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllyAddresses {
    /// The ally.
    pub ally: Option<PersonAddress>,
    /// The people whom they helped.
    pub people: Vec<PersonAddress>,
}

/// An ally who leaves or left, for those concerned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeavingAlly {
    /// The name. [`FORMER_ALLY`] once the account is gone.
    pub display_name: String,
    /// When the deletion was asked for.
    pub asked_at: u64,
    /// While it waits, from when the account is deleted.
    pub due_at: Option<u64>,
    /// When it was deleted.
    pub deleted_at: Option<u64>,
}

fn read_deletion(row: &Row<'_>) -> rusqlite::Result<AllyDeletion> {
    Ok(AllyDeletion {
        id: row.get(0)?,
        moderator_id: row.get(1)?,
        started_by: super::record_deletion::read_starter(row, 2)?,
        asked_at: from_i64(row.get(3)?),
        due_at: from_i64(row.get(4)?),
        state: row.get(5)?,
    })
}

/// What a hold of a person keeps of an account: who the ally was, how their sign-in changed, when they had sessions, which
/// kinds of alerts they had, and their notes about this person. It never has a password, a code, a token or an address of a
/// channel. `?1` is the ally, `?2` the person and `?3` the time.
const KEPT: [&str; 5] = [
    "SELECT ?2, 'moderators', json_object('id', id, 'email', email, 'display_name', display_name,
                                          'signing_key_id', signing_key_id, 'created_at', created_at), ?3
       FROM moderators WHERE id = ?1",
    "SELECT ?2, 'moderator_sign_in_changes', json_object('moderator_id', moderator_id, 'change_kind', change_kind,
                                                         'changed_at', changed_at), ?3
       FROM moderator_sign_in_changes WHERE moderator_id = ?1",
    "SELECT ?2, 'moderator_sessions', json_object('moderator_id', moderator_id, 'created_at', created_at,
                                                  'expires_at', expires_at), ?3
       FROM moderator_sessions WHERE moderator_id = ?1",
    "SELECT ?2, 'alert_channels', json_object('moderator_id', moderator_id, 'kind', kind,
                                              'min_severity', min_severity, 'enabled', enabled), ?3
       FROM alert_channels WHERE moderator_id = ?1",
    "SELECT ?2, 'weekly_reviews', json_object('moderator_id', moderator_id, 'week_end_day', week_end_day,
                                              'note', note), ?3
       FROM weekly_reviews WHERE moderator_id = ?1 AND user_id = ?2 AND note IS NOT NULL",
];

/// What goes with the account, after it was closed. `?1` is the ally and `?2` the ID of their key. A table comes before
/// those that it refers to.
const GOES: [&str; 14] = [
    "UPDATE weekly_reviews SET note = NULL WHERE moderator_id = ?1 AND note IS NOT NULL AND ?2 = ?2",
    "DELETE FROM alert_retries WHERE channel_id IN (SELECT id FROM alert_channels WHERE moderator_id = ?1) AND ?2 = ?2",
    "DELETE FROM alert_channels WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_recovery_codes WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_sign_in_off WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_sign_in_changes WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_sessions WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM key_check_challenges WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM key_proofs WHERE moderator_key_id = ?2 AND ?1 = ?1",
    "DELETE FROM key_check_reminders WHERE moderator_key_id = ?2 AND ?1 = ?1",
    "DELETE FROM deletion_notices WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_invitations WHERE invited_by = ?1 AND ?2 = ?2",
    "DELETE FROM unapproved_allies WHERE moderator_id = ?1 AND ?2 = ?2",
    "DELETE FROM moderator_assignments WHERE moderator_id = ?1 AND ?2 = ?2",
];

impl WriteTransaction<'_> {
    /// Everything that others still need the account of `moderator_id` for, as far as the ally may know.
    ///
    /// A hidden hold is never in it, and never stops the deletion. What it keeps is copied apart when the account goes.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn ally_obstacles(&self, moderator_id: &str, now: u64) -> Result<Vec<InTheWay>, DbError> {
        let helped = self.people_helped_by(moderator_id)?;
        let mut found = Vec::new();
        for (what, sql) in OBSTACLES {
            let people = self
                .0
                .prepare(sql)?
                .query_map(params![moderator_id, to_i64(now)], |r| r.get(0))?
                .collect::<Result<Vec<Option<String>>, _>>()?;
            if !people.is_empty() {
                // The key can be on a device of somebody whom the ally does not help any more.
                let mut user_ids: Vec<String> = people
                    .into_iter()
                    .flatten()
                    .filter(|id| helped.contains(id))
                    .collect();
                user_ids.sort_unstable();
                user_ids.dedup();
                found.push(InTheWay { what, user_ids });
            }
        }
        let since = now.saturating_sub(HOLD_GRACE_SECS);
        let mut held = Vec::new();
        for user_id in helped {
            if self
                .visible_holds(&user_id)?
                .iter()
                .any(|hold| hold.end().is_none_or(|end| end > since))
            {
                held.push(user_id);
            }
        }
        if !held.is_empty() {
            found.push(InTheWay {
                what: AllyObstacle::Hold,
                user_ids: held,
            });
        }
        Ok(found)
    }

    /// Whether a hold of any kind keeps the data of a person whom `moderator_id` helps. Only for whoever runs the server.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn has_held_person(&self, moderator_id: &str, now: u64) -> Result<bool, DbError> {
        for user_id in self.people_helped_by(moderator_id)? {
            if !self.may_delete_data_of(&user_id, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn people_helped_by(&self, moderator_id: &str) -> Result<Vec<String>, DbError> {
        self.0
            .prepare(
                "SELECT user_id FROM moderator_assignments WHERE moderator_id = ?1 ORDER BY user_id",
            )?
            .query_map([moderator_id], |r| r.get(0))?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    fn note_people(&self, deletion_id: &str, moderator_id: &str) -> Result<(), DbError> {
        self.0.execute(
            "INSERT OR IGNORE INTO ally_deletion_people (deletion_id, moderator_id, user_id)
             SELECT ?1, moderator_id, user_id FROM moderator_assignments WHERE moderator_id = ?2",
            [deletion_id, moderator_id],
        )?;
        Ok(())
    }

    /// Store that `started_by` asked for the deletion of the account. It waits for [`WAIT_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if one is waiting already.
    pub fn insert_ally_deletion(
        &self,
        moderator_id: &str,
        started_by: RemovalStarter,
        now: u64,
    ) -> Result<AllyDeletion, DbError> {
        let deletion = AllyDeletion {
            id: format!("ald_{}", Uuid::new_v4().simple()),
            moderator_id: moderator_id.to_owned(),
            started_by,
            asked_at: now,
            due_at: now.saturating_add(WAIT_SECS),
            state: "waiting".to_owned(),
        };
        self.0.execute(
            "INSERT INTO ally_deletions (id, moderator_id, started_by, asked_at, due_at, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'waiting')",
            params![
                deletion.id,
                deletion.moderator_id,
                starter_name(started_by),
                to_i64(deletion.asked_at),
                to_i64(deletion.due_at),
            ],
        )?;
        self.note_people(&deletion.id, moderator_id)?;
        Ok(deletion)
    }

    /// The latest deletion of the account that somebody asked for. One that waits comes first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn latest_ally_deletion(
        &self,
        moderator_id: &str,
    ) -> Result<Option<AllyDeletion>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM ally_deletions WHERE moderator_id = ?1
                      ORDER BY state = 'waiting' DESC, asked_at DESC, rowid DESC LIMIT 1"
                ),
                [moderator_id],
                read_deletion,
            )
            .optional()?)
    }

    /// From when a waiting deletion can be carried out. As for a record, time in which the server was off does not count.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn ally_deletion_due_at(&self, deletion: &AllyDeletion, now: u64) -> Result<u64, DbError> {
        self.due_after_outages(deletion.asked_at, deletion.due_at, now)
    }

    /// End a waiting deletion without deleting anything: `cancelled` by somebody, or `stopped` because others need the
    /// account.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if it ended before.
    pub fn end_ally_deletion(
        &self,
        deletion: &AllyDeletion,
        actor: (&str, &str),
        is_cancelled: bool,
        now: u64,
    ) -> Result<(), DbError> {
        self.set_ally_deletion_state(
            &deletion.id,
            if is_cancelled { "cancelled" } else { "stopped" },
            now,
        )?;
        self.append_audit_log(
            actor.0,
            actor.1,
            "ALLY_DELETION_CALLED_OFF",
            Some(&deletion.moderator_id),
            &serde_json::json!({}),
            now,
        )
    }

    fn set_ally_deletion_state(&self, id: &str, state: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE ally_deletions SET state = ?2, ended_at = ?3 WHERE id = ?1",
            params![id, state, to_i64(now)],
        )?;
        Ok(())
    }

    /// Store `to_others` for every channel that is switched on of everybody else who shares a person with the ally, and
    /// `to_ally` for those of the ally. The messages name nobody.
    pub(super) fn queue_for_those_concerned(
        &self,
        moderator_id: &str,
        to_others: AlertKind,
        to_ally: Option<AlertKind>,
        severity: TelemetrySeverity,
        now: u64,
    ) -> Result<(), DbError> {
        let channels = self
            .0
            .prepare(
                "SELECT c.id, c.moderator_id = ?1 FROM alert_channels c
                  WHERE c.enabled = 1
                    AND (c.moderator_id = ?1 OR c.moderator_id IN (
                        SELECT theirs.moderator_id FROM moderator_assignments mine
                          JOIN moderator_assignments theirs ON theirs.user_id = mine.user_id
                         WHERE mine.moderator_id = ?1))
                  ORDER BY c.id",
            )?
            .query_map([moderator_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<(String, bool)>, _>>()?;
        for (channel_id, is_own) in channels {
            if let Some(kind) = if is_own { to_ally } else { Some(to_others) } {
                self.queue_first_attempt(&channel_id, ABOUT_NOTHING, kind, severity, now)?;
            }
        }
        Ok(())
    }

    /// Tell the ally and the other allies that somebody asked for the deletion. The caller stores the request in the same
    /// transaction, so that there is never one that nobody was told of.
    pub(crate) fn queue_ally_deletion_started(
        &self,
        moderator_id: &str,
        now: u64,
    ) -> Result<(), DbError> {
        self.queue_for_those_concerned(moderator_id, STARTED, Some(OWN_STARTED), SEVERITY, now)
    }

    /// The channels of the ally go with the account, so they get an email instead.
    fn queue_ally_deleted(&self, moderator_id: &str, now: u64) -> Result<(), DbError> {
        self.queue_for_those_concerned(moderator_id, DELETED, None, SEVERITY, now)
    }

    /// Note that those concerned are told of `what` now, and return their addresses. For a deletion that was called off,
    /// this also stores the messages to the channels.
    pub(crate) fn tell_of_ally_deletion(
        &self,
        deletion: &AllyDeletion,
        what: ToTell,
        now: u64,
    ) -> Result<AllyAddresses, DbError> {
        self.0.execute(
            "INSERT INTO ally_deletion_told (deletion_id, what, told_at) VALUES (?1, ?2, ?3)",
            params![deletion.id, what.as_str(), to_i64(now)],
        )?;
        if what == ToTell::CalledOff {
            self.queue_for_those_concerned(
                &deletion.moderator_id,
                CALLED_OFF,
                Some(CALLED_OFF),
                SEVERITY,
                now,
            )?;
        }
        self.ally_addresses(&deletion.id, &deletion.moderator_id)
    }

    /// The addresses of the ally and of everybody whom they help or helped, for the deletion `id`.
    fn ally_addresses(
        &self,
        deletion_id: &str,
        moderator_id: &str,
    ) -> Result<AllyAddresses, DbError> {
        let ally = self
            .0
            .query_row(
                "SELECT email FROM moderators
                  WHERE id = ?1 AND id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)",
                [moderator_id],
                |r| r.get(0),
            )
            .optional()?
            .map(PersonAddress);
        let people = self
            .0
            .prepare(
                "SELECT u.email FROM ally_deletion_people p JOIN users u ON u.id = p.user_id
                  WHERE p.deletion_id = ?1 AND u.email IS NOT NULL ORDER BY u.id",
            )?
            .query_map([deletion_id], |r| r.get(0).map(PersonAddress))?
            .collect::<Result<_, _>>()?;
        Ok(AllyAddresses { ally, people })
    }

    /// Close the account and delete what is only about the ally. The caller has checked the conditions. The triggers check
    /// them as well, and any refusal undoes the whole transaction.
    fn close_account(&self, listed: &ListedDeletion, now: u64) -> Result<(), DbError> {
        let moderator_id = &listed.subject_id;
        self.note_people(&listed.id, moderator_id)?;
        for user_id in self.people_helped_by(moderator_id)? {
            if self.may_delete_data_of(&user_id, now)? {
                continue;
            }
            for rows in KEPT {
                self.0
                    .prepare(&format!(
                        "INSERT INTO kept_rows (user_id, source, row_json, kept_at) {rows}"
                    ))?
                    .execute(params![moderator_id, user_id, to_i64(now)])?;
            }
        }
        let key_id: String = self.0.query_row(
            "SELECT signing_key_id FROM moderators WHERE id = ?1",
            [moderator_id],
            |r| r.get(0),
        )?;
        // The address must be different for each account, and nobody can register one without an at sign in it. No password
        // has this hash.
        self.0.execute(
            "UPDATE moderators SET display_name = ?2, email = 'deleted:' || id, password_hash = '' WHERE id = ?1",
            [moderator_id.as_str(), FORMER_ALLY],
        )?;
        self.insert_deleted_ally(listed)?;
        for statement in GOES {
            self.0
                .execute(statement, [moderator_id.as_str(), key_id.as_str()])?;
        }
        self.append_audit_log(
            "system",
            "vigil-server",
            "ALLY_ACCOUNT_DELETED",
            Some(moderator_id),
            &serde_json::json!({ "deletion_id": listed.id, "deleted_at": listed.deleted_at }),
            now,
        )
    }

    fn insert_deleted_ally(&self, listed: &ListedDeletion) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO deleted_ally_accounts (id, moderator_id, asked_at, deleted_at, started_by)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                listed.id,
                listed.subject_id,
                to_i64(listed.asked_at),
                to_i64(listed.deleted_at),
                starter_name(listed.started_by),
            ],
        )?;
        Ok(())
    }

    /// The allies who are about to leave or left, for the person `?1` or for the ally `?1`.
    fn leaving_allies(&self, of: &str, id: &str, now: u64) -> Result<Vec<LeavingAlly>, DbError> {
        let waiting = self
            .0
            .prepare(&format!(
                "SELECT {COLUMNS}, (SELECT display_name FROM moderators m WHERE m.id = ally_deletions.moderator_id)
                   FROM ally_deletions
                  WHERE state = 'waiting'
                    AND moderator_id IN (SELECT moderator_id FROM moderator_assignments WHERE user_id IN ({of}))
                    AND moderator_id <> ?1
                  ORDER BY asked_at, id"
            ))?
            .query_map([id], |r| Ok((read_deletion(r)?, r.get(7)?)))?
            .collect::<Result<Vec<(AllyDeletion, String)>, _>>()?;
        let mut allies = Vec::new();
        for (deletion, display_name) in waiting {
            allies.push(LeavingAlly {
                display_name,
                asked_at: deletion.asked_at,
                due_at: Some(self.ally_deletion_due_at(&deletion, now)?),
                deleted_at: None,
            });
        }
        let left = self
            .0
            .prepare(&format!(
                "SELECT asked_at, deleted_at FROM deleted_ally_accounts
                  WHERE id IN (SELECT deletion_id FROM ally_deletion_people WHERE user_id IN ({of}))
                  ORDER BY deleted_at DESC, id"
            ))?
            .query_map([id], |r| {
                Ok(LeavingAlly {
                    display_name: FORMER_ALLY.to_owned(),
                    asked_at: from_i64(r.get(0)?),
                    due_at: None,
                    deleted_at: Some(from_i64(r.get(1)?)),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        allies.extend(left);
        Ok(allies)
    }

    /// The allies of `user_id` who are about to leave, and those who left.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn leaving_allies_of_user(
        &self,
        user_id: &str,
        now: u64,
    ) -> Result<Vec<LeavingAlly>, DbError> {
        self.leaving_allies("SELECT ?1", user_id, now)
    }

    /// The same for everybody who shares a person with `moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn leaving_allies_of_colleague(
        &self,
        moderator_id: &str,
        now: u64,
    ) -> Result<Vec<LeavingAlly>, DbError> {
        self.leaving_allies(
            "SELECT user_id FROM moderator_assignments WHERE moderator_id = ?1",
            moderator_id,
            now,
        )
    }
}

impl Database {
    /// The IDs of all deletions of accounts that are waiting, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn waiting_ally_deletions(&self) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id FROM ally_deletions WHERE state = 'waiting' ORDER BY asked_at, id",
        )?;
        let ids = stmt.query_map([], |r| r.get(0))?;
        ids.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// The deletions of accounts of which those concerned still have to be told `what`, oldest first.
    pub(crate) fn untold_ally_deletions(&self, what: ToTell) -> Result<Vec<AllyDeletion>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM ally_deletions d
              WHERE CASE ?1 WHEN 'start' THEN state = 'waiting' ELSE state IN ('cancelled', 'stopped') END
                AND NOT EXISTS (SELECT 1 FROM ally_deletion_told t WHERE t.deletion_id = d.id AND t.what = ?1)
              ORDER BY asked_at, id"
        ))?;
        let rows = stmt.query_map([what.as_str()], read_deletion)?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Stop the deletion `id` at once if others need the account again, and carry it out if it is time. The conditions, the
    /// deletion, its entry in the log and the last messages to the other allies are one transaction.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing is deleted then, and the deletion waits on.
    pub fn settle_ally_deletion(&self, id: &str, now: u64) -> Result<AllySettled, DbError> {
        self.in_flushed_transaction(|tx| {
            let deletion = tx.0.query_row(
                &format!(
                    "SELECT {COLUMNS} FROM ally_deletions WHERE id = ?1 AND state = 'waiting'"
                ),
                [id],
                read_deletion,
            )?;
            if !tx.ally_obstacles(&deletion.moderator_id, now)?.is_empty() {
                tx.end_ally_deletion(&deletion, ("system", "vigil-server"), false, now)?;
                return Ok(AllySettled::Stopped);
            }
            if now < tx.ally_deletion_due_at(&deletion, now)? {
                return Ok(AllySettled::Waiting);
            }
            tx.note_people(&deletion.id, &deletion.moderator_id)?;
            let addresses = tx.ally_addresses(&deletion.id, &deletion.moderator_id)?;
            tx.queue_ally_deleted(&deletion.moderator_id, now)?;
            tx.set_ally_deletion_state(&deletion.id, "done", now)?;
            tx.close_account(
                &ListedDeletion {
                    kind: ListedKind::AllyAccount,
                    id: deletion.id,
                    subject_id: deletion.moderator_id,
                    asked_at: deletion.asked_at,
                    deleted_at: now,
                    started_by: deletion.started_by,
                },
                now,
            )?;
            Ok(AllySettled::Deleted(addresses))
        })
    }

    /// Repeat the deletion of an account after a backup from before it was restored. Returns whether the account was there.
    ///
    /// The triggers decide with what the restored database has. If the ally may act for somebody there, or a device trusts
    /// their key, this is refused: deleting would leave that person without the ally whom their devices need. The server
    /// tries again at the next start.
    ///
    /// The caller has to know that `listed` is genuine.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure or refusal. Nothing has changed then.
    pub fn repeat_ally_deletion(&self, listed: &ListedDeletion, now: u64) -> Result<bool, DbError> {
        self.in_flushed_transaction(|tx| {
            let exists: bool = tx.0.query_row(
                "SELECT EXISTS (SELECT 1 FROM moderators WHERE id = ?1)",
                [&listed.subject_id],
                |r| r.get(0),
            )?;
            if !exists {
                tx.insert_deleted_ally(listed)?;
                return Ok(false);
            }
            let is_needed = tx
                .ally_obstacles(&listed.subject_id, now)?
                .iter()
                .any(|found| found.what != AllyObstacle::Hold);
            if is_needed {
                return Err(DbError::Conflict(
                    "others still need this account in the restored database".to_owned(),
                ));
            }
            // One that waited in the backup is the one that was carried out, or older than it.
            tx.0.execute(
                "UPDATE ally_deletions SET state = 'stopped', ended_at = ?2 WHERE moderator_id = ?1 AND state = 'waiting'",
                params![listed.subject_id, to_i64(now)],
            )?;
            tx.0.execute(
                "INSERT OR IGNORE INTO ally_deletion_told (deletion_id, what, told_at)
                 SELECT id, 'called_off', ?2 FROM ally_deletions WHERE moderator_id = ?1",
                params![listed.subject_id, to_i64(now)],
            )?;
            tx.close_account(listed, now)?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_in_the_schema_is_that_of_the_code() {
        assert!(SCHEMA.contains(&format!("asked_at + {WAIT_SECS})")));
    }

    /// A new table that refers to an ally needs a decision: it goes with the account, or stays because it is about a person.
    #[test]
    fn every_table_that_names_an_ally_was_decided() {
        const STAYS: [&str; 23] = [
            "ally_deletion_people",
            "ally_deletions",
            "block_suggestions",
            "category_lists",
            "access_requests",
            "closed_setups",
            "device_moderator_pins",
            "enrollment_tokens",
            "held_passcodes",
            "mdm_commands",
            "mdm_enrollment_secrets",
            "quorum_approvals",
            "quorum_requests",
            "record_holds",
            "record_views",
            "set_up_again_marks",
            "solo_exit_seen",
            "unlock_grants",
            "user_login_codes",
            "user_sessions",
            "weekly_reviews",
            "deleted_ally_accounts",
            "policies",
        ];
        let db = Database::open_in_memory([7; 32]).expect("db");
        let conn = db.conn.lock().expect("db lock");
        let tables: Vec<String> = conn
            .prepare(
                "SELECT DISTINCT s.name FROM sqlite_schema s
                  WHERE s.type = 'table'
                    AND (EXISTS (SELECT 1 FROM pragma_foreign_key_list(s.name) f WHERE f.\"table\" = 'moderators')
                         OR EXISTS (SELECT 1 FROM pragma_table_info(s.name) c
                                     WHERE c.name IN ('moderator_id', 'moderator_key_id')))",
            )
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("tables");
        for table in &tables {
            let goes = GOES
                .iter()
                .any(|sql| sql.starts_with(&format!("DELETE FROM {table} ")));
            assert_ne!(
                goes,
                STAYS.contains(&table.as_str()),
                "{table} has to be in GOES or in STAYS"
            );
        }
        assert_eq!(
            tables.len(),
            STAYS.len() + GOES.len() - 2,
            "a table that names no ally"
        );
    }
}
