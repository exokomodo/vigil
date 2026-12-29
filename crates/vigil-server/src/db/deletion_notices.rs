//! Who was told what about the [deletion of a record](super::record_deletion), and what former allies see afterwards.

use rusqlite::{OptionalExtension as _, params};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};
use crate::notify::ABOUT_NOTHING;
use crate::record_deletion_alerts::{CALLED_OFF, DELETED, DeletionAlert, SEVERITY, STARTED};

/// `record_deletion_told` has what the scheduler has to do once for each deletion, and goes with the record.
///
/// `deletion_notices` has one row for each ally of a record that was deleted: who had access, and the date. It names the
/// ally and not the person.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS record_deletion_told (
        deletion_id  TEXT NOT NULL,
        user_id      TEXT NOT NULL REFERENCES users(id),
        what         TEXT NOT NULL CHECK (what IN ('start_to_person', 'called_off')),
        told_at      INTEGER NOT NULL,
        PRIMARY KEY (deletion_id, what)
    );

    CREATE TABLE IF NOT EXISTS deletion_notices (
        id            INTEGER PRIMARY KEY,
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        deleted_at    INTEGER NOT NULL
    );
";

/// The email address of a person. Its `Debug` does not show it, so it cannot get into a log.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonAddress(pub(crate) String);

impl std::fmt::Debug for PersonAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonAddress")
    }
}

/// A deletion that the scheduler still has to tell somebody about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Untold {
    pub(crate) deletion_id: String,
    pub(crate) user_id: String,
}

impl WriteTransaction<'_> {
    /// Tell every ally of `user_id` that somebody asked for the deletion of the record. The caller stores the request in
    /// the same transaction, so that there is never one that nobody was told of.
    pub(crate) fn queue_deletion_started(&self, user_id: &str, now: u64) -> Result<(), DbError> {
        for (channel_id, _) in self.ally_channels(user_id)? {
            self.queue_first_attempt(&channel_id, user_id, STARTED, SEVERITY, now)?;
        }
        Ok(())
    }

    /// Store the last message for channels whose owners had access to a record. It names no person.
    pub(super) fn queue_record_deleted(
        &self,
        channels: &[(String, String)],
        now: u64,
    ) -> Result<(), DbError> {
        for (channel_id, _) in channels {
            self.queue_first_attempt(channel_id, ABOUT_NOTHING, DELETED, SEVERITY, now)?;
        }
        Ok(())
    }

    /// Note for every ally of `user_id` that a record they had access to was deleted.
    pub(super) fn add_deletion_notices(
        &self,
        user_id: &str,
        deleted_at: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO deletion_notices (moderator_id, deleted_at)
             SELECT moderator_id, ?2 FROM moderator_assignments WHERE user_id = ?1 ORDER BY moderator_id",
            params![user_id, to_i64(deleted_at)],
        )?;
        Ok(())
    }

    /// The email address of a person, if there is one.
    pub(crate) fn person_address(&self, user_id: &str) -> Result<Option<PersonAddress>, DbError> {
        let address: Option<Option<String>> = self
            .0
            .query_row("SELECT email FROM users WHERE id = ?1", [user_id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(address.flatten().map(PersonAddress))
    }

    fn mark_deletion_told(&self, untold: &Untold, what: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO record_deletion_told (deletion_id, user_id, what, told_at) VALUES (?1, ?2, ?3, ?4)",
            params![untold.deletion_id, untold.user_id, what, to_i64(now)],
        )?;
        Ok(())
    }

    /// Note that the person is told of a request now.
    pub(crate) fn mark_start_told_to_person(
        &self,
        untold: &Untold,
        now: u64,
    ) -> Result<(), DbError> {
        self.mark_deletion_told(untold, "start_to_person", now)
    }

    /// Tell every ally that a deletion was called off, in the messages and in the log. Neither says how it ended.
    pub(crate) fn tell_called_off(&self, untold: &Untold, now: u64) -> Result<(), DbError> {
        self.mark_deletion_told(untold, "called_off", now)?;
        for (channel_id, _) in self.ally_channels(&untold.user_id)? {
            self.queue_first_attempt(&channel_id, &untold.user_id, CALLED_OFF, SEVERITY, now)?;
        }
        self.append_audit_log(
            "system",
            "vigil-server",
            "RECORD_DELETION_CALLED_OFF",
            Some(&untold.user_id),
            &serde_json::json!({}),
            now,
        )
    }
}

impl Database {
    /// What the allies are told about the deletion of the record of `user_id` that was asked for at `asked_at`. `None` if
    /// there is none.
    pub(crate) fn deletion_started_alert(
        &self,
        user_id: &str,
        asked_at: u64,
        now: u64,
    ) -> Result<Option<DeletionAlert>, DbError> {
        self.in_transaction(|tx| {
            let Some(deletion) = tx.record_deletion_asked_at(user_id, asked_at)? else {
                return Ok(None);
            };
            Ok(Some(DeletionAlert::Started {
                by: deletion.started_by,
                asked: tx.utc_minute(deletion.asked_at)?,
                due: tx.utc_minute(tx.deletion_due_at(&deletion, now)?)?,
            }))
        })
    }

    /// The deletions that wait, or those that ended without deleting anything, for which there is no row `what`.
    fn untold_deletions(&self, is_waiting: bool, what: &str) -> Result<Vec<Untold>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT d.id, d.user_id FROM record_deletions d
              WHERE (d.state = 'waiting') = ?1
                AND NOT EXISTS (SELECT 1 FROM record_deletion_told t
                                 WHERE t.deletion_id = d.id AND t.what = ?2)
              ORDER BY d.asked_at, d.id",
        )?;
        let rows = stmt.query_map(params![is_waiting, what], |r| {
            Ok(Untold {
                deletion_id: r.get(0)?,
                user_id: r.get(1)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// The requests that wait and of which the person was not told yet.
    pub(crate) fn deletions_to_tell_person(&self) -> Result<Vec<Untold>, DbError> {
        self.untold_deletions(true, "start_to_person")
    }

    /// The deletions that ended without deleting anything and of which nobody was told yet.
    pub(crate) fn deletions_called_off(&self) -> Result<Vec<Untold>, DbError> {
        self.untold_deletions(false, "called_off")
    }

    /// When records were deleted that this moderator had access to, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn deletion_notices(&self, moderator_id: &str) -> Result<Vec<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT deleted_at FROM deletion_notices WHERE moderator_id = ?1 ORDER BY deleted_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([moderator_id], |r| Ok(from_i64(r.get(0)?)))?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// When the deletion with this random ID was carried out. `None` for every other ID, whatever became of it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn deleted_at(&self, deletion_id: &str) -> Result<Option<u64>, DbError> {
        let deleted_at = self
            .conn
            .lock()
            .expect("db lock")
            .query_row(
                "SELECT deleted_at FROM deleted_records WHERE id = ?1",
                [deletion_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(deleted_at.map(from_i64))
    }
}
