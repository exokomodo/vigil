//! Allies whom a person invited themselves and whom no primary ally has approved yet. Their role is `viewer`, so whatever asks
//! for an acting role already refuses them. What every role may do, and what counts any ally, asks here as well.

use rusqlite::Transaction;

use vigil_core::TelemetrySeverity;

use super::{Database, DbError, WriteTransaction, insert_audit};
use crate::notify::{AlertKind, NoticeKind};

/// An account has a row until a primary ally of the person gives it a role. If the record of the person is deleted first,
/// the row stays without the person, so that nobody gets an approved account by deleting a record.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS unapproved_allies (
        moderator_id  TEXT PRIMARY KEY REFERENCES moderators(id),
        user_id       TEXT REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_unapproved_allies_user ON unapproved_allies (user_id);

    CREATE TRIGGER IF NOT EXISTS unapproved_allies_only_watch BEFORE UPDATE OF role ON moderator_assignments
    WHEN NEW.role <> 'viewer' AND EXISTS (
        SELECT 1 FROM unapproved_allies WHERE moderator_id = NEW.moderator_id AND user_id = NEW.user_id)
    BEGIN SELECT RAISE(ABORT, 'no primary ally has approved this one'); END;
";

/// Part of schema version 16.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    Ok(tx.execute_batch(SCHEMA)?)
}

/// Note that a primary ally, or whoever has the machine, decided on the role of `moderator_id` for `user_id`. Returns whether
/// that was still to be done. An account whose person is gone has nobody left who could, so any role that it gets settles it.
pub(super) fn settle(
    tx: &Transaction<'_>,
    moderator_id: &str,
    user_id: &str,
) -> Result<bool, DbError> {
    let settled = tx.execute(
        "DELETE FROM unapproved_allies WHERE moderator_id = ?1 AND (user_id = ?2 OR user_id IS NULL)",
        [moderator_id, user_id],
    )?;
    Ok(settled > 0)
}

/// Whether `moderator_id` waits for approval for `user_id`.
pub(super) fn is_unapproved_for(
    tx: &Transaction<'_>,
    moderator_id: &str,
    user_id: &str,
) -> Result<bool, DbError> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM unapproved_allies WHERE moderator_id = ?1 AND user_id = ?2)",
        [moderator_id, user_id],
        |r| r.get(0),
    )?)
}

/// Write to the log that `caller_id` approved an ally. The caller writes the new role.
pub(super) fn log_approval(
    tx: &Transaction<'_>,
    caller_id: &str,
    moderator_id: &str,
    user_id: &str,
    now: u64,
) -> Result<(), DbError> {
    insert_audit(
        tx,
        "moderator",
        caller_id,
        "MODERATOR_APPROVED",
        Some(user_id),
        &serde_json::json!({ "moderator_id": moderator_id }),
        now,
    )
}

impl WriteTransaction<'_> {
    /// Whether `moderator_id` waits for approval for `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn awaits_approval(&self, moderator_id: &str, user_id: &str) -> Result<bool, DbError> {
        is_unapproved_for(&self.0, moderator_id, user_id)
    }

    /// Note that the person `user_id` invited `moderator_id` themselves, and tell every other ally in the same transaction, so
    /// that nobody comes of whom they do not hear. Another one who waits for approval is not told.
    pub(super) fn add_unapproved_ally(
        &self,
        moderator_id: &str,
        user_id: &str,
        now: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO unapproved_allies (moderator_id, user_id) VALUES (?1, ?2)",
            [moderator_id, user_id],
        )?;
        for (channel_id, ally) in self.ally_channels(user_id)? {
            if !self.awaits_approval(&ally, user_id)? {
                self.queue_first_attempt(
                    &channel_id,
                    user_id,
                    AlertKind::Notice(NoticeKind::AllyAwaitsApproval),
                    TelemetrySeverity::Warn,
                    now,
                )?;
            }
        }
        Ok(())
    }
}

impl Database {
    /// Whether a person invited this account themselves and no primary ally approved it since.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_unapproved_account(&self, moderator_id: &str) -> Result<bool, DbError> {
        Ok(self.conn.lock().expect("db lock").query_row(
            "SELECT EXISTS (SELECT 1 FROM unapproved_allies WHERE moderator_id = ?1)",
            [moderator_id],
            |r| r.get(0),
        )?)
    }

    /// The IDs of the allies of `user_id` who wait for approval.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn unapproved_allies_of(&self, user_id: &str) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT moderator_id FROM unapproved_allies WHERE user_id = ?1 ORDER BY moderator_id",
        )?;
        let rows = stmt.query_map([user_id], |r| r.get(0))?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }
}
