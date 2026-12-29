//! Entries of silent devices that a moderator marked as set up again under a new entry.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{DbError, WriteTransaction, to_i64};
use crate::db::Database;

/// A mark ends when the device is heard from, or when another one takes its place.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS set_up_again_marks (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id      TEXT NOT NULL REFERENCES devices(id),
        new_device_id  TEXT NOT NULL REFERENCES devices(id),
        marked_at      INTEGER NOT NULL,
        marked_by      TEXT NOT NULL REFERENCES moderators(id),
        ended_at       INTEGER
    );

    CREATE UNIQUE INDEX IF NOT EXISTS set_up_again_marks_one_open
        ON set_up_again_marks(device_id) WHERE ended_at IS NULL;

    CREATE TRIGGER IF NOT EXISTS set_up_again_marks_never_deleted BEFORE DELETE ON set_up_again_marks
    WHEN OLD.device_id NOT IN (
        SELECT d.id FROM devices d JOIN people_being_deleted p ON p.user_id = d.user_id)
    BEGIN SELECT RAISE(ABORT, 'the record of a mark is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS set_up_again_marks_never_replaced BEFORE INSERT ON set_up_again_marks
    WHEN EXISTS (SELECT 1 FROM set_up_again_marks WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'the record of a mark is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS set_up_again_marks_only_ended_once BEFORE UPDATE ON set_up_again_marks
    WHEN OLD.ended_at IS NOT NULL
      OR NEW.ended_at IS NULL
      OR NEW.id IS NOT OLD.id
      OR NEW.device_id IS NOT OLD.device_id
      OR NEW.new_device_id IS NOT OLD.new_device_id
      OR NEW.marked_at IS NOT OLD.marked_at
      OR NEW.marked_by IS NOT OLD.marked_by
    BEGIN SELECT RAISE(ABORT, 'the record of a mark is permanent'); END;
";

/// The latest mark of the device `d` as JSON, or `NULL`.
pub(super) const LATEST_MARK: &str =
    "(SELECT json_object('new_device_id', s.new_device_id, 'marked_at', s.marked_at,
                             'marked_by', s.marked_by, 'marked_by_name', m.display_name,
                             'ended_at', s.ended_at)
          FROM set_up_again_marks s JOIN moderators m ON m.id = s.marked_by
          WHERE s.device_id = d.id ORDER BY s.id DESC LIMIT 1)";

/// Who says that a device was set up again, and under which entry. Nothing checked that it is the same device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetUpAgain {
    /// The entry under which it was set up again.
    pub new_device_id: String,
    /// When a moderator said so.
    pub marked_at: u64,
    /// Moderator who said so.
    pub marked_by: String,
    /// Their display name.
    pub marked_by_name: String,
    /// When the old entry was heard from, which ended the mark. `None` while it stands.
    pub ended_at: Option<u64>,
}

impl Database {
    /// Whether a request from the device has to be recorded: it is the first one, or the device is marked as set up
    /// again.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_contact_news(&self, device_id: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let news = conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM device_contacts WHERE device_id = ?1)
                 OR EXISTS (SELECT 1 FROM set_up_again_marks WHERE device_id = ?1 AND ended_at IS NULL)",
            params![device_id],
            |r| r.get(0),
        )?;
        Ok(news)
    }
}

impl WriteTransaction<'_> {
    /// Mark a missing device as set up again under the entry `new_device_id`, in place of an earlier mark. Returns
    /// `false`, having done nothing, unless the device is missing, both entries belong to one user, neither was released or closed, the new one was
    /// enrolled after the server last heard from the old one, and the mark says something new.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_set_up_again(
        &self,
        device_id: &str,
        new_device_id: &str,
        moderator_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let fits: bool = self.0.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM devices old JOIN devices new ON new.user_id = old.user_id
                 LEFT JOIN gateway_witness w ON w.device_id = old.id
                 WHERE old.id = ?1 AND new.id = ?2
                   AND old.deadman_state = 'missing'
                   AND old.unenrolled_at IS NULL AND new.unenrolled_at IS NULL
                   AND new.enrolled_at > MAX(old.enrolled_at, COALESCE(old.last_heartbeat_at, 0),
                                             COALESCE(w.last_dns_query_at, 0))
                   AND NOT EXISTS (SELECT 1 FROM closed_setups c
                                   WHERE c.device_id IN (old.id, new.id) AND c.reopened_at IS NULL)
                   AND NOT EXISTS (SELECT 1 FROM set_up_again_marks s
                                   WHERE s.device_id = old.id AND s.new_device_id = new.id
                                     AND s.ended_at IS NULL))",
            params![device_id, new_device_id],
            |r| r.get(0),
        )?;
        if !fits {
            return Ok(false);
        }
        self.0.execute(
            "UPDATE set_up_again_marks SET ended_at = ?2 WHERE device_id = ?1 AND ended_at IS NULL",
            params![device_id, to_i64(now)],
        )?;
        self.0.execute(
            "INSERT INTO set_up_again_marks (device_id, new_device_id, marked_at, marked_by)
             VALUES (?1, ?2, ?3, ?4)",
            params![device_id, new_device_id, to_i64(now), moderator_id],
        )?;
        Ok(true)
    }

    /// End the mark of a device that was heard from. Returns the device's user if there was one to end.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_set_up_again(&self, device_id: &str, now: u64) -> Result<Option<String>, DbError> {
        let user_id = self
            .0
            .query_row(
                "UPDATE set_up_again_marks SET ended_at = ?2
                 WHERE device_id = ?1 AND ended_at IS NULL
                 RETURNING (SELECT user_id FROM devices WHERE id = ?1)",
                params![device_id, to_i64(now)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(user_id)
    }
}
