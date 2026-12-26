//! Setups that never finished and that a moderator closed, and which devices were ever heard from.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{DbError, WriteTransaction, setup_closable, to_i64};
use crate::db::Database;

/// A device without a row in `device_contacts` was not heard from since the table exists.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS device_contacts (
        device_id  TEXT PRIMARY KEY REFERENCES devices(id),
        first_at   INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS closed_setups (
        device_id    TEXT PRIMARY KEY REFERENCES devices(id),
        closed_at    INTEGER NOT NULL,
        closed_by    TEXT NOT NULL REFERENCES moderators(id),
        reopened_at  INTEGER
    );

    CREATE TRIGGER IF NOT EXISTS closed_setups_never_deleted BEFORE DELETE ON closed_setups
    BEGIN SELECT RAISE(ABORT, 'the record of a closed setup is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS closed_setups_never_replaced BEFORE INSERT ON closed_setups
    WHEN EXISTS (SELECT 1 FROM closed_setups WHERE device_id = NEW.device_id)
    BEGIN SELECT RAISE(ABORT, 'the record of a closed setup is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS closed_setups_only_reopened_once BEFORE UPDATE ON closed_setups
    WHEN OLD.reopened_at IS NOT NULL
      OR NEW.reopened_at IS NULL
      OR NEW.device_id IS NOT OLD.device_id
      OR NEW.closed_at IS NOT OLD.closed_at
      OR NEW.closed_by IS NOT OLD.closed_by
    BEGIN SELECT RAISE(ABORT, 'the record of a closed setup is permanent'); END;
";

/// Who closed a setup that never finished, and when the device reported after all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupClosure {
    /// When it was closed.
    pub closed_at: u64,
    /// Moderator who closed it.
    pub closed_by: String,
    /// Their display name.
    pub closed_by_name: String,
    /// When the device was heard from and the entry opened again. `None` while it is closed.
    pub reopened_at: Option<u64>,
}

impl Database {
    /// Whether the device was heard from since the server records it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn has_device_contact(&self, device_id: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let known = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM device_contacts WHERE device_id = ?1)",
            params![device_id],
            |r| r.get(0),
        )?;
        Ok(known)
    }
}

impl WriteTransaction<'_> {
    /// Close the entry of a device from which nothing at all ever arrived. Returns `false`, having done
    /// nothing, for any other device.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn close_unfinished_setup(
        &self,
        device_id: &str,
        moderator_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let closed = self.0.execute(
            &format!(
                "INSERT INTO closed_setups (device_id, closed_at, closed_by)
                 SELECT d.id, ?2, ?3 FROM devices d WHERE d.id = ?1 AND {}",
                setup_closable()
            ),
            params![device_id, to_i64(now), moderator_id],
        )?;
        Ok(closed == 1)
    }

    /// Record that the device was heard from, and open its entry again if it was closed. Returns the device's
    /// user if this opened it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_device_contact(
        &self,
        device_id: &str,
        now: u64,
    ) -> Result<Option<String>, DbError> {
        self.0.execute(
            "INSERT OR IGNORE INTO device_contacts (device_id, first_at) VALUES (?1, ?2)",
            params![device_id, to_i64(now)],
        )?;
        let user_id = self
            .0
            .query_row(
                "UPDATE closed_setups SET reopened_at = ?2
                 WHERE device_id = ?1 AND reopened_at IS NULL
                   AND EXISTS (SELECT 1 FROM devices WHERE id = ?1 AND unenrolled_at IS NULL)
                 RETURNING (SELECT user_id FROM devices WHERE id = ?1)",
                params![device_id, to_i64(now)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(user_id)
    }
}
