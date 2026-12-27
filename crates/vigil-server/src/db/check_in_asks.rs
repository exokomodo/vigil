//! Check-ins with which somebody asked their ally to get in touch, by a button on a device.

use rusqlite::{OptionalExtension, params};

use super::{CheckInRecord, Database, DbError, from_i64, to_i64};

/// Beside `check_ins`, whose rows keep the time at which the server got them.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS check_in_asks (
        check_in_id  TEXT PRIMARY KEY REFERENCES check_ins(id),
        device_id    TEXT NOT NULL REFERENCES devices(id),
        asked_at     INTEGER NOT NULL
    );
";

impl Database {
    /// Store `record`, for which somebody pressed a button on `device_id` at `asked_at`. If one with
    /// the same ID is there, it stays as it was, and this returns when it arrived.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn insert_asked_check_in(
        &self,
        record: &CheckInRecord,
        device_id: &str,
        asked_at: u64,
    ) -> Result<Option<u64>, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let known = tx.query_row(
            "SELECT created_at FROM check_ins WHERE id = ?1",
            params![record.id],
            |r| r.get(0),
        );
        if let Some(arrived_at) = known.optional()? {
            return Ok(Some(from_i64(arrived_at)));
        }
        super::insert_check_in(&tx, record)?;
        tx.execute(
            "INSERT INTO check_in_asks (check_in_id, device_id, asked_at) VALUES (?1, ?2, ?3)",
            params![record.id, device_id, to_i64(asked_at)],
        )?;
        tx.commit()?;
        Ok(None)
    }
}
