//! Records that a moderator holds a passcode for a device. The passcode itself never reaches the server.

use rusqlite::{OptionalExtension as _, Row, params};
use serde::Serialize;

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS held_passcodes (
        id            TEXT PRIMARY KEY,
        device_id     TEXT NOT NULL REFERENCES devices(id),
        kind          TEXT NOT NULL,
        holder_id     TEXT NOT NULL REFERENCES moderators(id),
        held_since    INTEGER NOT NULL,
        confirmed_at  INTEGER NOT NULL,
        handover_to   TEXT REFERENCES moderators(id),
        reminded_at   INTEGER,
        ended_at      INTEGER
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_held_passcodes_current
        ON held_passcodes (device_id, kind) WHERE ended_at IS NULL;
";

/// That a moderator holds the passcode of one kind for one device (`held_passcodes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldPasscodeRecord {
    /// Unique record ID (`hpc_...`).
    pub id: String,
    /// The device that the passcode is set on.
    pub device_id: String,
    /// What the passcode is for (`screen_time_passcode` or `administrator_password`).
    pub kind: String,
    /// The moderator who holds it.
    pub holder_id: String,
    /// When the holder recorded this passcode.
    pub held_since: u64,
    /// When the holder last said that they still have it.
    pub confirmed_at: u64,
    /// The moderator who is to set a new passcode and take over.
    pub handover_to: Option<String>,
}

/// A record whose holder has to be reminded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverduePasscode {
    /// The record.
    pub record: HeldPasscodeRecord,
    /// The user whose device it is.
    pub user_id: String,
}

const COLUMNS: &str =
    "h.id, h.device_id, h.kind, h.holder_id, h.held_since, h.confirmed_at, h.handover_to";

fn map_record(r: &Row<'_>) -> rusqlite::Result<HeldPasscodeRecord> {
    Ok(HeldPasscodeRecord {
        id: r.get(0)?,
        device_id: r.get(1)?,
        kind: r.get(2)?,
        holder_id: r.get(3)?,
        held_since: from_i64(r.get(4)?),
        confirmed_at: from_i64(r.get(5)?),
        handover_to: r.get(6)?,
    })
}

impl Database {
    /// The current records for every device of a user.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_held_passcodes(&self, user_id: &str) -> Result<Vec<HeldPasscodeRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM held_passcodes h JOIN devices d ON d.id = h.device_id
             WHERE d.user_id = ?1 AND h.ended_at IS NULL
             ORDER BY h.held_since, h.id"
        ))?;
        let rows = stmt.query_map(params![user_id], map_record)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}

impl WriteTransaction<'_> {
    /// The current record of one kind for a device.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn held_passcode(
        &self,
        device_id: &str,
        kind: &str,
    ) -> Result<Option<HeldPasscodeRecord>, DbError> {
        self.0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM held_passcodes h
                     WHERE h.device_id = ?1 AND h.kind = ?2 AND h.ended_at IS NULL"
                ),
                params![device_id, kind],
                map_record,
            )
            .optional()
            .map_err(DbError::from)
    }

    /// Store a record. The one it follows must have been ended.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the device has a current record of this kind.
    pub fn insert_held_passcode(&self, record: &HeldPasscodeRecord) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO held_passcodes (
                id, device_id, kind, holder_id, held_since, confirmed_at, handover_to
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.id,
                record.device_id,
                record.kind,
                record.holder_id,
                to_i64(record.held_since),
                to_i64(record.confirmed_at),
                record.handover_to,
            ],
        )?;
        Ok(())
    }

    /// End a record. The row stays.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_held_passcode(&self, id: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE held_passcodes SET ended_at = ?2 WHERE id = ?1 AND ended_at IS NULL",
            params![id, to_i64(now)],
        )?;
        Ok(())
    }

    /// Store that the holder still has the passcode, which also restarts the reminders.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn confirm_held_passcode(&self, id: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE held_passcodes SET confirmed_at = ?2, reminded_at = NULL WHERE id = ?1",
            params![id, to_i64(now)],
        )?;
        Ok(())
    }

    /// Name the moderator who is to take over, or nobody.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn set_passcode_handover(&self, id: &str, to: Option<&str>) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE held_passcodes SET handover_to = ?2 WHERE id = ?1",
            params![id, to],
        )?;
        Ok(())
    }

    /// Current records for devices that were not released, last confirmed at `confirmed_before` or
    /// earlier and without a reminder since `reminded_before`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn overdue_held_passcodes(
        &self,
        confirmed_before: u64,
        reminded_before: u64,
    ) -> Result<Vec<OverduePasscode>, DbError> {
        let mut stmt = self.0.prepare(&format!(
            "SELECT {COLUMNS}, d.user_id FROM held_passcodes h JOIN devices d ON d.id = h.device_id
             WHERE h.ended_at IS NULL AND d.unenrolled_at IS NULL AND h.confirmed_at <= ?1
               AND (h.reminded_at IS NULL OR h.reminded_at <= ?2)
             ORDER BY h.confirmed_at, h.id"
        ))?;
        let rows = stmt.query_map(
            params![to_i64(confirmed_before), to_i64(reminded_before)],
            |r| {
                Ok(OverduePasscode {
                    record: map_record(r)?,
                    user_id: r.get(7)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Store that a reminder was sent.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_passcode_reminded(&self, id: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE held_passcodes SET reminded_at = ?2 WHERE id = ?1",
            params![id, to_i64(now)],
        )?;
        Ok(())
    }
}
