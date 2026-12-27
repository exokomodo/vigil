//! Check-ins with which somebody asked their ally to get in touch, by a button on a device.

use rusqlite::{OptionalExtension, params};

use super::{CheckInRecord, Database, DbError, from_i64, to_i64};
use crate::notify::AlertMessage;

/// Beside `check_ins`, whose rows keep the time at which the server got them.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS check_in_asks (
        check_in_id  TEXT PRIMARY KEY REFERENCES check_ins(id),
        device_id    TEXT NOT NULL REFERENCES devices(id),
        asked_at     INTEGER NOT NULL
    );
";

impl Database {
    /// Store `record`, for which somebody pressed a button on `device_id` at `asked_at`, with its audit entry. If one
    /// with the same ID is there, nothing changes, and this returns when that one arrived.
    ///
    /// That each of `channel_ids` lacks `alert` is stored in the same transaction. So the alert is sent even if the
    /// server stops before it could do so.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing is stored then.
    pub fn insert_asked_check_in(
        &self,
        record: &CheckInRecord,
        device_id: &str,
        asked_at: u64,
        alert: &AlertMessage,
        channel_ids: &[String],
    ) -> Result<Option<u64>, DbError> {
        self.in_transaction(|tx| {
            let known = tx.0.query_row(
                "SELECT created_at FROM check_ins WHERE id = ?1",
                params![record.id],
                |r| r.get(0),
            );
            if let Some(arrived_at) = known.optional()? {
                return Ok(Some(from_i64(arrived_at)));
            }
            super::insert_check_in(&tx.0, record)?;
            tx.0.execute(
                "INSERT INTO check_in_asks (check_in_id, device_id, asked_at) VALUES (?1, ?2, ?3)",
                params![record.id, device_id, to_i64(asked_at)],
            )?;
            for channel_id in channel_ids {
                tx.add_alert_retry(channel_id, alert)?;
            }
            tx.append_audit_log(
                "device",
                device_id,
                "USER_CHECK_IN_CREATED",
                Some(&record.user_id),
                &serde_json::json!({ "check_in_id": record.id, "mood": record.mood }),
                record.created_at,
            )?;
            Ok(None)
        })
    }
}
