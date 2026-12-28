//! Deleting heartbeats and ended credentials on schedule, and saying that heartbeats were deleted.

use std::collections::BTreeSet;

use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

use super::pauses::HEARTBEAT_BEFORE_EVENT;
use super::{Database, DbError, to_i64};

/// A device gets its row when it is enrolled. `deleted_before` is `NULL` until heartbeats of it were deleted. A
/// device without a row is one of which nobody knows.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS heartbeat_deletions (
        device_id       TEXT PRIMARY KEY REFERENCES devices(id),
        deleted_before  INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_heartbeats_received ON heartbeats (received_at);
";

/// What was deleted of the device `d`, as JSON of [`DeletedHeartbeats`].
pub(super) const DELETED_HEARTBEATS: &str =
    "(SELECT json_object('before', x.deleted_before) FROM heartbeat_deletions x
      WHERE x.device_id = d.id)";

/// Which heartbeats of a device were deleted on schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedHeartbeats {
    /// Heartbeats that arrived before this time were deleted. `None` if none were.
    pub before: Option<u64>,
}

/// Schema version 6: no heartbeat of the devices so far was deleted, because no earlier version did that.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    tx.execute(
        "INSERT OR IGNORE INTO heartbeat_deletions (device_id, deleted_before)
         SELECT id, NULL FROM devices",
        [],
    )?;
    Ok(())
}

impl Database {
    /// Delete the heartbeats that arrived before `cutoff`, and note that for each device. Returns how many were
    /// deleted.
    ///
    /// Kept are, although they are older:
    /// - the last heartbeat before `cutoff` of each device, which is the start of what came after it. So the latest one
    ///   of a device always stays;
    /// - the heartbeat before each use of an offline code, from which the time of that use is worked out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn delete_heartbeats_before(&self, cutoff: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let deleted = tx
                .0
                .prepare(&format!(
                    "DELETE FROM heartbeats
                     WHERE received_at < ?1
                       AND (SELECT n.received_at FROM heartbeats n
                            WHERE n.device_id = heartbeats.device_id AND n.seq > heartbeats.seq
                            ORDER BY n.seq LIMIT 1) < ?1
                       AND id NOT IN (
                           SELECT COALESCE((SELECT h.id FROM heartbeats h {HEARTBEAT_BEFORE_EVENT}), 0)
                           FROM tamper_events e WHERE e.kind = 'OFFLINE_UNLOCK_USED')
                     RETURNING device_id"
                ))?
                .query_map([to_i64(cutoff)], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            for device_id in deleted.iter().collect::<BTreeSet<_>>() {
                tx.0.execute(
                    "INSERT INTO heartbeat_deletions (device_id, deleted_before) VALUES (?1, ?2)
                     ON CONFLICT(device_id) DO UPDATE SET
                       deleted_before = MAX(COALESCE(deleted_before, 0), excluded.deleted_before)",
                    params![device_id, to_i64(cutoff)],
                )?;
            }
            Ok(deleted.len())
        })
    }

    /// Delete the sessions, sign-in codes, enrollment tokens and setup tokens that expired or were used before
    /// `cutoff`. Returns how many were deleted.
    ///
    /// The token that enrolled a device stays while nobody knows whose key the device was given, because
    /// `backfill_device_pins` works that out from the tokens.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn delete_credentials_ended_before(&self, cutoff: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let mut deleted = 0;
            for statement in [
                "DELETE FROM moderator_sessions WHERE expires_at < ?1",
                "DELETE FROM user_sessions WHERE expires_at < ?1",
                "DELETE FROM operator_sessions WHERE expires_at < ?1",
                "DELETE FROM organization_setup_tokens WHERE expires_at < ?1",
                "DELETE FROM user_login_codes WHERE COALESCE(consumed_at, expires_at) < ?1",
                "DELETE FROM enrollment_tokens
                 WHERE COALESCE(consumed_at, expires_at) < ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM devices d
                       WHERE d.user_id = enrollment_tokens.user_id
                         AND d.enrolled_at = enrollment_tokens.consumed_at
                         AND NOT EXISTS (
                             SELECT 1 FROM device_moderator_pins p WHERE p.device_id = d.id))",
            ] {
                deleted += tx.0.execute(statement, [to_i64(cutoff)])?;
            }
            Ok(deleted)
        })
    }
}
