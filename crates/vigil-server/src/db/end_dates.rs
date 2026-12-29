//! Deleting heartbeats and ended credentials on schedule, and saying that heartbeats were deleted.

use std::collections::BTreeSet;

use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

use super::holds::EndedRows;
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
    /// Heartbeats that arrived before this time ended on schedule and are used no more. `None` if none did. Only the
    /// operator can find out whether a [hold](crate::holds) still keeps them.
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

/// Which heartbeats end. The last one before the cutoff `?1` stays, and so does the one before each use of an offline code.
fn ended_heartbeats() -> String {
    format!(
        "received_at < ?1
           AND (SELECT n.received_at FROM heartbeats n
                WHERE n.device_id = heartbeats.device_id AND n.seq > heartbeats.seq
                ORDER BY n.seq LIMIT 1) < ?1
           AND id NOT IN (
               SELECT COALESCE((SELECT h.id FROM heartbeats h {HEARTBEAT_BEFORE_EVENT}), 0)
               FROM tamper_events e WHERE e.kind = 'OFFLINE_UNLOCK_USED')"
    )
}

/// Credentials that lead to a person, and which of them ended before `?1`. A session of an ally is about everybody whom
/// they help.
///
/// The token that enrolled a device stays while nobody knows whose key the device was given, because
/// `backfill_device_pins` works that out from the tokens.
const PERSONAL_CREDENTIALS: [EndedRows<'static>; 5] = [
    EndedRows {
        from: "moderator_sessions JOIN moderator_assignments a
               ON a.moderator_id = moderator_sessions.moderator_id",
        table: "moderator_sessions",
        person: "a.user_id",
        condition: "expires_at < ?1",
    },
    EndedRows::of("user_sessions", "user_id", "expires_at < ?1"),
    EndedRows::of(
        "user_login_codes",
        "user_id",
        "COALESCE(consumed_at, expires_at) < ?1",
    ),
    EndedRows::of(
        "enrollment_tokens",
        "user_id",
        "COALESCE(consumed_at, expires_at) < ?1
           AND NOT EXISTS (
               SELECT 1 FROM devices d
               WHERE d.user_id = enrollment_tokens.user_id
                 AND d.enrolled_at = enrollment_tokens.consumed_at
                 AND NOT EXISTS (
                     SELECT 1 FROM device_moderator_pins p WHERE p.device_id = d.id))",
    ),
    EndedRows::of(
        "moderator_invitations",
        "user_id",
        "expires_at < ?1 AND user_id IS NOT NULL",
    ),
];

impl Database {
    /// End the heartbeats that arrived before `cutoff`, and note that for each device. They are deleted, or kept apart
    /// while a [hold](crate::holds) is on. Returns how many ended.
    ///
    /// Left are, although they are older:
    /// - the last heartbeat before `cutoff` of each device, which is the start of what came after it. So the latest one
    ///   of a device always stays;
    /// - the heartbeat before each use of an offline code, from which the time of that use is worked out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is deleted then.
    pub fn delete_heartbeats_before(&self, cutoff: u64, now: u64) -> Result<usize, DbError> {
        let condition = ended_heartbeats();
        self.in_transaction(|tx| {
            tx.keep_held_rows(
                &EndedRows::of(
                    "heartbeats",
                    "(SELECT d.user_id FROM devices d WHERE d.id = heartbeats.device_id)",
                    &condition,
                ),
                to_i64(cutoff),
                now,
            )?;
            let ended =
                tx.0.prepare(&format!(
                    "DELETE FROM heartbeats WHERE {condition} RETURNING device_id"
                ))?
                .query_map([to_i64(cutoff)], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            for device_id in ended.iter().collect::<BTreeSet<_>>() {
                tx.0.execute(
                    "INSERT INTO heartbeat_deletions (device_id, deleted_before) VALUES (?1, ?2)
                     ON CONFLICT(device_id) DO UPDATE SET
                       deleted_before = MAX(COALESCE(deleted_before, 0), excluded.deleted_before)",
                    params![device_id, to_i64(cutoff)],
                )?;
            }
            Ok(ended.len())
        })
    }

    /// End the sessions, sign-in codes, enrollment tokens, setup tokens and invitations that expired or were used before `cutoff`.
    /// They are deleted, or kept apart while a [hold](crate::holds) is on. Returns how many ended.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is deleted then.
    pub fn delete_credentials_ended_before(&self, cutoff: u64, now: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let mut ended = 0;
            for rows in &PERSONAL_CREDENTIALS {
                tx.keep_held_rows(rows, to_i64(cutoff), now)?;
                ended += tx.0.execute(
                    &format!("DELETE FROM {} WHERE {}", rows.table, rows.condition),
                    [to_i64(cutoff)],
                )?;
            }
            // These lead to nobody's record.
            for statement in [
                "DELETE FROM operator_sessions WHERE expires_at < ?1",
                "DELETE FROM organization_setup_tokens WHERE expires_at < ?1",
                "DELETE FROM moderator_invitations WHERE expires_at < ?1",
            ] {
                ended += tx.0.execute(statement, [to_i64(cutoff)])?;
            }
            Ok(ended)
        })
    }
}
