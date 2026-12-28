//! Whether the use of an approval for one use has begun, as the device reports it.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, params};
use vigil_core::{MAX_ONE_USE_GRANTS, UnlockGrant, records_use};

use super::holds::EndedRows;
use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

const SECS_PER_DAY: u64 = 86_400;

/// A grant without a row was never reported on, so nobody knows whether it was used.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS grant_uses (
        grant_id     TEXT PRIMARY KEY REFERENCES unlock_grants(id),
        reported_at  INTEGER NOT NULL,
        ends_at      INTEGER,
        ends_day     INTEGER
    );
";

/// What a device last reported about a grant for one use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportedUse {
    /// When it last named the grant.
    pub reported_at: u64,
    /// When the use ends. `None` before it begins, and again a day after it ended.
    pub ends_at: Option<u64>,
    /// Start of the UTC day on which the use ends. `None` before it begins.
    pub ends_day: Option<u64>,
}

impl Database {
    /// Forget the times of uses that ended more than a day before `now`. Their days stay, and a copy with the time is kept
    /// apart while a [hold](crate::holds) is on. Returns how many there were.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is forgotten then.
    pub fn forget_use_times(&self, now: u64) -> Result<usize, DbError> {
        const ENDED: &str = "ends_at < ?1";
        let cutoff = to_i64(now.saturating_sub(SECS_PER_DAY));
        self.in_transaction(|tx| {
            tx.keep_held_rows(
                &EndedRows::of(
                    "grant_uses",
                    "(SELECT d.user_id FROM unlock_grants g JOIN devices d ON d.id = g.device_id
                      WHERE g.id = grant_uses.grant_id)",
                    ENDED,
                ),
                cutoff,
                now,
            )?;
            Ok(tx.0.execute(
                &format!("UPDATE grant_uses SET ends_at = NULL WHERE {ENDED}"),
                [cutoff],
            )?)
        })
    }
}

impl WriteTransaction<'_> {
    /// Record which grants for one use `device_id` holds and when their uses end. A use that was reported is never taken
    /// back, and its end can only get earlier. Grants of another device, and those that are not for one use, are left alone.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_grant_uses(
        &self,
        device_id: &str,
        reported: &BTreeMap<String, Option<u64>>,
        now: u64,
    ) -> Result<(), DbError> {
        for (id, ends_at) in reported.iter().take(MAX_ONE_USE_GRANTS) {
            let payload: Option<String> = self
                .0
                .query_row(
                    "SELECT payload_jcs FROM unlock_grants WHERE id = ?1 AND device_id = ?2",
                    params![id, device_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(grant) = payload
                .and_then(|payload| serde_json::from_str::<UnlockGrant>(&payload).ok())
                .filter(records_use)
            else {
                continue;
            };
            // A use cannot end outside the grant. That it began still counts if the device is wrong about when.
            let ends_at = ends_at.map(|end| end.max(grant.not_before).min(grant.expires_at));
            let ends_day = ends_at.map(|end| end - end % SECS_PER_DAY);
            self.0.execute(
                "INSERT INTO grant_uses (grant_id, reported_at, ends_at, ends_day) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(grant_id) DO UPDATE SET
                     reported_at = excluded.reported_at,
                     ends_at = CASE WHEN ends_day IS NULL THEN excluded.ends_at
                                    ELSE MIN(ends_at, COALESCE(excluded.ends_at, ends_at)) END,
                     ends_day = CASE WHEN ends_day IS NULL THEN excluded.ends_day
                                     ELSE MIN(ends_day, COALESCE(excluded.ends_day, ends_day)) END",
                params![id, to_i64(now), ends_at.map(to_i64), ends_day.map(to_i64)],
            )?;
        }
        Ok(())
    }
}

/// Read the columns `reported_at`, `ends_at` and `ends_day`, starting at `first`.
pub(super) fn map_reported_use(
    r: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<Option<ReportedUse>> {
    let time = |column| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(column)?.map(from_i64));
    let Some(reported_at) = time(first)? else {
        return Ok(None);
    };
    Ok(Some(ReportedUse {
        reported_at,
        ends_at: time(first + 1)?,
        ends_day: time(first + 2)?,
    }))
}
