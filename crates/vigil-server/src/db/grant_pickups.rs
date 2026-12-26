//! Whether a device fetched a grant or refused it, and whether somebody waits for that.

use rusqlite::params;

use super::{Database, DbError, WriteTransaction, sha256_hex, to_i64};

/// How long after an approval a device is still asked for frequent heartbeats.
const AFTER_APPROVAL_SECS: u64 = 3_600;

/// A grant without a row was not seen to be fetched or refused.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS grant_pickups (
        grant_id    TEXT PRIMARY KEY REFERENCES unlock_grants(id),
        fetched_at  INTEGER,
        refused_at  INTEGER
    );

    CREATE INDEX IF NOT EXISTS access_requests_by_device ON access_requests(device_id, status);
";

/// How a device names a grant that it does not apply.
#[derive(Debug, Clone, Copy)]
pub enum RefusedGrant<'a> {
    /// The ID in a grant that its ally signed.
    Id(&'a str),
    /// SHA-256 of the payload as the device received it, in hex. The device does not believe the ID in a grant
    /// that it could not verify.
    PayloadSha256(&'a str),
}

impl Database {
    /// Whether a request for the device is open at `now`, or was approved in the hour before.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn awaits_answer(&self, device_id: &str, now: u64) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let awaits = conn.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM access_requests
                  WHERE device_id = ?1
                    AND (status = 'pending'
                         OR (status = 'approved' AND resolved_at BETWEEN ?2 AND ?3))
             )",
            params![
                device_id,
                to_i64(now.saturating_sub(AFTER_APPROVAL_SECS)),
                to_i64(now)
            ],
            |r| r.get(0),
        )?;
        Ok(awaits)
    }
}

impl WriteTransaction<'_> {
    /// Record that the device of a grant fetched it. Only the first time counts. Returns whether this was
    /// the first.
    ///
    /// The caller must have verified the signature of the device over this very request.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_grant_fetch(&self, grant_id: &str, now: u64) -> Result<bool, DbError> {
        let recorded = self.0.execute(
            "INSERT INTO grant_pickups (grant_id, fetched_at) VALUES (?1, ?2)
             ON CONFLICT(grant_id) DO UPDATE SET fetched_at = excluded.fetched_at
             WHERE fetched_at IS NULL",
            params![grant_id, to_i64(now)],
        )?;
        Ok(recorded > 0)
    }

    /// Record that `device_id` reported that it does not apply a grant. Only the first time counts. A grant
    /// for another device, or one that is not stored, is left alone.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_grant_refusal(
        &self,
        device_id: &str,
        refused: &RefusedGrant<'_>,
        now: u64,
    ) -> Result<(), DbError> {
        let mut stmt = self
            .0
            .prepare("SELECT id, payload_jcs FROM unlock_grants WHERE device_id = ?1")?;
        let mut rows = stmt.query(params![device_id])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let named = match refused {
                RefusedGrant::Id(named) => id == *named,
                RefusedGrant::PayloadSha256(digest) => {
                    let payload: String = row.get(1)?;
                    sha256_hex(payload.as_bytes()) == *digest
                }
            };
            if named {
                self.0.execute(
                    "INSERT INTO grant_pickups (grant_id, refused_at) VALUES (?1, ?2)
                     ON CONFLICT(grant_id) DO UPDATE SET refused_at = excluded.refused_at
                     WHERE refused_at IS NULL",
                    params![id, to_i64(now)],
                )?;
                break;
            }
        }
        Ok(())
    }
}
