//! Pushes that wake a managed Apple device because an MDM command waits for it.
//!
//! One row for each device that the server wants to wake. It is made when a command is queued and removed when the
//! device connects, checks out, or has nothing left to fetch. It holds times, counts and the HTTP status of Apple's
//! answer, and neither the token nor the push magic, which stay in `mdm_enrollments`.

use rusqlite::{OptionalExtension as _, params};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS mdm_pushes (
        udid             TEXT PRIMARY KEY REFERENCES mdm_enrollments(udid),
        waiting_since    INTEGER NOT NULL,
        attempts         INTEGER NOT NULL DEFAULT 0,
        pushes_sent      INTEGER NOT NULL DEFAULT 0,
        last_attempt_at  INTEGER,
        last_outcome     TEXT,
        last_status      INTEGER,
        next_attempt_at  INTEGER,
        reported_at      INTEGER
    );
";

/// What became of one attempt to push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdmPushResult {
    /// Apple's push service took it.
    Accepted,
    /// It did not arrive this time, and is tried again.
    Failed,
    /// Apple will never deliver to this token. Nothing is tried again until the device sends another one.
    Rejected,
}

impl MdmPushResult {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
        }
    }
}

/// A device that is due to be woken, with what a push needs.
#[derive(Debug, Clone)]
pub struct DueMdmPush {
    /// Apple UDID.
    pub udid: String,
    /// Linked Vigil `devices.id`.
    pub device_id: String,
    /// Its user.
    pub user_id: String,
    /// Base64 APNs device token from `TokenUpdate`.
    pub push_token_b64: String,
    /// `PushMagic` from `TokenUpdate`.
    pub push_magic: String,
    /// When the first command that the device has not fetched yet was queued.
    pub waiting_since: u64,
    /// Attempts since then.
    pub attempts: u32,
    /// Attempts that Apple's push service took since then.
    pub pushes_sent: u32,
    /// When moderators were told that the device does not answer, if they were.
    pub reported_at: Option<u64>,
    /// When the device last checked in or connected.
    pub last_checkin_at: u64,
}

/// What the server knows about waking one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdmPushState {
    /// When the first command that the device has not fetched yet was queued.
    pub waiting_since: u64,
    /// Attempts since then.
    pub attempts: u32,
    /// Attempts that Apple's push service took since then.
    pub pushes_sent: u32,
    /// When the last attempt was made.
    pub last_attempt_at: Option<u64>,
    /// `accepted`, `failed` or `rejected`.
    pub last_outcome: Option<String>,
    /// HTTP status of Apple's last answer, if there was one.
    pub last_status: Option<u16>,
    /// When the next attempt is due. `None` once Apple rejected the token.
    pub next_attempt_at: Option<u64>,
    /// When moderators were told that the device does not answer.
    pub reported_at: Option<u64>,
}

fn count(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Database {
    /// Want to wake the device of `udid`, now. A device that is already waited for keeps the time since when, and one
    /// whose token Apple rejected stays without pushes until it sends another.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn want_mdm_push(&self, udid: &str, now: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO mdm_pushes (udid, waiting_since, next_attempt_at) VALUES (?1, ?2, ?2)
             ON CONFLICT(udid) DO UPDATE SET next_attempt_at =
                 CASE WHEN last_outcome = 'rejected' THEN next_attempt_at ELSE excluded.next_attempt_at END",
            params![udid, to_i64(now)],
        )?;
        Ok(())
    }

    /// The devices that are due to be woken at `now`, or only that of `udid`. A row whose device checked out, has no
    /// token or has no command left to fetch is removed. A time further away than `longest_wait` means that the
    /// clock was set back, and is due as well.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn due_mdm_pushes(
        &self,
        now: u64,
        longest_wait: u64,
        udid: Option<&str>,
    ) -> Result<Vec<DueMdmPush>, DbError> {
        self.in_transaction(|tx| {
            tx.0.execute(
                "DELETE FROM mdm_pushes WHERE udid NOT IN (
                     SELECT c.udid FROM mdm_commands c WHERE c.status IN ('pending', 'not_now'))
                   OR udid IN (SELECT udid FROM mdm_enrollments WHERE checked_out_at IS NOT NULL)",
                [],
            )?;
            let mut statement = tx.0.prepare(
                "SELECT p.udid, d.id, d.user_id, e.push_token_b64, e.push_magic, p.waiting_since,
                        p.attempts, p.pushes_sent, p.reported_at, e.last_checkin_at
                   FROM mdm_pushes p
                   JOIN mdm_enrollments e ON e.udid = p.udid
                   JOIN devices d ON d.id = e.device_id
                  WHERE p.next_attempt_at IS NOT NULL
                    AND (p.next_attempt_at <= ?1 OR p.next_attempt_at > ?1 + ?2)
                    AND e.push_token_b64 IS NOT NULL AND e.push_magic IS NOT NULL
                    AND d.unenrolled_at IS NULL
                    AND (?3 IS NULL OR p.udid = ?3)
                  ORDER BY p.next_attempt_at, p.udid",
            )?;
            let due = statement
                .query_map(params![to_i64(now), to_i64(longest_wait), udid], |r| {
                    Ok(DueMdmPush {
                        udid: r.get(0)?,
                        device_id: r.get(1)?,
                        user_id: r.get(2)?,
                        push_token_b64: r.get(3)?,
                        push_magic: r.get(4)?,
                        waiting_since: from_i64(r.get(5)?),
                        attempts: count(r.get(6)?),
                        pushes_sent: count(r.get(7)?),
                        reported_at: r.get::<_, Option<i64>>(8)?.map(from_i64),
                        last_checkin_at: from_i64(r.get(9)?),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(due)
        })
    }

    /// Record an attempt to wake the device of `udid`, and when to try again. `status` is the HTTP status of Apple's
    /// answer, if there was one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_mdm_push(
        &self,
        udid: &str,
        result: MdmPushResult,
        status: Option<u16>,
        now: u64,
        next_attempt_at: Option<u64>,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| tx.record_mdm_push(udid, result, status, now, next_attempt_at))
    }

    /// What the server knows about waking the device of `udid`, if it wants to.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn mdm_push_state(&self, udid: &str) -> Result<Option<MdmPushState>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT waiting_since, attempts, pushes_sent, last_attempt_at, last_outcome, last_status,
                    next_attempt_at, reported_at
               FROM mdm_pushes WHERE udid = ?1",
            params![udid],
            |r| {
                Ok(MdmPushState {
                    waiting_since: from_i64(r.get(0)?),
                    attempts: count(r.get(1)?),
                    pushes_sent: count(r.get(2)?),
                    last_attempt_at: r.get::<_, Option<i64>>(3)?.map(from_i64),
                    last_outcome: r.get(4)?,
                    last_status: r.get(5)?,
                    next_attempt_at: r.get::<_, Option<i64>>(6)?.map(from_i64),
                    reported_at: r.get::<_, Option<i64>>(7)?.map(from_i64),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// The device of `udid` connected, so it fetched what waited for it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn end_mdm_push_wait(&self, udid: &str) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute("DELETE FROM mdm_pushes WHERE udid = ?1", params![udid])?;
        Ok(())
    }

    /// The device of `udid` sent a new token. Pushes start again from the first, now, also after a rejected token.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn restart_mdm_pushes(&self, udid: &str, now: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE mdm_pushes SET attempts = 0, pushes_sent = 0, last_outcome = NULL, last_status = NULL,
                    next_attempt_at = ?2, reported_at = NULL
              WHERE udid = ?1",
            params![udid, to_i64(now)],
        )?;
        Ok(())
    }
}

impl WriteTransaction<'_> {
    /// Record an attempt to wake the device of `udid`, and when to try again. `status` is the HTTP status of Apple's
    /// answer, if there was one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_mdm_push(
        &self,
        udid: &str,
        result: MdmPushResult,
        status: Option<u16>,
        now: u64,
        next_attempt_at: Option<u64>,
    ) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE mdm_pushes SET
                 attempts = attempts + 1,
                 pushes_sent = pushes_sent + ?2,
                 last_attempt_at = ?3,
                 last_outcome = ?4,
                 last_status = ?5,
                 next_attempt_at = ?6
             WHERE udid = ?1",
            params![
                udid,
                i64::from(result == MdmPushResult::Accepted),
                to_i64(now),
                result.as_str(),
                status,
                next_attempt_at.map(to_i64),
            ],
        )?;
        Ok(())
    }

    /// Note that moderators were told that the device of `udid` does not answer. Returns `false`, having done
    /// nothing, if they were told already.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_mdm_push_reported(&self, udid: &str, now: u64) -> Result<bool, DbError> {
        let marked = self.0.execute(
            "UPDATE mdm_pushes SET reported_at = ?2 WHERE udid = ?1 AND reported_at IS NULL",
            params![udid, to_i64(now)],
        )?;
        Ok(marked == 1)
    }

    /// The device of `udid` checked out. Nothing is pushed to it any more.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_mdm_pushes(&self, udid: &str) -> Result<(), DbError> {
        self.0
            .execute("DELETE FROM mdm_pushes WHERE udid = ?1", params![udid])?;
        Ok(())
    }
}
