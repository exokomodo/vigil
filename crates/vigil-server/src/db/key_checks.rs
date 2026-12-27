//! Challenges for key check-ups, and when each signing key was last proven.

use rusqlite::{OptionalExtension as _, params};
use vigil_core::TelemetrySeverity;

use super::{
    Database, DbError, ModeratorAssignment, WriteTransaction, from_i64, is_acting_role,
    list_assignments, to_i64,
};
use crate::key_checks::{KEY_CHECK_REMINDERS, REMIND_EVERY_SECS, reminder_is_due};
use crate::notify::{AlertKind, NoticeKind};

/// Channels take this level unless their moderator changed it. A higher one would claim tampering.
const REMINDER_SEVERITY: TelemetrySeverity = TelemetrySeverity::Warn;

/// A moderator has at most one open challenge. `key_proofs` is by key, because another key proves nothing
/// about this one. `key_check_reminders` counts the reminders since a key was last proven.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS key_check_challenges (
        moderator_id  TEXT PRIMARY KEY REFERENCES moderators(id),
        challenge_id  TEXT NOT NULL,
        issued_at     INTEGER NOT NULL,
        expires_at    INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS key_proofs (
        moderator_key_id  TEXT PRIMARY KEY,
        proven_at         INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS key_check_reminders (
        moderator_key_id  TEXT PRIMARY KEY,
        sent              INTEGER NOT NULL,
        last_sent_at      INTEGER NOT NULL
    );
";

/// The open challenge of a moderator, without what follows from their account and from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenKeyCheck {
    /// Random identifier.
    pub challenge_id: String,
    /// When it was made (Unix seconds).
    pub issued_at: u64,
    /// First second at which it is not accepted.
    pub expires_at: u64,
}

/// A moderator assigned to a user, with the ID of the key that they registered.
#[derive(Debug, Clone)]
pub struct AssignedKey {
    /// The assignment.
    pub assignment: ModeratorAssignment,
    /// The moderator's display name.
    pub display_name: String,
    /// ID of the registered key.
    pub signing_key_id: String,
}

impl WriteTransaction<'_> {
    /// Store a new challenge for a moderator. An earlier one stops working.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn open_key_check(&self, moderator_id: &str, check: &OpenKeyCheck) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO key_check_challenges (moderator_id, challenge_id, issued_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(moderator_id) DO UPDATE
                SET challenge_id = ?2, issued_at = ?3, expires_at = ?4",
            params![
                moderator_id,
                check.challenge_id,
                to_i64(check.issued_at),
                to_i64(check.expires_at)
            ],
        )?;
        Ok(())
    }

    /// Remove the open challenge of a moderator and return it, so that it can be answered only once.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn take_key_check(&self, moderator_id: &str) -> Result<Option<OpenKeyCheck>, DbError> {
        self.0
            .query_row(
                "DELETE FROM key_check_challenges WHERE moderator_id = ?1
                 RETURNING challenge_id, issued_at, expires_at",
                params![moderator_id],
                |r| {
                    Ok(OpenKeyCheck {
                        challenge_id: r.get(0)?,
                        issued_at: from_i64(r.get(1)?),
                        expires_at: from_i64(r.get(2)?),
                    })
                },
            )
            .optional()
            .map_err(DbError::from)
    }

    /// Record that a key was proven at `now`, which also starts the count of reminders again.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_key_proof(&self, moderator_key_id: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO key_proofs (moderator_key_id, proven_at) VALUES (?1, ?2)
             ON CONFLICT(moderator_key_id) DO UPDATE SET proven_at = ?2",
            params![moderator_key_id, to_i64(now)],
        )?;
        self.0.execute(
            "DELETE FROM key_check_reminders WHERE moderator_key_id = ?1",
            params![moderator_key_id],
        )?;
        Ok(())
    }

    /// Moderator and key ID of each key whose check-up is due, or of the one of `moderator_id`. Only
    /// moderators who may act for somebody are included.
    fn due_key_checks(
        &self,
        moderator_id: Option<&str>,
        now: u64,
    ) -> Result<Vec<(String, String)>, DbError> {
        let mut stmt = self.0.prepare(
            "SELECT m.id, m.signing_key_id, COALESCE(p.proven_at, m.created_at), a.role
               FROM moderators m
               JOIN moderator_assignments a ON a.moderator_id = m.id
               LEFT JOIN key_proofs p ON p.moderator_key_id = m.signing_key_id
              WHERE m.signing_key_id <> '' AND (?1 IS NULL OR m.id = ?1)
              ORDER BY m.id",
        )?;
        let rows = stmt.query_map(params![moderator_id], |r| {
            let may_act = is_acting_role(&r.get::<_, String>(3)?);
            let is_due = reminder_is_due(from_i64(r.get(2)?), now);
            Ok((may_act && is_due).then_some((r.get(0)?, r.get(1)?)))
        })?;
        let mut due = rows
            .filter_map(Result::transpose)
            .collect::<Result<Vec<_>, _>>()?;
        // One row for each person that the moderator supports.
        due.dedup();
        Ok(due)
    }

    /// The users that a moderator is assigned to, in any role.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn users_of_moderator(&self, moderator_id: &str) -> Result<Vec<String>, DbError> {
        let mut stmt = self.0.prepare(
            "SELECT user_id FROM moderator_assignments WHERE moderator_id = ?1 ORDER BY user_id",
        )?;
        let rows = stmt.query_map(params![moderator_id], |r| r.get(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}

impl Database {
    /// Store a reminder for the channels of each moderator whose check-up is due and who was not reminded
    /// lately or [`KEY_CHECK_REMINDERS`] times. [`send_again`](crate::alert_retries::send_again) sends it. A
    /// reminder that no channel takes does not count. Returns how many moderators get one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is stored then.
    pub fn queue_key_check_reminders(&self, now: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let mut reminded = 0;
            for (moderator_id, key_id) in tx.due_key_checks(None, now)? {
                let before = tx
                    .0
                    .query_row(
                        "SELECT sent, last_sent_at FROM key_check_reminders WHERE moderator_key_id = ?1",
                        params![key_id],
                        |r| Ok((r.get::<_, u32>(0)?, from_i64(r.get(1)?))),
                    )
                    .optional()?;
                // A time in the future comes from a clock that was wrong. One far ahead does not count.
                if before.is_some_and(|(sent, last)| {
                    sent >= KEY_CHECK_REMINDERS || now.abs_diff(last) < REMIND_EVERY_SECS
                }) {
                    continue;
                }
                let kind = AlertKind::Notice(NoticeKind::KeyCheckDue);
                if tx.queue_message(Some(&moderator_id), kind, REMINDER_SEVERITY, now)? == 0 {
                    continue;
                }
                tx.0.execute(
                    "INSERT INTO key_check_reminders (moderator_key_id, sent, last_sent_at)
                     VALUES (?1, 1, ?2)
                     ON CONFLICT(moderator_key_id) DO UPDATE SET sent = sent + 1, last_sent_at = ?2",
                    params![key_id, to_i64(now)],
                )?;
                reminded += 1;
            }
            Ok(reminded)
        })
    }

    /// Whether a reminder for this moderator is still right: the check-up is due, and they may act for somebody.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn key_check_is_due(&self, moderator_id: &str, now: u64) -> Result<bool, DbError> {
        self.in_transaction(|tx| Ok(!tx.due_key_checks(Some(moderator_id), now)?.is_empty()))
    }

    /// When a key was last proven. `None` if it never was. For somebody who looks at `user_id`, a key of
    /// another organization counts as one that this server does not know.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn key_proven_at(
        &self,
        moderator_key_id: &str,
        user_id: Option<&str>,
    ) -> Result<Option<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let proven_at: Option<i64> = conn
            .query_row(
                "SELECT proven_at FROM key_proofs
                 WHERE moderator_key_id = ?1 AND (?2 IS NULL OR EXISTS (
                     SELECT 1 FROM moderators m JOIN users u ON u.organization_id = m.organization_id
                     WHERE m.signing_key_id = ?1 AND u.id = ?2
                 ))",
                params![moderator_key_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(proven_at.map(from_i64))
    }

    /// The moderators assigned to `user_id`, in any role, with their keys.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn assigned_keys(&self, user_id: &str) -> Result<Vec<AssignedKey>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt =
            conn.prepare("SELECT display_name, signing_key_id FROM moderators WHERE id = ?1")?;
        list_assignments(&conn, user_id)?
            .into_iter()
            .map(|assignment| {
                let (display_name, signing_key_id) = stmt
                    .query_row(params![assignment.moderator_id], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
                Ok(AssignedKey {
                    assignment,
                    display_name,
                    signing_key_id,
                })
            })
            .collect()
    }
}
