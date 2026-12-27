//! Challenges for key check-ups, and when each signing key was last proven.

use rusqlite::{OptionalExtension as _, params};

use super::{
    Database, DbError, ModeratorAssignment, WriteTransaction, from_i64, list_assignments, to_i64,
};

/// A moderator has at most one open challenge. `key_proofs` is by key, because another key proves nothing
/// about this one.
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

    /// Record that a key was proven at `now`.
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
        Ok(())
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
