//! Invitations to an account as a moderator, by the hash of the secret in the link.

use rusqlite::{OptionalExtension as _, Transaction, params};

use super::{Database, DbError, ModeratorRecord, WriteTransaction, from_i64, sha256_hex, to_i64};

/// Only an open invitation has a row, or one that expired a while ago. One that was used or taken back is deleted, so
/// nothing can tell it from one that never was. An operator cannot be removed while an invitation of theirs has a row.
///
/// `operator_id` can be NULL, although every invitation has one: the invitations of an ally and of a person (#39) then
/// only add columns. They need a schema version of their own, because a server that does not know these columns would take
/// an invitation to one person for one to nobody.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS moderator_invitations (
        id               TEXT PRIMARY KEY,
        token_hash       TEXT NOT NULL UNIQUE,
        organization_id  TEXT NOT NULL REFERENCES organizations(id),
        operator_id      TEXT REFERENCES operators(id),
        created_at       INTEGER NOT NULL,
        expires_at       INTEGER NOT NULL
    );
";

/// Schema version 14.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    Ok(tx.execute_batch(SCHEMA)?)
}

/// An open invitation, without its secret, which nobody can read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorInvitation {
    /// Unique ID (`inv_...`), which opens nothing.
    pub id: String,
    /// The organization that the new moderator joins.
    pub organization_id: String,
    /// When it was made (Unix seconds).
    pub created_at: u64,
    /// The last second in which it works.
    pub expires_at: u64,
}

fn read_invitation(row: &rusqlite::Row<'_>) -> rusqlite::Result<ModeratorInvitation> {
    Ok(ModeratorInvitation {
        id: row.get(0)?,
        organization_id: row.get(1)?,
        created_at: from_i64(row.get(2)?),
        expires_at: from_i64(row.get(3)?),
    })
}

impl WriteTransaction<'_> {
    /// Store an invitation by the hash of its secret, made by the operator `operator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if there is no such organization, or [`DbError::Sqlite`] on failure.
    pub fn insert_moderator_invitation(
        &self,
        invitation: &ModeratorInvitation,
        raw_secret: &str,
        operator_id: &str,
    ) -> Result<(), DbError> {
        let inserted = self.0.execute(
            "INSERT INTO moderator_invitations
                 (id, token_hash, organization_id, operator_id, created_at, expires_at)
             SELECT ?1, ?2, id, ?4, ?5, ?6 FROM organizations WHERE id = ?3",
            params![
                invitation.id,
                sha256_hex(raw_secret.as_bytes()),
                invitation.organization_id,
                operator_id,
                to_i64(invitation.created_at),
                to_i64(invitation.expires_at)
            ],
        )?;
        if inserted == 0 {
            return Err(DbError::NotFound("no organization has this ID".to_owned()));
        }
        Ok(())
    }

    /// Use an invitation up. Returns it, or `None` if this is not the secret of one that is open at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn use_moderator_invitation(
        &self,
        raw_secret: &str,
        now: u64,
    ) -> Result<Option<ModeratorInvitation>, DbError> {
        let used = self.0.query_row(
            "DELETE FROM moderator_invitations WHERE token_hash = ?1 AND expires_at >= ?2
             RETURNING id, organization_id, created_at, expires_at",
            params![sha256_hex(raw_secret.as_bytes()), to_i64(now)],
            read_invitation,
        );
        Ok(used.optional()?)
    }

    /// Take back an invitation that is open at `now`. Returns it, or `None` if there is no such one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn take_back_moderator_invitation(
        &self,
        id: &str,
        now: u64,
    ) -> Result<Option<ModeratorInvitation>, DbError> {
        let ended = self.0.query_row(
            "DELETE FROM moderator_invitations WHERE id = ?1 AND expires_at >= ?2
             RETURNING id, organization_id, created_at, expires_at",
            params![id, to_i64(now)],
            read_invitation,
        );
        Ok(ended.optional()?)
    }

    /// End every invitation of the operator with this name. Returns how many of them were open at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_invitations_of_operator(&self, name: &str, now: u64) -> Result<usize, DbError> {
        let expiries = self
            .0
            .prepare(
                "DELETE FROM moderator_invitations
                  WHERE operator_id IN (SELECT id FROM operators WHERE name = ?1)
                  RETURNING expires_at",
            )?
            .query_map([name], |r| r.get(0).map(from_i64))?
            .collect::<Result<Vec<u64>, _>>()?;
        Ok(expiries.iter().filter(|&&expiry| expiry >= now).count())
    }

    /// Store a new moderator.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] for a duplicate email address or signing key, or [`DbError::Sqlite`] on failure.
    pub fn insert_moderator(&self, moderator: &ModeratorRecord) -> Result<(), DbError> {
        super::insert_moderator(&self.0, moderator, false)
    }
}

impl Database {
    /// Whether [`WriteTransaction::use_moderator_invitation`] would accept this secret at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_moderator_invitation(&self, raw_secret: &str, now: u64) -> Result<bool, DbError> {
        Ok(self.conn.lock().expect("db lock").query_row(
            "SELECT EXISTS (
                SELECT 1 FROM moderator_invitations WHERE token_hash = ?1 AND expires_at >= ?2
             )",
            params![sha256_hex(raw_secret.as_bytes()), to_i64(now)],
            |r| r.get(0),
        )?)
    }

    /// The invitations that are open at `now`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn open_moderator_invitations(
        &self,
        now: u64,
    ) -> Result<Vec<ModeratorInvitation>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, organization_id, created_at, expires_at FROM moderator_invitations
              WHERE expires_at >= ?1 ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([to_i64(now)], read_invitation)?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }
}
