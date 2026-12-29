//! Accounts of the people who run the server, and their sessions.

use rusqlite::{OptionalExtension as _, Transaction, params};

use super::{Database, DbError, WriteTransaction, insert_error, sha256_hex, to_i64};

/// Operators have tables of their own and share none with moderators or users, so no query about one kind of
/// account can find another. An operator belongs to the whole server, so nothing here refers to a user, a moderator or
/// an organization.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS operators (
        id             TEXT PRIMARY KEY,
        name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash  TEXT NOT NULL,
        created_at     INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS operator_sessions (
        token_hash   TEXT PRIMARY KEY,
        operator_id  TEXT NOT NULL REFERENCES operators(id),
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL
    );
";

/// Schema version 17: the setup token of the server creates an operator and works once. Organizations have no tokens of
/// their own any more, because an operator invites their first moderator.
pub(super) fn upgrade_setup_tokens(tx: &Transaction<'_>) -> Result<(), DbError> {
    Ok(tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS used_setup_tokens (token_hash TEXT PRIMARY KEY);
         DROP TABLE IF EXISTS organization_setup_tokens;",
    )?)
}

/// Whether nobody runs or uses the server yet. The account of a moderator that was deleted does not count.
const IS_UNCLAIMED: &str = "NOT EXISTS (SELECT 1 FROM operators) AND NOT EXISTS (
    SELECT 1 FROM moderators WHERE id NOT IN (SELECT moderator_id FROM deleted_ally_accounts))";

/// What signing in needs to know about an operator. Not `Debug`, because it holds a password hash.
#[derive(Clone)]
pub struct OperatorAccount {
    /// ID of the account (`opr_...`).
    pub id: String,
    /// Argon2id hash of the password.
    pub password_hash: String,
}

impl WriteTransaction<'_> {
    /// Use up the setup token with this hash. Returns `false`, and changes nothing, if it was used before or if the
    /// server has an operator or a moderator.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn use_setup_token(&self, token_hash: &str) -> Result<bool, DbError> {
        let used = self.0.execute(
            &format!("INSERT OR IGNORE INTO used_setup_tokens (token_hash) SELECT ?1 WHERE {IS_UNCLAIMED}"),
            [token_hash],
        )?;
        Ok(used == 1)
    }

    /// Store a new operator.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the name is in use, in any letter case, or [`DbError::Sqlite`] on failure.
    pub fn insert_operator(
        &self,
        id: &str,
        name: &str,
        password_hash: &str,
        created_at: u64,
    ) -> Result<(), DbError> {
        self.0
            .execute(
                "INSERT INTO operators (id, name, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, name, password_hash, to_i64(created_at)],
            )
            .map_err(|err| {
                insert_error(
                    err,
                    &[("operators.name", "there is an operator with this name")],
                )
            })?;
        Ok(())
    }

    /// Delete the operator with this name and all of their sessions. Returns their ID, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also while there is an invitation of theirs, which
    /// [`Self::end_invitations_of_operator`] ends.
    pub fn delete_operator(&self, name: &str) -> Result<Option<String>, DbError> {
        self.0.execute(
            "DELETE FROM operator_sessions
             WHERE operator_id IN (SELECT id FROM operators WHERE name = ?1)",
            params![name],
        )?;
        let deleted = self.0.query_row(
            "DELETE FROM operators WHERE name = ?1 RETURNING id",
            params![name],
            |r| r.get(0),
        );
        Ok(deleted.optional()?)
    }

    /// Store a session, by the hash of its token.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if the operator was removed in the meantime.
    pub fn insert_operator_session(
        &self,
        raw_token: &str,
        operator_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO operator_sessions (token_hash, operator_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sha256_hex(raw_token.as_bytes()),
                operator_id,
                to_i64(created_at),
                to_i64(expires_at)
            ],
        )?;
        Ok(())
    }

    /// Whether `raw_token` is an open session of an operator. A route that hands something out asks this in the transaction
    /// that stores it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_operator_session_open(&self, raw_token: &str, now: u64) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM operator_sessions WHERE token_hash = ?1 AND expires_at >= ?2)",
            params![sha256_hex(raw_token.as_bytes()), to_i64(now)],
            |r| r.get(0),
        )?)
    }

    /// End every session of an operator. Returns how many there were.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_operator_sessions(&self, operator_id: &str) -> Result<usize, DbError> {
        Ok(self.0.execute(
            "DELETE FROM operator_sessions WHERE operator_id = ?1",
            params![operator_id],
        )?)
    }
}

impl Database {
    /// Whether the server has neither an operator nor a moderator, so that it needs a setup token.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_unclaimed(&self) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        Ok(conn.query_row(&format!("SELECT {IS_UNCLAIMED}"), [], |r| r.get(0))?)
    }

    /// Whether the setup token with this hash was used.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_setup_token_used(&self, token_hash: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM used_setup_tokens WHERE token_hash = ?1)",
            [token_hash],
            |r| r.get(0),
        )?)
    }

    /// The operator with this name, in any letter case.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_operator(&self, name: &str) -> Result<Option<OperatorAccount>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let found = conn.query_row(
            "SELECT id, password_hash FROM operators WHERE name = ?1",
            params![name],
            |r| {
                Ok(OperatorAccount {
                    id: r.get(0)?,
                    password_hash: r.get(1)?,
                })
            },
        );
        Ok(found.optional()?)
    }

    /// The ID of the operator whose session this token is at `now`. Looks at the sessions of operators only.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn authenticate_operator_session(
        &self,
        raw_token: &str,
        now: u64,
    ) -> Result<Option<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let found = conn.query_row(
            "SELECT operator_id FROM operator_sessions WHERE token_hash = ?1 AND expires_at >= ?2",
            params![sha256_hex(raw_token.as_bytes()), to_i64(now)],
            |r| r.get(0),
        );
        Ok(found.optional()?)
    }

    /// Bytes that the database takes, without what waits in its write-ahead log.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn size_bytes(&self) -> Result<u64, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let bytes: i64 = conn.query_row(
            "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
            [],
            |r| r.get(0),
        )?;
        Ok(super::from_i64(bytes))
    }
}
