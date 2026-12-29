//! What a moderator hands out for somebody else to use later: sign-in codes, enrollment tokens, Apple MDM profiles
//! and invitations. It ends unused when the sign-in of the moderator changes.

use rusqlite::params;

use super::{
    DbError, EnrollmentTokenRecord, WriteTransaction, holds_acting_role, sha256_hex, to_i64,
};

impl WriteTransaction<'_> {
    /// Whether `raw_token` is an open session of a moderator. A route that hands something out asks this in the
    /// transaction that stores it, so that nothing is left over if the session ends at the same moment.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_moderator_session_open(&self, raw_token: &str, now: u64) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM moderator_sessions WHERE token_hash = ?1 AND expires_at >= ?2)",
            params![sha256_hex(raw_token.as_bytes()), to_i64(now)],
            |r| r.get(0),
        )?)
    }

    /// See [`Database::create_user_login_code`](super::Database::create_user_login_code).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::IssuerMayNotAct`] unless the moderator has an acting role for the user, or
    /// [`DbError::Sqlite`] on failure.
    pub fn insert_user_login_code(
        &self,
        raw_code: &str,
        user_id: &str,
        moderator_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        if !holds_acting_role(&self.0, moderator_id, user_id)? {
            return Err(DbError::IssuerMayNotAct);
        }
        self.0.execute(
            "INSERT INTO user_login_codes (code_hash, user_id, moderator_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sha256_hex(raw_code.as_bytes()),
                user_id,
                moderator_id,
                to_i64(created_at),
                to_i64(expires_at)
            ],
        )?;
        Ok(())
    }

    /// See [`Database::create_enrollment_token`](super::Database::create_enrollment_token).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn insert_enrollment_token(
        &self,
        raw_token: &str,
        user_id: &str,
        moderator_id: &str,
        expected_tier: &str,
        expires_at: u64,
    ) -> Result<EnrollmentTokenRecord, DbError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        self.0.execute(
            "INSERT INTO enrollment_tokens (token_hash, user_id, moderator_id, expected_tier, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![token_hash, user_id, moderator_id, expected_tier, to_i64(expires_at)],
        )?;
        Ok(EnrollmentTokenRecord {
            token_hash,
            user_id: user_id.to_owned(),
            moderator_id: moderator_id.to_owned(),
            expected_tier: expected_tier.to_owned(),
            expires_at,
            consumed_at: None,
        })
    }

    /// See [`Database::create_mdm_enrollment_secret`](super::Database::create_mdm_enrollment_secret).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn insert_mdm_enrollment_secret(
        &self,
        raw_secret: &str,
        device_id: &str,
        moderator_id: &str,
        now: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE mdm_enrollment_secrets SET revoked_at = ?2
             WHERE device_id = ?1 AND udid IS NULL AND revoked_at IS NULL",
            params![device_id, to_i64(now)],
        )?;
        self.0.execute(
            "INSERT INTO mdm_enrollment_secrets (secret_hash, device_id, moderator_id, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sha256_hex(raw_secret.as_bytes()),
                device_id,
                moderator_id,
                to_i64(now)
            ],
        )?;
        Ok(())
    }

    /// End every sign-in code, enrollment token, Apple MDM profile and invitation from `moderator_id` that nobody has used
    /// and that has not expired. Returns how many that were. What was used, and what somebody opened with it, stays.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_unused_codes(&self, moderator_id: &str, now: u64) -> Result<usize, DbError> {
        let mut ended = 0;
        for sql in [
            "DELETE FROM user_login_codes
              WHERE moderator_id = ?1 AND consumed_at IS NULL AND expires_at >= ?2",
            "DELETE FROM enrollment_tokens
              WHERE moderator_id = ?1 AND consumed_at IS NULL AND expires_at >= ?2",
            "DELETE FROM moderator_invitations WHERE invited_by = ?1 AND expires_at >= ?2",
            // Marked and not deleted, so that a request with one is refused and recorded as one that ended.
            "UPDATE mdm_enrollment_secrets SET revoked_at = ?2
              WHERE moderator_id = ?1 AND udid IS NULL AND revoked_at IS NULL",
        ] {
            ended += self.0.execute(sql, params![moderator_id, to_i64(now)])?;
        }
        Ok(ended)
    }
}
