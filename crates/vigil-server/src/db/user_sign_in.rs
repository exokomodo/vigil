//! Redeeming a user's sign-in code, and ending what a former moderator's codes opened.

use rusqlite::{OptionalExtension, Transaction, params};

use super::{DbError, WriteTransaction, holds_acting_role, insert_audit, sha256_hex, to_i64};

/// Add the moderator whose code opened a session. `NULL` means that nobody knows.
///
/// Redeeming a code stamps the code and the session with the same time, so the code that opened a session is
/// always among the user's codes consumed at that moment. If those came from more than one moderator, it stays
/// unknown.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    if !tx.column_exists(None, "user_sessions", "opened_by_moderator_id")? {
        tx.execute_batch(
            "ALTER TABLE user_sessions
                ADD COLUMN opened_by_moderator_id TEXT REFERENCES moderators(id);
             UPDATE user_sessions SET opened_by_moderator_id = (
                 SELECT MIN(c.moderator_id) FROM user_login_codes c
                 WHERE c.user_id = user_sessions.user_id AND c.consumed_at = user_sessions.created_at
                 HAVING COUNT(DISTINCT c.moderator_id) = 1
             );",
        )?;
    }
    Ok(())
}

impl WriteTransaction<'_> {
    /// Use up a sign-in code at `now` and open a session with `raw_token` in its place. Returns the user's ID,
    /// or `None` if the code was not usable.
    ///
    /// A code is usable only while the moderator who created it has an acting role for the user.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn redeem_user_login_code(
        &self,
        raw_code: &str,
        raw_token: &str,
        now: u64,
        session_expires_at: u64,
    ) -> Result<Option<String>, DbError> {
        let code_hash = sha256_hex(raw_code.as_bytes());
        let usable: Option<(String, String)> = self
            .0
            .query_row(
                "SELECT user_id, moderator_id FROM user_login_codes
                 WHERE code_hash = ?1 AND consumed_at IS NULL AND expires_at >= ?2",
                params![code_hash, to_i64(now)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((user_id, moderator_id)) = usable else {
            return Ok(None);
        };
        if !holds_acting_role(&self.0, &moderator_id, &user_id)? {
            return Ok(None);
        }
        self.0.execute(
            "UPDATE user_login_codes SET consumed_at = ?2 WHERE code_hash = ?1",
            params![code_hash, to_i64(now)],
        )?;
        self.0.execute(
            "INSERT INTO user_sessions
                (token_hash, user_id, created_at, expires_at, opened_by_moderator_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                sha256_hex(raw_token.as_bytes()),
                user_id,
                to_i64(now),
                to_i64(session_expires_at),
                moderator_id
            ],
        )?;
        Ok(Some(user_id))
    }
}

/// End the sessions of `user_id` that codes from `moderator_id` opened, and cancel the unused codes. A session
/// of which nobody knows whose code opened it ends too. Writes an audit entry if there was anything to end.
pub(super) fn end_access_from_codes(
    tx: &Transaction<'_>,
    caller_id: &str,
    moderator_id: &str,
    user_id: &str,
    now: u64,
) -> Result<(), DbError> {
    let sessions_ended = tx.execute(
        "DELETE FROM user_sessions
         WHERE user_id = ?1 AND expires_at >= ?3
           AND (opened_by_moderator_id = ?2 OR opened_by_moderator_id IS NULL)",
        params![user_id, moderator_id, to_i64(now)],
    )?;
    let codes_cancelled = tx.execute(
        "DELETE FROM user_login_codes
         WHERE user_id = ?1 AND moderator_id = ?2 AND consumed_at IS NULL AND expires_at >= ?3",
        params![user_id, moderator_id, to_i64(now)],
    )?;
    if sessions_ended + codes_cancelled > 0 {
        insert_audit(
            tx,
            "moderator",
            caller_id,
            "USER_ACCESS_FROM_CODES_ENDED",
            Some(user_id),
            &serde_json::json!({
                "moderator_id": moderator_id,
                "sessions_ended": sessions_ended,
                "codes_cancelled": codes_cancelled,
            }),
            now,
        )?;
    }
    Ok(())
}
