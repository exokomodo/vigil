//! Changes of a moderator's password, and the recovery codes that whoever runs the server can create.

use rusqlite::{OptionalExtension as _, params};
use serde::Serialize;

use crate::moderator_password::{RECOVERY_CODE_WAIT_SECS, SIGN_IN_IS_OFF};

use super::{Database, DbError, ModeratorRecord, WriteTransaction, from_i64, sha256_hex, to_i64};

/// Changes that a list for a user or a moderator shows.
const CHANGES_SHOWN: i64 = 10;

/// Selects the moderator `?1` and every moderator who shares a user with them.
const COLLEAGUES: &str = "
    SELECT ?1 UNION
    SELECT theirs.moderator_id
      FROM moderator_assignments mine
      JOIN moderator_assignments theirs ON theirs.user_id = mine.user_id
     WHERE mine.moderator_id = ?1";

/// `proof_hash` is the hash of the signed challenge behind a recovery, so that none counts twice.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS moderator_sign_in_changes (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        change_kind   TEXT NOT NULL,
        changed_at    INTEGER NOT NULL,
        proof_hash    TEXT UNIQUE,
        announced_at  INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_moderator_sign_in_changes
        ON moderator_sign_in_changes (moderator_id, id);

    CREATE TABLE IF NOT EXISTS moderator_recovery_codes (
        moderator_id  TEXT PRIMARY KEY REFERENCES moderators(id),
        code_hash     TEXT NOT NULL,
        change_id     INTEGER NOT NULL REFERENCES moderator_sign_in_changes(id),
        expires_at    INTEGER NOT NULL
    );
";

/// Something that happened to the way a moderator signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInChange {
    /// The moderator changed the password while signed in.
    PasswordChanged,
    /// The moderator set a new password after signing a challenge.
    RecoveredWithKey,
    /// Whoever runs the server created a code that lets its holder set a new password.
    RecoveryCodeCreated,
    /// Somebody set a new password with such a code.
    RecoveredWithCode,
    /// Whoever runs the server turned the sign-in off.
    TurnedOff,
    /// Whoever runs the server turned it on again.
    TurnedOn,
}

impl SignInChange {
    /// Whether it [ended what the moderator handed out](WriteTransaction::end_unused_codes) and nobody had used.
    #[must_use]
    pub const fn ends_unused_codes(self) -> bool {
        match self {
            Self::PasswordChanged
            | Self::RecoveredWithKey
            | Self::RecoveredWithCode
            | Self::TurnedOff => true,
            Self::RecoveryCodeCreated | Self::TurnedOn => false,
        }
    }

    /// The name that the database, the audit log and the API use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordChanged => "password_changed",
            Self::RecoveredWithKey => "recovered_with_key",
            Self::RecoveryCodeCreated => "recovery_code_created",
            Self::RecoveredWithCode => "recovered_with_code",
            Self::TurnedOff => "turned_off",
            Self::TurnedOn => "turned_on",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::PasswordChanged,
            Self::RecoveredWithKey,
            Self::RecoveryCodeCreated,
            Self::RecoveredWithCode,
            Self::TurnedOff,
            Self::TurnedOn,
        ]
        .into_iter()
        .find(|change| change.as_str() == text)
    }
}

/// A [`SignInChange`] as users and other moderators see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeratorSignInChange {
    /// The moderator's display name.
    pub display_name: String,
    /// What happened, as [`SignInChange::as_str`] names it.
    pub change_kind: String,
    /// When.
    pub changed_at: u64,
}

/// A change that nobody was alerted about yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnannouncedChange {
    /// ID of the record.
    pub id: i64,
    /// The moderator whose sign-in changed.
    pub moderator_id: String,
    /// What happened.
    pub change: SignInChange,
    /// When.
    pub changed_at: u64,
}

/// How much ended with a new password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndedAccess {
    /// Sessions of the moderator.
    pub sessions: usize,
    /// Codes, tokens and profiles that they handed out and nobody had used.
    pub unused_codes: usize,
}

/// What a recovery code is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCodeState {
    /// Not a code for this moderator, or expired, used or replaced.
    Invalid,
    /// The right code, but the alerts about it went out less than [`RECOVERY_CODE_WAIT_SECS`] ago, or not at all.
    TooEarly,
    /// The code may be used.
    Usable,
}

impl WriteTransaction<'_> {
    /// Replace the password of `moderator`, end their sessions except the one with `keep_token`, cancel their
    /// recovery code, and [end what they handed out](Self::end_unused_codes) and nobody has used.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the password is no longer the one in `moderator` or the sign-in is
    /// turned off, or [`DbError::Sqlite`] on failure.
    pub fn replace_moderator_password(
        &self,
        moderator: &ModeratorRecord,
        new_hash: &str,
        keep_token: Option<&str>,
        now: u64,
    ) -> Result<EndedAccess, DbError> {
        if self.is_sign_in_off(&moderator.id)? {
            return Err(DbError::Conflict(SIGN_IN_IS_OFF.to_owned()));
        }
        let replaced = self.0.execute(
            "UPDATE moderators SET password_hash = ?3 WHERE id = ?1 AND password_hash = ?2",
            params![moderator.id, moderator.password_hash, new_hash],
        )?;
        if replaced == 0 {
            return Err(DbError::Conflict(
                "the password was changed in the meantime".to_owned(),
            ));
        }
        self.0.execute(
            "DELETE FROM moderator_recovery_codes WHERE moderator_id = ?1",
            params![moderator.id],
        )?;
        let sessions = self.0.execute(
            "DELETE FROM moderator_sessions
             WHERE moderator_id = ?1 AND (?2 IS NULL OR token_hash <> ?2)",
            params![moderator.id, keep_token.map(|t| sha256_hex(t.as_bytes()))],
        )?;
        Ok(EndedAccess {
            sessions,
            unused_codes: self.end_unused_codes(&moderator.id, now)?,
        })
    }

    /// Record `change`, for the user and the other moderators to see and to be alerted about. Returns the
    /// ID of the record.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_sign_in_change(
        &self,
        moderator_id: &str,
        change: SignInChange,
        now: u64,
    ) -> Result<i64, DbError> {
        self.0.execute(
            "INSERT INTO moderator_sign_in_changes (moderator_id, change_kind, changed_at)
             VALUES (?1, ?2, ?3)",
            params![moderator_id, change.as_str(), to_i64(now)],
        )?;
        Ok(self.0.last_insert_rowid())
    }

    /// Mark the challenge with `challenge_id` as the proof behind the change `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the challenge was used before, or if the password was changed
    /// after the challenge was issued, and [`DbError::Sqlite`] on failure.
    pub fn use_recovery_challenge(
        &self,
        moderator_id: &str,
        change_id: i64,
        challenge_id: &str,
        issued_at: u64,
    ) -> Result<(), DbError> {
        let proof_hash = sha256_hex(challenge_id.as_bytes());
        let stale: bool = self.0.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM moderator_sign_in_changes
                 WHERE proof_hash = ?1
                    OR (moderator_id = ?2 AND id <> ?3 AND changed_at > ?4 AND change_kind <> ?5)
             )",
            params![
                proof_hash,
                moderator_id,
                change_id,
                to_i64(issued_at),
                SignInChange::RecoveryCodeCreated.as_str()
            ],
            |r| r.get(0),
        )?;
        if stale {
            return Err(DbError::Conflict(
                "this challenge was already used, or the password was changed after it was made"
                    .to_owned(),
            ));
        }
        self.0.execute(
            "UPDATE moderator_sign_in_changes SET proof_hash = ?2 WHERE id = ?1",
            params![change_id, proof_hash],
        )?;
        Ok(())
    }

    /// What `raw_code` is worth for the moderator at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn recovery_code_state(
        &self,
        moderator_id: &str,
        raw_code: &str,
        now: u64,
    ) -> Result<RecoveryCodeState, DbError> {
        let announced_at: Option<Option<i64>> = self
            .0
            .query_row(
                "SELECT s.announced_at
                   FROM moderator_recovery_codes c
                   JOIN moderator_sign_in_changes s ON s.id = c.change_id
                  WHERE c.moderator_id = ?1 AND c.code_hash = ?2 AND c.expires_at > ?3",
                params![moderator_id, sha256_hex(raw_code.as_bytes()), to_i64(now)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match announced_at {
            None => RecoveryCodeState::Invalid,
            Some(Some(at)) if now >= from_i64(at).saturating_add(RECOVERY_CODE_WAIT_SECS) => {
                RecoveryCodeState::Usable
            }
            Some(_) => RecoveryCodeState::TooEarly,
        })
    }
}

impl Database {
    /// Store a recovery code for the moderator with `email`, in place of an earlier one. It works only
    /// [`RECOVERY_CODE_WAIT_SECS`] after a running server has alerted people about it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if there is no such moderator, [`DbError::Conflict`] if their sign-in is
    /// turned off, or [`DbError::Sqlite`] on failure.
    pub fn create_recovery_code(
        &self,
        email: &str,
        raw_code: &str,
        now: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        let moderator = self
            .get_moderator_by_email(email)?
            .ok_or_else(|| DbError::NotFound("no moderator has this email address".to_owned()))?;
        self.in_transaction(|tx| {
            if tx.is_sign_in_off(&moderator.id)? {
                return Err(DbError::Conflict(
                    "the sign-in of this moderator is turned off. Turn it on first".to_owned(),
                ));
            }
            let change = SignInChange::RecoveryCodeCreated;
            let change_id = tx.record_sign_in_change(&moderator.id, change, now)?;
            tx.0.execute(
                "INSERT INTO moderator_recovery_codes (moderator_id, code_hash, change_id, expires_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (moderator_id) DO UPDATE SET
                     code_hash = excluded.code_hash,
                     change_id = excluded.change_id,
                     expires_at = excluded.expires_at",
                params![
                    moderator.id,
                    sha256_hex(raw_code.as_bytes()),
                    change_id,
                    to_i64(expires_at)
                ],
            )?;
            tx.append_audit_log(
                "operator",
                "vigil-server",
                "MODERATOR_RECOVERY_CODE_CREATED",
                Some(&moderator.id),
                &serde_json::json!({ "expires_at": expires_at }),
                now,
            )
        })
    }

    /// Every change that nobody was alerted about yet, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if one is of an unknown kind, or [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_unannounced_sign_in_changes(&self) -> Result<Vec<UnannouncedChange>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, moderator_id, change_kind, changed_at FROM moderator_sign_in_changes
              WHERE announced_at IS NULL ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get(3)?))
        })?;
        rows.map(|row| {
            let (id, moderator_id, kind, changed_at) = row?;
            let change = SignInChange::parse(&kind).ok_or_else(|| {
                DbError::Conflict("the database holds an unknown sign-in change".to_owned())
            })?;
            Ok(UnannouncedChange {
                id,
                moderator_id,
                change,
                changed_at: from_i64(changed_at),
            })
        })
        .collect()
    }

    /// Record that the alerts about the change with `id` went out at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn mark_sign_in_change_announced(&self, id: i64, now: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE moderator_sign_in_changes SET announced_at = ?2
              WHERE id = ?1 AND announced_at IS NULL",
            params![id, to_i64(now)],
        )?;
        Ok(())
    }

    /// `moderator_id` and every moderator who shares a user with them.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_colleagues(&self, moderator_id: &str) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(COLLEAGUES)?;
        let rows = stmt.query_map(params![moderator_id], |r| r.get(0))?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// The latest sign-in changes of the moderators assigned to `user_id`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn list_sign_in_changes_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<ModeratorSignInChange>, DbError> {
        self.list_sign_in_changes(
            "SELECT moderator_id FROM moderator_assignments WHERE user_id = ?1",
            user_id,
        )
    }

    /// The latest sign-in changes of `moderator_id` and of every moderator who shares a user with them,
    /// newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn list_sign_in_changes_for_moderator(
        &self,
        moderator_id: &str,
    ) -> Result<Vec<ModeratorSignInChange>, DbError> {
        self.list_sign_in_changes(COLLEAGUES, moderator_id)
    }

    /// The latest changes of the moderators that the query `whose` selects with `id` as `?1`. One that turned off a
    /// sign-in that is still off comes first, so that later ones cannot push it out.
    fn list_sign_in_changes(
        &self,
        whose: &'static str,
        id: &str,
    ) -> Result<Vec<ModeratorSignInChange>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT m.display_name, c.change_kind, c.changed_at
               FROM moderator_sign_in_changes c JOIN moderators m ON m.id = c.moderator_id
              WHERE c.moderator_id IN ({whose})
              ORDER BY c.id IN (SELECT change_id FROM moderator_sign_in_off) DESC, c.id DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![id, CHANGES_SHOWN], |r| {
            Ok(ModeratorSignInChange {
                display_name: r.get(0)?,
                change_kind: r.get(1)?,
                changed_at: from_i64(r.get(2)?),
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }
}
