//! The accounts of moderators as whoever runs the server sees them, and turning the sign-in to one off and on.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use super::{
    AllyAddresses, Database, DbError, PersonAddress, SignInChange, WriteTransaction, ally_deletion,
    sha256_hex, to_i64,
};
use crate::sign_in_switch_alerts::{ALLY_OFF, ALLY_ON, OWN_OFF, OWN_ON, severity};

/// A row means that the sign-in is off. `change_id` is the change that everybody concerned sees in the console.
///
/// Only the upgrade creates the table. If it is lost, nobody can sign in, where an empty one in its place would open
/// accounts that were turned off. The trigger refuses a session from any code that did not ask.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS moderator_sign_in_off (
        moderator_id  TEXT PRIMARY KEY REFERENCES moderators(id),
        change_id     INTEGER NOT NULL REFERENCES moderator_sign_in_changes(id)
    );

    CREATE TRIGGER IF NOT EXISTS sign_in_off_no_session BEFORE INSERT ON moderator_sessions
    WHEN NEW.moderator_id IN (SELECT moderator_id FROM moderator_sign_in_off)
    BEGIN SELECT RAISE(ABORT, 'the sign-in is turned off'); END;
";

/// Schema version 13. The new version also keeps an older server away, which would let somebody sign in to an account
/// that was turned off.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    Ok(tx.execute_batch(SCHEMA)?)
}

/// The IDs of all moderators whose sign-in is off.
pub(super) fn signed_off(conn: &Connection) -> Result<Vec<String>, DbError> {
    conn.prepare("SELECT moderator_id FROM moderator_sign_in_off")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()
        .map_err(DbError::from)
}

/// Store a session, by the hash of its token.
pub(super) fn insert_session(
    conn: &Connection,
    raw_token: &str,
    moderator_id: &str,
    created_at: u64,
    expires_at: u64,
) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO moderator_sessions (token_hash, moderator_id, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            sha256_hex(raw_token.as_bytes()),
            moderator_id,
            to_i64(created_at),
            to_i64(expires_at)
        ],
    )?;
    Ok(())
}

/// The account of a moderator, with nothing about whom they help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorAccount {
    /// ID of the moderator (`mod_...`).
    pub id: String,
    /// The name that the moderator goes by.
    pub display_name: String,
    /// The email address that they sign in with.
    pub email: String,
    /// Whether they can sign in.
    pub is_on: bool,
}

impl WriteTransaction<'_> {
    /// Whether the sign-in of this moderator is turned off.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_sign_in_off(&self, moderator_id: &str) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM moderator_sign_in_off WHERE moderator_id = ?1)",
            [moderator_id],
            |r| r.get(0),
        )?)
    }

    /// See [`Database::create_moderator_session`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if the sign-in is off or the account is closed.
    pub fn insert_moderator_session(
        &self,
        raw_token: &str,
        moderator_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        insert_session(&self.0, raw_token, moderator_id, created_at, expires_at)
    }

    /// Turn the sign-in of a moderator on or off, as the operator `operator_id`. Off also ends every session, cancels
    /// the recovery code and [ends what they handed out](Self::end_unused_codes) and nobody has used. Assignments, keys, alert channels and devices stay as they are.
    ///
    /// The entry in the log, the change that people see in the console and a message to every channel of those concerned
    /// are stored here too, so there is never a change that nobody is told of. Returns who can get an email, or `None` if
    /// it was like that already.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if there is no such account or it is closed, or [`DbError::Sqlite`] on failure.
    pub fn switch_moderator_sign_in(
        &self,
        moderator_id: &str,
        operator_id: &str,
        turn_on: bool,
        now: u64,
    ) -> Result<Option<AllyAddresses>, DbError> {
        // One that is closed gets the answer of one that never was.
        let is_closed = ally_deletion::is_closed(&self.0, moderator_id)?;
        let email: Option<String> = self
            .0
            .query_row(
                "SELECT email FROM moderators WHERE id = ?1",
                [moderator_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(email) = email.filter(|_| !is_closed) else {
            return Err(DbError::NotFound(
                "no moderator account has this ID".to_owned(),
            ));
        };
        if self.is_sign_in_off(moderator_id)? != turn_on {
            return Ok(None);
        }
        let change = if turn_on {
            SignInChange::TurnedOn
        } else {
            SignInChange::TurnedOff
        };
        let change_id = self.record_sign_in_change(moderator_id, change, now)?;
        // The messages are stored below, so the alerts about other changes have nothing to add.
        self.0.execute(
            "UPDATE moderator_sign_in_changes SET announced_at = ?2 WHERE id = ?1",
            params![change_id, to_i64(now)],
        )?;
        let (action, details) = if turn_on {
            self.0.execute(
                "DELETE FROM moderator_sign_in_off WHERE moderator_id = ?1",
                [moderator_id],
            )?;
            ("MODERATOR_SIGN_IN_TURNED_ON", serde_json::json!({}))
        } else {
            self.0.execute(
                "INSERT INTO moderator_sign_in_off (moderator_id, change_id) VALUES (?1, ?2)",
                params![moderator_id, change_id],
            )?;
            self.0.execute(
                "DELETE FROM moderator_recovery_codes WHERE moderator_id = ?1",
                [moderator_id],
            )?;
            let ended = self.end_moderator_sessions(moderator_id, None)?;
            let unused = self.end_unused_codes(moderator_id, now)?;
            (
                "MODERATOR_SIGN_IN_TURNED_OFF",
                serde_json::json!({ "sessions_ended": ended, "unused_codes_ended": unused }),
            )
        };
        self.append_audit_log(
            "operator",
            operator_id,
            action,
            Some(moderator_id),
            &details,
            now,
        )?;
        let (to_others, to_ally) = if turn_on {
            (ALLY_ON, OWN_ON)
        } else {
            (ALLY_OFF, OWN_OFF)
        };
        self.queue_for_those_concerned(
            moderator_id,
            to_others,
            Some(to_ally),
            severity(turn_on),
            now,
        )?;
        let people = self
            .0
            .prepare(
                "SELECT u.email FROM moderator_assignments a JOIN users u ON u.id = a.user_id
                  WHERE a.moderator_id = ?1 AND u.email IS NOT NULL ORDER BY u.id",
            )?
            .query_map([moderator_id], |r| r.get(0).map(PersonAddress))?
            .collect::<Result<_, _>>()?;
        Ok(Some(AllyAddresses {
            ally: Some(PersonAddress(email)),
            people,
        }))
    }
}

impl Database {
    /// Every account of a moderator that is not closed, by name. It does not say to which organization one belongs, whom
    /// the moderator helps, or how many people that are.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn moderator_accounts(&self) -> Result<Vec<ModeratorAccount>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, display_name, email, id NOT IN (SELECT moderator_id FROM moderator_sign_in_off)
               FROM moderators
              WHERE id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)
              ORDER BY display_name COLLATE NOCASE, email",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ModeratorAccount {
                id: r.get(0)?,
                display_name: r.get(1)?,
                email: r.get(2)?,
                is_on: r.get(3)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }
}
