//! Invitations to an account as a moderator, by the hash of the secret in the link.

use rusqlite::{OptionalExtension as _, Transaction, params};

use super::{
    Database, DbError, ModeratorRecord, WriteTransaction, from_i64, sha256_hex, to_i64,
    upsert_assignment,
};

/// Only an open invitation has a row, or one that expired a while ago. One that was used or taken back is deleted, so
/// nothing can tell it from one that never was. An operator cannot be removed while an invitation of theirs has a row.
///
/// The invitation of an ally has no `operator_id`. It has the columns of [`upgrade_for_allies`] in its place.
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

/// Schema version 15: an ally invites somebody to help one person. The columns are all NULL for the invitation of an operator.
/// A server that does not know them would take it for an invitation to nobody, so they need a version of their own.
pub(super) fn upgrade_for_allies(tx: &Transaction<'_>) -> Result<(), DbError> {
    let has_columns: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('moderator_invitations') WHERE name = 'user_id')",
        [],
        |r| r.get(0),
    )?;
    if has_columns {
        return Ok(());
    }
    Ok(tx.execute_batch(
        "ALTER TABLE moderator_invitations ADD COLUMN user_id TEXT REFERENCES users(id);
         ALTER TABLE moderator_invitations ADD COLUMN invited_by TEXT REFERENCES moderators(id);
         ALTER TABLE moderator_invitations ADD COLUMN invited_name TEXT;
         ALTER TABLE moderator_invitations ADD COLUMN role TEXT CHECK (
             (user_id IS NULL) = (role IS NULL)
             AND (user_id IS NULL) = (invited_by IS NULL)
             AND (user_id IS NULL) = (invited_name IS NULL)
             AND (user_id IS NULL OR operator_id IS NULL)
         );",
    )?)
}

/// Schema version 16: a person invites somebody themselves. `invited_by` is then NULL, and `user_session` is the session in
/// which they did it, so that the invitation goes when that session ends, whatever ended it.
///
/// The table is copied, because `SQLite` cannot drop the condition of version 15 that every invitation to help a person has an
/// ally who made it.
pub(super) fn upgrade_for_people(tx: &Transaction<'_>) -> Result<(), DbError> {
    super::ally_approvals::upgrade(tx)?;
    if tx.column_exists(None, "moderator_invitations", "user_session")? {
        return Ok(());
    }
    Ok(tx.execute_batch(
        "CREATE TABLE moderator_invitations_upgraded (
             id               TEXT PRIMARY KEY,
             token_hash       TEXT NOT NULL UNIQUE,
             organization_id  TEXT NOT NULL REFERENCES organizations(id),
             operator_id      TEXT REFERENCES operators(id),
             created_at       INTEGER NOT NULL,
             expires_at       INTEGER NOT NULL,
             user_id          TEXT REFERENCES users(id),
             invited_by       TEXT REFERENCES moderators(id),
             invited_name     TEXT,
             role             TEXT,
             user_session     TEXT REFERENCES user_sessions(token_hash) ON DELETE CASCADE,
             CHECK ((user_id IS NULL) = (role IS NULL) AND (user_id IS NULL) = (invited_name IS NULL)),
             CHECK (user_id IS NULL OR operator_id IS NULL),
             CHECK ((user_id IS NULL) = (invited_by IS NULL AND user_session IS NULL)),
             CHECK (user_session IS NULL OR (invited_by IS NULL AND role = 'viewer'))
         );
         INSERT INTO moderator_invitations_upgraded
             (id, token_hash, organization_id, operator_id, created_at, expires_at, user_id, invited_by, invited_name, role)
             SELECT id, token_hash, organization_id, operator_id, created_at, expires_at, user_id, invited_by, invited_name, role
               FROM moderator_invitations ORDER BY rowid;
         DROP TABLE moderator_invitations;
         ALTER TABLE moderator_invitations_upgraded RENAME TO moderator_invitations;
         CREATE INDEX idx_moderator_invitations_session ON moderator_invitations (user_session);",
    )?)
}

/// Whether an invitation works at the time `?2`.
///
/// To help a person, it needs a primary ally of theirs who can sign in, and nobody may have asked for the deletion of their
/// record. If an ally made it, that ally has to be the one. If the person did, any will do, because somebody has to be there
/// who can approve the new one, and the session in which they made it has to be open.
const WORKS: &str = "expires_at >= ?2 AND (user_id IS NULL OR (
    EXISTS (SELECT 1 FROM moderator_assignments a
             WHERE a.user_id = moderator_invitations.user_id AND a.role = 'primary'
               AND (moderator_invitations.invited_by IS NULL OR a.moderator_id = moderator_invitations.invited_by)
               AND a.moderator_id NOT IN (SELECT moderator_id FROM moderator_sign_in_off))
    AND (invited_by IS NOT NULL OR EXISTS (
        SELECT 1 FROM user_sessions s
         WHERE s.token_hash = moderator_invitations.user_session AND s.expires_at >= ?2))
    AND NOT EXISTS (SELECT 1 FROM record_deletions d
                     WHERE d.user_id = moderator_invitations.user_id AND d.state = 'waiting')))";

/// The invitation of an operator, which leads to nobody yet. It is open, and has no secret, which nobody can read again.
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

/// Most invitations of a person that are open, and allies of theirs who wait for approval, together. So nobody can fill the
/// list that a primary ally has to look at.
pub const MAX_UNAPPROVED: u32 = 3;

/// Who invites somebody to help a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inviter {
    /// A primary ally, by ID.
    Ally(String),
    /// The person themselves.
    Person,
}

impl From<Option<String>> for Inviter {
    fn from(ally: Option<String>) -> Self {
        ally.map_or(Self::Person, Self::Ally)
    }
}

/// The open invitation to help one person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllyInvitation {
    /// Unique ID (`inv_...`), which opens nothing.
    pub id: String,
    /// The person whom the invited one is to help.
    pub user_id: String,
    /// Who made it.
    pub invited_by: Inviter,
    /// Who is invited, as whoever made it wrote it.
    pub invited_name: String,
    /// What the invited one becomes for the person.
    pub role: String,
    /// When it was made (Unix seconds).
    pub created_at: u64,
    /// The last second in which it works.
    pub expires_at: u64,
}

/// What an invitation gives to whoever uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationTerms {
    /// ID of the invitation.
    pub id: String,
    /// The organization that the new moderator joins.
    pub organization_id: String,
    /// The role that comes with it, unless an operator made it.
    pub role: Option<InvitedRole>,
}

/// A role for one person, which comes with an invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitedRole {
    /// The person to help.
    pub user_id: String,
    /// Who invites.
    pub invited_by: Inviter,
    /// The name of the role.
    pub role: String,
}

const TERMS: &str = "id, organization_id, user_id, invited_by, role";

fn read_terms(row: &rusqlite::Row<'_>) -> rusqlite::Result<InvitationTerms> {
    let role = match row.get(2)? {
        None => None,
        Some(user_id) => Some(InvitedRole {
            user_id,
            invited_by: Inviter::from(row.get::<_, Option<String>>(3)?),
            role: row.get(4)?,
        }),
    };
    Ok(InvitationTerms {
        id: row.get(0)?,
        organization_id: row.get(1)?,
        role,
    })
}

const OF_ALLY: &str = "id, user_id, invited_by, invited_name, role, created_at, expires_at";

fn read_ally_invitation(row: &rusqlite::Row<'_>) -> rusqlite::Result<AllyInvitation> {
    Ok(AllyInvitation {
        id: row.get(0)?,
        user_id: row.get(1)?,
        invited_by: Inviter::from(row.get::<_, Option<String>>(2)?),
        invited_name: row.get(3)?,
        role: row.get(4)?,
        created_at: from_i64(row.get(5)?),
        expires_at: from_i64(row.get(6)?),
    })
}

/// End the open invitations of `moderator_id` for `user_id`, for whom they are no primary ally any more because of `caller_id`.
pub(super) fn end_invitations_for(
    tx: &Transaction<'_>,
    caller_id: &str,
    moderator_id: &str,
    user_id: &str,
    now: u64,
) -> Result<(), DbError> {
    let ended = tx
        .prepare(
            "DELETE FROM moderator_invitations
              WHERE invited_by = ?1 AND user_id = ?2 AND expires_at >= ?3 RETURNING id",
        )?
        .query_map(params![moderator_id, user_id, to_i64(now)], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    for id in ended {
        super::insert_audit(
            tx,
            "moderator",
            caller_id,
            "MODERATOR_INVITATION_TAKEN_BACK",
            Some(user_id),
            &serde_json::json!({ "invitation_id": id }),
            now,
        )?;
    }
    Ok(())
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

    /// Store the invitation of an ally by the hash of its secret.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::IssuerMayNotAct`] unless `invited_by` is a primary ally of the person, or [`DbError::Sqlite`] on
    /// failure.
    pub fn insert_ally_invitation(
        &self,
        invitation: &AllyInvitation,
        raw_secret: &str,
    ) -> Result<(), DbError> {
        match &invitation.invited_by {
            Inviter::Ally(ally) if self.is_primary(ally, &invitation.user_id)? => {
                self.insert_invitation_to_help(invitation, raw_secret, Some(ally), None)
            }
            _ => Err(DbError::IssuerMayNotAct),
        }
    }

    /// Store the invitation of a person, made in their session `raw_session`, by the hash of its secret.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the person has no primary ally who can sign in, or [`MAX_UNAPPROVED`] invitations
    /// and allies who wait for approval, or [`DbError::Sqlite`] on failure.
    pub fn insert_invitation_of_person(
        &self,
        invitation: &AllyInvitation,
        raw_secret: &str,
        raw_session: &str,
    ) -> Result<(), DbError> {
        let (can_approve, waiting): (bool, u32) = self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM moderator_assignments
                             WHERE user_id = ?1 AND role = 'primary'
                               AND moderator_id NOT IN (SELECT moderator_id FROM moderator_sign_in_off)),
                    (SELECT COUNT(*) FROM unapproved_allies WHERE user_id = ?1)
                    + (SELECT COUNT(*) FROM moderator_invitations
                        WHERE user_id = ?1 AND invited_by IS NULL AND expires_at >= ?2)",
            params![invitation.user_id, to_i64(invitation.created_at)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !can_approve {
            return Err(DbError::Conflict(
                "you have no primary ally who can sign in, so nobody could approve a new one"
                    .to_owned(),
            ));
        }
        if waiting >= MAX_UNAPPROVED {
            return Err(DbError::Conflict(format!(
                "at most {MAX_UNAPPROVED} open invitations and allies who wait for approval are allowed"
            )));
        }
        let session = sha256_hex(raw_session.as_bytes());
        self.insert_invitation_to_help(invitation, raw_secret, None, Some(&session))
    }

    fn insert_invitation_to_help(
        &self,
        invitation: &AllyInvitation,
        raw_secret: &str,
        ally: Option<&str>,
        user_session: Option<&str>,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO moderator_invitations
                 (id, token_hash, organization_id, user_id, invited_by, invited_name, role, created_at, expires_at, user_session)
             SELECT ?1, ?2, organization_id, id, ?4, ?5, ?6, ?7, ?8, ?9 FROM users WHERE id = ?3",
            params![
                invitation.id,
                sha256_hex(raw_secret.as_bytes()),
                invitation.user_id,
                ally,
                invitation.invited_name,
                invitation.role,
                to_i64(invitation.created_at),
                to_i64(invitation.expires_at),
                user_session
            ],
        )?;
        Ok(())
    }

    /// Whether `raw_token` is an open session of `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_user_session_open(
        &self,
        raw_token: &str,
        user_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM user_sessions
                             WHERE token_hash = ?1 AND user_id = ?2 AND expires_at >= ?3)",
            params![sha256_hex(raw_token.as_bytes()), user_id, to_i64(now)],
            |r| r.get(0),
        )?)
    }

    /// Whether `moderator_id` is a primary ally of `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_primary(&self, moderator_id: &str, user_id: &str) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM moderator_assignments
                             WHERE moderator_id = ?1 AND user_id = ?2 AND role = 'primary')",
            [moderator_id, user_id],
            |r| r.get(0),
        )?)
    }

    /// Give the role of an invitation that [`use_moderator_invitation`](Self::use_moderator_invitation) returned in the same
    /// transaction. That has checked that whoever made it is a primary ally, who may give every role, or the person. Whoever
    /// comes from the person only watches until a primary ally approves them.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn give_invited_role(
        &self,
        moderator_id: &str,
        invited: &InvitedRole,
        now: u64,
    ) -> Result<(), DbError> {
        upsert_assignment(&self.0, moderator_id, &invited.user_id, &invited.role, now)?;
        if invited.invited_by == Inviter::Person {
            self.add_unapproved_ally(moderator_id, &invited.user_id, now)?;
        }
        Ok(())
    }

    /// Take back an invitation for `user_id` that works at `now`. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn take_back_ally_invitation(
        &self,
        id: &str,
        user_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let ended = self.0.execute(
            &format!(
                "DELETE FROM moderator_invitations WHERE id = ?1 AND {WORKS} AND user_id = ?3"
            ),
            params![id, to_i64(now), user_id],
        )?;
        Ok(ended == 1)
    }

    /// Take back an invitation that `user_id` made themselves and that works at `now`. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn take_back_own_invitation(
        &self,
        id: &str,
        user_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let ended = self.0.execute(
            &format!(
                "DELETE FROM moderator_invitations
                  WHERE id = ?1 AND {WORKS} AND user_id = ?3 AND invited_by IS NULL"
            ),
            params![id, to_i64(now), user_id],
        )?;
        Ok(ended == 1)
    }

    /// Use an invitation up. Returns what it gives, or `None` if this is not the secret of one that works at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn use_moderator_invitation(
        &self,
        raw_secret: &str,
        now: u64,
    ) -> Result<Option<InvitationTerms>, DbError> {
        let used = self.0.query_row(
            &format!(
                "DELETE FROM moderator_invitations WHERE token_hash = ?1 AND {WORKS} RETURNING {TERMS}"
            ),
            params![sha256_hex(raw_secret.as_bytes()), to_i64(now)],
            read_terms,
        );
        Ok(used.optional()?)
    }

    /// Take back the invitation of an operator that is open at `now`. Returns it, or `None` if there is no such one.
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
            "DELETE FROM moderator_invitations WHERE id = ?1 AND expires_at >= ?2 AND user_id IS NULL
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
    /// What [`WriteTransaction::use_moderator_invitation`] would return for this secret at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn find_moderator_invitation(
        &self,
        raw_secret: &str,
        now: u64,
    ) -> Result<Option<InvitationTerms>, DbError> {
        let found = self.conn.lock().expect("db lock").query_row(
            &format!("SELECT {TERMS} FROM moderator_invitations WHERE token_hash = ?1 AND {WORKS}"),
            params![sha256_hex(raw_secret.as_bytes()), to_i64(now)],
            read_terms,
        );
        Ok(found.optional()?)
    }

    /// The invitations to help `user_id` that work at `now`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn open_ally_invitations(
        &self,
        user_id: &str,
        now: u64,
    ) -> Result<Vec<AllyInvitation>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT {OF_ALLY} FROM moderator_invitations
              WHERE user_id = ?1 AND {WORKS} ORDER BY created_at DESC, rowid DESC"
        ))?;
        let rows = stmt.query_map(params![user_id, to_i64(now)], read_ally_invitation)?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// The invitations of operators that are open at `now`, newest first. Those of allies and people are not for an operator to see.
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
              WHERE expires_at >= ?1 AND user_id IS NULL ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([to_i64(now)], read_invitation)?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }
}
