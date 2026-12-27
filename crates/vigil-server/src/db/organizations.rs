//! Organizations: who a moderator, a user and everything of theirs belongs to, and what keeps two apart.
//!
//! A moderator reaches a user only through an assignment. Triggers refuse an assignment between two
//! organizations, and refuse to move anybody to another one, so a query that goes through
//! `moderator_assignments` cannot leave the moderator's organization. A lookup by an ID that a client sent has to
//! name the organization itself.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use serde::Serialize;

use super::{
    Database, DbError, DeviceRecord, ModeratorRecord, WriteTransaction, hash_password,
    insert_error, sha256_hex, to_i64,
};

/// The organization of a server that has only one. Everything from before organizations existed is in it.
pub const DEFAULT_ORGANIZATION: &str = "org_default";

/// The name of the default organization until somebody gives it one.
const UNNAMED: &str = "Default";

/// Tokens that register the first moderator of an organization, by hash. A used one is deleted.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS organization_setup_tokens (
        token_hash       TEXT PRIMARY KEY,
        organization_id  TEXT NOT NULL REFERENCES organizations(id),
        expires_at       INTEGER NOT NULL
    );
";

/// An organization, as its own moderators see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizationRecord {
    /// Unique ID (`org_...`).
    pub id: String,
    /// `None` for the default organization while nobody has named it, so that a server with only that one has
    /// nothing to show.
    pub display_name: Option<String>,
}

/// Tables whose rows belong to an organization, apart from `audit_log`.
const OWNED: [&str; 5] = [
    "moderators",
    "users",
    "devices",
    "policies",
    "alert_channels",
];

/// Tables whose rows take their organization from the row of another table: the table, the other one, and
/// the column that names it.
const INHERITED: [(&str, &str, &str); 3] = [
    ("devices", "users", "user_id"),
    ("policies", "users", "user_id"),
    ("alert_channels", "moderators", "moderator_id"),
];

/// Add organizations, with everything there is in the default one.
///
/// `users` is copied, because an email address has to be unique within an organization instead of on the
/// whole server, and `SQLite` cannot drop a constraint. This needs `foreign_keys` to be off, as
/// `Database::init_connection` has it during upgrades. The copy keeps every ID, so all references stay valid.
///
/// The default of the new columns is for the rows that exist. A row that belongs elsewhere and does not say
/// so is refused by a trigger.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    if tx.column_exists(None, "users", "organization_id")? {
        return Ok(());
    }
    tx.execute_batch(
        "CREATE TABLE organizations (
            id            TEXT PRIMARY KEY,
            display_name  TEXT NOT NULL
         );
         INSERT INTO organizations (id, display_name) VALUES ('org_default', 'Default');

         CREATE TABLE users_upgraded (
            id              TEXT PRIMARY KEY,
            display_name    TEXT NOT NULL,
            email           TEXT,
            status          TEXT NOT NULL DEFAULT 'active',
            created_at      INTEGER NOT NULL,
            organization_id TEXT NOT NULL REFERENCES organizations(id),
            UNIQUE (organization_id, email)
         );
         INSERT INTO users_upgraded (id, display_name, email, status, created_at, organization_id)
            SELECT id, display_name, email, status, created_at, 'org_default' FROM users ORDER BY rowid;
         DROP TABLE users;
         ALTER TABLE users_upgraded RENAME TO users;

         ALTER TABLE moderators ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org_default'
            REFERENCES organizations(id);
         ALTER TABLE devices ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org_default'
            REFERENCES organizations(id);
         ALTER TABLE policies ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org_default'
            REFERENCES organizations(id);
         ALTER TABLE alert_channels ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org_default'
            REFERENCES organizations(id);
         -- NULL is an entry about the server itself.
         ALTER TABLE audit_log ADD COLUMN organization_id TEXT DEFAULT 'org_default'
            REFERENCES organizations(id);

         CREATE TRIGGER moderator_assignments_within_organization
         BEFORE INSERT ON moderator_assignments
         WHEN (SELECT organization_id FROM moderators WHERE id = NEW.moderator_id)
              <> (SELECT organization_id FROM users WHERE id = NEW.user_id)
         BEGIN SELECT RAISE(ABORT, 'moderator and user belong to different organizations'); END;

         CREATE TRIGGER moderator_assignments_never_moved
         BEFORE UPDATE OF moderator_id, user_id ON moderator_assignments
         BEGIN SELECT RAISE(ABORT, 'an assignment cannot be given to somebody else'); END;",
    )?;
    // The names are constants of this file, so formatting them into the statements is safe.
    for table in OWNED {
        tx.execute_batch(&format!(
            "CREATE TRIGGER {table}_keep_organization
             BEFORE UPDATE OF organization_id ON {table}
             WHEN NEW.organization_id <> OLD.organization_id
             BEGIN SELECT RAISE(ABORT, '{table} cannot move to another organization'); END;"
        ))?;
    }
    for (table, owner, column) in INHERITED {
        tx.execute_batch(&format!(
            "CREATE TRIGGER {table}_in_organization_of_owner
             BEFORE INSERT ON {table}
             WHEN NEW.organization_id
                  <> (SELECT organization_id FROM {owner} WHERE id = NEW.{column})
             BEGIN SELECT RAISE(ABORT, '{table} belongs to the organization of {column}'); END;"
        ))?;
    }
    Ok(())
}

/// The organization that an audit entry is about: that of whoever acted, or else of the target. `None` if
/// the entry is about the server itself.
///
/// The server chose the ID of everybody and everything that is looked up here, so an ID that a client
/// chose cannot lead to another organization.
pub(super) fn of_audit_entry(
    conn: &Connection,
    actor_type: &str,
    actor_id: &str,
    target_id: Option<&str>,
) -> Result<Option<String>, DbError> {
    Ok(conn.query_row(
        "SELECT COALESCE(
            CASE ?1
                WHEN 'moderator' THEN (SELECT organization_id FROM moderators WHERE id = ?2)
                WHEN 'user' THEN (SELECT organization_id FROM users WHERE id = ?2)
                WHEN 'device' THEN (SELECT organization_id FROM devices WHERE id = ?2)
            END,
            (SELECT organization_id FROM users WHERE id = ?3),
            (SELECT organization_id FROM devices WHERE id = ?3),
            (SELECT organization_id FROM moderators WHERE id = ?3),
            (SELECT organization_id FROM alert_channels WHERE id = ?3),
            (SELECT id FROM organizations WHERE id = ?3)
         )",
        params![actor_type, actor_id, target_id],
        |r| r.get(0),
    )?)
}

/// Every organization, oldest first.
pub(super) fn list(conn: &Connection) -> Result<Vec<String>, DbError> {
    let mut stmt = conn.prepare("SELECT id FROM organizations ORDER BY rowid")?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect::<Result<_, _>>().map_err(DbError::from)
}

impl WriteTransaction<'_> {
    /// Add an organization. It has no moderators until somebody registers with a setup token.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the ID is in use, or [`DbError::Sqlite`] on failure.
    pub fn insert_organization(&self, id: &str, display_name: &str) -> Result<(), DbError> {
        self.0
            .execute(
                "INSERT INTO organizations (id, display_name) VALUES (?1, ?2)",
                params![id, display_name],
            )
            .map_err(|err| {
                insert_error(
                    err,
                    &[(
                        "organizations.id",
                        "an organization with this ID already exists",
                    )],
                )
            })?;
        Ok(())
    }

    /// Store a token for the first moderator of an organization, by its hash. Expired ones are deleted.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn insert_organization_setup_token(
        &self,
        raw_token: &str,
        organization_id: &str,
        now: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "DELETE FROM organization_setup_tokens WHERE expires_at < ?1",
            [to_i64(now)],
        )?;
        self.0.execute(
            "INSERT INTO organization_setup_tokens (token_hash, organization_id, expires_at)
             VALUES (?1, ?2, ?3)",
            params![
                sha256_hex(raw_token.as_bytes()),
                organization_id,
                to_i64(expires_at)
            ],
        )?;
        Ok(())
    }

    /// Give an organization another name. Returns whether it had a different one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn rename_organization(&self, id: &str, display_name: &str) -> Result<bool, DbError> {
        let renamed = self.0.execute(
            "UPDATE organizations SET display_name = ?2 WHERE id = ?1 AND display_name <> ?2",
            [id, display_name],
        )?;
        Ok(renamed == 1)
    }
}

impl Database {
    /// Add an organization. See [`WriteTransaction::insert_organization`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the ID is in use, or [`DbError::Sqlite`] on failure.
    pub fn create_organization(&self, id: &str, display_name: &str) -> Result<(), DbError> {
        self.in_transaction(|tx| tx.insert_organization(id, display_name))
    }

    /// The organization with this ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if there is none.
    #[allow(clippy::missing_panics_doc)]
    pub fn organization(&self, id: &str) -> Result<OrganizationRecord, DbError> {
        let name: String = self.conn.lock().expect("db lock").query_row(
            "SELECT display_name FROM organizations WHERE id = ?1",
            [id],
            |r| r.get(0),
        )?;
        let is_unnamed = id == DEFAULT_ORGANIZATION && name == UNNAMED;
        Ok(OrganizationRecord {
            id: id.to_owned(),
            display_name: (!is_unnamed).then_some(name),
        })
    }

    /// Whether [`Self::create_moderator_with_setup_token`] would accept this token at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_organization_setup_token(&self, raw_token: &str, now: u64) -> Result<bool, DbError> {
        Ok(self.conn.lock().expect("db lock").query_row(
            "SELECT EXISTS (
                SELECT 1 FROM organization_setup_tokens WHERE token_hash = ?1 AND expires_at >= ?2
             )",
            params![sha256_hex(raw_token.as_bytes()), to_i64(now)],
            |r| r.get(0),
        )?)
    }

    /// Register the first moderator of the organization that the token is for, and use the token up. If the
    /// moderator cannot be stored, the token keeps working.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the token has expired or was used, or for a duplicate email address or
    /// signing key, or another [`DbError`] on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn create_moderator_with_setup_token(
        &self,
        raw_token: &str,
        id: &str,
        email: &str,
        display_name: &str,
        password: &str,
        signing_pk_b64: &str,
        signing_key_id: &str,
        created_at: u64,
    ) -> Result<ModeratorRecord, DbError> {
        let password_hash = hash_password(password)?;
        self.in_transaction(|tx| {
            let organization_id = tx
                .0
                .query_row(
                    "DELETE FROM organization_setup_tokens WHERE token_hash = ?1 AND expires_at >= ?2
                     RETURNING organization_id",
                    params![sha256_hex(raw_token.as_bytes()), to_i64(created_at)],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    DbError::Conflict("this setup token has expired or was used".to_owned())
                })?;
            let moderator = ModeratorRecord {
                id: id.to_owned(),
                email: email.trim().to_ascii_lowercase(),
                display_name: display_name.to_owned(),
                password_hash,
                signing_pk_b64: signing_pk_b64.to_owned(),
                signing_key_id: signing_key_id.to_owned(),
                created_at,
                organization_id,
            };
            super::insert_moderator(&tx.0, &moderator, false)?;
            Ok(moderator)
        })
    }

    /// The device, if it belongs to `organization_id`. `None` does not say whether it exists elsewhere.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn device_in_organization(
        &self,
        organization_id: &str,
        device_id: &str,
    ) -> Result<Option<DeviceRecord>, DbError> {
        let is_inside: bool = self.conn.lock().expect("db lock").query_row(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE id = ?1 AND organization_id = ?2)",
            [device_id, organization_id],
            |r| r.get(0),
        )?;
        // A device never changes its organization, so two queries see the same.
        if is_inside {
            self.get_device(device_id)
        } else {
            Ok(None)
        }
    }

    /// Whether the user belongs to `organization_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_user_in_organization(
        &self,
        organization_id: &str,
        user_id: &str,
    ) -> Result<bool, DbError> {
        let found: Option<i64> = self
            .conn
            .lock()
            .expect("db lock")
            .query_row(
                "SELECT 1 FROM users WHERE id = ?1 AND organization_id = ?2",
                [user_id, organization_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }
}
