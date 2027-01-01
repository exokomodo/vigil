//! Secret profiles of devices on the DNS gateway.
//!
//! The ID of a profile is a secret of the device: anyone who knows it can make the device look active on the gateway.
//! So the server keeps only its hash, as for session tokens, and hands the ID out once, when it is made.

use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

use super::{
    Database, DbError, GatewayWitnessRecord, WriteTransaction, from_i64, map_gateway_witness,
    to_i64,
};

/// At most one profile of a device is in use. Revoked ones stay, so that the moderators can see what was handed out.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS gateway_profiles (
        id           TEXT PRIMARY KEY,
        device_id    TEXT NOT NULL REFERENCES devices(id),
        secret_hash  TEXT NOT NULL UNIQUE,
        created_at   INTEGER NOT NULL,
        revoked_at   INTEGER
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_profiles_in_use
        ON gateway_profiles (device_id) WHERE revoked_at IS NULL;
";

/// A profile of a device on the DNS gateway, without its secret ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayProfileRecord {
    /// Server-generated ID of the profile (`gwp_...`). It is not the secret in the address.
    pub id: String,
    /// Device the profile stands for.
    pub device_id: String,
    /// SHA-256 of the secret ID, in lowercase hex. Never sent to anybody.
    #[serde(skip)]
    pub secret_hash: String,
    /// When it was made.
    pub created_at: u64,
    /// When it was revoked. `None` while it is in use.
    pub revoked_at: Option<u64>,
}

const COLUMNS: &str = "id, device_id, secret_hash, created_at, revoked_at";

fn map_profile(r: &rusqlite::Row<'_>) -> rusqlite::Result<GatewayProfileRecord> {
    Ok(GatewayProfileRecord {
        id: r.get(0)?,
        device_id: r.get(1)?,
        secret_hash: r.get(2)?,
        created_at: from_i64(r.get(3)?),
        revoked_at: r.get::<_, Option<i64>>(4)?.map(from_i64),
    })
}

impl Database {
    /// The profile of a device that is in use, if it has one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn gateway_profile_in_use(
        &self,
        device_id: &str,
    ) -> Result<Option<GatewayProfileRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            &format!(
                "SELECT {COLUMNS} FROM gateway_profiles WHERE device_id = ?1 AND revoked_at IS NULL"
            ),
            params![device_id],
            map_profile,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Every profile of a device, the newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn gateway_profiles_of(
        &self,
        device_id: &str,
    ) -> Result<Vec<GatewayProfileRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM gateway_profiles WHERE device_id = ?1
             ORDER BY created_at DESC, rowid DESC"
        ))?;
        let rows = stmt.query_map(params![device_id], map_profile)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// The profiles in use of devices that are still enrolled.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn gateway_profiles_in_use(&self) -> Result<Vec<GatewayProfileRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT p.id, p.device_id, p.secret_hash, p.created_at, p.revoked_at
             FROM gateway_profiles p JOIN devices d ON d.id = p.device_id
             WHERE p.revoked_at IS NULL AND d.unenrolled_at IS NULL
             ORDER BY p.device_id",
        )?;
        let rows = stmt.query_map([], map_profile)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// The public key of the moderator who signs with `key_id`, if one does.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn moderator_signing_pk(&self, key_id: &str) -> Result<Option<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT signing_pk_b64 FROM moderators WHERE signing_key_id = ?1",
            params![key_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(DbError::from)
    }

    /// The witness rows of devices whose queries the gateway saw at least once.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn gateway_witnesses_heard(&self) -> Result<Vec<GatewayWitnessRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at
             FROM gateway_witness WHERE last_dns_query_at IS NOT NULL ORDER BY device_id",
        )?;
        let rows = stmt.query_map([], map_gateway_witness)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}

impl WriteTransaction<'_> {
    /// Whether the server recorded `action` in the audit log about `target_id` after `after`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn has_audit_entry_after(
        &self,
        action: &str,
        target_id: &str,
        after: u64,
    ) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM audit_log
                            WHERE action = ?1 AND target_id = ?2 AND created_at > ?3)",
            params![action, target_id, to_i64(after)],
            |r| r.get(0),
        )?)
    }

    /// Revoke the profile of a device that is in use. Returns it, or `None` if there was none.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn revoke_gateway_profile(
        &self,
        device_id: &str,
        now: u64,
    ) -> Result<Option<GatewayProfileRecord>, DbError> {
        let Some(mut profile) = self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM gateway_profiles
                     WHERE device_id = ?1 AND revoked_at IS NULL"
                ),
                params![device_id],
                map_profile,
            )
            .optional()?
        else {
            return Ok(None);
        };
        self.0.execute(
            "UPDATE gateway_profiles SET revoked_at = ?2 WHERE id = ?1",
            params![profile.id, to_i64(now)],
        )?;
        self.0.execute(
            "UPDATE gateway_witness SET home_enrolled = 0 WHERE device_id = ?1",
            params![device_id],
        )?;
        profile.revoked_at = Some(now);
        Ok(Some(profile))
    }

    /// Store a new profile of a device, which must not have one in use, and make sure that the gateway records its
    /// queries. With `witness_grace_sec`, the device is also checked for heartbeats without queries.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the device has a profile in use, and [`DbError::Sqlite`] on other failures.
    pub fn insert_gateway_profile(
        &self,
        profile: &GatewayProfileRecord,
        witness_grace_sec: Option<u64>,
    ) -> Result<(), DbError> {
        self.0
            .execute(
                "INSERT INTO gateway_profiles (id, device_id, secret_hash, created_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, NULL)",
                params![
                    profile.id,
                    profile.device_id,
                    profile.secret_hash,
                    to_i64(profile.created_at)
                ],
            )
            .map_err(|err| match err {
                rusqlite::Error::SqliteFailure(e, _)
                    if e.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DbError::Conflict("the device has a DNS profile in use".to_owned())
                }
                other => DbError::from(other),
            })?;
        // Without a row, the gateway would not record the queries of the device.
        self.0.execute(
            "INSERT INTO gateway_witness (device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at)
             VALUES (?1, ?2, COALESCE(?3, 3600), NULL, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
                 home_enrolled = excluded.home_enrolled,
                 grace_sec = COALESCE(?3, gateway_witness.grace_sec),
                 last_alerted_at = NULL",
            params![
                profile.device_id,
                i64::from(witness_grace_sec.is_some()),
                witness_grace_sec.map(to_i64),
            ],
        )?;
        Ok(())
    }
}
