//! Compiled lists of sites that a moderator uploaded for the devices of a user.

use rusqlite::{OptionalExtension as _, params};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS category_lists (
        user_id      TEXT NOT NULL REFERENCES users(id),
        sha256       TEXT NOT NULL,
        list         BLOB NOT NULL,
        entry_count  INTEGER NOT NULL,
        uploaded_by  TEXT NOT NULL REFERENCES moderators(id),
        uploaded_at  INTEGER NOT NULL,
        PRIMARY KEY (user_id, sha256)
    );
";

/// Lists kept for a user besides those that a policy in force names.
const SPARE_LISTS: usize = 2;

impl Database {
    /// The list with this digest that was uploaded for a user.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn category_list(&self, user_id: &str, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT list FROM category_lists WHERE user_id = ?1 AND sha256 = ?2",
            params![user_id, sha256],
            |row| row.get(0),
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Whether a device of the user would get a list with this digest: one that was uploaded for the user, or one that
    /// the server fetched.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn has_list_for(&self, user_id: &str, sha256: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM category_lists WHERE user_id = ?1 AND sha256 = ?2)
                 OR EXISTS (SELECT 1 FROM fetched_lists WHERE sha256 = ?2)",
            params![user_id, sha256],
            |row| row.get(0),
        )?)
    }

    /// When the list that a version of a device's policy names was uploaded, or when the server fetched the oldest part
    /// of it. A policy for the device and
    /// one for all devices can have the same version. Then the older list counts, and `None` is returned
    /// if one of the lists is not stored, so that a list never looks newer than it is.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub(super) fn category_list_uploaded_at(
        &self,
        device_id: &str,
        policy_version: u64,
    ) -> Result<Option<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let uploaded_at: Option<i64> = conn.query_row(
            "SELECT CASE WHEN COUNT(*) = COUNT(at) THEN MIN(at) END FROM (
             SELECT COALESCE(l.uploaded_at, (
                 SELECT MIN(json_extract(source.value, '$.fetched_at'))
                 FROM fetched_lists f, json_each(f.facts_json, '$.sources') source
                 WHERE f.sha256 = lower(trim(json_extract(p.payload_jcs, '$.categories.list_bundle_sha256')))
             )) AS at
             FROM devices d
             JOIN policies p ON p.user_id = d.user_id AND (p.device_id IS NULL OR p.device_id = d.id)
             LEFT JOIN category_lists l ON l.user_id = d.user_id
               AND l.sha256 = lower(trim(json_extract(p.payload_jcs, '$.categories.list_bundle_sha256')))
             WHERE d.id = ?1 AND p.version = ?2
               AND json_extract(p.payload_jcs, '$.categories.list_bundle_sha256') IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM device_moderator_pins pin
                   WHERE pin.device_id = d.id AND pin.moderator_key_id <> p.moderator_key_id
               ))",
            params![device_id, to_i64(policy_version)],
            |row| row.get(0),
        )?;
        Ok(uploaded_at.map(from_i64))
    }
}

impl WriteTransaction<'_> {
    /// Store a list and its number of entries for a user. Returns false if it was stored already.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn insert_category_list(
        &self,
        user_id: &str,
        sha256: &str,
        (list, entry_count): (&[u8], usize),
        uploaded_by: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let inserted = self.0.execute(
            "INSERT INTO category_lists (user_id, sha256, list, entry_count, uploaded_by, uploaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (user_id, sha256) DO NOTHING",
            params![
                user_id,
                sha256,
                list,
                to_i64(entry_count as u64),
                uploaded_by,
                to_i64(now)
            ],
        )?;
        Ok(inserted == 1)
    }

    /// Remove a user's old lists: all but the newest ones and those that a stored policy names, for its
    /// categories or as its list of known sites, which no later policy for the same devices, signed with the same key, has replaced.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn remove_old_category_lists(&self, user_id: &str) -> Result<(), DbError> {
        self.0.execute(
            "DELETE FROM category_lists
             WHERE user_id = ?1
               AND sha256 NOT IN (
                   SELECT lower(trim(named.value))
                   FROM policies p, json_each(json_array(
                       json_extract(p.payload_jcs, '$.categories.list_bundle_sha256'),
                       json_extract(p.payload_jcs, '$.unlisted_sites.list_sha256'),
                       json_extract(p.payload_jcs, '$.safesearch.known_sites_sha256')
                   )) named
                   WHERE p.user_id = ?1
                     AND named.value IS NOT NULL
                     AND NOT EXISTS (
                         SELECT 1 FROM policies later
                         WHERE later.user_id = p.user_id AND later.device_id IS p.device_id
                           AND later.moderator_key_id = p.moderator_key_id
                           AND later.version > p.version
                     )
               )
               AND sha256 NOT IN (
                   SELECT sha256 FROM category_lists
                   WHERE user_id = ?1 ORDER BY uploaded_at DESC, rowid DESC LIMIT ?2
               )",
            params![user_id, to_i64(SPARE_LISTS as u64)],
        )?;
        Ok(())
    }
}
