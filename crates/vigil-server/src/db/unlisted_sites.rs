//! Which devices can block sites that nobody listed, and whether they use the rules that say so.

use rusqlite::{OptionalExtension as _, params};
use serde::Serialize;
use vigil_core::{PolicyBundle, UnlistedSitesMode, validate_sha256_hex};

use super::{Database, DbError, DeviceRecord, WriteTransaction, from_i64};

/// A device without a row has said nothing, so nobody knows whether it can. `policy_sha256` is `NULL` if the last
/// heartbeat named no digest.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS device_policy_reports (
        device_id                TEXT PRIMARY KEY REFERENCES devices(id),
        enforces_unlisted_sites  INTEGER NOT NULL DEFAULT 0,
        policy_sha256            TEXT
    );
";

/// The last release whose Linux daemon cannot enforce `unlisted_sites`.
const LAST_RELEASE_WITHOUT: (u64, u64, u64) = (0, 2, 0);

/// Whether the client with this platform and version enforces the section. A version that cannot be read does not.
#[must_use]
pub fn version_enforces_unlisted_sites(platform: &str, client_version: &str) -> bool {
    let release = client_version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = release.split('.').map(|part| part.parse().ok());
    let mut next = || parts.next().flatten();
    let version = (next(), next(), next());
    platform == "linux"
        && parts.next().is_none()
        && matches!(version, (Some(a), Some(b), Some(c)) if (a, b, c) > LAST_RELEASE_WITHOUT)
}

/// Whether a device blocks sites that nobody listed, as far as the server knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnlistedSitesStatus {
    /// The device.
    pub device_id: String,
    /// Whether the device is known to enforce such rules.
    pub enforces: bool,
    /// What the latest rules for it say. `None` if they do not block sites that nobody listed.
    pub rules: Option<UnlistedSitesRules>,
    /// What the latest rules say about hiding pictures. `None` if they hide none.
    pub hidden_pictures: Option<HiddenPicturesRules>,
    /// Whether this server cannot read the latest rules, so that nobody knows what they say.
    pub rules_unreadable: bool,
}

/// The section of the latest rules for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnlistedSitesRules {
    /// Version of the rules.
    pub policy_version: u64,
    /// Which sites open.
    pub mode: UnlistedSitesMode,
    /// When blocking starts. `None` if it started with the rules.
    pub starts_at: Option<u64>,
    /// Whether the last heartbeat named exactly these rules. `None` if it named none.
    pub in_use: Option<bool>,
    /// When the list of known sites was uploaded. `None` if this server does not have it.
    pub list_uploaded_at: Option<u64>,
}

/// What the latest rules for a device say about hiding pictures on unknown sites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HiddenPicturesRules {
    /// Version of the rules.
    pub policy_version: u64,
    /// Whether the last heartbeat named exactly these rules. `None` if it named none.
    pub in_use: Option<bool>,
    /// Whether they name a list of known sites. Without one, pictures stay only on sites that the ally approved.
    pub names_list: bool,
    /// When that list was uploaded. `None` if this server does not have it.
    pub list_uploaded_at: Option<u64>,
}

impl Database {
    /// Note that a device said at enrollment that it enforces `unlisted_sites`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn note_enforces_unlisted_sites(&self, device_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO device_policy_reports (device_id, enforces_unlisted_sites) VALUES (?1, 1)
             ON CONFLICT (device_id) DO UPDATE SET enforces_unlisted_sites = 1",
            params![device_id],
        )?;
        Ok(())
    }

    /// The devices of a user that would get a policy signed with `moderator_key_id` and are not known to enforce
    /// `unlisted_sites`. `device_id` is that of the policy, or `None` if it is for all of them.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn devices_not_enforcing_unlisted_sites(
        &self,
        user_id: &str,
        device_id: Option<&str>,
        moderator_key_id: &str,
    ) -> Result<Vec<DeviceRecord>, DbError> {
        let mut found = Vec::new();
        for device in self.list_devices_for_user(user_id)? {
            let is_reached = device_id.is_none_or(|wanted| wanted == device.id)
                && device.unenrolled_at.is_none()
                && !device.is_setup_closed()
                && self.accepts_policy_from(user_id, Some(&device.id), moderator_key_id)?;
            if is_reached && !self.policy_report(&device.id)?.0 {
                found.push(device);
            }
        }
        Ok(found)
    }

    /// Whether the device enforces the section, and the digest of the policy that it last said it uses.
    fn policy_report(&self, device_id: &str) -> Result<(bool, Option<String>), DbError> {
        let conn = self.conn.lock().expect("db lock");
        let found = conn
            .query_row(
                "SELECT enforces_unlisted_sites, policy_sha256 FROM device_policy_reports WHERE device_id = ?1",
                params![device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(found.unwrap_or_default())
    }

    /// What is known about each of `devices` that was neither released nor closed, in the same order.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn unlisted_sites_status(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<UnlistedSitesStatus>, DbError> {
        devices
            .iter()
            .filter(|device| device.unenrolled_at.is_none() && !device.is_setup_closed())
            .map(|device| {
                let (enforces, in_use) = self.policy_report(&device.id)?;
                let latest = self.get_latest_policy(&device.user_id, Some(&device.id))?;
                let read = latest
                    .as_ref()
                    .map(|latest| serde_json::from_str::<PolicyBundle>(&latest.payload_jcs))
                    .transpose();
                let rules_unreadable = read.is_err();
                let (mut rules, mut hidden_pictures) = (None, None);
                if let Some((latest, policy)) = latest.zip(read.ok().flatten()) {
                    let in_use = in_use.map(|digest| digest == latest.payload_sha256);
                    let list = policy.known_sites_list();
                    let list_uploaded_at = match list {
                        Some(list) => self.list_uploaded_at(&device.user_id, list)?,
                        None => None,
                    };
                    let hides = policy.safesearch.hide_unknown_site_images;
                    hidden_pictures = hides.then(|| HiddenPicturesRules {
                        policy_version: latest.version,
                        in_use,
                        names_list: list.is_some(),
                        list_uploaded_at,
                    });
                    rules = policy.unlisted_sites.map(|section| UnlistedSitesRules {
                        policy_version: latest.version,
                        mode: section.mode,
                        starts_at: section.starts_at,
                        in_use,
                        list_uploaded_at,
                    });
                }
                Ok(UnlistedSitesStatus {
                    device_id: device.id.clone(),
                    enforces,
                    rules,
                    hidden_pictures,
                    rules_unreadable,
                })
            })
            .collect()
    }

    /// When the list with this digest was uploaded for a user, or `None` if this server does not have it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_uploaded_at(&self, user_id: &str, sha256: &str) -> Result<Option<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let uploaded_at = conn
            .query_row(
                "SELECT uploaded_at FROM category_lists WHERE user_id = ?1 AND sha256 = ?2",
                params![user_id, sha256],
                |row| row.get(0),
            )
            .optional()?;
        Ok(uploaded_at.map(from_i64))
    }
}

impl WriteTransaction<'_> {
    /// Store what an accepted heartbeat says about the policy in use, and whether its version `enforces`
    /// `unlisted_sites`. A digest that is none is not kept, because the device chose the text. A device that once said
    /// that it enforces the section stays one that does.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_policy_report(
        &self,
        device_id: &str,
        policy_sha256: &str,
        enforces: bool,
    ) -> Result<(), DbError> {
        let digest = validate_sha256_hex(policy_sha256)
            .is_ok()
            .then(|| policy_sha256.trim().to_ascii_lowercase());
        self.0.execute(
            "INSERT INTO device_policy_reports (device_id, enforces_unlisted_sites, policy_sha256)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (device_id) DO UPDATE SET
                 enforces_unlisted_sites = MAX(enforces_unlisted_sites, excluded.enforces_unlisted_sites),
                 policy_sha256 = excluded.policy_sha256",
            params![device_id, enforces, digest],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::version_enforces_unlisted_sites as enforces;

    #[test]
    fn only_a_linux_daemon_after_the_last_release_without_it_enforces_the_section() {
        for version in ["0.2.1", "0.3.0", "1.0.0", "0.2.1-rc.1", "0.10.0+build"] {
            assert!(enforces("linux", version), "{version}");
            assert!(!enforces("android", version), "{version}");
        }
        for version in [
            "0.2.0",
            "0.2.0-dev",
            "0.1.9",
            "",
            "1",
            "0.3",
            "0.3.x",
            "1.0.0.0",
            "v0.3.0",
        ] {
            assert!(!enforces("linux", version), "{version}");
        }
    }
}
