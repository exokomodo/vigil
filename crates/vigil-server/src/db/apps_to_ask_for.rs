//! The apps that a user can ask for on each device.

use std::collections::BTreeSet;

use rusqlite::params;
use serde::Serialize;
use vigil_core::{AppRestriction, PolicyBundle, apps_to_ask_for};

use super::{Database, DbError, DeviceRecord};

/// The apps that the latest policy of one device blocks or limits. It says nothing about whether the device does so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceApps {
    /// The device.
    pub device_id: String,
    /// The version of that policy, or null if there is none.
    pub policy_version: Option<u64>,
    /// The apps, or null if there is no such policy or the server cannot read it.
    pub apps: Option<Vec<RestrictedApp>>,
    /// Whether that policy says that a computer closes the apps that it blocks by name.
    pub closes_denied: bool,
}

/// An app that a policy blocks or limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestrictedApp {
    /// The ID of the app, as a grant names it.
    pub app: String,
    /// What the policy does about it.
    pub restrictions: BTreeSet<AppRestriction>,
}

impl Database {
    /// The apps that the user of `device` can ask for there.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if a query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn apps_to_ask_for(&self, device: &DeviceRecord) -> Result<DeviceApps, DbError> {
        let policy = self.get_latest_policy(&device.user_id, Some(&device.id))?;
        let bundle = policy
            .as_ref()
            .and_then(|policy| serde_json::from_str::<PolicyBundle>(&policy.payload_jcs).ok());
        let closes_denied = bundle
            .as_ref()
            .is_some_and(|bundle| bundle.apps.close_denied);
        let apps = bundle
            .map(|bundle| {
                let used = self.apps_used(&device.id)?;
                let used = used.iter().map(|(app, category)| (&app[..], &category[..]));
                let apps = apps_to_ask_for(&bundle, used).into_iter();
                Ok::<_, DbError>(
                    apps.map(|(app, restrictions)| RestrictedApp { app, restrictions })
                        .collect(),
                )
            })
            .transpose()?;
        Ok(DeviceApps {
            device_id: device.id.clone(),
            policy_version: policy.map(|policy| policy.version),
            apps,
            closes_denied,
        })
    }

    /// The apps that the device reported time in, with their categories. An app that showed a website is a browser, and
    /// the category in such a record is the one of the website.
    fn apps_used(&self, device_id: &str) -> Result<Vec<(String, String)>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT DISTINCT app_id, CASE domain WHEN '' THEN app_category ELSE 'browsers' END
             FROM usage_records WHERE device_id = ?1",
        )?;
        let rows = stmt.query_map(params![device_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
