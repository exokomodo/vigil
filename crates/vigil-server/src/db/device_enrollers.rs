//! Which moderator enrolled each device, and whether they may still act for its user.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Database, DbError, DeviceRecord, is_acting_role};
use crate::notify::AlertMessage;

/// Who enrolled a device, as moderators and the user see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceEnroller {
    /// The device.
    pub device_id: String,
    /// The moderator whose key the device was given. `None` if the server does not know.
    pub moderator: Option<Enroller>,
}

/// The moderator who enrolled a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Enroller {
    /// Their name. They may no longer be assigned to the user.
    pub display_name: String,
    /// Whether they have a role that may act for the device's user now.
    pub may_act: bool,
}

impl Database {
    /// Who enrolled each of `devices`, in the same order.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn device_enrollers(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<DeviceEnroller>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT m.display_name, a.role
             FROM device_moderator_pins p
             JOIN moderators m ON m.id = p.moderator_id
             LEFT JOIN moderator_assignments a ON a.moderator_id = p.moderator_id AND a.user_id = ?2
             WHERE p.device_id = ?1",
        )?;
        devices
            .iter()
            .map(|device| {
                let moderator = stmt
                    .query_row(params![device.id, device.user_id], |r| {
                        let role: Option<String> = r.get(1)?;
                        Ok(Enroller {
                            display_name: r.get(0)?,
                            may_act: role.is_some_and(|role| is_acting_role(&role)),
                        })
                    })
                    .optional()?;
                Ok(DeviceEnroller {
                    device_id: device.id.clone(),
                    moderator,
                })
            })
            .collect()
    }

    /// Write the audit entry of a new device, and that each of `channel_ids` lacks `alert` about it. Both are in one
    /// transaction, so the alert is sent even if the server stops before it could do so.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing is stored then.
    pub fn log_enrollment(
        &self,
        details: &serde_json::Value,
        alert: &AlertMessage,
        channel_ids: &[String],
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            for channel_id in channel_ids {
                tx.add_alert_retry(channel_id, alert)?;
            }
            tx.append_audit_log(
                "device",
                &alert.device_id,
                "DEVICE_ENROLLED",
                Some(&alert.device_id),
                details,
                alert.timestamp,
            )
        })
    }

    /// Whether `user_id` never had a device other than `device_id`. Released ones and those whose setup was closed
    /// count too.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_first_device(&self, user_id: &str, device_id: &str) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let is_first = conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM devices WHERE user_id = ?1 AND id <> ?2)",
            params![user_id, device_id],
            |r| r.get(0),
        )?;
        Ok(is_first)
    }

    /// The devices of `user_id` that `moderator_id` enrolled and that were not released, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn devices_enrolled_by(
        &self,
        moderator_id: &str,
        user_id: &str,
    ) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT d.id FROM devices d JOIN device_moderator_pins p ON p.device_id = d.id
             WHERE p.moderator_id = ?1 AND d.user_id = ?2 AND d.unenrolled_at IS NULL
             ORDER BY d.enrolled_at, d.id",
        )?;
        let rows = stmt.query_map([moderator_id, user_id], |r| r.get(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}
