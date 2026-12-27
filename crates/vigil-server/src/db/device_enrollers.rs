//! Which moderator enrolled each device, and whether they may still act for its user.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Database, DbError, DeviceRecord, is_acting_role};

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
