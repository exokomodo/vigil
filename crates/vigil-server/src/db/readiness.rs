//! What a device last reported about the parts that protect it.

use rusqlite::OptionalExtension;
use vigil_core::HealthFlags;

use super::{Database, DbError};

impl Database {
    /// The health flags in the latest heartbeat of a device. `None` without one, or if they cannot be read.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn last_health_flags(&self, device_id: &str) -> Result<Option<HealthFlags>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let stored: Option<String> = conn
            .query_row(
                "SELECT health_flags_json FROM heartbeats WHERE device_id = ?1 ORDER BY seq DESC LIMIT 1",
                [device_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(stored.and_then(|json| serde_json::from_str(&json).ok()))
    }
}
