//! One access request with the names that its page shows.

use rusqlite::{OptionalExtension, params};

use super::{AccessRequestRecord, Database, DbError, from_i64, map_access_request};

/// An access request as one of the user's moderators sees it.
#[derive(Debug)]
pub struct AssignedRequest {
    /// The request.
    pub request: AccessRequestRecord,
    /// Name of the user who asks.
    pub user_name: String,
    /// Name of the device that the request is for.
    pub device_name: String,
    /// Role of the moderator for this user.
    pub role: String,
    /// Stored scope and end of the grant that approved the request.
    pub granted: Option<(String, u64)>,
}

impl Database {
    /// The request, if `moderator_id` is assigned to its user in any role. `None` does not say whether the
    /// request exists.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn find_assigned_request(
        &self,
        request_id: &str,
        moderator_id: &str,
    ) -> Result<Option<AssignedRequest>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT ar.id, ar.device_id, ar.user_id, ar.requested_scope, ar.requested_ttl_s,
                    ar.user_reason, ar.status, ar.resolved_by, ar.grant_id, ar.created_at,
                    ar.resolved_at, u.display_name, d.name, a.role, g.scope_json, g.expires_at
               FROM access_requests ar
               JOIN moderator_assignments a ON a.user_id = ar.user_id AND a.moderator_id = ?2
               JOIN users u ON u.id = ar.user_id
               JOIN devices d ON d.id = ar.device_id
               LEFT JOIN unlock_grants g ON g.id = ar.grant_id
              WHERE ar.id = ?1",
            params![request_id, moderator_id],
            |r| {
                let scope: Option<String> = r.get(14)?;
                let expires_at: Option<i64> = r.get(15)?;
                Ok(AssignedRequest {
                    request: map_access_request(r)?,
                    user_name: r.get(11)?,
                    device_name: r.get(12)?,
                    role: r.get(13)?,
                    granted: scope.zip(expires_at.map(from_i64)),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }
}
