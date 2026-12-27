//! Access requests as the people concerned see them, with what became of the grant.

use rusqlite::{OptionalExtension, Row, params};

use super::grant_uses::map_reported_use;
use super::{
    AccessRequestRecord, Database, DbError, ReportedUse, from_i64, map_access_request, to_i64,
};

/// A stored grant that approved a request.
#[derive(Debug)]
pub struct StoredApproval {
    /// Scope as stored.
    pub scope_json: String,
    /// The payload as the moderator signed it.
    pub payload_jcs: String,
    /// When the grant starts.
    pub not_before: u64,
    /// When the grant ends.
    pub expires_at: u64,
    /// When the device first fetched the grant, if this server saw it.
    pub fetched_at: Option<u64>,
    /// When the device reported that it does not apply the grant.
    pub refused_at: Option<u64>,
    /// What the device last reported about its use, if it is for one use.
    pub reported_use: Option<ReportedUse>,
}

/// An approved request with its grant.
#[derive(Debug)]
pub struct ApprovedRequest {
    /// The request.
    pub request: AccessRequestRecord,
    /// The grant that approved it.
    pub granted: StoredApproval,
}

/// A request as the user who asked sees it.
#[derive(Debug)]
pub struct OwnRequest {
    /// The request.
    pub request: AccessRequestRecord,
    /// The grant that approved it.
    pub granted: Option<StoredApproval>,
}

/// An access request as one of the user's moderators sees it.
#[derive(Debug)]
pub struct AssignedRequest {
    /// The request.
    pub request: AccessRequestRecord,
    /// Name of the user who asks.
    pub user_name: String,
    /// Name of the device that the request is for.
    pub device_name: String,
    /// When the device last sent a heartbeat.
    pub device_last_seen: Option<u64>,
    /// Role of the moderator for this user.
    pub role: String,
    /// The grant that approved the request.
    pub granted: Option<StoredApproval>,
}

/// Whose requests to list.
#[derive(Clone, Copy)]
enum RequestOwner {
    User,
    Device,
}

impl RequestOwner {
    const fn column(self) -> &'static str {
        match self {
            Self::User => "user_id",
            Self::Device => "device_id",
        }
    }
}

/// Read the columns `scope_json`, `not_before`, `expires_at`, `fetched_at`, `refused_at` and `payload_jcs`,
/// and those of [`map_reported_use`], starting at `first`.
fn map_approval(r: &Row<'_>, first: usize) -> rusqlite::Result<Option<StoredApproval>> {
    let Some(scope_json) = r.get(first)? else {
        return Ok(None);
    };
    let time = |column| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(column)?.map(from_i64));
    Ok(Some(StoredApproval {
        scope_json,
        not_before: from_i64(r.get(first + 1)?),
        expires_at: from_i64(r.get(first + 2)?),
        fetched_at: time(first + 3)?,
        refused_at: time(first + 4)?,
        payload_jcs: r.get(first + 5)?,
        reported_use: map_reported_use(r, first + 6)?,
    }))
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
                    ar.resolved_at, u.display_name, d.name, a.role, d.last_heartbeat_at,
                    g.scope_json, g.not_before, g.expires_at,
                    p.fetched_at, p.refused_at, g.payload_jcs,
                    gu.reported_at, gu.ends_at, gu.ends_day
               FROM access_requests ar
               JOIN moderator_assignments a ON a.user_id = ar.user_id AND a.moderator_id = ?2
               JOIN users u ON u.id = ar.user_id
               JOIN devices d ON d.id = ar.device_id
               LEFT JOIN unlock_grants g ON g.id = ar.grant_id
               LEFT JOIN grant_pickups p ON p.grant_id = g.id
               LEFT JOIN grant_uses gu ON gu.grant_id = g.id
              WHERE ar.id = ?1",
            params![request_id, moderator_id],
            |r| {
                Ok(AssignedRequest {
                    request: map_access_request(r)?,
                    user_name: r.get(11)?,
                    device_name: r.get(12)?,
                    role: r.get(13)?,
                    device_last_seen: r.get::<_, Option<i64>>(14)?.map(from_i64),
                    granted: map_approval(r, 15)?,
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// The latest `limit` requests of `user_id`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn list_own_requests(&self, user_id: &str, limit: u32) -> Result<Vec<OwnRequest>, DbError> {
        self.list_requests(RequestOwner::User, user_id, limit)
    }

    /// The latest `limit` requests for `device_id`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn list_device_requests(
        &self,
        device_id: &str,
        limit: u32,
    ) -> Result<Vec<OwnRequest>, DbError> {
        self.list_requests(RequestOwner::Device, device_id, limit)
    }

    fn list_requests(
        &self,
        owner: RequestOwner,
        id: &str,
        limit: u32,
    ) -> Result<Vec<OwnRequest>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT ar.id, ar.device_id, ar.user_id, ar.requested_scope, ar.requested_ttl_s,
                    ar.user_reason, ar.status, ar.resolved_by, ar.grant_id, ar.created_at,
                    ar.resolved_at, g.scope_json, g.not_before, g.expires_at,
                    p.fetched_at, p.refused_at, g.payload_jcs,
                    gu.reported_at, gu.ends_at, gu.ends_day
               FROM access_requests ar
               LEFT JOIN unlock_grants g ON g.id = ar.grant_id
               LEFT JOIN grant_pickups p ON p.grant_id = g.id
               LEFT JOIN grant_uses gu ON gu.grant_id = g.id
              WHERE ar.{} = ?1
              ORDER BY ar.created_at DESC LIMIT ?2",
            owner.column(),
        ))?;
        let rows = stmt.query_map(params![id, limit], |r| {
            Ok(OwnRequest {
                request: map_access_request(r)?,
                granted: map_approval(r, 11)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Approved requests of the users that `moderator_id` is assigned to in any role, whose grant has not
    /// ended at `now`. The newest approval comes first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_running_approvals(
        &self,
        moderator_id: &str,
        now: u64,
    ) -> Result<Vec<ApprovedRequest>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT ar.id, ar.device_id, ar.user_id, ar.requested_scope, ar.requested_ttl_s,
                    ar.user_reason, ar.status, ar.resolved_by, ar.grant_id, ar.created_at,
                    ar.resolved_at, g.scope_json, g.not_before, g.expires_at,
                    p.fetched_at, p.refused_at, g.payload_jcs,
                    gu.reported_at, gu.ends_at, gu.ends_day
               FROM access_requests ar
               JOIN moderator_assignments a ON a.user_id = ar.user_id AND a.moderator_id = ?1
               JOIN unlock_grants g ON g.id = ar.grant_id
               LEFT JOIN grant_pickups p ON p.grant_id = g.id
               LEFT JOIN grant_uses gu ON gu.grant_id = g.id
              WHERE ar.status = 'approved' AND g.expires_at > ?2
              ORDER BY ar.resolved_at DESC, ar.id",
        )?;
        let rows = stmt.query_map(params![moderator_id, to_i64(now)], |r| {
            let request = map_access_request(r)?;
            Ok(map_approval(r, 11)?.map(|granted| ApprovedRequest { request, granted }))
        })?;
        rows.filter_map(Result::transpose)
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }
}
