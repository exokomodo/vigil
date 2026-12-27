//! One access request, for the page that an alert links to.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use vigil_core::GrantScope;

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, record_view};
use crate::db::{
    AccessRequestRecord, ApprovedRequest, OwnRequest, RecordKind, StoredApproval, is_acting_role,
};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/requests/{id}", get(mod_get_request))
}

/// What an approval allowed, which can be less than the request asked for, and whether the device has it.
#[derive(Debug, Serialize)]
struct GrantedAccess {
    /// `None` if this server cannot read the stored scope.
    scope: Option<GrantScope>,
    not_before: u64,
    expires_at: u64,
    /// When the device first fetched the grant. `None` means that this server has not seen it happen.
    fetched_at: Option<u64>,
    /// When the device reported that it does not apply the grant. An older one can refuse a grant without
    /// saying which one it was, and this stays `None`.
    refused_at: Option<u64>,
}

impl From<StoredApproval> for GrantedAccess {
    fn from(stored: StoredApproval) -> Self {
        Self {
            scope: serde_json::from_str(&stored.scope_json).ok(),
            not_before: stored.not_before,
            expires_at: stored.expires_at,
            fetched_at: stored.fetched_at,
            refused_at: stored.refused_at,
        }
    }
}

/// An approved request whose grant has not ended, for the dashboard.
#[derive(Debug, Serialize)]
pub(crate) struct RunningApproval {
    request: AccessRequestRecord,
    granted: GrantedAccess,
}

impl From<ApprovedRequest> for RunningApproval {
    fn from(approved: ApprovedRequest) -> Self {
        Self {
            request: approved.request,
            granted: approved.granted.into(),
        }
    }
}

/// A request in the summary of the user who asked.
#[derive(Debug, Serialize)]
pub(crate) struct OwnRequestItem {
    #[serde(flatten)]
    request: AccessRequestRecord,
    granted: Option<GrantedAccess>,
}

impl From<OwnRequest> for OwnRequestItem {
    fn from(own: OwnRequest) -> Self {
        Self {
            request: own.request,
            granted: own.granted.map(Into::into),
        }
    }
}

#[derive(Debug, Serialize)]
struct RequestPageResp {
    request: AccessRequestRecord,
    user_name: String,
    device_name: String,
    /// When the device last sent a heartbeat.
    device_last_seen: Option<u64>,
    /// The moderator who is signed in.
    moderator_id: String,
    /// Whether their role lets them answer. The route that takes the answer checks it again.
    may_answer: bool,
    granted: Option<GrantedAccess>,
}

async fn mod_get_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Result<Json<RequestPageResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    // One answer for a request that does not exist and for one of somebody else's user, so that nobody
    // can find out which IDs exist.
    let found = state
        .db
        .find_assigned_request(&request_id, &moderator.id)?
        .ok_or_else(|| ApiError::NotFound("you have no access request with this ID".to_owned()))?;
    record_view(
        &state,
        &moderator.id,
        Some(&found.request.user_id),
        RecordKind::Requests,
    )?;
    Ok(Json(RequestPageResp {
        request: found.request,
        user_name: found.user_name,
        device_name: found.device_name,
        device_last_seen: found.device_last_seen,
        moderator_id: moderator.id,
        may_answer: is_acting_role(&found.role),
        granted: found.granted.map(Into::into),
    }))
}
