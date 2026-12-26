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
use crate::db::{AccessRequestRecord, RecordKind, is_acting_role};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/requests/{id}", get(mod_get_request))
}

/// What an approval allowed. It can be less than the request asked for.
#[derive(Debug, Serialize)]
struct GrantedAccess {
    /// `None` if this server cannot read the stored scope.
    scope: Option<GrantScope>,
    expires_at: u64,
}

#[derive(Debug, Serialize)]
struct RequestPageResp {
    request: AccessRequestRecord,
    user_name: String,
    device_name: String,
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
        moderator_id: moderator.id,
        may_answer: is_acting_role(&found.role),
        granted: found.granted.map(|(scope_json, expires_at)| GrantedAccess {
            scope: serde_json::from_str(&scope_json).ok(),
            expires_at,
        }),
    }))
}
