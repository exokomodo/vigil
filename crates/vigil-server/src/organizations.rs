//! Adding an organization, and what its own moderators see of it. `db/organizations.rs` keeps two apart.
//!
//! An operator adds one and never sees it again: no route lists organizations, and none says that there are others.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::api::{
    ApiError, MAX_NAME_CHARS, authenticate_moderator, ensure_approved, extract_bearer_token,
    refuse_binary_data,
};
use crate::db::OrganizationRecord;
use crate::moderator_invitations::{InvitedResp, invite};
use crate::operators::authenticate_operator;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/operator/organizations", post(create))
        .route("/api/v1/mod/organization", get(show).patch(rename))
}

/// The name of an organization, new or changed.
#[derive(Deserialize)]
struct OrganizationNameReq {
    display_name: String,
}

impl OrganizationNameReq {
    fn checked(&self) -> Result<&str, ApiError> {
        let name = self.display_name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(ApiError::BadRequest(format!(
                "display_name must have 1 to {MAX_NAME_CHARS} characters, all on one line"
            )));
        }
        refuse_binary_data("display_name", name)?;
        Ok(name)
    }
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct CreatedOrganizationResp {
    id: String,
    /// For its first moderator. It is an invitation like any other.
    invitation: InvitedResp,
}

/// Add an organization (`POST /api/v1/operator/organizations`). The operator gets an invitation for its first
/// moderator, and no way to look into it afterwards. The audit log gets the ID and not the name.
async fn create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<OrganizationNameReq>,
) -> Result<(StatusCode, Json<CreatedOrganizationResp>), ApiError> {
    let operator_id = authenticate_operator(&state, &headers)?;
    let name = req.checked()?;
    let now = state.clock.now_unix_ts();
    let session = extract_bearer_token(&headers).unwrap_or_default();
    let id = format!("org_{}", Uuid::new_v4().simple());
    let made = state.db.in_transaction(|tx| {
        tx.insert_organization(&id, name)?;
        tx.append_audit_log(
            "operator",
            &operator_id,
            "ORGANIZATION_CREATED",
            Some(&id),
            &serde_json::json!({}),
            now,
        )?;
        invite(tx, &session, &operator_id, id.clone(), now)
    })?;
    let invitation = made.into_response(&state);
    Ok((
        StatusCode::CREATED,
        Json(CreatedOrganizationResp { id, invitation }),
    ))
}

/// Show the caller's own organization (`GET /api/v1/mod/organization`).
async fn show(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<OrganizationRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    Ok(Json(state.db.organization(&moderator.organization_id)?))
}

/// Give the caller's own organization another name (`PATCH /api/v1/mod/organization`). The audit log gets neither
/// name.
async fn rename(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<OrganizationNameReq>,
) -> Result<Json<OrganizationRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_approved(&state, &moderator.id)?;
    let name = req.checked()?;
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        if tx.rename_organization(&moderator.organization_id, name)? {
            tx.append_audit_log(
                "moderator",
                &moderator.id,
                "ORGANIZATION_RENAMED",
                Some(&moderator.organization_id),
                &serde_json::json!({}),
                now,
            )?;
        }
        Ok::<_, ApiError>(())
    })?;
    Ok(Json(state.db.organization(&moderator.organization_id)?))
}
