//! Who is assigned to a user, and with which role.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, ensure_moderator_assigned, record_view};
use crate::db::RecordKind;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route(
        "/api/v1/mod/users/{user_id}/moderators",
        get(mod_list_moderators),
    )
}

#[derive(Debug, Serialize)]
struct AssignedModerator {
    moderator_id: String,
    display_name: String,
    role: String,
    /// Whether the user invited them, and no primary ally has approved them yet.
    awaits_approval: bool,
}

async fn mod_list_moderators(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<AssignedModerator>>, ApiError> {
    let caller = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &caller.id, &user_id)?;
    let unapproved = state.db.unapproved_allies_of(&user_id)?;
    let moderators = state
        .db
        .assigned_keys(&user_id)?
        .into_iter()
        .map(|m| AssignedModerator {
            awaits_approval: unapproved.contains(&m.assignment.moderator_id),
            moderator_id: m.assignment.moderator_id,
            display_name: m.display_name,
            role: m.assignment.role,
        })
        .collect();
    record_view(&state, &caller.id, Some(&user_id), RecordKind::Overview)?;
    Ok(Json(moderators))
}
