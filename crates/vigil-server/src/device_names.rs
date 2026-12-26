//! A moderator gives a device another name. The name is no part of anything that is signed, and the device itself
//! never learns of it.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;

use crate::AppState;
use crate::api::{
    ApiError, MAX_NAME_CHARS, authenticate_moderator, ensure_may_still_act,
    ensure_moderator_signing_role, refuse_binary_data,
};
use crate::db::DeviceRecord;

/// The new name of a device.
#[derive(Deserialize)]
pub struct RenameDeviceReq {
    name: String,
}

/// Give a device another name (`POST /api/v1/mod/devices/{id}/name`). The audit log gets the device and neither
/// name.
///
/// # Errors
///
/// Returns [`ApiError`] if the caller may not act for the user, if the name is empty, too long or no plain line of
/// text, or on a database failure.
pub async fn mod_rename_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<RenameDeviceReq>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let not_found = || ApiError::NotFound(format!("device {device_id} not found"));
    let device = state.db.get_device(&device_id)?.ok_or_else(not_found)?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let name = req.name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "name must have 1 to {MAX_NAME_CHARS} characters, all on one line"
        )));
    }
    refuse_binary_data("name", name)?;

    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        if tx.rename_device(&device.id, name)? {
            tx.append_audit_log(
                "moderator",
                &moderator.id,
                "DEVICE_RENAMED",
                Some(&device.id),
                &serde_json::json!({}),
                now,
            )?;
        }
        Ok::<_, ApiError>(())
    })?;
    let renamed = state.db.get_device(&device.id)?.ok_or_else(not_found)?;
    Ok(Json(renamed))
}
