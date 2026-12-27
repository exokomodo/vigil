//! A moderator says that a silent device was set up again under a new entry.
//!
//! That is only a note for people. The server cannot check it, so it changes no state, no gap and no alert but the
//! text of the daily one. The first thing that arrives from the old entry ends it
//! ([`note_contact`](crate::closed_setups::note_contact)).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use vigil_core::TelemetrySeverity;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_may_still_act, ensure_moderator_signing_role,
    find_device, send_alerts,
};
use crate::db::DeviceRecord;
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};

const DOES_NOT_FIT: &str = "only a missing device can be marked as set up again, under an entry that was enrolled after the \
     server last heard from the old one, if neither entry was released or closed and the mark is not there \
     already";

/// Body of `POST /api/v1/mod/devices/{id}/set-up-again`.
#[derive(Debug, Deserialize)]
pub struct SetUpAgainReq {
    /// The entry under which the device was set up again.
    new_device_id: String,
}

/// Mark a device as set up again under a new entry (`POST /api/v1/mod/devices/{id}/set-up-again`).
///
/// # Errors
///
/// Returns [`ApiError`] if the caller may not act for the user, if the new entry is not one of the same user, if the
/// two do not fit together, or on a database failure.
pub async fn mod_set_up_again(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<SetUpAgainReq>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = find_device(&state, &moderator, &device_id)?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;
    // An entry of somebody else gets the answer of one that does not exist.
    let new_device = state
        .db
        .get_device(&req.new_device_id)?
        .filter(|new| new.user_id == device.user_id)
        .ok_or_else(|| ApiError::NotFound("this person has no such new device".to_owned()))?;

    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        if !tx.mark_set_up_again(&device.id, &new_device.id, &moderator.id, now)? {
            return Err(ApiError::Conflict(DOES_NOT_FIT.to_owned()));
        }
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "DEVICE_MARKED_SET_UP_AGAIN",
            Some(&device.id),
            &serde_json::json!({ "new_device_id": new_device.id }),
            now,
        )?;
        Ok(())
    })?;
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::DeviceMarkedSetUpAgain,
        device.id.clone(),
        device.user_id.clone(),
        now,
        &AlertDetails::MarkedSetUpAgain {
            moderator_id: moderator.id.clone(),
            new_device_id: new_device.id,
        },
    );
    send_alerts(&state, &device.user_id, &[alert]).await;
    let marked = find_device(&state, &moderator, &device.id)?;
    Ok(Json(marked))
}
