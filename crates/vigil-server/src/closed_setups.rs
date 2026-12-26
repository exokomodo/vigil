//! A moderator closes the entry of a device whose setup never finished, and the entry opens again as soon as
//! anything arrives from the device.
//!
//! Closing ends the alerts about the silence and nothing else. It is not a release: the device keeps its key, so
//! that its requests are accepted, and its silence stays in the gap ledger.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use vigil_core::{TamperEventKind, TelemetrySeverity};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_may_still_act, ensure_moderator_signing_role,
    new_event_id, send_alerts,
};
use crate::db::{DbError, DeviceRecord, TamperEventRecord};
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};

const NOT_CLOSABLE: &str = "only a setup that never finished can be closed, and only once. Something arrived from this \
     device, or its entry was closed or released before. The entry of a device that reported ends with a signed \
     release";

/// Close the entry of a device that never sent anything (`POST /api/v1/mod/devices/{id}/close-setup`).
///
/// # Errors
///
/// Returns [`ApiError`] if the caller may not act for the user, if anything ever arrived from the device, if the
/// entry was closed or released before, or on a database failure.
pub async fn mod_close_setup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let not_found = || ApiError::NotFound(format!("device {device_id} not found"));
    let device = state.db.get_device(&device_id)?.ok_or_else(not_found)?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        if !tx.close_unfinished_setup(&device.id, &moderator.id, now)? {
            return Err(ApiError::Conflict(NOT_CLOSABLE.to_owned()));
        }
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "UNFINISHED_SETUP_CLOSED",
            Some(&device.id),
            &serde_json::json!({ "enrolled_at": device.enrolled_at }),
            now,
        )?;
        Ok(())
    })?;
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::UnfinishedSetupClosed,
        device.id.clone(),
        device.user_id.clone(),
        now,
        &AlertDetails::None,
    );
    send_alerts(&state, &device.user_id, &[alert]).await;
    let closed = state.db.get_device(&device.id)?.ok_or_else(not_found)?;
    Ok(Json(closed))
}

/// Record that something arrived that only the device can have sent. If its entry was closed, open it again and
/// alert. Every path on which a device proves who it is calls this, before it looks at what was sent.
pub(crate) fn note_contact(state: &AppState, device_id: &str, now: u64) -> Result<(), DbError> {
    // A device that was heard from cannot be closed any more, so there is nothing to open.
    if state.db.has_device_contact(device_id)? {
        return Ok(());
    }
    let kind = TamperEventKind::ClosedSetupReported;
    let severity = kind.report_rule().min_severity;
    let reopened = state.db.in_transaction(|tx| {
        let Some(user_id) = tx.record_device_contact(device_id, now)? else {
            return Ok(None);
        };
        tx.insert_tamper_event(&TamperEventRecord {
            id: new_event_id(),
            device_id: device_id.to_owned(),
            seq: 0,
            event_ts: now,
            received_at: now,
            severity: severity.as_str().to_owned(),
            kind: kind.as_str().to_owned(),
            metadata_json: "{}".to_owned(),
        })?;
        tx.append_audit_log(
            "device",
            device_id,
            "CLOSED_SETUP_REOPENED",
            Some(device_id),
            &serde_json::json!({}),
            now,
        )?;
        Ok::<_, DbError>(Some(user_id))
    })?;
    if let Some(user_id) = reopened {
        let alert = AlertMessage::new(
            severity,
            kind,
            device_id,
            user_id.clone(),
            now,
            &AlertDetails::None,
        );
        // The callers are not async, and the device does not wait for the alert.
        let (dispatcher, db) = (state.dispatcher.clone(), state.db.clone());
        tokio::spawn(async move { dispatcher.dispatch_for_user(&db, &user_id, &alert).await });
    }
    Ok(())
}
