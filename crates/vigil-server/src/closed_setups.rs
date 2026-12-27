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
    find_device, new_event_id, send_alerts,
};
use crate::db::{DbError, DeviceRecord, TamperEventRecord, WriteTransaction};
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
    let device = find_device(&state, &moderator, &device_id)?;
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
    let closed = find_device(&state, &moderator, &device.id)?;
    Ok(Json(closed))
}

/// Record that something arrived that only the device can have sent. If its entry was closed, open it again and
/// alert. If it was marked as [set up again](crate::set_up_again) elsewhere, end the mark and alert. Every path on which a device proves who it is calls this, before it looks at what was sent.
pub(crate) fn note_contact(state: &AppState, device_id: &str, now: u64) -> Result<(), DbError> {
    // A device that was heard from cannot be closed any more, so there is nothing to open. It can be marked.
    if !state.db.is_contact_news(device_id)? {
        return Ok(());
    }
    let alerts = state.db.in_transaction(|tx| {
        let mut alerts = Vec::new();
        if let Some(user_id) = tx.record_device_contact(device_id, now)? {
            alerts.push(record_reopening(tx, device_id, user_id, now)?);
        }
        if let Some(user_id) = tx.end_set_up_again(device_id, now)? {
            tx.append_audit_log(
                "device",
                device_id,
                "SET_UP_AGAIN_MARK_ENDED",
                Some(device_id),
                &serde_json::json!({}),
                now,
            )?;
            alerts.push(AlertMessage::new(
                TelemetrySeverity::Warn,
                NoticeKind::MarkedDeviceReported,
                device_id,
                user_id,
                now,
                &AlertDetails::None,
            ));
        }
        Ok::<_, DbError>(alerts)
    })?;
    if !alerts.is_empty() {
        // The callers are not async, and the device does not wait for the alerts.
        let (dispatcher, db) = (state.dispatcher.clone(), state.db.clone());
        tokio::spawn(async move {
            for alert in alerts {
                dispatcher
                    .dispatch_for_user(&db, &alert.user_id, &alert)
                    .await;
            }
        });
    }
    Ok(())
}

/// Record that the entry of a closed setup opened again, and return the alert.
fn record_reopening(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    user_id: String,
    now: u64,
) -> Result<AlertMessage, DbError> {
    let kind = TamperEventKind::ClosedSetupReported;
    let severity = kind.report_rule().min_severity;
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
    Ok(AlertMessage::new(
        severity,
        kind,
        device_id,
        user_id,
        now,
        &AlertDetails::None,
    ))
}
