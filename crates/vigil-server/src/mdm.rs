//! Built-in lightweight Apple MDM server module compiled directly into `vigil-server`
//! (Design 0001 Section 1.1 & Section 2.4).
//!
//! Implements the Apple Device Management Check-In and Command protocol:
//! - `PUT /api/v1/mdm/checkin` (`Authenticate`, `TokenUpdate`, `CheckOut`)
//! - `PUT /api/v1/mdm/connect` (`Idle`, `Acknowledged`, `Error`, `NotNow`)
//! - `POST /api/v1/mod/mdm/devices/{udid}/commands` (Moderator command enqueue)
//! - `GET /api/v1/mod/mdm/devices/{udid}` (Moderator MDM enrollment & command queue inspection)
//! - `GET /api/v1/mdm/enroll-profile/{device_id}` (Supervised `com.apple.mdm` `.mobileconfig` generator)

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    DEFAULT_MDM_ACCESS_RIGHTS, MdmCommand, MdmEnrollmentProfileOptions, TamperEventKind,
    TelemetrySeverity, parse_plist_dict, render_mdm_command_plist,
    render_mdm_enrollment_mobileconfig,
};

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, ensure_moderator_assigned};
use crate::db::{MdmCommandRecord, MdmEnrollmentRecord, TamperEventRecord};
use crate::notify::AlertMessage;

const EMPTY_PLIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
"#;

/// Optional query parameters passed on `PUT /api/v1/mdm/checkin`.
#[derive(Debug, Default, Deserialize)]
pub struct MdmCheckinQuery {
    /// Optional Vigil enrolled `devices.id` embedded in the enrollment profile `CheckInURL`.
    pub device_id: Option<String>,
}

/// Optional query parameters passed on `GET /api/v1/mdm/enroll-profile/{device_id}`.
#[derive(Debug, Default, Deserialize)]
pub struct MdmEnrollProfileQuery {
    /// Base URL of this `vigil-server` (e.g., `https://vigil.example.test`).
    pub server_url: Option<String>,
    /// APNs MDM Push Certificate topic (e.g., `com.apple.mgmt.External.<uuid>`).
    pub topic: Option<String>,
    /// Organization name shown in Apple Settings.
    pub organization: Option<String>,
    /// Apple MDM `AccessRights` bitmask (default: `8191`).
    pub access_rights: Option<u32>,
    /// Require device request signing (`SignMessage`, default: `true`).
    pub sign_message: Option<bool>,
    /// Lock removal on supervised devices (`PayloadRemovalDisallowed`, default: `true`).
    pub payload_removal_disallowed: Option<bool>,
}

/// Request body for `POST /api/v1/mod/mdm/devices/{udid}/commands`.
#[derive(Debug, Deserialize)]
pub struct EnqueueMdmCommandReq {
    /// Optional explicit command UUID (generated randomly if omitted).
    pub command_uuid: Option<String>,
    /// Apple MDM command payload (`InstallProfile`, `Restrictions`, `InstalledApplicationList`,
    /// `DeviceLock`, or `RemoveProfile`).
    #[serde(flatten)]
    pub command: MdmCommand,
}

/// Response body for `GET /api/v1/mod/mdm/devices/{udid}`.
#[derive(Debug, Serialize)]
pub struct MdmDeviceStatusResp {
    /// Enrollment metadata (unlock token redacted).
    pub enrollment: MdmEnrollmentRecord,
    /// Whether an `UnlockToken` was captured during `TokenUpdate`.
    pub has_unlock_token: bool,
    /// Recent MDM command history for this UDID (newest first).
    pub commands: Vec<MdmCommandRecord>,
}

/// Handle Apple MDM Check-In requests (`PUT /api/v1/mdm/checkin`):
/// - `Authenticate`: register UDID + Topic (optionally binding `device_id`)
/// - `TokenUpdate`: persist `PushMagic`, `Token`, and optional `UnlockToken`
/// - `CheckOut`: immediately emit `MDM_PROFILE_REMOVED` (`HIGH_TAMPER`) + dispatch Moderator alert!
///
/// # Errors
///
/// Returns [`ApiError`] if the XML plist is malformed, missing required keys, or DB operations fail.
#[allow(clippy::too_many_lines)]
pub async fn mdm_checkin(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MdmCheckinQuery>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let xml = std::str::from_utf8(&body).map_err(|_| {
        ApiError::BadRequest("MDM check-in body must be valid UTF-8 XML".to_owned())
    })?;
    let dict = parse_plist_dict(xml)
        .map_err(|e| ApiError::BadRequest(format!("invalid Apple MDM check-in plist: {e}")))?;

    let message_type = dict
        .get("MessageType")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("missing MessageType in MDM check-in".to_owned()))?;

    let udid = dict
        .get("UDID")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("missing UDID in MDM check-in".to_owned()))?;

    let topic = dict
        .get("Topic")
        .and_then(vigil_core::PlistValue::as_str)
        .map_or("", str::trim);

    // Validate linked Vigil device_id if supplied via CheckInURL query string.
    let linked_device_id = if let Some(ref dev_id) = query.device_id {
        let trimmed = dev_id.trim();
        if !trimmed.is_empty() && state.db.get_device(trimmed)?.is_some() {
            Some(trimmed.to_owned())
        } else {
            None
        }
    } else {
        None
    };

    let now = state.clock.now_unix_ts();

    match message_type {
        "Authenticate" => {
            let enrollment =
                state
                    .db
                    .upsert_mdm_authenticate(udid, linked_device_id.as_deref(), topic, now)?;
            state.db.append_audit_log(
                "device",
                enrollment.device_id.as_deref().unwrap_or(udid),
                "MDM_AUTHENTICATE",
                Some(udid),
                &serde_json::json!({
                    "udid": udid,
                    "device_id": enrollment.device_id,
                    "topic": topic,
                }),
                now,
            )?;
            Ok(xml_plist_response(EMPTY_PLIST_XML))
        }
        "TokenUpdate" => {
            let push_magic = dict
                .get("PushMagic")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest("missing PushMagic in MDM TokenUpdate".to_owned())
                })?;
            let push_token_b64 = dict
                .get("Token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest("missing Token in MDM TokenUpdate".to_owned())
                })?;
            let unlock_token_b64 = dict
                .get("UnlockToken")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let enrollment = state.db.update_mdm_token(
                udid,
                linked_device_id.as_deref(),
                topic,
                push_magic,
                push_token_b64,
                unlock_token_b64,
                now,
            )?;
            state.db.append_audit_log(
                "device",
                enrollment.device_id.as_deref().unwrap_or(udid),
                "MDM_TOKEN_UPDATE",
                Some(udid),
                &serde_json::json!({
                    "udid": udid,
                    "device_id": enrollment.device_id,
                    "topic": topic,
                    "has_unlock_token": unlock_token_b64.is_some(),
                }),
                now,
            )?;
            Ok(xml_plist_response(EMPTY_PLIST_XML))
        }
        "CheckOut" => {
            let enrollment = state.db.mark_mdm_checkout(udid, now)?;
            let effective_device_id = enrollment
                .as_ref()
                .and_then(|e| e.device_id.clone())
                .or(linked_device_id);

            let linked_device = match effective_device_id.as_deref() {
                Some(dev_id) => state.db.get_device(dev_id)?,
                None => None,
            };

            let metadata = serde_json::json!({
                "udid": udid,
                "topic": topic,
                "source": "apple_mdm_checkout",
            });

            if let Some(ref dev) = linked_device {
                let evt = TamperEventRecord {
                    id: format!("evt_{}", Uuid::new_v4().simple()),
                    device_id: dev.id.clone(),
                    seq: dev.last_heartbeat_seq,
                    event_ts: now,
                    received_at: now,
                    severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
                    kind: TamperEventKind::MdmProfileRemoved.as_str().to_owned(),
                    metadata_json: serde_json::to_string(&metadata).unwrap_or_default(),
                };
                state.db.insert_tamper_event(&evt)?;
                state
                    .db
                    .set_device_deadman_state(&dev.id, "degraded", None)?;
            }

            let actor_id = linked_device.as_ref().map_or(udid, |d| d.id.as_str());
            state.db.append_audit_log(
                "device",
                actor_id,
                "MDM_PROFILE_REMOVED",
                Some(udid),
                &metadata,
                now,
            )?;

            let alert_device_id = linked_device
                .as_ref()
                .map_or_else(|| udid.to_owned(), |d| d.id.clone());
            let alert_user_id = linked_device
                .as_ref()
                .map_or_else(|| "mdm_unlinked".to_owned(), |d| d.user_id.clone());
            let alert_device_name = linked_device.as_ref().map_or(udid, |d| d.name.as_str());

            let alert_user_id_for_fanout = alert_user_id.clone();
            let _ = state
                .dispatcher
                .dispatch_for_user(
                    &state.db,
                    &alert_user_id_for_fanout,
                    &AlertMessage {
                        severity: TelemetrySeverity::HighTamper,
                        kind: TamperEventKind::MdmProfileRemoved,
                        device_id: alert_device_id,
                        user_id: alert_user_id,
                        title: format!("HIGH TAMPER: MDM profile removed on '{alert_device_name}'"),
                        body: format!(
                            "Apple MDM CheckOut received for UDID {udid}. Supervision/MDM profile was removed."
                        ),
                        timestamp: now,
                        metadata,
                    },
                )
                .await;

            Ok(xml_plist_response(EMPTY_PLIST_XML))
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported MDM check-in MessageType '{other}'"
        ))),
    }
}

/// Handle Apple MDM Server Command poll/response (`PUT /api/v1/mdm/connect`):
/// - Updates the status of the previously delivered command (`Acknowledged`, `Error`, `NotNow`)
/// - Returns the next queued command XML plist, or an empty `200 OK` when idle or `NotNow`.
///
/// # Errors
///
/// Returns [`ApiError`] if the XML plist is invalid, the UDID is unknown, or DB operations fail.
pub async fn mdm_connect(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let xml = std::str::from_utf8(&body)
        .map_err(|_| ApiError::BadRequest("MDM connect body must be valid UTF-8 XML".to_owned()))?;
    let dict = parse_plist_dict(xml)
        .map_err(|e| ApiError::BadRequest(format!("invalid Apple MDM connect plist: {e}")))?;

    let udid = dict
        .get("UDID")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("missing UDID in MDM connect".to_owned()))?;

    let status = dict
        .get("Status")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("missing Status in MDM connect".to_owned()))?;

    let enrollment = state
        .db
        .get_mdm_enrollment(udid)?
        .ok_or_else(|| ApiError::NotFound(format!("unknown MDM device UDID '{udid}'")))?;

    let now = state.clock.now_unix_ts();
    state.db.touch_mdm_checkin(udid, now)?;

    let command_uuid = dict
        .get("CommandUUID")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match status {
        "Idle" => {}
        "Acknowledged" | "Error" | "NotNow" => {
            let db_status = match status {
                "Acknowledged" => "acknowledged",
                "Error" => "error",
                _ => "not_now",
            };
            if let Some(cmd_uuid) = command_uuid {
                state
                    .db
                    .update_mdm_command_result(cmd_uuid, udid, db_status, xml, now)?;
                state.db.append_audit_log(
                    "device",
                    enrollment.device_id.as_deref().unwrap_or(udid),
                    "MDM_COMMAND_RESPONSE",
                    Some(cmd_uuid),
                    &serde_json::json!({
                        "udid": udid,
                        "status": status,
                    }),
                    now,
                )?;
            }
            if status == "NotNow" {
                return Ok(StatusCode::OK.into_response());
            }
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unsupported MDM connect Status '{other}'"
            )));
        }
    }

    if let Some(next_cmd) = state.db.next_pending_mdm_command(udid, now)? {
        Ok(xml_plist_response(&next_cmd.payload_plist))
    } else {
        Ok(StatusCode::OK.into_response())
    }
}

/// Moderator endpoint: enqueue an Apple MDM command (`POST /api/v1/mod/mdm/devices/{udid}/commands`).
///
/// # Errors
///
/// Returns [`ApiError`] if unauthorized, unknown UDID, or persistence fails.
pub async fn mod_enqueue_mdm_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(udid): Path<String>,
    Json(req): Json<EnqueueMdmCommandReq>,
) -> Result<(StatusCode, Json<MdmCommandRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let enrollment = state
        .db
        .get_mdm_enrollment(&udid)?
        .ok_or_else(|| ApiError::NotFound(format!("MDM enrollment for UDID '{udid}' not found")))?;

    if let Some(ref dev_id) = enrollment.device_id
        && let Some(device) = state.db.get_device(dev_id)?
    {
        ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    }

    let command_uuid = req
        .command_uuid
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string().to_ascii_uppercase());
    let payload_plist = render_mdm_command_plist(&command_uuid, &req.command);
    let request_type = req.command.request_type();
    let now = state.clock.now_unix_ts();

    let record = state.db.enqueue_mdm_command(
        &command_uuid,
        &udid,
        request_type,
        &payload_plist,
        Some(&moderator.id),
        now,
    )?;

    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "MDM_COMMAND_QUEUED",
        Some(&command_uuid),
        &serde_json::json!({
            "udid": udid,
            "request_type": request_type,
        }),
        now,
    )?;

    Ok((StatusCode::CREATED, Json(record)))
}

/// Moderator endpoint: inspect an Apple MDM enrollment and command queue (`GET /api/v1/mod/mdm/devices/{udid}`).
///
/// # Errors
///
/// Returns [`ApiError`] if unauthorized, unknown UDID, or DB query fails.
pub async fn mod_get_mdm_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(udid): Path<String>,
) -> Result<Json<MdmDeviceStatusResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let enrollment = state
        .db
        .get_mdm_enrollment(&udid)?
        .ok_or_else(|| ApiError::NotFound(format!("MDM enrollment for UDID '{udid}' not found")))?;

    if let Some(ref dev_id) = enrollment.device_id
        && let Some(device) = state.db.get_device(dev_id)?
    {
        ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    }

    let has_unlock_token = enrollment.unlock_token_b64.is_some();
    let commands = state.db.list_mdm_commands(&udid, 100)?;
    Ok(Json(MdmDeviceStatusResp {
        enrollment,
        has_unlock_token,
        commands,
    }))
}

/// Moderator endpoint: download a `com.apple.mdm` enrollment `.mobileconfig`
/// (`GET /api/v1/mdm/enroll-profile/{device_id}`).
///
/// # Errors
///
/// Returns [`ApiError`] if unauthorized, unknown device, or audit logging fails.
pub async fn mod_mdm_enroll_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Query(query): Query<MdmEnrollProfileQuery>,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;

    let server_url = query
        .server_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://vigil.local".to_owned());
    let topic = query
        .topic
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "com.apple.mgmt.External.exokomodo-vigil".to_owned());

    let mut opts = MdmEnrollmentProfileOptions::supervised_defaults(
        &device.id,
        &device.name,
        &server_url,
        topic,
    );
    if let Some(org) = query.organization.filter(|s| !s.trim().is_empty()) {
        opts.organization = org;
    }
    opts.access_rights = query.access_rights.unwrap_or(DEFAULT_MDM_ACCESS_RIGHTS);
    if let Some(sign_msg) = query.sign_message {
        opts.sign_message = sign_msg;
    }
    if let Some(removal_disallowed) = query.payload_removal_disallowed {
        opts.payload_removal_disallowed = removal_disallowed;
    }

    let xml = render_mdm_enrollment_mobileconfig(&opts);
    let now = state.clock.now_unix_ts();
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "MDM_ENROLL_PROFILE_GENERATED",
        Some(&device.id),
        &serde_json::json!({
            "checkin_url": opts.checkin_url,
            "server_url": opts.server_url,
            "topic": opts.topic,
            "access_rights": opts.access_rights,
        }),
        now,
    )?;

    let safe_filename: String = device
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition =
        format!("attachment; filename=\"vigil-mdm-enroll-{safe_filename}.mobileconfig\"");

    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-apple-aspen-config; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

fn xml_plist_response(xml: &str) -> Response {
    let mut resp = (StatusCode::OK, xml.to_owned()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp
}
