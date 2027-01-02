//! Built-in lightweight Apple MDM server module compiled directly into `vigil-server`
//! (Design 0001 Section 1.1 & Section 2.4).
//!
//! Implements the Apple Device Management Check-In and Command protocol:
//! - `PUT /api/v1/mdm/checkin` (`Authenticate`, `TokenUpdate`, `CheckOut`)
//! - `PUT /api/v1/mdm/connect` (`Idle`, `Acknowledged`, `Error`, `NotNow`)
//! - `POST /api/v1/mod/mdm/devices/{udid}/commands` (Moderator command enqueue, then a push: see [`crate::apns`])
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
    TelemetrySeverity, contains_image, parse_plist_dict, remove_media, render_mdm_command_plist,
    render_mdm_enrollment_mobileconfig,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_moderator_assigned, ensure_moderator_signing_role,
    find_device, generate_random_token, hand_out, is_own_user, moderator_may_act, record_view,
    refuse_binary_data,
};
use crate::closed_setups::note_contact;
use crate::db::{
    DbError, MdmCommandRecord, MdmEnrollmentRecord, MdmEnrollmentSecretRecord, ModeratorRecord,
    RecordKind, TamperEventRecord,
};
use crate::mdm_signature::{MDM_SIGNATURE_HEADER, verify_mdm_signature};
use crate::notify::{AlertDetails, AlertMessage};
use crate::refusals::Refusal;

const EMPTY_PLIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
"#;

/// Stored in place of a command response that contains an image.
const REMOVED_RESPONSE: &str = "<!-- removed: image data -->";

/// Query parameters that the enrollment profile puts in `CheckInURL` and `ServerURL`.
///
/// Not `Debug`, so that the secret cannot be printed.
#[derive(Deserialize)]
pub struct MdmCredentialQuery {
    /// Vigil enrolled `devices.id` that the profile was generated for.
    pub device_id: Option<String>,
    /// Enrollment secret minted with the profile.
    pub secret: Option<String>,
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
    /// Device request signing (`SignMessage`). Only `true` is accepted, because the server refuses unsigned
    /// requests.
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

/// Response body for `GET /api/v1/mod/mdm/devices/{udid}`, for a role that may act for the user.
#[derive(Debug, Serialize)]
pub struct MdmDeviceStatusResp {
    /// Enrollment metadata (unlock token redacted).
    pub enrollment: MdmEnrollmentRecord,
    /// Whether an `UnlockToken` was captured during `TokenUpdate`.
    pub has_unlock_token: bool,
    /// Recent MDM command history for this UDID (newest first).
    pub commands: Vec<MdmCommandRecord>,
}

/// Response body for `GET /api/v1/mod/mdm/devices/{udid}`, for a `viewer`.
#[derive(Debug, Serialize)]
pub struct MdmDeviceSummaryResp {
    /// Enrollment metadata without push credentials.
    pub enrollment: MdmEnrollmentSummary,
    /// Whether an `UnlockToken` was captured during `TokenUpdate`.
    pub has_unlock_token: bool,
    /// Recent MDM command history for this UDID (newest first), without contents.
    pub commands: Vec<MdmCommandSummary>,
}

/// An [`MdmEnrollmentRecord`] without its push credentials and unlock token.
#[derive(Debug, Serialize)]
pub struct MdmEnrollmentSummary {
    /// Apple hardware device UDID.
    pub udid: String,
    /// Linked Vigil `devices.id`.
    pub device_id: Option<String>,
    /// APNs MDM push certificate topic.
    pub topic: String,
    /// Enrollment lifecycle state.
    pub status: String,
    /// First `Authenticate` Unix timestamp.
    pub enrolled_at: u64,
    /// Most recent check-in or connect Unix timestamp.
    pub last_checkin_at: u64,
    /// When `CheckOut` was received, if any.
    pub checked_out_at: Option<u64>,
}

impl From<MdmEnrollmentRecord> for MdmEnrollmentSummary {
    fn from(enrollment: MdmEnrollmentRecord) -> Self {
        Self {
            udid: enrollment.udid,
            device_id: enrollment.device_id,
            topic: enrollment.topic,
            status: enrollment.status,
            enrolled_at: enrollment.enrolled_at,
            last_checkin_at: enrollment.last_checkin_at,
            checked_out_at: enrollment.checked_out_at,
        }
    }
}

/// An [`MdmCommandRecord`] without the command's payload and the device's response.
#[derive(Debug, Serialize)]
pub struct MdmCommandSummary {
    /// Unique Apple MDM `CommandUUID`.
    pub command_uuid: String,
    /// Target Apple device UDID.
    pub udid: String,
    /// Apple MDM `RequestType`.
    pub request_type: String,
    /// Lifecycle status.
    pub status: String,
    /// Moderator ID who queued this command, if any.
    pub queued_by: Option<String>,
    /// Creation timestamp.
    pub created_at: u64,
    /// Timestamp when delivered to the device.
    pub sent_at: Option<u64>,
    /// Timestamp when `Acknowledged` or `Error` was received.
    pub completed_at: Option<u64>,
}

impl From<MdmCommandRecord> for MdmCommandSummary {
    fn from(command: MdmCommandRecord) -> Self {
        Self {
            command_uuid: command.command_uuid,
            udid: command.udid,
            request_type: command.request_type,
            status: command.status,
            queued_by: command.queued_by,
            created_at: command.created_at,
            sent_at: command.sent_at,
            completed_at: command.completed_at,
        }
    }
}

/// Find an MDM enrollment and the user whose device it is linked to.
///
/// Only that user's moderators may use it, so an enrollment with no linked device is refused for everyone. One of
/// another organization is not found.
fn find_linked_enrollment(
    state: &AppState,
    moderator: &ModeratorRecord,
    udid: &str,
) -> Result<(MdmEnrollmentRecord, String), ApiError> {
    let not_found = || ApiError::NotFound(format!("MDM enrollment for UDID '{udid}' not found"));
    let enrollment = state.db.get_mdm_enrollment(udid)?.ok_or_else(not_found)?;
    let device = match enrollment.device_id.as_deref() {
        Some(device_id) => state.db.get_device(device_id)?,
        None => None,
    };
    let device = device.ok_or_else(|| {
        ApiError::Forbidden(format!(
            "MDM enrollment for UDID '{udid}' is not linked to a device; enroll it again with a new profile"
        ))
    })?;
    if !is_own_user(state, moderator, &device.user_id)? {
        return Err(not_found());
    }
    Ok((enrollment, device.user_id))
}

/// Reason recorded when the moderator who issued an unused secret may not act for the device's user any more.
const ISSUER_ROLE_ENDED: &str = "issuer_role_ended";

/// Find the enrollment secret presented by an MDM request.
///
/// Refusals are `403`. A device removes its own MDM profile when the server answers `401`, so a `401` here
/// would let a refusal end management.
fn authenticate_mdm_request(
    state: &AppState,
    query: &MdmCredentialQuery,
    now: u64,
) -> Result<MdmEnrollmentSecretRecord, ApiError> {
    let found = match (query.device_id.as_deref(), query.secret.as_deref()) {
        (Some(device_id), Some(secret)) => {
            state.db.find_mdm_enrollment_secret(secret, device_id)?
        }
        _ => None,
    };
    let Some(secret) = found else {
        state
            .refusals
            .record(&state.db, &Refusal::MdmCredentials, now)?;
        return Err(ApiError::Forbidden(
            "missing or invalid MDM enrollment secret".to_owned(),
        ));
    };
    if secret.revoked_at.is_some() {
        return Err(refuse_mdm_request(state, &secret, "secret_revoked", now)?);
    }
    Ok(secret)
}

/// Require that `secret` was bound to `udid` by an earlier `Authenticate`.
fn ensure_mdm_udid(
    state: &AppState,
    secret: &MdmEnrollmentSecretRecord,
    udid: &str,
    now: u64,
) -> Result<(), ApiError> {
    if secret.udid.as_deref() == Some(udid) {
        return Ok(());
    }
    Err(refuse_mdm_request(state, secret, "udid_mismatch", now)?)
}

/// Verify the request's `Mdm-Signature` over `body`, and return the fingerprint of the certificate that
/// signed it.
fn verify_mdm_request_signature(
    state: &AppState,
    secret: &MdmEnrollmentSecretRecord,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Result<String, ApiError> {
    let header = headers.get(MDM_SIGNATURE_HEADER).map(HeaderValue::as_bytes);
    verify_mdm_signature(header, body)
        .or_else(|error| Err(refuse_mdm_request(state, secret, error.reason(), now)?))
}

/// Require that the request was signed with the identity certificate pinned to `secret`. A secret without
/// one is pinned to this certificate.
fn ensure_mdm_signer(
    state: &AppState,
    secret: &MdmEnrollmentSecretRecord,
    certificate_sha256: &str,
    now: u64,
) -> Result<(), ApiError> {
    let pinned =
        match state
            .db
            .pin_mdm_signing_certificate(&secret.secret_hash, certificate_sha256, now)
        {
            Err(DbError::IssuerMayNotAct) => {
                return Err(refuse_mdm_request(state, secret, ISSUER_ROLE_ENDED, now)?);
            }
            other => other?,
        };
    if pinned == certificate_sha256 {
        note_contact(state, &secret.device_id, now)?;
        return Ok(());
    }
    Err(refuse_mdm_request(
        state,
        secret,
        "certificate_mismatch",
        now,
    )?)
}

/// Record that a request with a known enrollment secret was refused, and build the response.
fn refuse_mdm_request(
    state: &AppState,
    secret: &MdmEnrollmentSecretRecord,
    reason: &'static str,
    now: u64,
) -> Result<ApiError, ApiError> {
    let refusal = Refusal::MdmRequest {
        device_id: secret.device_id.clone(),
        reason,
    };
    state.refusals.record(&state.db, &refusal, now)?;
    Ok(ApiError::Forbidden(
        "MDM enrollment secret is not valid for this request".to_owned(),
    ))
}

/// `udid` as it may appear in the audit log, or `None` if it does not look like one. The device chooses
/// the text when it first authenticates.
fn audited_udid(udid: &str) -> Option<&str> {
    let plausible = udid.len() <= 64 && udid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    plausible.then_some(udid)
}

/// Handle Apple MDM Check-In requests (`PUT /api/v1/mdm/checkin`), authenticated by the enrollment secret and
/// the `Mdm-Signature` of the identity certificate pinned to it:
/// - `Authenticate`: bind the secret to the UDID and register UDID + Topic for the secret's device
/// - `TokenUpdate`: persist `PushMagic`, `Token`, and optional `UnlockToken`
/// - `CheckOut`: immediately emit `MDM_PROFILE_REMOVED` (`HIGH_TAMPER`) + dispatch Moderator alert!
///
/// # Errors
///
/// Returns [`ApiError`] if the enrollment secret is missing, invalid, bound to another UDID or not bound yet and
/// issued by a moderator who may not act for the user, the
/// `Mdm-Signature` is missing, invalid or made with another certificate than the one pinned to the secret, the
/// XML plist is malformed or missing required keys, or DB operations fail.
#[allow(clippy::too_many_lines)]
pub async fn mdm_checkin(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MdmCredentialQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix_ts();
    let secret = authenticate_mdm_request(&state, &query, now)?;
    let signer = verify_mdm_request_signature(&state, &secret, &headers, &body, now)?;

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

    match message_type {
        "Authenticate" => {
            refuse_binary_data("UDID", udid)?;
            refuse_binary_data("Topic", topic)?;
            ensure_mdm_signer(&state, &secret, &signer, now)?;
            let enrollment = match state
                .db
                .authenticate_mdm_enrollment(&secret, udid, topic, now)
            {
                Err(DbError::Conflict(_)) => {
                    return Err(refuse_mdm_request(&state, &secret, "udid_mismatch", now)?);
                }
                Err(DbError::IssuerMayNotAct) => {
                    return Err(refuse_mdm_request(&state, &secret, ISSUER_ROLE_ENDED, now)?);
                }
                other => other?,
            };
            state.db.append_audit_log(
                "device",
                &secret.device_id,
                "MDM_AUTHENTICATE",
                Some(&secret.device_id),
                &serde_json::json!({
                    "udid": audited_udid(udid),
                    "device_id": enrollment.device_id,
                }),
                now,
            )?;
            Ok(xml_plist_response(EMPTY_PLIST_XML))
        }
        "TokenUpdate" => {
            ensure_mdm_udid(&state, &secret, udid, now)?;
            ensure_mdm_signer(&state, &secret, &signer, now)?;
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
            refuse_binary_data("Topic", topic)?;
            refuse_binary_data("PushMagic", push_magic)?;
            let tokens = [Some(push_token_b64), unlock_token_b64];
            if tokens.into_iter().flatten().any(contains_image) {
                return Err(ApiError::BadRequest(
                    "MDM tokens must not contain images".to_owned(),
                ));
            }

            let enrollment = state.db.update_mdm_token(
                udid,
                topic,
                push_magic,
                push_token_b64,
                unlock_token_b64,
                now,
            )?;
            state.db.restart_mdm_pushes(udid, now)?;
            state.db.append_audit_log(
                "device",
                &secret.device_id,
                "MDM_TOKEN_UPDATE",
                Some(&secret.device_id),
                &serde_json::json!({
                    "udid": audited_udid(udid),
                    "device_id": enrollment.device_id,
                    "has_unlock_token": unlock_token_b64.is_some(),
                }),
                now,
            )?;
            Ok(xml_plist_response(EMPTY_PLIST_XML))
        }
        "CheckOut" => {
            ensure_mdm_udid(&state, &secret, udid, now)?;
            ensure_mdm_signer(&state, &secret, &signer, now)?;
            let device = state.db.get_device(&secret.device_id)?.ok_or_else(|| {
                ApiError::Internal("MDM enrollment secret has no device".to_owned())
            })?;
            let mut metadata = serde_json::json!({
                "udid": udid,
                "topic": topic,
                "source": "apple_mdm_checkout",
            });
            let _ = remove_media(&mut metadata);

            let evt = TamperEventRecord {
                id: format!("evt_{}", Uuid::new_v4().simple()),
                device_id: device.id.clone(),
                seq: device.last_heartbeat_seq,
                event_ts: now,
                received_at: now,
                severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
                kind: TamperEventKind::MdmProfileRemoved.as_str().to_owned(),
                metadata_json: serde_json::to_string(&metadata).unwrap_or_default(),
            };
            // The check-out revokes the secret, so the device could not repeat it to report the event.
            state.db.in_transaction(|tx| {
                tx.mark_mdm_checkout(udid, now)?;
                tx.insert_tamper_event(&evt)?;
                tx.set_device_deadman_state(&device.id, "degraded", None)?;
                tx.append_audit_log(
                    "device",
                    &device.id,
                    "MDM_PROFILE_REMOVED",
                    Some(&device.id),
                    &serde_json::json!({
                        "udid": audited_udid(udid),
                        "source": "apple_mdm_checkout",
                    }),
                    now,
                )
            })?;

            let _ = state
                .dispatcher
                .dispatch_for_user(
                    &state.db,
                    &device.user_id,
                    &AlertMessage::new(
                        TelemetrySeverity::HighTamper,
                        TamperEventKind::MdmProfileRemoved,
                        device.id.clone(),
                        device.user_id.clone(),
                        now,
                        &AlertDetails::None,
                    ),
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
/// Returns [`ApiError`] if the enrollment secret is missing, invalid or not bound to the UDID, the
/// `Mdm-Signature` is missing, invalid or made with another certificate than the one pinned to the secret, the
/// XML plist is invalid, or DB operations fail.
pub async fn mdm_connect(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MdmCredentialQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix_ts();
    let secret = authenticate_mdm_request(&state, &query, now)?;
    let signer = verify_mdm_request_signature(&state, &secret, &headers, &body, now)?;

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

    ensure_mdm_udid(&state, &secret, udid, now)?;
    ensure_mdm_signer(&state, &secret, &signer, now)?;

    state.db.touch_mdm_checkin(udid, now)?;
    state.db.end_mdm_push_wait(udid)?;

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
                let has_image = contains_image(xml);
                let response = if has_image { REMOVED_RESPONSE } else { xml };
                let command = state
                    .db
                    .update_mdm_command_result(cmd_uuid, udid, db_status, response, now)?;
                state.db.append_audit_log(
                    "device",
                    &secret.device_id,
                    "MDM_COMMAND_RESPONSE",
                    command.as_ref().map(|c| c.command_uuid.as_str()),
                    &serde_json::json!({
                        "udid": audited_udid(udid),
                        "status": status,
                        "known_command": command.is_some(),
                        "image_data_removed": has_image,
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

/// Require a release of the device that enough key holders signed.
fn ensure_released(state: &AppState, device_id: Option<&str>) -> Result<(), ApiError> {
    let now = state.clock.now_unix_ts();
    let released = match device_id {
        Some(device_id) => state.db.has_approved_release(device_id, now)?,
        None => false,
    };
    if !released {
        return Err(ApiError::Conflict(
            "removing a profile releases the device, so enough key holders have to sign a release first"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Moderator endpoint: enqueue an Apple MDM command (`POST /api/v1/mod/mdm/devices/{udid}/commands`), and wake the
/// device with a push if the server has a push certificate.
///
/// # Errors
///
/// Returns [`ApiError`] if unauthorized, the UDID is unknown or has no linked device, a profile is to be
/// removed without an approved release, or persistence fails.
pub async fn mod_enqueue_mdm_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(udid): Path<String>,
    Json(req): Json<EnqueueMdmCommandReq>,
) -> Result<(StatusCode, Json<MdmCommandRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let (enrollment, user_id) = find_linked_enrollment(&state, &moderator, &udid)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    if matches!(req.command, MdmCommand::RemoveProfile { .. }) {
        ensure_released(&state, enrollment.device_id.as_deref())?;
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
    // Without a push, the device fetches the command only when it checks in for another reason.
    crate::apns::wake(&state, &udid).await?;

    Ok((StatusCode::CREATED, Json(record)))
}

/// Moderator endpoint: inspect an Apple MDM enrollment and command queue (`GET /api/v1/mod/mdm/devices/{udid}`).
///
/// A role that may act for the user gets [`MdmDeviceStatusResp`]. A `viewer` gets [`MdmDeviceSummaryResp`].
///
/// # Errors
///
/// Returns [`ApiError`] if unauthorized, the UDID is unknown or has no linked device, or a DB query fails.
pub async fn mod_get_mdm_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(udid): Path<String>,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let (enrollment, user_id) = find_linked_enrollment(&state, &moderator, &udid)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;

    let has_unlock_token = enrollment.unlock_token_b64.is_some();
    let commands = state.db.list_mdm_commands(&udid, 100)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Devices)?;
    if !moderator_may_act(&state, &moderator.id, &user_id)? {
        return Ok(Json(MdmDeviceSummaryResp {
            enrollment: enrollment.into(),
            has_unlock_token,
            commands: commands.into_iter().map(Into::into).collect(),
        })
        .into_response());
    }
    Ok(Json(MdmDeviceStatusResp {
        enrollment,
        has_unlock_token,
        commands,
    })
    .into_response())
}

/// Moderator endpoint: download a `com.apple.mdm` enrollment `.mobileconfig`
/// (`GET /api/v1/mdm/enroll-profile/{device_id}`).
///
/// Each download mints a new enrollment secret and carries it in the profile's URLs. The profile is therefore
/// a credential, and the session has to be sent in a header. Unused secrets from earlier downloads for the same device stop working.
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
    let device = find_device(&state, &moderator, &device_id)?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;
    if query.sign_message == Some(false) {
        return Err(ApiError::BadRequest(
            "sign_message=false is not supported: the server refuses MDM requests without Mdm-Signature"
                .to_owned(),
        ));
    }

    let server_url = query
        .server_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://vigil.local".to_owned());
    let topic = query
        .topic
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "com.apple.mgmt.External.exokomodo-vigil".to_owned());

    let enrollment_secret = generate_random_token();
    let mut opts = MdmEnrollmentProfileOptions::supervised_defaults(
        &device.id,
        &device.name,
        &server_url,
        &enrollment_secret,
        topic,
    );
    if let Some(org) = query.organization.filter(|s| !s.trim().is_empty()) {
        opts.organization = org;
    }
    opts.access_rights = query.access_rights.unwrap_or(DEFAULT_MDM_ACCESS_RIGHTS);
    if let Some(removal_disallowed) = query.payload_removal_disallowed {
        opts.payload_removal_disallowed = removal_disallowed;
    }

    let xml = render_mdm_enrollment_mobileconfig(&opts);
    let now = state.clock.now_unix_ts();
    hand_out(&state, &headers, now, |tx| {
        tx.insert_mdm_enrollment_secret(&enrollment_secret, &device.id, &moderator.id, now)?;
        // The URLs in `opts` contain the secret, and the moderator typed the base URL and the topic.
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "MDM_ENROLL_PROFILE_GENERATED",
            Some(&device.id),
            &serde_json::json!({ "access_rights": opts.access_rights }),
            now,
        )
    })?;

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
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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
