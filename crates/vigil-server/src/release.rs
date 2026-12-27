//! Collects the signatures of key holders for releases and key holder changes, and hands complete ones to
//! the device.
//!
//! The server only collects. The device pins the key holders and checks every signature itself, so nothing
//! here can release it.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, CosignedKind, KeyHolderChange, ModeratorPublicKey, ReleaseError,
    ReleaseGrant, ReleaseKeyHolders, TamperEventKind, TelemetrySeverity,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_device_request, authenticate_moderator, ensure_may_still_act,
    ensure_moderator_assigned, ensure_moderator_signing_role, moderator_may_act, record_view,
    requested_ttl,
};
use crate::db::{
    DeviceRecord, KEY_HOLDERS_ACTION, ModeratorRecord, QuorumApprovalRecord, QuorumRequestRecord,
    QuorumRequestWithApprovals, RELEASE_ACTION, RecordKind, TamperEventRecord, WriteTransaction,
    cosigned_kind, is_complete,
};
use crate::notify::{AlertDetails, AlertKind, AlertMessage, NoticeKind};

/// Default time in which the other key holders have to sign (24 hours).
const DEFAULT_QUORUM_TTL_SECS: u64 = 86_400;

/// Longest time a moderator may ask for (7 days). The others may be away for some days, but an approval
/// should reflect the present situation.
const MAX_QUORUM_TTL_SECS: u64 = 7 * 86_400;

/// The routes of this module.
pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/devices/{id}/unenroll-quorum",
            post(mod_open_release),
        )
        .route(
            "/api/v1/mod/devices/{id}/key-holders",
            get(mod_key_holders).post(mod_open_key_holder_change),
        )
        .route("/api/v1/mod/quorum", get(mod_list_quorum))
        .route("/api/v1/mod/quorum/{id}/approve", post(mod_approve_quorum))
        .route("/api/v1/release/sync", post(device_release_sync))
        .route("/api/v1/device/release/sync", post(device_release_sync))
}

impl From<ReleaseError> for ApiError {
    fn from(err: ReleaseError) -> Self {
        let message = err.to_string();
        match err {
            ReleaseError::DuplicateSigner(_)
            | ReleaseError::UnknownSigner(_)
            | ReleaseError::NotEnoughSignatures { .. }
            | ReleaseError::NewHolderDidNotSign(_)
            | ReleaseError::VersionMismatch { .. }
            | ReleaseError::OnlyOneHolder
            | ReleaseError::Waiting { .. } => Self::Conflict(message),
            ReleaseError::NotAnEnvelope(_)
            | ReleaseError::Crypto(_)
            | ReleaseError::DeviceMismatch
            | ReleaseError::ThresholdTooLow { .. }
            | ReleaseError::OutsideValidity { .. }
            | ReleaseError::ValidTooLong
            | ReleaseError::InvalidHolders(_) => Self::BadRequest(message),
        }
    }
}

#[derive(Debug, Deserialize)]
struct OpenRequestReq {
    /// The message with the caller's signature.
    envelope: CosignedEnvelope,
    ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ApproveReq {
    /// The message with the caller's signature. The payload is the one of the request.
    envelope: CosignedEnvelope,
}

#[derive(Debug, Serialize)]
struct QuorumActionResp {
    quorum: QuorumRequestRecord,
    approvals: Vec<QuorumApprovalRecord>,
    /// The message with every signature that counts so far. The next key holder adds one to it.
    envelope: CosignedEnvelope,
}

/// What a signed message says, after it was checked against the key holders.
struct Checked {
    reason: String,
    /// Signatures it needs in all.
    needed: usize,
    /// The caller's signature.
    signature: String,
}

/// A checked message that a moderator sent in.
struct Submission<'a> {
    moderator: &'a ModeratorRecord,
    kind: CosignedKind,
    envelope: &'a CosignedEnvelope,
    checked: Checked,
    holders: &'a ReleaseKeyHolders,
}

/// Check everything about `envelope` that does not depend on the other signatures.
fn check_message(
    kind: CosignedKind,
    envelope: &CosignedEnvelope,
    holders: &ReleaseKeyHolders,
    device_id: &str,
    moderator: &ModeratorRecord,
    now: u64,
) -> Result<Checked, ApiError> {
    let key = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let signature = envelope
        .verified_signature_of(kind, &key)?
        .signature_ed25519
        .clone();
    let threshold = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
    let (reason, needed, may_sign) = match kind {
        CosignedKind::Release => {
            let release = ReleaseGrant::read_unverified(envelope)?;
            release.check_terms(holders, device_id, now)?;
            (
                release.reason,
                threshold(release.threshold),
                holders.keys().contains(&key),
            )
        }
        CosignedKind::KeyHolders => {
            let change = KeyHolderChange::read_unverified(envelope)?;
            let keys = change.check_terms(holders, device_id, now)?;
            let added = keys.iter().filter(|k| !holders.keys().contains(k)).count();
            (
                change.reason,
                threshold(holders.threshold()).min(holders.keys().len()) + added,
                holders.keys().contains(&key) || keys.contains(&key),
            )
        }
    };
    if !may_sign {
        return Err(ReleaseError::UnknownSigner(key.key_id().to_owned()).into());
    }
    Ok(Checked {
        reason,
        needed,
        signature,
    })
}

fn unknown_holders() -> ApiError {
    ApiError::Conflict(
        "this device has not reported its release key holders; update its client first".to_owned(),
    )
}

/// The device, if the caller may act for its user.
fn device_to_act_on(
    state: &AppState,
    moderator: &ModeratorRecord,
    device_id: &str,
) -> Result<DeviceRecord, ApiError> {
    let device = state
        .db
        .get_device(device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(state, &moderator.id, &device.user_id)?;
    if device.unenrolled_at.is_some() {
        return Err(ApiError::Conflict(format!(
            "device {device_id} is already released"
        )));
    }
    Ok(device)
}

const fn audit_actions(kind: CosignedKind) -> [&'static str; 3] {
    match kind {
        CosignedKind::Release => [
            "UNENROLL_QUORUM_REQUESTED",
            "UNENROLL_QUORUM_NOT_COMPLETED",
            "UNENROLL_QUORUM_APPROVED",
        ],
        CosignedKind::KeyHolders => [
            "KEY_HOLDER_CHANGE_REQUESTED",
            "KEY_HOLDER_CHANGE_NOT_COMPLETED",
            "KEY_HOLDER_CHANGE_APPROVED",
        ],
    }
}

async fn mod_open_release(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<OpenRequestReq>,
) -> Result<(StatusCode, Json<QuorumActionResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let opened = open_request(&state, &moderator, &device_id, CosignedKind::Release, &req)?;
    let quorum = &opened.1.quorum;
    announce(
        &state,
        NoticeKind::ReleaseRequested,
        quorum,
        quorum.created_at,
    )
    .await;
    Ok(opened)
}

async fn mod_open_key_holder_change(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<OpenRequestReq>,
) -> Result<(StatusCode, Json<QuorumActionResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let opened = open_request(
        &state,
        &moderator,
        &device_id,
        CosignedKind::KeyHolders,
        &req,
    )?;
    announce(
        &state,
        NoticeKind::KeyHolderChangeRequested,
        &opened.1.quorum,
        opened.1.quorum.created_at,
    )
    .await;
    Ok(opened)
}

/// Tell the user's moderators about `quorum`. The alert does not say why it was asked for.
async fn announce(state: &AppState, kind: NoticeKind, quorum: &QuorumRequestRecord, now: u64) {
    let alert = holders_alert(
        TelemetrySeverity::Warn,
        kind.into(),
        &quorum.device_id,
        &quorum.user_id,
        now,
    );
    let _ = state
        .dispatcher
        .dispatch_for_user(&state.db, &quorum.user_id, &alert)
        .await;
}

fn holders_alert(
    severity: TelemetrySeverity,
    kind: AlertKind,
    device_id: &str,
    user_id: &str,
    now: u64,
) -> AlertMessage {
    AlertMessage::new(severity, kind, device_id, user_id, now, &AlertDetails::None)
}

fn open_request(
    state: &AppState,
    moderator: &ModeratorRecord,
    device_id: &str,
    kind: CosignedKind,
    req: &OpenRequestReq,
) -> Result<(StatusCode, Json<QuorumActionResp>), ApiError> {
    let device = device_to_act_on(state, moderator, device_id)?;
    let ttl = requested_ttl(req.ttl_secs, DEFAULT_QUORUM_TTL_SECS, MAX_QUORUM_TTL_SECS)?.max(60);
    let now = state.clock.now_unix_ts();
    let resp = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        let holders = tx.key_holders(&device.id)?.ok_or_else(unknown_holders)?;
        let checked = check_message(kind, &req.envelope, &holders, &device.id, moderator, now)?;
        let quorum = QuorumRequestRecord {
            id: format!("qrm_{}", Uuid::new_v4().simple()),
            device_id: device.id.clone(),
            user_id: device.user_id.clone(),
            action: match kind {
                CosignedKind::Release => RELEASE_ACTION,
                CosignedKind::KeyHolders => KEY_HOLDERS_ACTION,
            }
            .to_owned(),
            reason: checked.reason.clone(),
            requested_by: moderator.id.clone(),
            required_approvals: u32::try_from(checked.needed).unwrap_or(u32::MAX),
            status: "pending".to_owned(),
            grant_id: None,
            created_at: now,
            expires_at: now.saturating_add(ttl),
            resolved_at: None,
        };
        tx.create_quorum_request(&quorum)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            audit_actions(kind)[0],
            Some(&quorum.id),
            &serde_json::json!({
                "device_id": device.id,
                "required_approvals": quorum.required_approvals,
            }),
            now,
        )?;
        let submission = Submission {
            moderator,
            kind,
            envelope: &req.envelope,
            checked,
            holders: &holders,
        };
        add_signature(tx, quorum, submission, now)
    })?;
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn mod_approve_quorum(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(quorum_id): Path<String>,
    Json(req): Json<ApproveReq>,
) -> Result<Json<QuorumActionResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let quorum = state
        .db
        .get_quorum_request(&quorum_id)?
        .ok_or_else(|| ApiError::NotFound(format!("quorum request {quorum_id} not found")))?;
    let device = device_to_act_on(&state, &moderator, &quorum.device_id)?;

    let now = state.clock.now_unix_ts();
    if quorum.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "quorum request {quorum_id} is already {}",
            quorum.status
        )));
    }
    if now > quorum.expires_at {
        state
            .db
            .resolve_quorum_request(&quorum_id, "expired", None, now)?;
        return Err(ApiError::Conflict(format!(
            "quorum request {quorum_id} has expired"
        )));
    }
    let kind = cosigned_kind(&quorum.action).ok_or_else(|| {
        ApiError::Internal(format!("quorum request {quorum_id} has an unknown action"))
    })?;

    let resp = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        let holders = tx.key_holders(&device.id)?.ok_or_else(unknown_holders)?;
        let Some(before) = tx.collected_signatures(&quorum)? else {
            return Err(ApiError::Conflict(format!(
                "quorum request {quorum_id} has no signature; open a new one"
            )));
        };
        if req.envelope.payload_jcs != before.envelope.payload_jcs {
            return Err(ApiError::BadRequest(
                "the signed payload is not the one of this request".to_owned(),
            ));
        }
        let checked = check_message(kind, &req.envelope, &holders, &device.id, &moderator, now)?;
        let submission = Submission {
            moderator: &moderator,
            kind,
            envelope: &req.envelope,
            checked,
            holders: &holders,
        };
        add_signature(tx, quorum, submission, now)
    })?;
    if kind == CosignedKind::Release && resp.quorum.status == "approved" {
        announce(&state, NoticeKind::ReleaseSigned, &resp.quorum, now).await;
    }
    Ok(Json(resp))
}

/// Store the caller's signature, and approve the request if the device would accept the message now.
fn add_signature(
    tx: &WriteTransaction<'_>,
    mut quorum: QuorumRequestRecord,
    submission: Submission<'_>,
    now: u64,
) -> Result<QuorumActionResp, ApiError> {
    let Submission {
        moderator,
        kind,
        envelope: signed,
        checked,
        holders,
    } = submission;
    let approvals = tx.add_quorum_approval(&QuorumApprovalRecord {
        quorum_id: quorum.id.clone(),
        moderator_id: moderator.id.clone(),
        moderator_key_id: moderator.signing_key_id.clone(),
        grant_payload_jcs: Some(signed.payload_jcs.clone()),
        signature_b64: Some(checked.signature),
        approved_at: now,
    })?;
    let collected = tx
        .collected_signatures(&quorum)?
        .ok_or_else(|| ApiError::Internal("the signature was not stored".to_owned()))?;
    let complete = is_complete(kind, &collected.envelope, holders, &quorum.device_id, now)?;
    let [_, not_completed, approved] = audit_actions(kind);
    if complete {
        tx.resolve_quorum_request(&quorum.id, "approved", now)?;
        "approved".clone_into(&mut quorum.status);
        quorum.resolved_at = Some(now);
    }
    if complete || approvals.len() > 1 {
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            if complete { approved } else { not_completed },
            Some(&quorum.device_id),
            &serde_json::json!({
                "quorum_id": quorum.id,
                "required_approvals": checked.needed,
                "counted_approvers": collected.counted,
                "lapsed_approvers": collected.lapsed,
            }),
            now,
        )?;
    }
    Ok(QuorumActionResp {
        quorum,
        approvals,
        envelope: collected.envelope,
    })
}

/// One entry of `GET /api/v1/mod/quorum`. The caller's role for the entry's user decides its form.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum QuorumListEntry {
    /// For a role that may act for the user.
    Full {
        #[serde(flatten)]
        item: QuorumRequestWithApprovals,
        /// The message with every signature that counts so far.
        envelope: Option<CosignedEnvelope>,
    },
    /// For a `viewer`.
    ReadOnly {
        request: QuorumRequestRecord,
        approvals: Vec<QuorumApprovalSummary>,
    },
}

/// A quorum approval without the signature.
#[derive(Debug, Serialize)]
struct QuorumApprovalSummary {
    quorum_id: String,
    moderator_id: String,
    moderator_key_id: String,
    approved_at: u64,
}

impl From<QuorumApprovalRecord> for QuorumApprovalSummary {
    fn from(approval: QuorumApprovalRecord) -> Self {
        Self {
            quorum_id: approval.quorum_id,
            moderator_id: approval.moderator_id,
            moderator_key_id: approval.moderator_key_id,
            approved_at: approval.approved_at,
        }
    }
}

async fn mod_list_quorum(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<QuorumListEntry>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let mut entries = Vec::new();
    for item in state.db.list_quorum_requests_for_moderator(&moderator.id)? {
        let may_act = moderator_may_act(&state, &moderator.id, &item.request.user_id)?;
        entries.push(if may_act {
            let collected = state.db.collected_signatures(&item.request)?;
            QuorumListEntry::Full {
                item,
                envelope: collected.map(|c| c.envelope),
            }
        } else {
            QuorumListEntry::ReadOnly {
                request: item.request,
                approvals: item.approvals.into_iter().map(Into::into).collect(),
            }
        });
    }
    record_view(&state, &moderator.id, None, RecordKind::Requests)?;
    Ok(Json(entries))
}

/// Who can release a device, as the device last reported it.
#[derive(Debug, Serialize)]
pub(crate) struct ReleaseKeyStatus {
    device_id: String,
    /// When the device last reported its key holders. `None` if it never did.
    reported_at: Option<u64>,
    /// Version of the set. The next change has the next one.
    version: u64,
    /// Signatures that a release needs.
    threshold: u32,
    /// Base64url public keys of the key holders. Empty if the server does not know them.
    holders: Vec<String>,
    /// The device accepts no release before this time.
    release_not_before: u64,
}

/// What the server knows about the key holders of `device_id`.
fn release_key_status(state: &AppState, device_id: &str) -> Result<ReleaseKeyStatus, ApiError> {
    let reported = state.db.reported_key_holders(device_id)?;
    let reported_at = reported.as_ref().map(|r| r.reported_at);
    let holders = match reported {
        Some(reported) => Some(reported.holders),
        None => state.db.key_holders(device_id)?,
    };
    Ok(ReleaseKeyStatus {
        device_id: device_id.to_owned(),
        reported_at,
        version: holders.as_ref().map_or(0, ReleaseKeyHolders::version),
        threshold: holders.as_ref().map_or(0, ReleaseKeyHolders::threshold),
        release_not_before: holders
            .as_ref()
            .map_or(0, ReleaseKeyHolders::release_not_before),
        holders: holders.map_or_else(Vec::new, |h| {
            h.keys()
                .iter()
                .map(ModeratorPublicKey::to_base64url)
                .collect()
        }),
    })
}

/// What the server knows about the key holders of each device that is not released.
pub(crate) fn release_keys_of_enrolled(
    state: &AppState,
    devices: &[DeviceRecord],
) -> Result<Vec<ReleaseKeyStatus>, ApiError> {
    devices
        .iter()
        .filter(|device| device.unenrolled_at.is_none())
        .map(|device| release_key_status(state, &device.id))
        .collect()
}

async fn mod_key_holders(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<ReleaseKeyStatus>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    let status = release_key_status(&state, &device.id)?;
    record_view(
        &state,
        &moderator.id,
        Some(&device.user_id),
        RecordKind::Devices,
    )?;
    Ok(Json(status))
}

#[derive(Debug, Serialize)]
struct ReleaseSyncResp {
    key_holder_change: Option<CosignedEnvelope>,
    release: Option<CosignedEnvelope>,
}

/// A device says which key holders it pinned, and gets what they signed for it.
async fn device_release_sync(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Json<ReleaseSyncResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    if device.unenrolled_at.is_some() {
        return Err(ApiError::Forbidden("device is unenrolled".to_owned()));
    }
    let holders: ReleaseKeyHolders = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid key holders: {e}")))?;
    if holders.version() == 0 {
        return Err(ApiError::BadRequest(
            "a device starts with version 1 of the key holders".to_owned(),
        ));
    }

    let now = state.clock.now_unix_ts();
    let (resp, alert) = state.db.in_transaction(|tx| {
        let before = tx.record_reported_holders(&device.id, &holders, now)?;
        let alert = if before.as_ref() == Some(&holders) {
            None
        } else {
            note_new_holders(tx, &device, before.as_ref(), &holders, now)?
        };
        let change = tx.approved_key_holder_change(&device.id, &holders, now)?;
        let release = tx.approved_release(&device.id, None, now)?;
        let release_id = release.as_ref().map(|(_, grant)| grant.release_id.as_str());
        tx.record_release_handover(&device.id, release_id, now)?;
        let resp = ReleaseSyncResp {
            key_holder_change: change.map(|(envelope, _)| envelope),
            release: release.map(|(envelope, _)| envelope),
        };
        Ok::<_, ApiError>((resp, alert))
    })?;
    if let Some(alert) = alert {
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, &device.user_id, &alert)
            .await;
    }
    Ok(Json(resp))
}

/// Record that a device reports key holders it did not report before, and return the alert that calls for.
///
/// Without an approved change behind it, the device did something the key holders did not sign.
fn note_new_holders(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    before: Option<&ReleaseKeyHolders>,
    after: &ReleaseKeyHolders,
    now: u64,
) -> Result<Option<AlertMessage>, ApiError> {
    let expected = match before {
        Some(before) => tx.approved_change_leads_to(&device.id, before, after)?,
        None => true,
    };
    tx.append_audit_log(
        "device",
        &device.id,
        "RELEASE_KEYS_REPORTED",
        Some(&device.id),
        &serde_json::json!({
            "version": after.version(),
            "threshold": after.threshold(),
            "key_ids": after.keys().iter().map(ModeratorPublicKey::key_id).collect::<Vec<_>>(),
            "expected": expected,
        }),
        now,
    )?;
    if before.is_none() {
        return Ok(None);
    }
    let alert =
        |severity, kind: AlertKind| holders_alert(severity, kind, &device.id, &device.user_id, now);
    if expected {
        return Ok(Some(alert(
            TelemetrySeverity::Warn,
            NoticeKind::ReleaseKeysChanged.into(),
        )));
    }
    tx.insert_tamper_event(&TamperEventRecord {
        id: format!("evt_{}", Uuid::new_v4().simple()),
        device_id: device.id.clone(),
        seq: device.last_heartbeat_seq,
        event_ts: now,
        received_at: now,
        severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
        kind: TamperEventKind::PolicyRollbackAttempt.as_str().to_owned(),
        metadata_json: serde_json::json!({
            "reason": "release_keys_changed_without_approval",
            "version": after.version(),
        })
        .to_string(),
    })?;
    Ok(Some(alert(
        TelemetrySeverity::HighTamper,
        TamperEventKind::PolicyRollbackAttempt.into(),
    )))
}
