//! Secret profiles of devices on the [DNS gateway](crate::dns_gateway).
//!
//! A moderator who may act for a user makes a profile for one of the user's devices. The server answers
//! `/dns-query/{profile_id}` with the policy in force for that device, and counts each query as activity of the
//! device, which [`GatewayWitness`] compares with its heartbeats. The ID in the address is the only proof of the
//! device, so it is 256 random bits, shown once when it is made, and stored as a hash only.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{ModeratorPublicKey, PolicyBundle, verify_policy_with_unlisted_sites};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_may_still_act, ensure_moderator_assigned,
    ensure_moderator_signing_role, find_device, record_view,
};
use crate::db::{DbError, DeviceRecord, GatewayProfileRecord, RecordKind};
use crate::dns_gateway::{
    GatewayProfile, GatewayWitness, new_secret_profile_id, secret_profile_hash,
};

/// Shortest grace for the check that a device which sends heartbeats also uses its profile.
pub const MIN_WITNESS_GRACE_SECS: u64 = 300;

/// Longest such grace: a week.
pub const MAX_WITNESS_GRACE_SECS: u64 = 7 * 86_400;

/// The largest body that making or rotating a profile accepts. `{"witness_grace_sec":604800}`
/// is 28 bytes; anything much longer is refused before it is read.
const MAX_ISSUE_BODY_BYTES: usize = 256;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/devices/{device_id}/dns-profiles",
            get(mod_list_profiles)
                .post(mod_create_profile)
                .delete(mod_revoke_profile)
                .layer(DefaultBodyLimit::max(MAX_ISSUE_BODY_BYTES)),
        )
        .route(
            "/api/v1/mod/devices/{device_id}/dns-profiles/rotate",
            post(mod_rotate_profile).layer(DefaultBodyLimit::max(MAX_ISSUE_BODY_BYTES)),
        )
}

/// What a moderator may ask for when making a profile.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueRequest {
    /// If set, the device is also reported when it sends heartbeats but no queries for this long.
    witness_grace_sec: Option<u64>,
}

/// A profile that was just made, with its secret address. This is the only answer that has it.
#[derive(Debug, Serialize)]
struct IssuedProfile {
    profile: GatewayProfileRecord,
    /// The path to configure as the device's DNS-over-HTTPS resolver. It contains the secret ID.
    doh_path: String,
    /// The whole address, if the operator set the server's public address.
    doh_url: Option<String>,
    witness_grace_sec: Option<u64>,
}

/// The profiles of a device and what the gateway saw of it. No secret.
#[derive(Debug, Serialize)]
struct ProfileList {
    profiles: Vec<GatewayProfileRecord>,
    /// Whether the device is reported when it sends heartbeats but no queries.
    witness_checked: bool,
    witness_grace_sec: Option<u64>,
    /// When the gateway last answered a query of the device. `None` if it never did, or nothing records it.
    last_dns_query_at: Option<u64>,
}

async fn mod_list_profiles(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ProfileList>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = find_device(&state, &moderator, &device_id)?;
    ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    let profiles = state.db.gateway_profiles_of(&device.id)?;
    let witness = state.db.get_gateway_witness(&device.id)?;
    record_view(
        &state,
        &moderator.id,
        Some(&device.user_id),
        RecordKind::Devices,
    )?;
    let witness_checked = witness.as_ref().is_some_and(|w| w.home_enrolled);
    Ok(Json(ProfileList {
        profiles,
        witness_checked,
        witness_grace_sec: witness
            .as_ref()
            .filter(|w| w.home_enrolled)
            .map(|w| w.grace_sec),
        last_dns_query_at: witness.and_then(|w| w.last_dns_query_at),
    }))
}

async fn mod_create_profile(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    issue(&state, &headers, &device_id, &body, false)
}

async fn mod_rotate_profile(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    issue(&state, &headers, &device_id, &body, true)
}

/// Read what a moderator asked for, once they are known to be allowed to ask.
///
/// No body, or JSON `null`, means the defaults. A body has to be small, declared as JSON, one object with
/// no field but `witness_grace_sec`, and a grace inside the limits.
fn parse_issue_request(headers: &HeaderMap, body: &[u8]) -> Result<IssueRequest, ApiError> {
    if body.is_empty() {
        return Ok(IssueRequest::default());
    }
    if body.len() > MAX_ISSUE_BODY_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "a request is at most {MAX_ISSUE_BODY_BYTES} bytes"
        )));
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(ApiError::BadRequest(
            "a request body must have Content-Type application/json".to_owned(),
        ));
    }
    let json = body.trim_ascii();
    if json == b"null" {
        return Ok(IssueRequest::default());
    }
    // serde would also fill the struct from an array, so only an object gets that far.
    if !json.starts_with(b"{") {
        return Err(ApiError::BadRequest(
            "a request body must be a JSON object".to_owned(),
        ));
    }
    let Json(request) = Json::<IssueRequest>::from_bytes(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid request: {}", e.body_text())))?;
    if let Some(grace) = request.witness_grace_sec
        && !(MIN_WITNESS_GRACE_SECS..=MAX_WITNESS_GRACE_SECS).contains(&grace)
    {
        return Err(ApiError::BadRequest(format!(
            "witness_grace_sec must be from {MIN_WITNESS_GRACE_SECS} to {MAX_WITNESS_GRACE_SECS}"
        )));
    }
    Ok(request)
}

/// Make a profile for a device, in place of the one in use if `rotate`.
fn issue(
    state: &AppState,
    headers: &HeaderMap,
    device_id: &str,
    body: &[u8],
    rotate: bool,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(state, headers)?;
    let device = find_device(state, &moderator, device_id)?;
    ensure_moderator_signing_role(state, &moderator.id, &device.user_id)?;
    ensure_enrolled(&device)?;
    let request = parse_issue_request(headers, body)?;

    let now = state.clock.now_unix_ts();
    let secret = new_secret_profile_id();
    let profile = GatewayProfileRecord {
        id: format!("gwp_{}", Uuid::new_v4().simple()),
        device_id: device.id.clone(),
        secret_hash: secret_profile_hash(&secret)
            .ok_or_else(|| ApiError::Internal("a new profile ID is not secret".to_owned()))?,
        created_at: now,
        revoked_at: None,
    };
    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        let previous = tx.revoke_gateway_profile(&device.id, now)?;
        let (action, details) = match (rotate, previous) {
            (true, Some(previous)) => (
                "GATEWAY_PROFILE_ROTATED",
                serde_json::json!({
                    "profile_id": profile.id,
                    "previous_profile_id": previous.id,
                    "witness_grace_sec": request.witness_grace_sec,
                }),
            ),
            (false, None) => (
                "GATEWAY_PROFILE_CREATED",
                serde_json::json!({
                    "profile_id": profile.id,
                    "witness_grace_sec": request.witness_grace_sec,
                }),
            ),
            (true, None) => {
                return Err(ApiError::Conflict(
                    "the device has no DNS profile in use to replace; create one".to_owned(),
                ));
            }
            (false, Some(_)) => {
                return Err(ApiError::Conflict(
                    "the device has a DNS profile in use; rotate or revoke it".to_owned(),
                ));
            }
        };
        tx.insert_gateway_profile(&profile, request.witness_grace_sec)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            action,
            Some(&device.id),
            &details,
            now,
        )?;
        Ok::<_, ApiError>(())
    })?;
    // The profile is stored, so the secret must reach the moderator. The next sweep serves it if this fails.
    if let Err(err) = sync_device(state, &device.id) {
        tracing::error!(error = %err, "a new DNS profile could not be served yet");
    }

    let doh_path = format!("/dns-query/{secret}");
    let issued = IssuedProfile {
        profile,
        doh_url: state
            .public_address
            .as_ref()
            .map(|address| format!("{}{doh_path}", address.origin())),
        doh_path,
        witness_grace_sec: request.witness_grace_sec,
    };
    let mut response = (StatusCode::CREATED, Json(issued)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn mod_revoke_profile(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<GatewayProfileRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = find_device(&state, &moderator, &device_id)?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;
    let now = state.clock.now_unix_ts();
    let revoked = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        let revoked = tx
            .revoke_gateway_profile(&device.id, now)?
            .ok_or_else(|| ApiError::NotFound("the device has no DNS profile in use".to_owned()))?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "GATEWAY_PROFILE_REVOKED",
            Some(&device.id),
            &serde_json::json!({ "profile_id": revoked.id }),
            now,
        )?;
        Ok::<_, ApiError>(revoked)
    })?;
    // It must stop working now, not at the next sweep.
    state.gateway.remove_device_profiles(&device.id);
    Ok(Json(revoked))
}

fn ensure_enrolled(device: &DeviceRecord) -> Result<(), ApiError> {
    if device.unenrolled_at.is_some() || device.deadman_state == "unenrolled" {
        return Err(ApiError::Conflict(
            "the device was released, so it gets no DNS profile".to_owned(),
        ));
    }
    Ok(())
}

/// Serve the profile in use of one device with the policy in force for it, or stop serving it if it has none, was
/// released, or its policy does not verify.
///
/// # Errors
///
/// Returns [`DbError`] if a query fails. The gateway then keeps what it served before.
pub fn sync_device(state: &AppState, device_id: &str) -> Result<(), DbError> {
    let profile = state.db.gateway_profile_in_use(device_id)?;
    let device = state.db.get_device(device_id)?;
    let (Some(profile), Some(device)) = (profile, device) else {
        state.gateway.remove_device_profiles(device_id);
        return Ok(());
    };
    if ensure_enrolled(&device).is_err() {
        state.gateway.remove_device_profiles(device_id);
        return Ok(());
    }
    match gateway_profile_for(state, &device)? {
        Some(served) => state
            .gateway
            .register_device_profile(profile.secret_hash, served),
        None => state.gateway.remove_device_profiles(device_id),
    }
    Ok(())
}

/// Serve every profile in use, and no other. The binary calls this at start and at every sweep, so that a change
/// of policy or list that a route did not pass on is served within one sweep.
///
/// # Errors
///
/// Returns the first [`DbError`]. The other devices are still synced.
pub fn sync_all(state: &AppState) -> Result<(), DbError> {
    let in_use = state.db.gateway_profiles_in_use()?;
    let kept: BTreeSet<&str> = in_use.iter().map(|p| p.device_id.as_str()).collect();
    for device_id in state.gateway.devices_with_profiles() {
        if !kept.contains(device_id.as_str()) {
            state.gateway.remove_device_profiles(&device_id);
        }
    }
    let mut result = Ok(());
    for profile in &in_use {
        if let Err(err) = sync_device(state, &profile.device_id) {
            tracing::error!(error = %err, "a DNS profile of a device could not be synced");
            result = result.and(Err(err));
        }
    }
    result
}

/// [`sync_all`], at start or after something changed that the profiles use, such as a policy or a list. An error is
/// logged, and the next sweep tries again.
pub fn resync(state: &AppState) {
    if let Err(err) = sync_all(state) {
        tracing::error!(error = %err, "DNS profiles of devices could not be synced");
    }
}

/// The profile to serve for a device: its policy in force, as the device itself would verify it, and the list that
/// the policy names. A device without a policy gets the gateway's default policy. `None` if the policy in force does
/// not verify, so that nothing looser is served in its place.
fn gateway_profile_for(
    state: &AppState,
    device: &DeviceRecord,
) -> Result<Option<GatewayProfile>, DbError> {
    let policy = match state
        .db
        .get_latest_policy(&device.user_id, Some(&device.id))?
    {
        None => state.gateway.default_policy(),
        Some(record) => {
            let Some(policy) = verified_policy(state, device, &record.to_envelope())? else {
                tracing::error!(
                    device_id = %device.id,
                    "the policy in force for a device does not verify; its DNS profile is not served"
                );
                return Ok(None);
            };
            policy
        }
    };
    let list = match policy.categories.list_to_fetch() {
        None => None,
        Some(digest) => match state.db.category_list(&device.user_id, &digest)? {
            Some(uploaded) => Some(uploaded),
            None => state.db.fetched_list_bytes(&digest)?,
        },
    };
    let mut served = GatewayProfile::new(policy).with_device_id(device.id.clone());
    // Without the list, the gateway refuses the names the policy would check against it.
    if let Some(list) = list {
        served = served.with_blocklist(list);
    }
    Ok(Some(served))
}

fn verified_policy(
    state: &AppState,
    device: &DeviceRecord,
    envelope: &vigil_core::SignedEnvelope,
) -> Result<Option<PolicyBundle>, DbError> {
    let Some(pk) = state.db.moderator_signing_pk(&envelope.moderator_key_id)? else {
        return Ok(None);
    };
    let Ok(pk) = ModeratorPublicKey::from_base64url(&pk) else {
        return Ok(None);
    };
    let Ok(verified) = verify_policy_with_unlisted_sites(envelope, &pk) else {
        return Ok(None);
    };
    let policy = verified.policy;
    let for_device = policy.device_id.as_deref().is_none_or(|id| id == device.id);
    Ok((policy.user_id == device.user_id && for_device).then_some(policy))
}

/// One step of the sweep: sync the profiles, then run both checks of [`GatewayWitness`].
///
/// # Errors
///
/// Returns the first [`DbError`]. Each part runs even if one before it failed.
pub async fn sweep(state: &AppState) -> Result<(), DbError> {
    let synced = sync_all(state);
    let missing = GatewayWitness::sweep(state).await.map(|_| ());
    if let Err(err) = &missing {
        tracing::error!(error = %err, "the check for devices silent on the DNS gateway failed");
    }
    let used = GatewayWitness::sweep_used_while_silent(state)
        .await
        .map(|_| ());
    if let Err(err) = &used {
        tracing::error!(error = %err, "the check for silent devices using the DNS gateway failed");
    }
    synced.and(missing).and(used)
}
