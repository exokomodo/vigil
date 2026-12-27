//! What new rules would loosen and tighten for each device, for a moderator who has not published them yet.
//!
//! The signature stays out of it: nobody could give a policy without one to a device.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vigil_core::{
    PolicyBundle, PolicyChange, check_policy_limits, policy_changes, unknown_settings,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, check_version_step, ensure_moderator_signing_role,
    record_view,
};
use crate::db::{DeviceRecord, PolicyRecord, RecordKind};

/// Most curfews in a policy to compare. Their hours are compared minute by minute.
const MAX_CURFEWS: usize = 256;

/// Most denied categories in a policy to compare.
const MAX_CATEGORIES: usize = 256;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/policies/compare", post(mod_compare_policy))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComparePolicyReq {
    /// The signed policy without its signature.
    policy: Value,
}

#[derive(Debug, Serialize)]
struct ComparePolicyResp {
    comparisons: Vec<PolicyComparison>,
    /// Devices that take policies from another moderator's key only, so that this one does not reach them.
    other_key_device_ids: Vec<String>,
    /// Whether the server has the list of sites that the new policy names for its denied categories, so that nobody has to
    /// upload it. Null if the policy names none.
    has_category_list: Option<bool>,
}

/// The new policy next to the one that the server gives to some devices.
#[derive(Debug, Serialize)]
struct PolicyComparison {
    /// The devices. Empty if the user has none yet.
    device_ids: Vec<String>,
    /// Those of them that did not report using the older policy, so that their present one was not compared.
    not_in_use_device_ids: Vec<String>,
    /// Version of the older policy. `None` if there is none.
    version: Option<u64>,
    /// Whether the new policy has no higher version, so that the devices keep the older one.
    is_outdated: bool,
    changes: Vec<PolicyChange>,
    /// Settings of either policy that this server does not know and so did not compare.
    not_compared: Vec<String>,
}

/// Devices with the same policy, and that policy.
struct Baseline {
    devices: Vec<DeviceRecord>,
    policy: Option<PolicyRecord>,
}

async fn mod_compare_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ComparePolicyReq>,
) -> Result<Json<ComparePolicyResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let (new, unknown) = read(&body.policy)
        .map_err(|e| ApiError::BadRequest(format!("this is not a policy: {e}")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &new.user_id)?;
    check_policy_limits(&new).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    check_version_step(&state, &new, &moderator.signing_key_id)?;
    if is_too_long(&new) {
        return Err(too_long());
    }

    let mut devices = state.db.list_devices_for_user(&new.user_id)?;
    if let Some(wanted) = &new.device_id {
        devices.retain(|device| device.id == *wanted);
        if devices.is_empty() {
            return Err(ApiError::Forbidden(
                "the policy's device does not belong to the policy's user".to_owned(),
            ));
        }
    }
    devices.retain(|device| device.unenrolled_at.is_none() && !device.is_setup_closed());
    let user_id = new.user_id.clone();
    let (baselines, other_key_device_ids) =
        baselines(&state, &user_id, devices, &moderator.signing_key_id)?;

    let list = new.categories.list_to_fetch();
    let has_category_list = list
        .map(|sha256| state.db.has_list_for(&user_id, &sha256))
        .transpose()?;

    let comparisons = tokio::task::spawn_blocking(move || {
        let baselines = baselines.into_iter();
        baselines
            .map(|baseline| compare(&baseline, &new, &unknown))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|_| ApiError::Internal("comparing policies did not finish".to_owned()))??;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Policy)?;
    Ok(Json(ComparePolicyResp {
        comparisons,
        other_key_device_ids,
        has_category_list,
    }))
}

/// The latest policy of each device that takes policies signed with `key_id`, and the IDs of the others.
fn baselines(
    state: &AppState,
    user_id: &str,
    devices: Vec<DeviceRecord>,
    key_id: &str,
) -> Result<(Vec<Baseline>, Vec<String>), ApiError> {
    if devices.is_empty() {
        let policy = state.db.get_latest_policy_signed_by(user_id, key_id)?;
        return Ok((vec![Baseline { devices, policy }], Vec::new()));
    }
    let mut found: Vec<Baseline> = Vec::new();
    let mut other_key = Vec::new();
    for device in devices {
        let device_id = Some(device.id.as_str());
        if !state.db.accepts_policy_from(user_id, device_id, key_id)? {
            other_key.push(device.id);
            continue;
        }
        let policy = state.db.get_latest_policy(user_id, device_id)?;
        let id = |policy: &Option<PolicyRecord>| policy.as_ref().map(|p| p.id.clone());
        match found
            .iter_mut()
            .find(|other| id(&other.policy) == id(&policy))
        {
            Some(same) => same.devices.push(device),
            None => found.push(Baseline {
                devices: vec![device],
                policy,
            }),
        }
    }
    Ok((found, other_key))
}

/// A policy and the settings in it that this server does not know.
pub(crate) fn read(written: &Value) -> Result<(PolicyBundle, Vec<String>), serde_json::Error> {
    let policy = PolicyBundle::deserialize(written)?;
    let unknown = unknown_settings(written, &policy);
    Ok((policy, unknown))
}

/// Whether comparing `policy` could take too long.
pub(crate) fn is_too_long(policy: &PolicyBundle) -> bool {
    policy.apps.schedules.len() > MAX_CURFEWS || policy.categories.deny.len() > MAX_CATEGORIES
}

fn too_long() -> ApiError {
    ApiError::BadRequest(format!(
        "a policy with more than {MAX_CURFEWS} curfews or {MAX_CATEGORIES} categories cannot be compared here"
    ))
}

fn compare(
    baseline: &Baseline,
    new: &PolicyBundle,
    unknown: &[String],
) -> Result<PolicyComparison, ApiError> {
    let ids = |is_wanted: &dyn Fn(&DeviceRecord) -> bool| {
        let wanted = baseline.devices.iter().filter(|device| is_wanted(device));
        wanted.map(|device| device.id.clone()).collect::<Vec<_>>()
    };
    let version = baseline.policy.as_ref().map(|record| record.version);
    // A device that has never used a policy reports version 0.
    let in_use = version.unwrap_or(0);
    let mut comparison = PolicyComparison {
        device_ids: ids(&|_| true),
        not_in_use_device_ids: ids(&|device| device.active_policy_version != in_use),
        version,
        is_outdated: version.is_some_and(|version| new.policy_version <= version),
        changes: Vec::new(),
        not_compared: unknown.to_vec(),
    };
    let Some(record) = &baseline.policy else {
        return Ok(comparison);
    };
    // The error is left out, because it can quote the policy.
    let (old, old_unknown) = serde_json::from_str(&record.payload_jcs)
        .and_then(|written| read(&written))
        .map_err(|_| ApiError::Internal(format!("stored policy {} cannot be read", record.id)))?;
    if is_too_long(&old) {
        return Err(too_long());
    }
    comparison.changes =
        policy_changes(&old, new).map_err(|e| ApiError::Internal(e.to_string()))?;
    comparison.not_compared.extend(old_unknown);
    comparison.not_compared.sort();
    comparison.not_compared.dedup();
    Ok(comparison)
}
