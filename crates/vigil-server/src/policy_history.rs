//! What each published version of the rules loosened and tightened, for the user whom the rules are for, and for their
//! moderators.
//!
//! A version is compared with the one that the same devices had from the same key when it was published. What cannot be
//! compared is reported as such, and never as a version without changes. The answer has no value of a setting that this
//! server does not know, only its name, because it may be something that a moderator wrote for themselves.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::interrupts::Interrupts;
use vigil_core::{PolicyBundle, PolicyChange, SignedEnvelope, policy_changes};

use crate::AppState;
use crate::api::{
    ApiError, USER_SUMMARY_LIMIT, authenticate_moderator, authenticate_this_user,
    enforce_user_rate_limit, ensure_moderator_assigned, record_view,
};
use crate::db::policy_history::PublishedPolicy;
use crate::db::{DeviceRecord, PolicyRecord, RecordKind};
use crate::policy_compare::{is_too_long, read};

/// Versions on one page.
const PAGE_SIZE: usize = 10;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/user/{user_id}/policy-changes",
            get(user_policy_changes),
        )
        .route(
            "/api/v1/mod/users/{user_id}/policy-changes",
            get(mod_policy_changes),
        )
        .route(
            "/api/v1/mod/users/{user_id}/policies/{policy_id}/signed",
            get(mod_signed_policy),
        )
}

#[derive(Debug, Deserialize)]
struct HistoryQuery {
    before: Option<u64>,
}

#[derive(Debug, Serialize)]
struct PolicyHistoryPage {
    /// Newest first.
    versions: Vec<PublishedVersion>,
    /// How many older ones there are.
    older: u64,
    /// The `before` value that lists them.
    next_before: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PublishedVersion {
    policy_id: String,
    version: u64,
    /// The only device that it is for. `None` for all devices.
    device_id: Option<String>,
    published_at: u64,
    /// Display name of the moderator whose key signed it. `None` if the server does not know the key.
    published_by: Option<String>,
    /// When it begins and ends. `None` if it cannot be read.
    not_before: Option<u64>,
    expires_at: Option<u64>,
    /// The prompts on a blocked page as they were signed. Left out if the policy sets none or cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    interrupts: Option<Interrupts>,
    /// Days to wait before the person can leave alone, as they were signed. Left out like `interrupts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_wait_days: Option<u64>,
    /// Whether leaving alone is enabled, as signed. Left out like `interrupts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    solo_exit_enabled: Option<bool>,
    /// Whether leaving alone without the server is allowed, as signed. Left out like `interrupts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    solo_exit_without_server: Option<bool>,
    pub(crate) comparisons: Vec<VersionComparison>,
    /// Devices that take policies from another moderator's key only, so that this version does not reach them.
    other_key_device_ids: Vec<String>,
}

/// What a version changed for devices that had the same one before.
#[derive(Debug, Serialize)]
pub(crate) struct VersionComparison {
    /// The devices that were enrolled when it was published. Empty if there were none.
    pub(crate) device_ids: Vec<String>,
    /// Version that they had from the same key.
    previous_version: Option<u64>,
    #[serde(flatten)]
    pub(crate) outcome: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// The changes that this server can tell.
    Compared {
        /// What was loosened first.
        changes: Vec<PolicyChange>,
        /// Names of the settings in either policy that this server does not know and so did not compare.
        not_compared: Vec<String>,
    },
    /// The key signed none before for these devices.
    NoEarlierPolicy,
    /// The devices keep the policy that they had, because its version is not lower.
    NotUsed,
    /// One of the two policies cannot be read.
    Unreadable,
    /// One of the two policies is too long to compare here.
    TooLong,
}

/// Devices that had the same policy before, and that policy.
struct Before {
    device_ids: Vec<String>,
    policy: Option<PolicyRecord>,
}

/// A published policy with all that is needed to compare it.
struct ToCompare {
    published: PublishedPolicy,
    before: Vec<Before>,
    other_key_device_ids: Vec<String>,
}

async fn user_policy_changes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<PolicyHistoryPage>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "policy_changes", &user_id, USER_SUMMARY_LIMIT)?;
    let page = history_page(&state, &user_id, query.before).await?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_POLICY_CHANGES_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        state.clock.now_unix_ts(),
    )?;
    Ok(Json(page))
}

async fn mod_policy_changes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<PolicyHistoryPage>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let page = history_page(&state, &user_id, query.before).await?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Policy)?;
    Ok(Json(page))
}

/// A policy as it was signed and published, so that its signature can still be checked.
async fn mod_signed_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, policy_id)): Path<(String, String)>,
) -> Result<Json<SignedEnvelope>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    // A policy of somebody else is answered like one that does not exist.
    let published = state
        .db
        .published_policy(&policy_id)?
        .filter(|published| published.record.user_id == user_id)
        .ok_or_else(|| ApiError::NotFound(format!("policy {policy_id} not found")))?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Policy)?;
    Ok(Json(published.record.to_envelope()))
}

async fn history_page(
    state: &AppState,
    user_id: &str,
    before: Option<u64>,
) -> Result<PolicyHistoryPage, ApiError> {
    let (published, older) = state
        .db
        .list_published_policies(user_id, before, PAGE_SIZE)?;
    let next_before = published
        .last()
        .map(|last| last.place)
        .filter(|_| older > 0);
    let devices = devices_with_pins(state, user_id)?;
    let to_compare = published
        .into_iter()
        .map(|published| find_before(state, &devices, published))
        .collect::<Result<Vec<_>, _>>()?;
    let versions = tokio::task::spawn_blocking(move || {
        let versions = to_compare.into_iter();
        versions.map(ToCompare::compare).collect::<Vec<_>>()
    })
    .await
    .map_err(|_| ApiError::Internal("comparing policies did not finish".to_owned()))?;
    Ok(PolicyHistoryPage {
        versions,
        older,
        next_before,
    })
}

/// The stored policy `policy_id` as the pages show it. This compares policies, so it can take a moment.
pub(crate) fn published_version(
    state: &AppState,
    policy_id: &str,
) -> Result<PublishedVersion, ApiError> {
    let published = state
        .db
        .published_policy(policy_id)?
        .ok_or_else(|| ApiError::NotFound(format!("policy {policy_id} not found")))?;
    let devices = devices_with_pins(state, &published.record.user_id)?;
    Ok(find_before(state, &devices, published)?.compare())
}

/// The user's devices, each with the ID of the key that it pinned, if the server knows it. A device whose setup was
/// closed before it ever reported is left out, because it uses no rules.
fn devices_with_pins(
    state: &AppState,
    user_id: &str,
) -> Result<Vec<(DeviceRecord, Option<String>)>, ApiError> {
    let devices = state.db.list_devices_for_user(user_id)?.into_iter();
    devices
        .filter(|device| !device.is_setup_closed())
        .map(|device| {
            let pin = state.db.get_device_pin(&device.id)?;
            Ok((device, pin.map(|pin| pin.moderator_key_id)))
        })
        .collect()
}

/// What the devices had before `published`. A policy for all devices also replaces one for a single device, so each
/// device is looked at.
fn find_before(
    state: &AppState,
    devices: &[(DeviceRecord, Option<String>)],
    published: PublishedPolicy,
) -> Result<ToCompare, ApiError> {
    let record = &published.record;
    let mut before: Vec<Before> = Vec::new();
    let mut other_key_device_ids = Vec::new();
    for (device, pin) in devices {
        let is_meant = record.device_id.as_ref().is_none_or(|id| *id == device.id);
        let was_enrolled = device.enrolled_at <= record.created_at
            && device
                .unenrolled_at
                .is_none_or(|end| end > record.created_at);
        if !is_meant || !was_enrolled {
            continue;
        }
        if pin
            .as_ref()
            .is_some_and(|key_id| *key_id != record.moderator_key_id)
        {
            other_key_device_ids.push(device.id.clone());
            continue;
        }
        let policy = state.db.policy_before(&published, Some(&device.id))?;
        let id = |policy: &Option<PolicyRecord>| policy.as_ref().map(|policy| policy.id.clone());
        match before
            .iter_mut()
            .find(|other| id(&other.policy) == id(&policy))
        {
            Some(same) => same.device_ids.push(device.id.clone()),
            None => before.push(Before {
                device_ids: vec![device.id.clone()],
                policy,
            }),
        }
    }
    if before.is_empty() {
        before.push(Before {
            device_ids: Vec::new(),
            policy: state
                .db
                .policy_before(&published, record.device_id.as_deref())?,
        });
    }
    Ok(ToCompare {
        published,
        before,
        other_key_device_ids,
    })
}

impl ToCompare {
    fn compare(self) -> PublishedVersion {
        let PublishedPolicy {
            record,
            published_by,
            ..
        } = self.published;
        let new = read_record(&record);
        let comparisons = self.before.into_iter().map(|before| VersionComparison {
            device_ids: before.device_ids,
            previous_version: before.policy.as_ref().map(|policy| policy.version),
            outcome: compare(before.policy.as_ref(), record.version, new.as_ref()),
        });
        PublishedVersion {
            policy_id: record.id.clone(),
            version: record.version,
            device_id: record.device_id.clone(),
            published_at: record.created_at,
            published_by,
            not_before: new.as_ref().map(|(policy, _)| policy.not_before),
            expires_at: new.as_ref().map(|(policy, _)| policy.expires_at),
            interrupts: new
                .as_ref()
                .and_then(|(policy, _)| policy.interrupts.clone()),
            exit_wait_days: new.as_ref().and_then(|(policy, _)| policy.exit_wait_days),
            solo_exit_enabled: new
                .as_ref()
                .and_then(|(policy, _)| policy.solo_exit_enabled),
            solo_exit_without_server: new
                .as_ref()
                .and_then(|(policy, _)| policy.solo_exit_without_server),
            comparisons: comparisons.collect(),
            other_key_device_ids: self.other_key_device_ids,
        }
    }
}

/// A stored policy and the settings in it that this server does not know. `None` if it cannot be read.
fn read_record(record: &PolicyRecord) -> Option<(PolicyBundle, Vec<String>)> {
    let written = serde_json::from_str(&record.payload_jcs).ok()?;
    read(&written).ok()
}

fn compare(
    before: Option<&PolicyRecord>,
    version: u64,
    new: Option<&(PolicyBundle, Vec<String>)>,
) -> Outcome {
    let Some(before) = before else {
        return Outcome::NoEarlierPolicy;
    };
    if before.version >= version {
        return Outcome::NotUsed;
    }
    let (Some((mut old, old_unknown)), Some((new, new_unknown))) = (read_record(before), new)
    else {
        return Outcome::Unreadable;
    };
    if is_too_long(&old) || is_too_long(new) {
        return Outcome::TooLong;
    }
    // The devices of a comparison have both policies, so it changes nothing for them which other devices have them too.
    old.device_id.clone_from(&new.device_id);
    let Ok(changes) = policy_changes(&old, new) else {
        return Outcome::Unreadable;
    };
    let mut not_compared = [old_unknown.as_slice(), new_unknown].concat();
    not_compared.sort();
    not_compared.dedup();
    Outcome::Compared {
        changes,
        not_compared,
    }
}
