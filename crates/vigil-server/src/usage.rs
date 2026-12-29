//! Receiving, showing and deleting reported usage.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Uri};
use serde::Deserialize;
use serde_json::Value;
use vigil_core::usage::local_day;
use vigil_core::{AppCategory, USAGE_SCHEMA_VERSION, UsagePeriod, read_usage_report};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, authenticate_user_access, enforce_user_rate_limit,
    ensure_moderator_assigned, record_view,
};
use crate::db::{DbError, KeptData, RecordKind, UsageQuery, UsageSummary};
use crate::rate_limit::RateLimit;

/// Days that usage is kept if the operator does not say.
pub const DEFAULT_USAGE_RETENTION_DAYS: u32 = 90;

const USER_USAGE_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};

/// Store the usage in a heartbeat that was accepted. Returns the schema version for the answer, or `None`
/// if storing failed, which tells the device to keep the report.
///
/// This runs apart from the transaction of the heartbeat, so that nothing about usage can undo it.
pub(crate) fn store_reported(
    state: &AppState,
    device_id: &str,
    received: Option<Value>,
    now: u64,
) -> Option<u32> {
    if let Some(received) = received {
        let days = match state.days_kept(KeptData::TimeInApps) {
            // Without an end, more is stored than the operator wants to keep, and it goes with everything else.
            Ok(days) => days.unwrap_or(state.usage_retention_days),
            Err(err) => {
                tracing::error!(device_id, error = %err, "storing usage failed");
                return None;
            }
        };
        let period = UsagePeriod::until(now, days);
        let (report, refused) = read_usage_report(received, period);
        let stored = state
            .db
            .in_transaction(|tx| tx.store_usage(device_id, &report, refused, now));
        if let Err(err) = stored {
            let err: DbError = err;
            tracing::error!(device_id, error = %err, "storing usage failed");
            return None;
        }
    }
    Some(USAGE_SCHEMA_VERSION)
}

/// Delete usage that is older than the retention period. Returns how many rows were deleted.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn prune_usage(state: &AppState) -> Result<usize, DbError> {
    let Some(days) = state.days_kept(KeptData::TimeInApps)? else {
        return Ok(0);
    };
    let now = state.clock.now_unix_ts();
    state
        .db
        .delete_usage_before(local_day(now, 0) - i64::from(days), now)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UsageParams {
    from: Option<String>,
    to: Option<String>,
    device_id: Option<String>,
    category: Option<AppCategory>,
}

pub(crate) async fn mod_user_usage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(params): Query<UsageParams>,
) -> Result<Json<UsageSummary>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let usage = show_usage(&state, "moderator", &moderator.id, &user_id, &params)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Usage)?;
    Ok(usage)
}

pub(crate) async fn user_usage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(user_id): Path<String>,
    Query(params): Query<UsageParams>,
) -> Result<Json<UsageSummary>, ApiError> {
    let actor = authenticate_user_access(&state, &headers, "GET", uri.path(), &[], &user_id)?;
    enforce_user_rate_limit(&state, "usage", &user_id, USER_USAGE_LIMIT)?;
    if actor.actor_type == "device" && uri.query().is_some() {
        return Err(ApiError::BadRequest(
            "a device request cannot have a query string, because its signature does not cover it"
                .to_owned(),
        ));
    }
    show_usage(&state, actor.actor_type, &actor.actor_id, &user_id, &params)
}

fn show_usage(
    state: &AppState,
    actor_type: &str,
    actor_id: &str,
    user_id: &str,
    params: &UsageParams,
) -> Result<Json<UsageSummary>, ApiError> {
    let now = state.clock.now_unix_ts();
    let query = UsageQuery {
        from: params.from.as_deref(),
        to: params.to.as_deref(),
        device_id: params.device_id.as_deref(),
        category: params.category,
    };
    let usage = state
        .db
        .read_usage(user_id, &query, now)?
        .ok_or_else(|| ApiError::NotFound("the user has no such device".to_owned()))?;
    state.db.append_audit_log(
        actor_type,
        actor_id,
        "USER_USAGE_VIEWED",
        Some(user_id),
        &serde_json::json!({ "from": usage.from, "to": usage.to }),
        now,
    )?;
    Ok(Json(usage))
}
