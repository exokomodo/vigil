//! A person takes a copy of their record. The server sends the rows in pages, and the browser makes the files from them.
//!
//! Only the person can do this, with their own session. There is no such route for an ally and no command for the
//! operator, because it would be a new way to read across people. The log says that a copy was started, and no page is
//! sent without that entry. No alert is sent.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::usage::local_day;

use crate::AppState;
use crate::api::{ApiError, authenticate_this_user, enforce_user_rate_limit};
use crate::db::record_copy::{COPY_STARTED, DELETED, LEFT_OUT, part_names};
use crate::db::{CopyPage, LeftOut, PrivateNotes};
use crate::end_dates::ENDED_CREDENTIAL_DAYS;
use crate::rate_limit::RateLimit;

/// How often a person can start a copy.
pub const COPY_START_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// How many pages a person can fetch.
pub const COPY_PAGE_LIMIT: RateLimit = RateLimit {
    max_requests: 600,
    window_secs: 60,
};

/// How long after its start the pages of a copy can be fetched (one hour).
pub const COPY_TIME_SECS: u64 = 3_600;

const SECS_PER_DAY: u64 = 86_400;

/// No browser or proxy should keep a page of somebody's record.
const NOT_STORED: [(HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/user/{user_id}/copy", post(start_copy))
        .route("/api/v1/user/{user_id}/copy/{part}", get(copy_page))
}

#[derive(Serialize)]
struct CopyStart {
    started_at: u64,
    /// The parts to fetch, in this order.
    parts: Vec<&'static str>,
    left_out: &'static [LeftOut],
    /// The allies who wrote private notes, and how many. No note is in the copy.
    private_notes: Vec<PrivateNotes>,
}

async fn start_copy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<(StatusCode, [(HeaderName, &'static str); 1], Json<CopyStart>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "record_copy_start", &user_id, COPY_START_LIMIT)?;
    let private_notes = state.db.count_private_notes(&user_id)?;
    let now = state.clock.now_unix_ts();
    state.db.append_audit_log(
        "user",
        &user_id,
        COPY_STARTED,
        Some(&user_id),
        &serde_json::json!({}),
        now,
    )?;
    let start = CopyStart {
        started_at: now,
        parts: part_names().collect(),
        left_out: LEFT_OUT,
        private_notes,
    };
    Ok((StatusCode::CREATED, NOT_STORED, Json(start)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    /// `next` of the page before.
    after: Option<String>,
}

async fn copy_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, part)): Path<(String, String)>,
    Query(query): Query<PageQuery>,
) -> Result<([(HeaderName, &'static str); 1], Json<CopyPage>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "record_copy_page", &user_id, COPY_PAGE_LIMIT)?;
    let now = state.clock.now_unix_ts();
    if !state
        .db
        .started_copy_since(&user_id, now.saturating_sub(COPY_TIME_SECS))?
    {
        return Err(ApiError::Conflict(
            "start a copy first; its pages can be fetched for an hour".to_owned(),
        ));
    }
    let page = if part == DELETED {
        let oldest_usage_day = local_day(now, 0) - i64::from(state.usage_retention_days);
        let kept_secs = u64::from(ENDED_CREDENTIAL_DAYS) * SECS_PER_DAY;
        state.db.deleted_from_record(
            &user_id,
            oldest_usage_day,
            now.saturating_sub(kept_secs),
            now.saturating_sub(SECS_PER_DAY),
        )?
    } else {
        state
            .db
            .copy_record(&user_id, &part, query.after.as_deref())?
            .ok_or_else(|| ApiError::NotFound("a copy has no such part or page".to_owned()))?
    };
    Ok((NOT_STORED, Json(page)))
}
