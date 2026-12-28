//! A moderator says that they looked at the latest full week of a user, and the user sees that they did or
//! did not.
//!
//! Only the moderator's own request makes a review, never the reading of a page. The note is for its writer: no
//! other person, alert, log or audit entry gets it. The user can learn from a copy of their record how many notes a
//! moderator wrote.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::contains_signing_key;

use crate::AppState;
use crate::api::{
    ApiError, USER_SUMMARY_LIMIT, authenticate_moderator, authenticate_this_user,
    enforce_user_rate_limit, ensure_may_still_act, ensure_moderator_assigned,
    ensure_moderator_signing_role, record_view,
};
use crate::block_suggestions::{BODY_LIMIT, read, short_text};
use crate::db::{ModeratorReview, OwnReview, RecordKind, ReviewState, WeeklyTimeUse};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/user/{user_id}/weekly-reviews",
            get(user_list_reviews),
        )
        .route(
            "/api/v1/mod/users/{user_id}/weekly-reviews",
            get(mod_list_reviews).post(mod_sign_review),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// It has no `Debug`, so that the note cannot get into a log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignReviewReq {
    /// Last day of the week that the moderator looked at, `YYYY-MM-DD`.
    to: String,
    #[serde(default)]
    note: Option<String>,
}

/// The latest full week, and the caller's own reviews. It has no `Debug`, like [`OwnReview`].
#[derive(Serialize)]
struct ReviewPage {
    /// Whether a review of `week` is expected from the caller and not made yet.
    may_review: bool,
    week: WeeklyTimeUse,
    /// The latest weeks first.
    reviews: Vec<OwnReview>,
}

async fn mod_list_reviews(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<ReviewPage>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let page = review_page(&state, &moderator.id, &user_id)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::TimeUse)?;
    Ok(Json(page))
}

fn review_page(
    state: &AppState,
    moderator_id: &str,
    user_id: &str,
) -> Result<ReviewPage, ApiError> {
    let now = state.clock.now_unix_ts();
    let own = state.db.own_weekly_reviews(moderator_id, user_id, now)?;
    let week = state
        .db
        .weekly_time_use(user_id, Some(own.latest_week_end), now)?
        .ok_or_else(|| ApiError::NotFound("user not found".to_owned()))?;
    Ok(ReviewPage {
        may_review: own
            .reviews
            .iter()
            .any(|own| own.review.to == week.to && own.review.state == ReviewState::Open),
        week,
        reviews: own.reviews,
    })
}

async fn mod_sign_review(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<SignReviewReq>, JsonRejection>,
) -> Result<(StatusCode, Json<ReviewPage>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    let SignReviewReq { to, note } = read(body)?;
    let note = short_text("note", note.as_deref().unwrap_or_default())?;
    if note.as_deref().is_some_and(contains_signing_key) {
        return Err(ApiError::BadRequest(
            "note must not contain a signing key: nobody but you should ever have it".to_owned(),
        ));
    }

    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &user_id)?;
        tx.sign_weekly_review(&moderator.id, &user_id, &to, note.as_deref(), now)?;
        // `to` is the date of the latest week here, because anything else was refused.
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "WEEKLY_REVIEW_SIGNED",
            Some(&user_id),
            &serde_json::json!({ "to": to }),
            now,
        )?;
        Ok::<_, ApiError>(())
    })?;
    let page = review_page(&state, &moderator.id, &user_id)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::TimeUse)?;
    Ok((StatusCode::CREATED, Json(page)))
}

async fn user_list_reviews(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<ModeratorReview>>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "weekly_reviews", &user_id, USER_SUMMARY_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let reviews = state.db.weekly_reviews_of_user(&user_id, now)?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_WEEKLY_REVIEWS_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        now,
    )?;
    Ok(Json(reviews))
}
