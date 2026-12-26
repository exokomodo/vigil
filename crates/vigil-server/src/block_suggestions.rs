//! A user suggests in the console what to block for them, and a moderator answers.
//!
//! A suggestion asks for more blocking only. It is not an access request and has a table and routes of its
//! own, so nothing that resolves access requests can take it for one. Neither it nor its answer changes a
//! policy: the moderator does that with their own key.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;
use vigil_core::BlockChoices;

use crate::AppState;
use crate::api::{
    ApiError, USER_SUMMARY_LIMIT, authenticate_moderator, authenticate_user,
    enforce_user_rate_limit, ensure_may_still_act, ensure_moderator_assigned,
    ensure_moderator_signing_role, record_view, refuse_binary_data,
};
use crate::db::{BlockSuggestionRecord, RecordKind};
use crate::rate_limit::RateLimit;

/// Suggestions that one user may send.
pub const BLOCK_SUGGESTION_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// Most suggestions of one user that may wait for an answer.
pub const MAX_OPEN_SUGGESTIONS: usize = 5;

/// Longest note or reason, in characters.
pub const MAX_NOTE_CHARS: usize = 500;

/// How many suggestions are listed. More than [`MAX_OPEN_SUGGESTIONS`], so no open one is left out.
const LIST_LIMIT: usize = 25;

/// Largest body (16 KiB).
const BODY_LIMIT: usize = 16 * 1024;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/user/{user_id}/block-suggestions",
            get(user_list_suggestions).post(user_suggest),
        )
        .route(
            "/api/v1/mod/users/{user_id}/block-suggestions",
            get(mod_list_suggestions),
        )
        .route(
            "/api/v1/mod/users/{user_id}/block-suggestions/{id}/answer",
            post(mod_answer_suggestion),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuggestBlockReq {
    /// ID of a choice in `data/block-choices.toml`.
    choice_id: String,
    #[serde(default)]
    note: Option<String>,
}

/// What a moderator says to a suggestion.
#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "snake_case",
    deny_unknown_fields
)]
enum AnswerSuggestionReq {
    /// The moderator added it to the policy. The server takes their word for it.
    Done {},
    /// The moderator will not add it.
    Declined { reason: String },
}

/// The parsed body. The error does not repeat it, because it is what a person wrote. Call it after
/// authentication, so that a stranger learns nothing about the body.
fn read<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    match body {
        Ok(Json(parsed)) => Ok(parsed),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(
            ApiError::PayloadTooLarge(format!("the body must have at most {BODY_LIMIT} bytes")),
        ),
        Err(_) => Err(ApiError::BadRequest(
            "the body does not have the expected fields".to_owned(),
        )),
    }
}

/// The trimmed text, or `None` if it is empty.
fn short_text(field: &str, text: &str) -> Result<Option<String>, ApiError> {
    let text = text.trim();
    if text.chars().count() > MAX_NOTE_CHARS {
        return Err(ApiError::BadRequest(format!(
            "{field} must have at most {MAX_NOTE_CHARS} characters"
        )));
    }
    refuse_binary_data(field, text)?;
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

/// Require a session of this user. A device's signature is not enough, because a person suggests.
fn authenticate_this_user(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<(), ApiError> {
    let (_, session_user_id) = authenticate_user(state, headers)?;
    if session_user_id == user_id {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ))
    }
}

async fn user_list_suggestions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<BlockSuggestionRecord>>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(
        &state,
        "block_suggestion_list",
        &user_id,
        USER_SUMMARY_LIMIT,
    )?;
    let suggestions = state.db.list_block_suggestions(&user_id, LIST_LIMIT)?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_BLOCK_SUGGESTIONS_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        state.clock.now_unix_ts(),
    )?;
    Ok(Json(suggestions))
}

async fn user_suggest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<SuggestBlockReq>, JsonRejection>,
) -> Result<(StatusCode, Json<BlockSuggestionRecord>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    let asked = read(body)?;
    let choices = BlockChoices::bundled().map_err(|e| ApiError::Internal(e.to_string()))?;
    let choice = choices
        .choice(&asked.choice_id)
        .ok_or_else(|| ApiError::BadRequest("choice_id is not a known choice".to_owned()))?;
    let note = short_text("note", asked.note.as_deref().unwrap_or_default())?;
    enforce_user_rate_limit(&state, "block_suggestion", &user_id, BLOCK_SUGGESTION_LIMIT)?;

    let now = state.clock.now_unix_ts();
    let id = format!("bsg_{}", Uuid::new_v4().simple());
    let record = state.db.in_transaction(|tx| {
        let open = tx.open_block_suggestions(&user_id)?;
        if open.contains(&choice.id) {
            return Err(ApiError::Conflict(
                "this choice was already suggested and waits for an answer".to_owned(),
            ));
        }
        if open.len() >= MAX_OPEN_SUGGESTIONS {
            return Err(ApiError::Conflict(format!(
                "{MAX_OPEN_SUGGESTIONS} suggestions already wait for an answer"
            )));
        }
        tx.insert_block_suggestion(&id, &user_id, &choice.id, note.as_deref(), now)?;
        tx.append_audit_log(
            "user",
            &user_id,
            "BLOCK_SUGGESTED",
            Some(&user_id),
            &serde_json::json!({ "suggestion_id": id }),
            now,
        )?;
        tx.block_suggestion(&user_id, &id)?.ok_or_else(not_found)
    })?;
    Ok((StatusCode::CREATED, Json(record)))
}

fn not_found() -> ApiError {
    ApiError::NotFound("this user has no suggestion with this ID".to_owned())
}

async fn mod_list_suggestions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<BlockSuggestionRecord>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let suggestions = state.db.list_block_suggestions(&user_id, LIST_LIMIT)?;
    record_view(
        &state,
        &moderator.id,
        Some(&user_id),
        RecordKind::BlockSuggestions,
    )?;
    Ok(Json(suggestions))
}

async fn mod_answer_suggestion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, id)): Path<(String, String)>,
    body: Result<Json<AnswerSuggestionReq>, JsonRejection>,
) -> Result<Json<BlockSuggestionRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    let reason = match read(body)? {
        AnswerSuggestionReq::Done {} => None,
        AnswerSuggestionReq::Declined { reason } => {
            let reason = short_text("reason", &reason)?;
            Some(reason.ok_or_else(|| {
                ApiError::BadRequest("a suggestion is declined with a reason".to_owned())
            })?)
        }
    };

    let now = state.clock.now_unix_ts();
    let answered = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &user_id)?;
        tx.block_suggestion(&user_id, &id)?.ok_or_else(not_found)?;
        tx.answer_block_suggestion(&id, &moderator.id, reason.as_deref(), now)?;
        let answered = tx.block_suggestion(&user_id, &id)?.ok_or_else(not_found)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "BLOCK_SUGGESTION_ANSWERED",
            Some(&user_id),
            &serde_json::json!({ "suggestion_id": id, "status": answered.status }),
            now,
        )?;
        Ok::<_, ApiError>(answered)
    })?;
    Ok(Json(answered))
}
