//! The page on which a person has their record deleted, and what their allies see of it.
//!
//! Only a session of the person starts or cancels a deletion here. The operator does it with a command, the scheduler
//! starts one after a year without a device, and an ally can do neither. But allies make the codes that a person signs
//! in with, so one could do it in the person's name. That is why every ally is told at once and nothing is deleted for 14
//! days.
//!
//! What the person gets is the same with and without a hold that allies may not know of, because an ally can be the one who
//! reads it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::RemovalStarter;

use crate::AppState;
use crate::alert_retries::send_again;
use crate::api::{
    ApiError, authenticate_moderator, authenticate_this_user, enforce_user_rate_limit,
    ensure_moderator_assigned, record_view,
};
use crate::backups::{LastBackup, OLD_AFTER_SECS};
use crate::db::{Obstacle, RecordKind};
use crate::holds::LAW_NOTE;
use crate::rate_limit::RateLimit;
use crate::record_deletion::{AskError, ask, cancel};

/// What the person has to type.
pub const CONFIRM_WORD: &str = "delete";

/// In every answer to the person, and printed by the command.
pub const LAWYER_NOTE: &str = "No lawyer has checked this part of Vigil yet. Until one has, only the household that \
                               develops Vigil should use it.";

/// When `vigil-backup` has deleted a copy at the latest (32 days). It runs once a day, and deletes those that are more than
/// 30 whole days old.
const COPY_KEPT_SECS: u64 = 32 * 86_400;

const READ_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};
/// Each request sends a message to every ally.
const CHANGE_LIMIT: RateLimit = RateLimit {
    max_requests: 5,
    window_secs: 86_400,
};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/user/{user_id}/deletion",
            get(user_deletion).post(user_ask),
        )
        .route("/api/v1/user/{user_id}/deletion/cancel", post(user_cancel))
        .route("/api/v1/deleted-records/{id}", get(deleted_record))
        .route("/api/v1/mod/users/{user_id}/deletion", get(mod_deletion))
        .route("/api/v1/mod/deleted-records", get(mod_deleted_records))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeletionState {
    /// Nobody asked.
    None,
    Waiting,
    /// The latest one ended without deleting anything. The answer never says how.
    CalledOff,
}

/// A deletion that waits.
#[derive(Debug, Serialize)]
struct Waiting {
    asked_at: u64,
    asked_by: RemovalStarter,
    /// The record goes at this time at the earliest.
    due_at: u64,
}

#[derive(Debug, Serialize)]
struct UserDeletionResp {
    state: DeletionState,
    waiting: Option<Waiting>,
    /// While one waits, its random ID. The page can ask with it what happened after the session is gone.
    deletion_id: Option<String>,
    /// While one waits, until when copies of the database can still have the record. Null if the server does not know.
    copies_until: Option<u64>,
    /// From when on the server starts a deletion by itself. Null while a device is not released or one waits.
    ends_by_itself_at: Option<u64>,
    /// While none waits, what stands in the way as far as everybody concerned may know.
    in_the_way: Vec<Obstacle>,
    /// Always [`LAW_NOTE`].
    note: &'static str,
    /// Always [`LAWYER_NOTE`].
    lawyer_note: &'static str,
}

/// Until when the copies that `vigil-backup` keeps have a record that is deleted at `deleted_at`. `None` if the server
/// knows of no recent copy: then nobody can say whether old ones are still removed.
async fn copies_until(state: &AppState, deleted_at: u64) -> Option<u64> {
    let now = state.clock.now_unix_ts();
    match state.last_backup().await {
        LastBackup::MadeAt(made_at) if now.saturating_sub(made_at) <= OLD_AFTER_SECS => {
            Some(deleted_at.saturating_add(COPY_KEPT_SECS))
        }
        _ => None,
    }
}

/// The answer to the person. `is_cancelled` is for whoever cancelled the deletion just now: they learn at once that it ended.
/// Every other answer shows it as waiting until everybody was told.
async fn answer(
    state: &AppState,
    user_id: &str,
    is_cancelled: bool,
) -> Result<Json<UserDeletionResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    let (latest, due_at, in_the_way, ends_by_itself_at) = state.db.in_transaction(|tx| {
        let shown = tx.shown_record_deletion(user_id)?;
        let is_waiting = shown.is_some() && !is_cancelled;
        let latest = match shown {
            Some(shown) => Some(shown),
            None => tx.latest_record_deletion(user_id)?,
        };
        let waiting = latest.as_ref().filter(|_| is_waiting);
        let due_at = waiting
            .map(|deletion| tx.deletion_due_at(deletion, now))
            .transpose()?;
        let in_the_way = if waiting.is_some() {
            Vec::new()
        } else {
            tx.deletion_obstacles(user_id, now)?
        };
        let ends_at = tx.record_ends_at(user_id)?;
        Ok::<_, ApiError>((latest, due_at, in_the_way, ends_at))
    })?;
    let waiting = latest.as_ref().zip(due_at);
    Ok(Json(UserDeletionResp {
        state: match (&latest, &waiting) {
            (None, _) => DeletionState::None,
            (_, Some(_)) => DeletionState::Waiting,
            (_, None) => DeletionState::CalledOff,
        },
        deletion_id: waiting.map(|(deletion, _)| deletion.id.clone()),
        copies_until: match due_at {
            Some(due_at) => copies_until(state, due_at).await,
            None => None,
        },
        waiting: waiting.map(|(deletion, due_at)| Waiting {
            asked_at: deletion.asked_at,
            asked_by: deletion.started_by,
            due_at,
        }),
        ends_by_itself_at,
        in_the_way,
        note: LAW_NOTE,
        lawyer_note: LAWYER_NOTE,
    }))
}

async fn user_deletion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<UserDeletionResp>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "deletion", &user_id, READ_LIMIT)?;
    answer(&state, &user_id, false).await
}

/// The answer to the question about a court case is not in it unless it is "no". The page sends nothing otherwise.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskReq {
    /// [`CONFIRM_WORD`], as the person typed it.
    confirm: String,
    /// The person said that there is no court case and no investigation, and that they expect none.
    no_court_case: bool,
}

async fn user_ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<AskReq>,
) -> Result<(StatusCode, Json<UserDeletionResp>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    if !req.no_court_case {
        return Err(ApiError::BadRequest(
            "if there is a court case or an investigation, or you are not sure, delete nothing and ask a lawyer"
                .to_owned(),
        ));
    }
    if !req.confirm.trim().eq_ignore_ascii_case(CONFIRM_WORD) {
        return Err(ApiError::BadRequest(format!(
            "confirm has to be the word \"{CONFIRM_WORD}\""
        )));
    }
    enforce_user_rate_limit(&state, "ask_deletion", &user_id, CHANGE_LIMIT)?;
    let now = state.clock.now_unix_ts();
    ask(&state.db, &user_id, RemovalStarter::Person, now).map_err(|err| match err {
        AskError::Refused(obstacles) => ApiError::Conflict(
            obstacles
                .iter()
                .map(|obstacle| obstacle.text())
                .collect::<Vec<_>>()
                .join("; "),
        ),
        AskError::Db(err) => err.into(),
    })?;
    // They are stored, so the sweep sends them if this fails.
    if let Err(err) = send_again(&state) {
        tracing::error!(error = %err, "messages about a deletion wait for the next sweep");
    }
    Ok((StatusCode::CREATED, answer(&state, &user_id, false).await?))
}

/// The allies are told by the scheduler and not here. So the time of the message does not show whether somebody cancelled
/// or a condition stopped the deletion.
async fn user_cancel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<UserDeletionResp>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "cancel_deletion", &user_id, READ_LIMIT)?;
    let now = state.clock.now_unix_ts();
    cancel(&state.db, &user_id, RemovalStarter::Person, now)?;
    answer(&state, &user_id, true).await
}

#[derive(Debug, Serialize)]
struct DeletedRecordResp {
    deleted_at: u64,
    copies_until: Option<u64>,
}

/// Says that a record was deleted, to whoever has the random ID of the deletion. Public, because the session of the person
/// went with the record. Only their page had the ID, and the answer has nothing but dates.
async fn deleted_record(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<DeletedRecordResp>, ApiError> {
    let deleted_at = state
        .db
        .deleted_at(&id)?
        .ok_or_else(|| ApiError::NotFound("no record was deleted with this ID".to_owned()))?;
    Ok(Json(DeletedRecordResp {
        deleted_at,
        copies_until: copies_until(&state, deleted_at).await,
    }))
}

#[derive(Debug, Serialize)]
struct ModDeletionResp {
    /// Null if none waits. One that was called off counts as waiting until everybody was told. Nothing says whether it was
    /// cancelled or stopped.
    waiting: Option<Waiting>,
    /// From when on the server starts a deletion by itself. Null while a device is not released or one waits.
    ends_by_itself_at: Option<u64>,
}

async fn mod_deletion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<ModDeletionResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let (waiting, ends_by_itself_at) = state.db.in_transaction(|tx| {
        let ends_at = tx.record_ends_at(&user_id)?;
        let Some(deletion) = tx.shown_record_deletion(&user_id)? else {
            return Ok::<_, ApiError>((None, ends_at));
        };
        let waiting = Waiting {
            asked_at: deletion.asked_at,
            asked_by: deletion.started_by,
            due_at: tx.deletion_due_at(&deletion, now)?,
        };
        Ok((Some(waiting), ends_at))
    })?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Overview)?;
    Ok(Json(ModDeletionResp {
        waiting,
        ends_by_itself_at,
    }))
}

#[derive(Debug, Serialize)]
struct DeletedRecordsResp {
    /// When records were deleted that the caller had access to, newest first. Whose they were is not known any more.
    deleted_at: Vec<u64>,
}

async fn mod_deleted_records(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DeletedRecordsResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    Ok(Json(DeletedRecordsResp {
        deleted_at: state.db.deletion_notices(&moderator.id)?,
    }))
}
