//! The part of the console with which an ally has their own account deleted, and what others see of it.
//!
//! No path has the ID of an account, so nobody can ask for or cancel the deletion of somebody else's. The operator does it
//! with a command.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::RemovalStarter;

use crate::AppState;
use crate::alert_retries::send_again;
use crate::ally_deletion::{AskError, ask, cancel};
use crate::api::{
    ApiError, authenticate_moderator, authenticate_this_user, enforce_user_rate_limit,
};
use crate::db::{InTheWay, LeavingAlly};
use crate::moderator_password::check_current_password;
use crate::rate_limit::RateLimit;
use crate::record_deletion_routes::LAWYER_NOTE;

/// In every answer to an ally. It is the same whether or not anything is kept.
pub const KEPT_NOTE: &str = "A law or a hold can keep parts of the account for longer, apart from everything else. We may \
                             not be allowed to tell you, so this text is the same for everybody.";

const READ_LIMIT: RateLimit = RateLimit {
    max_requests: 60,
    window_secs: 60,
};
/// Each request sends a message to every other ally.
const CHANGE_LIMIT: RateLimit = RateLimit {
    max_requests: 5,
    window_secs: 86_400,
};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/account/deletion",
            get(account_deletion).post(ask_deletion),
        )
        .route("/api/v1/mod/account/deletion/cancel", post(cancel_deletion))
        .route("/api/v1/mod/leaving-allies", get(mod_leaving_allies))
        .route(
            "/api/v1/user/{user_id}/leaving-allies",
            get(user_leaving_allies),
        )
}

/// Who asked for the deletion of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AskedBy {
    Ally,
    Operator,
}

/// A deletion that waits.
#[derive(Debug, Serialize)]
struct WaitingAccount {
    asked_at: u64,
    asked_by: AskedBy,
    /// The account goes at this time at the earliest.
    due_at: u64,
}

#[derive(Debug, Serialize)]
struct AccountDeletionResp {
    waiting: Option<WaitingAccount>,
    /// Whether the last one ended without deleting anything.
    called_off: bool,
    /// What others still need the account for, as far as the ally may know.
    in_the_way: Vec<InTheWay>,
    /// Always [`KEPT_NOTE`].
    note: &'static str,
    /// Always [`LAWYER_NOTE`].
    lawyer_note: &'static str,
}

fn answer(state: &AppState, moderator_id: &str) -> Result<Json<AccountDeletionResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        let latest = tx.latest_ally_deletion(moderator_id)?;
        let waiting = latest
            .as_ref()
            .filter(|deletion| deletion.state == "waiting")
            .map(|deletion| {
                Ok::<_, ApiError>(WaitingAccount {
                    asked_at: deletion.asked_at,
                    asked_by: match deletion.started_by {
                        RemovalStarter::Operator => AskedBy::Operator,
                        RemovalStarter::Person | RemovalStarter::Schedule => AskedBy::Ally,
                    },
                    due_at: tx.ally_deletion_due_at(deletion, now)?,
                })
            })
            .transpose()?;
        Ok(Json(AccountDeletionResp {
            called_off: latest.is_some() && waiting.is_none(),
            waiting,
            in_the_way: tx.ally_obstacles(moderator_id, now)?,
            note: KEPT_NOTE,
            lawyer_note: LAWYER_NOTE,
        }))
    })
}

async fn account_deletion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<AccountDeletionResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    enforce_user_rate_limit(&state, "account_deletion", &moderator.id, READ_LIMIT)?;
    answer(&state, &moderator.id)
}

/// Not `Debug`, so that the password cannot be printed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteAccountReq {
    current_password: String,
    /// The ally said that there is no court case and no investigation about anybody they helped, and that they expect none.
    no_court_case: bool,
}

/// The password is asked for again, so that a session that somebody else got hold of is not enough.
async fn ask_deletion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountReq>,
) -> Result<(StatusCode, Json<AccountDeletionResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    if !req.no_court_case {
        return Err(ApiError::BadRequest(
            "if there is a court case or an investigation, or you are not sure, delete nothing and ask a lawyer"
                .to_owned(),
        ));
    }
    check_current_password(
        &state,
        &moderator,
        req.current_password,
        [
            "ALLY_DELETION_PASSWORD_LIMITED",
            "ALLY_DELETION_PASSWORD_FAILED",
        ],
    )
    .await?;
    enforce_user_rate_limit(&state, "ask_account_deletion", &moderator.id, CHANGE_LIMIT)?;
    let now = state.clock.now_unix_ts();
    ask(&state.db, &moderator.id, RemovalStarter::Person, now).map_err(|err| match err {
        AskError::Refused(obstacles) => ApiError::Conflict(
            obstacles
                .iter()
                .map(|found| found.what.text())
                .collect::<Vec<_>>()
                .join("; "),
        ),
        AskError::Db(err) => err.into(),
    })?;
    // They are stored, so the sweep sends them if this fails.
    if let Err(err) = send_again(&state) {
        tracing::error!(error = %err, "messages about the deletion of an account wait for the next sweep");
    }
    Ok((StatusCode::CREATED, answer(&state, &moderator.id)?))
}

async fn cancel_deletion(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<AccountDeletionResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    enforce_user_rate_limit(&state, "cancel_account_deletion", &moderator.id, READ_LIMIT)?;
    let now = state.clock.now_unix_ts();
    cancel(&state.db, &moderator.id, RemovalStarter::Person, now)?;
    answer(&state, &moderator.id)
}

#[derive(Debug, Serialize)]
struct LeavingAlliesResp {
    /// Those who are about to leave come first.
    allies: Vec<LeavingAlly>,
}

/// The names of allies are no record of a person, and the caller works with all of them. So this records no view.
async fn mod_leaving_allies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LeavingAlliesResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let now = state.clock.now_unix_ts();
    let allies = state
        .db
        .in_transaction(|tx| tx.leaving_allies_of_colleague(&moderator.id, now))?;
    Ok(Json(LeavingAlliesResp { allies }))
}

async fn user_leaving_allies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<LeavingAlliesResp>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "leaving_allies", &user_id, READ_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let allies = state
        .db
        .in_transaction(|tx| tx.leaving_allies_of_user(&user_id, now))?;
    Ok(Json(LeavingAlliesResp { allies }))
}
