//! The accounts of moderators, for whoever runs the server: who has one, and turning a sign-in off and on (#39).
//!
//! This is not a way to see or loosen anything. The operator learns the name, the email address and whether the sign-in is
//! on, and never whom a moderator helps. Turning it off changes nothing on a device, and alerts still go out. Everybody
//! concerned is told in the same transaction, because otherwise an operator could quietly leave a person with nobody who
//! can act for them.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::alert_retries::send_again;
use crate::api::{ApiError, enforce_user_rate_limit};
use crate::operators::authenticate_operator;
use crate::rate_limit::RateLimit;
use crate::record_deletion::mail;
use crate::sign_in_switch_alerts::SwitchAlert;

/// For each account. Every change sends a message to everybody concerned, so many would bury the one that matters.
const SWITCH_LIMIT: RateLimit = RateLimit {
    max_requests: 20,
    window_secs: 3_600,
};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/operator/moderators", get(list))
        .route(
            "/api/v1/operator/moderators/{moderator_id}/sign-in",
            put(switch),
        )
}

/// Everything that the operator sees of an account. A new field must not say anything about the people whom the moderator
/// helps, not even how many there are.
#[derive(Debug, Serialize)]
struct ModeratorAccountItem {
    moderator_id: String,
    display_name: String,
    email: String,
    sign_in_on: bool,
}

#[derive(Debug, Serialize)]
struct ModeratorAccountsResp {
    moderators: Vec<ModeratorAccountItem>,
}

/// No view is recorded, because this shows nobody's record.
async fn list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<ModeratorAccountsResp>, ApiError> {
    authenticate_operator(&state, &headers)?;
    let accounts = state.db.moderator_accounts()?.into_iter();
    Ok(Json(ModeratorAccountsResp {
        moderators: accounts
            .map(|account| ModeratorAccountItem {
                moderator_id: account.id,
                display_name: account.display_name,
                email: account.email,
                sign_in_on: account.is_on,
            })
            .collect(),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchSignInReq {
    sign_in_on: bool,
}

/// It does not say how many sessions ended, because that would tell the operator whether the moderator was at work.
#[derive(Debug, Serialize)]
struct SwitchSignInResp {
    sign_in_on: bool,
}

/// Turn the sign-in of a moderator off or on. If it was like that already, nothing happens and nobody is told again.
async fn switch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(moderator_id): Path<String>,
    Json(req): Json<SwitchSignInReq>,
) -> Result<Json<SwitchSignInResp>, ApiError> {
    let operator_id = authenticate_operator(&state, &headers)?;
    enforce_user_rate_limit(
        &state,
        "switch_moderator_sign_in",
        &moderator_id,
        SWITCH_LIMIT,
    )?;
    let now = state.clock.now_unix_ts();
    let is_on = req.sign_in_on;
    let changed = state.db.in_transaction(|tx| {
        tx.switch_moderator_sign_in(&moderator_id, &operator_id, is_on, now)
    })?;
    if let Some(addresses) = changed {
        // They are stored, so the sweep sends them if this fails.
        if let Err(err) = send_again(&state) {
            tracing::error!(error = %err, "messages about a moderator sign-in wait for the next sweep");
        }
        match state.db.utc_date(now) {
            Ok(day) => {
                if let Some(address) = addresses.ally {
                    mail(&state, address, SwitchAlert::mail_to_ally(&day, is_on));
                }
                for address in addresses.people {
                    mail(&state, address, SwitchAlert::mail_to_person(&day, is_on));
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "nobody got an email about a moderator sign-in");
            }
        }
    }
    Ok(Json(SwitchSignInResp { sign_in_on: is_on }))
}
