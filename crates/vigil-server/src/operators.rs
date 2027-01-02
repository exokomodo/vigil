//! Accounts for the people who run the server, and how the server is doing. They can also add an organization, in
//! `organizations.rs`, but not look into one, and turn the sign-in of a moderator off and on, in `moderator_accounts.rs`.
//!
//! The first operator of a new server creates the account with its setup token, and invites the first moderator. Every other
//! operator is made with a command on the machine.
//!
//! An operator is not a moderator (#39). Their accounts and sessions are in tables of their own, so a route for
//! moderators, users or devices cannot accept an operator's session even if it forgets a check, and the other way
//! round. No route for operators may show anything about a user or say whom a moderator helps, assign anybody or change
//! a password.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::api::{ApiError, extract_bearer_token, generate_random_token};
use crate::apns::{self, ApplePushStatus};
use crate::backups::LastBackupResp;
use crate::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use crate::db::{Database, DbError, OperatorAccount, hash_password};
use crate::keys::create_private_file;
use crate::list_fetch::{ListFetcher, ListProblem, next_try_at};
use crate::login::{SIGN_IN_LIMIT, SignInOutcome, check_new_password};
use crate::metrics::{CheckState, Readiness, readiness};
use crate::rate_limit::RateLimit;
use crate::record_deletion::{DeletionListState, DeletionLists};
use crate::refusals::Refusal;

/// How long an operator stays signed in (12 hours).
const SESSION_TTL_SECS: u64 = 12 * 3_600;

/// Longest sign-in name.
const MAX_NAME_LEN: usize = 64;

/// Audit entries of one kind that failed sign-ins to one account may cause.
const LOGIN_AUDIT_LIMIT: RateLimit = RateLimit {
    max_requests: 1,
    window_secs: SIGN_IN_LIMIT.window_secs,
};

/// Why an operator account was not created. There is no account then.
#[derive(Debug, thiserror::Error)]
pub enum CreateOperatorError {
    /// The file for the password is there already, or could not be written.
    #[error("no account was created, because {} cannot be created: {source}", path.display())]
    PasswordFile {
        /// The file that was named.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },

    /// The name cannot be used, or the database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

fn is_usable_name(name: &str) -> bool {
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    !name.is_empty() && name.len() <= MAX_NAME_LEN && name.chars().all(is_allowed)
}

fn unusable_name() -> String {
    format!("the name must be 1 to {MAX_NAME_LEN} letters, digits, dots, hyphens or underscores")
}

/// Create an operator who signs in with `name` and a random password, and return the ID of the account
/// (`opr_...`). The password goes only into a new file that its owner alone can read. The database has its hash.
///
/// Only the command on the machine itself calls this. Whoever can run it can read the database anyway, so the
/// account gives them nothing that they did not have. The first operator of a new server can use the setup token instead.
///
/// # Errors
///
/// Returns [`CreateOperatorError::PasswordFile`] if the file exists or cannot be written, and
/// [`CreateOperatorError::Db`] with [`DbError::Conflict`] if the name cannot be used or is taken, or with another
/// [`DbError`] on failure.
pub fn create_operator(
    db: &Database,
    name: &str,
    password_file: &Path,
    now: u64,
) -> Result<String, CreateOperatorError> {
    if !is_usable_name(name) {
        return Err(DbError::Conflict(unusable_name()).into());
    }
    let id = format!("opr_{}", Uuid::new_v4().simple());
    let password = generate_random_token();
    let password_hash = hash_password(&password)?;
    // Before the account, so that there is never one whose password nobody has.
    create_private_file(password_file, &format!("{password}\n")).map_err(|source| {
        CreateOperatorError::PasswordFile {
            path: password_file.to_owned(),
            source,
        }
    })?;
    let stored = db.in_transaction(|tx| {
        tx.insert_operator(&id, name, &password_hash, now)?;
        let details = serde_json::json!({ "operator_id": id });
        record_account_change(tx, COMMAND, "OPERATOR_CREATED", &details, now)
    });
    if let Err(err) = stored {
        if let Err(left) = std::fs::remove_file(password_file) {
            tracing::warn!(error = %left, "could not remove the file of an account that was not created");
        }
        return Err(err.into());
    }
    Ok(id)
}

/// Remove the operator who signs in with `name`, and end their sessions and the invitations that they made and nobody used.
/// This is also how a lost password is replaced. Returns the ID of the account.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if there is no such operator, or another [`DbError`] on failure.
pub fn remove_operator(db: &Database, name: &str, now: u64) -> Result<String, DbError> {
    db.in_transaction(|tx| {
        let ended = tx.end_invitations_of_operator(name, now)?;
        let id = tx
            .delete_operator(name)?
            .ok_or_else(|| DbError::NotFound("no operator has this name".to_owned()))?;
        let details = serde_json::json!({ "operator_id": id, "invitations_ended": ended });
        record_account_change(tx, COMMAND, "OPERATOR_REMOVED", &details, now)?;
        Ok(id)
    })
}

/// Who the log says made a change with a command on the machine.
const COMMAND: &str = "vigil-server";

/// The entry has no target, which makes it one about the server itself: every moderator can see it.
fn record_account_change(
    tx: &crate::db::WriteTransaction<'_>,
    actor_id: &str,
    action: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    tx.append_audit_log("operator", actor_id, action, None, details, now)?;
    Ok(())
}

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/operator/register", post(register))
        .route("/api/v1/operator/login", post(login))
        .route("/api/v1/operator/logout", post(logout))
        .route("/api/v1/operator/status", get(status))
}

/// Require an operator's session in the `Authorization` header, and return the ID of the operator. No cookie holds
/// one, so another page cannot make a browser send it.
pub(crate) fn authenticate_operator(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let token = extract_bearer_token(headers)
        .ok_or_else(|| ApiError::Unauthorized("missing operator session token".to_owned()))?;
    state
        .db
        .authenticate_operator_session(&token, state.clock.now_unix_ts())?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired operator session".to_owned()))
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct RegisterOperatorReq {
    name: String,
    password: String,
}

#[derive(Debug, Serialize)]
struct RegisteredOperatorResp {
    operator_id: String,
}

/// Whether the request has the setup token, and the token still works. Every other request gets the same answer.
fn check_setup_token<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<&'a BootstrapToken, ApiError> {
    let sent = headers
        .get(BOOTSTRAP_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    let token = state
        .bootstrap_token
        .as_ref()
        .filter(|token| sent.is_some_and(|sent| token.matches(sent)));
    if let Some(token) = token
        && state.db.is_unclaimed()?
        && !state.db.is_setup_token_used(token.digest())?
    {
        return Ok(token);
    }
    refuse_setup(state)
}

fn refuse_setup<T>(state: &AppState) -> Result<T, ApiError> {
    let now = state.clock.now_unix_ts();
    state
        .refusals
        .record(&state.db, &Refusal::BootstrapToken, now)?;
    Err(ApiError::Unauthorized(
        "missing or invalid bootstrap token".to_owned(),
    ))
}

/// Create the first operator of a new server (`POST /api/v1/operator/register`) with its setup token, while there is neither
/// an operator nor a moderator. The operator then invites the first moderator.
async fn register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterOperatorReq>,
) -> Result<(StatusCode, Json<RegisteredOperatorResp>), ApiError> {
    let token = check_setup_token(&state, &headers)?;
    if !is_usable_name(&req.name) {
        return Err(ApiError::BadRequest(unusable_name()));
    }
    if req.password.trim().eq_ignore_ascii_case(&req.name) {
        return Err(ApiError::BadRequest(
            "the password must not be the name of the account".to_owned(),
        ));
    }
    check_new_password(&req.password, &req.name)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let password_hash = state.password_checker.hash_new(req.password).await?;
    let id = format!("opr_{}", Uuid::new_v4().simple());
    let now = state.clock.now_unix_ts();
    let is_created = state.db.in_transaction(|tx| {
        // Asked again here, because hashing takes a moment, in which somebody else can be faster.
        if !tx.use_setup_token(token.digest())? {
            return Ok(false);
        }
        tx.insert_operator(&id, &req.name, &password_hash, now)?;
        let details = serde_json::json!({ "operator_id": id });
        record_account_change(tx, &id, "OPERATOR_CREATED", &details, now)?;
        Ok::<_, DbError>(true)
    })?;
    if !is_created {
        return refuse_setup(&state);
    }
    Ok((
        StatusCode::CREATED,
        Json(RegisteredOperatorResp { operator_id: id }),
    ))
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct OperatorLoginReq {
    name: String,
    password: String,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct OperatorLoginResp {
    token: String,
    expires_at: u64,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OperatorLoginReq>,
) -> Result<Json<OperatorLoginResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    let found = state.db.get_operator(&req.name)?;
    let outcome = state
        .password_checker
        .attempt(
            state.clock.as_ref(),
            // Counted apart from a moderator whose email address is the same text.
            &format!("operator {}", req.name),
            req.password,
            found
                .as_ref()
                .map(|operator| operator.password_hash.as_str()),
        )
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let operator = match (outcome, found) {
        (SignInOutcome::Accepted, Some(operator)) => operator,
        (SignInOutcome::Limited, found) => {
            record_refused_login(&state, found, "OPERATOR_LOGIN_LIMITED", now);
            return Err(ApiError::TooManyRequests(format!(
                "too many failed sign-ins for this name; try again within {} minutes",
                SIGN_IN_LIMIT.window_secs / 60
            )));
        }
        (_, found) => {
            record_refused_login(&state, found, "OPERATOR_LOGIN_FAILED", now);
            return Err(ApiError::Unauthorized(
                "invalid name or password".to_owned(),
            ));
        }
    };

    let expires_at = now.saturating_add(SESSION_TTL_SECS);
    let token = generate_random_token();
    state.db.in_transaction(|tx| {
        tx.insert_operator_session(&token, &operator.id, now, expires_at)?;
        tx.append_audit_log(
            "operator",
            &operator.id,
            "OPERATOR_LOGIN",
            Some(&operator.id),
            &serde_json::json!({ "expires_at": expires_at }),
            now,
        )?;
        Ok::<_, DbError>(())
    })?;
    Ok(Json(OperatorLoginResp { token, expires_at }))
}

/// Record a refused sign-in to an existing account, at most once per window for each `action`. The write happens in
/// the background, so the answer takes no longer than for a name without an account.
fn record_refused_login(
    state: &Arc<AppState>,
    operator: Option<OperatorAccount>,
    action: &'static str,
    now: u64,
) {
    let Some(OperatorAccount { id, .. }) = operator else {
        return;
    };
    let state = Arc::clone(state);
    tokio::spawn(async move {
        if !state
            .rate_limiter
            .allow(action, &id, LOGIN_AUDIT_LIMIT, now)
        {
            return;
        }
        let details = serde_json::json!({ "window_secs": LOGIN_AUDIT_LIMIT.window_secs });
        let recorded = state.db.append_audit_log(
            "unauthenticated",
            "unknown",
            action,
            Some(&id),
            &details,
            now,
        );
        if let Err(err) = recorded {
            tracing::error!(operator_id = id, error = %err, "failed to record a refused sign-in");
        }
    });
}

#[derive(Debug, Serialize)]
struct OperatorLogoutResp {
    sessions_ended: usize,
}

/// End every session of the signed-in operator, so that one forgotten on another computer ends too.
async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<OperatorLogoutResp>, ApiError> {
    let operator_id = authenticate_operator(&state, &headers)?;
    let sessions_ended = state.db.in_transaction(|tx| {
        let ended = tx.end_operator_sessions(&operator_id)?;
        tx.append_audit_log(
            "operator",
            &operator_id,
            "OPERATOR_LOGOUT",
            Some(&operator_id),
            &serde_json::json!({ "sessions_ended": ended }),
            state.clock.now_unix_ts(),
        )?;
        Ok::<_, DbError>(ended)
    })?;
    Ok(Json(OperatorLogoutResp { sessions_ended }))
}

/// Alert deliveries since the server started, over all channels. Never says whose.
#[derive(Debug, Serialize)]
struct AlertCounts {
    delivered: u64,
    failed: u64,
    dropped: u64,
    waiting: usize,
}

/// How a source of the lists of sites is doing.
#[derive(Debug, Serialize)]
struct ListSourceResp {
    id: String,
    /// When its last good text was fetched. Null if there is none.
    fetched_at: Option<u64>,
    /// Why the last attempt failed. Null if it did not, or if there was none.
    problem: Option<ListProblem>,
    /// From when the server tries again. Null if the last attempt did not fail.
    next_try_at: Option<u64>,
}

/// Everything that an operator can see. States, counts, sizes and times of the server itself. A new field must not
/// be about a user, a device or a moderator, not even as a number.
#[derive(Debug, Serialize)]
struct ServerStatusResp {
    version: &'static str,
    server_unix_ts: u64,
    started_at: u64,
    checks: Readiness,
    /// Null before the first sweep.
    last_sweep_at: Option<u64>,
    /// Whether deleting on schedule works. It fails, and deletes nothing, if the holds cannot be read.
    deletions: CheckState,
    /// Whether a backup that is restored would bring back a record that was deleted.
    deletion_list: DeletionListState,
    database_bytes: u64,
    alerts: AlertCounts,
    last_backup: LastBackupResp,
    /// Null if the server fetches no lists.
    list_sources: Option<Vec<ListSourceResp>>,
    /// When the list that devices can get was made. Null if there is none.
    list_made_at: Option<u64>,
    /// Whether the last attempt to make a newer one failed.
    list_remake_failed: bool,
    /// Whether managed Apple devices are woken, and when the push certificate ends.
    apple_push: ApplePushStatus,
}

fn list_sources(state: &AppState) -> Result<Option<Vec<ListSourceResp>>, DbError> {
    let Some(fetcher) = &state.list_fetcher else {
        return Ok(None);
    };
    let has_list = state.db.newest_fetched_list()?.is_some();
    let now = state.clock.now_unix_ts();
    let sources = fetcher.sources().iter().map(|source| {
        let stored = state.db.list_source(&source.id)?;
        Ok(ListSourceResp {
            id: source.id.clone(),
            fetched_at: stored
                .as_ref()
                .and_then(|s| Some(s.text.as_ref()?.fetched_at)),
            next_try_at: stored
                .as_ref()
                .filter(|s| s.problem.is_some())
                .map(|s| next_try_at(s, has_list, now)),
            problem: stored.and_then(|s| s.problem),
        })
    });
    sources.collect::<Result<_, _>>().map(Some)
}

/// Not recorded as a view, because it shows no record.
async fn status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<ServerStatusResp>, ApiError> {
    authenticate_operator(&state, &headers)?;
    let last_backup = state.last_backup().await;
    let now = state.clock.now_unix_ts();
    let deliveries = state.dispatcher.delivery_stats();
    Ok(Json(ServerStatusResp {
        version: env!("CARGO_PKG_VERSION"),
        server_unix_ts: now,
        started_at: state.metrics.started_at(),
        checks: readiness(&state),
        last_sweep_at: state.metrics.last_sweep_at(),
        deletions: state.metrics.deletions(),
        deletion_list: state
            .deletion_lists
            .as_ref()
            .map_or(DeletionListState::Unknown, DeletionLists::state),
        database_bytes: state.db.size_bytes()?,
        alerts: AlertCounts {
            delivered: deliveries.delivered,
            failed: deliveries.failed,
            dropped: deliveries.dropped,
            waiting: deliveries.waiting,
        },
        last_backup: LastBackupResp::new(last_backup, now),
        list_sources: list_sources(&state)?,
        list_made_at: state.db.newest_fetched_list()?.map(|list| list.made_at),
        list_remake_failed: state
            .list_fetcher
            .as_ref()
            .is_some_and(ListFetcher::remake_failed),
        apple_push: apns::status(&state),
    }))
}
