//! Invitations to help one person (#39), from a primary ally of theirs or from the person. The link and the page are those of
//! [`moderator_invitations`](crate::moderator_invitations). Accepting one creates the account and gives it a role for this
//! person only. An operator does not see these invitations.
//!
//! An ally chooses the role. Whoever comes from the person only watches until a primary ally approves them, because a release
//! always needs somebody other than the person, and nobody can tell whether the new account is theirs.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, authenticate_user, enforce_user_rate_limit,
    ensure_moderator_assigned, ensure_role_name, generate_random_token, hand_out, record_view,
};
use crate::db::{AllyInvitation, DbError, Inviter, RecordKind, WriteTransaction};
use crate::moderator_invitations::{INVITATION_TTL_SECS, InvitedResp, checked_name};
use crate::rate_limit::RateLimit;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/users/{user_id}/invitations",
            get(list).post(create),
        )
        .route(
            "/api/v1/mod/users/{user_id}/invitations/{invitation_id}",
            delete(take_back),
        )
        .route("/api/v1/user/{user_id}/invitations", post(create_own))
        .route(
            "/api/v1/user/{user_id}/invitations/{invitation_id}",
            delete(take_back_own),
        )
}

/// How often a person can make an invitation, also if they take each back.
const OWN_INVITATION_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 86_400,
};

/// Require an ally of the person, and a primary one. Whoever does not help the person gets the usual answer.
fn authenticate_primary(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<String, ApiError> {
    let ally = authenticate_moderator(state, headers)?.id;
    ensure_moderator_assigned(state, &ally, user_id)?;
    state
        .db
        .in_transaction(|tx| ensure_primary(tx, &ally, user_id))?;
    Ok(ally)
}

fn ensure_primary(tx: &WriteTransaction<'_>, ally: &str, user_id: &str) -> Result<(), ApiError> {
    if tx.is_primary(ally, user_id)? {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "only a primary ally of this person can invite somebody to help them".to_owned(),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteAllyReq {
    /// Whom the ally invites. The person sees it. It is not looked up anywhere.
    invited_name: String,
    role: String,
}

/// Invite somebody to help this person (`POST /api/v1/mod/users/{user_id}/invitations`).
async fn create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<InviteAllyReq>,
) -> Result<(StatusCode, Json<InvitedResp>), ApiError> {
    let ally = authenticate_primary(&state, &headers, &user_id)?;
    ensure_role_name(&req.role)?;
    let invited_name = checked_name("invited_name", &req.invited_name)?;
    let now = state.clock.now_unix_ts();
    let secret = generate_random_token();
    let invitation = AllyInvitation {
        id: format!("inv_{}", Uuid::new_v4().simple()),
        user_id,
        invited_by: Inviter::Ally(ally.clone()),
        invited_name,
        role: req.role,
        created_at: now,
        expires_at: now.saturating_add(INVITATION_TTL_SECS),
    };
    hand_out(&state, &headers, now, |tx| {
        refuse_before_deletion(tx, &invitation.user_id)?;
        tx.insert_ally_invitation(&invitation, &secret)?;
        log_invited(tx, ("moderator", &ally), &invitation)
    })?;
    let made = InvitedResp::new(&state, invitation.id, secret, invitation.expires_at);
    Ok((StatusCode::CREATED, Json(made)))
}

/// As long as the pages show the deletion. A new invitation would say that it was called off before everybody is told.
fn refuse_before_deletion(tx: &WriteTransaction<'_>, user_id: &str) -> Result<(), DbError> {
    if tx.shown_record_deletion(user_id)?.is_none() {
        return Ok(());
    }
    Err(DbError::Conflict(
        "somebody asked to delete the record of this person, so nobody new can be invited"
            .to_owned(),
    ))
}

/// Without the name. The person and their primary allies see that on their page.
fn log_invited(
    tx: &WriteTransaction<'_>,
    (actor_type, actor_id): (&str, &str),
    invitation: &AllyInvitation,
) -> Result<(), DbError> {
    tx.append_audit_log(
        actor_type,
        actor_id,
        "MODERATOR_INVITED",
        Some(&invitation.user_id),
        &serde_json::json!({
            "invitation_id": invitation.id,
            "expires_at": invitation.expires_at,
            "role": invitation.role,
        }),
        invitation.created_at,
    )
}

/// Require the person themselves, signed in. A device of theirs is not enough, because its key says nothing about who asks.
/// Returns the token of the session.
fn authenticate_person(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<String, ApiError> {
    let (session, signed_in) = authenticate_user(state, headers)?;
    if signed_in != user_id {
        return Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ));
    }
    Ok(session)
}

/// Refuse a session that ended after [`authenticate_person`], in the transaction that makes the change.
fn ensure_still_signed_in(
    tx: &WriteTransaction<'_>,
    session: &str,
    user_id: &str,
    now: u64,
) -> Result<(), ApiError> {
    if tx.is_user_session_open(session, user_id, now)? {
        return Ok(());
    }
    Err(ApiError::Unauthorized(
        "invalid or expired user session".to_owned(),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteForMyselfReq {
    /// Whom the person invites. Their primary allies see it. It is not looked up anywhere. There is no role to choose.
    invited_name: String,
}

/// Invite somebody to help the person who asks (`POST /api/v1/user/{user_id}/invitations`).
async fn create_own(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<InviteForMyselfReq>,
) -> Result<(StatusCode, Json<InvitedResp>), ApiError> {
    let session = authenticate_person(&state, &headers, &user_id)?;
    let invited_name = checked_name("invited_name", &req.invited_name)?;
    enforce_user_rate_limit(&state, "invite_ally", &user_id, OWN_INVITATION_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let secret = generate_random_token();
    let invitation = AllyInvitation {
        id: format!("inv_{}", Uuid::new_v4().simple()),
        user_id,
        invited_by: Inviter::Person,
        invited_name,
        role: "viewer".to_owned(),
        created_at: now,
        expires_at: now.saturating_add(INVITATION_TTL_SECS),
    };
    state.db.in_transaction(|tx| {
        ensure_still_signed_in(tx, &session, &invitation.user_id, now)?;
        refuse_before_deletion(tx, &invitation.user_id)?;
        tx.insert_invitation_of_person(&invitation, &secret, &session)?;
        log_invited(tx, ("user", &invitation.user_id), &invitation)?;
        Ok::<_, ApiError>(())
    })?;
    let made = InvitedResp::new(&state, invitation.id, secret, invitation.expires_at);
    Ok((StatusCode::CREATED, Json(made)))
}

/// Take back an open invitation that the person made themselves
/// (`DELETE /api/v1/user/{user_id}/invitations/{invitation_id}`).
async fn take_back_own(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, invitation_id)): Path<(String, String)>,
) -> Result<Json<TakenBackResp>, ApiError> {
    let session = authenticate_person(&state, &headers, &user_id)?;
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        ensure_still_signed_in(tx, &session, &user_id, now)?;
        if !tx.take_back_own_invitation(&invitation_id, &user_id, now)? {
            return Err(not_open());
        }
        log_taken_back(tx, ("user", &user_id), &user_id, &invitation_id, now)?;
        Ok(())
    })?;
    Ok(Json(TakenBackResp { id: invitation_id }))
}

fn not_open() -> ApiError {
    ApiError::NotFound("no open invitation has this ID".to_owned())
}

fn log_taken_back(
    tx: &WriteTransaction<'_>,
    (actor_type, actor_id): (&str, &str),
    user_id: &str,
    invitation_id: &str,
    now: u64,
) -> Result<(), DbError> {
    tx.append_audit_log(
        actor_type,
        actor_id,
        "MODERATOR_INVITATION_TAKEN_BACK",
        Some(user_id),
        &serde_json::json!({ "invitation_id": invitation_id }),
        now,
    )
}

/// An open invitation, for the primary allies of the person and for the person.
#[derive(Debug, Serialize)]
pub(crate) struct AllyInvitationItem {
    id: String,
    invited_name: String,
    role: String,
    /// The name of the ally who made it. Null if the person did.
    invited_by: Option<String>,
    created_at: u64,
    expires_at: u64,
}

/// The open invitations to help `user_id`, newest first.
pub(crate) fn open_invitations(
    state: &AppState,
    user_id: &str,
    now: u64,
) -> Result<Vec<AllyInvitationItem>, DbError> {
    let open = state.db.open_ally_invitations(user_id, now)?;
    open.into_iter()
        .map(|invitation| {
            let invited_by = match invitation.invited_by {
                Inviter::Person => None,
                Inviter::Ally(id) => {
                    let ally = state.db.get_moderator_by_id(&id)?;
                    Some(ally.map_or(id, |ally| ally.display_name))
                }
            };
            Ok(AllyInvitationItem {
                id: invitation.id,
                invited_name: invitation.invited_name,
                role: invitation.role,
                invited_by,
                created_at: invitation.created_at,
                expires_at: invitation.expires_at,
            })
        })
        .collect()
}

#[derive(Debug, Serialize)]
struct AllyInvitationsResp {
    invitations: Vec<AllyInvitationItem>,
}

/// List the open invitations of this person and of every primary ally of theirs (`GET /api/v1/mod/users/{user_id}/invitations`).
async fn list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<AllyInvitationsResp>, ApiError> {
    let ally = authenticate_primary(&state, &headers, &user_id)?;
    let invitations = open_invitations(&state, &user_id, state.clock.now_unix_ts())?;
    record_view(&state, &ally, Some(&user_id), RecordKind::Overview)?;
    Ok(Json(AllyInvitationsResp { invitations }))
}

#[derive(Debug, Serialize)]
struct TakenBackResp {
    id: String,
}

/// Take back an open invitation, whichever primary ally or the person made it
/// (`DELETE /api/v1/mod/users/{user_id}/invitations/{invitation_id}`).
async fn take_back(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, invitation_id)): Path<(String, String)>,
) -> Result<Json<TakenBackResp>, ApiError> {
    let ally = authenticate_primary(&state, &headers, &user_id)?;
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        // The role can end between the two transactions.
        ensure_primary(tx, &ally, &user_id)?;
        if !tx.take_back_ally_invitation(&invitation_id, &user_id, now)? {
            return Err(not_open());
        }
        log_taken_back(tx, ("moderator", &ally), &user_id, &invitation_id, now)?;
        Ok::<_, ApiError>(())
    })?;
    Ok(Json(TakenBackResp { id: invitation_id }))
}
