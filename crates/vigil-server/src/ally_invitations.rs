//! Invitations from a primary ally to somebody who is to help one person (#39). The link and the page are those of
//! [`moderator_invitations`](crate::moderator_invitations). Accepting one creates the account and gives it the role that the
//! ally chose, for this person only. An operator does not see these invitations.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_moderator_assigned, ensure_role_name,
    generate_random_token, hand_out, record_view,
};
use crate::db::{AllyInvitation, DbError, RecordKind, WriteTransaction};
use crate::moderator_invitations::{INVITATION_TTL_SECS, InvitedResp, checked_name};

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
}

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
        invited_by: ally,
        invited_name,
        role: req.role,
        created_at: now,
        expires_at: now.saturating_add(INVITATION_TTL_SECS),
    };
    hand_out(&state, &headers, now, |tx| {
        // As long as the pages show it. A new invitation would say that it was called off before everybody is told.
        if tx.shown_record_deletion(&invitation.user_id)?.is_some() {
            return Err(DbError::Conflict(
                "somebody asked to delete the record of this person, so nobody new can be invited"
                    .to_owned(),
            ));
        }
        tx.insert_ally_invitation(&invitation, &secret)?;
        // Without the name. The person sees that on their page.
        tx.append_audit_log(
            "moderator",
            &invitation.invited_by,
            "MODERATOR_INVITED",
            Some(&invitation.user_id),
            &serde_json::json!({
                "invitation_id": invitation.id,
                "expires_at": invitation.expires_at,
                "role": invitation.role,
            }),
            now,
        )?;
        Ok(())
    })?;
    let made = InvitedResp::new(&state, invitation.id, secret, invitation.expires_at);
    Ok((StatusCode::CREATED, Json(made)))
}

/// An open invitation, for the primary allies of the person and for the person.
#[derive(Debug, Serialize)]
pub(crate) struct AllyInvitationItem {
    id: String,
    invited_name: String,
    role: String,
    /// The name of the ally who made it.
    invited_by: String,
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
            let ally = state.db.get_moderator_by_id(&invitation.invited_by)?;
            Ok(AllyInvitationItem {
                id: invitation.id,
                invited_name: invitation.invited_name,
                role: invitation.role,
                invited_by: ally.map_or(invitation.invited_by, |ally| ally.display_name),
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

/// List the open invitations of every primary ally of this person (`GET /api/v1/mod/users/{user_id}/invitations`).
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

/// Take back an open invitation, whichever primary ally made it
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
            return Err(ApiError::NotFound(
                "no open invitation has this ID".to_owned(),
            ));
        }
        tx.append_audit_log(
            "moderator",
            &ally,
            "MODERATOR_INVITATION_TAKEN_BACK",
            Some(&user_id),
            &serde_json::json!({ "invitation_id": invitation_id }),
            now,
        )?;
        Ok::<_, ApiError>(())
    })?;
    Ok(Json(TakenBackResp { id: invitation_id }))
}
