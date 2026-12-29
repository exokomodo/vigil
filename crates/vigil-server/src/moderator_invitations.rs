//! Invitations to an account as a moderator (#39). An operator makes one here, and a primary ally or a person with
//! [`ally_invitations`](crate::ally_invitations). The invited person chooses their own password and signing key, so that nobody
//! else ever knows them. Whoever an operator invited helps nobody until somebody gives them a role.
//!
//! The secret is in the link after the `#`, which a browser keeps to itself, so it is in no log, proxy or `Referer`. The page
//! sends it in the body of one request. `docs/architecture/server.md` has the format of the link.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::ModeratorPublicKey;

use crate::AppState;
use crate::api::{
    ApiError, MAX_NAME_CHARS, extract_bearer_token, generate_random_token, refuse_binary_data,
};
use crate::db::{
    DEFAULT_ORGANIZATION, DbError, InvitedRole, Inviter, ModeratorInvitation, ModeratorRecord,
    WriteTransaction,
};
use crate::login::{SIGN_IN_LIMIT, check_new_password};
use crate::operators::authenticate_operator;
use crate::rate_limit::RateLimit;
use crate::refusals::Refusal;

/// How long an invitation works (7 days).
pub(crate) const INVITATION_TTL_SECS: u64 = 7 * 86_400;

/// How often somebody can try to create an account with the invitations of one ally or person, all links together. Whoever holds
/// a link learns whether an email address can be used, and an ally or a person can make themselves many links.
const TRIES_PER_INVITER: RateLimit = RateLimit {
    max_requests: 20,
    window_secs: 86_400,
};

/// Longest email address, as RFC 5321 allows.
const MAX_EMAIL_LEN: usize = 254;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/operator/invitations", post(create).get(list))
        .route(
            "/api/v1/operator/invitations/{invitation_id}",
            delete(take_back),
        )
        .route("/api/v1/invitations/accept", post(accept))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteReq {
    /// Which organization the new moderator joins. Without it, the one of the server itself.
    organization_id: Option<String>,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
pub(crate) struct InvitedResp {
    id: String,
    /// What the page puts into the link. The database has only its hash.
    secret: String,
    /// The start of the link. Null if nobody told the server where people reach it, and then the page uses its own address.
    public_address: Option<String>,
    expires_at: u64,
}

impl InvitedResp {
    pub(crate) fn new(state: &AppState, id: String, secret: String, expires_at: u64) -> Self {
        Self {
            id,
            secret,
            public_address: state
                .public_address
                .as_ref()
                .map(|address| address.origin().to_owned()),
            expires_at,
        }
    }
}

/// A new invitation of an operator, with the only copy of its secret.
pub(crate) struct NewInvitation {
    invitation: ModeratorInvitation,
    secret: String,
}

impl NewInvitation {
    pub(crate) fn into_response(self, state: &AppState) -> InvitedResp {
        let ModeratorInvitation { id, expires_at, .. } = self.invitation;
        InvitedResp::new(state, id, self.secret, expires_at)
    }
}

/// Make an invitation to an organization, in the transaction of the caller. `session` is the one of the operator.
pub(crate) fn invite(
    tx: &WriteTransaction<'_>,
    session: &str,
    operator_id: &str,
    organization_id: String,
    now: u64,
) -> Result<NewInvitation, ApiError> {
    // Asked again here, so that no invitation is left over if the operator is removed at the same moment.
    if !tx.is_operator_session_open(session, now)? {
        return Err(ApiError::Unauthorized(
            "invalid or expired operator session".to_owned(),
        ));
    }
    let secret = generate_random_token();
    let invitation = ModeratorInvitation {
        id: format!("inv_{}", Uuid::new_v4().simple()),
        organization_id,
        created_at: now,
        expires_at: now.saturating_add(INVITATION_TTL_SECS),
    };
    tx.insert_moderator_invitation(&invitation, &secret, operator_id)?;
    tx.append_audit_log(
        "operator",
        operator_id,
        "MODERATOR_INVITED",
        Some(&invitation.organization_id),
        &serde_json::json!({
            "invitation_id": invitation.id,
            "expires_at": invitation.expires_at,
        }),
        now,
    )?;
    Ok(NewInvitation { invitation, secret })
}

/// Invite a moderator (`POST /api/v1/operator/invitations`), also the first one of the server.
async fn create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<InviteReq>,
) -> Result<(StatusCode, Json<InvitedResp>), ApiError> {
    let operator_id = authenticate_operator(&state, &headers)?;
    let session = extract_bearer_token(&headers).unwrap_or_default();
    let organization_id = req
        .organization_id
        .unwrap_or_else(|| DEFAULT_ORGANIZATION.to_owned());
    let now = state.clock.now_unix_ts();
    let made = state
        .db
        .in_transaction(|tx| invite(tx, &session, &operator_id, organization_id, now))?;
    Ok((StatusCode::CREATED, Json(made.into_response(&state))))
}

/// What an operator sees of an open invitation. It has no organization, because this page never says which ones there are.
#[derive(Debug, Serialize)]
struct OpenInvitationItem {
    id: String,
    created_at: u64,
    expires_at: u64,
}

impl From<ModeratorInvitation> for OpenInvitationItem {
    fn from(invitation: ModeratorInvitation) -> Self {
        Self {
            id: invitation.id,
            created_at: invitation.created_at,
            expires_at: invitation.expires_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct OpenInvitationsResp {
    invitations: Vec<OpenInvitationItem>,
}

/// List the open invitations of every operator, and none of an ally (`GET /api/v1/operator/invitations`).
async fn list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<OpenInvitationsResp>, ApiError> {
    authenticate_operator(&state, &headers)?;
    let open = state
        .db
        .open_moderator_invitations(state.clock.now_unix_ts())?;
    Ok(Json(OpenInvitationsResp {
        invitations: open.into_iter().map(OpenInvitationItem::from).collect(),
    }))
}

/// Take back an open invitation, whichever operator made it (`DELETE /api/v1/operator/invitations/{id}`). Returns it.
async fn take_back(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(invitation_id): Path<String>,
) -> Result<Json<OpenInvitationItem>, ApiError> {
    let operator_id = authenticate_operator(&state, &headers)?;
    let now = state.clock.now_unix_ts();
    let ended = state.db.in_transaction(|tx| {
        let ended = tx
            .take_back_moderator_invitation(&invitation_id, now)?
            .ok_or_else(|| DbError::NotFound("no open invitation has this ID".to_owned()))?;
        tx.append_audit_log(
            "operator",
            &operator_id,
            "MODERATOR_INVITATION_TAKEN_BACK",
            Some(&ended.organization_id),
            &serde_json::json!({ "invitation_id": ended.id }),
            now,
        )?;
        Ok::<_, DbError>(ended)
    })?;
    Ok(Json(ended.into()))
}

/// Not `Debug`, so that the secrets it carries cannot be printed.
#[derive(Deserialize)]
struct AcceptReq {
    secret: String,
    email: String,
    display_name: String,
    password: String,
    signing_pk_b64: String,
}

#[derive(Debug, Serialize)]
struct AcceptedResp {
    /// What the new moderator tells whoever gives them a role.
    moderator_id: String,
    /// Whether the account can help somebody already, because an ally made the invitation or a person did.
    has_role: bool,
    /// Whether it can only watch until a primary ally approves it, because the person made the invitation themselves.
    awaits_approval: bool,
}

/// The one answer to a secret that is unknown, used, taken back or expired, or whose ally may not invite any more, so that
/// nobody learns which it is.
fn not_open() -> ApiError {
    ApiError::Unauthorized(
        "this invitation does not work; ask whoever sent it for a new one".to_owned(),
    )
}

/// Create the account of an invited moderator (`POST /api/v1/invitations/accept`). Public, because the secret is all that the
/// caller has. Nothing about the account is looked at before the secret is found to be right. If the account cannot be
/// created, the invitation stays open.
async fn accept(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AcceptReq>,
) -> Result<(StatusCode, Json<AcceptedResp>), ApiError> {
    let now = state.clock.now_unix_ts();
    // Counted for each secret, as sign-ins are for each address. It also limits how many email addresses somebody with a
    // link can try, and how many passwords the server hashes for them.
    if !state.invitation_limiter.allow(&req.secret, now) {
        return Err(ApiError::TooManyRequests(format!(
            "too many attempts with this invitation; try again within {} minutes",
            SIGN_IN_LIMIT.window_secs / 60
        )));
    }
    let Some(terms) = state.db.find_moderator_invitation(&req.secret, now)? else {
        state
            .refusals
            .record(&state.db, &Refusal::Invitation, now)?;
        return Err(not_open());
    };

    let email = checked_email(&req.email)?;
    let display_name = checked_name("display_name", &req.display_name)?;
    check_new_password(&req.password, &email).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let public_key = ModeratorPublicKey::from_base64url(&req.signing_pk_b64)
        .map_err(|e| ApiError::BadRequest(format!("invalid moderator Ed25519 public key: {e}")))?;
    if let Some(invited) = &terms.role {
        limit_tries(&state, invited, now)?;
    }
    let password_hash = state.password_checker.hash_new(req.password).await?;

    let moderator_id = format!("mod_{}", Uuid::new_v4().simple());
    // Hashing takes a moment, in which the invitation can end.
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        let invitation = tx
            .use_moderator_invitation(&req.secret, now)?
            .ok_or_else(not_open)?;
        let moderator = ModeratorRecord {
            id: moderator_id.clone(),
            email,
            display_name,
            password_hash,
            signing_pk_b64: public_key.to_base64url(),
            signing_key_id: public_key.key_id().to_owned(),
            created_at: now,
            organization_id: invitation.organization_id,
        };
        tx.insert_moderator(&moderator).map_err(|err| match err {
            // It does not say which of the two, or that somebody has an account.
            DbError::Conflict(_) => ApiError::Conflict(
                "this email address or this key cannot be used for a new account".to_owned(),
            ),
            other => other.into(),
        })?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "MODERATOR_REGISTERED",
            Some(&moderator.id),
            &serde_json::json!({ "key_id": moderator.signing_key_id }),
            now,
        )?;
        if let Some(invited) = &invitation.role {
            tx.give_invited_role(&moderator.id, invited, now)?;
            let (actor_type, actor_id) = match &invited.invited_by {
                Inviter::Ally(ally) => ("moderator", ally),
                Inviter::Person => ("user", &invited.user_id),
            };
            tx.append_audit_log(
                actor_type,
                actor_id,
                "MODERATOR_ASSIGNED",
                Some(&invited.user_id),
                &serde_json::json!({ "moderator_id": moderator.id, "role": invited.role }),
                now,
            )?;
        }
        // About the person or the organization, so that those who saw the invitation see what became of it.
        let about = invitation
            .role
            .as_ref()
            .map_or(&moderator.organization_id, |invited| &invited.user_id);
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "MODERATOR_INVITATION_USED",
            Some(about),
            &serde_json::json!({ "invitation_id": invitation.id }),
            now,
        )?;
        Ok::<_, ApiError>(())
    })?;
    let accepted = AcceptedResp {
        moderator_id,
        has_role: terms.role.is_some(),
        awaits_approval: terms
            .role
            .is_some_and(|invited| invited.invited_by == Inviter::Person),
    };
    Ok((StatusCode::CREATED, Json(accepted)))
}

fn limit_tries(state: &AppState, invited: &InvitedRole, now: u64) -> Result<(), ApiError> {
    let (action, sender) = match &invited.invited_by {
        Inviter::Ally(ally) => ("invitations_of_ally", ally),
        Inviter::Person => ("invitations_of_person", &invited.user_id),
    };
    if state
        .rate_limiter
        .allow(action, sender, TRIES_PER_INVITER, now)
    {
        return Ok(());
    }
    Err(ApiError::TooManyRequests(
        "too many attempts with invitations from whoever sent this one; try again tomorrow"
            .to_owned(),
    ))
}

fn checked_email(typed: &str) -> Result<String, ApiError> {
    let email = typed.trim().to_ascii_lowercase();
    let has_both_parts = email
        .rsplit_once('@')
        .is_some_and(|(name, domain)| !name.is_empty() && !domain.is_empty());
    if !has_both_parts
        || email.len() > MAX_EMAIL_LEN
        || email.contains(|c: char| c.is_whitespace() || c.is_control())
    {
        return Err(ApiError::BadRequest(
            "that is not an email address".to_owned(),
        ));
    }
    refuse_binary_data("email", &email)?;
    Ok(email)
}

/// The name in `field`, without spaces around it.
pub(crate) fn checked_name(field: &str, typed: &str) -> Result<String, ApiError> {
    let name = typed.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "{field} must have 1 to {MAX_NAME_CHARS} characters, all on one line"
        )));
    }
    refuse_binary_data(field, name)?;
    Ok(name.to_owned())
}
