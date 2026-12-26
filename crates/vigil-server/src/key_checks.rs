//! Key check-ups: a moderator proves now and then that they still have their signing key, and the people
//! who depend on that key see when it was last proven.
//!
//! A proof approves nothing, and no device sees it. A key that was never proven, or not lately, still works.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    KEY_CHECK_INTERVAL_SECS, KeyCheckChallenge, KeyCheckError, KeyCheckState, ModeratorPublicKey,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, enforce_user_rate_limit, ensure_moderator_assigned,
    record_view,
};
use crate::db::{
    DeviceRecord, ModeratorRecord, OpenKeyCheck, RecordKind, WriteTransaction, is_acting_role,
};
use crate::rate_limit::RateLimit;

/// How long a moderator has to sign a challenge (1 hour).
pub const KEY_CHECK_TTL_SECS: u64 = 3_600;

/// Challenges that one moderator may ask for. Each can cause one failed answer in the audit log.
const KEY_CHECK_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// How long a request to change the key holders stays in the list (30 days).
const HOLDER_CHANGES_SHOWN_SECS: u64 = 30 * 86_400;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/key-checks",
            get(mod_own_key_check).post(mod_start_key_check),
        )
        .route("/api/v1/mod/key-checks/answer", post(mod_answer_key_check))
        .route(
            "/api/v1/mod/users/{user_id}/key-checks",
            get(mod_user_key_checks),
        )
}

/// When a key was last proven, and what that says now.
#[derive(Debug, Serialize)]
struct KeyProof {
    key_id: String,
    state: KeyCheckState,
    /// `None` if the key was never proven.
    last_proven_at: Option<u64>,
    /// When the next check-up is due. `None` if the first one still is.
    due_at: Option<u64>,
}

fn key_proof(state: &AppState, key_id: &str) -> Result<KeyProof, ApiError> {
    let last_proven_at = state.db.key_proven_at(key_id)?;
    Ok(KeyProof {
        key_id: key_id.to_owned(),
        state: KeyCheckState::at(last_proven_at, state.clock.now_unix_ts()),
        last_proven_at,
        due_at: last_proven_at.map(|at| at.saturating_add(KEY_CHECK_INTERVAL_SECS)),
    })
}

/// A key that signs for a user or helps to release one of their devices.
#[derive(Debug, Serialize)]
struct KeyHolder {
    /// Name of the holder. `None` if the key belongs to nobody who is assigned to the user. Such a holder
    /// has to register and sign in here before they can prove the key.
    display_name: Option<String>,
    /// Devices that the key helps to release.
    device_ids: Vec<String>,
    #[serde(flatten)]
    proof: KeyProof,
}

/// Every key that a user depends on, as far as the server knows them.
#[derive(Debug, Serialize)]
pub(crate) struct KeyHolders {
    holders: Vec<KeyHolder>,
    /// Devices that did not say who can release them, so that `holders` may lack some.
    unknown_device_ids: Vec<String>,
    /// Requests of the last 30 days to change who can release a device, newest first.
    holder_changes: Vec<HolderChange>,
}

/// What became of a request to change the key holders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HolderChangeState {
    /// More key holders have to sign it.
    Waiting,
    /// Enough of them signed it, so the device accepts it.
    Signed,
    /// Too few of them signed it in time.
    NotSigned,
}

#[derive(Debug, Serialize)]
struct HolderChange {
    device_id: String,
    /// Name of the moderator who asked for it.
    asked_by: String,
    asked_at: u64,
    /// Until when the others can sign.
    expires_at: u64,
    state: HolderChangeState,
}

fn holder_changes(state: &AppState, user_id: &str) -> Result<Vec<HolderChange>, ApiError> {
    let now = state.clock.now_unix_ts();
    let since = now.saturating_sub(HOLDER_CHANGES_SHOWN_SECS);
    let asked = state.db.asked_holder_changes(user_id, since)?;
    Ok(asked
        .into_iter()
        .map(|change| HolderChange {
            state: match change.status.as_str() {
                "approved" => HolderChangeState::Signed,
                "pending" if now <= change.expires_at => HolderChangeState::Waiting,
                _ => HolderChangeState::NotSigned,
            },
            device_id: change.device_id,
            asked_by: change.asked_by,
            asked_at: change.asked_at,
            expires_at: change.expires_at,
        })
        .collect())
}

/// The keys of the moderators who may act for `user_id`, and those that `devices` pinned.
pub(crate) fn key_holders_of(
    state: &AppState,
    user_id: &str,
    devices: &[DeviceRecord],
) -> Result<KeyHolders, ApiError> {
    let assigned = state.db.assigned_keys(user_id)?;
    let mut keys: Vec<(String, Vec<String>)> = assigned
        .iter()
        .filter(|m| is_acting_role(&m.assignment.role))
        .map(|m| (m.signing_key_id.clone(), Vec::new()))
        .collect();
    let mut unknown_device_ids = Vec::new();
    for device in devices.iter().filter(|d| d.unenrolled_at.is_none()) {
        let Some(pinned) = state.db.key_holders(&device.id)? else {
            unknown_device_ids.push(device.id.clone());
            continue;
        };
        for key in pinned.keys() {
            if let Some((_, device_ids)) = keys.iter_mut().find(|(id, _)| id == key.key_id()) {
                device_ids.push(device.id.clone());
            } else {
                keys.push((key.key_id().to_owned(), vec![device.id.clone()]));
            }
        }
    }
    let holders = keys
        .into_iter()
        .map(|(key_id, device_ids)| {
            let holder = assigned.iter().find(|m| m.signing_key_id == key_id);
            Ok(KeyHolder {
                display_name: holder.map(|m| m.display_name.clone()),
                device_ids,
                proof: key_proof(state, &key_id)?,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(KeyHolders {
        holders,
        unknown_device_ids,
        holder_changes: holder_changes(state, user_id)?,
    })
}

async fn mod_user_key_checks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<KeyHolders>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let devices = state.db.list_devices_for_user(&user_id)?;
    let holders = key_holders_of(&state, &user_id, &devices)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Devices)?;
    Ok(Json(holders))
}

async fn mod_own_key_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<KeyProof>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    Ok(Json(key_proof(&state, &moderator.signing_key_id)?))
}

#[derive(Debug, Serialize)]
struct StartKeyCheckResp {
    /// What `vigilctl prove-key` takes.
    challenge: String,
    expires_at: u64,
}

fn challenge_for(
    state: &AppState,
    moderator: &ModeratorRecord,
    open: OpenKeyCheck,
) -> KeyCheckChallenge {
    KeyCheckChallenge {
        challenge_id: open.challenge_id,
        moderator_id: moderator.id.clone(),
        moderator_key_id: moderator.signing_key_id.clone(),
        server_pk_b64: state.server_keypair.public_key().to_base64url(),
        issued_at: open.issued_at,
        expires_at: open.expires_at,
    }
}

async fn mod_start_key_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<StartKeyCheckResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    enforce_user_rate_limit(&state, "key_check", &moderator.id, KEY_CHECK_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let open = OpenKeyCheck {
        challenge_id: format!("kch_{}", Uuid::new_v4().simple()),
        issued_at: now,
        expires_at: now.saturating_add(KEY_CHECK_TTL_SECS),
    };
    state.db.in_transaction(|tx| {
        tx.open_key_check(&moderator.id, &open)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "KEY_CHECK_STARTED",
            Some(&moderator.id),
            &serde_json::json!({ "key_id": moderator.signing_key_id }),
            now,
        )
    })?;
    let challenge = challenge_for(&state, &moderator, open);
    let text = challenge
        .to_text()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(StartKeyCheckResp {
            challenge: text,
            expires_at: challenge.expires_at,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerKeyCheckReq {
    /// What `vigilctl prove-key` printed.
    signature: String,
}

/// Every answer uses up the challenge, also a wrong one, so a failed check-up is recorded once.
async fn mod_answer_key_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AnswerKeyCheckReq>,
) -> Result<Json<KeyProof>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let key = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let now = state.clock.now_unix_ts();
    // A refusal is an `Ok` of the transaction, so that its audit entry is stored.
    let refused = state.db.in_transaction(|tx| {
        let Some(open) = tx.take_key_check(&moderator.id)? else {
            return Err(ApiError::Conflict(
                "no key check-up is open; start a new one".to_owned(),
            ));
        };
        let challenge = challenge_for(&state, &moderator, open);
        let result = challenge.verify(&req.signature, &key, now);
        let (action, details) = match &result {
            Ok(()) => {
                tx.record_key_proof(key.key_id(), now)?;
                ("KEY_PROVEN", serde_json::json!({ "key_id": key.key_id() }))
            }
            Err(e) => (
                "KEY_CHECK_FAILED",
                serde_json::json!({ "key_id": key.key_id(), "reason": failure_reason(e) }),
            ),
        };
        audit_for_users(tx, &moderator.id, action, &details, now)?;
        Ok(result.err())
    })?;
    match refused {
        None => Ok(Json(key_proof(&state, key.key_id())?)),
        Some(e @ KeyCheckError::OutsideValidity { .. }) => Err(ApiError::Conflict(e.to_string())),
        Some(e) => Err(ApiError::BadRequest(e.to_string())),
    }
}

const fn failure_reason(error: &KeyCheckError) -> &'static str {
    match error {
        KeyCheckError::OutsideValidity { .. } => "expired",
        KeyCheckError::NotAChallenge
        | KeyCheckError::AnotherKey { .. }
        | KeyCheckError::Crypto(_) => "wrong_signature",
    }
}

/// Write one entry for each user of the moderator, so that the user's other moderators see it.
fn audit_for_users(
    tx: &WriteTransaction<'_>,
    moderator_id: &str,
    action: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), ApiError> {
    let mut targets = tx.users_of_moderator(moderator_id)?;
    if targets.is_empty() {
        targets.push(moderator_id.to_owned());
    }
    for target in targets {
        tx.append_audit_log(
            "moderator",
            moderator_id,
            action,
            Some(&target),
            details,
            now,
        )?;
    }
    Ok(())
}
