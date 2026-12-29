//! Changing a moderator's password, and setting a new one for a moderator who forgot theirs.
//!
//! A recovery gives back the sign-in and nothing else. No route here reads, changes or uses a signing key,
//! so a recovered account can approve nothing that the holder of the key did not sign.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use vigil_core::{
    MAX_RECOVERY_EMAIL_LEN, ModeratorKeypair, ModeratorPublicKey, RecoveryChallenge,
    TelemetrySeverity,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, extract_header_token, generate_random_token,
    record_refused_login,
};
use crate::db::{
    Database, DbError, ModeratorRecord, RecoveryCodeState, SignInChange, WriteTransaction,
};
use crate::login::{SIGN_IN_LIMIT, SignInOutcome, check_new_password};
use crate::notify::{ABOUT_NOTHING, AlertDetails, AlertMessage, NoticeKind, constant_time_str_eq};
use crate::rate_limit::SharedCounters;

/// How long a challenge can be answered (10 minutes).
pub const CHALLENGE_TTL_SECS: u64 = 600;

/// How long after its creation a recovery code from the operator ends (3 days). This includes
/// [`RECOVERY_CODE_WAIT_SECS`].
pub const RECOVERY_CODE_TTL_SECS: u64 = 3 * 86_400;

/// How long after the alerts about it a recovery code starts to work (24 hours). The moderator can cancel it until
/// then.
pub const RECOVERY_CODE_WAIT_SECS: u64 = 86_400;

/// Start of every recovery code, which tells it apart from a signature.
pub const RECOVERY_CODE_PREFIX: &str = "mrc_";

/// What somebody with the right password or key is told while the sign-in is turned off.
pub(crate) const SIGN_IN_IS_OFF: &str = "whoever runs this server turned off this sign-in";

const CHALLENGE_RANDOM_LEN: usize = 16;

/// Makes challenges, recognizes its own, and limits attempts to recover an account.
///
/// Anyone can ask for a challenge, so none is stored. Its ID carries a code made with a key that only this
/// process has. A restart therefore ends every open challenge.
pub struct RecoveryDesk {
    challenge_key: [u8; 32],
    /// A key that nobody holds, checked when there is no account.
    decoy_key: ModeratorPublicKey,
    attempts: SharedCounters,
}

impl Default for RecoveryDesk {
    fn default() -> Self {
        let mut challenge_key = [0; 32];
        OsRng.fill_bytes(&mut challenge_key);
        Self {
            challenge_key,
            decoy_key: ModeratorKeypair::generate().public_key().clone(),
            attempts: SharedCounters::new(SIGN_IN_LIMIT),
        }
    }
}

impl RecoveryDesk {
    fn issue(&self, email: String, now: u64) -> RecoveryChallenge {
        let mut random = [0; CHALLENGE_RANDOM_LEN];
        OsRng.fill_bytes(&mut random);
        let expires_at = now.saturating_add(CHALLENGE_TTL_SECS);
        RecoveryChallenge {
            challenge_id: self.challenge_id(random, &email, now, expires_at),
            email,
            issued_at: now,
            expires_at,
        }
    }

    fn challenge_id(
        &self,
        random: [u8; CHALLENGE_RANDOM_LEN],
        email: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.challenge_key)
            .expect("HMAC takes a key of any length");
        // Everything before the email address has a fixed length, so no two challenges share an input.
        mac.update(&random);
        mac.update(&issued_at.to_be_bytes());
        mac.update(&expires_at.to_be_bytes());
        mac.update(email.as_bytes());
        let mut id = random.to_vec();
        id.extend_from_slice(&mac.finalize().into_bytes());
        URL_SAFE_NO_PAD.encode(id)
    }

    /// Whether this process made `challenge` and it has not expired.
    fn recognizes(&self, challenge: &RecoveryChallenge, now: u64) -> bool {
        let random = URL_SAFE_NO_PAD
            .decode(&challenge.challenge_id)
            .ok()
            .and_then(|id| id.first_chunk::<CHALLENGE_RANDOM_LEN>().copied());
        random.is_some_and(|random| {
            let expected = self.challenge_id(
                random,
                &challenge.email,
                challenge.issued_at,
                challenge.expires_at,
            );
            constant_time_str_eq(&expected, &challenge.challenge_id) && now < challenge.expires_at
        })
    }
}

/// The routes under `/api/v1/mod` that set a password.
pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/mod/password", post(change_password))
        .route("/api/v1/mod/recover/challenge", post(recovery_challenge))
        .route("/api/v1/mod/recover/key", post(recover_with_key))
        .route("/api/v1/mod/recover/code", post(recover_with_code))
}

/// Create a recovery code for the moderator with `email` and return the only copy of its text.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if there is no such moderator, [`DbError::Conflict`] if their sign-in is turned off,
/// or [`DbError::Sqlite`] on failure.
pub fn create_recovery_code(db: &Database, email: &str, now: u64) -> Result<String, DbError> {
    let code = format!("{RECOVERY_CODE_PREFIX}{}", generate_random_token());
    let expires_at = now.saturating_add(RECOVERY_CODE_TTL_SECS);
    db.create_recovery_code(email, &code, now, expires_at)?;
    Ok(code)
}

#[derive(Debug, Serialize)]
struct PasswordSetResp {
    sessions_ended: usize,
}

/// Not `Debug`, so that the secrets it carries cannot be printed.
#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

/// Whether `password` is that of the signed-in moderator. A refusal goes to the log, as the first of `actions` after too
/// many attempts and otherwise as the second.
pub(crate) async fn check_current_password(
    state: &Arc<AppState>,
    moderator: &ModeratorRecord,
    password: String,
    [limited, failed]: [&'static str; 2],
) -> Result<(), ApiError> {
    let now = state.clock.now_unix_ts();
    // Shares its counters with sign-in, so that a stolen session gives no further guesses.
    let outcome = state
        .password_checker
        .attempt(
            state.clock.as_ref(),
            &moderator.email,
            password,
            Some(&moderator.password_hash),
        )
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    match outcome {
        SignInOutcome::Accepted => Ok(()),
        SignInOutcome::Limited => {
            record_refused_login(state, Some(moderator.clone()), limited, now);
            Err(too_many_attempts())
        }
        // Not 401, which tells the console that the session has ended.
        SignInOutcome::Refused => {
            record_refused_login(state, Some(moderator.clone()), failed, now);
            Err(ApiError::Forbidden(
                "the current password is not right".to_owned(),
            ))
        }
    }
}

/// Change the password of the signed-in moderator, and end their other sessions.
async fn change_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Json<PasswordSetResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    check_password(&req.new_password, &moderator.email)?;
    if req.new_password == req.current_password {
        return Err(ApiError::BadRequest(
            "the new password must differ from the current one".to_owned(),
        ));
    }
    check_current_password(
        &state,
        &moderator,
        req.current_password,
        [
            "MODERATOR_PASSWORD_CHANGE_LIMITED",
            "MODERATOR_PASSWORD_CHANGE_FAILED",
        ],
    )
    .await?;
    let now = state.clock.now_unix_ts();
    let new_hash = state.password_checker.hash_new(req.new_password).await?;
    let token = extract_header_token(&headers);
    let sessions_ended = state.db.in_transaction(|tx| {
        let ended = tx.replace_moderator_password(&moderator, &new_hash, token.as_deref(), now)?;
        tx.record_sign_in_change(&moderator.id, SignInChange::PasswordChanged, now)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "MODERATOR_PASSWORD_CHANGED",
            Some(&moderator.id),
            &serde_json::json!({
                "sessions_ended": ended.sessions,
                "unused_codes_ended": ended.unused_codes,
            }),
            now,
        )?;
        Ok::<_, DbError>(ended.sessions)
    })?;
    announce_now(&state).await;
    Ok(Json(PasswordSetResp { sessions_ended }))
}

#[derive(Debug, Deserialize)]
struct ChallengeReq {
    email: String,
}

#[derive(Debug, Serialize)]
struct ChallengeResp {
    challenge: String,
    expires_at: u64,
}

/// Hand out a challenge to sign. Public, because the caller cannot sign in. The answer is the same whether
/// or not the address has an account, and nothing is stored.
async fn recovery_challenge(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChallengeReq>,
) -> Result<Json<ChallengeResp>, ApiError> {
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || email.len() > MAX_RECOVERY_EMAIL_LEN || email.contains(char::is_control)
    {
        return Err(ApiError::BadRequest(
            "that is not an email address".to_owned(),
        ));
    }
    let challenge = state.recovery.issue(email, state.clock.now_unix_ts());
    let text = challenge
        .to_text()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(ChallengeResp {
        challenge: text,
        expires_at: challenge.expires_at,
    }))
}

/// Not `Debug`, so that the secrets it carries cannot be printed.
#[derive(Deserialize)]
struct RecoverWithKeyReq {
    challenge: String,
    signature_ed25519: String,
    new_password: String,
}

/// Set a new password for whoever signed a challenge with the signing key of the account.
async fn recover_with_key(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RecoverWithKeyReq>,
) -> Result<Json<PasswordSetResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    let challenge = RecoveryChallenge::parse(&req.challenge)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if !state.recovery.recognizes(&challenge, now) {
        return Err(ApiError::Unauthorized(
            "the challenge has expired or was not made by this server; get a new one".to_owned(),
        ));
    }
    check_password(&req.new_password, &challenge.email)?;
    let found = begin_attempt(&state, &challenge.email, now)?;

    // The same check for an address without an account.
    let key = found
        .as_ref()
        .and_then(|m| ModeratorPublicKey::from_base64url(&m.signing_pk_b64).ok());
    let signed = challenge
        .verify(
            &req.signature_ed25519,
            key.as_ref().unwrap_or(&state.recovery.decoy_key),
        )
        .is_ok();
    let Some(moderator) = found.filter(|_| signed && key.is_some()) else {
        return Err(refuse_attempt(&state, &challenge.email, now)?);
    };
    // Storing the password asks again. This saves the work, and says why.
    if state
        .db
        .in_transaction(|tx| tx.is_sign_in_off(&moderator.id))?
    {
        record_refused_login(&state, Some(moderator), "MODERATOR_RECOVERY_WHILE_OFF", now);
        return Err(ApiError::Forbidden(SIGN_IN_IS_OFF.to_owned()));
    }
    finish_recovery(
        &state,
        &moderator,
        req.new_password,
        SignInChange::RecoveredWithKey,
        now,
        |tx, change_id| {
            tx.use_recovery_challenge(
                &moderator.id,
                change_id,
                &challenge.challenge_id,
                challenge.issued_at,
            )?;
            Ok(())
        },
    )
    .await
}

/// Not `Debug`, so that the secrets it carries cannot be printed.
#[derive(Deserialize)]
struct RecoverWithCodeReq {
    email: String,
    code: String,
    new_password: String,
}

/// Set a new password for whoever has the recovery code that the operator created for the account.
async fn recover_with_code(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RecoverWithCodeReq>,
) -> Result<Json<PasswordSetResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    let code = req.code.trim();
    check_password(&req.new_password, &req.email)?;
    let Some(moderator) = begin_attempt(&state, &req.email, now)? else {
        return Err(refuse_attempt(&state, &req.email, now)?);
    };
    let check = |tx: &WriteTransaction<'_>| match tx.recovery_code_state(
        &moderator.id,
        code,
        now,
    )? {
        RecoveryCodeState::Usable => Ok(true),
        RecoveryCodeState::Invalid => Ok(false),
        RecoveryCodeState::TooEarly => Err(ApiError::Conflict(format!(
            "a recovery code starts to work {} hours after the alerts about it; try again later",
            RECOVERY_CODE_WAIT_SECS / 3_600
        ))),
    };
    // Checked first, so that a wrong code costs no password hash.
    if !state.db.in_transaction(check)? {
        return Err(refuse_attempt(&state, &req.email, now)?);
    }
    finish_recovery(
        &state,
        &moderator,
        req.new_password,
        SignInChange::RecoveredWithCode,
        now,
        |tx, _| {
            if check(tx)? { Ok(()) } else { Err(refused()) }
        },
    )
    .await
}

/// Store the new password if `consume`, which gets the ID of the recorded change, uses up the proof. End
/// every session, and tell everybody concerned.
async fn finish_recovery(
    state: &AppState,
    moderator: &ModeratorRecord,
    new_password: String,
    change: SignInChange,
    now: u64,
    consume: impl FnOnce(&WriteTransaction<'_>, i64) -> Result<(), ApiError>,
) -> Result<Json<PasswordSetResp>, ApiError> {
    let new_hash = state.password_checker.hash_new(new_password).await?;
    let sessions_ended = state.db.in_transaction(|tx| {
        let change_id = tx.record_sign_in_change(&moderator.id, change, now)?;
        consume(tx, change_id)?;
        let ended = tx.replace_moderator_password(moderator, &new_hash, None, now)?;
        tx.append_audit_log(
            "unauthenticated",
            "unknown",
            "MODERATOR_RECOVERED",
            Some(&moderator.id),
            &serde_json::json!({
                "change": change,
                "sessions_ended": ended.sessions,
                "unused_codes_ended": ended.unused_codes,
            }),
            now,
        )?;
        Ok::<_, ApiError>(ended.sessions)
    })?;
    state
        .recovery
        .attempts
        .refund(account_key(&moderator.email), now);
    announce_now(state).await;
    Ok(Json(PasswordSetResp { sessions_ended }))
}

fn check_password(password: &str, email: &str) -> Result<(), ApiError> {
    check_new_password(password, email).map_err(|e| ApiError::BadRequest(e.to_string()))
}

fn account_key(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Count an attempt to recover the account with `email`, and look the account up.
fn begin_attempt(
    state: &Arc<AppState>,
    email: &str,
    now: u64,
) -> Result<Option<ModeratorRecord>, ApiError> {
    let found = state.db.get_moderator_by_email(email)?;
    if state.recovery.attempts.allow(account_key(email), now) {
        return Ok(found);
    }
    record_refused_login(state, found, "MODERATOR_RECOVERY_LIMITED", now);
    Err(too_many_attempts())
}

/// Record a refused attempt, and return the answer, which does not say whether the account exists.
fn refuse_attempt(state: &Arc<AppState>, email: &str, now: u64) -> Result<ApiError, ApiError> {
    let found = state.db.get_moderator_by_email(email)?;
    record_refused_login(state, found, "MODERATOR_RECOVERY_FAILED", now);
    Ok(refused())
}

fn refused() -> ApiError {
    ApiError::Unauthorized("this does not prove that the account is yours".to_owned())
}

fn too_many_attempts() -> ApiError {
    ApiError::TooManyRequests(format!(
        "too many failed attempts for this account; try again within {} minutes",
        SIGN_IN_LIMIT.window_secs / 60
    ))
}

/// Alert about a change that is already stored. After a failure the next sweep tries again.
async fn announce_now(state: &AppState) {
    if let Err(err) = announce_sign_in_changes(state).await {
        tracing::error!(error = %err, "alerts about a moderator sign-in failed");
    }
}

/// Alert each moderator whose sign-in changed, and everybody who shares a user with them. This also covers
/// the codes that the operator's command stored. Returns how many changes there were.
///
/// # Errors
///
/// Returns [`DbError`] if the changes or the moderators cannot be read.
pub async fn announce_sign_in_changes(state: &AppState) -> Result<usize, DbError> {
    let now = state.clock.now_unix_ts();
    let changes = state.db.list_unannounced_sign_in_changes()?;
    for change in &changes {
        let severity = match change.change {
            SignInChange::PasswordChanged
            | SignInChange::RecoveredWithKey
            | SignInChange::TurnedOn => TelemetrySeverity::Warn,
            SignInChange::RecoveryCodeCreated
            | SignInChange::RecoveredWithCode
            | SignInChange::TurnedOff => TelemetrySeverity::HighTamper,
        };
        let alert = AlertMessage::new(
            severity,
            NoticeKind::ModeratorSignInChanged,
            ABOUT_NOTHING,
            ABOUT_NOTHING,
            now,
            &AlertDetails::ModeratorSignIn {
                moderator_id: change.moderator_id.clone(),
                change: change.change,
                changed_at: change.changed_at,
            },
        );
        let concerned = state.db.list_colleagues(&change.moderator_id)?;
        let _ = state
            .dispatcher
            .dispatch_for_moderators(&state.db, &concerned, &alert)
            .await;
        // Marked only now, because an alert that is sent twice is better than one that is lost.
        state.db.mark_sign_in_change_announced(change.id, now)?;
    }
    Ok(changes.len())
}
