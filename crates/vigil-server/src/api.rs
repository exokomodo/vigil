//! Axum HTTP REST API for `vigil-server` (Design 0001 Section 4.5).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    Challenge, DevicePublicKey, GrantScope, HeartbeatResponse, MAX_HEARTBEAT_GRACE_SECS,
    MobileConfigOptions, ModeratorPublicKey, OfflineAction, ProtectionTier, RemovedMedia,
    ReportedAnalysisState, SignedEnvelope, StarterProfileMetadata, TamperEventKind, TelemetryEvent,
    TelemetrySeverity, compute_response_code, contains_binary_data, derive_offline_secret,
    device_short_id, render_mobileconfig, sign_server_time, starter_profile_catalog,
    verify_device_request, verify_grant, verify_policy,
};

use crate::AppState;
use crate::bootstrap::BOOTSTRAP_TOKEN_HEADER;
use crate::content_reports;
use crate::db::{
    AccessRequestRecord, AccountabilityDigest, AlertChannelRecord, AssignedUserRecord,
    AssignmentRefusal, AuditLogRecord, CheckInRecord, Database, DbError, DeviceEventOutcome,
    DevicePinRecord, DeviceRecord, ModeratorAssignment, ModeratorRecord, ModeratorViews, NewDevice,
    NewHeartbeat, OfflineReleaseCode, PolicyRecord, QuorumApprovalRecord, QuorumRequestRecord,
    QuorumRequestWithApprovals, RecordKind, TamperEventRecord, TriageItem, UnlockGrantRecord,
    UserRecord, WindowSummary, WriteTransaction, is_acting_role,
};
use crate::deadman::state_for_travel_window;
use crate::destination::{DestinationError, DestinationPolicy};
use crate::dns_gateway;
use crate::gaps::{self, GapPage, SilenceSummary};
use crate::grant_limits::check_grant_limits;
use crate::held_passcodes;
use crate::journal;
use crate::login::{SIGN_IN_LIMIT, SignInOutcome, check_new_password};
use crate::mdm;
use crate::metrics;
use crate::notify::{AlertDetails, AlertMessage, NoticeKind, build_notifier_from_channel};
use crate::pauses::PauseSummary;
use crate::rate_limit::RateLimit;
use crate::refusals::Refusal;
use crate::reported::{HeartbeatError, ReportedEvent, UnknownEvent, read_heartbeat};
use crate::web;
use crate::{time_use, usage};

/// Default session lifetime (24 hours).
const SESSION_TTL_SECS: u64 = 86_400;

/// Default enrollment token TTL (30 minutes).
const DEFAULT_ENROLL_TTL_SECS: u64 = 1_800;

/// Longest enrollment token TTL a moderator may ask for (24 hours). The token is used while someone
/// sets the device up, on the same day.
const MAX_ENROLL_TTL_SECS: u64 = 86_400;

/// Maximum permitted clock skew on authenticated device HTTP request headers (15 minutes).
const MAX_DEVICE_HEADER_SKEW_SECS: u64 = 900;

const USER_LOGIN_CODE_TTL_SECS: u64 = 900;

const USER_SESSION_TTL_SECS: u64 = 30 * 86_400;

pub(crate) const USER_SUMMARY_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};

const USER_CHECK_IN_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// Audit entries of one kind that failed sign-ins to one account may cause.
const MOD_LOGIN_AUDIT_LIMIT: RateLimit = RateLimit {
    max_requests: 1,
    window_secs: SIGN_IN_LIMIT.window_secs,
};

/// How long after a moderator generated an offline release code the server accepts it as the reason for a
/// release (24 hours). The device may take a while to get back online and report.
const OFFLINE_RELEASE_CODE_TTL_SECS: u64 = 86_400;

/// API error mapped cleanly to JSON HTTP responses.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Invalid client input.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Missing or invalid authentication credentials or signature.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated actor lacks authorization for this resource.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Resource not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// State conflict (replay, duplicate, monotonic version violation).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Request budget exhausted for the current window.
    #[error("too many requests: {0}")]
    TooManyRequests(String),

    /// Internal server or persistence error. The text goes to the server's log and not to the caller,
    /// so it must not contain user content.
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound(m) => Self::NotFound(m),
            DbError::Conflict(m) => Self::Conflict(m),
            DbError::InvalidUsagePeriod => Self::BadRequest(err.to_string()),
            DbError::AssignmentRefused(refusal) => match refusal {
                AssignmentRefusal::PrimaryRole | AssignmentRefusal::GrantPrimary => {
                    Self::Forbidden(refusal.to_string())
                }
                AssignmentRefusal::LastActing => Self::Conflict(refusal.to_string()),
            },
            other => Self::Internal(other.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, m),
            Self::Conflict(m) => (StatusCode::CONFLICT, m),
            Self::TooManyRequests(m) => (StatusCode::TOO_MANY_REQUESTS, m),
            Self::Internal(m) => {
                tracing::error!(error = m, "a request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "something went wrong on the server; the details are in its log".to_owned(),
                )
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

/// Build the complete Axum router for `vigil-server`.
#[allow(clippy::too_many_lines)]
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Embedded Web Portal
        .route("/", get(web::index))
        .route("/assets/app.js", get(web::app_js))
        .route("/assets/passcode.js", get(web::passcode_js))
        .route("/assets/status.js", get(web::status_js))
        .route("/assets/tabs.js", get(web::tabs_js))
        .route("/assets/held-passcodes.js", get(web::held_passcodes_js))
        .route("/assets/failure-messages.js", get(web::failure_messages_js))
        .route("/assets/answer-request.js", get(web::answer_request_js))
        .route("/assets/grant-text.js", get(web::grant_text_js))
        .route("/assets/approve-panel.js", get(web::approve_panel_js))
        .route("/assets/readable.js", get(web::readable_js))
        .route("/assets/table-scroll.js", get(web::table_scroll_js))
        .route("/assets/tab-url.js", get(web::tab_url_js))
        .route("/assets/favicon.svg", get(web::favicon))
        .route("/favicon.ico", get(web::favicon))
        .route("/assets/findings.js", get(web::findings_js))
        .route("/assets/pauses.js", get(web::pauses_js))
        .route("/assets/record-views.js", get(web::record_views_js))
        .route("/assets/time-use.js", get(web::time_use_js))
        .route("/assets/session-forms.js", get(web::session_forms_js))
        .route("/assets/styles.css", get(web::styles_css))
        .route("/key-setup", get(web::key_setup))
        .route("/assets/key-setup.js", get(web::key_setup_js))
        .route("/assets/key-text.js", get(web::key_text_js))
        // Health & starter profiles catalog
        .route("/api/v1/health", get(health))
        .route("/api/v1/health/ready", get(health_ready))
        .route("/api/v1/metrics", get(metrics))
        .route("/api/v1/profiles", get(list_starter_profiles))
        // Moderator auth & administration
        .route("/api/v1/mod/register", post(mod_register))
        .route("/api/v1/mod/login", post(mod_login))
        .route("/api/v1/mod/logout", post(mod_logout))
        .route("/api/v1/mod/logout-all", post(mod_logout_all))
        .route(
            "/api/v1/mod/users",
            post(mod_create_user).get(mod_list_users),
        )
        .route("/api/v1/mod/users/{user_id}/digest", get(mod_user_digest))
        .route("/api/v1/mod/users/{user_id}/gaps", get(gaps::mod_user_gaps))
        .route(
            "/api/v1/mod/users/{user_id}/usage",
            get(usage::mod_user_usage),
        )
        .route(
            "/api/v1/mod/users/{user_id}/time-use",
            get(time_use::mod_user_time_use),
        )
        .route(
            "/api/v1/mod/users/{user_id}/check-ins",
            get(mod_list_user_check_ins).post(mod_create_check_in),
        )
        .route(
            "/api/v1/mod/users/{user_id}/login-code",
            post(mod_create_user_login_code),
        )
        .route("/api/v1/mod/assignments", post(mod_assign_user))
        .route("/api/v1/enroll/start", post(mod_create_enrollment_token))
        .route(
            "/api/v1/mod/enrollment-tokens",
            post(mod_create_enrollment_token),
        )
        .route("/api/v1/mod/policies", post(mod_publish_policy))
        .route("/api/v1/mod/dashboard", get(mod_dashboard))
        .route("/api/v1/mod/devices", get(mod_list_devices))
        .route("/api/v1/mod/devices/{id}", get(mod_get_device))
        .route(
            "/api/v1/mod/devices/{id}/offline-code",
            post(mod_offline_code),
        )
        .route(
            "/api/v1/mod/devices/{id}/unenroll",
            post(mod_unenroll_device),
        )
        .route(
            "/api/v1/mod/devices/{id}/unenroll-quorum",
            post(mod_create_unenroll_quorum),
        )
        .route("/api/v1/mod/quorum", get(mod_list_quorum))
        .route("/api/v1/mod/quorum/{id}/approve", post(mod_approve_quorum))
        .route("/api/v1/mod/devices/{id}/grants", post(mod_issue_grant))
        .route("/api/v1/mod/requests", get(mod_list_requests))
        .route(
            "/api/v1/mod/requests/{id}/resolve",
            post(mod_resolve_request),
        )
        .route("/api/v1/mod/events", get(mod_list_events))
        .route("/api/v1/mod/audit", get(mod_list_audit))
        .route(
            "/api/v1/mod/alerts/channels",
            get(mod_list_alert_channels).put(mod_upsert_alert_channel),
        )
        // Optional Apple MDM .mobileconfig profile generator + built-in lightweight MDM server
        .route("/api/v1/mdm/profile/{device_id}", get(mod_mdm_profile))
        .route(
            "/api/v1/mdm/enroll-profile/{device_id}",
            get(mdm::mod_mdm_enroll_profile),
        )
        .route("/api/v1/mdm/checkin", put(mdm::mdm_checkin))
        .route("/api/v1/mdm/connect", put(mdm::mdm_connect))
        .route(
            "/api/v1/mod/mdm/devices/{udid}",
            get(mdm::mod_get_mdm_device),
        )
        .route(
            "/api/v1/mod/mdm/devices/{udid}/commands",
            post(mdm::mod_enqueue_mdm_command),
        )
        // Optional Self-Hosted DNS Gateway (RFC 8484 DoH)
        .route(
            "/dns-query",
            get(dns_gateway::doh_get).post(dns_gateway::doh_post),
        )
        .route(
            "/dns-query/{profile_id}",
            get(dns_gateway::doh_get_profile).post(dns_gateway::doh_post_profile),
        )
        // Transparent User Portal
        .route("/api/v1/user/login", post(user_login))
        .route("/api/v1/user/session", get(user_session))
        .route("/api/v1/user/logout", post(user_logout))
        .route("/api/v1/user/logout-all", post(user_logout_all))
        .route("/api/v1/user/{user_id}/summary", get(user_summary))
        .route("/api/v1/user/{user_id}/gaps", get(gaps::user_gaps))
        .route("/api/v1/user/{user_id}/usage", get(usage::user_usage))
        .route(
            "/api/v1/user/{user_id}/time-use",
            get(time_use::user_time_use),
        )
        .route(
            "/api/v1/user/{user_id}/check-ins",
            post(user_create_check_in),
        )
        // Device endpoints (Prompt canonical paths + Design 0001 /device/* aliases)
        .route("/api/v1/enroll", post(device_enroll))
        .route("/api/v1/enroll/complete", post(device_enroll))
        .route("/api/v1/policy/latest", get(device_latest_policy))
        .route("/api/v1/device/policy/latest", get(device_latest_policy))
        .route("/api/v1/heartbeat", post(device_heartbeat))
        .route("/api/v1/device/heartbeat", post(device_heartbeat))
        .route("/api/v1/events", post(device_submit_events))
        .route("/api/v1/device/events", post(device_submit_events))
        .route("/api/v1/journal", post(journal::device_backfill_journal))
        .route(
            "/api/v1/device/journal",
            post(journal::device_backfill_journal),
        )
        .route(
            "/api/v1/access-requests",
            post(device_create_access_request),
        )
        .route(
            "/api/v1/device/requests",
            post(device_create_access_request),
        )
        .route("/api/v1/grants/active", get(device_active_grants))
        .route("/api/v1/device/grants/active", get(device_active_grants))
        .merge(held_passcodes::routes())
        .layer(axum::middleware::map_response(web::with_security_headers))
        .with_state(state)
}

/// Whether the server answers, and what its readiness checks found. Answers 200 whenever the server can
/// answer at all, for a liveness probe. Public: it holds states only, and the server key that devices
/// and moderators need.
async fn health(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(health_body(&state, metrics::readiness(&state)))
}

/// The same as [`health`], but answers 503 unless every readiness check passes, for a reverse proxy or
/// an uptime monitor. Public for the same reason.
async fn health_ready(State(state): State<Arc<AppState>>) -> (StatusCode, Json<serde_json::Value>) {
    let readiness = metrics::readiness(&state);
    let status = if readiness.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(health_body(&state, readiness)))
}

fn health_body(state: &AppState, readiness: metrics::Readiness) -> serde_json::Value {
    serde_json::json!({
        "status": if readiness.is_ready() { "ok" } else { "degraded" },
        "checks": readiness,
        "server_unix_ts": state.clock.now_unix_ts(),
        "server_pk_b64": state.server_keypair.public_key().to_base64url(),
    })
}

/// Operational counts in the Prometheus text format, for the operator. Requires the metrics token the
/// server was started with, and is off without one. Holds counts and states, never a user's data.
async fn metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(token) = &state.metrics_token else {
        return Err(ApiError::NotFound(
            "metrics are off; start the server with --metrics-token-file".to_owned(),
        ));
    };
    if !extract_bearer_token(&headers).is_some_and(|candidate| token.matches(&candidate)) {
        let now = state.clock.now_unix_ts();
        state
            .refusals
            .record(&state.db, &Refusal::MetricsToken, now)?;
        return Err(ApiError::Unauthorized(
            "missing or invalid metrics token in the Authorization header".to_owned(),
        ));
    }
    let body = metrics::render_metrics(&state)?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct RegisterModeratorReq {
    email: String,
    display_name: String,
    password: String,
    signing_pk_b64: String,
}

#[derive(Debug, Serialize)]
struct RegisterModeratorResp {
    moderator: ModeratorRecord,
}

async fn mod_register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterModeratorReq>,
) -> Result<(StatusCode, Json<RegisterModeratorResp>), ApiError> {
    let is_first = state.db.count_moderators()? == 0;
    let registered_by = if is_first {
        authenticate_bootstrap(&state, &headers)?;
        None
    } else {
        Some(authenticate_moderator(&state, &headers)?.id)
    };

    check_new_password(&req.password, &req.email)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let pubkey = ModeratorPublicKey::from_base64url(&req.signing_pk_b64)
        .map_err(|e| ApiError::BadRequest(format!("invalid moderator Ed25519 public key: {e}")))?;
    let now = state.clock.now_unix_ts();
    let mod_id = format!("mod_{}", Uuid::new_v4().simple());

    let create = if is_first {
        Database::create_first_moderator
    } else {
        Database::create_moderator
    };
    let moderator = create(
        &state.db,
        &mod_id,
        &req.email,
        &req.display_name,
        &req.password,
        &pubkey.to_base64url(),
        pubkey.key_id(),
        now,
    )?;

    state.db.append_audit_log(
        "moderator",
        registered_by.as_deref().unwrap_or(&mod_id),
        "MODERATOR_REGISTERED",
        Some(&mod_id),
        &serde_json::json!({ "key_id": moderator.signing_key_id }),
        now,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterModeratorResp { moderator }),
    ))
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct LoginResp {
    token: String,
    moderator_id: String,
    signing_key_id: String,
    expires_at: u64,
}

async fn mod_login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix_ts();
    let found = state.db.get_moderator_by_email(&req.email)?;

    // Everything up to the answer is the same for an address without an account.
    let password_hash = found.as_ref().map(|m| m.password_hash.as_str());
    let outcome = state
        .password_checker
        .attempt(
            state.clock.as_ref(),
            &req.email,
            req.password,
            password_hash,
        )
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let moderator = match (outcome, found) {
        (SignInOutcome::Accepted, Some(moderator)) => moderator,
        (SignInOutcome::Limited, found) => {
            record_refused_login(&state, found, "MODERATOR_LOGIN_LIMITED", now);
            return Err(ApiError::TooManyRequests(format!(
                "too many failed sign-ins for this email; try again within {} minutes",
                SIGN_IN_LIMIT.window_secs / 60
            )));
        }
        (_, found) => {
            record_refused_login(&state, found, "MODERATOR_LOGIN_FAILED", now);
            return Err(ApiError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        }
    };

    let expires_at = now.saturating_add(SESSION_TTL_SECS);
    let token = generate_random_token();
    state
        .db
        .create_moderator_session(&token, &moderator.id, now, expires_at)?;
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "MODERATOR_LOGIN",
        Some(&moderator.id),
        &serde_json::json!({ "expires_at": expires_at }),
        now,
    )?;

    let body = Json(LoginResp {
        token: token.clone(),
        moderator_id: moderator.id,
        signing_key_id: moderator.signing_key_id,
        expires_at,
    });

    // `Secure` needs no exception for plain HTTP on loopback: the console, the demo and the
    // documentation send the token in a header. `SameSite=Strict` keeps other sites from using the cookie.
    let mut resp = (StatusCode::OK, body).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format!(
        "vigil_session={token}; HttpOnly; Secure; SameSite=Strict; Path=/"
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(resp)
}

#[derive(Debug, Serialize)]
struct LogoutResp {
    sessions_ended: usize,
}

/// End the session that the request was made with.
async fn mod_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let token = extract_header_token(&headers);
    end_moderator_sessions(&state, &moderator.id, token.as_deref())
}

/// End every session of the signed-in moderator.
async fn mod_logout_all(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    end_moderator_sessions(&state, &moderator.id, None)
}

/// End the session with `token`, or every session without one, and have the browser drop the cookie.
fn end_moderator_sessions(
    state: &AppState,
    moderator_id: &str,
    token: Option<&str>,
) -> Result<Response, ApiError> {
    let sessions_ended = state.db.in_transaction(|tx| {
        let ended = tx.end_moderator_sessions(moderator_id, token)?;
        tx.append_audit_log(
            "moderator",
            moderator_id,
            "MODERATOR_LOGOUT",
            Some(moderator_id),
            &serde_json::json!({ "sessions_ended": ended, "all": token.is_none() }),
            state.clock.now_unix_ts(),
        )?;
        Ok::<_, DbError>(ended)
    })?;
    let mut resp = Json(LogoutResp { sessions_ended }).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "vigil_session=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/",
        ),
    );
    Ok(resp)
}

/// Record a refused sign-in to an existing account, at most once per window for each `action`,
/// because the caller is not authenticated. The write happens in the background, so the response takes
/// no longer than it does for an address without an account.
fn record_refused_login(
    state: &Arc<AppState>,
    moderator: Option<ModeratorRecord>,
    action: &'static str,
    now: u64,
) {
    let Some(moderator) = moderator else { return };
    let state = Arc::clone(state);
    tokio::spawn(async move {
        if !state
            .rate_limiter
            .allow(action, &moderator.id, MOD_LOGIN_AUDIT_LIMIT, now)
        {
            return;
        }
        let recorded = state.db.append_audit_log(
            "unauthenticated",
            "unknown",
            action,
            Some(&moderator.id),
            &serde_json::json!({ "window_secs": MOD_LOGIN_AUDIT_LIMIT.window_secs }),
            now,
        );
        if let Err(err) = recorded {
            tracing::error!(moderator_id = moderator.id, error = %err, "failed to record a refused sign-in");
        }
    });
}

#[derive(Debug, Deserialize)]
struct CreateUserReq {
    display_name: String,
    email: Option<String>,
}

async fn mod_create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateUserReq>,
) -> Result<(StatusCode, Json<UserRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let now = state.clock.now_unix_ts();
    let user_id = format!("usr_{}", Uuid::new_v4().simple());
    let user = state.db.create_user_with_primary(
        &user_id,
        &req.display_name,
        req.email.as_deref(),
        &moderator.id,
        now,
    )?;

    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "USER_CREATED",
        Some(&user.id),
        &serde_json::json!({}),
        now,
    )?;

    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "MODERATOR_ASSIGNED",
        Some(&user.id),
        &serde_json::json!({ "moderator_id": moderator.id, "role": "primary" }),
        now,
    )?;

    Ok((StatusCode::CREATED, Json(user)))
}

async fn mod_list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AssignedUserRecord>>, ApiError> {
    let moderator = authenticate_moderator_to_read(&state, &headers)?;
    Ok(Json(state.db.list_users_for_moderator(&moderator.id)?))
}

#[derive(Debug, Deserialize)]
struct AssignModeratorReq {
    moderator_id: String,
    user_id: String,
    #[serde(default = "default_primary_role")]
    role: String,
}

fn default_primary_role() -> String {
    "primary".to_owned()
}

async fn mod_assign_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AssignModeratorReq>,
) -> Result<(StatusCode, Json<ModeratorAssignment>), ApiError> {
    let caller = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &caller.id, &req.user_id)?;
    if !matches!(
        req.role.as_str(),
        "primary" | "backup" | "quorum_cosigner" | "viewer"
    ) {
        return Err(ApiError::BadRequest(
            "role must be 'primary', 'backup', 'quorum_cosigner', or 'viewer'".to_owned(),
        ));
    }
    let now = state.clock.now_unix_ts();
    let changed =
        state
            .db
            .change_assignment(&caller.id, &req.moderator_id, &req.user_id, &req.role, now);
    if let Err(DbError::AssignmentRefused(refusal)) = &changed {
        // The rules are checked first, so the caller may have named anyone.
        let target = state.db.get_moderator_by_id(&req.moderator_id)?;
        state.db.append_audit_log(
            "moderator",
            &caller.id,
            "ASSIGNMENT_CHANGE_REFUSED",
            Some(&req.user_id),
            &serde_json::json!({
                "moderator_id": target.map(|m| m.id),
                "role": req.role,
                "reason": refusal.to_string(),
            }),
            now,
        )?;
    }
    let assignment = changed?;
    state.db.append_audit_log(
        "moderator",
        &caller.id,
        "MODERATOR_ASSIGNED",
        Some(&req.user_id),
        &serde_json::json!({ "moderator_id": req.moderator_id, "role": req.role }),
        now,
    )?;
    Ok((StatusCode::CREATED, Json(assignment)))
}

#[derive(Debug, Deserialize)]
struct CreateEnrollmentTokenReq {
    user_id: String,
    #[serde(default)]
    expected_tier: ProtectionTier,
    ttl_secs: Option<u64>,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct CreateEnrollmentTokenResp {
    enrollment_token: String,
    user_id: String,
    moderator_id: String,
    moderator_pk_b64: String,
    moderator_key_id: String,
    server_pk_b64: String,
    expected_tier: String,
    expires_at: u64,
}

async fn mod_create_enrollment_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateEnrollmentTokenReq>,
) -> Result<(StatusCode, Json<CreateEnrollmentTokenResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &req.user_id)?;

    let ttl = requested_ttl(req.ttl_secs, DEFAULT_ENROLL_TTL_SECS, MAX_ENROLL_TTL_SECS)?;
    let now = state.clock.now_unix_ts();
    let expires_at = now.saturating_add(ttl);
    let expected_tier = tier_to_str(req.expected_tier).to_owned();
    let raw_token = format!("enr_{}", generate_random_token());

    state.db.create_enrollment_token(
        &raw_token,
        &req.user_id,
        &moderator.id,
        &expected_tier,
        expires_at,
    )?;

    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "ENROLLMENT_TOKEN_CREATED",
        Some(&req.user_id),
        &serde_json::json!({ "expected_tier": expected_tier, "expires_at": expires_at }),
        now,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(CreateEnrollmentTokenResp {
            enrollment_token: raw_token,
            user_id: req.user_id,
            moderator_id: moderator.id,
            moderator_pk_b64: moderator.signing_pk_b64,
            moderator_key_id: moderator.signing_key_id,
            server_pk_b64: state.server_keypair.public_key().to_base64url(),
            expected_tier,
            expires_at,
        }),
    ))
}

/// The lifetime a moderator asked for, or `default`. One above `max` is refused, not shortened, so
/// nobody believes that something lasts longer than it does.
fn requested_ttl(requested: Option<u64>, default: u64, max: u64) -> Result<u64, ApiError> {
    let ttl = requested.unwrap_or(default);
    if ttl > max {
        return Err(ApiError::BadRequest(format!(
            "ttl_secs must be at most {max}"
        )));
    }
    Ok(ttl)
}

#[derive(Debug, Serialize)]
struct PublishPolicyResp {
    policy: PolicyRecord,
}

async fn mod_publish_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(envelope): Json<SignedEnvelope>,
) -> Result<(StatusCode, Json<PublishPolicyResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let mod_pk = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(format!("stored moderator pk invalid: {e}")))?;

    let verified = verify_policy(&envelope, &mod_pk)
        .map_err(|e| ApiError::BadRequest(format!("invalid signed policy envelope: {e}")))?;

    ensure_moderator_signing_role(&state, &moderator.id, &verified.policy.user_id)?;
    if let Some(device_id) = &verified.policy.device_id {
        let device = state.db.get_device(device_id)?;
        if device.is_none_or(|d| d.user_id != verified.policy.user_id) {
            return Err(ApiError::Forbidden(
                "the policy's device does not belong to the policy's user".to_owned(),
            ));
        }
    }
    vigil_core::check_policy_limits(&verified.policy)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if !state.db.accepts_policy_from(
        &verified.policy.user_id,
        verified.policy.device_id.as_deref(),
        &verified.moderator_key_id,
    )? {
        return Err(ApiError::Conflict(
            "a device accepts only policies signed with the moderator key it pinned at enrollment"
                .to_owned(),
        ));
    }

    let now = state.clock.now_unix_ts();
    let record = PolicyRecord {
        id: verified.policy.policy_id.clone(),
        user_id: verified.policy.user_id.clone(),
        device_id: verified.policy.device_id.clone(),
        version: verified.policy.policy_version,
        payload_jcs: envelope.payload_jcs,
        payload_sha256: verified.payload_sha256_hex,
        moderator_key_id: verified.moderator_key_id,
        signature_b64: envelope.signature_ed25519,
        created_at: now,
    };

    state.db.insert_policy(&record)?;
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "POLICY_PUBLISHED",
        Some(&record.id),
        &serde_json::json!({
            "user_id": record.user_id,
            "device_id": record.device_id,
            "version": record.version,
            "sha256": record.payload_sha256,
        }),
        now,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(PublishPolicyResp { policy: record }),
    ))
}

#[derive(Debug, Serialize)]
struct DashboardResp {
    moderator_id: String,
    users: Vec<AssignedUserRecord>,
    devices: Vec<DeviceRecord>,
    pending_requests: Vec<AccessRequestRecord>,
    recent_events: Vec<TamperEventRecord>,
    /// Events that `recent_events` leaves out.
    events_not_shown: u64,
    /// Those of them at `HIGH_TAMPER` or above.
    severe_events_not_shown: u64,
    triage: Vec<TriageItem>,
    digests: Vec<AccountabilityDigest>,
}

async fn mod_dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DashboardResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let users = state.db.list_users_for_moderator(&moderator.id)?;
    let devices = state.db.list_devices(Some(&moderator.id))?;
    let pending_requests = state.db.list_pending_requests(&moderator.id)?;
    let events = visible_events(&state, &moderator.id, 100)?;

    let now = state.clock.now_unix_ts();
    let mut digests = Vec::with_capacity(users.len());
    let mut triage = Vec::new();
    for user in &users {
        if let Some(digest) = state
            .db
            .compute_user_accountability_digest(&user.id, now, 7)?
        {
            triage.extend(digest.triage.clone());
            digests.push(digest);
        }
    }

    record_view(&state, &moderator.id, None, RecordKind::Overview)?;
    Ok(Json(DashboardResp {
        moderator_id: moderator.id,
        users,
        devices,
        pending_requests,
        recent_events: events.shown,
        events_not_shown: events.not_shown,
        severe_events_not_shown: events.severe_not_shown,
        triage,
        digests,
    }))
}

#[derive(Debug, Deserialize)]
struct DigestQuery {
    days: Option<u64>,
}

async fn list_starter_profiles() -> Json<Vec<StarterProfileMetadata>> {
    Json(starter_profile_catalog())
}

async fn mod_user_digest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<DigestQuery>,
) -> Result<Json<AccountabilityDigest>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let digest = state
        .db
        .compute_user_accountability_digest(&user_id, now, query.days.unwrap_or(7))?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Digest)?;
    Ok(Json(digest))
}

#[derive(Debug, Deserialize)]
struct CreateCheckInReq {
    #[serde(default = "default_check_in_mood")]
    mood: String,
    note: String,
}

fn default_check_in_mood() -> String {
    "note".to_owned()
}

fn validate_check_in_input(mood: &str, note: &str) -> Result<(String, String), ApiError> {
    let normalized_mood = mood.trim().to_ascii_lowercase();
    if !matches!(
        normalized_mood.as_str(),
        "strong" | "tempted" | "struggled" | "note"
    ) {
        return Err(ApiError::BadRequest(format!(
            "unsupported check-in mood '{mood}' (expected strong|tempted|struggled|note)"
        )));
    }
    let trimmed_note = note.trim();
    if trimmed_note.is_empty() {
        return Err(ApiError::BadRequest(
            "check-in note must not be empty".to_owned(),
        ));
    }
    if trimmed_note.len() > 2000 {
        return Err(ApiError::BadRequest(
            "check-in note exceeds 2000 character limit".to_owned(),
        ));
    }
    refuse_binary_data("note", trimmed_note)?;
    Ok((normalized_mood, trimmed_note.to_owned()))
}

/// Refuse text that would store an image. The answer does not repeat the text.
pub(crate) fn refuse_binary_data(field: &str, text: &str) -> Result<(), ApiError> {
    if contains_binary_data(text) {
        return Err(ApiError::BadRequest(format!(
            "{field} must not contain images or other binary data"
        )));
    }
    Ok(())
}

async fn mod_list_user_check_ins(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<CheckInRecord>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let _user = state
        .db
        .get_user(&user_id)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    let check_ins = state.db.list_check_ins_for_user(&user_id, 50)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::CheckIns)?;
    Ok(Json(check_ins))
}

async fn mod_create_check_in(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<CreateCheckInReq>,
) -> Result<(StatusCode, Json<CheckInRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    let _user = state
        .db
        .get_user(&user_id)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    let (mood, note) = validate_check_in_input(&req.mood, &req.note)?;
    let record = CheckInRecord {
        id: format!("chk_{}", Uuid::new_v4().simple()),
        user_id,
        author_role: "moderator".to_owned(),
        author_id: moderator.id,
        mood,
        note,
        created_at: state.clock.now_unix_ts(),
    };
    state.db.insert_check_in(&record)?;
    state.db.append_audit_log(
        "moderator",
        &record.author_id,
        "MODERATOR_CHECK_IN_CREATED",
        Some(&record.user_id),
        &serde_json::json!({ "check_in_id": record.id }),
        record.created_at,
    )?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn mod_list_devices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<DeviceRecord>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let devices = state.db.list_devices(Some(&moderator.id))?;
    record_view(&state, &moderator.id, None, RecordKind::Devices)?;
    Ok(Json(devices))
}

async fn mod_get_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    record_view(
        &state,
        &moderator.id,
        Some(&device.user_id),
        RecordKind::Devices,
    )?;
    Ok(Json(device))
}

#[derive(Debug, Default, Deserialize)]
struct MdmProfileQuery {
    team_id: Option<String>,
    organization: Option<String>,
    server_url: Option<String>,
}

async fn mod_mdm_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Query(query): Query<MdmProfileQuery>,
) -> Result<Response, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let team_id = query
        .team_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "EXOKOMODO0".to_owned());
    let server_url = query
        .server_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://vigil.local".to_owned());

    let mut opts =
        MobileConfigOptions::hardened_defaults(&device.id, &device.name, team_id, server_url);
    if let Some(org) = query.organization.filter(|s| !s.trim().is_empty()) {
        opts.organization = org;
    }

    let xml = render_mobileconfig(&opts);
    let now = state.clock.now_unix_ts();
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "MDM_PROFILE_GENERATED",
        Some(&device.id),
        &serde_json::json!({
            "payload_removal_disallowed": opts.payload_removal_disallowed,
        }),
        now,
    )?;

    let safe_filename: String = device
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!("attachment; filename=\"vigil-{safe_filename}.mobileconfig\"");

    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-apple-aspen-config; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

async fn mod_list_requests(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccessRequestRecord>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let requests = state.db.list_pending_requests(&moderator.id)?;
    record_view(&state, &moderator.id, None, RecordKind::Requests)?;
    Ok(Json(requests))
}

#[derive(Debug, Deserialize)]
struct ResolveRequestReq {
    approve: bool,
    /// Required when `approve = true`: Moderator-signed [`UnlockGrant`] envelope.
    grant_envelope: Option<SignedEnvelope>,
}

#[derive(Debug, Serialize)]
struct ResolveRequestResp {
    request_id: String,
    status: String,
    grant_id: Option<String>,
}

async fn mod_resolve_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
    Json(req): Json<ResolveRequestReq>,
) -> Result<Json<ResolveRequestResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let access_req = state
        .db
        .get_access_request(&request_id)?
        .ok_or_else(|| ApiError::NotFound(format!("access request {request_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &access_req.user_id)?;

    let now = state.clock.now_unix_ts();

    if !req.approve {
        state.db.in_transaction(|tx| {
            ensure_may_still_act(tx, &moderator.id, &access_req.user_id)?;
            tx.deny_access_request(&request_id, &moderator.id, now)?;
            tx.append_audit_log(
                "moderator",
                &moderator.id,
                "ACCESS_REQUEST_DENIED",
                Some(&request_id),
                &serde_json::json!({ "device_id": access_req.device_id }),
                now,
            )?;
            Ok::<_, ApiError>(())
        })?;
        return Ok(Json(ResolveRequestResp {
            request_id,
            status: "denied".to_owned(),
            grant_id: None,
        }));
    }

    let envelope = req.grant_envelope.ok_or_else(|| {
        ApiError::BadRequest(
            "approving an access request requires a signed grant_envelope".to_owned(),
        )
    })?;
    let (grant_record, pin_known) =
        verify_grant_for_device(&state, &moderator, &access_req.device_id, envelope, now)?;
    if grant_record.expires_at < now {
        return Err(ApiError::BadRequest(
            "the grant has already expired".to_owned(),
        ));
    }

    state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &access_req.user_id)?;
        tx.approve_access_request(&request_id, &grant_record, now)?;
        if !pin_known {
            audit_unknown_pin(tx, &moderator.id, &grant_record, now)?;
        }
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "ACCESS_REQUEST_APPROVED",
            Some(&request_id),
            &serde_json::json!({ "device_id": access_req.device_id, "grant_id": grant_record.id }),
            now,
        )?;
        Ok::<_, ApiError>(())
    })?;

    Ok(Json(ResolveRequestResp {
        request_id,
        status: "approved".to_owned(),
        grant_id: Some(grant_record.id),
    }))
}

async fn mod_issue_grant(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(envelope): Json<SignedEnvelope>,
) -> Result<(StatusCode, Json<UnlockGrantRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let now = state.clock.now_unix_ts();
    let record = verify_and_store_grant(&state, &moderator, &device_id, envelope, now)?;
    // The kind of scope only. Its value can name a domain or an app.
    let scope: serde_json::Value =
        serde_json::from_str(&record.scope_json).map_err(DbError::from)?;
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "GRANT_ISSUED",
        Some(&record.id),
        &serde_json::json!({ "device_id": device_id, "scope": scope["type"] }),
        now,
    )?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn mod_unenroll_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(envelope): Json<SignedEnvelope>,
) -> Result<(StatusCode, Json<UnlockGrantRecord>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let mod_pk = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let verified = verify_grant(&envelope, &mod_pk)
        .map_err(|e| ApiError::BadRequest(format!("invalid unenroll grant signature: {e}")))?;
    if verified.grant.scope != GrantScope::Unenroll {
        return Err(ApiError::BadRequest(
            "unenroll endpoint requires a grant with scope 'unenroll'".to_owned(),
        ));
    }

    let now = state.clock.now_unix_ts();
    let record = verify_and_store_grant(&state, &moderator, &device_id, envelope, now)?;
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "UNENROLL_GRANT_ISSUED",
        Some(&device_id),
        &serde_json::json!({ "grant_id": record.id }),
        now,
    )?;

    Ok((StatusCode::CREATED, Json(record)))
}

/// Default expiration TTL for a pending 2-of-2 unenroll quorum request (24 hours).
const DEFAULT_QUORUM_TTL_SECS: u64 = 86_400;

/// Longest TTL a moderator may ask for on a pending unenroll quorum request (7 days). The second
/// moderator may be away for some days, but an approval should reflect the present situation.
const MAX_QUORUM_TTL_SECS: u64 = 7 * 86_400;

#[derive(Debug, Deserialize)]
struct CreateUnenrollQuorumReq {
    reason: String,
    ttl_secs: Option<u64>,
    grant_envelope: Option<SignedEnvelope>,
}

#[derive(Debug, Deserialize)]
struct ApproveQuorumReq {
    grant_envelope: Option<SignedEnvelope>,
}

#[derive(Debug, Serialize)]
struct QuorumActionResp {
    quorum: QuorumRequestRecord,
    approvals: Vec<QuorumApprovalRecord>,
    grant: Option<UnlockGrantRecord>,
    /// False when the server has no record of the key the device pinned, so it could not check that the
    /// device will accept the grant.
    pinned_key_known: bool,
}

async fn mod_create_unenroll_quorum(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<CreateUnenrollQuorumReq>,
) -> Result<(StatusCode, Json<QuorumActionResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;
    let ttl = requested_ttl(req.ttl_secs, DEFAULT_QUORUM_TTL_SECS, MAX_QUORUM_TTL_SECS)?.max(60);

    let now = state.clock.now_unix_ts();
    let (grant_payload_jcs, signature_b64) = if let Some(ref env) = req.grant_envelope {
        verify_unenroll_grant_envelope(&moderator, &device.id, env, now)?;
        (
            Some(env.payload_jcs.clone()),
            Some(env.signature_ed25519.clone()),
        )
    } else {
        (None, None)
    };
    let pin = state.db.get_device_pin(&device.id)?;
    if grant_payload_jcs.is_none()
        && let Some(ref pin) = pin
        && pin.moderator_id == moderator.id
    {
        return Err(ApiError::BadRequest(format!(
            "device {} accepts only a release signed by your key; attach a signed unenroll \
             grant_envelope when opening the request",
            device.id
        )));
    }

    let quorum = QuorumRequestRecord {
        id: format!("qrm_{}", Uuid::new_v4().simple()),
        device_id: device.id.clone(),
        user_id: device.user_id.clone(),
        action: "unenroll".to_owned(),
        reason: req.reason,
        requested_by: moderator.id.clone(),
        required_approvals: 2,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: now,
        expires_at: now.saturating_add(ttl),
        resolved_at: None,
    };

    let approvals = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &device.user_id)?;
        tx.create_quorum_request(&quorum)?;
        let approvals = tx.add_quorum_approval(&QuorumApprovalRecord {
            quorum_id: quorum.id.clone(),
            moderator_id: moderator.id.clone(),
            moderator_key_id: moderator.signing_key_id.clone(),
            grant_payload_jcs,
            signature_b64,
            approved_at: now,
        })?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "UNENROLL_QUORUM_REQUESTED",
            Some(&quorum.id),
            &serde_json::json!({
                "device_id": device.id,
                "required_approvals": quorum.required_approvals,
            }),
            now,
        )?;
        Ok::<_, ApiError>(approvals)
    })?;

    Ok((
        StatusCode::CREATED,
        Json(QuorumActionResp {
            quorum,
            approvals,
            grant: None,
            pinned_key_known: pin.is_some(),
        }),
    ))
}

#[allow(clippy::too_many_lines)]
async fn mod_approve_quorum(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(quorum_id): Path<String>,
    Json(req): Json<ApproveQuorumReq>,
) -> Result<Json<QuorumActionResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let mut quorum = state
        .db
        .get_quorum_request(&quorum_id)?
        .ok_or_else(|| ApiError::NotFound(format!("quorum request {quorum_id} not found")))?;

    ensure_moderator_signing_role(&state, &moderator.id, &quorum.user_id)?;

    let now = state.clock.now_unix_ts();
    if quorum.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "quorum request {quorum_id} is already {}",
            quorum.status
        )));
    }
    if now > quorum.expires_at {
        let _ = state
            .db
            .resolve_quorum_request(&quorum_id, "expired", None, now);
        return Err(ApiError::Conflict(format!(
            "quorum request {quorum_id} has expired"
        )));
    }

    // Validate caller's optional grant_envelope before mutating DB state.
    if let Some(ref env) = req.grant_envelope {
        verify_unenroll_grant_envelope(&moderator, &quorum.device_id, env, now)?;
    }

    // Reject duplicate self-approval up front as well as via DB uniqueness.
    let existing_approvals = state.db.list_quorum_approvals(&quorum_id)?;
    if existing_approvals
        .iter()
        .any(|a| a.moderator_id == moderator.id)
    {
        return Err(ApiError::Conflict(format!(
            "moderator {} already approved quorum request {quorum_id}; a distinct second moderator \
             has to complete it, or open a new request",
            moderator.id
        )));
    }

    // An approval counts only while its moderator may still act for the user.
    let assignments = state.db.list_assigned_moderators(&quorum.user_id)?;
    let (counted, lapsed): (Vec<_>, Vec<_>) = existing_approvals.iter().partition(|approval| {
        assignments
            .iter()
            .any(|a| a.moderator_id == approval.moderator_id && is_acting_role(&a.role))
    });
    let counted_ids: Vec<&str> = counted
        .iter()
        .map(|a| a.moderator_id.as_str())
        .chain([moderator.id.as_str()])
        .collect();
    let not_completed = |reason: &str| {
        let lapsed_ids: Vec<&str> = lapsed.iter().map(|a| a.moderator_id.as_str()).collect();
        serde_json::json!({
            "quorum_id": quorum_id,
            "reason": reason,
            "counted_approvers": counted_ids,
            "lapsed_approvers": lapsed_ids,
        })
    };

    let pin = state.db.get_device_pin(&quorum.device_id)?;
    let will_satisfy = counted_ids.len() >= quorum.required_approvals as usize;
    let release_grant = if will_satisfy {
        select_release_grant(
            &state,
            pin.as_ref(),
            &quorum.device_id,
            req.grant_envelope.as_ref().map(|env| (&moderator, env)),
            &counted,
            now,
        )?
    } else {
        None
    };
    // The pinned moderator approves once, so an approval of theirs without a grant could never be used.
    let pinned_grant_missing = req.grant_envelope.is_none()
        && pin.as_ref().is_some_and(|p| p.moderator_id == moderator.id);
    if pinned_grant_missing || (will_satisfy && release_grant.is_none()) {
        state.db.append_audit_log(
            "moderator",
            &moderator.id,
            "UNENROLL_QUORUM_NOT_COMPLETED",
            Some(&quorum.device_id),
            &not_completed(if pin.is_some() {
                "no release grant signed by the pinned key"
            } else {
                "no signed release grant"
            }),
            now,
        )?;
        return Err(unusable_release_grant(
            &quorum.device_id,
            pin.as_ref(),
            &moderator.id,
            &counted,
            &assignments,
        ));
    }

    let (grant_payload_jcs, signature_b64) = match &req.grant_envelope {
        Some(env) => (
            Some(env.payload_jcs.clone()),
            Some(env.signature_ed25519.clone()),
        ),
        None => (None, None),
    };

    let approval = QuorumApprovalRecord {
        quorum_id: quorum_id.clone(),
        moderator_id: moderator.id.clone(),
        moderator_key_id: moderator.signing_key_id.clone(),
        grant_payload_jcs,
        signature_b64,
        approved_at: now,
    };
    // Everything above was read outside this transaction. Check that it still holds, so that two
    // approvals racing each other, or a role removed meanwhile, cannot leave a partial or doubled result.
    let approvals = state.db.in_transaction(|tx| {
        let mut read_before: Vec<&str> = existing_approvals
            .iter()
            .map(|a| a.moderator_id.as_str())
            .collect();
        read_before.sort_unstable();
        if tx.open_quorum_approvers(&quorum_id, now)? != read_before {
            return Err(ApiError::Conflict(format!(
                "quorum request {quorum_id} changed while this approval was checked; try again"
            )));
        }
        ensure_may_still_act(tx, &moderator.id, &quorum.user_id)?;
        for approval in &existing_approvals {
            let was_counted = counted_ids.contains(&approval.moderator_id.as_str());
            if tx.moderator_may_act(&approval.moderator_id, &quorum.user_id)? != was_counted {
                return Err(ApiError::Conflict(format!(
                    "the roles of the moderators who approved quorum request {quorum_id} changed \
                     while this approval was checked; try again"
                )));
            }
        }

        let Some(grant_record) = &release_grant else {
            let approvals = tx.add_quorum_approval(&approval)?;
            tx.append_audit_log(
                "moderator",
                &moderator.id,
                "UNENROLL_QUORUM_NOT_COMPLETED",
                Some(&quorum.device_id),
                &not_completed("too few approvals from moderators who may act"),
                now,
            )?;
            return Ok(approvals);
        };
        let approvals = tx.finalize_quorum_request(&approval, grant_record)?;
        if pin.is_none() {
            audit_unknown_pin(tx, &moderator.id, grant_record, now)?;
        }
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "UNENROLL_QUORUM_APPROVED",
            Some(&quorum.device_id),
            &serde_json::json!({
                "quorum_id": quorum.id,
                "grant_id": grant_record.id,
                "approvers": counted_ids,
            }),
            now,
        )?;
        Ok(approvals)
    })?;

    if let Some(ref grant_record) = release_grant {
        "approved".clone_into(&mut quorum.status);
        quorum.grant_id = Some(grant_record.id.clone());
        quorum.resolved_at = Some(now);
    }

    Ok(Json(QuorumActionResp {
        quorum,
        approvals,
        grant: release_grant,
        pinned_key_known: pin.is_some(),
    }))
}

/// One entry of `GET /api/v1/mod/quorum`. The caller's role for the entry's user decides its form.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum QuorumListEntry {
    /// For a role that may act for the user.
    Full(QuorumRequestWithApprovals),
    /// For a `viewer`.
    ReadOnly {
        request: QuorumRequestRecord,
        approvals: Vec<QuorumApprovalSummary>,
    },
}

/// A quorum approval without the signed grant that may be attached to it.
#[derive(Debug, Serialize)]
struct QuorumApprovalSummary {
    quorum_id: String,
    moderator_id: String,
    moderator_key_id: String,
    approved_at: u64,
}

impl From<QuorumApprovalRecord> for QuorumApprovalSummary {
    fn from(approval: QuorumApprovalRecord) -> Self {
        Self {
            quorum_id: approval.quorum_id,
            moderator_id: approval.moderator_id,
            moderator_key_id: approval.moderator_key_id,
            approved_at: approval.approved_at,
        }
    }
}

/// Choose the release grant to store: the final approver's if the device can verify it, otherwise one
/// attached to an approval in `counted`. Without a known pin the first usable grant is taken.
///
/// An attached grant that is no longer acceptable is passed over before the final approval is recorded, so
/// that the approver can still attach another.
fn select_release_grant(
    state: &AppState,
    pin: Option<&DevicePinRecord>,
    device_id: &str,
    attached: Option<(&ModeratorRecord, &SignedEnvelope)>,
    counted: &[&QuorumApprovalRecord],
    now: u64,
) -> Result<Option<UnlockGrantRecord>, ApiError> {
    let mut candidates: Vec<(ModeratorRecord, SignedEnvelope)> = attached
        .map(|(signer, envelope)| (signer.clone(), envelope.clone()))
        .into_iter()
        .collect();
    for approval in counted {
        if let (Some(payload_jcs), Some(signature)) =
            (&approval.grant_payload_jcs, &approval.signature_b64)
            && let Some(signer) = state.db.get_moderator_by_id(&approval.moderator_id)?
        {
            candidates.push((
                signer,
                SignedEnvelope {
                    payload_jcs: payload_jcs.clone(),
                    moderator_key_id: approval.moderator_key_id.clone(),
                    signature_ed25519: signature.clone(),
                },
            ));
        }
    }
    Ok(candidates
        .into_iter()
        .filter(|(_, envelope)| {
            pin.is_none_or(|pin| pin.moderator_key_id == envelope.moderator_key_id)
        })
        .find_map(|(signer, envelope)| {
            verify_unenroll_grant_envelope(&signer, device_id, &envelope, now).ok()?;
            verify_grant_record(&signer, device_id, envelope, now).ok()
        }))
}

fn unusable_release_grant(
    device_id: &str,
    pin: Option<&DevicePinRecord>,
    approver_id: &str,
    counted: &[&QuorumApprovalRecord],
    assignments: &[ModeratorAssignment],
) -> ApiError {
    let Some(pin) = pin else {
        return ApiError::BadRequest(
            "finalizing 2-of-2 unenroll quorum requires a Moderator-signed UnenrollGrant grant_envelope"
                .to_owned(),
        );
    };
    let signer = &pin.moderator_id;
    let signer_may_act = assignments
        .iter()
        .any(|a| &a.moderator_id == signer && is_acting_role(&a.role));
    let next_step = if signer == approver_id {
        "attach a grant_envelope signed by that key".to_owned()
    } else if !signer_may_act {
        format!(
            "{signer} has no acting role for this user and needs one before the release can complete"
        )
    } else if counted.iter().any(|a| &a.moderator_id == signer) {
        format!(
            "{signer} approved without a grant that can still be used, so open a new request with \
             their signed grant"
        )
    } else {
        format!("{signer} has to approve this request with a signed grant")
    };
    ApiError::Conflict(format!(
        "approval not recorded: device {device_id} accepts only a release signed by moderator \
         {signer} (key {}); {next_step}",
        pin.moderator_key_id
    ))
}

async fn mod_list_quorum(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<QuorumListEntry>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let mut entries = Vec::new();
    for item in state.db.list_quorum_requests_for_moderator(&moderator.id)? {
        let may_act = moderator_may_act(&state, &moderator.id, &item.request.user_id)?;
        entries.push(if may_act {
            QuorumListEntry::Full(item)
        } else {
            QuorumListEntry::ReadOnly {
                request: item.request,
                approvals: item.approvals.into_iter().map(Into::into).collect(),
            }
        });
    }
    record_view(&state, &moderator.id, None, RecordKind::Requests)?;
    Ok(Json(entries))
}

fn verify_unenroll_grant_envelope(
    moderator: &ModeratorRecord,
    expected_device_id: &str,
    envelope: &SignedEnvelope,
    now: u64,
) -> Result<(), ApiError> {
    let mod_pk = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let verified = verify_grant(envelope, &mod_pk)
        .map_err(|e| ApiError::BadRequest(format!("invalid unenroll grant signature: {e}")))?;
    if verified.grant.scope != GrantScope::Unenroll {
        return Err(ApiError::BadRequest(
            "quorum unenroll requires a grant with scope 'unenroll'".to_owned(),
        ));
    }
    if verified.grant.device_id != expected_device_id {
        return Err(ApiError::BadRequest(format!(
            "grant device_id '{}' does not match target device '{expected_device_id}'",
            verified.grant.device_id
        )));
    }
    if verified.grant.expires_at <= now {
        return Err(ApiError::BadRequest(
            "the unenroll grant has already expired".to_owned(),
        ));
    }
    check_grant_limits(&verified.grant, now).map_err(|e| ApiError::BadRequest(e.to_string()))
}

#[derive(Debug, Deserialize)]
struct OfflineCodeReq {
    challenge: String,
    action: String,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct OfflineCodeResp {
    device_id: String,
    action: String,
    action_code: u8,
    response_code: String,
}

async fn mod_offline_code(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<OfflineCodeReq>,
) -> Result<Json<OfflineCodeResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = state
        .db
        .get_device(&device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    ensure_moderator_signing_role(&state, &moderator.id, &device.user_id)?;

    let challenge = Challenge::parse(&req.challenge)
        .map_err(|e| ApiError::BadRequest(format!("invalid offline challenge: {e}")))?;
    if challenge.device_short_id != device_short_id(&device.id) {
        return Err(ApiError::BadRequest(
            "the challenge was not issued by this device".to_owned(),
        ));
    }
    let action: OfflineAction = req
        .action
        .parse()
        .map_err(|e| ApiError::BadRequest(format!("invalid offline action: {e}")))?;

    let secret = state.db.decrypt_device_offline_secret(&device)?;
    let response_code = compute_response_code(&secret, &device.id, &challenge, action);

    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        if action == OfflineAction::CleanUnenroll {
            tx.insert_offline_release_code(&OfflineReleaseCode {
                id: format!("orc_{}", Uuid::new_v4().simple()),
                device_id: device.id.clone(),
                moderator_id: moderator.id.clone(),
                challenge_counter: challenge.counter,
                created_at: now,
            })?;
        }
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "OFFLINE_CODE_GENERATED",
            Some(&device.id),
            &serde_json::json!({ "action": action.name(), "counter": challenge.counter }),
            now,
        )
    })?;

    Ok(Json(OfflineCodeResp {
        device_id: device.id,
        action: action.name().to_owned(),
        action_code: action.code(),
        response_code,
    }))
}

struct VisibleEvents {
    shown: Vec<TamperEventRecord>,
    not_shown: u64,
    severe_not_shown: u64,
}

/// The events of [`Database::list_tamper_events`], with the number of those it leaves out.
fn visible_events(
    state: &AppState,
    moderator_id: &str,
    limit: usize,
) -> Result<VisibleEvents, ApiError> {
    let shown = state.db.list_tamper_events(moderator_id, limit)?;
    let totals = state.db.count_tamper_events(moderator_id)?;
    let is_severe = |event: &&TamperEventRecord| {
        TelemetrySeverity::parse(&event.severity)
            .is_some_and(|s| s >= TelemetrySeverity::HighTamper)
    };
    let severe = shown.iter().filter(is_severe).count();
    Ok(VisibleEvents {
        not_shown: totals.all.saturating_sub(shown.len() as u64),
        severe_not_shown: totals.severe.saturating_sub(severe as u64),
        shown,
    })
}

async fn mod_list_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let events = visible_events(&state, &moderator.id, 200)?;
    record_view(&state, &moderator.id, None, RecordKind::Events)?;
    Ok((
        [
            ("x-events-not-shown", events.not_shown.to_string()),
            (
                "x-severe-events-not-shown",
                events.severe_not_shown.to_string(),
            ),
        ],
        Json(events.shown),
    ))
}

async fn mod_list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditLogRecord>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let entries = state.db.list_audit_log_for_moderator(&moderator.id, 200)?;
    record_view(&state, &moderator.id, None, RecordKind::Audit)?;
    Ok(Json(entries))
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct UpsertAlertChannelReq {
    /// One of the caller's own channels to update. Omit it to create a channel.
    id: Option<String>,
    kind: String,
    config: serde_json::Value,
    #[serde(default = "default_warn")]
    min_severity: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_warn() -> String {
    "WARN".to_owned()
}

/// An alert channel as its owner sees it. The settings hold credentials, so they are never returned;
/// the owner replaces them by saving the channel again.
#[derive(Debug, Serialize)]
struct AlertChannelEntry {
    id: String,
    moderator_id: String,
    kind: String,
    min_severity: String,
    enabled: bool,
    /// The scheme and host that alerts go to, without port, path, query or user name, or `None`
    /// when the channel is unusable.
    destination: Option<String>,
    /// `ready`, or `unusable` if the stored settings cannot be read, so that no alert is sent. This
    /// does not say whether the destination answers.
    status: &'static str,
}

impl AlertChannelEntry {
    fn new(channel: AlertChannelRecord, policy: &Arc<DestinationPolicy>) -> Self {
        let notifier = build_notifier_from_channel(&channel, policy).ok();
        Self {
            destination: notifier
                .as_ref()
                .and_then(|notifier| notifier.destination())
                .map(ToString::to_string),
            status: if notifier.is_some() {
                "ready"
            } else {
                "unusable"
            },
            id: channel.id,
            moderator_id: channel.moderator_id,
            kind: channel.kind,
            min_severity: channel.min_severity,
            enabled: channel.enabled,
        }
    }
}

async fn mod_list_alert_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AlertChannelEntry>>, ApiError> {
    let moderator = authenticate_moderator_to_read(&state, &headers)?;
    let policy = state.dispatcher.destinations();
    let entries = state
        .db
        .list_alert_channels(&moderator.id)?
        .into_iter()
        .map(|channel| AlertChannelEntry::new(channel, policy))
        .collect();
    Ok(Json(entries))
}

async fn mod_upsert_alert_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertAlertChannelReq>,
) -> Result<Json<AlertChannelEntry>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let min_sev = TelemetrySeverity::parse(&req.min_severity).ok_or_else(|| {
        ApiError::BadRequest(format!("invalid min_severity '{}'", req.min_severity))
    })?;

    let is_new = req.id.is_none();
    let record = AlertChannelRecord {
        id: req
            .id
            .unwrap_or_else(|| format!("chn_{}", Uuid::new_v4().simple())),
        moderator_id: moderator.id.clone(),
        kind: req.kind.to_ascii_lowercase(),
        config_json: Some(
            serde_json::to_string(&req.config).map_err(|e| ApiError::BadRequest(e.to_string()))?,
        ),
        min_severity: min_sev.as_str().to_owned(),
        enabled: req.enabled,
    };

    // Validate channel config (supports webhook, ntfy, email/smtp, matrix, signal).
    let policy = state.dispatcher.destinations();
    let notifier = build_notifier_from_channel(&record, policy).map_err(ApiError::BadRequest)?;
    if let Some(destination) = notifier.destination() {
        policy.check(destination).await.map_err(|err| {
            // One answer for both, so that saving a channel does not reveal which private names exist.
            let reason = match err {
                DestinationError::Unresolved => DestinationError::NotPublic,
                other => other,
            };
            ApiError::BadRequest(reason.to_string())
        })?;
    }

    let action = if is_new {
        state.db.create_alert_channel(&record)?;
        "ALERT_CHANNEL_CREATED"
    } else {
        state.db.update_alert_channel(&record)?;
        if record.enabled {
            "ALERT_CHANNEL_UPDATED"
        } else {
            "ALERT_CHANNEL_DISABLED"
        }
    };
    // The settings hold the destination and its credentials.
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        action,
        Some(&record.id),
        &serde_json::json!({
            "kind": record.kind,
            "min_severity": record.min_severity,
            "enabled": record.enabled,
        }),
        state.clock.now_unix_ts(),
    )?;
    Ok(Json(AlertChannelEntry::new(record, policy)))
}

// ---------------------------------------------------------------------------
// Transparent User Portal
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct UserSummaryResp {
    user_id: String,
    display_name: String,
    status: String,
    devices: Vec<DeviceRecord>,
    active_policy_version: Option<u64>,
    active_policy_summary: Option<serde_json::Value>,
    recent_requests: Vec<AccessRequestRecord>,
    clean_streak_days: Option<u64>,
    protection_score: Option<u8>,
    window: WindowSummary,
    silence: SilenceSummary,
    pauses: PauseSummary,
    gaps: GapPage,
    triage: Vec<TriageItem>,
    recent_check_ins: Vec<CheckInRecord>,
    moderator_views: Vec<ModeratorViews>,
    log_checkpoint: Option<vigil_core::SignedLogCheckpoint>,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct UserLoginCodeResp {
    login_code: String,
    user_id: String,
    expires_at: u64,
}

async fn mod_create_user_login_code(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<(StatusCode, Json<UserLoginCodeResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;

    let now = state.clock.now_unix_ts();
    let expires_at = now.saturating_add(USER_LOGIN_CODE_TTL_SECS);
    let login_code = format!("ulc_{}", generate_random_token());
    state
        .db
        .create_user_login_code(&login_code, &user_id, &moderator.id, now, expires_at)?;
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "USER_LOGIN_CODE_CREATED",
        Some(&user_id),
        &serde_json::json!({ "expires_at": expires_at }),
        now,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(UserLoginCodeResp {
            login_code,
            user_id,
            expires_at,
        }),
    ))
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct UserLoginReq {
    login_code: String,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct UserLoginResp {
    token: String,
    user_id: String,
    expires_at: u64,
}

async fn user_login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UserLoginReq>,
) -> Result<Json<UserLoginResp>, ApiError> {
    let now = state.clock.now_unix_ts();
    let user_id = state
        .db
        .consume_user_login_code(req.login_code.trim(), now)?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired login code".to_owned()))?;
    let expires_at = now.saturating_add(USER_SESSION_TTL_SECS);
    let token = generate_random_token();
    state
        .db
        .create_user_session(&token, &user_id, now, expires_at)?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_LOGIN",
        Some(&user_id),
        &serde_json::json!({ "expires_at": expires_at }),
        now,
    )?;
    Ok(Json(UserLoginResp {
        token,
        user_id,
        expires_at,
    }))
}

#[derive(Debug, Serialize)]
struct UserSessionResp {
    user_id: String,
}

/// Say whose session the request was made with.
async fn user_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<UserSessionResp>, ApiError> {
    let (_, user_id) = authenticate_user(&state, &headers)?;
    enforce_user_rate_limit(&state, "session", &user_id, USER_SUMMARY_LIMIT)?;
    Ok(Json(UserSessionResp { user_id }))
}

/// End the session that the request was made with.
async fn user_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LogoutResp>, ApiError> {
    let (token, user_id) = authenticate_user(&state, &headers)?;
    end_user_sessions(&state, &user_id, Some(&token))
}

/// End every session of the signed-in user.
async fn user_logout_all(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LogoutResp>, ApiError> {
    let (_, user_id) = authenticate_user(&state, &headers)?;
    end_user_sessions(&state, &user_id, None)
}

fn end_user_sessions(
    state: &AppState,
    user_id: &str,
    token: Option<&str>,
) -> Result<Json<LogoutResp>, ApiError> {
    let sessions_ended = state.db.in_transaction(|tx| {
        let ended = tx.end_user_sessions(user_id, token)?;
        tx.append_audit_log(
            "user",
            user_id,
            "USER_LOGOUT",
            Some(user_id),
            &serde_json::json!({ "sessions_ended": ended, "all": token.is_none() }),
            state.clock.now_unix_ts(),
        )?;
        Ok::<_, DbError>(ended)
    })?;
    Ok(Json(LogoutResp { sessions_ended }))
}

/// Require a user session, and return its token and the user's ID.
pub(crate) fn authenticate_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(String, String), ApiError> {
    let token = extract_bearer_token(headers)
        .ok_or_else(|| ApiError::Unauthorized("missing user session token".to_owned()))?;
    let user_id = state
        .db
        .authenticate_user_session(&token, state.clock.now_unix_ts())?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired user session".to_owned()))?;
    Ok((token, user_id))
}

pub(crate) struct UserActor {
    pub(crate) actor_type: &'static str,
    pub(crate) actor_id: String,
}

pub(crate) fn authenticate_user_access(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    user_id: &str,
) -> Result<UserActor, ApiError> {
    let (authenticated_user_id, actor) = if headers.contains_key("x-device-id") {
        let device = authenticate_device_request(state, headers, method, path, body)?;
        if device.unenrolled_at.is_some() {
            return Err(ApiError::Forbidden("device is unenrolled".to_owned()));
        }
        (
            device.user_id,
            UserActor {
                actor_type: "device",
                actor_id: device.id,
            },
        )
    } else {
        let (_, session_user_id) = authenticate_user(state, headers)?;
        (
            session_user_id.clone(),
            UserActor {
                actor_type: "user",
                actor_id: session_user_id,
            },
        )
    };
    if authenticated_user_id != user_id {
        return Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ));
    }
    Ok(actor)
}

pub(crate) fn enforce_user_rate_limit(
    state: &AppState,
    action: &'static str,
    user_id: &str,
    limit: RateLimit,
) -> Result<(), ApiError> {
    if state
        .rate_limiter
        .allow(action, user_id, limit, state.clock.now_unix_ts())
    {
        Ok(())
    } else {
        Err(ApiError::TooManyRequests(format!(
            "limit is {} requests per {}s",
            limit.max_requests, limit.window_secs
        )))
    }
}

async fn user_summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(user_id): Path<String>,
) -> Result<Json<UserSummaryResp>, ApiError> {
    let actor = authenticate_user_access(&state, &headers, "GET", uri.path(), &[], &user_id)?;
    enforce_user_rate_limit(&state, "summary", &user_id, USER_SUMMARY_LIMIT)?;
    let user = state
        .db
        .get_user(&user_id)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    let devices = state.db.list_devices_for_user(&user_id)?;
    let latest_policy = state.db.get_latest_policy(&user_id, None)?;
    let recent_requests = state.db.list_requests_for_user(&user_id, 25)?;
    let now = state.clock.now_unix_ts();
    let digest = state
        .db
        .compute_user_accountability_digest(&user_id, now, 7)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;

    state.db.append_audit_log(
        actor.actor_type,
        &actor.actor_id,
        "USER_SUMMARY_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        now,
    )?;

    let (active_policy_version, active_policy_summary) = if let Some(pol) = latest_policy {
        let parsed: serde_json::Value =
            serde_json::from_str(&pol.payload_jcs).unwrap_or(serde_json::Value::Null);
        (Some(pol.version), Some(parsed))
    } else {
        (None, None)
    };

    Ok(Json(UserSummaryResp {
        user_id: user.id,
        display_name: user.display_name,
        status: user.status,
        devices,
        active_policy_version,
        active_policy_summary,
        recent_requests,
        clean_streak_days: digest.clean_streak_days,
        protection_score: digest.protection_score,
        window: digest.window,
        silence: digest.silence,
        pauses: digest.pauses,
        gaps: digest.gaps,
        triage: digest.triage,
        recent_check_ins: digest.recent_check_ins,
        moderator_views: state.db.list_moderator_views(&user_id, now)?,
        log_checkpoint: digest.log_checkpoint,
    }))
}

async fn user_create_check_in(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(user_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<CheckInRecord>), ApiError> {
    let actor = authenticate_user_access(&state, &headers, "POST", uri.path(), &body, &user_id)?;
    enforce_user_rate_limit(&state, "check_in", &user_id, USER_CHECK_IN_LIMIT)?;
    let req: CreateCheckInReq =
        serde_json::from_slice(&body).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let user = state
        .db
        .get_user(&user_id)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    let (mood, note) = validate_check_in_input(&req.mood, &req.note)?;
    let now = state.clock.now_unix_ts();
    let record = CheckInRecord {
        id: format!("chk_{}", Uuid::new_v4().simple()),
        user_id: user.id.clone(),
        author_role: "user".to_owned(),
        author_id: user.id.clone(),
        mood: mood.clone(),
        note: note.clone(),
        created_at: now,
    };
    state.db.insert_check_in(&record)?;
    state.db.append_audit_log(
        actor.actor_type,
        &actor.actor_id,
        "USER_CHECK_IN_CREATED",
        Some(&user_id),
        &serde_json::json!({ "check_in_id": record.id, "mood": record.mood }),
        now,
    )?;

    if mood == "tempted" || mood == "struggled" {
        let _ = state
            .dispatcher
            .dispatch_for_user(
                &state.db,
                &user.id,
                &AlertMessage::new(
                    TelemetrySeverity::Info,
                    NoticeKind::UserCheckInCreated,
                    "portal",
                    user.id.clone(),
                    now,
                    &AlertDetails::CheckIn {
                        check_in_id: record.id.clone(),
                    },
                ),
            )
            .await;
    }

    Ok((StatusCode::CREATED, Json(record)))
}

// ---------------------------------------------------------------------------
// Device Endpoints
// ---------------------------------------------------------------------------

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
struct EnrollReq {
    enrollment_token: String,
    device_name: String,
    platform: String,
    device_pk_b64: String,
    #[serde(default)]
    protection_tier: ProtectionTier,
    /// Optional client-contributed 32-byte key exchange secret (base64url) for deriving `K_offline`.
    offline_ikm_b64: Option<String>,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct EnrollResp {
    device_id: String,
    user_id: String,
    moderator_pk_b64: String,
    moderator_key_id: String,
    server_pk_b64: String,
    offline_secret_b64: String,
    initial_policy: Option<SignedEnvelope>,
    server_unix_ts: u64,
    server_time_sig_ed25519: String,
}

async fn device_enroll(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EnrollReq>,
) -> Result<(StatusCode, Json<EnrollResp>), ApiError> {
    let now = state.clock.now_unix_ts();
    let device_pk = DevicePublicKey::from_base64url(&req.device_pk_b64)
        .map_err(|e| ApiError::BadRequest(format!("invalid device_pk_b64: {e}")))?;
    refuse_binary_data("device_name", &req.device_name)?;
    refuse_binary_data("platform", &req.platform)?;

    let token_rec = state
        .db
        .consume_enrollment_token(&req.enrollment_token, now)?;
    let moderator = state
        .db
        .get_moderator_by_id(&token_rec.moderator_id)?
        .ok_or_else(|| ApiError::Internal("issuing moderator missing".to_owned()))?;

    let device_id = format!("dev_{}", Uuid::new_v4().simple());

    // Derive K_offline via HKDF-SHA256 using client-provided IKM (if supplied) or fresh CSPRNG material.
    let ikm = if let Some(ref b64) = req.offline_ikm_b64 {
        URL_SAFE_NO_PAD
            .decode(b64.trim())
            .map_err(|e| ApiError::BadRequest(format!("invalid offline_ikm_b64: {e}")))?
    } else {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf.to_vec()
    };
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let offline_secret = derive_offline_secret(&ikm, &salt, &device_id)
        .map_err(|e| ApiError::Internal(format!("offline secret derivation failed: {e}")))?;

    let initial_policy = state
        .db
        .get_latest_policy_signed_by(&token_rec.user_id, &moderator.signing_key_id)?;
    let grace_sec = initial_policy
        .as_ref()
        .and_then(|p| serde_json::from_str::<vigil_core::PolicyBundle>(&p.payload_jcs).ok())
        .map_or(14_400, |b| {
            b.enforcement
                .heartbeat_grace_sec
                .min(MAX_HEARTBEAT_GRACE_SECS)
        });

    let tier_str = tier_to_str(req.protection_tier);
    state.db.create_device(&NewDevice {
        id: &device_id,
        user_id: &token_rec.user_id,
        name: &req.device_name,
        platform: &req.platform,
        device_pk_b64: &device_pk.to_base64url(),
        offline_secret: &offline_secret,
        protection_tier: tier_str,
        heartbeat_grace_sec: grace_sec,
        enrolled_at: now,
    })?;
    state.db.record_device_pin(&device_id, &moderator, now)?;

    state.db.append_audit_log(
        "device",
        &device_id,
        "DEVICE_ENROLLED",
        Some(&device_id),
        &serde_json::json!({
            "user_id": token_rec.user_id,
            "platform": known_platform(&req.platform),
            "protection_tier": tier_str,
            "pinned_moderator_id": moderator.id,
            "pinned_moderator_key_id": moderator.signing_key_id,
        }),
        now,
    )?;

    let latest_version = initial_policy.as_ref().map_or(0, |p| p.version);
    let server_time_sig = sign_server_time(&state.server_keypair, &device_id, now, latest_version);

    Ok((
        StatusCode::CREATED,
        Json(EnrollResp {
            device_id,
            user_id: token_rec.user_id,
            moderator_pk_b64: moderator.signing_pk_b64,
            moderator_key_id: moderator.signing_key_id,
            server_pk_b64: state.server_keypair.public_key().to_base64url(),
            offline_secret_b64: offline_secret.to_base64url(),
            initial_policy: initial_policy.map(|p| p.to_envelope()),
            server_unix_ts: now,
            server_time_sig_ed25519: server_time_sig,
        }),
    ))
}

/// `platform` as it may appear in the audit log, which holds no text that a device chose.
fn known_platform(platform: &str) -> &'static str {
    ["linux", "macos", "windows", "ios", "android"]
        .into_iter()
        .find(|known| *known == platform)
        .unwrap_or("other")
}

async fn device_latest_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Result<Json<SignedEnvelope>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "GET", uri.path(), &[])?;
    let policy = state
        .db
        .get_latest_policy(&device.user_id, Some(&device.id))?
        .ok_or_else(|| ApiError::NotFound("no policy published for this device yet".to_owned()))?;
    Ok(Json(policy.to_envelope()))
}

#[allow(clippy::too_many_lines)]
async fn device_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Json<HeartbeatResponse>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let device_pk = DevicePublicKey::from_base64url(&device.device_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let Json(received) = Json::<serde_json::Value>::from_bytes(&body)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let (mut payload, events, usage) =
        read_heartbeat(received, &device_pk).map_err(|e| match e {
            HeartbeatError::Malformed(_) => ApiError::BadRequest(e.to_string()),
            HeartbeatError::Signature(_) => ApiError::Unauthorized(e.to_string()),
        })?;
    if payload.device_id != device.id {
        return Err(ApiError::Forbidden(
            "heartbeat device_id does not match authenticated device".to_owned(),
        ));
    }

    let now = state.clock.now_unix_ts();

    let latest_policy = state
        .db
        .get_latest_policy(&device.user_id, Some(&device.id))?;
    let latest_policy_version = latest_policy.as_ref().map_or(0, |p| p.version);
    let policy = latest_policy
        .as_ref()
        .and_then(|p| serde_json::from_str::<vigil_core::PolicyBundle>(&p.payload_jcs).ok());
    let policy_grace_sec = policy.as_ref().map(|b| {
        b.enforcement
            .heartbeat_grace_sec
            .min(MAX_HEARTBEAT_GRACE_SECS)
    });

    let new_state = state_for_travel_window(
        payload.health_flags.state().as_str(),
        state.db.has_active_travel_window(&device.id, now)?,
    );

    let mut removed_from_health = RemovedMedia::default();
    if let Some(ai_state) = &mut payload.health_flags.local_ai_state {
        if contains_binary_data(ai_state.as_str()) {
            removed_from_health.add(RemovedMedia {
                values: 1,
                bytes: ai_state.as_str().len(),
            });
        }
        ai_state.discard_unrecognized();
    }

    let analysis_state = payload
        .health_flags
        .local_ai_state
        .as_ref()
        .map_or("missing", ReportedAnalysisState::as_str);
    let health_json = serde_json::to_string(&payload.health_flags).map_err(DbError::from)?;
    let counters_json =
        serde_json::to_string(&payload.counters_since_last).map_err(DbError::from)?;

    let heartbeat = NewHeartbeat {
        device_id: &device.id,
        seq: payload.seq,
        device_unix_ts: payload.device_unix_ts,
        received_at: now,
        monotonic_uptime_sec: payload.monotonic_uptime_sec,
        active_policy_version: payload.active_policy_version,
        protection_tier: tier_to_str(payload.protection_tier),
        health_flags_json: &health_json,
        counters_json: &counters_json,
        deadman_state: new_state,
        heartbeat_grace_sec: policy_grace_sec,
    };

    // The sequence number and the events are stored together. If either fails, the device can send the
    // same heartbeat again.
    let accepted = state.db.in_transaction(|tx| {
        if !tx.record_heartbeat(&heartbeat)? {
            return Ok::<_, ApiError>(None);
        }
        audit_removed_media(tx, &device.id, "health_flags", removed_from_health, now)?;
        tx.record_heartbeat_gap(&heartbeat, gaps::policy_interval(policy.as_ref()))?;
        tx.record_analysis_gap(&heartbeat, analysis_state)?;
        ingest_device_events(tx, &device, payload.seq, &events, now).map(Some)
    })?;
    let Some(alerts) = accepted else {
        return Err(refuse_heartbeat(&state, &device.id, payload.seq, now).await?);
    };
    state.metrics.record_heartbeat();
    send_alerts(&state, &device.user_id, &alerts).await;
    let usage_schema_version = usage::store_reported(&state, &device.id, usage, now);

    let active_grants = state.db.list_active_grants(&device.id, now)?;
    let pending_grant_ids = active_grants.into_iter().map(|g| g.id).collect();
    let server_time_sig = sign_server_time(
        &state.server_keypair,
        &device.id,
        now,
        latest_policy_version,
    );

    Ok(Json(HeartbeatResponse {
        server_unix_ts: now,
        latest_policy_version,
        pending_grant_ids,
        server_time_sig_ed25519: server_time_sig,
        usage_schema_version,
    }))
}

/// Record that a released device sent a heartbeat or events, and build the response. Only enrolling again
/// brings a device back.
pub(crate) fn refuse_released_device(
    state: &AppState,
    device_id: &str,
    now: u64,
) -> Result<ApiError, ApiError> {
    let refusal = Refusal::ReleasedDevice {
        device_id: device_id.to_owned(),
    };
    state.refusals.record(&state.db, &refusal, now)?;
    Ok(ApiError::Forbidden(
        "device is unenrolled; enroll it again to report".to_owned(),
    ))
}

/// Record a heartbeat that the database did not accept, alert, and build the response. Its sequence
/// number did not increase, unless the device was released.
async fn refuse_heartbeat(
    state: &AppState,
    device_id: &str,
    incoming_seq: u64,
    now: u64,
) -> Result<ApiError, ApiError> {
    let device = state
        .db
        .get_device(device_id)?
        .ok_or_else(|| ApiError::Internal("device missing".to_owned()))?;
    if device.unenrolled_at.is_some() {
        return refuse_released_device(state, device_id, now);
    }
    let last_heartbeat_seq = device.last_heartbeat_seq;
    let meta = serde_json::json!({
        "incoming_seq": incoming_seq,
        "last_heartbeat_seq": last_heartbeat_seq,
    });
    state.db.in_transaction(|tx| {
        tx.insert_tamper_event(&TamperEventRecord {
            id: new_event_id(),
            device_id: device.id.clone(),
            seq: incoming_seq,
            event_ts: now,
            received_at: now,
            severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
            kind: TamperEventKind::ClockTamper.as_str().to_owned(),
            metadata_json: meta.to_string(),
        })?;
        tx.set_device_deadman_state(&device.id, "tamper_suspected", None)
    })?;
    let alert = AlertMessage::new(
        TelemetrySeverity::HighTamper,
        TamperEventKind::ClockTamper,
        device.id,
        device.user_id.clone(),
        now,
        &AlertDetails::StaleSequence {
            incoming_seq,
            last_heartbeat_seq,
        },
    );
    send_alerts(state, &device.user_id, &[alert]).await;
    Ok(ApiError::Conflict(format!(
        "heartbeat seq {incoming_seq} must be strictly greater than {last_heartbeat_seq}"
    )))
}

#[derive(Debug, Deserialize)]
struct SubmitEventsReq {
    events: Vec<ReportedEvent>,
}

#[derive(Debug, Serialize)]
struct SubmitEventsResp {
    ingested: usize,
    server_unix_ts: u64,
}

async fn device_submit_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Json<SubmitEventsResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let req: SubmitEventsReq =
        serde_json::from_slice(&body).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let now = state.clock.now_unix_ts();

    let accepted = state.db.in_transaction(|tx| {
        if tx.is_device_released(&device.id)? {
            return Ok::<_, ApiError>(None);
        }
        ingest_device_events(tx, &device, device.last_heartbeat_seq, &req.events, now).map(Some)
    })?;
    let Some(alerts) = accepted else {
        return Err(refuse_released_device(&state, &device.id, now)?);
    };
    send_alerts(&state, &device.user_id, &alerts).await;

    Ok(Json(SubmitEventsResp {
        ingested: req.events.len(),
        server_unix_ts: now,
    }))
}

#[derive(Debug, Deserialize)]
struct CreateAccessRequestReq {
    requested_scope: String,
    requested_ttl_s: u64,
    user_reason: String,
}

async fn device_create_access_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<AccessRequestRecord>), ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let req: CreateAccessRequestReq =
        serde_json::from_slice(&body).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    refuse_binary_data("requested_scope", &req.requested_scope)?;
    refuse_binary_data("user_reason", &req.user_reason)?;
    let now = state.clock.now_unix_ts();

    let record = AccessRequestRecord {
        id: format!("req_{}", Uuid::new_v4().simple()),
        device_id: device.id.clone(),
        user_id: device.user_id.clone(),
        requested_scope: req.requested_scope,
        requested_ttl_s: req.requested_ttl_s,
        user_reason: req.user_reason,
        status: "pending".to_owned(),
        resolved_by: None,
        grant_id: None,
        created_at: now,
        resolved_at: None,
    };

    state.db.create_access_request(&record)?;
    state.db.append_audit_log(
        "user",
        &device.user_id,
        "ACCESS_REQUEST_SUBMITTED",
        Some(&record.id),
        &serde_json::json!({
            "device_id": device.id,
            "ttl_s": record.requested_ttl_s,
        }),
        now,
    )?;

    let alert_user_id = device.user_id.clone();
    let _ = state
        .dispatcher
        .dispatch_for_user(
            &state.db,
            &alert_user_id,
            &AlertMessage::new(
                TelemetrySeverity::Info,
                NoticeKind::AccessRequestSubmitted,
                device.id,
                device.user_id,
                now,
                &AlertDetails::AccessRequest {
                    request_id: record.id.clone(),
                },
            ),
        )
        .await;

    Ok((StatusCode::CREATED, Json(record)))
}

#[derive(Debug, Serialize)]
struct ActiveGrantsResp {
    grants: Vec<SignedEnvelope>,
    server_unix_ts: u64,
}

async fn device_active_grants(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Result<Json<ActiveGrantsResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "GET", uri.path(), &[])?;
    let now = state.clock.now_unix_ts();
    let grants = state
        .db
        .list_active_grants(&device.id, now)?
        .into_iter()
        .map(|g| g.to_envelope())
        .collect();
    Ok(Json(ActiveGrantsResp {
        grants,
        server_unix_ts: now,
    }))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// The `mechanism` that a device reports for a release by offline code. It has no grant to name.
const OFFLINE_RELEASE_MECHANISM: &str = "offline_action_9";

/// Why the server accepts a release that a device reports.
enum ReleaseBasis {
    /// An active `unenroll` grant with this ID.
    Grant(String),
    /// An offline release code that a moderator generated for the device, with this record ID.
    OfflineCode(String),
}

impl ReleaseBasis {
    fn audit_details(&self) -> serde_json::Value {
        match self {
            Self::Grant(id) => serde_json::json!({ "grant_id": id }),
            Self::OfflineCode(id) => serde_json::json!({ "offline_release_code_id": id }),
        }
    }
}

/// Find what supports the release that `event` reports, or say why nothing does.
///
/// The server cannot check that an offline code was entered on the device. It accepts such a release if
/// a moderator recently generated a release code for the challenge that the device reports, and uses the
/// record up.
fn release_basis(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    event: &TelemetryEvent,
    now: u64,
) -> Result<Result<ReleaseBasis, &'static str>, ApiError> {
    let field = |name: &str| event.metadata.get(name);
    if field("grant_id").is_none()
        && field("mechanism").and_then(|v| v.as_str()) == Some(OFFLINE_RELEASE_MECHANISM)
    {
        let not_before = now.saturating_sub(OFFLINE_RELEASE_CODE_TTL_SECS);
        let code = tx.consume_offline_release_code(device_id, not_before, now)?;
        return Ok(code
            .map(ReleaseBasis::OfflineCode)
            .ok_or("offline_release_without_matching_generated_code"));
    }
    let grant = match field("grant_id").and_then(|v| v.as_str()) {
        Some(grant_id) => tx
            .list_active_grants(device_id, now)?
            .into_iter()
            .find(|grant| {
                grant.id == grant_id
                    && serde_json::from_str::<GrantScope>(&grant.scope_json)
                        .is_ok_and(|scope| scope == GrantScope::Unenroll)
            }),
        None => None,
    };
    Ok(grant
        .map(|grant| ReleaseBasis::Grant(grant.id))
        .ok_or("clean_unenroll_without_valid_release_grant"))
}

pub(crate) fn new_event_id() -> String {
    format!("evt_{}", Uuid::new_v4().simple())
}

/// The event recorded in place of a claim that the server does not accept from a device.
fn rejected_claim_event(event: &TelemetryEvent, reason: &str, now: u64) -> TelemetryEvent {
    TelemetryEvent {
        event_id: new_event_id(),
        ts: now,
        severity: TelemetrySeverity::HighTamper,
        kind: TamperEventKind::UninstallAttempt,
        metadata: serde_json::json!({
            "reason": reason,
            "reported_kind": event.kind,
            "reported_event_id": event.event_id,
            "reported_ts": event.ts,
            "reported_metadata": event.metadata,
        }),
    }
}

/// `event` as recorded when the device already used its ID for a different event.
fn id_conflict_event(event: &TelemetryEvent) -> TelemetryEvent {
    TelemetryEvent {
        event_id: new_event_id(),
        ts: event.ts,
        severity: event.severity.max(TelemetrySeverity::Warn),
        kind: event.kind,
        metadata: serde_json::json!({
            "reason": "event_id_already_used",
            "reported_event_id": event.event_id,
            "reported_metadata": event.metadata,
        }),
    }
}

fn device_event_record(
    device: &DeviceRecord,
    seq: u64,
    event: &TelemetryEvent,
    now: u64,
) -> TamperEventRecord {
    TamperEventRecord {
        id: event.event_id.clone(),
        device_id: device.id.clone(),
        seq,
        event_ts: event.ts,
        received_at: now,
        severity: event.severity.as_str().to_owned(),
        kind: event.kind.as_str().to_owned(),
        metadata_json: serde_json::to_string(&event.metadata).unwrap_or_else(|_| "{}".to_owned()),
    }
}

/// Record that image data which a device sent was not stored, unless there was none. The entry holds
/// nothing that the device chose.
fn audit_removed_media(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    source: &str,
    removed: RemovedMedia,
    now: u64,
) -> Result<(), DbError> {
    if removed.is_empty() {
        return Ok(());
    }
    tx.append_audit_log(
        "device",
        device_id,
        "IMAGE_DATA_REMOVED",
        Some(device_id),
        &serde_json::json!({
            "source": source,
            "values": removed.values,
            "bytes": removed.bytes,
        }),
        now,
    )
}

/// Record the events that a device reported, and return the alerts to send once `tx` is committed.
///
/// Image data is taken out of an event before anything else reads it. The event itself is kept, because
/// it may report tampering.
fn ingest_device_events(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    seq: u64,
    events: &[ReportedEvent],
    now: u64,
) -> Result<Vec<AlertMessage>, ApiError> {
    let mut alerts = Vec::new();
    let mut removed = RemovedMedia::default();
    for reported in events {
        let mut reported = reported.clone();
        removed.add(reported.remove_media(new_event_id));
        alerts.extend(match &reported {
            ReportedEvent::Known(event) => ingest_device_event(tx, device, seq, event, now)?,
            ReportedEvent::Unknown(event) => ingest_unknown_event(tx, device, seq, event, now)?,
        });
    }
    audit_removed_media(tx, &device.id, "events", removed, now)?;
    Ok(alerts)
}

/// Record an event of a kind this server does not know, and return the alert it calls for.
///
/// The server cannot tell what it says, so it is treated like the most severe kinds a device may
/// report.
fn ingest_unknown_event(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    seq: u64,
    reported: &UnknownEvent,
    now: u64,
) -> Result<Option<AlertMessage>, ApiError> {
    let severity = reported.severity.max(TelemetrySeverity::HighTamper);
    let mut metadata = serde_json::json!({
        "unknown_kind": true,
        "reported_severity": reported.severity,
        "reported_metadata": reported.metadata,
    });
    let mut record = TamperEventRecord {
        id: reported.event_id.clone(),
        device_id: device.id.clone(),
        seq,
        event_ts: reported.ts,
        received_at: now,
        severity: severity.as_str().to_owned(),
        kind: reported.kind.clone(),
        metadata_json: metadata.to_string(),
    };
    match tx.record_device_event(&record)? {
        DeviceEventOutcome::Stored => {}
        DeviceEventOutcome::Repeated => return Ok(None),
        DeviceEventOutcome::Conflict => {
            metadata["reason"] = "event_id_already_used".into();
            metadata["reported_event_id"] = reported.event_id.as_str().into();
            record.id = new_event_id();
            record.metadata_json = metadata.to_string();
            tx.insert_tamper_event(&record)?;
            tx.append_audit_log(
                "device",
                &device.id,
                "EVENT_ID_CONFLICT",
                Some(&device.id),
                &serde_json::json!({ "event_id": record.id, "kind": record.kind }),
                now,
            )?;
        }
    }
    Ok(Some(AlertMessage::new(
        severity,
        NoticeKind::UnknownEventKind,
        device.id.clone(),
        device.user_id.clone(),
        now,
        &AlertDetails::None,
    )))
}

/// Send alerts about what is already stored.
pub(crate) async fn send_alerts(state: &AppState, user_id: &str, alerts: &[AlertMessage]) {
    for alert in alerts {
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, user_id, alert)
            .await;
    }
}

/// Record one event that a device reported, and return the alert it calls for.
///
/// [`TamperEventKind::report_rule`] decides whether the device may report the kind and how severe it
/// is at least. A refused claim is recorded as a tamper event of its own and is not an error, because
/// an error would refuse the whole heartbeat and the other events in it.
fn ingest_device_event(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    seq: u64,
    reported: &TelemetryEvent,
    now: u64,
) -> Result<Option<AlertMessage>, ApiError> {
    let mut event = reported.clone();
    let malformed_content = content_reports::discard_malformed(&mut event, new_event_id);
    event.severity = event.severity.max(reported.kind.report_rule().min_severity);
    let release_claim = event.kind == TamperEventKind::CleanUnenroll;

    let mut release = None;
    let mut rejection = None;
    if !event.kind.report_rule().device_may_report {
        rejection = Some(("server_only_event_kind", "EVENT_KIND_REJECTED"));
    } else if release_claim {
        match release_basis(tx, &device.id, reported, now)? {
            Ok(basis) => release = Some(basis),
            Err(reason) => rejection = Some((reason, "CLEAN_UNENROLL_REJECTED")),
        }
    }

    if let Some((reason, audit_action)) = rejection {
        event = rejected_claim_event(reported, reason, now);
        tx.insert_tamper_event(&device_event_record(device, seq, &event, now))?;
        tx.set_device_deadman_state(&device.id, "tamper_suspected", None)?;
        tx.append_audit_log(
            "device",
            &device.id,
            audit_action,
            Some(&device.id),
            &serde_json::json!({
                "event_id": event.event_id,
                "reported_kind": reported.kind,
                "reason": reason,
            }),
            now,
        )?;
    } else {
        match tx.record_device_event(&device_event_record(device, seq, &event, now))? {
            DeviceEventOutcome::Stored => {}
            // Earlier versions could store the report of a release without marking the device released.
            DeviceEventOutcome::Repeated if release.is_some() => {}
            DeviceEventOutcome::Repeated => return Ok(None),
            DeviceEventOutcome::Conflict => {
                event = id_conflict_event(&event);
                tx.insert_tamper_event(&device_event_record(device, seq, &event, now))?;
                tx.append_audit_log(
                    "device",
                    &device.id,
                    "EVENT_ID_CONFLICT",
                    Some(&device.id),
                    &serde_json::json!({ "event_id": event.event_id, "kind": event.kind }),
                    now,
                )?;
            }
        }
    }

    if malformed_content {
        tx.append_audit_log(
            "device",
            &device.id,
            "CONTENT_REPORT_REJECTED",
            Some(&device.id),
            &serde_json::json!({ "event_id": event.event_id }),
            now,
        )?;
    }

    if let Some(basis) = &release {
        tx.set_device_deadman_state(&device.id, "unenrolled", Some(now))?;
        tx.append_audit_log(
            "device",
            &device.id,
            "CLEAN_UNENROLL",
            Some(&device.id),
            &basis.audit_details(),
            now,
        )?;
    }

    let alerts = event.severity >= TelemetrySeverity::Warn || release.is_some();
    Ok(alerts.then(|| {
        AlertMessage::new(
            event.severity,
            event.kind,
            device.id.clone(),
            device.user_id.clone(),
            now,
            &AlertDetails::None,
        )
    }))
}

/// Verify and store a grant from a single moderator. A grant signed by a key other than the one the device
/// pinned is refused, because the device would reject it.
fn verify_and_store_grant(
    state: &AppState,
    moderator: &ModeratorRecord,
    expected_device_id: &str,
    envelope: SignedEnvelope,
    now: u64,
) -> Result<UnlockGrantRecord, ApiError> {
    let (record, pin_known) =
        verify_grant_for_device(state, moderator, expected_device_id, envelope, now)?;
    state.db.in_transaction(|tx| {
        tx.insert_unlock_grant(&record)?;
        if !pin_known {
            audit_unknown_pin(tx, &moderator.id, &record, now)?;
        }
        Ok::<_, DbError>(())
    })?;
    Ok(record)
}

/// Check a grant without storing it. The flag says whether the server knows the key that the device
/// pinned. If it does, the grant is signed with that key.
fn verify_grant_for_device(
    state: &AppState,
    moderator: &ModeratorRecord,
    expected_device_id: &str,
    envelope: SignedEnvelope,
    now: u64,
) -> Result<(UnlockGrantRecord, bool), ApiError> {
    let record = verify_grant_record(moderator, expected_device_id, envelope, now)?;
    let pin = state.db.get_device_pin(expected_device_id)?;
    if let Some(ref pin) = pin
        && pin.moderator_key_id != record.moderator_key_id
    {
        return Err(ApiError::Conflict(format!(
            "device {expected_device_id} accepts only grants signed by moderator {} (key {})",
            pin.moderator_id, pin.moderator_key_id
        )));
    }
    Ok((record, pin.is_some()))
}

/// Record that a grant was stored for a device whose pinned key the server does not know.
fn audit_unknown_pin(
    tx: &WriteTransaction<'_>,
    moderator_id: &str,
    grant: &UnlockGrantRecord,
    now: u64,
) -> Result<(), DbError> {
    tx.append_audit_log(
        "moderator",
        moderator_id,
        "GRANT_PINNED_KEY_UNKNOWN",
        Some(&grant.device_id),
        &serde_json::json!({
            "grant_id": grant.id,
            "moderator_key_id": grant.moderator_key_id,
        }),
        now,
    )
}

fn verify_grant_record(
    moderator: &ModeratorRecord,
    expected_device_id: &str,
    envelope: SignedEnvelope,
    now: u64,
) -> Result<UnlockGrantRecord, ApiError> {
    let mod_pk = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
        .map_err(|e| ApiError::Internal(format!("stored moderator pk invalid: {e}")))?;

    let verified = verify_grant(&envelope, &mod_pk)
        .map_err(|e| ApiError::BadRequest(format!("invalid signed grant envelope: {e}")))?;
    if verified.grant.device_id != expected_device_id {
        return Err(ApiError::BadRequest(format!(
            "grant device_id '{}' does not match target device '{expected_device_id}'",
            verified.grant.device_id
        )));
    }

    check_grant_limits(&verified.grant, now).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let scope_json = serde_json::to_string(&verified.grant.scope).map_err(DbError::from)?;

    Ok(UnlockGrantRecord {
        id: verified.grant.grant_id.clone(),
        device_id: verified.grant.device_id.clone(),
        moderator_id: moderator.id.clone(),
        scope_json,
        reason: verified.grant.reason.clone(),
        not_before: verified.grant.not_before,
        expires_at: verified.grant.expires_at,
        payload_jcs: envelope.payload_jcs,
        moderator_key_id: verified.moderator_key_id,
        signature_b64: envelope.signature_ed25519,
        revoked_at: None,
        created_at: now,
    })
}

/// Check the one-time token that stands in for a session while no moderator exists.
fn authenticate_bootstrap(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let accepted = headers
        .get(BOOTSTRAP_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .zip(state.bootstrap_token.as_ref())
        .is_some_and(|(candidate, token)| token.matches(candidate));
    if accepted {
        return Ok(());
    }
    let now = state.clock.now_unix_ts();
    state
        .refusals
        .record(&state.db, &Refusal::BootstrapToken, now)?;
    Err(ApiError::Unauthorized(
        "missing or invalid bootstrap token".to_owned(),
    ))
}

/// Require a moderator session, sent in a header.
///
/// A browser adds the session cookie to a request by itself, also to one that a page on a sibling
/// subdomain starts, but only a client that holds the token can send it in a header. A route that
/// changes something or creates a credential therefore calls this, whatever its method. A route that
/// only reads may call [`authenticate_moderator_to_read`].
pub(crate) fn authenticate_moderator(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<ModeratorRecord, ApiError> {
    let token = extract_header_token(headers).ok_or_else(|| {
        ApiError::Unauthorized(
            "missing moderator session token in the Authorization header".to_owned(),
        )
    })?;
    moderator_of_session(state, &token)
}

/// Require a moderator session, sent in a header or in the cookie. Only for routes that change nothing
/// and create no credential: another page can cause such a request, but not read the response.
pub(crate) fn authenticate_moderator_to_read(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<ModeratorRecord, ApiError> {
    let token = extract_header_token(headers)
        .or_else(|| extract_cookie_token(headers))
        .ok_or_else(|| ApiError::Unauthorized("missing moderator session token".to_owned()))?;
    moderator_of_session(state, &token)
}

fn moderator_of_session(state: &AppState, token: &str) -> Result<ModeratorRecord, ApiError> {
    let now = state.clock.now_unix_ts();
    state
        .db
        .authenticate_session(token, now)?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired moderator session".to_owned()))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .map(|bearer| bearer.trim().to_owned())
}

/// The moderator session token in the `Authorization` or `X-Moderator-Token` header.
fn extract_header_token(headers: &HeaderMap) -> Option<String> {
    extract_bearer_token(headers).or_else(|| {
        headers
            .get("x-moderator-token")
            .and_then(|v| v.to_str().ok())
            .map(|token| token.trim().to_owned())
    })
}

fn extract_cookie_token(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies
        .split(';')
        .find_map(|cookie| cookie.trim().strip_prefix("vigil_session="))
        .map(|token| token.trim().to_owned())
}

/// Record that the moderator is about to see `kind` of one user's record, or of every assigned user's.
/// Every route that returns a user's record calls this last, so that a failure withholds the data.
pub(crate) fn record_view(
    state: &AppState,
    moderator_id: &str,
    user_id: Option<&str>,
    kind: RecordKind,
) -> Result<(), ApiError> {
    let now = state.clock.now_unix_ts();
    Ok(state.db.record_view(moderator_id, user_id, kind, now)?)
}

/// Require any assignment to `user_id`. This permits reading that user's data and nothing else: a
/// route that acts for the user calls [`ensure_moderator_signing_role`].
pub(crate) fn ensure_moderator_assigned(
    state: &AppState,
    moderator_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    if !state.db.is_moderator_assigned(moderator_id, user_id)? {
        return Err(ApiError::Forbidden(format!(
            "moderator {moderator_id} is not assigned to user {user_id}"
        )));
    }
    Ok(())
}

/// Whether `moderator_id` holds a role that may act for `user_id`, as [`is_acting_role`] defines it.
/// Read routes use this to leave signed or secret fields out of the response to anyone else.
pub(crate) fn moderator_may_act(
    state: &AppState,
    moderator_id: &str,
    user_id: &str,
) -> Result<bool, ApiError> {
    let assignment = state.db.get_moderator_assignment(moderator_id, user_id)?;
    Ok(assignment.is_some_and(|a| is_acting_role(&a.role)))
}

/// Require an assignment to `user_id` whose role may act for that user, as [`is_acting_role`]
/// defines it. Every route that changes policy, grants, release, requests, devices or assignments
/// calls this. Any other role, such as `viewer`, may only read.
pub(crate) fn ensure_moderator_signing_role(
    state: &AppState,
    moderator_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    let assignment = state
        .db
        .get_moderator_assignment(moderator_id, user_id)?
        .ok_or_else(|| {
            ApiError::Forbidden(format!(
                "moderator {moderator_id} is not assigned to user {user_id}"
            ))
        })?;
    if !is_acting_role(&assignment.role) {
        return Err(ApiError::Forbidden(format!(
            "moderator role '{}' may only read data for user {user_id}",
            assignment.role
        )));
    }
    Ok(())
}

/// Repeat [`ensure_moderator_signing_role`] inside the transaction that makes the change, so that an
/// assignment removed in the meantime is not acted on.
fn ensure_may_still_act(
    tx: &WriteTransaction<'_>,
    moderator_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    if tx.moderator_may_act(moderator_id, user_id)? {
        return Ok(());
    }
    Err(ApiError::Forbidden(format!(
        "moderator {moderator_id} no longer has a role that may act for user {user_id}"
    )))
}

pub(crate) fn authenticate_device_request(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<DeviceRecord, ApiError> {
    let device_id = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("missing X-Device-Id header".to_owned()))?;

    let ts_str = headers
        .get("x-device-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing X-Device-Timestamp header".to_owned()))?;
    let ts: u64 = ts_str
        .trim()
        .parse()
        .map_err(|_| ApiError::Unauthorized("invalid X-Device-Timestamp".to_owned()))?;

    let sig = headers
        .get("x-device-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing X-Device-Signature header".to_owned()))?;

    let now = state.clock.now_unix_ts();
    if now.abs_diff(ts) > MAX_DEVICE_HEADER_SKEW_SECS {
        return Err(ApiError::Unauthorized(
            "X-Device-Timestamp skew exceeds limit".to_owned(),
        ));
    }

    let device = state
        .db
        .get_device(device_id)?
        .ok_or_else(|| ApiError::Unauthorized("unknown device".to_owned()))?;
    let device_pk = DevicePublicKey::from_base64url(&device.device_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    verify_device_request(&device_pk, method, path, ts, body, sig)
        .map_err(|_| ApiError::Unauthorized("invalid X-Device-Signature".to_owned()))?;

    Ok(device)
}

pub(crate) fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

const fn tier_to_str(tier: ProtectionTier) -> &'static str {
    match tier {
        ProtectionTier::Tier0NetworkOnly => "TIER_0_NETWORK_ONLY",
        ProtectionTier::Tier1Standard => "TIER_1_STANDARD",
        ProtectionTier::Tier2Hardened => "TIER_2_HARDENED",
    }
}
