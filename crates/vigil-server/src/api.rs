//! Axum HTTP REST API for `vigil-server` (Design 0001 Section 4.5).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, patch, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    AllyRequest, AskedAt, BlockChoice, BlockChoices, Challenge, ContentReport, DevicePublicKey,
    GrantScope, HeartbeatResponse, ListSources, MAX_HEARTBEAT_GRACE_SECS, MIN_ASKED_HEARTBEAT_SECS,
    MobileConfigOptions, ModeratorPublicKey, OfflineAction, ProtectionTier, RemovedMedia,
    ReportedAnalysisState, SignedEnvelope, StarterProfileMetadata, TamperEventKind, TelemetryEvent,
    TelemetrySeverity, compute_response_code, contains_binary_data, derive_offline_secret,
    device_short_id, render_mobileconfig, sign_heartbeat_answer, sign_server_time,
    starter_profile_catalog, verify_device_request, verify_grant,
    verify_policy_with_unlisted_sites,
};

use crate::AppState;
use crate::access_requests::{self, CreateAccessRequestReq, DeviceRequestsResp};
use crate::alert_groups;
use crate::ally_invitations::{AllyInvitationItem, open_invitations};
use crate::bootstrap::BOOTSTRAP_TOKEN_HEADER;
use crate::category_lists;
use crate::closed_setups;
use crate::content_reports;
use crate::db::{
    AccessRequestRecord, AccountabilityDigest, AlertChannelRecord, AllyOfUser, AppBlockStatus,
    AssignedUserRecord, AssignmentRefusal, BrowserCoverage, CategoryCoverage, CheckInRecord,
    DbError, Deleted, DeviceApps, DeviceEnroller, DeviceEventOutcome, DeviceRecord, EntriesDeleted,
    KeptTime, LimitEnforcement, ModeratorAssignment, ModeratorRecord, ModeratorSignInChange,
    ModeratorViews, NewDevice, NewHeartbeat, PolicyRecord, RecordKind, RefusedGrant,
    TamperEventRecord, TriageItem, UnlistedSitesStatus, UnlockGrantRecord,
    UnnamedConnectionsStatus, UserRecord, WindowSummary, WriteTransaction, is_acting_role,
    version_enforces_unlisted_sites,
};
use crate::deadman::state_for_travel_window;
use crate::destination::DestinationError;
use crate::device_names;
use crate::dns_gateway;
use crate::email_alerts;
use crate::gaps::{self, GapPage, SilenceSummary};
use crate::grant_limits::check_grant_limits;
use crate::held_passcodes;
use crate::journal;
use crate::key_checks::{self, KeyHolders, key_holders_of};
use crate::list_page;
use crate::login::{SIGN_IN_LIMIT, SignInOutcome, check_new_password};
use crate::mdm;
use crate::metrics;
use crate::moderator_password::{self, SIGN_IN_IS_OFF};
use crate::notify::{
    AlertDetails, AlertDispatcher, AlertMessage, NoticeKind, SEVERAL_DEVICES,
    build_notifier_from_channel,
};
use crate::pauses::{PauseSummary, RunningPauses};
use crate::policy_alert::announce_policy;
use crate::rate_limit::RateLimit;
use crate::refusals::Refusal;
use crate::release::{self, ReleaseKeyStatus, release_keys_of_enrolled};
use crate::renewals::{RulesToRenew, rules_to_renew};
use crate::reported::{HeartbeatError, ReportedEvent, UnknownEvent, read_heartbeat};
use crate::request_page::{OwnRequestItem, RunningApproval};
use crate::set_up_again;
use crate::solo_exit;
use crate::tier_falls;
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

/// Test alerts that one moderator may send.
const CHANNEL_TEST_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// Audit entries of one kind that failed sign-ins to one account may cause.
const MOD_LOGIN_AUDIT_LIMIT: RateLimit = RateLimit {
    max_requests: 1,
    window_secs: SIGN_IN_LIMIT.window_secs,
};

/// Largest body of a heartbeat, a batch of events or a journal backfill (2 MiB). Clients size their
/// batches to fit, so the daemon's `MAX_BATCH_EVENTS` depends on it.
pub const DEVICE_REPORT_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Largest body of an enrollment, an access request or a check-in (64 KiB). Each holds a few short fields.
pub const DEVICE_FORM_BODY_LIMIT: usize = 64 * 1024;

/// Requests that one device may make to device routes, counted together. A client sends a heartbeat,
/// fetches policy and grants, and sends a few batches of events in one cycle, well below it.
pub const DEVICE_REQUEST_LIMIT: RateLimit = RateLimit {
    max_requests: 120,
    window_secs: 60,
};

/// Enrollment attempts from one source address. Several people behind one address can still set up
/// their devices together.
pub const ENROLL_SOURCE_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};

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

    /// The body is larger than the route accepts.
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    /// Well-formed input that asks for something Vigil does not offer.
    #[error("unprocessable: {0}")]
    Unprocessable(String),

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
            DbError::IssuerMayNotAct => Self::Forbidden(err.to_string()),
            DbError::AssignmentRefused(refusal) => match refusal {
                AssignmentRefusal::PrimaryRole
                | AssignmentRefusal::GrantPrimary
                | AssignmentRefusal::ApproveAlly => Self::Forbidden(refusal.to_string()),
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
            Self::PayloadTooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m),
            Self::Unprocessable(m) => (StatusCode::UNPROCESSABLE_ENTITY, m),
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
        .route("/assets/holds.js", get(web::holds_js))
        .route("/assets/delete-account.js", get(web::delete_account_js))
        .route("/assets/delete-record.js", get(web::delete_record_js))
        .route("/assets/key-checks.js", get(web::key_checks_js))
        .route("/assets/last-backup.js", get(web::last_backup_js))
        .route("/assets/failure-messages.js", get(web::failure_messages_js))
        .route("/assets/answer-request.js", get(web::answer_request_js))
        .route("/assets/close-setup.js", get(web::close_setup_js))
        .route("/assets/set-up-again.js", get(web::set_up_again_js))
        .route("/assets/device-names.js", get(web::device_names_js))
        .route("/assets/grant-text.js", get(web::grant_text_js))
        .route("/assets/approve-panel.js", get(web::approve_panel_js))
        .route("/assets/first-account.js", get(web::first_account_js))
        .route("/assets/moderators.js", get(web::moderators_js))
        .route("/assets/readiness.js", get(web::readiness_js))
        .route("/assets/renewals.js", get(web::renewals_js))
        .route("/assets/readable.js", get(web::readable_js))
        .route("/assets/table-scroll.js", get(web::table_scroll_js))
        .route("/assets/tab-url.js", get(web::tab_url_js))
        .route("/assets/favicon.svg", get(web::favicon))
        .route("/favicon.ico", get(web::favicon))
        .route("/assets/findings.js", get(web::findings_js))
        .route("/assets/pauses.js", get(web::pauses_js))
        .route("/assets/record-views.js", get(web::record_views_js))
        .route("/assets/record-copy.js", get(web::record_copy_js))
        .route("/assets/copy-page.js", get(web::copy_page_js))
        .route("/assets/device-enroller.js", get(web::device_enroller_js))
        .route("/assets/time-use.js", get(web::time_use_js))
        .route("/assets/trends.js", get(web::trends_js))
        .route("/assets/weekly-reviews.js", get(web::weekly_reviews_js))
        .route("/assets/ask-access.js", get(web::ask_access_js))
        .route("/assets/ask-app-time.js", get(web::ask_app_time_js))
        .route("/assets/add-device.js", get(web::add_device_js))
        .route("/assets/release-keys.js", get(web::release_keys_js))
        .route("/assets/alert-channels.js", get(web::alert_channels_js))
        .route("/assets/block-choices.js", get(web::block_choices_js))
        .route(
            "/assets/block-suggestions.js",
            get(web::block_suggestions_js),
        )
        .route("/assets/limit-rules.js", get(web::limit_rules_js))
        .route("/assets/limits-editor.js", get(web::limits_editor_js))
        .route("/assets/prompt-rules.js", get(web::prompt_rules_js))
        .route("/assets/prompts-editor.js", get(web::prompts_editor_js))
        .route("/assets/exit-wait.js", get(web::exit_wait_js))
        .route("/assets/exit-wait-editor.js", get(web::exit_wait_editor_js))
        .route("/assets/rules-file.js", get(web::rules_file_js))
        .route("/assets/publish-rules.js", get(web::publish_rules_js))
        .route("/assets/pause-device.js", get(web::pause_device_js))
        .route("/assets/release-device.js", get(web::release_device_js))
        .route("/assets/release-text.js", get(web::release_text_js))
        .route("/assets/rule-changes.js", get(web::rule_changes_js))
        .route("/assets/end-dates.js", get(web::end_dates_js))
        .route("/assets/excluded-sites.js", get(web::excluded_sites_js))
        .route("/assets/session-forms.js", get(web::session_forms_js))
        .route("/assets/password.js", get(web::password_js))
        .route("/assets/sign-in-changes.js", get(web::sign_in_changes_js))
        .route("/assets/styles.css", get(web::styles_css))
        .route("/key-setup", get(web::key_setup))
        .route("/rules-setup", get(web::rules_setup))
        .route("/rules-renew", get(web::rules_renew))
        .route("/pause-sign", get(web::pause_sign))
        .route("/assets/pause-sign.js", get(web::pause_sign_js))
        .route("/assets/sign-pause.js", get(web::sign_pause_js))
        .route("/assets/signing.js", get(web::signing_js))
        .route("/assets/signing-page.js", get(web::signing_page_js))
        .route("/assets/rules-renew.js", get(web::rules_renew_js))
        .route("/assets/renew-rules.js", get(web::renew_rules_js))
        .route("/assets/rules-setup.js", get(web::rules_setup_js))
        .route("/assets/starter-rules.js", get(web::starter_rules_js))
        .route("/assets/key-setup.js", get(web::key_setup_js))
        .route("/assets/key-text.js", get(web::key_text_js))
        .route("/request/{id}", get(web::request_page))
        .route("/assets/request-page.js", get(web::request_page_js))
        .route("/operator", get(web::operator_page))
        .route("/invitation", get(web::invitation_page))
        .route("/assets/invitation-page.js", get(web::invitation_page_js))
        .route(
            "/assets/accept-invitation.js",
            get(web::accept_invitation_js),
        )
        .route("/assets/new-account.js", get(web::new_account_js))
        .route(
            "/assets/operator-invitations.js",
            get(web::operator_invitations_js),
        )
        .route("/assets/ally-invitations.js", get(web::ally_invitations_js))
        .route("/assets/operator.js", get(web::operator_js))
        .route(
            "/assets/operator-moderators.js",
            get(web::operator_moderators_js),
        )
        .route("/assets/operator-status.js", get(web::operator_status_js))
        .route("/assets/organization.js", get(web::organization_js))
        .route("/assets/request-details.js", get(web::request_details_js))
        .route("/assets/server-request.js", get(web::server_request_js))
        .route("/assets/grant-pickup.js", get(web::grant_pickup_js))
        .route("/assets/running-pauses.js", get(web::running_pauses_js))
        .route("/assets/solo-exits.js", get(web::solo_exits_js))
        .route("/assets/elements.js", get(web::elements_js))
        // Health & starter profiles catalog
        .route("/api/v1/health", get(health))
        .route("/api/v1/health/ready", get(health_ready))
        .route("/api/v1/metrics", get(metrics))
        .route("/api/v1/profiles", get(list_starter_profiles))
        .route("/api/v1/block-choices", get(list_block_choices))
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
        .route("/api/v1/mod/devices/{id}/grants", post(mod_issue_grant))
        .route(
            "/api/v1/mod/devices/{id}/close-setup",
            post(closed_setups::mod_close_setup),
        )
        .route(
            "/api/v1/mod/devices/{id}/set-up-again",
            post(set_up_again::mod_set_up_again),
        )
        .route(
            "/api/v1/mod/devices/{id}/name",
            post(device_names::mod_rename_device),
        )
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
        .route(
            "/api/v1/mod/alerts/channels/{id}",
            patch(mod_change_alert_channel),
        )
        .route(
            "/api/v1/mod/alerts/channels/{id}/test",
            post(mod_test_alert_channel),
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
            post(user_create_check_in).layer(DefaultBodyLimit::max(DEVICE_FORM_BODY_LIMIT)),
        )
        // Device endpoints (Prompt canonical paths + Design 0001 /device/* aliases)
        .route("/api/v1/enroll", device_form(post(device_enroll)))
        .route("/api/v1/enroll/complete", device_form(post(device_enroll)))
        .route("/api/v1/policy/latest", get(device_latest_policy))
        .route("/api/v1/device/policy/latest", get(device_latest_policy))
        .route("/api/v1/heartbeat", device_report(post(device_heartbeat)))
        .route(
            "/api/v1/device/heartbeat",
            device_report(post(device_heartbeat)),
        )
        .route("/api/v1/events", device_report(post(device_submit_events)))
        .route(
            "/api/v1/device/events",
            device_report(post(device_submit_events)),
        )
        .route(
            "/api/v1/journal",
            device_report(post(journal::device_backfill_journal)),
        )
        .route(
            "/api/v1/device/journal",
            device_report(post(journal::device_backfill_journal)),
        )
        .route(
            "/api/v1/access-requests",
            device_form(post(device_create_access_request).get(device_list_access_requests)),
        )
        .route(
            "/api/v1/device/requests",
            device_form(post(device_create_access_request).get(device_list_access_requests)),
        )
        .route("/api/v1/grants/active", get(device_active_grants))
        .route("/api/v1/device/grants/active", get(device_active_grants))
        .merge(access_requests::routes())
        .merge(crate::block_suggestions::routes())
        .merge(email_alerts::routes())
        .merge(category_lists::routes())
        .merge(list_page::routes())
        .merge(crate::policy_compare::routes())
        .merge(crate::policy_history::routes())
        .merge(crate::excluded_sites::routes())
        .merge(held_passcodes::routes())
        .merge(crate::holds::routes())
        .merge(crate::record_deletion_routes::routes())
        .merge(crate::ally_deletion_routes::routes())
        .merge(key_checks::routes())
        .merge(crate::backups::routes())
        .merge(crate::operators::routes())
        .merge(crate::moderator_accounts::routes())
        .merge(crate::moderator_invitations::routes())
        .merge(crate::ally_invitations::routes())
        .merge(crate::organizations::routes())
        .merge(crate::record_copy::routes())
        .merge(release::routes())
        .merge(crate::solo_exit::routes())
        .merge(crate::solo_exit_view::routes())
        .merge(crate::readiness::routes())
        .merge(crate::request_page::routes())
        .merge(crate::user_moderators::routes())
        .merge(crate::trends::routes())
        .merge(crate::weekly_reviews::routes())
        .merge(moderator_password::routes())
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
    let body = metrics::render_metrics(&state, state.last_backup().await)?;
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

/// Register the first moderator of the server or of an organization (`POST /api/v1/mod/register`), with the token for it.
/// Everybody else needs an [invitation](crate::moderator_invitations), so that nobody knows the password of another.
async fn mod_register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterModeratorReq>,
) -> Result<(StatusCode, Json<RegisterModeratorResp>), ApiError> {
    let is_first = state.db.count_moderators()? == 0;
    // A token that is not valid gets the answer that a request without one gets.
    let setup_token = organization_setup_token(&state, &headers)?;
    if is_first {
        authenticate_bootstrap(&state, &headers)?;
    } else if setup_token.is_none() {
        authenticate_moderator(&state, &headers)?;
        return Err(ApiError::Forbidden(
            "a moderator cannot create an account for somebody else; whoever runs this server can invite them"
                .to_owned(),
        ));
    }

    check_new_password(&req.password, &req.email)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let pubkey = ModeratorPublicKey::from_base64url(&req.signing_pk_b64)
        .map_err(|e| ApiError::BadRequest(format!("invalid moderator Ed25519 public key: {e}")))?;
    let now = state.clock.now_unix_ts();
    let mod_id = format!("mod_{}", Uuid::new_v4().simple());

    let public_key = pubkey.to_base64url();
    let moderator = match setup_token {
        Some(token) => state.db.create_moderator_with_setup_token(
            token,
            &mod_id,
            &req.email,
            &req.display_name,
            &req.password,
            &public_key,
            pubkey.key_id(),
            now,
        ),
        None => state.db.create_first_moderator(
            &mod_id,
            &req.email,
            &req.display_name,
            &req.password,
            &public_key,
            pubkey.key_id(),
            now,
        ),
    }?;

    state.db.append_audit_log(
        "moderator",
        &mod_id,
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
    let is_signed_in = state.db.in_transaction(|tx| {
        // Asked here and not earlier, because the password check takes a moment in which the sign-in can be turned off.
        if tx.is_sign_in_off(&moderator.id)? {
            return Ok(false);
        }
        tx.insert_moderator_session(&token, &moderator.id, now, expires_at)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "MODERATOR_LOGIN",
            Some(&moderator.id),
            &serde_json::json!({ "expires_at": expires_at }),
            now,
        )?;
        Ok::<_, DbError>(true)
    })?;
    if !is_signed_in {
        // Only somebody with the right password gets here, so this tells nobody else that there is an account.
        record_refused_login(&state, Some(moderator), "MODERATOR_LOGIN_WHILE_OFF", now);
        return Err(ApiError::Forbidden(SIGN_IN_IS_OFF.to_owned()));
    }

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
pub(crate) fn record_refused_login(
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

/// Longest name of a protected person, in characters.
pub(crate) const MAX_NAME_CHARS: usize = 100;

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
    ensure_approved(&state, &moderator.id)?;
    let display_name = req.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::BadRequest(format!(
            "display_name must have 1 to {MAX_NAME_CHARS} characters"
        )));
    }
    let now = state.clock.now_unix_ts();
    let user_id = format!("usr_{}", Uuid::new_v4().simple());
    let user = state.db.create_user_with_primary(
        &user_id,
        display_name,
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

/// Refuse a role that does not exist.
pub(crate) fn ensure_role_name(role: &str) -> Result<(), ApiError> {
    if matches!(role, "primary" | "backup" | "quorum_cosigner" | "viewer") {
        return Ok(());
    }
    Err(ApiError::BadRequest(
        "role must be 'primary', 'backup', 'quorum_cosigner', or 'viewer'".to_owned(),
    ))
}

async fn mod_assign_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AssignModeratorReq>,
) -> Result<(StatusCode, Json<ModeratorAssignment>), ApiError> {
    let caller = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &caller.id, &req.user_id)?;
    ensure_role_name(&req.role)?;
    let now = state.clock.now_unix_ts();
    let could_act = moderator_may_act(&state, &req.moderator_id, &req.user_id)?;
    let changed =
        state
            .db
            .change_assignment(&caller.id, &req.moderator_id, &req.user_id, &req.role, now);
    if let Err(DbError::AssignmentRefused(refusal)) = &changed {
        // The rules are checked first, so the caller may have named anyone, also in another organization.
        let target = state
            .db
            .get_moderator_by_id(&req.moderator_id)?
            .filter(|target| target.organization_id == caller.organization_id);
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
    if could_act && !is_acting_role(&req.role) {
        ask_to_check_devices(&state, &req.moderator_id, &req.user_id, now).await?;
    }
    Ok((StatusCode::CREATED, Json(assignment)))
}

/// Point the moderators of a user to the devices that `moderator_id` enrolled, whose role no longer lets them
/// act. The devices stay as they are.
async fn ask_to_check_devices(
    state: &AppState,
    moderator_id: &str,
    user_id: &str,
    now: u64,
) -> Result<(), ApiError> {
    let device_ids = state.db.devices_enrolled_by(moderator_id, user_id)?;
    let device_id = match device_ids.as_slice() {
        [] => return Ok(()),
        [only] => only.clone(),
        _ => SEVERAL_DEVICES.to_owned(),
    };
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::EnrolledDevicesToCheck,
        device_id,
        user_id,
        now,
        &AlertDetails::EnrolledBy {
            moderator_id: moderator_id.to_owned(),
            device_ids,
        },
    );
    send_alerts(state, user_id, &[alert]).await;
    Ok(())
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

    hand_out(&state, &headers, now, |tx| {
        tx.insert_enrollment_token(
            &raw_token,
            &req.user_id,
            &moderator.id,
            &expected_tier,
            expires_at,
        )?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "ENROLLMENT_TOKEN_CREATED",
            Some(&req.user_id),
            &serde_json::json!({ "expected_tier": expected_tier, "expires_at": expires_at }),
            now,
        )
    })?;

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
pub(crate) fn requested_ttl(
    requested: Option<u64>,
    default: u64,
    max: u64,
) -> Result<u64, ApiError> {
    let ttl = requested.unwrap_or(default);
    if ttl > max {
        return Err(ApiError::BadRequest(format!(
            "ttl_secs must be at most {max}"
        )));
    }
    Ok(ttl)
}

/// Refuse a policy whose version is far above the last one that `key_id` signed for the user.
pub(crate) fn check_version_step(
    state: &AppState,
    policy: &vigil_core::PolicyBundle,
    key_id: &str,
) -> Result<(), ApiError> {
    let last = state.db.highest_policy_version(&policy.user_id, key_id)?;
    vigil_core::check_policy_version_step(policy.policy_version, last)
        .map_err(|e| ApiError::BadRequest(e.to_string()))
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

    let verified = verify_policy_with_unlisted_sites(&envelope, &mod_pk)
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
    if let Some(digest) = &verified.policy.categories.list_bundle_sha256 {
        vigil_core::validate_sha256_hex(digest)
            .map_err(|e| ApiError::BadRequest(format!("categories.list_bundle_sha256: {e}")))?;
    }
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
    check_version_step(&state, &verified.policy, &verified.moderator_key_id)?;
    ensure_devices_enforce(&state, &verified.policy, &verified.moderator_key_id)?;
    ensure_known_sites_uploaded(&state, &verified.policy)?;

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
    // The policy is in force from here on, also if the audit log cannot be written.
    announce_policy(&state, &record, &moderator.id);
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

/// Refuse rules that block every site that nobody listed if a device that would get them is not known to enforce that.
/// It would refuse them and keep the older ones.
fn ensure_devices_enforce(
    state: &AppState,
    policy: &vigil_core::PolicyBundle,
    key_id: &str,
) -> Result<(), ApiError> {
    if policy.unlisted_sites.is_none() {
        return Ok(());
    }
    let device_id = policy.device_id.as_deref();
    let unable =
        state
            .db
            .devices_not_enforcing_unlisted_sites(&policy.user_id, device_id, key_id)?;
    if unable.is_empty() {
        return Ok(());
    }
    let names = unable.iter().map(|d| format!("{} ({})", d.name, d.id));
    Err(ApiError::Conflict(format!(
        "the policy has unlisted_sites, and these devices are not known to enforce it: {}. Only the Linux daemon \
         does. Update it there, or sign a policy for one device that can",
        names.collect::<Vec<_>>().join(", ")
    )))
}

/// Refuse rules that name a list of known sites that nobody uploaded for this user, to block unlisted sites or to hide
/// pictures. A device would keep the older rules until it is there.
fn ensure_known_sites_uploaded(
    state: &AppState,
    policy: &vigil_core::PolicyBundle,
) -> Result<(), ApiError> {
    let Some(digest) = policy.known_sites_list() else {
        return Ok(());
    };
    let uploaded_at = state.db.list_uploaded_at(&policy.user_id, digest)?;
    if uploaded_at.is_some() {
        return Ok(());
    }
    Err(ApiError::Conflict(
        "the server does not have the list of known sites that the policy names, in unlisted_sites.list_sha256 or \
         safesearch.known_sites_sha256. Upload the list for this user first, then publish the policy"
            .to_owned(),
    ))
}

#[derive(Debug, Serialize)]
struct DashboardResp {
    moderator_id: String,
    /// The caller's own address. The console puts it into the forms about their password, for password managers.
    moderator_email: String,
    users: Vec<AssignedUserRecord>,
    devices: Vec<DeviceRecord>,
    pending_requests: Vec<AccessRequestRecord>,
    /// The rules that the ally should sign again.
    rules_to_renew: Vec<RulesToRenew>,
    /// Requests whose approval still runs, with what became of the grant.
    running_approvals: Vec<RunningApproval>,
    /// Pauses and travel windows that run, also those that nobody asked for.
    running_pauses: RunningPauses,
    recent_events: Vec<TamperEventRecord>,
    /// Events that `recent_events` leaves out.
    events_not_shown: u64,
    /// Those of them at `HIGH_TAMPER` or above.
    severe_events_not_shown: u64,
    /// How long data is kept, and which shorter time waits.
    kept_times: Vec<KeptTime>,
    /// What ended on schedule, for each user.
    entries_deleted: Vec<EntriesDeleted>,
    triage: Vec<TriageItem>,
    digests: Vec<AccountabilityDigest>,
    /// Who can release each device that is still enrolled.
    release_keys: Vec<ReleaseKeyStatus>,
    /// What each device last reported about its browsers.
    browser_coverage: Vec<BrowserCoverage>,
    /// What each device last reported about the denied categories.
    category_coverage: Vec<CategoryCoverage>,
    /// What each device last reported about enforcing app limits.
    limit_enforcement: Vec<LimitEnforcement>,
    /// What each device last reported about connections that no lookup explains.
    unnamed_connections: Vec<UnnamedConnectionsStatus>,
    /// Who enrolled each device.
    device_enrollers: Vec<DeviceEnroller>,
    /// What each device last reported about apps that the policy blocks.
    app_blocks: Vec<AppBlockStatus>,
    /// Whether each device can block sites that nobody listed, and uses the rules that say so.
    unlisted_sites: Vec<UnlistedSitesStatus>,
    /// Latest changes to how the caller and the moderators who share a user with them sign in.
    sign_in_changes: Vec<ModeratorSignInChange>,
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
    let mut running_pauses = RunningPauses::default();
    for user in &users {
        let running = state.db.running_pauses(&user.id, now)?;
        running_pauses.pauses.extend(running.pauses);
        running_pauses
            .unreadable_device_ids
            .extend(running.unreadable_device_ids);
        if let Some(digest) = state
            .db
            .compute_user_accountability_digest(&user.id, now, 7)?
        {
            triage.extend(digest.triage.clone());
            digests.push(digest);
        }
    }

    let running_approvals = state.db.list_running_approvals(&moderator.id, now)?;
    let running_approvals = running_approvals
        .into_iter()
        .map(|approved| RunningApproval::new(approved, now))
        .collect();
    let release_keys = release_keys_of_enrolled(&state, &devices)?;
    let browser_coverage = state.db.browser_coverage(&devices)?;
    let category_coverage = state.db.category_coverage(&devices)?;
    let limit_enforcement = state.db.limit_enforcement(&devices)?;
    let unnamed_connections = state.db.unnamed_connections(&devices)?;
    let device_enrollers = state.db.device_enrollers(&devices)?;
    let app_blocks = state.db.app_blocks(&devices)?;
    let unlisted_sites = state.db.unlisted_sites_status(&devices)?;
    let rules_to_renew = rules_to_renew(&state.db, &users, &devices, now)?;
    let sign_in_changes = state.db.list_sign_in_changes_for_moderator(&moderator.id)?;

    let kept_times = state.db.kept_times(now)?;
    let entries_deleted = entries_deleted_of(&state, &users)?;
    record_view(&state, &moderator.id, None, RecordKind::Overview)?;
    Ok(Json(DashboardResp {
        moderator_id: moderator.id,
        moderator_email: moderator.email,
        users,
        devices,
        pending_requests,
        rules_to_renew,
        running_approvals,
        running_pauses,
        recent_events: events.shown,
        events_not_shown: events.not_shown,
        severe_events_not_shown: events.severe_not_shown,
        kept_times,
        entries_deleted,
        triage,
        digests,
        release_keys,
        browser_coverage,
        category_coverage,
        limit_enforcement,
        unnamed_connections,
        device_enrollers,
        app_blocks,
        unlisted_sites,
        sign_in_changes,
    }))
}

#[derive(Debug, Deserialize)]
struct DigestQuery {
    days: Option<u64>,
}

async fn list_starter_profiles() -> Json<Vec<StarterProfileMetadata>> {
    Json(starter_profile_catalog())
}

/// What a policy can block, in plain words.
#[derive(Debug, Serialize)]
pub(crate) struct BlockChoiceResp {
    #[serde(flatten)]
    pub(crate) choice: BlockChoice,
    /// Whether there is a recommended list of sites for it.
    has_list: bool,
}

async fn list_block_choices() -> Result<Json<Vec<BlockChoiceResp>>, ApiError> {
    block_choices().map(Json)
}

/// What a policy can block, in the order to show it.
pub(crate) fn block_choices() -> Result<Vec<BlockChoiceResp>, ApiError> {
    let choices = BlockChoices::bundled().map_err(|e| ApiError::Internal(e.to_string()))?;
    let sources = ListSources::bundled().map_err(|e| ApiError::Internal(e.to_string()))?;
    let answer = choices.choices.into_iter().map(|choice| BlockChoiceResp {
        has_list: choice.has_list(&sources),
        choice,
    });
    Ok(answer.collect())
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
    /// Set by a device for an [`AllyRequest`]. The mood and the note are fixed then.
    #[serde(default)]
    asked: Option<AskedAt>,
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
) -> Result<impl IntoResponse, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let _user = state
        .db
        .get_user(&user_id)?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id} not found")))?;
    let check_ins = state.db.list_check_ins_for_user(&user_id, 50)?;
    let deleted = state.db.entries_deleted(&user_id)?.check_ins;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::CheckIns)?;
    Ok((
        [(DELETED_BEFORE, deleted_before([deleted]))],
        Json(check_ins),
    ))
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
        asked_at: None,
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
    let device = find_device(&state, &moderator, &device_id)?;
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
    let device = find_device(&state, &moderator, &device_id)?;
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
    let not_found = || ApiError::NotFound(format!("access request {request_id} not found"));
    let access_req = state
        .db
        .get_access_request(&request_id)?
        .ok_or_else(not_found)?;
    if !is_own_user(&state, &moderator, &access_req.user_id)? {
        return Err(not_found());
    }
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
    let device = find_device(&state, &moderator, &device_id)?;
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
    let device = find_device(&state, &moderator, &device_id)?;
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

    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "OFFLINE_CODE_GENERATED",
        Some(&device.id),
        &serde_json::json!({ "action": action.name(), "counter": challenge.counter }),
        state.clock.now_unix_ts(),
    )?;

    Ok(Json(OfflineCodeResp {
        device_id: device.id,
        action: action.name().to_owned(),
        action_code: action.code(),
        response_code,
    }))
}

/// Says up to when entries of a list ended on schedule.
pub(crate) const DELETED_BEFORE: &str = "x-deleted-before";

/// The value of [`DELETED_BEFORE`] for a list about these people: the latest date of any of them, `none` if nothing ended,
/// or `unknown` if the server does not know that of one of them.
pub(crate) fn deleted_before(dates: impl IntoIterator<Item = Option<Deleted>>) -> String {
    let mut latest = None;
    for deleted in dates {
        let Some(Deleted { before }) = deleted else {
            return "unknown".to_owned();
        };
        latest = latest.max(before);
    }
    latest.map_or_else(|| "none".to_owned(), |before| before.to_string())
}

fn entries_deleted_of(
    state: &AppState,
    users: &[AssignedUserRecord],
) -> Result<Vec<EntriesDeleted>, ApiError> {
    users
        .iter()
        .map(|user| Ok(state.db.entries_deleted(&user.id)?))
        .collect()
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
    let users = state.db.list_users_for_moderator(&moderator.id)?;
    let deleted = entries_deleted_of(&state, &users)?;
    record_view(&state, &moderator.id, None, RecordKind::Events)?;
    Ok((
        [
            ("x-events-not-shown", events.not_shown.to_string()),
            (
                "x-severe-events-not-shown",
                events.severe_not_shown.to_string(),
            ),
            (
                DELETED_BEFORE,
                deleted_before(deleted.iter().map(|user| user.events)),
            ),
        ],
        Json(events.shown),
    ))
}

async fn mod_list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let entries = state.db.list_audit_log_for_moderator(&moderator.id, 200)?;
    let users = state.db.list_users_for_moderator(&moderator.id)?;
    let deleted = entries_deleted_of(&state, &users)?;
    record_view(&state, &moderator.id, None, RecordKind::Audit)?;
    let before = deleted_before(deleted.iter().map(|user| user.log_entries));
    Ok(([(DELETED_BEFORE, before)], Json(entries)))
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
pub(crate) struct AlertChannelEntry {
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
    pub(crate) fn new(channel: AlertChannelRecord, dispatcher: &AlertDispatcher) -> Self {
        let notifier = dispatcher.notifier(&channel).ok();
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
    let entries = state
        .db
        .list_alert_channels(&moderator.id)?
        .into_iter()
        .map(|channel| AlertChannelEntry::new(channel, &state.dispatcher))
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
        alert_channel_update_action(&record)
    };
    audit_alert_channel(&state, action, &record)?;
    Ok(Json(AlertChannelEntry::new(record, &state.dispatcher)))
}

const fn alert_channel_update_action(channel: &AlertChannelRecord) -> &'static str {
    if channel.enabled {
        "ALERT_CHANNEL_UPDATED"
    } else {
        "ALERT_CHANNEL_DISABLED"
    }
}

/// Record what a moderator did to a channel, without its settings, which hold the destination and its
/// credentials.
pub(crate) fn audit_alert_channel(
    state: &AppState,
    action: &str,
    channel: &AlertChannelRecord,
) -> Result<(), ApiError> {
    state.db.append_audit_log(
        "moderator",
        &channel.moderator_id,
        action,
        Some(&channel.id),
        &serde_json::json!({
            "kind": channel.kind,
            "min_severity": channel.min_severity,
            "enabled": channel.enabled,
        }),
        state.clock.now_unix_ts(),
    )?;
    Ok(())
}

/// What to change of a channel. A field that is left out stays as it is.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeAlertChannelReq {
    min_severity: Option<TelemetrySeverity>,
    enabled: Option<bool>,
}

/// Change when a channel gets alerts, without its settings. Its destination is checked for every alert,
/// so it is not checked here.
async fn mod_change_alert_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ChangeAlertChannelReq>,
) -> Result<Json<AlertChannelEntry>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    state.db.change_alert_channel(
        &moderator.id,
        &id,
        req.min_severity.map(TelemetrySeverity::as_str),
        req.enabled,
    )?;
    let channel = own_alert_channel(&state, &moderator.id, &id)?;
    audit_alert_channel(&state, alert_channel_update_action(&channel), &channel)?;
    Ok(Json(AlertChannelEntry::new(channel, &state.dispatcher)))
}

/// The channel `id` of this moderator. Someone else's channel is not found.
fn own_alert_channel(
    state: &AppState,
    moderator_id: &str,
    id: &str,
) -> Result<AlertChannelRecord, ApiError> {
    let channels = state.db.list_alert_channels(moderator_id)?;
    channels
        .into_iter()
        .find(|channel| channel.id == id)
        .ok_or_else(|| ApiError::NotFound(format!("alert channel {id} not found")))
}

#[derive(Debug, Serialize)]
struct ChannelTestResp {
    /// Whether the service behind the channel accepted the test. It cannot say that a person saw it.
    delivered: bool,
}

async fn mod_test_alert_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ChannelTestResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let channel = own_alert_channel(&state, &moderator.id, &id)?;
    if !channel.enabled {
        return Err(ApiError::Conflict(format!("alert channel {id} is off")));
    }
    let now = state.clock.now_unix_ts();
    if !state
        .rate_limiter
        .allow("channel_test", &moderator.id, CHANNEL_TEST_LIMIT, now)
    {
        return Err(ApiError::TooManyRequests(format!(
            "limit is {} tests per hour",
            CHANNEL_TEST_LIMIT.max_requests
        )));
    }
    // Recorded first, because whoever asked may not wait for the answer.
    audit_alert_channel(&state, "ALERT_CHANNEL_TESTED", &channel)?;
    let delivered = state.dispatcher.test_channel(&state.db, channel, now).await;
    Ok(Json(ChannelTestResp { delivered }))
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
    /// Who can release each device that is still enrolled.
    release_keys: Vec<ReleaseKeyStatus>,
    /// When each key that the user depends on was last proven.
    key_checks: KeyHolders,
    /// What each device last reported about its browsers.
    browser_coverage: Vec<BrowserCoverage>,
    /// What each device last reported about the denied categories.
    category_coverage: Vec<CategoryCoverage>,
    /// What each device last reported about enforcing app limits.
    limit_enforcement: Vec<LimitEnforcement>,
    /// What each device last reported about connections that no lookup explains.
    unnamed_connections: Vec<UnnamedConnectionsStatus>,
    /// Who enrolled each device.
    device_enrollers: Vec<DeviceEnroller>,
    /// What each device last reported about apps that the policy blocks.
    app_blocks: Vec<AppBlockStatus>,
    /// Whether each device can block sites that nobody listed, and uses the rules that say so.
    unlisted_sites: Vec<UnlistedSitesStatus>,
    /// The apps that the user can ask for on each device that is still enrolled.
    apps_to_ask_for: Vec<DeviceApps>,
    active_policy_version: Option<u64>,
    active_policy_summary: Option<serde_json::Value>,
    recent_requests: Vec<OwnRequestItem>,
    /// How long data is kept, and which shorter time waits.
    kept_times: Vec<KeptTime>,
    /// What ended on schedule.
    entries_deleted: EntriesDeleted,
    clean_streak_days: Option<u64>,
    protection_score: Option<u8>,
    window: WindowSummary,
    silence: SilenceSummary,
    pauses: PauseSummary,
    /// Pauses and travel windows that run on the devices now.
    running_pauses: RunningPauses,
    gaps: GapPage,
    triage: Vec<TriageItem>,
    recent_check_ins: Vec<CheckInRecord>,
    /// Everybody who helps the user now.
    allies: Vec<AllyOfUser>,
    /// Whom a primary ally or the user invited to help the user, and who has not accepted yet.
    ally_invitations: Vec<AllyInvitationItem>,
    moderator_views: Vec<ModeratorViews>,
    /// Latest changes to how the user's moderators sign in.
    moderator_sign_in_changes: Vec<ModeratorSignInChange>,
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
    hand_out(&state, &headers, now, |tx| {
        tx.insert_user_login_code(&login_code, &user_id, &moderator.id, now, expires_at)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "USER_LOGIN_CODE_CREATED",
            Some(&user_id),
            &serde_json::json!({ "expires_at": expires_at }),
            now,
        )
    })?;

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
    let expires_at = now.saturating_add(USER_SESSION_TTL_SECS);
    let token = generate_random_token();
    // One transaction, so that a change of the moderator's role comes before the sign-in or ends its session.
    let user_id = state
        .db
        .in_transaction(|tx| {
            let redeemed =
                tx.redeem_user_login_code(req.login_code.trim(), &token, now, expires_at)?;
            if let Some(user_id) = &redeemed {
                tx.append_audit_log(
                    "user",
                    user_id,
                    "USER_LOGIN",
                    Some(user_id),
                    &serde_json::json!({ "expires_at": expires_at }),
                    now,
                )?;
            }
            Ok::<_, DbError>(redeemed)
        })?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired login code".to_owned()))?;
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

/// `route` with a body of at most [`DEVICE_REPORT_BODY_LIMIT`].
fn device_report(route: MethodRouter<Arc<AppState>>) -> MethodRouter<Arc<AppState>> {
    route.layer(DefaultBodyLimit::max(DEVICE_REPORT_BODY_LIMIT))
}

/// `route` with a body of at most [`DEVICE_FORM_BODY_LIMIT`].
pub(crate) fn device_form(route: MethodRouter<Arc<AppState>>) -> MethodRouter<Arc<AppState>> {
    route.layer(DefaultBodyLimit::max(DEVICE_FORM_BODY_LIMIT))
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

/// Require a session of this user. A device's signature is not enough, because it would not cover a query, and some
/// routes are for a person only.
pub(crate) fn authenticate_this_user(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<(), ApiError> {
    let (_, session_user_id) = authenticate_user(state, headers)?;
    if session_user_id == user_id {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ))
    }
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
    let recent_requests = state.db.list_own_requests(&user_id, 25)?;
    let now = state.clock.now_unix_ts();
    let recent_requests = recent_requests
        .into_iter()
        .map(|own| OwnRequestItem::new(own, now))
        .collect();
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
        release_keys: release_keys_of_enrolled(&state, &devices)?,
        key_checks: key_holders_of(&state, &user_id, &devices)?,
        browser_coverage: state.db.browser_coverage(&devices)?,
        category_coverage: state.db.category_coverage(&devices)?,
        limit_enforcement: state.db.limit_enforcement(&devices)?,
        unnamed_connections: state.db.unnamed_connections(&devices)?,
        device_enrollers: state.db.device_enrollers(&devices)?,
        app_blocks: state.db.app_blocks(&devices)?,
        unlisted_sites: state.db.unlisted_sites_status(&devices)?,
        apps_to_ask_for: devices
            .iter()
            .filter(|device| device.unenrolled_at.is_none())
            .map(|device| state.db.apps_to_ask_for(device))
            .collect::<Result<_, _>>()?,
        devices,
        active_policy_version,
        active_policy_summary,
        recent_requests,
        kept_times: state.db.kept_times(now)?,
        entries_deleted: state.db.entries_deleted(&user_id)?,
        clean_streak_days: digest.clean_streak_days,
        protection_score: digest.protection_score,
        window: digest.window,
        silence: digest.silence,
        pauses: digest.pauses,
        running_pauses: state.db.running_pauses(&user_id, now)?,
        gaps: digest.gaps,
        triage: digest.triage,
        recent_check_ins: digest.recent_check_ins,
        allies: state.db.list_allies_of(&user_id)?,
        ally_invitations: open_invitations(&state, &user_id, now)?,
        moderator_views: state.db.list_moderator_views(&user_id, now)?,
        moderator_sign_in_changes: state.db.list_sign_in_changes_for_user(&user_id)?,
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
    let now = state.clock.now_unix_ts();
    if let Some(asked) = req.asked {
        let request = AllyRequest {
            mood: req.mood,
            note: req.note,
            asked,
        };
        return take_ally_request(&state, &actor, user.id, request, now).await;
    }
    let (mood, note) = validate_check_in_input(&req.mood, &req.note)?;
    let record = CheckInRecord {
        id: format!("chk_{}", Uuid::new_v4().simple()),
        user_id: user.id.clone(),
        author_role: "user".to_owned(),
        author_id: user.id.clone(),
        mood: mood.clone(),
        note: note.clone(),
        created_at: now,
        asked_at: None,
    };
    state.db.insert_check_in(&record)?;
    state.db.append_audit_log(
        actor.actor_type,
        &actor.actor_id,
        "USER_CHECK_IN_CREATED",
        Some(&user_id),
        &serde_json::json!({ "check_in_id": record.id }),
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

/// Take the request of a device that the allies of its user get in touch, once for each ID.
async fn take_ally_request(
    state: &AppState,
    actor: &UserActor,
    user_id: String,
    request: AllyRequest,
    now: u64,
) -> Result<(StatusCode, Json<CheckInRecord>), ApiError> {
    if actor.actor_type != "device" || !request.is_valid() {
        return Err(ApiError::BadRequest(
            "a request to get in touch comes from a device, and has a fixed text and an ID"
                .to_owned(),
        ));
    }
    // With the device in it, no device can find out or take the ID of another one's.
    let own = crate::db::sha256_hex(format!("{}\n{}", actor.actor_id, request.asked.id).as_bytes());
    // A clock that is ahead does not put it into the future.
    let asked_at = request.asked.at.min(now);
    let mut record = CheckInRecord {
        id: format!("chk_{}", &own[..32]),
        user_id: user_id.clone(),
        author_role: "user".to_owned(),
        author_id: user_id.clone(),
        mood: request.mood,
        note: request.note,
        created_at: now,
        asked_at: Some(asked_at),
    };
    // Channels take this level unless somebody chose a higher one. Other check-ins are `INFO`.
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::AskedToGetInTouch,
        "portal",
        user_id.clone(),
        now,
        &AlertDetails::AskedToGetInTouch {
            check_in_id: record.id.clone(),
            asked_at,
            received_at: now,
        },
    );
    // A list that cannot be read is logged. The alert then goes to the channels that are found when it is sent.
    let (channels, _) = AlertDispatcher::user_channels(&state.db, &user_id, &alert);
    let channel_ids: Vec<String> = channels.into_iter().map(|channel| channel.id).collect();
    let known =
        state
            .db
            .insert_asked_check_in(&record, &actor.actor_id, asked_at, &alert, &channel_ids)?;
    if let Some(arrived_at) = known {
        // The answer to it was lost. The alert was sent then, or waits.
        record.created_at = arrived_at;
        return Ok((StatusCode::OK, Json(record)));
    }
    let _ = state
        .dispatcher
        .dispatch_for_user(&state.db, &user_id, &alert)
        .await;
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
    /// Not the higher tier if the device does not say.
    #[serde(default = "standard_tier")]
    protection_tier: ProtectionTier,
    /// Optional client-contributed 32-byte key exchange secret (base64url) for deriving `K_offline`.
    offline_ikm_b64: Option<String>,
    /// Whether the device enforces the section `unlisted_sites` of a policy. Only the Linux daemon says so.
    #[serde(default)]
    enforces_unlisted_sites: bool,
}

const fn standard_tier() -> ProtectionTier {
    ProtectionTier::Tier1Standard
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
    client: dns_gateway::Client,
    Json(req): Json<EnrollReq>,
) -> Result<(StatusCode, Json<EnrollResp>), ApiError> {
    let now = state.clock.now_unix_ts();
    if !state
        .enroll_limiter
        .allow(dns_gateway::query_source(&client), now)
    {
        state
            .refusals
            .record(&state.db, &Refusal::EnrollmentLimit, now)?;
        return Err(ApiError::TooManyRequests(
            "too many enrollment attempts from this address; try again in a minute".to_owned(),
        ));
    }
    let device_pk = DevicePublicKey::from_base64url(&req.device_pk_b64)
        .map_err(|e| ApiError::BadRequest(format!("invalid device_pk_b64: {e}")))?;
    refuse_binary_data("device_name", &req.device_name)?;
    refuse_binary_data("platform", &req.platform)?;

    // Whatever can be refused is refused before the token is used up, so that it still works afterwards.
    let token = state
        .db
        .usable_enrollment_token(&req.enrollment_token, now)?;
    let moderator = state
        .db
        .get_moderator_by_id(&token.moderator_id)?
        .ok_or_else(|| ApiError::Internal("issuing moderator missing".to_owned()))?;
    // Derive K_offline via HKDF-SHA256 using client-provided IKM (if supplied) or fresh CSPRNG material.
    let ikm = if let Some(ref b64) = req.offline_ikm_b64 {
        URL_SAFE_NO_PAD
            .decode(b64.trim())
            .map_err(|e| ApiError::BadRequest(format!("invalid offline_ikm_b64: {e}")))?
    } else {
        crate::random_bytes::<32>().to_vec()
    };
    let initial_policy = state
        .db
        .get_latest_policy_signed_by(&token.user_id, &moderator.signing_key_id)?;
    let initial_bundle = initial_policy
        .as_ref()
        .and_then(|p| serde_json::from_str::<vigil_core::PolicyBundle>(&p.payload_jcs).ok());
    if let Some(policy) = &initial_bundle {
        refuse_unusable_rules(&state, policy, &token.user_id, &req, now)?;
    }

    let token_rec = state
        .db
        .consume_enrollment_token(&req.enrollment_token, now)?;

    let device_id = format!("dev_{}", Uuid::new_v4().simple());
    let salt: [u8; 16] = crate::random_bytes();
    let offline_secret = derive_offline_secret(&ikm, &salt, &device_id)
        .map_err(|e| ApiError::Internal(format!("offline secret derivation failed: {e}")))?;

    let grace_sec = initial_bundle.map_or(14_400, |b| {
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
    if req.enforces_unlisted_sites {
        state.db.note_enforces_unlisted_sites(&device_id)?;
    }

    announce_enrollment(
        &state,
        &req,
        &token_rec.user_id,
        &device_id,
        &moderator,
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

/// Record a new device, and tell every moderator of its user.
fn announce_enrollment(
    state: &Arc<AppState>,
    req: &EnrollReq,
    user_id: &str,
    device_id: &str,
    moderator: &ModeratorRecord,
    now: u64,
) -> Result<(), ApiError> {
    let platform = known_platform(&req.platform);
    let details = serde_json::json!({
        "user_id": user_id,
        "platform": platform,
        "protection_tier": tier_to_str(req.protection_tier),
        "pinned_moderator_id": moderator.id,
        "pinned_moderator_key_id": moderator.signing_key_id,
    });
    // Channels take this level unless somebody chose a higher one.
    let alert = AlertMessage::new(
        TelemetrySeverity::Warn,
        NoticeKind::DeviceEnrolled,
        device_id,
        user_id,
        now,
        &AlertDetails::Enrolled {
            platform,
            moderator_id: moderator.id.clone(),
            is_first: state.db.is_first_device(user_id, device_id)?,
        },
    );
    // A list that cannot be read is logged. The alert then goes to the channels that are found when it is sent.
    let (channels, _) = AlertDispatcher::user_channels(&state.db, user_id, &alert);
    let channel_ids: Vec<String> = channels.into_iter().map(|channel| channel.id).collect();
    state.db.log_enrollment(&details, &alert, &channel_ids)?;
    // The token is used up and the answer has the secrets of the device, so it must not wait for a slow channel.
    let state = Arc::clone(state);
    tokio::spawn(async move {
        state
            .dispatcher
            .dispatch_for_user(&state.db, &alert.user_id, &alert)
            .await
    });
    Ok(())
}

/// Refuse an enrollment whose device would stop at `policy`, because the rules have ended or not begun.
///
/// Without any rules a device enrolls and waits for the first ones, so that is not refused. Neither is an Apple
/// device: one that only MDM manages never reads the rules, and works whatever their dates are. A device that says
/// it is one gains nothing, because it checks the dates itself.
///
/// Rules with `unlisted_sites` are refused for every device that does not say that it enforces them. It would refuse
/// the rules and filter almost nothing, and MDM alone cannot block every site that nobody listed.
fn refuse_unusable_rules(
    state: &AppState,
    policy: &vigil_core::PolicyBundle,
    user_id: &str,
    req: &EnrollReq,
    now: u64,
) -> Result<(), ApiError> {
    let dates_matter = !matches!(req.platform.as_str(), "ios" | "macos");
    let (reason, message) = if policy.unlisted_sites.is_some() && !req.enforces_unlisted_sites {
        (
            "unlisted_sites_not_enforced",
            "the rules for this person block every site that nobody listed, and this version of Vigil on the device \
             cannot do that. Update Vigil there and try again, or ask the moderator to publish other rules. The \
             enrollment token was not used up",
        )
    } else if !dates_matter || vigil_core::check_policy_validity(policy, now).is_ok() {
        return Ok(());
    } else if now < policy.not_before {
        (
            "rules_not_begun",
            "the rules for this person have not begun yet, so the setup could not finish. Try again once they \
             have begun, or ask the moderator to publish rules that are valid now. The enrollment token was not \
             used up",
        )
    } else {
        (
            "rules_ended",
            "the rules for this person have ended, so the setup could not finish. The moderator has to sign and \
             publish new rules. Then try again. The enrollment token was not used up",
        )
    };
    state.refusals.record(
        &state.db,
        &Refusal::EnrollmentRules {
            user_id: user_id.to_owned(),
            reason,
        },
        now,
    )?;
    Err(ApiError::Conflict(message.to_owned()))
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
        let tier_before = tx.protection_tier(&device.id)?;
        if !tx.record_heartbeat(&heartbeat)? {
            return Ok::<_, ApiError>(None);
        }
        let tier_fall = tier_falls::note_fall(tx, &heartbeat, &device.user_id, &tier_before)?;
        tx.record_policy_report(
            &device.id,
            &payload.active_policy_sha256,
            version_enforces_unlisted_sites(&device.platform, &payload.client_version),
        )?;
        audit_removed_media(tx, &device.id, "health_flags", removed_from_health, now)?;
        tx.record_heartbeat_gap(&heartbeat, gaps::policy_interval(policy.as_ref()))?;
        tx.record_analysis_gap(&heartbeat, analysis_state)?;
        if let Some(uses) = &payload.one_use_grants {
            tx.record_grant_uses(&device.id, uses, now)?;
        }
        let exit_differs = solo_exit::compare(tx, &device, payload.solo_exit.as_ref(), now)?;
        let alerts = ingest_device_events(tx, &device, payload.seq, &events, now)?;
        Ok(Some((alerts, tier_fall, exit_differs)))
    })?;
    let Some((alerts, tier_fall, exit_differs)) = accepted else {
        return Err(refuse_heartbeat(&state, &device.id, payload.seq, now).await?);
    };
    state.metrics.record_heartbeat();
    send_reported_alerts(&state, &device.user_id, &alerts).await;
    send_alerts(&state, &device.user_id, tier_fall.as_slice()).await;
    send_alerts(&state, &device.user_id, exit_differs.as_slice()).await;
    let usage_schema_version = usage::store_reported(&state, &device.id, usage, now);

    let next_heartbeat_sec = state
        .db
        .awaits_answer(&device.id, now)?
        .then_some(MIN_ASKED_HEARTBEAT_SECS);
    let active_grants = state.db.list_active_grants(&device.id, now)?;
    let pending_grant_ids = active_grants.into_iter().map(|g| g.id).collect();
    let server_time_sig = sign_server_time(
        &state.server_keypair,
        &device.id,
        now,
        latest_policy_version,
    );

    let mut answer = HeartbeatResponse {
        server_unix_ts: now,
        latest_policy_version,
        pending_grant_ids,
        server_time_sig_ed25519: server_time_sig,
        usage_schema_version,
        reads_browser_reports: true,
        reads_extension_reports: true,
        reads_browser_versions: true,
        reads_category_reports: true,
        reads_limit_reports: true,
        reads_grant_uses: true,
        reads_ally_requests: true,
        reads_denied_app_reports: true,
        reads_unnamed_connections: true,
        reads_solo_exits: true,
        next_heartbeat_sec,
        answer_sig_ed25519: None,
    };
    sign_heartbeat_answer(&state.server_keypair, &device.id, &body, &mut answer)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(answer))
}

/// Record that a released device made a signed request, and build the response. Only enrolling again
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
    /// Whether the device counts as released now. Left out unless it reported a release.
    #[serde(skip_serializing_if = "Option::is_none")]
    release_counted: Option<bool>,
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
        let alerts =
            ingest_device_events(tx, &device, device.last_heartbeat_seq, &req.events, now)?;
        let reports_release = req.events.iter().any(|event| {
            matches!(event, ReportedEvent::Known(e) if e.kind == TamperEventKind::CleanUnenroll)
        });
        let release_counted = reports_release
            .then(|| tx.is_device_released(&device.id))
            .transpose()?;
        Ok(Some((alerts, release_counted)))
    })?;
    let Some((alerts, release_counted)) = accepted else {
        return Err(refuse_released_device(&state, &device.id, now)?);
    };
    send_reported_alerts(&state, &device.user_id, &alerts).await;

    Ok(Json(SubmitEventsResp {
        ingested: req.events.len(),
        server_unix_ts: now,
        release_counted,
    }))
}

async fn device_create_access_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<AccessRequestRecord>), ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let Json(req) = Json::<CreateAccessRequestReq>::from_bytes(&body)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    access_requests::submit(&state, device, req).await
}

async fn device_list_access_requests(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Result<Json<DeviceRequestsResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "GET", uri.path(), &[])?;
    access_requests::list_for_device(&state, &device)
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
    // Recorded before the answer is sent. If that fails, the device gets an error and asks again.
    let grants = state.db.in_transaction(|tx| {
        let mut grants = tx.list_active_grants(&device.id, now)?;
        grants.retain(|g| !is_single_signature_release(&g.scope_json));
        for grant in &grants {
            if tx.record_grant_fetch(&grant.id, now)? {
                // Whoever signs a grant chooses its ID, so the ID is not the target of the entry.
                tx.append_audit_log(
                    "device",
                    &device.id,
                    "GRANT_FETCHED",
                    Some(&device.id),
                    &serde_json::json!({ "grant_id": grant.id }),
                    now,
                )?;
            }
        }
        Ok::<_, ApiError>(grants)
    })?;
    let grants = grants.iter().map(UnlockGrantRecord::to_envelope).collect();
    Ok(Json(ActiveGrantsResp {
        grants,
        server_unix_ts: now,
    }))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// The release behind an accepted report of one.
struct SupportingRelease {
    id: String,
    /// When the server handed it to the device. Set only if the report came too late to be judged by the release
    /// itself.
    handed_over_at: Option<u64>,
}

/// The release that supports the release that `event` reports: an approved one that the device would accept now,
/// or the one that it was last handed while that was valid.
fn supporting_release(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    event: &TelemetryEvent,
    now: u64,
) -> Result<Option<SupportingRelease>, ApiError> {
    let Some(reported) = event.metadata.get("release_id").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let handed_over_at = if tx
        .approved_release(device_id, Some(reported), now)?
        .is_some()
    {
        None
    } else {
        let Some(handed_over_at) = tx.release_handed_over_at(device_id, reported)? else {
            return Ok(None);
        };
        Some(handed_over_at)
    };
    Ok(Some(SupportingRelease {
        id: reported.to_owned(),
        handed_over_at,
    }))
}

/// Say in the metadata of a reported release whether the report came late. What the device says about that does
/// not count.
fn mark_late_release(metadata: &mut serde_json::Value, release: &SupportingRelease) {
    let Some(fields) = metadata.as_object_mut() else {
        return;
    };
    fields.remove("reported_late");
    fields.remove("handed_over_at");
    if let Some(handed_over_at) = release.handed_over_at {
        fields.insert("reported_late".to_owned(), true.into());
        fields.insert("handed_over_at".to_owned(), handed_over_at.into());
    }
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
        let alert = match &reported {
            ReportedEvent::Known(event) => ingest_device_event(tx, device, seq, event, now)?,
            ReportedEvent::Unknown(event) => ingest_unknown_event(tx, device, seq, event, now)?,
        };
        alerts.extend(alert);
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

/// Send alerts about events that a device reported and that are already stored.
async fn send_reported_alerts(state: &AppState, user_id: &str, alerts: &[AlertMessage]) {
    for alert in alerts {
        let _ = state
            .dispatcher
            .dispatch_reported(&state.db, user_id, alert)
            .await;
    }
}

/// Record one event that a device reported, and return the alert it calls for. A repeated alert is only
/// [counted](alert_groups).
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
    let mut left_alone = None;
    let mut rejection = None;
    if !event.kind.report_rule().device_may_report {
        rejection = Some(("server_only_event_kind", "EVENT_KIND_REJECTED"));
    } else if release_claim {
        release = supporting_release(tx, &device.id, reported, now)?;
        if let Some(release) = &release {
            mark_late_release(&mut event.metadata, release);
        } else if let Some(exit) = solo_exit::finished_exit(tx, &device.id, reported)? {
            event.severity = exit.severity;
            event.metadata = exit.metadata.clone();
            left_alone = Some(exit.metadata);
        } else {
            rejection = Some((
                "clean_unenroll_without_valid_release",
                "CLEAN_UNENROLL_REJECTED",
            ));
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
            DeviceEventOutcome::Repeated if release.is_some() || left_alone.is_some() => {}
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

    if let Some(refused) = refused_grant(reported) {
        tx.record_grant_refusal(&device.id, &refused, now)?;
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

    let release_details = release.as_ref().map(|release| {
        let mut details = serde_json::json!({ "release_id": release.id });
        mark_late_release(&mut details, release);
        details
    });
    if let Some(details) = release_details.or_else(|| left_alone.clone()) {
        record_release(tx, &device.id, &details, now)?;
    }

    // The allies were told that the person left alone when the notice of that came.
    let alerts =
        left_alone.is_none() && (event.severity >= TelemetrySeverity::Warn || release.is_some());
    let handed_over_at = release.and_then(|release| release.handed_over_at);
    Ok(alerts
        .then(|| alert_about_event(tx, device, &event, handed_over_at, now))
        .flatten())
}

/// The alert about an event as it was stored, unless it is only [counted](alert_groups). `handed_over_at` is set for
/// a release that was reported late.
fn alert_about_event(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    event: &TelemetryEvent,
    handed_over_at: Option<u64>,
    now: u64,
) -> Option<AlertMessage> {
    // A malformed finding, or one under a used ID, was stored as something else and is not read as one.
    let finding = match ContentReport::from_event(event) {
        Ok(ContentReport::Finding(finding)) => Some(finding),
        Ok(ContentReport::Dropped(_)) | Err(_) => None,
    };
    let details = match (handed_over_at, &finding) {
        (Some(handed_over_at), _) => AlertDetails::LateRelease {
            handed_over_at,
            received_at: now,
        },
        (None, Some(finding)) => AlertDetails::finding(finding.found_at, now),
        (None, None) => AlertDetails::None,
    };
    let alert = AlertMessage::new(
        event.severity,
        event.kind,
        device.id.clone(),
        device.user_id.clone(),
        now,
        &details,
    );
    (!alert_groups::is_counted(tx, &alert, finding.as_ref(), now)).then_some(alert)
}

/// Mark a device as released by the event that is stored in the same transaction.
fn record_release(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    tx.set_device_deadman_state(device_id, "unenrolled", Some(now))?;
    tx.append_audit_log(
        "device",
        device_id,
        "CLEAN_UNENROLL",
        Some(device_id),
        details,
        now,
    )
}

/// The grant that a device says it did not apply, if `event` is such a report and says which one.
fn refused_grant(event: &TelemetryEvent) -> Option<RefusedGrant<'_>> {
    let text = |field: &str| event.metadata.get(field).and_then(|value| value.as_str());
    if event.kind != TamperEventKind::PolicyRollbackAttempt
        || text("reason") != Some("grant_not_applied")
    {
        return None;
    }
    // An older daemon names a grant only if its ally signed it, and sends no digest.
    text("grant_payload_sha256")
        .map(RefusedGrant::PayloadSha256)
        .or_else(|| text("grant_id").map(RefusedGrant::Id))
}

/// Whether a stored grant is a release from an earlier version, which had one signature.
fn is_single_signature_release(scope_json: &str) -> bool {
    serde_json::from_str::<GrantScope>(scope_json).is_ok_and(|scope| scope == GrantScope::Unenroll)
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

    if verified.grant.scope == GrantScope::Unenroll {
        return Err(ApiError::BadRequest(
            "a grant releases no device; several key holders have to sign a release".to_owned(),
        ));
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

/// The token for the first moderator of an [organization](crate::organizations), if the request has a valid one.
fn organization_setup_token<'a>(
    state: &AppState,
    headers: &'a HeaderMap,
) -> Result<Option<&'a str>, ApiError> {
    let sent = headers.get(BOOTSTRAP_TOKEN_HEADER);
    let Some(token) = sent.and_then(|value| value.to_str().ok()) else {
        return Ok(None);
    };
    let now = state.clock.now_unix_ts();
    let is_valid = state.db.is_organization_setup_token(token, now)?;
    Ok(is_valid.then_some(token))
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

/// Store something that a moderator hands out and that works later without their session. The session is asked for again
/// in the same transaction, because a change of the sign-in ends only what is stored by then.
pub(crate) fn hand_out(
    state: &AppState,
    headers: &HeaderMap,
    now: u64,
    store: impl FnOnce(&WriteTransaction<'_>) -> Result<(), DbError>,
) -> Result<(), ApiError> {
    let token = extract_header_token(headers).unwrap_or_default();
    state.db.in_transaction(|tx| {
        if !tx.is_moderator_session_open(&token, now)? {
            return Err(ApiError::Unauthorized(
                "invalid or expired moderator session".to_owned(),
            ));
        }
        Ok(store(tx)?)
    })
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

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .map(|bearer| bearer.trim().to_owned())
}

/// The moderator session token in the `Authorization` or `X-Moderator-Token` header.
pub(crate) fn extract_header_token(headers: &HeaderMap) -> Option<String> {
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

/// The device, if it belongs to the moderator's organization. One of another organization gets the answer for a
/// device that does not exist. The caller still has to check the assignment to the device's user.
pub(crate) fn find_device(
    state: &AppState,
    moderator: &ModeratorRecord,
    device_id: &str,
) -> Result<DeviceRecord, ApiError> {
    state
        .db
        .device_in_organization(&moderator.organization_id, device_id)?
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))
}

/// Whether the user belongs to the moderator's organization. A route that finds a user through another ID
/// answers as if that ID did not exist if this is false.
pub(crate) fn is_own_user(
    state: &AppState,
    moderator: &ModeratorRecord,
    user_id: &str,
) -> Result<bool, ApiError> {
    Ok(state
        .db
        .is_user_in_organization(&moderator.organization_id, user_id)?)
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

/// The answer to an ally whom the person invited themselves, and whom no primary ally has approved.
pub(crate) const NOT_APPROVED: &str =
    "you can only watch until a primary ally of the person who invited you approves you";

/// Refuse an account that a person invited themselves and that no primary ally has approved. For what a moderator may do without
/// a role for anybody, which [`ensure_moderator_signing_role`] does not see. The person could have made the account themselves.
pub(crate) fn ensure_approved(state: &AppState, moderator_id: &str) -> Result<(), ApiError> {
    if state.db.is_unapproved_account(moderator_id)? {
        return Err(ApiError::Forbidden(NOT_APPROVED.to_owned()));
    }
    Ok(())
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
pub(crate) fn ensure_may_still_act(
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
    let device = state
        .db
        .get_device(device_id)?
        .ok_or_else(|| ApiError::Unauthorized("unknown device".to_owned()))?;
    let device_pk = DevicePublicKey::from_base64url(&device.device_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    verify_device_request(&device_pk, method, path, ts, body, sig)
        .map_err(|_| ApiError::Unauthorized("invalid X-Device-Signature".to_owned()))?;

    if now.abs_diff(ts) > MAX_DEVICE_HEADER_SKEW_SECS {
        // Too old or too new to act on, but the device did sign it.
        if device.unenrolled_at.is_none() {
            closed_setups::note_contact(state, &device.id, now)?;
        }
        return Err(ApiError::Unauthorized(
            "X-Device-Timestamp skew exceeds limit".to_owned(),
        ));
    }
    if device.unenrolled_at.is_some() {
        return Err(refuse_released_device(state, &device.id, now)?);
    }
    closed_setups::note_contact(state, &device.id, now)?;
    if !state
        .rate_limiter
        .allow("device", &device.id, DEVICE_REQUEST_LIMIT, now)
    {
        let refusal = Refusal::DeviceRequestLimit {
            device_id: device.id.clone(),
        };
        state.refusals.record(&state.db, &refusal, now)?;
        return Err(ApiError::TooManyRequests(format!(
            "limit is {} requests per {}s for one device",
            DEVICE_REQUEST_LIMIT.max_requests, DEVICE_REQUEST_LIMIT.window_secs
        )));
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    /// The session was good when the request came in, and ended before the code was stored.
    #[test]
    fn a_session_that_just_ended_hands_out_nothing() {
        const T0: u64 = 1_797_753_600;
        let db = Database::open_in_memory([7; 32]).expect("db");
        // No password has this hash, so nobody can sign in with one.
        let no_hash = Uuid::new_v4().to_string();
        db.create_moderator("mod_ally", "ally", "ally", &no_hash, "pk", "key", T0)
            .expect("moderator");
        db.create_moderator_session("session", "mod_ally", T0, T0 + 900)
            .expect("session");
        let state = AppState::with_components(
            db,
            vigil_core::ServerKeypair::generate(),
            Arc::new(crate::clock::ManualServerClock::new(T0)),
            AlertDispatcher::new(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer session"),
        );
        let mut handed_out = 0;
        let mut try_it = |headers: &HeaderMap, now| {
            hand_out(&state, headers, now, |_| {
                handed_out += 1;
                Ok(())
            })
        };
        assert!(try_it(&headers, T0).is_ok());
        let refused = [try_it(&HeaderMap::new(), T0), try_it(&headers, T0 + 901), {
            state
                .db
                .in_transaction(|tx| tx.end_moderator_sessions("mod_ally", None))
                .expect("ended");
            try_it(&headers, T0)
        }];
        for answer in refused {
            assert!(matches!(answer, Err(ApiError::Unauthorized(_))));
        }
        assert_eq!(handed_out, 1);
    }
}
