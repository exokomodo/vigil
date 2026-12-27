//! Requests for an exception, sent by a device or by its user in the console.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    ListedRequest, SiteRequestError, TelemetrySeverity, check_reason, exact_site, is_shared_domain,
    whole_site,
};

use crate::AppState;
use crate::api::{ApiError, authenticate_user, enforce_user_rate_limit, refuse_binary_data};
use crate::db::{AccessRequestRecord, DeviceRecord};
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};
use crate::rate_limit::RateLimit;

/// Requests that one user may send, counted together over the console and all their devices. Each one
/// alerts the moderators.
pub const ACCESS_REQUEST_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// Requests that a device gets when it asks how its own stand.
const DEVICE_LIST_LIMIT: u32 = 20;

/// Longest scope, in characters. A domain name has at most 253.
pub const MAX_SCOPE_CHARS: usize = 300;

/// Longest time that a request may ask for (30 days), which is the longest that any grant may last.
pub const MAX_TTL_SECS: u64 = 30 * 86_400;

/// Largest body of a request sent from the console (64 KiB).
pub const USER_BODY_LIMIT: usize = 64 * 1024;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route(
        "/api/v1/user/{user_id}/access-requests",
        post(user_create_access_request).layer(DefaultBodyLimit::max(USER_BODY_LIMIT)),
    )
}

/// What a request asks for.
#[derive(Debug, Deserialize)]
pub(crate) struct CreateAccessRequestReq {
    requested_scope: String,
    requested_ttl_s: u64,
    user_reason: String,
}

impl CreateAccessRequestReq {
    fn check(self) -> Result<Self, ApiError> {
        // Before the look for a signing key, because a part of an image can have the form of one.
        refuse_binary_data("user_reason", &self.user_reason)?;
        let user_reason =
            check_reason(&self.user_reason).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        if self.requested_scope.chars().count() > MAX_SCOPE_CHARS {
            return Err(ApiError::BadRequest(format!(
                "requested_scope must have at most {MAX_SCOPE_CHARS} characters"
            )));
        }
        if !(1..=MAX_TTL_SECS).contains(&self.requested_ttl_s) {
            return Err(ApiError::BadRequest(format!(
                "requested_ttl_s must be between 1 and {MAX_TTL_SECS}"
            )));
        }
        if asks_for_shared_domain(&self.requested_scope) {
            return Err(SiteRequestError::SharedDomain.into());
        }
        refuse_binary_data("requested_scope", &self.requested_scope)?;
        Ok(Self {
            user_reason,
            ..self
        })
    }
}

/// Whether a scope asks for everything under a name where anybody can have a site.
fn asks_for_shared_domain(scope: &str) -> bool {
    let scope = scope.trim();
    scope
        .strip_prefix("allow_domain:")
        .or_else(|| scope.strip_prefix("domain:"))
        .and_then(|domain| domain.trim().strip_prefix("*."))
        .is_some_and(is_shared_domain)
}

impl From<SiteRequestError> for ApiError {
    fn from(err: SiteRequestError) -> Self {
        match err {
            SiteRequestError::NotAWebsite => Self::BadRequest(err.to_string()),
            SiteRequestError::SharedDomain => Self::Unprocessable(err.to_string()),
        }
    }
}

/// Check and store a request for `device`, and tell the moderators of its user. The caller has
/// authenticated the device, or its user.
pub(crate) async fn submit(
    state: &AppState,
    device: DeviceRecord,
    asked: CreateAccessRequestReq,
) -> Result<(StatusCode, Json<AccessRequestRecord>), ApiError> {
    if device.unenrolled_at.is_some() {
        return Err(ApiError::Conflict("the device was released".to_owned()));
    }
    let asked = asked.check()?;
    enforce_user_rate_limit(
        state,
        "access_request",
        &device.user_id,
        ACCESS_REQUEST_LIMIT,
    )?;
    let now = state.clock.now_unix_ts();

    let record = AccessRequestRecord {
        id: format!("req_{}", Uuid::new_v4().simple()),
        device_id: device.id.clone(),
        user_id: device.user_id.clone(),
        requested_scope: asked.requested_scope,
        requested_ttl_s: asked.requested_ttl_s,
        user_reason: asked.user_reason,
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

    let _ = state
        .dispatcher
        .dispatch_for_user(
            &state.db,
            &record.user_id,
            &AlertMessage::new(
                TelemetrySeverity::Info,
                NoticeKind::AccessRequestSubmitted,
                device.id,
                device.user_id,
                now,
                &AlertDetails::AccessRequest {
                    request_id: record.id.clone(),
                    link: state
                        .public_address
                        .as_ref()
                        .map(|address| address.request_page(&record.id)),
                },
            ),
        )
        .await;

    Ok((StatusCode::CREATED, Json(record)))
}

/// The latest requests for one device, newest first.
#[derive(Debug, Serialize)]
pub(crate) struct DeviceRequestsResp {
    requests: Vec<ListedRequest>,
}

/// How the requests for a device stand, also those that its user sent from the console. The device gets neither the
/// reasons nor who answered.
///
/// The caller has authenticated the device.
pub(crate) fn list_for_device(
    state: &AppState,
    device: &DeviceRecord,
) -> Result<Json<DeviceRequestsResp>, ApiError> {
    let requests = state
        .db
        .list_device_requests(&device.id, DEVICE_LIST_LIMIT)?
        .into_iter()
        .map(|own| ListedRequest {
            id: own.request.id,
            requested_scope: own.request.requested_scope,
            requested_ttl_s: own.request.requested_ttl_s,
            status: own.request.status,
            grant_id: own.request.grant_id,
            approved_until: own.granted.map(|grant| grant.expires_at),
            created_at: own.request.created_at,
        })
        .collect();
    Ok(Json(DeviceRequestsResp { requests }))
}

#[derive(Debug, Deserialize)]
struct UserAccessRequestReq {
    device_id: String,
    /// The website, or left out to ask for an app.
    #[serde(default)]
    domain: Option<String>,
    /// The app, which a policy of the device has to block or limit.
    #[serde(default)]
    app: Option<String>,
    /// Ask for the site with everything under it, and not only for the name in `domain`.
    #[serde(default)]
    include_subdomains: bool,
    requested_ttl_s: u64,
    user_reason: String,
}

async fn user_create_access_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<UserAccessRequestReq>, JsonRejection>,
) -> Result<(StatusCode, Json<AccessRequestRecord>), ApiError> {
    let (_, session_user_id) = authenticate_user(&state, &headers)?;
    if session_user_id != user_id {
        return Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ));
    }
    // Answering with the rejection itself would write what the user typed to the trace log.
    let Json(req) = body.map_err(|rejection| match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::PayloadTooLarge(rejection.body_text()),
        _ => ApiError::BadRequest(rejection.body_text()),
    })?;
    let device = state
        .db
        .get_device(&req.device_id)?
        .filter(|device| device.user_id == session_user_id)
        .ok_or_else(|| ApiError::NotFound("you have no device with this ID".to_owned()))?;
    let requested_scope = match (&req.domain, &req.app) {
        (Some(domain), None) if req.include_subdomains => {
            format!("domain:{}", whole_site(domain)?)
        }
        (Some(domain), None) => format!("domain:{}", exact_site(domain)?),
        (None, Some(app)) if !req.include_subdomains => {
            ensure_app_is_restricted(&state, &device, app)?;
            format!("app:{app}")
        }
        _ => {
            return Err(ApiError::BadRequest(
                "ask for either a domain or an app".to_owned(),
            ));
        }
    };
    let asked = CreateAccessRequestReq {
        requested_scope,
        requested_ttl_s: req.requested_ttl_s,
        user_reason: req.user_reason,
    };
    submit(&state, device, asked).await
}

/// Refuse to ask for an app that no rule of the device is about, because an approval would change nothing.
fn ensure_app_is_restricted(
    state: &AppState,
    device: &DeviceRecord,
    app: &str,
) -> Result<(), ApiError> {
    // `submit` has the answer for a device that was released.
    if device.unenrolled_at.is_some() {
        return Ok(());
    }
    let restricted = state.db.apps_to_ask_for(device)?.apps.unwrap_or_default();
    if restricted.iter().any(|known| known.app == app) {
        return Ok(());
    }
    Err(ApiError::Unprocessable(
        "no rule of this device blocks or limits this app".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use vigil_core::{GrantScope, max_grant_lifetime_secs};

    use super::*;

    #[test]
    fn a_request_may_ask_for_as_long_as_a_grant_for_a_domain_or_an_app_may_last() {
        let domain = GrantScope::AllowDomain("example.com".to_owned());
        assert_eq!(MAX_TTL_SECS, max_grant_lifetime_secs(&domain));
        let app = GrantScope::AllowApp("org.example.game".to_owned());
        assert_eq!(MAX_TTL_SECS, max_grant_lifetime_secs(&app));
    }
}
