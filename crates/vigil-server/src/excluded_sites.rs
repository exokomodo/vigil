//! Whether a user's rules ask for reports of what content analysis finds, and the sites that they leave out of it, for the
//! user and for their moderators, and a check of sites that a moderator wants to add.
//!
//! Both are in the signed policy, so nothing here changes them. No client reads the text or the pictures of pages yet. The
//! browser extension reports blocked searches and pages that label themselves as adult, but nothing from these sites. It
//! also uses the list for searches that are typed and not sent.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::{MAX_EXCLUDED_SITES, SiteRequestError, excluded_site};

use crate::AppState;
use crate::api::{
    ApiError, USER_SUMMARY_LIMIT, authenticate_moderator, authenticate_this_user,
    enforce_user_rate_limit, ensure_moderator_assigned, record_view,
};
use crate::db::{PolicyRecord, RecordKind};
use crate::policy_compare::read;

/// Largest body (256 KiB), enough for the longest names.
const BODY_LIMIT: usize = 256 * 1024;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/user/{user_id}/excluded-sites",
            get(user_excluded_sites),
        )
        .route(
            "/api/v1/mod/users/{user_id}/excluded-sites",
            get(mod_excluded_sites),
        )
        .route("/api/v1/mod/excluded-sites/check", post(mod_check_sites))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// The latest policy of some devices, whether it asks for findings, and the sites that it leaves out.
#[derive(Debug, Serialize)]
struct ExcludedSites {
    /// The devices. Empty if the user has none yet.
    device_ids: Vec<String>,
    /// Those of them that did not report using this policy, so that their list may be another one.
    not_in_use_device_ids: Vec<String>,
    /// Version of the policy. `None` if there is none.
    version: Option<u64>,
    /// Whether the policy asks devices to report findings. `None` if it cannot be read. Without a policy, it does not.
    reports_findings: Option<bool>,
    /// `None` if the policy cannot be read. Without a policy, it is empty.
    sites: Option<Vec<String>>,
}

async fn user_excluded_sites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<ExcludedSites>>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "excluded_sites", &user_id, USER_SUMMARY_LIMIT)?;
    let answer = excluded_sites(&state, &user_id)?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_EXCLUDED_SITES_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        state.clock.now_unix_ts(),
    )?;
    Ok(Json(answer))
}

async fn mod_excluded_sites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<ExcludedSites>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let answer = excluded_sites(&state, &user_id)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Policy)?;
    Ok(Json(answer))
}

/// One entry for each latest policy among the user's devices.
fn excluded_sites(state: &AppState, user_id: &str) -> Result<Vec<ExcludedSites>, ApiError> {
    let mut devices = state.db.list_devices_for_user(user_id)?;
    devices.retain(|device| device.unenrolled_at.is_none() && !device.is_setup_closed());
    if devices.is_empty() {
        let policy = state.db.get_latest_policy(user_id, None)?;
        return Ok(vec![sites_of(policy.as_ref())]);
    }
    let mut found: Vec<(Option<String>, ExcludedSites)> = Vec::new();
    for device in devices {
        let policy = state.db.get_latest_policy(user_id, Some(&device.id))?;
        let id = policy.as_ref().map(|policy| policy.id.clone());
        let at = found.iter().position(|(other, _)| *other == id);
        let at = at.unwrap_or_else(|| {
            found.push((id, sites_of(policy.as_ref())));
            found.len() - 1
        });
        let entry = &mut found[at].1;
        // A device that has never used a policy reports version 0.
        if device.active_policy_version != entry.version.unwrap_or(0) {
            entry.not_in_use_device_ids.push(device.id.clone());
        }
        entry.device_ids.push(device.id);
    }
    Ok(found.into_iter().map(|(_, entry)| entry).collect())
}

fn sites_of(policy: Option<&PolicyRecord>) -> ExcludedSites {
    let analysis = policy.map_or_else(
        || Some((false, Vec::new())),
        |record| {
            let written = serde_json::from_str(&record.payload_jcs).ok()?;
            let (policy, _) = read(&written).ok()?;
            Some((policy.local_ai.enabled, policy.local_ai.excluded_sites))
        },
    );
    let (reports_findings, sites) = analysis.unzip();
    ExcludedSites {
        device_ids: Vec::new(),
        not_in_use_device_ids: Vec::new(),
        version: policy.map(|record| record.version),
        reports_findings,
        sites,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckSitesReq {
    sites: Vec<String>,
}

/// What a policy has to say for a site, or why it cannot.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum CheckedSite {
    /// The entry for `local_ai.excluded_sites`.
    Site(String),
    /// Why the site is refused.
    Problem(SiteProblem),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum SiteProblem {
    NotAWebsite,
    SharedDomain,
}

/// Judge sites as `vigilctl` and [`crate::api`] do when a policy with them is signed and published. It is about no user,
/// so any moderator may ask, and nothing is stored.
async fn mod_check_sites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<CheckSitesReq>, JsonRejection>,
) -> Result<Json<Vec<CheckedSite>>, ApiError> {
    authenticate_moderator(&state, &headers)?;
    // The error does not repeat the body, because it is what a person typed.
    let Ok(Json(CheckSitesReq { sites })) = body else {
        return Err(ApiError::BadRequest(
            "the body does not have the expected fields".to_owned(),
        ));
    };
    if sites.len() > MAX_EXCLUDED_SITES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_EXCLUDED_SITES} sites are allowed"
        )));
    }
    let checked = sites.iter().map(|site| match excluded_site(site) {
        Ok(site) => CheckedSite::Site(site),
        Err(SiteRequestError::NotAWebsite) => CheckedSite::Problem(SiteProblem::NotAWebsite),
        Err(SiteRequestError::SharedDomain) => CheckedSite::Problem(SiteProblem::SharedDomain),
    });
    Ok(Json(checked.collect()))
}
