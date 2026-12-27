//! One access request, for the page that an alert links to.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use vigil_core::{GrantScope, UnlockGrant, records_use};

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, record_view};
use crate::db::{
    AccessRequestRecord, ApprovedRequest, OwnRequest, RecordKind, ReportedUse, StoredApproval,
    is_acting_role,
};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/requests/{id}", get(mod_get_request))
}

/// What is known about the use of an approval for one use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum UseState {
    /// The device said so, either while the approval still ran or after it ended.
    NotBegun,
    Begun,
}

impl UseState {
    /// `None` if nobody can tell, because the device has not reported on the approval since it ended.
    fn of(reported: ReportedUse, expires_at: u64, now: u64) -> Option<Self> {
        if reported.ends_day.is_some() {
            Some(Self::Begun)
        } else {
            (now <= expires_at || reported.reported_at > expires_at).then_some(Self::NotBegun)
        }
    }
}

/// What an approval allowed, which can be less than the request asked for, and whether the device has it.
#[derive(Debug, Serialize)]
struct GrantedAccess {
    /// `None` if this server cannot read the stored scope.
    scope: Option<GrantScope>,
    not_before: u64,
    expires_at: u64,
    /// Whether it ends after [one use](records_use), which can be before `expires_at`. `None` if this server cannot
    /// read the signed grant.
    one_use: Option<bool>,
    /// `None` is unknown, or an approval that is not for one use.
    use_state: Option<UseState>,
    /// Start of the UTC day on which the use ends. Moderators get no time, only this.
    use_ends_day: Option<u64>,
    /// When the device first fetched the grant. `None` means that this server has not seen it happen.
    fetched_at: Option<u64>,
    /// When the device reported that it does not apply the grant. An older one can refuse a grant without
    /// saying which one it was, and this stays `None`.
    refused_at: Option<u64>,
}

impl GrantedAccess {
    fn new(stored: &StoredApproval, now: u64) -> Self {
        let reported = stored.reported_use;
        Self {
            use_state: reported.and_then(|r| UseState::of(r, stored.expires_at, now)),
            use_ends_day: reported.and_then(|r| r.ends_day),
            scope: serde_json::from_str(&stored.scope_json).ok(),
            not_before: stored.not_before,
            expires_at: stored.expires_at,
            one_use: serde_json::from_str::<UnlockGrant>(&stored.payload_jcs)
                .ok()
                .map(|grant| records_use(&grant)),
            fetched_at: stored.fetched_at,
            refused_at: stored.refused_at,
        }
    }
}

/// An approved request whose grant has not ended, for the dashboard.
#[derive(Debug, Serialize)]
pub(crate) struct RunningApproval {
    request: AccessRequestRecord,
    granted: GrantedAccess,
}

impl RunningApproval {
    pub(crate) fn new(approved: ApprovedRequest, now: u64) -> Self {
        Self {
            request: approved.request,
            granted: GrantedAccess::new(&approved.granted, now),
        }
    }
}

/// A request in the summary of the user who asked.
#[derive(Debug, Serialize)]
pub(crate) struct OwnRequestItem {
    #[serde(flatten)]
    request: AccessRequestRecord,
    granted: Option<GrantedAccess>,
    /// When the use of an approval for one use ends, until a day after that. Only the user gets the time.
    use_ends_at: Option<u64>,
}

impl OwnRequestItem {
    pub(crate) fn new(own: OwnRequest, now: u64) -> Self {
        Self {
            request: own.request,
            granted: own.granted.as_ref().map(|g| GrantedAccess::new(g, now)),
            use_ends_at: own.granted.and_then(|g| g.reported_use?.ends_at),
        }
    }
}

#[derive(Debug, Serialize)]
struct RequestPageResp {
    request: AccessRequestRecord,
    user_name: String,
    device_name: String,
    /// When the device last sent a heartbeat.
    device_last_seen: Option<u64>,
    /// The moderator who is signed in.
    moderator_id: String,
    /// Whether their role lets them answer. The route that takes the answer checks it again.
    may_answer: bool,
    granted: Option<GrantedAccess>,
}

async fn mod_get_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Result<Json<RequestPageResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    // One answer for a request that does not exist and for one of somebody else's user, so that nobody
    // can find out which IDs exist.
    let found = state
        .db
        .find_assigned_request(&request_id, &moderator.id)?
        .ok_or_else(|| ApiError::NotFound("you have no access request with this ID".to_owned()))?;
    record_view(
        &state,
        &moderator.id,
        Some(&found.request.user_id),
        RecordKind::Requests,
    )?;
    let now = state.clock.now_unix_ts();
    Ok(Json(RequestPageResp {
        request: found.request,
        user_name: found.user_name,
        device_name: found.device_name,
        device_last_seen: found.device_last_seen,
        moderator_id: moderator.id,
        may_answer: is_acting_role(&found.role),
        granted: found.granted.map(|g| GrantedAccess::new(&g, now)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_use(payload_jcs: String) -> Option<bool> {
        let stored = StoredApproval {
            scope_json: String::new(),
            payload_jcs,
            not_before: 1,
            expires_at: 2,
            fetched_at: None,
            refused_at: None,
            reported_use: None,
        };
        GrantedAccess::new(&stored, 1).one_use
    }

    #[test]
    fn not_used_is_said_only_while_that_can_still_be_true_or_after_the_end() {
        let report = |reported_at, ends_day| ReportedUse {
            reported_at,
            ends_at: None,
            ends_day,
        };
        for (reported, now, expected) in [
            (report(90, None), 100, Some(UseState::NotBegun)),
            (report(90, None), 101, None),
            (report(100, None), 200, None),
            (report(101, None), 200, Some(UseState::NotBegun)),
            (report(90, Some(0)), 200, Some(UseState::Begun)),
        ] {
            assert_eq!(UseState::of(reported, 100, now), expected, "{reported:?}");
        }
    }

    #[test]
    fn an_approval_is_for_one_use_where_a_device_ends_it_and_unknown_if_unreadable() {
        let site = || GrantScope::AllowDomain("example.com".to_owned());
        let app = GrantScope::AllowApp("com.example.chat".to_owned());
        for (scope, single_use, expected) in [
            (site(), true, true),
            (app, true, true),
            (site(), false, false),
            (GrantScope::PauseFiltering, true, false),
        ] {
            let grant = UnlockGrant {
                grant_id: "grt_1".to_owned(),
                device_id: "dev_1".to_owned(),
                issued_by_moderator_id: "mod_1".to_owned(),
                scope,
                reason: String::new(),
                not_before: 1,
                expires_at: 2,
                single_use,
            };
            let payload = serde_json::to_string(&grant).expect("payload");
            assert_eq!(one_use(payload), Some(expected), "{grant:?}");
        }
        for unreadable in ["", "{}", r#"{"single_use":true}"#] {
            assert_eq!(one_use(unreadable.to_owned()), None, "{unreadable}");
        }
    }
}
