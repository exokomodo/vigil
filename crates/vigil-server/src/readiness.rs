//! Whether each device is protected: it reports, it uses the rules that were signed for it, and its DNS filter answers.
//!
//! Everything here is what the device itself last reported. The server cannot look at the device.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use vigil_core::{PolicyBundle, check_policy_validity};

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, record_view};
use crate::db::{DeviceRecord, PolicyRecord, RecordKind};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/readiness", get(mod_readiness))
}

/// What is known about the rules that a device uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PolicyReadiness {
    /// The device verified the latest rules for it and uses them, and they are in force.
    Active,
    /// The device uses the latest rules, and they have ended or not begun.
    NotInForce,
    /// There are newer rules than those that the device uses.
    Outdated,
    /// Nobody published rules that this device would take.
    None,
    /// The device is not heard from, or what it reports does not fit the rules that the server has.
    Unknown,
}

#[derive(Debug, Serialize)]
struct DeviceReadiness {
    device_id: String,
    /// Whether a heartbeat with a valid signature of the device ever arrived.
    heartbeat_received: bool,
    policy: PolicyReadiness,
    /// Whether the DNS filter answered when the device last checked. `None` if that is not known.
    dns_answering: Option<bool>,
    deadman_state: String,
    /// Whether all of the above is as it should be.
    ready: bool,
}

fn policy_readiness(
    device: &DeviceRecord,
    latest: Option<&PolicyRecord>,
    now: u64,
) -> PolicyReadiness {
    let Some(latest) = latest else {
        return PolicyReadiness::None;
    };
    if device.active_policy_version < latest.version {
        return PolicyReadiness::Outdated;
    }
    let policy = serde_json::from_str::<PolicyBundle>(&latest.payload_jcs);
    match policy {
        Ok(policy) if device.active_policy_version == latest.version => {
            if check_policy_validity(&policy, now).is_ok() {
                PolicyReadiness::Active
            } else {
                PolicyReadiness::NotInForce
            }
        }
        _ => PolicyReadiness::Unknown,
    }
}

fn readiness_of(
    state: &AppState,
    device: DeviceRecord,
    now: u64,
) -> Result<DeviceReadiness, ApiError> {
    let heartbeat_received = device.last_heartbeat_at.is_some();
    // The last report of a device that went silent says nothing about now.
    let (policy, dns_answering) = if heartbeat_received && device.deadman_state != "missing" {
        let latest = state
            .db
            .get_latest_policy(&device.user_id, Some(&device.id))?;
        let health = state.db.last_health_flags(&device.id)?;
        (
            policy_readiness(&device, latest.as_ref(), now),
            health.and_then(|flags| flags.dns_proxy_active),
        )
    } else {
        (PolicyReadiness::Unknown, None)
    };
    Ok(DeviceReadiness {
        ready: policy == PolicyReadiness::Active
            && dns_answering == Some(true)
            && device.deadman_state == "healthy"
            // The device may go on reporting for a moment after its protection ended.
            && device.left_alone.as_ref().is_none_or(|left| left.way.is_none()),
        device_id: device.id,
        heartbeat_received,
        policy,
        dns_answering,
        deadman_state: device.deadman_state,
    })
}

/// The devices of the caller's people that were neither released nor closed.
async fn mod_readiness(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<DeviceReadiness>>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let now = state.clock.now_unix_ts();
    let answer = state
        .db
        .list_devices(Some(&moderator.id))?
        .into_iter()
        .filter(|device| device.unenrolled_at.is_none() && !device.is_setup_closed())
        .map(|device| readiness_of(&state, device, now))
        .collect::<Result<_, _>>()?;
    record_view(&state, &moderator.id, None, RecordKind::Devices)?;
    Ok(Json(answer))
}
