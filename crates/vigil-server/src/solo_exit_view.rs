//! What an ally sees of people who leave alone: every exit of each device, who has seen it, and where the device and the
//! server do not agree.
//!
//! Nothing here can stop or shorten an exit. All words are the server's own, and never text that a device sent.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use vigil_core::{CONFIRM_WITHIN_SECS, ExitStep};

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator, ensure_moderator_assigned, record_view};
use crate::db::{
    DbError, DeviceRecord, ExitRecord, RecordKind, RefusedNotice, ReportRecord, SeenBy,
    WriteTransaction,
};
use crate::solo_exit::{AFTER_THE_WAIT, WITHOUT_SERVER, ends_at_the_earliest, last_day_due};

/// How many exits and refused notices of a device are shown in full.
const SHOWN: u32 = 20;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route(
        "/api/v1/mod/users/{user_id}/solo-exits",
        get(mod_solo_exits),
    )
}

/// How far an exit is, by the server's own record and clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExitState {
    /// The wait runs.
    Waiting,
    /// The last day began. Protection can end from `ends_at` on.
    LastDay,
    /// The last day should have begun, and the device has not said so.
    LastDayNotReported,
    /// The time to confirm is over, and the device has not said what happened.
    EndNotReported,
    Cancelled,
    /// The person did not confirm in time.
    Lapsed,
    LeftAfterTheWait,
    LeftWithoutServer,
    /// The device said that it was finished, and the server did not accept that.
    Refused,
    /// The key holders released the device while the exit ran.
    Released,
    /// The record does not say.
    Unknown,
}

#[derive(Debug, Serialize)]
struct StepView {
    step: ExitStep,
    received_at: u64,
    /// Allies with a channel that was switched on when the notice arrived.
    allies_told: u32,
}

#[derive(Debug, Serialize)]
struct ExitView {
    exit_id: String,
    state: ExitState,
    wait_secs: u64,
    /// When protection can end at the earliest, by what is known now.
    ends_at: u64,
    /// When the device first said that it was finished, if the server did not accept that.
    refused_at: Option<u64>,
    /// Oldest first.
    steps: Vec<StepView>,
    seen_by: Vec<SeenBy>,
}

/// Whether the last heartbeat and the notices of the server say the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Agreement {
    Agrees,
    Differs,
    /// No heartbeat has said anything about the latest notice.
    Unknown,
}

#[derive(Debug, Serialize)]
struct ComparisonView {
    result: Agreement,
    /// One of the fixed words in the table of differences in `server.md`.
    difference: Option<String>,
    /// Since when the device has lacked an answer of the server that it needs.
    without_server_since: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DeviceExits {
    device_id: String,
    /// Newest first.
    exits: Vec<ExitView>,
    exits_not_shown: u64,
    comparison: ComparisonView,
    /// Newest first.
    refused_notices: Vec<RefusedNotice>,
    refused_notices_not_shown: u64,
}

#[derive(Debug, Serialize)]
struct AllyView {
    moderator_id: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
struct SoloExitsResp {
    /// Everyone who is assigned to the person now.
    allies: Vec<AllyView>,
    /// Only devices with something to show.
    devices: Vec<DeviceExits>,
}

fn state_of(
    exit: &ExitRecord,
    refused_at: Option<u64>,
    device: &DeviceRecord,
    now: u64,
) -> ExitState {
    match exit.way.as_deref() {
        Some(AFTER_THE_WAIT) => return ExitState::LeftAfterTheWait,
        Some(WITHOUT_SERVER) => return ExitState::LeftWithoutServer,
        Some(_) => return ExitState::Unknown,
        None => {}
    }
    if refused_at.is_some() {
        return ExitState::Refused;
    }
    let is_over = |due: u64| now >= due.saturating_add(device.heartbeat_grace_sec);
    match exit.last_step() {
        Some(ExitStep::Cancelled) => ExitState::Cancelled,
        Some(ExitStep::Lapsed) => ExitState::Lapsed,
        Some(ExitStep::Declared | ExitStep::LastDay) if device.unenrolled_at.is_some() => {
            ExitState::Released
        }
        Some(ExitStep::Declared) if is_over(last_day_due(exit)) => ExitState::LastDayNotReported,
        Some(ExitStep::Declared) => ExitState::Waiting,
        Some(ExitStep::LastDay)
            if is_over(ends_at_the_earliest(exit).saturating_add(CONFIRM_WITHIN_SECS)) =>
        {
            ExitState::EndNotReported
        }
        Some(ExitStep::LastDay) => ExitState::LastDay,
        Some(ExitStep::Finished) | None => ExitState::Unknown,
    }
}

fn comparison(report: Option<ReportRecord>, latest: Option<&ExitView>) -> ComparisonView {
    let report = report.unwrap_or_default();
    let says_the_same = latest.is_some_and(|exit| {
        report.exit_id.as_ref() == Some(&exit.exit_id)
            && report.last_step.is_some()
            && report.last_step == exit.steps.last().map(|step| step.step)
    });
    ComparisonView {
        result: if report.difference.is_some() {
            Agreement::Differs
        } else if says_the_same {
            Agreement::Agrees
        } else {
            Agreement::Unknown
        },
        difference: report.difference,
        without_server_since: report.without_server_since,
    }
}

/// The exits of a device, or `None` if there is nothing to show.
fn exits_of(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    now: u64,
) -> Result<Option<DeviceExits>, DbError> {
    let (records, total) = tx.solo_exits_of(&device.id, SHOWN)?;
    let refused = tx.refused_exit_notices(&device.id, SHOWN)?;
    let exits = records
        .into_iter()
        .map(|exit| {
            let refused_at = exit
                .refused_at
                .or_else(|| refused.finished.get(&exit.exit_id).copied());
            Ok(ExitView {
                state: state_of(&exit, refused_at, device, now),
                wait_secs: exit.wait_secs,
                ends_at: ends_at_the_earliest(&exit),
                refused_at,
                seen_by: tx.exit_seen_by(&exit.exit_id)?,
                steps: exit
                    .notices
                    .iter()
                    .map(|notice| StepView {
                        step: notice.step,
                        received_at: notice.received_at,
                        allies_told: notice.allies_told,
                    })
                    .collect(),
                exit_id: exit.exit_id,
            })
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    let comparison = comparison(tx.exit_report(&device.id)?, exits.first());
    if exits.is_empty() && refused.total == 0 && comparison.result != Agreement::Differs {
        return Ok(None);
    }
    Ok(Some(DeviceExits {
        device_id: device.id.clone(),
        exits_not_shown: total.saturating_sub(exits.len() as u64),
        exits,
        comparison,
        refused_notices_not_shown: refused.total.saturating_sub(refused.latest.len() as u64),
        refused_notices: refused.latest,
    }))
}

/// Every role may read it, because every role gets the notices.
async fn mod_solo_exits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<SoloExitsResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let devices = state.db.list_devices_for_user(&user_id)?;
    let devices = state.db.in_transaction(|tx| {
        let shown = devices.iter().map(|device| exits_of(tx, device, now));
        shown
            .filter_map(Result::transpose)
            .collect::<Result<_, DbError>>()
    })?;
    // Whoever may not say that they have seen an exit is not somebody who has yet to say it.
    let unapproved = state.db.unapproved_allies_of(&user_id)?;
    let mut allies = state.db.assigned_keys(&user_id)?;
    allies.retain(|ally| !unapproved.contains(&ally.assignment.moderator_id));
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Devices)?;
    Ok(Json(SoloExitsResp {
        allies: allies
            .into_iter()
            .map(|ally| AllyView {
                moderator_id: ally.assignment.moderator_id,
                display_name: ally.display_name,
            })
            .collect(),
        devices,
    }))
}
