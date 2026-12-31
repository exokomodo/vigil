//! Leaving alone: takes the notices of a device, tells the allies, signs receipts and checks a finished exit.
//!
//! The device decides when protection ends. The server decides what its record calls a proper exit, and it does that from
//! the notices that it stored and its own clock, never from what a device says about them.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vigil_core::{
    CONFIRM_WITHIN_SECS, CryptoError, DECLARE_AGAIN_SECS, DevicePublicKey, ExitNotice, ExitReceipt,
    ExitReport, ExitStep, LAST_DAY_SECS, PolicyBundle, SignedExitMessage, SoloExitError,
    SoloExitPolicy, TamperEventKind, TelemetryEvent, TelemetrySeverity, WITHOUT_SERVER_SECS,
    sign_exit_receipt, verify_exit_notice,
};

use crate::AppState;
use crate::api::{
    ApiError, NOT_APPROVED, authenticate_device_request, authenticate_moderator, device_form,
    ensure_moderator_assigned, find_device, new_event_id, refuse_released_device, send_alerts,
};
use crate::db::{
    DbError, DeviceRecord, ExitRecord, PolicyForWait, ReportRecord, ReportedPolicy, StoredNotice,
    TamperEventRecord, ToldOnce, WriteTransaction,
};
use crate::notify::AlertMessage;
use crate::solo_exit_alerts::{Declarations, ExitAlert, PolicyDifference};

const DAY_SECS: u64 = 86_400;

/// When the allies are told once more, if none of them said that they have seen it. A difference that stands is repeated
/// after the same time.
const REPEAT_AFTER_SECS: u64 = 3 * DAY_SECS;

/// The time over which declarations are counted for the allies.
const COUNTED_SECS: u64 = 30 * DAY_SECS;

/// What a `CLEAN_UNENROLL` has as its `mechanism` after a person left alone.
const MECHANISM: &str = "solo_exit";

pub(crate) const AFTER_THE_WAIT: &str = "after_the_wait";
pub(crate) const WITHOUT_SERVER: &str = "without_server";

/// The routes of this module.
pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/solo-exit", device_form(post(device_notice)))
        .route("/api/v1/device/solo-exit", device_form(post(device_notice)))
        .route("/api/v1/mod/devices/{id}/solo-exit/seen", post(mod_seen))
}

/// What the policies of a device allow for an exit that it declares or finishes now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PolicySoloExits {
    /// The shortest wait in any policy that the device can have that allows leaving alone.
    /// `None` if every policy that the device can have disables leaving alone.
    least_secs: Option<u64>,
    /// Whether any policy that the device can have opts into `without_server`.
    allows_without_server: bool,
    /// What the newest policy says, or `None` if that cannot be read.
    newest: Option<SoloExitPolicy>,
}

fn solo_in(policy: &PolicyForWait) -> Option<SoloExitPolicy> {
    let policy = serde_json::from_str::<PolicyBundle>(&policy.payload_jcs).ok()?;
    Some(SoloExitPolicy::from_policy(&policy))
}

/// The device follows the solo-exit settings of the policy that it has, and the server does not know for certain which
/// one that is.
///
/// It is the one in the last heartbeat, or a newer one that the device has fetched since. If the server does not have
/// the reported one or cannot read it, only the newest counts.
fn policy_solo_exits(
    reported: Option<&ReportedPolicy>,
    newest_first: &[PolicyForWait],
) -> PolicySoloExits {
    let usual = SoloExitPolicy::default();
    let newest = newest_first.first().map_or(Some(usual), solo_in);
    let candidates: Vec<SoloExitPolicy> = match reported {
        Some(reported) if reported.version == 0 => {
            // The device said that it has no policy, or may have fetched any published one since.
            std::iter::once(usual)
                .chain(newest_first.iter().filter_map(solo_in))
                .collect()
        }
        Some(reported) => {
            let is_reported = |policy: &&PolicyForWait| {
                policy.version == reported.version
                    && reported
                        .sha256
                        .as_ref()
                        .is_none_or(|sha256| *sha256 == policy.sha256)
            };
            let in_use: Vec<SoloExitPolicy> = newest_first
                .iter()
                .filter(is_reported)
                .filter_map(solo_in)
                .collect();
            if in_use.is_empty() {
                vec![newest.unwrap_or(usual)]
            } else {
                in_use
                    .into_iter()
                    .chain(
                        newest_first
                            .iter()
                            .filter(|policy| policy.version > reported.version)
                            .filter_map(solo_in),
                    )
                    .collect()
            }
        }
        // If even the newest cannot be read, nobody can say what the device counts. The allies are told that.
        None => vec![newest.unwrap_or(usual)],
    };
    let least_secs = candidates
        .iter()
        .filter(|policy| policy.enabled)
        .map(|policy| policy.wait_secs())
        .min();
    let allows_without_server = candidates
        .iter()
        .any(|policy| policy.allows_without_server());
    PolicySoloExits {
        least_secs,
        allows_without_server,
        newest,
    }
}

fn policy_solo_exits_of(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
) -> Result<PolicySoloExits, DbError> {
    Ok(policy_solo_exits(
        tx.reported_policy(&device.id)?.as_ref(),
        &tx.policies_for_wait(&device.user_id, &device.id)?,
    ))
}

/// How the newest policy differs from a declaration with `wait_secs`, if the allies have to know.
fn policy_difference(settings: PolicySoloExits, wait_secs: u64) -> Option<PolicyDifference> {
    match settings.newest {
        None => Some(PolicyDifference::Unreadable),
        Some(newest) if !newest.enabled => Some(PolicyDifference::Disabled),
        Some(newest) if newest.wait_secs() > wait_secs => Some(PolicyDifference::AsksForMore {
            days: newest.wait_secs() / DAY_SECS,
        }),
        Some(_) => None,
    }
}

/// Why a notice is not taken. The words are fixed and go to the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The server has no notice of this exit.
    UnknownExit,
    /// The server has a later notice than this one, or than the one that it continues from.
    OlderNotice,
    /// The exit was cancelled, has lapsed or is finished.
    Ended,
    /// Another exit of the device runs, or was finished.
    AnotherExit,
    /// The last declaration was less than 24 hours ago.
    DeclaredRecently,
    /// Leaving alone is disabled by every policy that the device can have.
    DisabledByPolicy,
    /// The wait is shorter than in every policy that the device can have.
    WaitTooShort,
    /// The wait is not the one that was declared.
    WaitChanged,
    /// The notice does not name the one before it.
    BrokenChain,
    /// The step comes too early by the server's clock.
    TooEarly,
    /// Leaving without the server is disabled by policy.
    WithoutServerDisabled,
    /// The time to confirm was over, and the device was heard from after that.
    TooLate,
    /// The device said before that the exit was finished, when it could not be.
    RefusedBefore,
}

impl Refusal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownExit => "unknown_exit",
            Self::OlderNotice => "older_notice",
            Self::Ended => "exit_ended",
            Self::AnotherExit => "another_exit",
            Self::DeclaredRecently => "declared_recently",
            Self::DisabledByPolicy => "disabled_by_policy",
            Self::WaitTooShort => "wait_too_short",
            Self::WaitChanged => "wait_changed",
            Self::BrokenChain => "broken_chain",
            Self::TooEarly => "too_early",
            Self::WithoutServerDisabled => "without_server_disabled",
            Self::TooLate => "too_late",
            Self::RefusedBefore => "refused_before",
        }
    }
}

/// What the server knows about the exits of a device.
struct Known {
    /// The exit that the notice is for, if this device declared it.
    this: Option<ExitRecord>,
    latest: Option<ExitRecord>,
    /// When the last heartbeat came.
    last_contact: u64,
    /// Since when the device has lacked what it needs from the server.
    without_server_since: u64,
    /// The shortest wait that a declaration may have, or `None` if leaving alone is disabled.
    least_wait_secs: Option<u64>,
    /// Whether any policy that the device can have opts into leaving without the server.
    allows_without_server: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// The notice is new, and may be stored. A finished exit has the way in which the person left.
    Take(Option<&'static str>),
    /// It is the last notice that the server has. The device did not get the receipt.
    Repeat(StoredNotice),
}

/// Whether `notice`, with the digest `sha256`, may follow what is known. Its signature is good.
fn decide(notice: &ExitNotice, sha256: &str, known: &Known, now: u64) -> Result<Decision, Refusal> {
    let is_latest = known.latest.as_ref().map(|exit| &exit.exit_id) == Some(&notice.exit_id);
    let stored = known.this.as_ref();
    if let Some(same) = stored.and_then(|exit| exit.notices.iter().find(|old| old.sha256 == sha256))
    {
        // Somebody who puts an older copy of the device's state back must not get the receipts of that time again.
        let is_last = stored.and_then(ExitRecord::last) == Some(same);
        return if is_latest && is_last {
            Ok(Decision::Repeat(same.clone()))
        } else {
            Err(Refusal::OlderNotice)
        };
    }
    if notice.step == ExitStep::Declared {
        if stored.is_some() {
            return Err(Refusal::BrokenChain);
        }
        if let Some(latest) = &known.latest {
            if latest.is_running() || latest.last_step() == Some(ExitStep::Finished) {
                return Err(Refusal::AnotherExit);
            }
            if now < latest.declared_at.saturating_add(DECLARE_AGAIN_SECS) {
                return Err(Refusal::DeclaredRecently);
            }
        }
        let least_wait_secs = known.least_wait_secs.ok_or(Refusal::DisabledByPolicy)?;
        if notice.wait_secs < least_wait_secs {
            return Err(Refusal::WaitTooShort);
        }
        return Ok(Decision::Take(None));
    }

    let exit = stored.ok_or(Refusal::UnknownExit)?;
    let last = exit.last().ok_or(Refusal::UnknownExit)?;
    let previous = notice.previous_sha256.as_deref();
    if previous != Some(&last.sha256) {
        let is_older = exit.notices.iter().any(|old| previous == Some(&old.sha256));
        return Err(if is_older {
            Refusal::OlderNotice
        } else {
            Refusal::BrokenChain
        });
    }
    if !is_latest {
        return Err(Refusal::OlderNotice);
    }
    if !last.step.is_running() {
        return Err(Refusal::Ended);
    }
    if notice.wait_secs != exit.wait_secs {
        return Err(Refusal::WaitChanged);
    }
    match notice.step {
        ExitStep::LastDay if last.step != ExitStep::Declared => Err(Refusal::BrokenChain),
        ExitStep::LastDay if now < last_day_due(exit) => Err(Refusal::TooEarly),
        ExitStep::Finished => way_out(exit, known, now).map(|way| Decision::Take(Some(way))),
        _ => Ok(Decision::Take(None)),
    }
}

/// When the device should announce the last day.
pub(crate) fn last_day_due(exit: &ExitRecord) -> u64 {
    ends_at_the_earliest(exit).saturating_sub(LAST_DAY_SECS)
}

/// When protection can end. The last day is always a whole one.
pub(crate) fn ends_at_the_earliest(exit: &ExitRecord) -> u64 {
    let wait_over = exit.declared_at.saturating_add(exit.wait_secs);
    exit.notices
        .iter()
        .find(|notice| notice.step == ExitStep::LastDay)
        .map_or(wait_over, |last_day| {
            wait_over.max(last_day.received_at.saturating_add(LAST_DAY_SECS))
        })
}

/// How the person can have left by now, by what the server itself saw.
///
/// If the policy opts into leaving without the server and the device was without the server for long enough, that is
/// what the record says, also when the wait has passed. The record must not look better than it is.
fn way_out(exit: &ExitRecord, known: &Known, now: u64) -> Result<&'static str, Refusal> {
    if exit.refused_at.is_some() {
        return Err(Refusal::RefusedBefore);
    }
    let long_without_server = now.saturating_sub(known.without_server_since) >= WITHOUT_SERVER_SECS;
    if long_without_server && known.allows_without_server {
        return Ok(WITHOUT_SERVER);
    }
    let ends = ends_at_the_earliest(exit);
    if exit.last_step() != Some(ExitStep::LastDay) || now < ends {
        return Err(if long_without_server {
            Refusal::WithoutServerDisabled
        } else {
            Refusal::TooEarly
        });
    }
    // The device lapses at the first answer after this time. A report of a silent device may come later than that.
    if known.last_contact >= ends.saturating_add(CONFIRM_WITHIN_SECS + LAST_CONFIRMATION_SLACK_SECS)
    {
        return Err(Refusal::TooLate);
    }
    Ok(AFTER_THE_WAIT)
}

/// How far the clock of a device that ran for weeks may be behind that of the server when it counts the time to confirm.
const LAST_CONFIRMATION_SLACK_SECS: u64 = 3_600;

#[derive(Debug, Serialize)]
struct NoticeResp {
    /// The server's receipt for the notice.
    receipt: SignedExitMessage,
    server_unix_ts: u64,
}

enum Outcome {
    Released,
    Stored(StoredNotice, Option<AlertMessage>),
    Refused(Refusal, Option<AlertMessage>),
}

/// Take a notice. The receipt is signed only after the notice, and what each channel of the allies still lacks, are
/// stored.
async fn device_notice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Json<NoticeResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let Json(message) = Json::<SignedExitMessage>::from_bytes(&body)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let key = DevicePublicKey::from_base64url(&device.device_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let notice = verify_exit_notice(&message, &device.id, &key).map_err(refusal_of_message)?;
    let sha256 = notice.sha256().map_err(internal)?;
    let now = state.clock.now_unix_ts();

    let outcome = state
        .db
        .in_transaction(|tx| take_notice(tx, &device, &notice, &sha256, &message, now))?;
    let (stored, alert) = match outcome {
        Outcome::Released => return Err(refuse_released_device(&state, &device.id, now)?),
        Outcome::Refused(refusal, alert) => {
            send_alerts(&state, &device.user_id, alert.as_slice()).await;
            return Err(ApiError::Conflict(format!(
                "the exit notice was refused: {}",
                refusal.as_str()
            )));
        }
        Outcome::Stored(stored, alert) => (stored, alert),
    };
    let receipt = ExitReceipt {
        exit_id: notice.exit_id,
        device_id: device.id,
        step: stored.step,
        notice_sha256: stored.sha256,
        received_at: stored.received_at,
        allies_told: stored.allies_told,
    };
    let receipt = sign_exit_receipt(&receipt, &state.server_keypair).map_err(internal);
    send_alerts(&state, &device.user_id, alert.as_slice()).await;
    Ok(Json(NoticeResp {
        receipt: receipt?,
        server_unix_ts: now,
    }))
}

#[allow(clippy::needless_pass_by_value)]
fn internal(err: SoloExitError) -> ApiError {
    ApiError::Internal(err.to_string())
}

#[allow(clippy::needless_pass_by_value)]
fn refusal_of_message(err: SoloExitError) -> ApiError {
    match &err {
        SoloExitError::Crypto(
            CryptoError::Jcs(_)
            | CryptoError::InvalidPayloadJson(_)
            | CryptoError::NonCanonicalPayload,
        ) => ApiError::BadRequest("the exit notice cannot be read".to_owned()),
        SoloExitError::Crypto(_) => {
            ApiError::Unauthorized("the exit notice is not signed by this device".to_owned())
        }
        SoloExitError::AnotherDevice => ApiError::Forbidden(err.to_string()),
        _ => ApiError::BadRequest(err.to_string()),
    }
}

fn take_notice(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    notice: &ExitNotice,
    sha256: &str,
    message: &SignedExitMessage,
    now: u64,
) -> Result<Outcome, ApiError> {
    if tx.is_device_released(&device.id)? {
        return Ok(Outcome::Released);
    }
    let last_contact = tx.last_contact(&device.id)?;
    let report = tx.exit_report(&device.id)?.unwrap_or_default();
    let named = tx.solo_exit(&notice.exit_id)?;
    let of_another_device = named
        .as_ref()
        .is_some_and(|exit| exit.device_id != device.id);
    let is_reported = report.exit_id.as_ref() == Some(&notice.exit_id);
    let settings = policy_solo_exits_of(tx, device)?;
    let least_wait_secs = match (
        report.least_wait_secs.filter(|_| is_reported),
        settings.least_secs,
    ) {
        (Some(then), Some(now_least)) => Some(then.min(now_least)),
        (Some(then), None) => Some(then),
        (None, now_least) => now_least,
    };
    let known = Known {
        this: named.filter(|_| !of_another_device),
        latest: tx.latest_solo_exit(&device.id)?,
        last_contact,
        without_server_since: report
            .without_server_since
            .filter(|_| is_reported)
            .unwrap_or(last_contact),
        // The wait is fixed when it is declared, and the notice may come after a newer policy.
        least_wait_secs,
        allows_without_server: settings.allows_without_server,
    };
    let decision = if of_another_device {
        Err(Refusal::AnotherExit)
    } else {
        decide(notice, sha256, &known, now)
    };
    let way = match decision {
        Ok(Decision::Repeat(stored)) => return Ok(Outcome::Stored(stored, None)),
        Ok(Decision::Take(way)) => way,
        Err(refusal) => {
            let alert = record_refusal(tx, device, notice, sha256, refusal, now)?;
            return Ok(Outcome::Refused(refusal, alert));
        }
    };

    let difference =
        policy_difference(settings, notice.wait_secs).filter(|_| notice.step == ExitStep::Declared);
    let alert = alert_about(tx, device, notice, &known, way, difference, now)?.message(
        &device.id,
        &device.user_id,
        now,
    );
    if notice.step == ExitStep::Declared {
        tx.insert_solo_exit(&notice.exit_id, &device.id, notice.wait_secs, now)?;
    }
    if let Some(way) = way {
        tx.set_exit_way(&notice.exit_id, way)?;
    }
    let stored = StoredNotice {
        step: notice.step,
        sha256: sha256.to_owned(),
        received_at: now,
        allies_told: tx.queue_for_every_ally(&alert)?,
    };
    tx.insert_exit_notice(&notice.exit_id, &stored, message)?;
    tx.append_audit_log(
        "device",
        &device.id,
        "SOLO_EXIT_NOTICE_STORED",
        Some(&device.id),
        &serde_json::json!({
            "exit_id": notice.exit_id,
            "step": notice.step,
            "wait_secs": notice.wait_secs,
            "allies_told": stored.allies_told,
            "way": way,
            "policy_difference": difference.map(PolicyDifference::as_str),
            "policy_wait_secs": match difference {
                Some(PolicyDifference::AsksForMore { days }) => Some(days * DAY_SECS),
                _ => None,
            },
        }),
        now,
    )?;
    Ok(Outcome::Stored(stored, Some(alert)))
}

fn alert_about(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    notice: &ExitNotice,
    known: &Known,
    way: Option<&'static str>,
    policy: Option<PolicyDifference>,
    now: u64,
) -> Result<ExitAlert, DbError> {
    Ok(match notice.step {
        ExitStep::Declared => {
            let earlier = tx.recent_exit_steps(&device.id, now.saturating_sub(COUNTED_SECS))?;
            let count = |step| earlier.iter().filter(|old| **old == step).count();
            ExitAlert::Started {
                ends: tx.utc_minute(now.saturating_add(notice.wait_secs))?,
                declarations: Declarations {
                    count: earlier.len() + 1,
                    cancelled: count(ExitStep::Cancelled),
                    lapsed: count(ExitStep::Lapsed),
                },
                policy,
            }
        }
        ExitStep::LastDay => {
            let wait_over = known
                .this
                .as_ref()
                .map_or(now, |exit| exit.declared_at.saturating_add(exit.wait_secs));
            ExitAlert::LastDay {
                ends: tx.utc_minute(wait_over.max(now.saturating_add(LAST_DAY_SECS)))?,
            }
        }
        ExitStep::Finished if way == Some(WITHOUT_SERVER) => ExitAlert::WithoutServer,
        ExitStep::Finished => ExitAlert::Finished {
            days: notice.wait_secs / DAY_SECS,
        },
        ExitStep::Cancelled => ExitAlert::Cancelled,
        ExitStep::Lapsed => ExitAlert::Lapsed,
    })
}

/// Record that a notice was refused, and return the alert to send. The same notice is recorded once, however often the
/// device sends it.
fn record_refusal(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    notice: &ExitNotice,
    sha256: &str,
    refusal: Refusal,
    now: u64,
) -> Result<Option<AlertMessage>, DbError> {
    let finished = notice.step == ExitStep::Finished;
    if finished
        && matches!(
            refusal,
            Refusal::TooEarly | Refusal::TooLate | Refusal::WithoutServerDisabled
        )
    {
        tx.refuse_exit(&notice.exit_id, now)?;
    }
    if !tx.note_refused_notice(&device.id, sha256)? {
        return Ok(None);
    }
    tx.append_audit_log(
        "device",
        &device.id,
        "SOLO_EXIT_NOTICE_REFUSED",
        Some(&device.id),
        &serde_json::json!({
            "exit_id": notice.exit_id,
            "step": notice.step,
            "reason": refusal.as_str(),
        }),
        now,
    )?;
    if refusal == Refusal::DeclaredRecently {
        // A device that was offline can do this honestly. Its heartbeats say that the notice is missing.
        return Ok(None);
    }
    let (kind, severity, alert) = if finished {
        tx.set_device_deadman_state(&device.id, "tamper_suspected", None)?;
        (
            TamperEventKind::UninstallAttempt,
            TelemetrySeverity::HighTamper,
            ExitAlert::Refused,
        )
    } else {
        (
            TamperEventKind::ExitNoticeMismatch,
            TelemetrySeverity::Warn,
            ExitAlert::Differs("notice_refused"),
        )
    };
    let metadata = serde_json::json!({
        "reason": if finished { "solo_exit_without_valid_proof" } else { "exit_notice_refused" },
        "refusal": refusal.as_str(),
        "exit_id": notice.exit_id,
        "step": notice.step,
    });
    record_event(tx, device, kind, severity, &metadata, now)?;
    let alert = alert.message(&device.id, &device.user_id, now);
    tx.queue_for_every_ally(&alert)?;
    Ok(Some(alert))
}

fn record_event(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    kind: TamperEventKind,
    severity: TelemetrySeverity,
    metadata: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    tx.insert_tamper_event(&TamperEventRecord {
        id: new_event_id(),
        device_id: device.id.clone(),
        seq: device.last_heartbeat_seq,
        event_ts: now,
        received_at: now,
        severity: severity.as_str().to_owned(),
        kind: kind.as_str().to_owned(),
        metadata_json: metadata.to_string(),
    })
}

/// How a heartbeat and the notices differ, if they do.
fn difference(report: Option<&ExitReport>, latest: Option<&ExitRecord>) -> Option<&'static str> {
    let Some(report) = report else {
        return latest
            .is_some_and(ExitRecord::is_running)
            .then_some("not_reported");
    };
    if !report.is_well_formed() {
        return Some("unreadable");
    }
    match latest {
        Some(exit) if exit.exit_id == report.exit_id => {
            if exit.last_step() == Some(report.last_step) {
                report.receipt_missing.then_some("receipt_missing")
            } else {
                Some("another_step")
            }
        }
        _ => Some("no_notice"),
    }
}

/// Compare what an accepted heartbeat says about an exit with the notices, and return the alert to send if they differ.
///
/// `device` is as it was before the heartbeat. A difference is told at once, and again every three days while it
/// stands, because an exit that the server has no notice of gets none of the usual ones.
pub(crate) fn compare(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    report: Option<&ExitReport>,
    now: u64,
) -> Result<Option<AlertMessage>, DbError> {
    let last_contact = device.last_heartbeat_at.unwrap_or(device.enrolled_at);
    let latest = tx.latest_solo_exit(&device.id)?;
    let before = tx.exit_report(&device.id)?;
    if report.is_none() && latest.is_none() && before.is_none() {
        return Ok(None);
    }
    let before = before.unwrap_or_default();
    let mut found = difference(report, latest.as_ref());
    // Whatever stands in an ID that is not one is not stored.
    let report = report.filter(|report| report.is_well_formed());
    if let (Some("no_notice"), Some(report)) = (found, report)
        && tx
            .solo_exit(&report.exit_id)?
            .is_some_and(|exit| exit.device_id == device.id)
    {
        found = Some("older_exit");
    }

    let exit_id = report.map(|report| report.exit_id.clone());
    let last_step = report.map(|report| report.last_step);
    let same_exit = exit_id.is_some() && before.exit_id == exit_id;
    let without_server_since = report.and_then(|report| {
        let since = before.without_server_since.filter(|_| same_exit);
        if report.last_step == ExitStep::Finished {
            // The person finished in the silence before this heartbeat.
            Some(since.unwrap_or(last_contact))
        } else if report.receipt_missing {
            let since = since.filter(|_| before.last_step == last_step);
            Some(since.unwrap_or(now))
        } else {
            None
        }
    });
    let least_wait_secs = match &exit_id {
        None => None,
        Some(_) if same_exit => before.least_wait_secs,
        Some(_) => policy_solo_exits_of(tx, device)?.least_secs,
    };
    let is_new = before.difference.as_deref() != found
        || before.exit_id != exit_id
        || before.last_step != last_step;
    let is_due = before
        .told_at
        .is_none_or(|told| now.saturating_sub(told) >= REPEAT_AFTER_SECS);
    let tell = found.filter(|_| is_new || is_due);
    tx.store_exit_report(
        &device.id,
        &ReportRecord {
            exit_id: exit_id.clone(),
            last_step,
            without_server_since,
            least_wait_secs,
            difference: found.map(str::to_owned),
            told_at: if tell.is_some() {
                Some(now)
            } else {
                before.told_at
            },
        },
    )?;
    let Some(difference) = tell else {
        return Ok(None);
    };
    let metadata = serde_json::json!({
        "reason": difference,
        "exit_id": exit_id,
        "step": last_step,
        "server_exit_id": latest.as_ref().map(|exit| &exit.exit_id),
        "server_step": latest.as_ref().and_then(ExitRecord::last_step),
    });
    record_event(
        tx,
        device,
        TamperEventKind::ExitNoticeMismatch,
        TelemetrySeverity::Warn,
        &metadata,
        now,
    )?;
    let alert = ExitAlert::Differs(difference).message(&device.id, &device.user_id, now);
    tx.queue_for_every_ally(&alert)?;
    Ok(Some(alert))
}

/// A `CLEAN_UNENROLL` that a finished exit supports.
pub(crate) struct FinishedExit {
    /// What the record says about it, in place of what the device wrote.
    pub(crate) metadata: serde_json::Value,
    pub(crate) severity: TelemetrySeverity,
}

/// The finished exit that `event` reports, if the server accepted its last notice. The proof is the server's own record.
pub(crate) fn finished_exit(
    tx: &WriteTransaction<'_>,
    device_id: &str,
    event: &TelemetryEvent,
) -> Result<Option<FinishedExit>, DbError> {
    let text = |field: &str| event.metadata.get(field).and_then(|value| value.as_str());
    let (Some(MECHANISM), Some(exit_id)) = (text("mechanism"), text("exit_id")) else {
        return Ok(None);
    };
    let Some(exit) = tx.latest_solo_exit(device_id)? else {
        return Ok(None);
    };
    if exit.exit_id != exit_id || exit.last_step() != Some(ExitStep::Finished) {
        return Ok(None);
    }
    let Some(way) = exit.way else {
        return Ok(None);
    };
    Ok(Some(FinishedExit {
        severity: if way == AFTER_THE_WAIT {
            TelemetrySeverity::Info
        } else {
            TelemetrySeverity::Warn
        },
        metadata: serde_json::json!({
            "mechanism": MECHANISM,
            "exit_id": exit.exit_id,
            "way": way,
        }),
    }))
}

/// Tell the allies what is due by the server's clock, also if the device is silent: half time, a last day that the
/// device did not report, and the start once more if none of them has seen it.
///
/// # Errors
///
/// Returns [`DbError`] on failure. What was not told yet is tried again on the next call.
pub async fn tell_what_is_due(state: &AppState) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    for (device_id, exit_id) in state.db.running_solo_exits()? {
        let Some(device) = state.db.get_device(&device_id)? else {
            continue;
        };
        let alert = state
            .db
            .in_transaction(|tx| due_alert(tx, &device, &exit_id, now))?;
        send_alerts(state, &device.user_id, alert.as_slice()).await;
    }
    Ok(())
}

fn due_alert(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    exit_id: &str,
    now: u64,
) -> Result<Option<AlertMessage>, DbError> {
    let Some(exit) = tx.solo_exit(exit_id)? else {
        return Ok(None);
    };
    // Something may have come since the list was read.
    if exit.last_step() != Some(ExitStep::Declared) || tx.is_device_released(&device.id)? {
        return Ok(None);
    }
    let ends = ends_at_the_earliest(&exit);
    let is_half = now >= exit.declared_at.saturating_add(exit.wait_secs / 2);
    let what = if now >= last_day_due(&exit).saturating_add(device.heartbeat_grace_sec) {
        ToldOnce::Overdue
    } else if is_half {
        ToldOnce::HalfTime
    } else if now >= exit.declared_at.saturating_add(REPEAT_AFTER_SECS)
        && exit.repeated_at.is_none()
        && !tx.is_exit_seen(exit_id)?
    {
        ToldOnce::Repeated
    } else {
        return Ok(None);
    };
    if !tx.mark_exit_told(exit_id, what, now)? {
        return Ok(None);
    }
    let alert = match what {
        ToldOnce::Overdue => ExitAlert::NotReported,
        ToldOnce::HalfTime => ExitAlert::HalfTime {
            ends: tx.utc_minute(ends)?,
            days_left: ends.saturating_sub(now).div_ceil(DAY_SECS),
        },
        ToldOnce::Repeated => ExitAlert::StillRunning {
            ends: tx.utc_minute(ends)?,
        },
    }
    .message(&device.id, &device.user_id, now);
    tx.queue_for_every_ally(&alert)?;
    Ok(Some(alert))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenReq {
    exit_id: String,
}

#[derive(Debug, Serialize)]
struct SeenResp {
    exit_id: String,
}

/// An ally says that they have seen the notices. It changes nothing about the wait. Every role may do it, because every
/// role gets the notices. Only somebody whom the person invited and nobody approved may not: the others are told again if
/// nobody has seen it, and the person could have invited themselves.
async fn mod_seen(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<SeenReq>,
) -> Result<Json<SeenResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let device = find_device(&state, &moderator, &device_id)?;
    ensure_moderator_assigned(&state, &moderator.id, &device.user_id)?;
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        if tx.awaits_approval(&moderator.id, &device.user_id)? {
            return Err(ApiError::Forbidden(NOT_APPROVED.to_owned()));
        }
        let exit = tx
            .solo_exit(&req.exit_id)?
            .filter(|exit| exit.device_id == device.id)
            .ok_or_else(|| ApiError::NotFound("this device has no such exit".to_owned()))?;
        if tx.mark_exit_seen(&exit.exit_id, &moderator.id, now)? {
            tx.append_audit_log(
                "moderator",
                &moderator.id,
                "SOLO_EXIT_SEEN",
                Some(&device.id),
                &serde_json::json!({ "exit_id": exit.exit_id }),
                now,
            )?;
        }
        Ok::<_, ApiError>(())
    })?;
    Ok(Json(SeenResp {
        exit_id: req.exit_id,
    }))
}
