//! Dead-man's-switch scheduler and sweep evaluator (Design 0001 Section 2.3).
//!
//! Periodically evaluates enrolled devices against `heartbeat_grace_sec`, which a Moderator-signed
//! `travel_window` grant raises to [`TRAVEL_GRACE_SECS`], marking overdue devices `missing`,
//! and dispatching `CRITICAL_DEADMAN` alerts.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{TamperEventKind, TelemetrySeverity};

use crate::AppState;
use crate::alert_groups::send_summaries;
use crate::alert_retries::send_again;
use crate::apns;
use crate::backups;
use crate::cross_check;
use crate::db::{DbError, DeviceRecord, TamperEventRecord};
use crate::end_dates::{delete_on_schedule, take_over_end_dates};
use crate::gateway_profiles;
use crate::held_passcodes::send_reminders;
use crate::holds::tell_about_holds;
use crate::moderator_password::announce_sign_in_changes;
use crate::notify::{AlertDetails, AlertMessage, SEVERAL_DEVICES, SetUpAgainNote, StillMissing};
use crate::record_deletion::carry_out;
use crate::solo_exit::tell_what_is_due;
use crate::time_use::send_weekly_digests;

/// How often a device that stays `missing` is reported again.
pub const REMINDER_INTERVAL_SECS: u64 = 86_400;

/// How long a device may be silent during a travel window before it is reported: a day, enough for the
/// longest flight with its transfers. It counts from the last heartbeat, so further windows do not add to it.
pub const TRAVEL_GRACE_SECS: u64 = 86_400;

/// Summary of a device state transition performed by a dead-man's-switch sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadmanTransition {
    /// Device ID that transitioned.
    pub device_id: String,
    /// Previous `deadman_state`.
    pub from_state: String,
    /// New `deadman_state` (`travel` or `missing`).
    pub to_state: String,
    /// Seconds elapsed since last verified heartbeat (or enrollment).
    pub elapsed_secs: u64,
}

/// Resolve the state to store for a device: an active travel window shows `healthy` as `travel`
/// and leaves every other state unchanged.
pub(crate) fn state_for_travel_window(state: &str, window_active: bool) -> &str {
    if window_active && state == "healthy" {
        "travel"
    } else {
        state
    }
}

/// How long a device may be silent before it is reported.
pub(crate) fn allowed_silence_secs(heartbeat_grace_sec: u64, window_active: bool) -> u64 {
    if window_active {
        heartbeat_grace_sec.max(TRAVEL_GRACE_SECS)
    } else {
        heartbeat_grace_sec
    }
}

/// Execute a single dead-man's-switch sweep at the server clock's current timestamp.
///
/// - Devices in `unenrolled` are skipped, and so are those whose unfinished setup a moderator closed. They
///   count again as soon as anything arrives from them.
/// - Devices already `missing` stay so, and are reported again every [`REMINDER_INTERVAL_SECS`]. Those of one
///   user that a moderator marked as set up again share one alert, and each keeps its own event.
/// - Devices silent for more than `heartbeat_grace_sec` transition to `missing`,
///   persist a `CRITICAL_DEADMAN` event to `tamper_events` & `audit_log`,
///   and dispatch a `CRITICAL_DEADMAN` alert to all configured notifiers.
/// - An active, non-revoked `travel_window` grant raises that limit to [`TRAVEL_GRACE_SECS`] if it is
///   lower. Until then, a `healthy` device transitions to `travel`; any other state is kept.
///
/// # Errors
///
/// Returns [`DbError`] if database queries or updates fail.
pub async fn sweep_deadman_switch(state: &AppState) -> Result<Vec<DeadmanTransition>, DbError> {
    let now = state.clock.now_unix_ts();
    let devices = state.db.list_devices(None)?;
    let mut transitions = Vec::new();
    let mut marked: BTreeMap<String, Vec<DeviceRecord>> = BTreeMap::new();

    for device in devices {
        if device.deadman_state == "unenrolled" || device.is_setup_closed() {
            continue;
        }

        let elapsed = silent_secs(&device, now);

        if device.deadman_state == "missing" {
            if device.standing_mark().is_some() {
                marked
                    .entry(device.user_id.clone())
                    .or_default()
                    .push(device);
            } else if is_reminder_due(state, &device, now)? {
                report_missing(state, &device, now, elapsed, device.heartbeat_grace_sec).await?;
            }
            continue;
        }

        let window_active = state.db.has_active_travel_window(&device.id, now)?;
        let allowed_secs = allowed_silence_secs(device.heartbeat_grace_sec, window_active);

        if elapsed > allowed_secs {
            if report_missing(state, &device, now, elapsed, allowed_secs).await? {
                transitions.push(DeadmanTransition {
                    device_id: device.id,
                    from_state: device.deadman_state,
                    to_state: "missing".to_owned(),
                    elapsed_secs: elapsed,
                });
            }
        } else if window_active {
            let to_state = state_for_travel_window(&device.deadman_state, true);
            if to_state != device.deadman_state
                && state.db.replace_device_deadman_state(
                    &device.id,
                    &device.deadman_state,
                    to_state,
                )?
            {
                let to_state = to_state.to_owned();
                transitions.push(DeadmanTransition {
                    device_id: device.id,
                    from_state: device.deadman_state,
                    to_state,
                    elapsed_secs: elapsed,
                });
            }
        }
    }

    for devices in marked.into_values() {
        remind_of_marked(state, &devices, now).await?;
    }
    Ok(transitions)
}

/// Report the missing devices of one user that moderators marked as set up again. As soon as one is due, all are
/// reported, in one alert. So a reminder can come earlier than a day after the last one, and never later.
async fn remind_of_marked(
    state: &AppState,
    devices: &[DeviceRecord],
    now: u64,
) -> Result<(), DbError> {
    let mut is_due = false;
    for device in devices {
        is_due |= is_reminder_due(state, device, now)?;
    }
    if !is_due {
        return Ok(());
    }
    let mut reported = Vec::new();
    let mut result = Ok(());
    for device in devices {
        match store_missing(
            state,
            device,
            now,
            silent_secs(device, now),
            device.heartbeat_grace_sec,
        ) {
            Ok(true) => reported.push(device),
            Ok(false) => {}
            // Those that are stored count as reported today, so their alert has to go out.
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }
    match reported.as_slice() {
        [] => {}
        [only] => {
            alert_missing(
                state,
                only,
                now,
                silent_secs(only, now),
                only.heartbeat_grace_sec,
            )
            .await;
        }
        several => {
            let details = several
                .iter()
                .filter_map(|device| {
                    Some(StillMissing {
                        device_id: device.id.clone(),
                        elapsed_sec: silent_secs(device, now),
                        note: note_of(device, now)?,
                    })
                })
                .collect();
            let user_id = &several[0].user_id;
            let alert = AlertMessage::new(
                TelemetrySeverity::CriticalDeadman,
                TamperEventKind::CriticalDeadman,
                SEVERAL_DEVICES,
                user_id.clone(),
                now,
                &AlertDetails::StillMissing(details),
            );
            let _ = state
                .dispatcher
                .dispatch_for_user(&state.db, user_id, &alert)
                .await;
        }
    }
    result
}

/// Seconds since the last heartbeat, or since enrollment.
fn silent_secs(device: &DeviceRecord, now: u64) -> u64 {
    now.saturating_sub(device.last_heartbeat_at.unwrap_or(device.enrolled_at))
}

fn note_of(device: &DeviceRecord, now: u64) -> Option<SetUpAgainNote> {
    device.standing_mark().map(|mark| SetUpAgainNote {
        moderator_id: mark.marked_by.clone(),
        new_device_id: mark.new_device_id.clone(),
        marked_at: mark.marked_at,
        now,
    })
}

/// Whether it is time to report a `missing` device again. A travel window does not hold this off, because
/// the device was reported before.
fn is_reminder_due(state: &AppState, device: &DeviceRecord, now: u64) -> Result<bool, DbError> {
    let reported_at = state.db.last_missing_report_at(&device.id)?.unwrap_or(0);
    Ok(now.saturating_sub(reported_at) >= REMINDER_INTERVAL_SECS)
}

/// Mark a device that was silent for longer than `allowed_secs` `missing`, record it and alert. Returns
/// `false`, having done nothing, if the device was heard, released or closed since `device` was read.
async fn report_missing(
    state: &AppState,
    device: &DeviceRecord,
    now: u64,
    elapsed: u64,
    allowed_secs: u64,
) -> Result<bool, DbError> {
    if !store_missing(state, device, now, elapsed, allowed_secs)? {
        return Ok(false);
    }
    alert_missing(state, device, now, elapsed, allowed_secs).await;
    Ok(true)
}

/// The part of [`report_missing`] before the alert.
fn store_missing(
    state: &AppState,
    device: &DeviceRecord,
    now: u64,
    elapsed: u64,
    allowed_secs: u64,
) -> Result<bool, DbError> {
    let metadata = serde_json::json!({
        "elapsed_sec": elapsed,
        "server_down_sec": state.db.server_down_secs(now.saturating_sub(elapsed), now)?,
        "heartbeat_grace_sec": allowed_secs,
        "last_heartbeat_at": device.last_heartbeat_at,
        "last_heartbeat_seq": device.last_heartbeat_seq,
        "previous_state": device.deadman_state,
    });
    let metadata_json = serde_json::to_string(&metadata)?;

    // The state must not be stored without the event, or the report would be a day late.
    state.db.in_transaction(|tx| {
        if !tx.is_still_silent(&device.id, device.last_heartbeat_seq)?
            || !tx.set_device_deadman_state(&device.id, "missing", None)?
        {
            return Ok(false);
        }
        tx.insert_tamper_event(&TamperEventRecord {
            id: format!("evt_{}", Uuid::new_v4().simple()),
            device_id: device.id.clone(),
            seq: device.last_heartbeat_seq,
            event_ts: now,
            received_at: now,
            severity: TelemetrySeverity::CriticalDeadman.as_str().to_owned(),
            kind: TamperEventKind::CriticalDeadman.as_str().to_owned(),
            metadata_json,
        })?;
        tx.append_audit_log(
            "system",
            "deadman-scheduler",
            "CRITICAL_DEADMAN",
            Some(&device.id),
            &metadata,
            now,
        )?;
        Ok::<_, DbError>(true)
    })
}

async fn alert_missing(
    state: &AppState,
    device: &DeviceRecord,
    now: u64,
    elapsed: u64,
    allowed_secs: u64,
) {
    let alert = AlertMessage::new(
        TelemetrySeverity::CriticalDeadman,
        TamperEventKind::CriticalDeadman,
        device.id.clone(),
        device.user_id.clone(),
        now,
        &AlertDetails::MissedHeartbeat {
            elapsed_sec: elapsed,
            heartbeat_grace_sec: allowed_secs,
            last_heartbeat_at: device.last_heartbeat_at,
            last_heartbeat_seq: device.last_heartbeat_seq,
            set_up_again: note_of(device, now),
        },
    );
    let _ = state
        .dispatcher
        .dispatch_for_user(&state.db, &device.user_id, &alert)
        .await;
}

/// Record that the server runs, then update the gap ledger.
///
/// # Errors
///
/// Returns [`DbError`] if a database query or update fails.
pub fn update_gap_ledger(state: &AppState, interval: Duration) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    state
        .db
        .record_server_presence(now, presence_due_at(now, interval), false)?;
    state.db.update_open_gaps(now).map(drop)
}

/// When a server that sweeps every `interval` counts as stopped if it did not sweep again.
fn presence_due_at(now: u64, interval: Duration) -> u64 {
    now.saturating_add(sweep_overdue_after_secs(interval))
}

/// How long after a sweep a server that sweeps every `interval` counts as no longer sweeping.
pub(crate) fn sweep_overdue_after_secs(interval: Duration) -> u64 {
    interval.as_secs().saturating_mul(2).max(60)
}

/// Spawn a periodic background tokio task executing [`sweep_deadman_switch`] every `interval`. It also
/// updates the gap ledger, sends the counts of repeated alerts with [`send_summaries`], sends undelivered alerts again with [`send_again`], sends the weekly digests of [`send_weekly_digests`], wakes managed Apple devices with [`apns::sweep`], cross-checks signals with [`cross_check::sweep`], tells about holds with [`tell_about_holds`] and about exits with [`tell_what_is_due`], carries out deletions of records with [`carry_out`], takes over how long data is kept with [`take_over_end_dates`], deletes what ended with [`delete_on_schedule`], looks at the backups with [`backups::watch`], sends the reminders of [`send_reminders`] and the alerts of [`announce_sign_in_changes`], stores those of key check-ups with [`Database::queue_key_check_reminders`](crate::db::Database::queue_key_check_reminders), records the counts of [`RefusalLog::summarize`](crate::refusals::RefusalLog::summarize), and signs the
/// head of the log when [`Database::sign_log_checkpoint_if_due`](crate::db::Database::sign_log_checkpoint_if_due)
/// says it is time to.
///
/// The time since the last sweep of an earlier server on this database is recorded before this returns, so
/// call it before accepting heartbeats.
///
/// It notes which weekly reviews are expected with
/// [`Database::expect_weekly_reviews`](crate::db::Database::expect_weekly_reviews) as well, and
/// stores the reminders of missed ones with
/// [`Database::queue_review_reminders`](crate::db::Database::queue_review_reminders).
#[must_use]
pub fn spawn_deadman_scheduler(state: Arc<AppState>, interval: Duration) -> JoinHandle<()> {
    let now = state.clock.now_unix_ts();
    if let Err(err) = state
        .db
        .record_server_presence(now, presence_due_at(now, interval), true)
    {
        tracing::error!(error = %err, "could not record that the server started");
    }
    state.metrics.scheduler_started(interval);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let started = Instant::now();
            let ledger = update_gap_ledger(&state, interval);
            if let Err(err) = &ledger {
                tracing::error!(error = %err, "gap ledger update failed");
            }
            if let Err(err) = cross_check::sweep(&state) {
                tracing::error!(error = %err, "cross-checking signals failed");
            }
            let swept = sweep_deadman_switch(&state).await;
            if let Err(err) = &swept {
                tracing::error!(error = %err, "dead-man's-switch sweep failed");
            }
            if let Err(err) = gateway_profiles::sweep(&state).await {
                tracing::error!(error = %err, "the DNS gateway witness sweep failed");
            }
            state.metrics.record_sweep(
                state.clock.now_unix_ts(),
                started.elapsed(),
                ledger.is_ok() && swept.is_ok(),
            );
            match send_summaries(&state) {
                Ok(mut sending) => sending.detach_all(),
                Err(err) => tracing::error!(error = %err, "counts of repeated alerts not sent"),
            }
            if let Err(err) = send_again(&state) {
                tracing::error!(error = %err, "undelivered alerts not sent again");
            }
            if let Err(err) = announce_sign_in_changes(&state).await {
                tracing::error!(error = %err, "alerts about moderator sign-ins failed");
            }
            if let Err(err) = send_reminders(&state).await {
                tracing::error!(error = %err, "held passcode reminders failed");
            }
            if let Err(err) = state
                .db
                .queue_key_check_reminders(state.clock.now_unix_ts())
            {
                tracing::error!(error = %err, "key check-up reminders failed");
            }
            state
                .refusals
                .summarize(&state.db, state.clock.now_unix_ts());
            if let Err(err) = state
                .db
                .sign_log_checkpoint_if_due(&state.server_keypair, state.clock.now_unix_ts())
            {
                tracing::error!(error = %err, "signing the log checkpoint failed");
            }
            if let Err(err) = send_weekly_digests(&state).await {
                tracing::error!(error = %err, "weekly digests could not be scheduled");
            }
            if let Err(err) = state.db.expect_weekly_reviews(state.clock.now_unix_ts()) {
                tracing::error!(error = %err, "weekly reviews could not be scheduled");
            }
            if let Err(err) = state.db.queue_review_reminders(state.clock.now_unix_ts()) {
                tracing::error!(error = %err, "reminders of missed weekly reviews failed");
            }
            if let Err(err) = tell_about_holds(&state).await {
                tracing::error!(error = %err, "notices about holds failed");
            }
            if let Err(err) = tell_what_is_due(&state).await {
                tracing::error!(error = %err, "notices about leaving alone failed");
            }
            // While it is not recorded how long the server was off, nobody knows whether a deletion is due.
            let is_carried_out = ledger.is_ok() && carry_out(&state).await;
            // For the same reason, a shorter time applies only if that is recorded.
            let are_dates_known = ledger.is_ok()
                && take_over_end_dates(&state)
                    .inspect_err(
                        |err| tracing::error!(error = %err, "how long data is kept could not be compared"),
                    )
                    .is_ok();
            state
                .metrics
                .record_deletions(delete_on_schedule(&state) && is_carried_out && are_dates_known);
            // After the sweep is recorded, because Apple's push service can take up to 10 seconds for each device.
            if let Err(err) = apns::sweep(&state).await {
                tracing::error!(error = %err, "waking managed Apple devices failed");
            }
            // Last, because a drive that does not answer takes a few seconds.
            if let Err(err) = backups::watch(&state).await {
                tracing::error!(error = %err, "the state of the backups could not be stored");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{TRAVEL_GRACE_SECS, allowed_silence_secs, state_for_travel_window};

    #[test]
    fn a_window_raises_the_grace_to_a_fixed_limit_and_never_lowers_it() {
        for (grace, in_window) in [
            (1_800, TRAVEL_GRACE_SECS),
            (TRAVEL_GRACE_SECS, TRAVEL_GRACE_SECS),
            (2 * TRAVEL_GRACE_SECS, 2 * TRAVEL_GRACE_SECS),
        ] {
            assert_eq!(allowed_silence_secs(grace, true), in_window);
            assert_eq!(allowed_silence_secs(grace, false), grace);
        }
    }

    #[test]
    fn travel_replaces_only_healthy_and_only_during_a_window() {
        assert_eq!(state_for_travel_window("healthy", true), "travel");
        for state in [
            "degraded",
            "travel",
            "missing",
            "tamper_suspected",
            "unenrolled",
        ] {
            assert_eq!(state_for_travel_window(state, true), state);
        }
        for state in ["healthy", "degraded", "tamper_suspected"] {
            assert_eq!(state_for_travel_window(state, false), state);
        }
    }
}
