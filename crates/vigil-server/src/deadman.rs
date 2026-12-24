//! Dead-man's-switch scheduler and sweep evaluator (Design 0001 Section 2.3).
//!
//! Periodically evaluates enrolled devices against `heartbeat_grace_sec`, respecting
//! Moderator-signed `travel_window` grants, marking overdue devices `missing`,
//! and dispatching `CRITICAL_DEADMAN` alerts.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{TamperEventKind, TelemetrySeverity};

use crate::AppState;
use crate::db::{DbError, TamperEventRecord};
use crate::held_passcodes::send_reminders;
use crate::notify::{AlertDetails, AlertMessage};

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

/// Execute a single dead-man's-switch sweep at the server clock's current timestamp.
///
/// - Devices in `unenrolled` or already `missing` are skipped.
/// - Devices covered by an active, non-revoked `travel_window` grant never fire
///   `CRITICAL_DEADMAN`. A `healthy` one transitions to `travel`; any other state is kept.
/// - Devices silent for more than `heartbeat_grace_sec` transition to `missing`,
///   persist a `CRITICAL_DEADMAN` event to `tamper_events` & `audit_log`,
///   and dispatch a `CRITICAL_DEADMAN` alert to all configured notifiers.
///
/// # Errors
///
/// Returns [`DbError`] if database queries or updates fail.
pub async fn sweep_deadman_switch(state: &AppState) -> Result<Vec<DeadmanTransition>, DbError> {
    let now = state.clock.now_unix_ts();
    let devices = state.db.list_devices(None)?;
    let mut transitions = Vec::new();

    for device in devices {
        if device.deadman_state == "unenrolled" || device.deadman_state == "missing" {
            continue;
        }

        let last_seen = device.last_heartbeat_at.unwrap_or(device.enrolled_at);
        let elapsed = now.saturating_sub(last_seen);

        if state.db.has_active_travel_window(&device.id, now)? {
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
            continue;
        }

        if elapsed > device.heartbeat_grace_sec {
            let from_state = device.deadman_state.clone();
            let event_id = format!("evt_{}", Uuid::new_v4().simple());
            let metadata = serde_json::json!({
                "elapsed_sec": elapsed,
                "heartbeat_grace_sec": device.heartbeat_grace_sec,
                "last_heartbeat_at": device.last_heartbeat_at,
                "last_heartbeat_seq": device.last_heartbeat_seq,
                "previous_state": from_state,
            });
            let metadata_json = serde_json::to_string(&metadata)?;

            // A device that is `missing` is not looked at again, so the state must not be stored
            // without the event. A device released since the list was read expects no heartbeats.
            let marked = state.db.in_transaction(|tx| {
                if !tx.set_device_deadman_state(&device.id, "missing", None)? {
                    return Ok(false);
                }
                tx.insert_tamper_event(&TamperEventRecord {
                    id: event_id,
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
            })?;
            if !marked {
                continue;
            }

            let alert = AlertMessage::new(
                TelemetrySeverity::CriticalDeadman,
                TamperEventKind::CriticalDeadman,
                device.id.clone(),
                device.user_id.clone(),
                now,
                &AlertDetails::MissedHeartbeat {
                    elapsed_sec: elapsed,
                    heartbeat_grace_sec: device.heartbeat_grace_sec,
                    last_heartbeat_at: device.last_heartbeat_at,
                    last_heartbeat_seq: device.last_heartbeat_seq,
                },
            );
            let _ = state
                .dispatcher
                .dispatch_for_user(&state.db, &device.user_id, &alert)
                .await;

            transitions.push(DeadmanTransition {
                device_id: device.id,
                from_state,
                to_state: "missing".to_owned(),
                elapsed_secs: elapsed,
            });
        }
    }

    Ok(transitions)
}

/// Spawn a periodic background tokio task executing [`sweep_deadman_switch`] every `interval`. It also
/// sends the reminders of [`send_reminders`], records the counts of [`RefusalLog::summarize`](crate::refusals::RefusalLog::summarize), and signs the
/// head of the log when [`Database::sign_log_checkpoint_if_due`](crate::db::Database::sign_log_checkpoint_if_due)
/// says it is time to.
#[must_use]
pub fn spawn_deadman_scheduler(state: Arc<AppState>, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            if let Err(err) = sweep_deadman_switch(&state).await {
                tracing::error!(error = %err, "dead-man's-switch sweep failed");
            }
            if let Err(err) = send_reminders(&state).await {
                tracing::error!(error = %err, "held passcode reminders failed");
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
        }
    })
}

#[cfg(test)]
mod tests {
    use super::state_for_travel_window;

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
