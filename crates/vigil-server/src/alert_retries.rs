//! Alerts that are raised only once and that an ally must not miss are sent again to each channel that did
//! not take them.
//!
//! A row in `alert_retries` says which channel lacks which alert. It is stored before the first attempt, so it
//! survives a stop of the server.

use vigil_core::TamperEventKind;

use crate::AppState;
use crate::db::{Database, DbError, DueAlert, LONGEST_RETRY_WAIT_SECS};
use crate::notify::{
    AlertDetails, AlertDispatcher, AlertKind, AlertMessage, NoticeKind, NotifyError,
};

/// The kinds that are sent again. Others either come again by themselves, are about something that a device
/// reported, or only wait for somebody in the console.
pub const RETRIED_KINDS: [AlertKind; 10] = [
    AlertKind::Event(TamperEventKind::CriticalDeadman),
    AlertKind::Event(TamperEventKind::GatewayWitnessMissing),
    AlertKind::Event(TamperEventKind::MdmProfileRemoved),
    AlertKind::Event(TamperEventKind::CleanUnenroll),
    AlertKind::Notice(NoticeKind::ReleaseRequested),
    AlertKind::Notice(NoticeKind::ReleaseSigned),
    AlertKind::Notice(NoticeKind::KeyHolderChangeRequested),
    AlertKind::Notice(NoticeKind::ReleaseKeysChanged),
    AlertKind::Notice(NoticeKind::RulesLoosened),
    AlertKind::Notice(NoticeKind::RulesMayBeLoosened),
];

/// One attempt to give an alert to a channel that has a row for it.
#[derive(Clone, Copy)]
pub(crate) struct Attempt {
    id: i64,
    number: u32,
    at: u64,
}

impl Attempt {
    /// The first attempt. `None` if the row cannot be stored; the alert is then sent once.
    pub(crate) fn first(db: &Database, channel_id: &str, alert: &AlertMessage) -> Option<Self> {
        match db.store_alert_retry(channel_id, alert) {
            Ok(id) => Some(Self {
                id,
                number: 1,
                at: alert.timestamp,
            }),
            Err(err) => {
                tracing::error!(channel_id, error = %err, "an alert is not sent again if it fails");
                None
            }
        }
    }

    /// Whether the failure is recorded in the audit log. Only the first is.
    pub(crate) const fn is_first(self) -> bool {
        self.number == 1
    }

    /// Store what became of the attempt.
    pub(crate) fn ended(
        self,
        db: &Database,
        channel_id: &str,
        alert: &AlertMessage,
        result: &Result<(), NotifyError>,
    ) {
        let stored = match result {
            Ok(()) => db.finish_alert_retry(self.id).and_then(|()| {
                if self.is_first() {
                    return Ok(());
                }
                db.append_audit_log(
                    "system",
                    "alert-dispatcher",
                    "ALERT_DELIVERED_LATE",
                    Some(channel_id),
                    &serde_json::json!({
                        "alert": alert.kind,
                        "severity": alert.severity,
                        "device_id": alert.device_id,
                        "raised_at": alert.timestamp,
                        "attempts": self.number,
                    }),
                    self.at,
                )
            }),
            Err(NotifyError::Refused {
                retry_after: Some(secs),
                ..
            }) => {
                let wait = (*secs).min(LONGEST_RETRY_WAIT_SECS);
                db.postpone_alert_retry(self.id, self.at.saturating_add(wait))
            }
            Err(_) => Ok(()),
        };
        if let Err(err) = stored {
            tracing::error!(channel_id, error = %err, "the result of an alert could not be stored; it may be sent again");
        }
    }
}

/// Start sending the alerts that are due again, each to the one channel that lacks it. Does not wait for the
/// deliveries. An alert is dropped if its channel is no longer one of the user's moderators', is switched off,
/// or does not take its severity any more.
///
/// # Errors
///
/// Returns [`DbError`] if the alerts cannot be read.
pub fn send_again(state: &AppState) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    for due in state.db.claim_alert_retries(now)? {
        let Some(kind) = RETRIED_KINDS.into_iter().find(|k| k.as_str() == due.kind) else {
            // Only a newer version can have stored it. The row stays until the attempts are used up.
            tracing::error!(
                kind = due.kind,
                "an alert to send again has an unknown kind"
            );
            continue;
        };
        let alert = late_alert(&due, kind);
        let (channels, errors) = AlertDispatcher::user_channels(&state.db, &due.user_id, &alert);
        if let Some(channel) = channels.into_iter().find(|c| c.id == due.channel_id) {
            let attempt = Attempt {
                id: due.id,
                number: due.attempt,
                at: now,
            };
            // What went wrong is logged, and the row stays.
            let _ = state
                .dispatcher
                .start_later_delivery(&state.db, channel, &alert, attempt);
        } else if errors.is_empty() {
            state.db.finish_alert_retry(due.id)?;
        }
    }
    Ok(())
}

/// The alert as it is sent again: the same kind, severity and time, without the details that were in it.
fn late_alert(due: &DueAlert, kind: AlertKind) -> AlertMessage {
    let silence = kind == AlertKind::Event(TamperEventKind::CriticalDeadman);
    AlertMessage::new(
        due.severity,
        kind,
        due.device_id.clone(),
        due.user_id.clone(),
        due.raised_at,
        &AlertDetails::Late {
            heard_since: silence.then_some(due.heard_since),
        },
    )
}
