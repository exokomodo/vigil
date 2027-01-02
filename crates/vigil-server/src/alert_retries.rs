//! Alerts that are raised only once and that an ally must not miss are sent again to each channel that did
//! not take them.
//!
//! A row in `alert_retries` says which channel lacks which alert. It is stored before the first attempt, so it
//! survives a stop of the server.
//!
//! Messages about [backups of the server](crate::backups) and reminders of [key check-ups](crate::key_checks)
//! and [missed weekly reviews](crate::weekly_reviews), and everything about the [deletion of a record](crate::record_deletion_alerts)
//! or of the [account of an ally](crate::ally_deletion_alerts), and about [how long data is kept](crate::end_date_alerts), and that
//! a [sign-in was turned off or on](crate::sign_in_switch_alerts), wait in the same table, for their first attempt too.

use vigil_core::TamperEventKind;

use crate::AppState;
use crate::ally_deletion_alerts::AllyAlert;
use crate::db::{Database, DbError, DueAlert, LONGEST_RETRY_WAIT_SECS};
use crate::end_date_alerts::{SHORTER, STAY, STAY_TEXT};
use crate::end_dates::shorter_times_text;
use crate::notify::{
    AlertDetails, AlertDispatcher, AlertKind, AlertMessage, NoticeKind, NotifyError,
    SEVERAL_DEVICES,
};
use crate::record_deletion_alerts::{CALLED_OFF, DELETED, DELETION_KINDS, DeletionAlert, STARTED};
use crate::sign_in_switch_alerts::SwitchAlert;
use crate::solo_exit_alerts::EXIT_KINDS;

/// The kinds that are sent again. Others either come again by themselves, are about something that a device
/// reported, or only wait for somebody in the console.
pub const RETRIED_KINDS: [AlertKind; 22] = [
    AlertKind::Event(TamperEventKind::CriticalDeadman),
    AlertKind::Event(TamperEventKind::GatewayWitnessMissing),
    AlertKind::Notice(NoticeKind::GatewayUsedWhileSilent),
    AlertKind::Notice(NoticeKind::MdmPushUnanswered),
    AlertKind::Notice(NoticeKind::MdmPushTokenRejected),
    AlertKind::Event(TamperEventKind::MdmProfileRemoved),
    AlertKind::Event(TamperEventKind::CleanUnenroll),
    AlertKind::Event(TamperEventKind::ProtectionTierLowered),
    AlertKind::Notice(NoticeKind::ReleaseRequested),
    AlertKind::Notice(NoticeKind::ReleaseSigned),
    AlertKind::Notice(NoticeKind::KeyHolderChangeRequested),
    AlertKind::Notice(NoticeKind::ReleaseKeysChanged),
    AlertKind::Notice(NoticeKind::DeviceEnrolled),
    AlertKind::Notice(NoticeKind::AllyAwaitsApproval),
    AlertKind::Notice(NoticeKind::RulesLoosened),
    AlertKind::Notice(NoticeKind::RulesMayBeLoosened),
    AlertKind::Notice(NoticeKind::AskedToGetInTouch),
    AlertKind::Notice(NoticeKind::HoldSet),
    AlertKind::Notice(NoticeKind::HoldRenewed),
    AlertKind::Notice(NoticeKind::HoldEndsSoon),
    AlertKind::Notice(NoticeKind::HoldEnded),
    SIGN_IN_CHANGED,
];

/// Whether an alert of this kind is sent again to a channel that did not take it: [`RETRIED_KINDS`], and everything about
/// leaving alone, the deletion of a record or an account, a sign-in that was turned off or on, or how long data is kept.
pub(crate) fn is_retried(kind: AlertKind) -> bool {
    RETRIED_KINDS.contains(&kind) || kind.goes_to_every_channel()
}

const KEY_CHECK_DUE: AlertKind = AlertKind::Notice(NoticeKind::KeyCheckDue);
const REVIEW_MISSED: AlertKind = AlertKind::Notice(NoticeKind::WeeklyReviewMissed);
const SIGN_IN_CHANGED: AlertKind = AlertKind::Notice(NoticeKind::ModeratorSignInChanged);

/// The kinds that are about no user and no device, with what they say. Each waits only for channels that are to
/// get it.
const GENERAL_KINDS: [(AlertKind, AlertDetails); 5] = [
    (KEY_CHECK_DUE, AlertDetails::KeyCheckDue),
    (REVIEW_MISSED, AlertDetails::WeeklyReviewMissed),
    (SIGN_IN_CHANGED, AlertDetails::LateModeratorSignIn),
    (
        AlertKind::Notice(NoticeKind::BackupsStopped),
        AlertDetails::BackupsStopped,
    ),
    (
        AlertKind::Notice(NoticeKind::BackupsRunAgain),
        AlertDetails::BackupsRunAgain,
    ),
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
/// or does not take its severity any more. A reminder of a key check-up is dropped if the key was proven or its
/// holder may act for nobody any more. One of a missed weekly review is dropped if the moderator reviewed the week
/// after it, may not act any more, or missed that week too. A message about backups is dropped if the operator no
/// longer names a directory for them.
///
/// # Errors
///
/// Returns [`DbError`] if the alerts cannot be read.
pub fn send_again(state: &AppState) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    for due in state.db.claim_alert_retries(now)? {
        let general = if due.kind == SHORTER.as_str() {
            let times = state.db.kept_times(now)?;
            let Some(text) = shorter_times_text(state, &times)? else {
                // It was taken back in the meantime, which has a message of its own.
                state.db.finish_alert_retry(due.id)?;
                continue;
            };
            Some((SHORTER, AlertDetails::EndDates(text)))
        } else {
            general_message(&state.db, &due)?
        };
        let about_backups = general.as_ref().is_some_and(|(_, details)| {
            matches!(
                details,
                AlertDetails::BackupsStopped | AlertDetails::BackupsRunAgain
            )
        });
        if about_backups && state.backup_dir.is_none() {
            state.db.finish_alert_retry(due.id)?;
            continue;
        }
        let known = general.as_ref().map(|(kind, _)| *kind).or_else(|| {
            let mut retried = RETRIED_KINDS
                .into_iter()
                .chain(EXIT_KINDS)
                .chain(DELETION_KINDS);
            retried.find(|k| k.as_str() == due.kind)
        });
        let Some(kind) = known else {
            // Only a newer version can have stored it. The row stays until the attempts are used up.
            tracing::error!(
                kind = due.kind,
                "an alert to send again has an unknown kind"
            );
            continue;
        };
        let (alert, channels, all_read) = if let Some((_, details)) = &general {
            let channels = state.db.every_alert_channel().inspect_err(
                |err| tracing::error!(error = %err, "failed to load the alert channels"),
            );
            let all_read = channels.is_ok();
            let alert = stored_alert(&due, kind, details);
            (alert, channels.unwrap_or_default(), all_read)
        } else {
            let alert = late_alert(&state.db, &due, kind, now)?;
            let (channels, errors) =
                AlertDispatcher::user_channels(&state.db, &due.user_id, &alert);
            (alert, channels, errors.is_empty())
        };
        let channel = channels
            .into_iter()
            .find(|c| c.id == due.channel_id && c.takes_alert(&alert));
        if let Some(channel) = channel {
            match is_still_right(&state.db, kind, &channel.moderator_id, due.raised_at, now) {
                Ok(true) => {}
                Ok(false) => {
                    state.db.finish_alert_retry(due.id)?;
                    continue;
                }
                Err(err) => {
                    tracing::error!(error = %err, "a reminder waits: it is unknown whether it is still due");
                    continue;
                }
            }
            let attempt = Attempt {
                id: due.id,
                number: due.attempt,
                at: now,
            };
            // What went wrong is logged, and the row stays.
            let _ = state
                .dispatcher
                .start_later_delivery(&state.db, channel, &alert, attempt);
        } else if all_read {
            state.db.finish_alert_retry(due.id)?;
        }
    }
    Ok(())
}

/// The kind and the text of a message that is about no user and no device.
fn general_message(
    db: &Database,
    due: &DueAlert,
) -> Result<Option<(AlertKind, AlertDetails)>, DbError> {
    if due.kind == DELETED.as_str() {
        let on = db.utc_date(due.raised_at)?;
        let alert = DeletionAlert::Deleted { on };
        return Ok(Some((DELETED, AlertDetails::RecordDeletion(alert))));
    }
    if let Some(about_ally) = AllyAlert::stored(db, &due.kind, due.raised_at)? {
        return Ok(Some(about_ally));
    }
    if let Some(switched) = SwitchAlert::stored(db, &due.kind, due.raised_at)? {
        return Ok(Some(switched));
    }
    if due.kind == STAY.as_str() {
        return Ok(Some((STAY, AlertDetails::EndDates(STAY_TEXT.to_owned()))));
    }
    Ok(GENERAL_KINDS
        .iter()
        .find(|(kind, _)| kind.as_str() == due.kind)
        .cloned())
}

/// Whether a message that waited still holds. Only reminders can be overtaken.
fn is_still_right(
    db: &Database,
    kind: AlertKind,
    moderator_id: &str,
    raised_at: u64,
    now: u64,
) -> Result<bool, DbError> {
    match kind {
        KEY_CHECK_DUE => db.key_check_is_due(moderator_id, now),
        REVIEW_MISSED => db.review_reminder_is_due(moderator_id, raised_at, now),
        _ => Ok(true),
    }
}

/// The alert as it is sent again. One about the deletion of a record or a new ally always has its whole text. The others have the same kind, severity and time, without the details that were in it. One about
/// several silent devices still names each.
fn late_alert(
    db: &Database,
    due: &DueAlert,
    kind: AlertKind,
    now: u64,
) -> Result<AlertMessage, DbError> {
    let about_deletion = match kind {
        STARTED => db.deletion_started_alert(&due.user_id, due.raised_at, now)?,
        CALLED_OFF => Some(DeletionAlert::CalledOff),
        _ => None,
    };
    if let Some(alert) = about_deletion {
        return Ok(alert.message(&due.user_id, due.raised_at));
    }
    if kind == AlertKind::Notice(NoticeKind::AllyAwaitsApproval) {
        return Ok(stored_alert(due, kind, &AlertDetails::AllyAwaitsApproval));
    }
    let silence = kind == AlertKind::Event(TamperEventKind::CriticalDeadman);
    let details = if silence && due.device_id == SEVERAL_DEVICES {
        AlertDetails::LateMissing(db.devices_reported_missing_at(&due.user_id, due.raised_at)?)
    } else {
        AlertDetails::Late {
            heard_since: silence.then_some(due.heard_since),
        }
    };
    Ok(stored_alert(due, kind, &details))
}

fn stored_alert(due: &DueAlert, kind: AlertKind, details: &AlertDetails) -> AlertMessage {
    AlertMessage::new(
        due.severity,
        kind,
        due.device_id.clone(),
        due.user_id.clone(),
        due.raised_at,
        details,
    )
}
