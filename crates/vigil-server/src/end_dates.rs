//! When data is deleted because of its age, and how everybody hears of a shorter time.
//!
//! The operator gives a number of days for time in apps, for heartbeats and for entries: events, check-ins, answered
//! requests and suggestions, and most of the log. A longer time applies at once. A shorter one applies [`NOTICE_SECS`]
//! after the server first saw it, and every person and every ally is told. Time in which the server was off does not count.
//! After the update of a server whose data had no end, the first value is a shorter time as well.
//!
//! The database has the time that applies, and only that one counts. So a restart in between changes nothing.
//!
//! A [hold](crate::holds) stops all of it for the person it is about.

use crate::AppState;
use crate::alert_retries::send_again;
use crate::db::{DbError, KeptData, KeptTime, TimeChange};
use crate::end_date_alerts::{EndDateMail, SHORTER, STAY, WARNING, shorter_text};
use crate::notify::ABOUT_NOTHING;
use crate::record_deletion::{WAIT_SECS, mail};
use crate::usage::prune_usage;

pub(crate) const SECS_PER_DAY: u64 = 86_400;

/// How long before a shorter time applies everybody is told (14 days), as before the deletion of a whole record.
pub const NOTICE_SECS: u64 = WAIT_SECS;

/// Days that heartbeats are kept if the operator does not say.
pub const DEFAULT_HEARTBEAT_RETENTION_DAYS: u32 = 90;

/// The fewest days that an operator can choose for heartbeats.
pub const MIN_HEARTBEAT_RETENTION_DAYS: u32 = 30;

/// Days that events, check-ins, answered requests and log entries are kept if the operator does not say.
pub const DEFAULT_ENTRY_RETENTION_DAYS: u32 = 365;

/// The fewest days that an operator can choose for them.
pub const MIN_ENTRY_RETENTION_DAYS: u32 = 180;

/// Days that a session, sign-in code, enrollment token or setup token is kept after it ended.
pub const ENDED_CREDENTIAL_DAYS: u32 = 30;

impl AppState {
    /// The days that the operator gives for `data`. [`Self::days_kept`] has those that apply.
    #[must_use]
    pub fn wanted_days(&self, data: KeptData) -> u32 {
        match data {
            KeptData::TimeInApps => self.usage_retention_days,
            KeptData::Heartbeats => self.heartbeat_retention_days,
            KeptData::Entries => self.entry_retention_days,
        }
    }

    /// The days that `data` is kept now, or `None` while it has no end.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing may be deleted then.
    pub fn days_kept(&self, data: KeptData) -> Result<Option<u32>, DbError> {
        self.db.kept_days(data, self.wanted_days(data))
    }
}

/// Compare the days that the operator gives with those that apply, and tell everybody about a shorter time or that one does
/// not come after all.
///
/// Call it only if it is recorded how long the server was off. Otherwise nobody knows whether the 14 days are over.
///
/// # Errors
///
/// Returns [`DbError`] on failure. Nothing has changed then.
pub fn take_over_end_dates(state: &AppState) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    let (is_shorter, stays, (channels, addresses), times) = state.db.in_transaction(|tx| {
        let mut changes = Vec::new();
        for data in KeptData::ALL {
            changes.push(tx.take_over_kept_days(data, state.wanted_days(data), now)?);
        }
        let is_shorter = changes.contains(&TimeChange::Announced);
        let stays = changes.contains(&TimeChange::Dropped);
        let told = if is_shorter || stays {
            tx.everybody_to_tell()?
        } else {
            Default::default()
        };
        // In the same transaction, so that no time gets shorter without the messages about it.
        for (kind, is_due) in [(SHORTER, is_shorter), (STAY, stays)] {
            for channel_id in told.0.iter().filter(|_| is_due) {
                tx.queue_first_attempt(channel_id, ABOUT_NOTHING, kind, WARNING, now)?;
            }
        }
        Ok::<_, DbError>((is_shorter, stays, told, tx.kept_times(now)?))
    })?;
    if !is_shorter && !stays {
        return Ok(());
    }
    if !channels.is_empty()
        && let Err(err) = send_again(state)
    {
        tracing::error!(error = %err, "messages about end dates not sent yet");
    }
    let mut mails = Vec::new();
    if stays {
        mails.push(EndDateMail::Stay);
    }
    if is_shorter && let Some(text) = shorter_times_text(state, &times)? {
        tracing::warn!(
            "a shorter time for how long data is kept applies in 14 days, and everybody is told"
        );
        mails.push(EndDateMail::Shorter(text));
    }
    for address in addresses {
        for text in &mails {
            mail(state, address.clone(), (text.subject(), text.body()));
        }
    }
    Ok(())
}

/// What the shorter times are that wait, or `None` if none does.
pub(crate) fn shorter_times_text(
    state: &AppState,
    times: &[KeptTime],
) -> Result<Option<String>, DbError> {
    let mut waiting = Vec::new();
    for time in times {
        if let Some(next) = time.next {
            waiting.push((time.data, next.days, state.db.utc_date(next.from)?));
        }
    }
    Ok((!waiting.is_empty()).then(|| shorter_text(&waiting)))
}

/// Delete heartbeats that are older than the time that applies. Returns how many were deleted.
///
/// None is deleted that [the cross-checks](crate::cross_check::sweep) still look at.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn prune_heartbeats(state: &AppState) -> Result<usize, DbError> {
    let Some(days) = state.days_kept(KeptData::Heartbeats)? else {
        return Ok(0);
    };
    let kept_secs = (u64::from(days) * SECS_PER_DAY).max(state.cross_check_rules.lookback_secs());
    let now = state.clock.now_unix_ts();
    state
        .db
        .delete_heartbeats_before(now.saturating_sub(kept_secs), now)
}

/// Delete events, check-ins, answered requests and suggestions, and log entries that are older than the time that applies.
/// Returns whether it was time, which is once a day.
///
/// # Errors
///
/// Returns [`DbError`] on failure. Nothing is deleted then.
pub fn prune_entries(state: &AppState) -> Result<bool, DbError> {
    let Some(days) = state.days_kept(KeptData::Entries)? else {
        return Ok(false);
    };
    let now = state.clock.now_unix_ts();
    let cutoff = now.saturating_sub(u64::from(days) * SECS_PER_DAY);
    state
        .db
        .delete_entries_before(cutoff, &state.server_keypair, now)
}

/// Delete credentials that ended more than [`ENDED_CREDENTIAL_DAYS`] ago. Returns how many were deleted.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn prune_ended_credentials(state: &AppState) -> Result<usize, DbError> {
    let kept_secs = u64::from(ENDED_CREDENTIAL_DAYS) * SECS_PER_DAY;
    let now = state.clock.now_unix_ts();
    state
        .db
        .delete_credentials_ended_before(now.saturating_sub(kept_secs), now)
}

/// Delete everything whose end date has come, and what only a [hold](crate::holds) kept until now. Returns whether all
/// of it worked. A failure is logged, and the part that failed deleted nothing.
pub fn delete_on_schedule(state: &AppState) -> bool {
    let now = state.clock.now_unix_ts();
    let mut all_done = true;
    for (what, result) in [
        ("old usage", prune_usage(state)),
        ("old heartbeats", prune_heartbeats(state)),
        ("old entries", prune_entries(state).map(usize::from)),
        (
            "ended sessions, codes and tokens",
            prune_ended_credentials(state),
        ),
        ("the times of old uses", state.db.forget_use_times(now)),
        ("rows that a hold kept", state.db.delete_kept_rows(now)),
    ] {
        if let Err(err) = result {
            all_done = false;
            tracing::error!(what, error = %err, "deleting on schedule failed, so none of it was deleted");
        }
    }
    all_done
}
