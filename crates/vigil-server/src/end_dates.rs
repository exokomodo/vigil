//! When heartbeats and ended credentials are deleted. [`crate::usage`] does the same for time in apps.
//!
//! A [hold](crate::holds) stops all of it for the person it is about.

use crate::AppState;
use crate::db::DbError;
use crate::usage::prune_usage;

const SECS_PER_DAY: u64 = 86_400;

/// Days that heartbeats are kept if the operator does not say.
pub const DEFAULT_HEARTBEAT_RETENTION_DAYS: u32 = 90;

/// The fewest days that an operator can choose.
pub const MIN_HEARTBEAT_RETENTION_DAYS: u32 = 30;

/// Days that a session, sign-in code, enrollment token or setup token is kept after it ended.
pub const ENDED_CREDENTIAL_DAYS: u32 = 30;

/// Delete heartbeats that are older than the retention period. Returns how many were deleted.
///
/// None is deleted that [the cross-checks](crate::cross_check::sweep) still look at.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn prune_heartbeats(state: &AppState) -> Result<usize, DbError> {
    let kept_secs = (u64::from(state.heartbeat_retention_days) * SECS_PER_DAY)
        .max(state.cross_check_rules.lookback_secs());
    let now = state.clock.now_unix_ts();
    state
        .db
        .delete_heartbeats_before(now.saturating_sub(kept_secs), now)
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
