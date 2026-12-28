//! When heartbeats and ended credentials are deleted. [`crate::usage`] does the same for time in apps.

use crate::AppState;
use crate::db::DbError;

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
    state
        .db
        .delete_heartbeats_before(state.clock.now_unix_ts().saturating_sub(kept_secs))
}

/// Delete credentials that ended more than [`ENDED_CREDENTIAL_DAYS`] ago. Returns how many were deleted.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn prune_ended_credentials(state: &AppState) -> Result<usize, DbError> {
    let kept_secs = u64::from(ENDED_CREDENTIAL_DAYS) * SECS_PER_DAY;
    state
        .db
        .delete_credentials_ended_before(state.clock.now_unix_ts().saturating_sub(kept_secs))
}
