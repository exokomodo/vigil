//! How long the grants that the server accepts may last, and how far ahead they may start.
//!
//! These are server rules. A device checks only the signature and the validity window, so it honours a
//! longer grant that reaches it some other way.

use vigil_core::{GrantScope, UnlockGrant};

const DAY_SECS: u64 = 86_400;

/// Longest travel window (7 days). It holds off the dead-man's switch, so a longer trip needs another
/// decision by a moderator.
pub const MAX_TRAVEL_WINDOW_SECS: u64 = 7 * DAY_SECS;

/// How far ahead a grant may start (7 days), enough to prepare a trip.
pub const MAX_START_DELAY_SECS: u64 = 7 * DAY_SECS;

/// Why the server does not accept a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantLimitError {
    /// The time from `not_before` to `expires_at` is above the maximum for the scope.
    #[error("a grant with this scope may last at most {max_secs} seconds")]
    TooLong {
        /// Maximum for the scope.
        max_secs: u64,
    },

    /// `not_before` is too far in the future.
    #[error("a grant may start at most {MAX_START_DELAY_SECS} seconds from now")]
    StartsTooLate,
}

/// The longest lifetime that the server accepts for `scope`.
#[must_use]
pub const fn max_lifetime_secs(scope: &GrantScope) -> u64 {
    match scope {
        // The longest pause that an offline code can give.
        GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => DAY_SECS,
        GrantScope::TravelWindow => MAX_TRAVEL_WINDOW_SECS,
        // The longest two-person request, and then a week for a switched-off device to fetch it.
        GrantScope::Unenroll => 14 * DAY_SECS,
        // An exception that is still needed after a month belongs in the policy.
        GrantScope::AllowDomain(_) | GrantScope::AllowApp(_) => 30 * DAY_SECS,
    }
}

/// Check the validity window of `grant` at `now`.
///
/// # Errors
///
/// Returns [`GrantLimitError`] if the grant lasts too long or starts too late.
pub fn check_grant_limits(grant: &UnlockGrant, now: u64) -> Result<(), GrantLimitError> {
    let max_secs = max_lifetime_secs(&grant.scope);
    if grant.expires_at.saturating_sub(grant.not_before) > max_secs {
        return Err(GrantLimitError::TooLong { max_secs });
    }
    if grant.not_before > now.saturating_add(MAX_START_DELAY_SECS) {
        return Err(GrantLimitError::StartsTooLate);
    }
    Ok(())
}
