//! How long the grants that the server relays may last, and how far ahead they may start.
//!
//! The server refuses a grant outside these limits, and `vigilctl` will not sign one unless it is told
//! to. A device checks only the signature and the validity window, so it honours a longer grant that
//! reaches it some other way.

use crate::policy::{GrantScope, UnlockGrant};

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
pub const fn max_grant_lifetime_secs(scope: &GrantScope) -> u64 {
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
    let max_secs = max_grant_lifetime_secs(&grant.scope);
    if grant.expires_at.saturating_sub(grant.not_before) > max_secs {
        return Err(GrantLimitError::TooLong { max_secs });
    }
    if grant.not_before > now.saturating_add(MAX_START_DELAY_SECS) {
        return Err(GrantLimitError::StartsTooLate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_532_800;

    fn grant(scope: GrantScope, not_before: u64, lifetime: u64) -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_limits".to_owned(),
            device_id: "dev_limits".to_owned(),
            issued_by_moderator_id: "mod_limits".to_owned(),
            scope,
            reason: "test".to_owned(),
            not_before,
            expires_at: not_before + lifetime,
            single_use: false,
        }
    }

    #[test]
    fn each_scope_is_accepted_at_its_maximum_and_refused_above_it() {
        for (scope, days) in [
            (GrantScope::PauseFiltering, 1),
            (GrantScope::CaptivePortalBypass, 1),
            (GrantScope::TravelWindow, 7),
            (GrantScope::Unenroll, 14),
            (GrantScope::AllowDomain("docs.example.test".to_owned()), 30),
            (GrantScope::AllowApp("org.example.app".to_owned()), 30),
        ] {
            let max_secs = days * DAY_SECS;
            assert_eq!(max_grant_lifetime_secs(&scope), max_secs);
            assert_eq!(
                check_grant_limits(&grant(scope.clone(), NOW, max_secs), NOW),
                Ok(())
            );
            assert_eq!(
                check_grant_limits(&grant(scope, NOW, max_secs + 1), NOW),
                Err(GrantLimitError::TooLong { max_secs })
            );
        }
    }

    #[test]
    fn a_grant_may_start_only_so_far_ahead() {
        let latest = NOW + MAX_START_DELAY_SECS;
        let on_time = grant(GrantScope::TravelWindow, latest, 60);
        assert_eq!(check_grant_limits(&on_time, NOW), Ok(()));
        let late = grant(GrantScope::TravelWindow, latest + 1, 60);
        assert_eq!(
            check_grant_limits(&late, NOW),
            Err(GrantLimitError::StartsTooLate)
        );
    }
}
