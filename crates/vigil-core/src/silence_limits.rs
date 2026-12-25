//! How long a policy may let a device be silent.
//!
//! The server refuses a policy outside these limits, and `vigilctl` will not sign one. For a policy
//! stored before the limits existed, the server uses the limit instead.

use crate::policy::EnforcementConfig;

/// Longest `heartbeat_grace_sec` (24 hours), as long as a travel window allows. A longer trip needs a
/// travel window, which a moderator grants for a limited time.
pub const MAX_HEARTBEAT_GRACE_SECS: u64 = 86_400;

/// Longest `heartbeat_interval_sec` (1 hour). Silence is recorded only when it exceeds the interval.
pub const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 3_600;

/// Why a policy is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SilenceLimitError {
    /// `heartbeat_grace_sec` is above [`MAX_HEARTBEAT_GRACE_SECS`].
    #[error("heartbeat_grace_sec may be at most {MAX_HEARTBEAT_GRACE_SECS} seconds")]
    GraceTooLong,

    /// `heartbeat_interval_sec` is above [`MAX_HEARTBEAT_INTERVAL_SECS`].
    #[error("heartbeat_interval_sec may be at most {MAX_HEARTBEAT_INTERVAL_SECS} seconds")]
    IntervalTooLong,
}

/// Check how long `enforcement` lets a device be silent.
///
/// # Errors
///
/// Returns [`SilenceLimitError`] if the grace or the interval is too long.
pub const fn check_silence_limits(
    enforcement: &EnforcementConfig,
) -> Result<(), SilenceLimitError> {
    if enforcement.heartbeat_grace_sec > MAX_HEARTBEAT_GRACE_SECS {
        return Err(SilenceLimitError::GraceTooLong);
    }
    if enforcement.heartbeat_interval_sec > MAX_HEARTBEAT_INTERVAL_SECS {
        return Err(SilenceLimitError::IntervalTooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StarterProfileKind, build_starter_policy};

    #[test]
    fn a_policy_is_accepted_at_the_limits_and_refused_above_them() {
        let enforcement = |grace, interval| EnforcementConfig {
            heartbeat_grace_sec: grace,
            heartbeat_interval_sec: interval,
            ..EnforcementConfig::default()
        };
        let (grace, interval) = (MAX_HEARTBEAT_GRACE_SECS, MAX_HEARTBEAT_INTERVAL_SECS);
        let check = |grace, interval| check_silence_limits(&enforcement(grace, interval));
        assert_eq!(check(grace, interval), Ok(()));
        assert_eq!(
            check(grace + 1, interval),
            Err(SilenceLimitError::GraceTooLong)
        );
        assert_eq!(
            check(grace, interval + 1),
            Err(SilenceLimitError::IntervalTooLong)
        );
    }

    #[test]
    fn every_starter_profile_is_inside_the_limits() {
        for kind in [
            StarterProfileKind::Standard,
            StarterProfileKind::Strict,
            StarterProfileKind::Focus,
        ] {
            let policy = build_starter_policy(kind, "pol", "usr", None, 0, 1);
            assert_eq!(check_silence_limits(&policy.enforcement), Ok(()));
        }
    }
}
