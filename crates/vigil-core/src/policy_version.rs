//! How far the version of a policy may be above the last one.
//!
//! The server and `vigilctl` check this before a policy is stored or signed. A device does not.

/// Every version up to this one may follow any other. It leaves room for versions that are dates or
/// times, such as `20261226`, `20261226143000` or a Unix time in milliseconds.
pub const FREE_POLICY_VERSIONS: u64 = 100_000_000_000_000;

/// How far a version may be above the last one, or above [`FREE_POLICY_VERSIONS`] if that is higher.
pub const MAX_POLICY_VERSION_STEP: u64 = 1_000_000;

/// The version of a policy is too far above the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("policy version {version} is too high: the next one may be at most {highest}")]
pub struct PolicyVersionTooHigh {
    /// The version that is refused.
    pub version: u64,
    /// The highest one that is accepted now.
    pub highest: u64,
}

/// Check that `version` is not far above `last`, the highest version so far, or `None` if there is none.
///
/// # Errors
///
/// Returns [`PolicyVersionTooHigh`] if it is. Whether `version` is higher than `last` is not checked.
pub fn check_policy_version_step(
    version: u64,
    last: Option<u64>,
) -> Result<(), PolicyVersionTooHigh> {
    let highest = last
        .unwrap_or(0)
        .max(FREE_POLICY_VERSIONS)
        .saturating_add(MAX_POLICY_VERSION_STEP);
    if version > highest {
        return Err(PolicyVersionTooHigh { version, highest });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_dates_and_times_may_follow_any_version() {
        for version in [
            1,
            2,
            20_261_226,
            202_612_261_430,
            20_261_226_143_000,
            1_797_600_000,
            1_797_600_000_000,
        ] {
            for last in [None, Some(1), Some(20_261_225_120_000)] {
                assert_eq!(check_policy_version_step(version, last), Ok(()));
            }
        }
    }

    #[test]
    fn a_version_far_above_the_last_one_is_refused() {
        let highest = FREE_POLICY_VERSIONS + MAX_POLICY_VERSION_STEP;
        for last in [None, Some(0), Some(7), Some(FREE_POLICY_VERSIONS)] {
            assert_eq!(check_policy_version_step(highest, last), Ok(()));
            for version in [highest + 1, u64::MAX] {
                let refused = PolicyVersionTooHigh { version, highest };
                assert_eq!(check_policy_version_step(version, last), Err(refused));
            }
        }
        // From there on, the last version counts.
        let next = highest + MAX_POLICY_VERSION_STEP;
        assert_eq!(check_policy_version_step(next, Some(highest)), Ok(()));
        assert!(check_policy_version_step(next + 1, Some(highest)).is_err());
        assert_eq!(check_policy_version_step(u64::MAX, Some(u64::MAX)), Ok(()));
    }
}
