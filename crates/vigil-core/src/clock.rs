//! Monotonic clock-tamper detection state machine.
//!
//! Devices must never rely solely on mutable wall-clock time (`CLOCK_REALTIME`)
//! for `UnlockGrant` expiration or schedule/curfew enforcement. Instead, they anchor
//! server-signed timestamps against a monotonic clock and track a persisted
//! high-water mark across reboots.

use serde::{Deserialize, Serialize};

/// Default maximum permitted drift between wall-clock time and monotonic-anchored
/// trusted time before flagging clock tampering (5 minutes per Design 0001).
pub const DEFAULT_MAX_WALL_DRIFT_SECS: u64 = 300;

/// Specific reason why clock integrity verification flagged tampering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockTamperReason {
    /// Observed wall-clock time moved backwards relative to the persisted high-water mark
    /// or the previous wall-clock reading.
    WallClockMovedBackwards,
    /// Observed monotonic counter moved backwards relative to the active anchor (e.g., unanchored reboot).
    MonotonicRegression,
    /// Observed wall-clock time diverged from monotonic-anchored server time beyond the allowed threshold.
    WallDriftExceeded {
        /// Absolute difference in seconds between wall-clock time and trusted time.
        drift_secs: u64,
    },
    /// Computed trusted time moved backwards relative to the persisted high-water mark.
    TrustedTimeRegression,
}

/// Result of evaluating a `(monotonic_now_secs, wall_now_unix_ts)` sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockHealth {
    /// Clock readings are consistent with the server anchor and monotonic progression.
    Verified {
        /// Monotonic-anchored trusted Unix timestamp in seconds.
        trusted_now: u64,
    },
    /// Clock tampering or drift was detected; enforcement must fail closed on grants and curfews.
    Tampered {
        /// Classification of the detected anomaly.
        reason: ClockTamperReason,
        /// Best monotonic-anchored trusted Unix timestamp (clamped to `high_water_unix_ts`).
        trusted_now: u64,
        /// The untrusted wall-clock timestamp that triggered the detection.
        detected_wall_ts: u64,
    },
}

impl ClockHealth {
    /// Returns the trusted timestamp carried by this health reading.
    #[must_use]
    pub const fn trusted_now(&self) -> u64 {
        match *self {
            Self::Verified { trusted_now } | Self::Tampered { trusted_now, .. } => trusted_now,
        }
    }

    /// The metadata of the `CLOCK_TAMPER` event that reports this reading, or `None` if it is verified.
    #[must_use]
    pub fn tamper_metadata(&self) -> Option<serde_json::Value> {
        match self {
            Self::Verified { .. } => None,
            Self::Tampered {
                reason,
                trusted_now,
                detected_wall_ts,
            } => Some(serde_json::json!({
                "reason": reason,
                "trusted_now": trusted_now,
                "detected_wall_ts": detected_wall_ts,
            })),
        }
    }

    /// Returns `true` if the clock is currently in a tampered / fail-closed state.
    #[must_use]
    pub const fn is_tampered(&self) -> bool {
        matches!(self, Self::Tampered { .. })
    }
}

/// Stateful monotonic clock-tamper detector.
///
/// Once tampering is detected, the guard remains in fail-closed mode (`is_fail_closed() == true`)
/// until [`ClockGuard::resync_server_time`] receives a fresh server-signed timestamp that is
/// non-decreasing relative to `high_water_unix_ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockGuard {
    anchor_server_unix_ts: u64,
    anchor_monotonic_secs: u64,
    high_water_unix_ts: u64,
    last_wall_unix_ts: u64,
    max_wall_drift_secs: u64,
    tampered: bool,
    last_tamper_reason: Option<ClockTamperReason>,
    /// By how much the anchor was behind the high-water mark when [`ClockGuard::follow_back`] placed it there. Trusted
    /// time waits at the mark until the anchor has caught up.
    #[serde(default)]
    behind_secs: u64,
}

impl ClockGuard {
    /// Create a new [`ClockGuard`] anchored at a server-signed timestamp.
    #[must_use]
    pub fn new(server_unix_ts: u64, monotonic_now_secs: u64, persisted_high_water_ts: u64) -> Self {
        let high_water = server_unix_ts.max(persisted_high_water_ts);
        let initially_tampered = server_unix_ts < persisted_high_water_ts;
        Self {
            anchor_server_unix_ts: server_unix_ts,
            anchor_monotonic_secs: monotonic_now_secs,
            high_water_unix_ts: high_water,
            last_wall_unix_ts: server_unix_ts,
            max_wall_drift_secs: DEFAULT_MAX_WALL_DRIFT_SECS,
            tampered: initially_tampered,
            last_tamper_reason: initially_tampered
                .then_some(ClockTamperReason::TrustedTimeRegression),
            behind_secs: 0,
        }
    }

    /// Override the maximum tolerated drift between wall-clock time and trusted time.
    #[must_use]
    pub const fn with_max_wall_drift_secs(mut self, max_wall_drift_secs: u64) -> Self {
        self.max_wall_drift_secs = max_wall_drift_secs;
        self
    }

    /// Returns `true` when the guard is in fail-closed tamper mode.
    #[must_use]
    pub const fn is_fail_closed(&self) -> bool {
        self.tampered
    }

    /// Returns the persisted monotonic high-water Unix timestamp.
    #[must_use]
    pub const fn high_water_unix_ts(&self) -> u64 {
        self.high_water_unix_ts
    }

    /// Returns the most recent tamper reason, if the guard is in tampered state.
    #[must_use]
    pub const fn last_tamper_reason(&self) -> Option<ClockTamperReason> {
        self.last_tamper_reason
    }

    /// Evaluate a new `(monotonic_now_secs, wall_now_unix_ts)` observation.
    ///
    /// Detects:
    /// - Monotonic counter regressions (`monotonic_now_secs < anchor_monotonic_secs`)
    /// - Trusted time regressions relative to `high_water_unix_ts`
    /// - Backwards wall-clock jumps (`wall_now_unix_ts < last_wall_unix_ts` or `< high_water_unix_ts`)
    /// - Excessive forward or backward wall-clock drift (`|wall - trusted| > max_wall_drift_secs`)
    pub fn sample(&mut self, monotonic_now_secs: u64, wall_now_unix_ts: u64) -> ClockHealth {
        let Some(elapsed) = monotonic_now_secs.checked_sub(self.anchor_monotonic_secs) else {
            return self.mark_tampered(
                ClockTamperReason::MonotonicRegression,
                self.high_water_unix_ts,
                wall_now_unix_ts,
            );
        };

        let server_now = self.anchor_server_unix_ts.saturating_add(elapsed);
        let waits = server_now < self.high_water_unix_ts
            && server_now.saturating_add(self.behind_secs) >= self.high_water_unix_ts;
        let computed_trusted = if waits {
            self.high_water_unix_ts
        } else {
            server_now
        };
        if computed_trusted < self.high_water_unix_ts {
            return self.mark_tampered(
                ClockTamperReason::TrustedTimeRegression,
                self.high_water_unix_ts,
                wall_now_unix_ts,
            );
        }

        // Advance the monotonic high-water mark before validating wall-clock readings.
        let prev_high_water = self.high_water_unix_ts;
        self.high_water_unix_ts = computed_trusted;

        // Backwards wall-clock jump check (either relative to last observed wall time
        // or falling behind the previous trusted high-water mark beyond zero tolerance).
        if wall_now_unix_ts < self.last_wall_unix_ts
            || wall_now_unix_ts.saturating_add(self.max_wall_drift_secs) < prev_high_water
        {
            return self.mark_tampered(
                ClockTamperReason::WallClockMovedBackwards,
                computed_trusted,
                wall_now_unix_ts,
            );
        }

        let drift = wall_now_unix_ts.abs_diff(server_now);
        if drift > self.max_wall_drift_secs {
            return self.mark_tampered(
                ClockTamperReason::WallDriftExceeded { drift_secs: drift },
                computed_trusted,
                wall_now_unix_ts,
            );
        }

        self.last_wall_unix_ts = wall_now_unix_ts;

        // Remain fail-closed if already tampered until an authoritative server resync occurs.
        if self.tampered {
            let reason = self
                .last_tamper_reason
                .unwrap_or(ClockTamperReason::WallClockMovedBackwards);
            return ClockHealth::Tampered {
                reason,
                trusted_now: computed_trusted,
                detected_wall_ts: wall_now_unix_ts,
            };
        }

        ClockHealth::Verified {
            trusted_now: computed_trusted,
        }
    }

    /// Re-anchor the clock using a freshly verified server-signed timestamp.
    ///
    /// Clears fail-closed tamper mode only when `server_unix_ts >= high_water_unix_ts`
    /// and the current wall clock is within `max_wall_drift_secs` of `server_unix_ts`.
    pub fn resync_server_time(
        &mut self,
        server_unix_ts: u64,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
    ) -> ClockHealth {
        if server_unix_ts < self.high_water_unix_ts {
            return self.mark_tampered(
                ClockTamperReason::TrustedTimeRegression,
                self.high_water_unix_ts,
                wall_now_unix_ts,
            );
        }

        self.high_water_unix_ts = server_unix_ts;
        self.place_anchor(server_unix_ts, monotonic_now_secs, wall_now_unix_ts)
    }

    /// Re-anchor the clock at a server time that may be before the high-water mark. The caller has to know that the
    /// server signed it just now, and to limit by how much that happens.
    ///
    /// Trusted time does not go back. It waits at the mark until the server's clock has reached it, so nothing that
    /// has ended begins again.
    pub(crate) fn follow_back(
        &mut self,
        server_unix_ts: u64,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
    ) -> ClockHealth {
        self.high_water_unix_ts = self.high_water_unix_ts.max(server_unix_ts);
        self.place_anchor(server_unix_ts, monotonic_now_secs, wall_now_unix_ts)
    }

    /// What the server's clock says at `monotonic_now_secs`, going by the anchor. `None` if the monotonic clock went
    /// back behind it.
    pub(crate) fn server_now(&self, monotonic_now_secs: u64) -> Option<u64> {
        let elapsed = monotonic_now_secs.checked_sub(self.anchor_monotonic_secs)?;
        Some(self.anchor_server_unix_ts.saturating_add(elapsed))
    }

    fn place_anchor(
        &mut self,
        server_unix_ts: u64,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
    ) -> ClockHealth {
        self.anchor_server_unix_ts = server_unix_ts;
        self.anchor_monotonic_secs = monotonic_now_secs;
        self.behind_secs = self.high_water_unix_ts - server_unix_ts;

        let drift = wall_now_unix_ts.abs_diff(server_unix_ts);
        if drift > self.max_wall_drift_secs {
            return self.mark_tampered(
                ClockTamperReason::WallDriftExceeded { drift_secs: drift },
                self.high_water_unix_ts,
                wall_now_unix_ts,
            );
        }

        self.last_wall_unix_ts = wall_now_unix_ts;
        self.tampered = false;
        self.last_tamper_reason = None;

        ClockHealth::Verified {
            trusted_now: self.high_water_unix_ts,
        }
    }

    fn mark_tampered(
        &mut self,
        reason: ClockTamperReason,
        trusted_now: u64,
        detected_wall_ts: u64,
    ) -> ClockHealth {
        self.tampered = true;
        self.last_tamper_reason = Some(reason);
        ClockHealth::Tampered {
            reason,
            trusted_now,
            detected_wall_ts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_monotonic_progression_stays_verified() {
        let mut guard = ClockGuard::new(1_797_532_800, 100, 1_797_532_800);
        assert!(!guard.is_fail_closed());

        let health = guard.sample(700, 1_797_533_410);
        assert_eq!(
            health,
            ClockHealth::Verified {
                trusted_now: 1_797_533_400
            }
        );
        assert!(!guard.is_fail_closed());
        assert_eq!(guard.high_water_unix_ts(), 1_797_533_400);
    }

    #[test]
    fn backwards_wall_clock_jump_triggers_fail_closed() {
        let mut guard = ClockGuard::new(1_797_532_800, 1_000, 1_797_532_800);
        assert_eq!(
            guard.sample(1_060, 1_797_532_860),
            ClockHealth::Verified {
                trusted_now: 1_797_532_860
            }
        );

        // User turns system clock back by 1 hour to prolong an UnlockGrant.
        let health = guard.sample(1_120, 1_797_529_320);
        assert_eq!(
            health,
            ClockHealth::Tampered {
                reason: ClockTamperReason::WallClockMovedBackwards,
                trusted_now: 1_797_532_920,
                detected_wall_ts: 1_797_529_320,
            }
        );
        assert!(guard.is_fail_closed());

        // Even if the user restores the wall clock later, the guard remains fail-closed
        // until an authoritative server resync happens.
        let still_tampered = guard.sample(1_180, 1_797_532_980);
        assert!(still_tampered.is_tampered());
        assert!(guard.is_fail_closed());

        // Resyncing with signed server timestamp clears fail-closed mode.
        let recovered = guard.resync_server_time(1_797_533_000, 1_200, 1_797_533_002);
        assert_eq!(
            recovered,
            ClockHealth::Verified {
                trusted_now: 1_797_533_000
            }
        );
        assert!(!guard.is_fail_closed());
    }

    #[test]
    fn forward_wall_clock_jump_triggers_drift_tamper() {
        let mut guard = ClockGuard::new(1_797_532_800, 50, 1_797_532_800);
        // User jumps wall clock forward +7 days to bypass a curfew.
        let future_wall = 1_797_532_800 + 7 * 86_400;
        let health = guard.sample(60, future_wall);
        assert_eq!(
            health,
            ClockHealth::Tampered {
                reason: ClockTamperReason::WallDriftExceeded {
                    drift_secs: 7 * 86_400 - 10
                },
                trusted_now: 1_797_532_810,
                detected_wall_ts: future_wall,
            }
        );
        assert!(guard.is_fail_closed());
    }

    #[test]
    fn monotonic_regression_across_unanchored_reboot_fails_closed() {
        let mut guard = ClockGuard::new(1_797_532_800, 5_000, 1_797_532_800);
        let health = guard.sample(12, 1_797_532_900);
        assert!(matches!(
            health,
            ClockHealth::Tampered {
                reason: ClockTamperReason::MonotonicRegression,
                ..
            }
        ));
        assert!(guard.is_fail_closed());
    }

    #[test]
    fn persisted_high_water_blocks_server_time_rollback() {
        let mut guard = ClockGuard::new(1_797_532_800, 100, 1_797_535_000);
        assert!(guard.is_fail_closed());
        assert_eq!(
            guard.last_tamper_reason(),
            Some(ClockTamperReason::TrustedTimeRegression)
        );

        let rejected = guard.resync_server_time(1_797_534_000, 200, 1_797_534_000);
        assert!(rejected.is_tampered());
        assert!(guard.is_fail_closed());

        let accepted = guard.resync_server_time(1_797_535_100, 250, 1_797_535_100);
        assert_eq!(
            accepted,
            ClockHealth::Verified {
                trusted_now: 1_797_535_100
            }
        );
        assert!(!guard.is_fail_closed());
    }
}
