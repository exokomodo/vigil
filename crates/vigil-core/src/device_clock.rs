//! The clock of an enrolled device: a [`ClockGuard`], and where on the monotonic clock the server's time was
//! placed.

use serde::{Deserialize, Serialize};

use crate::clock::{ClockGuard, ClockHealth, DEFAULT_MAX_WALL_DRIFT_SECS};

/// Trusted time on a device, from its enrollment or its last start on.
///
/// Every reading of the monotonic clock has to come from the same clock. When that clock starts again, as after a
/// reboot, the device goes on with [`DeviceClock::resume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceClock {
    guard: ClockGuard,
    /// When the server was asked for the time in use, on the monotonic clock.
    asked_at: u64,
    /// Where on the monotonic clock that time was placed.
    placed_at: u64,
    /// Whether the server has said what time it is since the clock was started.
    confirmed: bool,
}

impl DeviceClock {
    /// Start from the server's signed time, for a device that enrolls. [`Self::anchor`] has to follow.
    #[must_use]
    pub fn at_enrollment(server_unix_ts: u64, asked_at: u64) -> Self {
        Self::start(server_unix_ts, asked_at, server_unix_ts)
    }

    /// Start from the wall clock, which is all there is after a restart until the server answers. The clock counts
    /// as tampered with if that is behind `high_water_unix_ts`, the latest trusted time that was saved.
    #[must_use]
    pub fn resume(wall_unix_ts: u64, monotonic_secs: u64, high_water_unix_ts: u64) -> Self {
        Self::start(wall_unix_ts, monotonic_secs, high_water_unix_ts)
    }

    fn start(unix_ts: u64, monotonic_secs: u64, high_water_unix_ts: u64) -> Self {
        Self {
            guard: ClockGuard::new(unix_ts, monotonic_secs, high_water_unix_ts),
            asked_at: monotonic_secs,
            placed_at: monotonic_secs,
            confirmed: false,
        }
    }

    /// Latest trusted time, which the device has to save.
    #[must_use]
    pub const fn high_water_unix_ts(&self) -> u64 {
        self.guard.high_water_unix_ts()
    }

    /// Whether the server has said what time it is since the clock was started.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// What the device reports as `clock_verified`: the server confirmed the time, and the last look found no
    /// tampering.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.confirmed && !self.guard.is_fail_closed()
    }

    /// Look at both clocks. Once tampering is found, it stays until the server's next answer.
    pub fn check(&mut self, monotonic_secs: u64, wall_unix_ts: u64) -> ClockHealth {
        self.guard
            .sample(self.reading(monotonic_secs), wall_unix_ts)
    }

    /// Look at both clocks between two heartbeats. Only a wall clock that is far off is remembered, so that the next
    /// [`Self::check`] finds it even if it was set right again by then.
    pub fn peek(&mut self, monotonic_secs: u64, wall_unix_ts: u64) -> ClockHealth {
        let mut guard = self.guard.clone();
        let health = guard.sample(self.reading(monotonic_secs), wall_unix_ts);
        if health.is_tampered()
            && wall_unix_ts.abs_diff(health.trusted_now()) > DEFAULT_MAX_WALL_DRIFT_SECS
        {
            self.guard = guard;
        }
        health
    }

    /// Set trusted time to `server_unix_ts`, which the server signed in answer to a request made at `asked_at`.
    /// `answered_after_secs` are the whole seconds until the answer was there.
    ///
    /// Clocks are read in whole seconds. Anchored at `asked_at`, trusted time could therefore run ahead of the
    /// server by a second and more, and the next honest server time would look like a rollback. The anchor is
    /// placed at the first whole second after the answer instead, so trusted time is never ahead of the server.
    ///
    /// A time before the trusted time at `asked_at` is not taken over: it was signed before the request, or the
    /// server's clock went back. The clock then counts as tampered with, with
    /// [`crate::ClockTamperReason::TrustedTimeRegression`], until a later time arrives.
    pub fn anchor(
        &mut self,
        server_unix_ts: u64,
        asked_at: u64,
        answered_after_secs: u64,
        wall_unix_ts: u64,
    ) -> ClockHealth {
        // Brings the latest trusted time up to the moment of the request. The rest of this look does not matter,
        // because the server's time settles it.
        let _ = self.check(asked_at, wall_unix_ts);
        let placed_at = asked_at
            .saturating_add(answered_after_secs)
            .saturating_add(2);
        self.confirmed = true;
        if server_unix_ts >= self.high_water_unix_ts() {
            self.asked_at = asked_at;
            self.placed_at = placed_at;
        }
        self.guard
            .resync_server_time(server_unix_ts, placed_at, wall_unix_ts)
    }

    fn reading(&self, monotonic_secs: u64) -> u64 {
        // A reading taken after the server was asked is no regression, even if the anchor lies a moment ahead of it.
        if monotonic_secs >= self.asked_at {
            monotonic_secs.max(self.placed_at)
        } else {
            monotonic_secs
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockTamperReason;

    const NOW: u64 = 1_797_532_800;

    fn enrolled() -> DeviceClock {
        let mut clock = DeviceClock::at_enrollment(NOW, 100);
        assert!(!clock.is_verified());
        assert!(!clock.anchor(NOW, 100, 0, NOW).is_tampered());
        clock
    }

    #[test]
    fn trusted_time_never_runs_ahead_of_the_server() {
        let mut clock = enrolled();
        assert!(clock.is_verified());
        assert_eq!(clock.check(101, NOW + 1).trusted_now(), NOW);
        assert_eq!(clock.check(160, NOW + 60).trusted_now(), NOW + 58);
        // The answer took 5 seconds, and the server read its clock at the end of them.
        let health = clock.anchor(NOW + 65, 160, 5, NOW + 60);
        assert_eq!(health.trusted_now(), NOW + 65);
        assert!(!clock.check(166, NOW + 66).is_tampered());
    }

    #[test]
    fn a_time_signed_before_the_request_is_refused() {
        // Without a look at the clock since the last answer, and with one.
        for look in [false, true] {
            let mut clock = enrolled();
            if look {
                assert!(!clock.check(700, NOW + 600).is_tampered());
            }
            let health = clock.anchor(NOW + 60, 700, 0, NOW + 600);
            assert!(matches!(
                health,
                ClockHealth::Tampered {
                    reason: ClockTamperReason::TrustedTimeRegression,
                    ..
                }
            ));
            assert!(!clock.is_verified());
            assert_eq!(clock.high_water_unix_ts(), NOW + 598);
            // Time goes on from the last good answer, and the next one settles it.
            assert_eq!(clock.check(760, NOW + 660).trusted_now(), NOW + 658);
            assert!(!clock.anchor(NOW + 660, 760, 0, NOW + 660).is_tampered());
            assert!(clock.is_verified());
        }
    }

    #[test]
    fn a_changed_wall_clock_is_found_and_stays_until_the_server_answers() {
        let mut clock = enrolled();
        assert!(clock.check(160, NOW - 3_600).is_tampered());
        assert!(!clock.is_verified());
        assert!(clock.check(220, NOW + 120).is_tampered());
        assert!(!clock.anchor(NOW + 180, 280, 0, NOW + 180).is_tampered());
        assert!(clock.is_verified());
    }

    #[test]
    fn a_peek_remembers_only_a_clock_that_is_far_off() {
        let mut clock = enrolled();
        assert!(clock.peek(160, NOW + 7_200).is_tampered());
        assert!(clock.check(170, NOW + 70).is_tampered());

        let mut clock = enrolled();
        assert!(!clock.check(160, NOW + 60).is_tampered());
        assert!(clock.peek(170, NOW + 50).is_tampered());
        assert!(!clock.check(180, NOW + 80).is_tampered());
    }

    #[test]
    fn after_a_restart_only_the_server_verifies_the_time() {
        let mut clock = DeviceClock::resume(NOW + 60, 5, NOW);
        assert!(!clock.check(6, NOW + 61).is_tampered());
        assert!(!clock.is_verified());
        assert!(!clock.anchor(NOW + 62, 7, 0, NOW + 62).is_tampered());
        assert!(clock.is_verified());

        let mut clock = DeviceClock::resume(NOW - 60, 5, NOW);
        assert!(clock.check(6, NOW - 59).is_tampered());
    }

    #[test]
    fn a_monotonic_clock_that_started_again_is_found() {
        let mut clock = enrolled();
        assert!(clock.check(12, NOW + 60).is_tampered());
    }
}
