//! The clock of an enrolled device: a [`ClockGuard`], and where on the monotonic clock the server's time was
//! placed.

use serde::{Deserialize, Serialize};

use crate::clock::{ClockGuard, ClockHealth, DEFAULT_MAX_WALL_DRIFT_SECS};

/// How far behind the end of the request [`DeviceClock::anchor`] places the server's time. Trusted time stands still
/// for that long after an answer.
pub(crate) const ANCHOR_MARGIN_SECS: u64 = 2;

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
    /// Latest trusted time that goes back to an answer of the server, from before the clock was started.
    confirmed_before: u64,
}

/// What [`DeviceClock::anchor`] did with the server's time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchored {
    /// What the clock says now.
    pub health: ClockHealth,
    /// By how many seconds the server's time set trusted time back. That happens only with the first answer after a
    /// restart, if the wall clock was ahead. Whatever was begun by trusted time and is to end later has to end this
    /// much sooner, or the change would lengthen it.
    pub set_back_secs: u64,
}

impl DeviceClock {
    /// Start from the server's signed time, for a device that enrolls. [`Self::anchor`] has to follow.
    #[must_use]
    pub fn at_enrollment(server_unix_ts: u64, asked_at: u64) -> Self {
        Self::start(server_unix_ts, asked_at, server_unix_ts, server_unix_ts)
    }

    /// Start from the wall clock, which is all there is after a restart until the server answers. The clock counts
    /// as tampered with if that is behind `high_water_unix_ts`, the latest trusted time that was saved.
    /// `confirmed_unix_ts` is what [`Self::confirmed_unix_ts`] said then. The server's first answer must not be
    /// older than that.
    #[must_use]
    pub fn resume(
        wall_unix_ts: u64,
        monotonic_secs: u64,
        high_water_unix_ts: u64,
        confirmed_unix_ts: u64,
    ) -> Self {
        Self::start(
            wall_unix_ts,
            monotonic_secs,
            high_water_unix_ts.max(confirmed_unix_ts),
            confirmed_unix_ts,
        )
    }

    fn start(
        unix_ts: u64,
        monotonic_secs: u64,
        high_water_unix_ts: u64,
        confirmed_before: u64,
    ) -> Self {
        Self {
            guard: ClockGuard::new(unix_ts, monotonic_secs, high_water_unix_ts),
            asked_at: monotonic_secs,
            placed_at: monotonic_secs,
            confirmed: false,
            confirmed_before,
        }
    }

    /// Latest trusted time, which the device has to save. Until the server has answered, it can come from the wall
    /// clock alone.
    #[must_use]
    pub const fn high_water_unix_ts(&self) -> u64 {
        self.guard.high_water_unix_ts()
    }

    /// Latest trusted time that goes back to an answer of the server, which the device has to save as well.
    #[must_use]
    pub const fn confirmed_unix_ts(&self) -> u64 {
        if self.confirmed {
            self.guard.high_water_unix_ts()
        } else {
            self.confirmed_before
        }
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
    ///
    /// After a restart, trusted time comes from the wall clock, which may be ahead of the server. The first answer is
    /// therefore compared with [`Self::confirmed_unix_ts`] only, and can set trusted time back.
    pub fn anchor(
        &mut self,
        server_unix_ts: u64,
        asked_at: u64,
        answered_after_secs: u64,
        wall_unix_ts: u64,
    ) -> Anchored {
        // Brings the latest trusted time up to the moment of the request. The rest of this look does not matter,
        // because the server's time settles it.
        let _ = self.check(asked_at, wall_unix_ts);
        let answered_at = asked_at.saturating_add(answered_after_secs);
        let placed_at = answered_at.saturating_add(ANCHOR_MARGIN_SECS);
        let mut set_back_secs = 0;
        if !self.confirmed && server_unix_ts >= self.confirmed_before {
            let before = self
                .guard
                .clone()
                .sample(self.reading(answered_at), wall_unix_ts);
            set_back_secs = before.trusted_now().saturating_sub(server_unix_ts);
            self.guard = ClockGuard::new(server_unix_ts, placed_at, server_unix_ts);
        }
        if server_unix_ts >= self.high_water_unix_ts() {
            self.confirmed = true;
            self.asked_at = asked_at;
            self.placed_at = placed_at;
        }
        Anchored {
            health: self
                .guard
                .resync_server_time(server_unix_ts, placed_at, wall_unix_ts),
            set_back_secs,
        }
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
        assert!(!clock.anchor(NOW, 100, 0, NOW).health.is_tampered());
        clock
    }

    #[test]
    fn trusted_time_never_runs_ahead_of_the_server() {
        let mut clock = enrolled();
        assert!(clock.is_verified());
        assert_eq!(clock.check(101, NOW + 1).trusted_now(), NOW);
        assert_eq!(clock.check(160, NOW + 60).trusted_now(), NOW + 58);
        // The answer took 5 seconds, and the server read its clock at the end of them.
        let health = clock.anchor(NOW + 65, 160, 5, NOW + 60).health;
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
            let anchored = clock.anchor(NOW + 60, 700, 0, NOW + 600);
            assert_eq!(anchored.set_back_secs, 0);
            assert!(matches!(
                anchored.health,
                ClockHealth::Tampered {
                    reason: ClockTamperReason::TrustedTimeRegression,
                    ..
                }
            ));
            assert!(!clock.is_verified());
            assert_eq!(clock.high_water_unix_ts(), NOW + 598);
            // Time goes on from the last good answer, and the next one settles it.
            assert_eq!(clock.check(760, NOW + 660).trusted_now(), NOW + 658);
            let anchored = clock.anchor(NOW + 660, 760, 0, NOW + 660);
            assert!(!anchored.health.is_tampered());
            assert!(clock.is_verified());
        }
    }

    #[test]
    fn a_changed_wall_clock_is_found_and_stays_until_the_server_answers() {
        let mut clock = enrolled();
        assert!(clock.check(160, NOW - 3_600).is_tampered());
        assert!(!clock.is_verified());
        assert!(clock.check(220, NOW + 120).is_tampered());
        let anchored = clock.anchor(NOW + 180, 280, 0, NOW + 180);
        assert!(!anchored.health.is_tampered());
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
        let mut clock = DeviceClock::resume(NOW + 60, 5, NOW, NOW);
        assert!(!clock.check(6, NOW + 61).is_tampered());
        assert!(!clock.is_verified());
        let anchored = clock.anchor(NOW + 62, 7, 0, NOW + 62);
        assert!(!anchored.health.is_tampered());
        assert_eq!(anchored.set_back_secs, 0);
        assert!(clock.is_verified());

        let mut clock = DeviceClock::resume(NOW - 60, 5, NOW, NOW);
        assert!(clock.check(6, NOW - 59).is_tampered());
    }

    #[test]
    fn the_first_answer_after_a_restart_sets_a_fast_wall_clock_right() {
        // A few seconds ahead is no tampering, and a day ahead is.
        for (ahead, tampered) in [(30, false), (86_400, true)] {
            let wall = NOW + 60 + ahead;
            let mut clock = DeviceClock::resume(wall, 5, NOW, NOW);
            assert!(!clock.check(10, wall + 5).is_tampered());
            // What is saved until then cannot make the server's time look old, not even after another restart.
            assert_eq!(clock.high_water_unix_ts(), wall + 5);
            assert_eq!(clock.confirmed_unix_ts(), NOW);
            let mut clock = DeviceClock::resume(
                wall + 10,
                3,
                clock.high_water_unix_ts(),
                clock.confirmed_unix_ts(),
            );

            let anchored = clock.anchor(NOW + 71, 4, 1, wall + 11);
            assert_eq!(anchored.health.is_tampered(), tampered);
            assert_eq!(anchored.health.trusted_now(), NOW + 71);
            assert_eq!(anchored.set_back_secs, ahead + 1);
            assert_eq!(clock.confirmed_unix_ts(), NOW + 71);
            assert_eq!(clock.high_water_unix_ts(), NOW + 71);
            // From now on, only the server's time counts, and the wall clock may be set right.
            assert_eq!(clock.check(67, NOW + 131).trusted_now(), NOW + 131);
            let next = clock.anchor(NOW + 132, 67, 0, NOW + 132);
            assert!(!next.health.is_tampered());
            assert_eq!(next.set_back_secs, 0);
            assert!(clock.is_verified());
        }
    }

    #[test]
    fn swapped_values_at_a_restart_still_show_a_wall_clock_that_is_behind() {
        for (high_water, confirmed) in [(NOW + 100, NOW), (NOW, NOW + 100)] {
            let mut clock = DeviceClock::resume(NOW + 50, 5, high_water, confirmed);
            assert_eq!(clock.high_water_unix_ts(), NOW + 100);
            assert!(clock.check(6, NOW + 51).is_tampered());
        }
    }

    #[test]
    fn an_old_answer_after_a_restart_is_refused_until_a_good_one_comes() {
        for wall in [NOW + 90, NOW - 90] {
            let mut clock = DeviceClock::resume(wall, 5, NOW, NOW);
            let refused = clock.anchor(NOW - 1, 6, 0, wall + 1);
            assert!(refused.health.is_tampered());
            assert_eq!(refused.set_back_secs, 0);
            assert!(!clock.is_confirmed());
            assert!(clock.high_water_unix_ts() >= NOW);
            assert_eq!(clock.confirmed_unix_ts(), NOW);
            let good = clock.anchor(NOW + 62, 7, 0, NOW + 62);
            assert!(!good.health.is_tampered());
            // Once the server has answered, that answer is the oldest time that counts.
            assert!(clock.anchor(NOW + 61, 8, 0, NOW + 63).health.is_tampered());
        }
    }

    #[test]
    fn a_monotonic_clock_that_started_again_is_found() {
        let mut clock = enrolled();
        assert!(clock.check(12, NOW + 60).is_tampered());
    }
}
