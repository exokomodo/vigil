//! The clock of an enrolled device: a [`ClockGuard`], and where on the monotonic clock the server's time was
//! placed.

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::clock::{ClockGuard, ClockHealth, DEFAULT_MAX_WALL_DRIFT_SECS};
use crate::protocol::VerifiedHeartbeatAnswer;

/// By how many seconds a device follows its server's clock back, in total and for as long as it is enrolled.
pub const MAX_FOLLOWED_BACK_SECS: u64 = 300;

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
    /// By how many seconds the server's time set trusted time back, or makes it wait. It is set back only by the first
    /// answer after a restart, if the wall clock was ahead. It waits after [`DeviceClock::take_answer`] followed the
    /// server's clock back. Whatever was begun by trusted time and is to end later has to end this much sooner, or the
    /// change would lengthen it.
    pub set_back_secs: u64,
}

/// What a device has to remember about the answers of its server, from its enrollment on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerRecord {
    /// Whether the last answer was signed as the answer to its request.
    #[serde(default)]
    signs_answers: bool,
    /// By how many seconds the clock followed the server's back, in total. It never goes down.
    #[serde(default)]
    followed_back_secs: u64,
}

/// Something in an answer that the device has to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerFinding {
    /// The server's clock was set back, and the device followed it.
    ServerClockSetBack {
        /// By how many seconds this time.
        secs: u64,
        /// By how many seconds since the enrollment.
        total_secs: u64,
    },
    /// The server signed its answers before and has stopped. That is reported once each time it stops.
    AnswersNoLongerSigned,
}

impl AnswerFinding {
    /// The event that reports it. Both are of a kind that every server knows, because the server may just have gone
    /// back to an earlier version.
    #[must_use]
    pub fn event(&self) -> (TamperEventKind, TelemetrySeverity, serde_json::Value) {
        let metadata = match self {
            Self::ServerClockSetBack { secs, total_secs } => serde_json::json!({
                "reason": "The clock of the server was set back",
                "set_back_secs": secs,
                "total_set_back_secs": total_secs,
                "most_allowed_secs": MAX_FOLLOWED_BACK_SECS,
            }),
            Self::AnswersNoLongerSigned => serde_json::json!({
                "reason": "The server no longer signs its whole answers. It may have gone back to an earlier version",
            }),
        };
        (
            TamperEventKind::ClockTamper,
            TelemetrySeverity::HighTamper,
            metadata,
        )
    }
}

/// What [`DeviceClock::take_answer`] did with an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerTaken {
    /// What the clock did with its time.
    pub anchored: Anchored,
    /// Whether the answer is to this very heartbeat, so that what it confirms may be forgotten and what it asks for
    /// counts.
    pub acknowledged: bool,
    /// Whether trusted time is the server's now. If not, it is later.
    pub is_server_time: bool,
    /// What has to be reported.
    pub findings: Vec<AnswerFinding>,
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
        self.anchor_within(
            server_unix_ts,
            asked_at,
            answered_after_secs,
            wall_unix_ts,
            None,
        )
        .0
    }

    /// Take over the time in `answer`, which came `answered_after_secs` after a heartbeat that was sent at `asked_at`.
    ///
    /// If the server signed it as the answer to that heartbeat, it acknowledges the heartbeat whatever its time is. The
    /// clock then also follows a server whose clock was set back, by [`MAX_FOLLOWED_BACK_SECS`] at most over all
    /// answers together. Trusted time does not go back by that. It waits until the server's clock has caught up.
    ///
    /// An answer without that signature is treated as by [`Self::anchor`], and acknowledges only if its time is taken.
    /// `record` has to be saved with the clock.
    pub fn take_answer(
        &mut self,
        answer: &VerifiedHeartbeatAnswer,
        record: &mut AnswerRecord,
        asked_at: u64,
        answered_after_secs: u64,
        wall_unix_ts: u64,
    ) -> AnswerTaken {
        let mut findings = Vec::new();
        if record.signs_answers && !answer.answers_request {
            findings.push(AnswerFinding::AnswersNoLongerSigned);
        }
        record.signs_answers = answer.answers_request;
        let server_unix_ts = answer.answer.server_unix_ts;
        let left = MAX_FOLLOWED_BACK_SECS.saturating_sub(record.followed_back_secs);
        let (anchored, followed) = self.anchor_within(
            server_unix_ts,
            asked_at,
            answered_after_secs,
            wall_unix_ts,
            answer.answers_request.then_some(left),
        );
        if followed > 0 {
            record.followed_back_secs += followed;
            findings.push(AnswerFinding::ServerClockSetBack {
                secs: followed,
                total_secs: record.followed_back_secs,
            });
        }
        let is_server_time = server_unix_ts >= anchored.health.trusted_now();
        AnswerTaken {
            anchored,
            acknowledged: answer.answers_request || is_server_time,
            is_server_time,
            findings,
        }
    }

    /// [`Self::anchor`], and by how many seconds the clock followed the server's back. With `may_follow`, the answer is
    /// to the request, and the clock may follow by as many seconds.
    fn anchor_within(
        &mut self,
        server_unix_ts: u64,
        asked_at: u64,
        answered_after_secs: u64,
        wall_unix_ts: u64,
        may_follow: Option<u64>,
    ) -> (Anchored, u64) {
        // Brings the latest trusted time up to the moment of the request. The rest of this look does not matter,
        // because the server's time settles it.
        let _ = self.check(asked_at, wall_unix_ts);
        let answered_at = asked_at.saturating_add(answered_after_secs);
        let placed_at = answered_at.saturating_add(ANCHOR_MARGIN_SECS);
        // What the server's clock said by now. While trusted time waits for it, only a time before this is a step back.
        let expected = if self.confirmed {
            self.guard.server_now(self.reading(asked_at))
        } else {
            Some(self.confirmed_before)
        };
        let step = expected
            .unwrap_or_else(|| self.high_water_unix_ts())
            .saturating_sub(server_unix_ts);
        let follows = may_follow.is_some_and(|left| step <= left);
        let mut set_back_secs = 0;
        if !self.confirmed && (follows || server_unix_ts >= self.confirmed_before) {
            let before = self
                .guard
                .clone()
                .sample(self.reading(answered_at), wall_unix_ts);
            let start = server_unix_ts.max(self.confirmed_before);
            set_back_secs = before.trusted_now().saturating_sub(start);
            self.guard = ClockGuard::new(start, placed_at, start);
        }
        if follows && server_unix_ts < self.high_water_unix_ts() {
            self.confirmed = true;
            self.asked_at = asked_at;
            self.placed_at = placed_at;
            let anchored = Anchored {
                health: self
                    .guard
                    .follow_back(server_unix_ts, placed_at, wall_unix_ts),
                set_back_secs: set_back_secs.saturating_add(step),
            };
            return (anchored, step);
        }
        if server_unix_ts >= self.high_water_unix_ts() {
            self.confirmed = true;
            self.asked_at = asked_at;
            self.placed_at = placed_at;
        }
        let anchored = Anchored {
            health: self
                .guard
                .resync_server_time(server_unix_ts, placed_at, wall_unix_ts),
            set_back_secs,
        };
        (anchored, 0)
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

    fn answer(server_unix_ts: u64, answers_request: bool) -> VerifiedHeartbeatAnswer {
        let answer = serde_json::from_value(serde_json::json!({
            "server_unix_ts": server_unix_ts,
            "latest_policy_version": 1,
            "pending_grant_ids": [],
            "server_time_sig_ed25519": "",
        }));
        VerifiedHeartbeatAnswer {
            answer: answer.expect("answer"),
            answers_request,
        }
    }

    /// A heartbeat `uptime` seconds after the enrollment, whose answer says `server`. The wall clock is right.
    fn beat(
        clock: &mut DeviceClock,
        record: &mut AnswerRecord,
        uptime: u64,
        server: u64,
        signed: bool,
    ) -> AnswerTaken {
        clock.check(100 + uptime, NOW + uptime);
        clock.take_answer(
            &answer(server, signed),
            record,
            100 + uptime,
            0,
            NOW + uptime,
        )
    }

    #[test]
    fn trusted_time_waits_for_a_server_whose_clock_was_set_back() {
        let (mut clock, mut record) = (enrolled(), AnswerRecord::default());
        let good = beat(&mut clock, &mut record, 600, NOW + 600, true);
        assert!(good.acknowledged && good.is_server_time);
        assert_eq!(good.findings, []);

        // 100 seconds back, after 60 seconds.
        let back = beat(&mut clock, &mut record, 660, NOW + 560, true);
        assert!(back.acknowledged && !back.is_server_time);
        let reached = NOW + 660 - ANCHOR_MARGIN_SECS;
        let step = 100 - ANCHOR_MARGIN_SECS;
        assert_eq!(back.anchored.health.trusted_now(), reached);
        assert!(!back.anchored.health.is_tampered());
        assert_eq!(back.anchored.set_back_secs, step);
        assert_eq!(
            back.findings,
            [AnswerFinding::ServerClockSetBack {
                secs: step,
                total_secs: step
            }]
        );
        assert_eq!(clock.high_water_unix_ts(), reached);
        assert_eq!(clock.confirmed_unix_ts(), reached);

        // It waits, and the next answers of the same clock are no further steps.
        for uptime in [690, 720] {
            let health = clock.check(100 + uptime, NOW + uptime);
            assert_eq!(health.trusted_now(), reached);
            assert!(!health.is_tampered());
            let next = beat(&mut clock, &mut record, uptime, NOW + uptime - 100, true);
            assert!(next.acknowledged && next.findings.is_empty());
            assert_eq!(next.anchored.set_back_secs, 0);
        }
        let caught_up = beat(&mut clock, &mut record, 800, NOW + 700, true);
        assert!(caught_up.is_server_time && clock.is_verified());
        assert_eq!(caught_up.anchored.health.trusted_now(), NOW + 700);
        assert_eq!(record.followed_back_secs, step);
    }

    #[test]
    fn many_small_steps_back_count_together_and_survive_a_restart() {
        let (mut clock, mut record) = (enrolled(), AnswerRecord::default());
        let (mut uptime, mut server) = (0, NOW);
        let (mut followed, mut reached) = (0, NOW);
        for _ in 0..20 {
            uptime += 60;
            // The server's clock stands still.
            let taken = beat(&mut clock, &mut record, uptime, server, true);
            assert!(taken.acknowledged);
            let now = taken.anchored.health.trusted_now();
            assert!(now >= reached, "trusted time never goes back");
            reached = now;
            if !taken.anchored.health.is_tampered() {
                assert_eq!(taken.findings.len(), 1, "each step is reported");
                followed += 1;
            }
        }
        let each = 60 - ANCHOR_MARGIN_SECS;
        assert_eq!(followed, MAX_FOLLOWED_BACK_SECS / each);
        assert!(record.followed_back_secs <= MAX_FOLLOWED_BACK_SECS);
        assert!(clock.guard.is_fail_closed());

        // The total is not forgotten, not even when the server is right for a while or the device starts again.
        server = NOW + uptime + 60;
        let good = beat(&mut clock, &mut record, uptime + 60, server, true);
        assert!(!good.anchored.health.is_tampered());
        let saved = serde_json::to_string(&record).expect("json");
        let mut record: AnswerRecord = serde_json::from_str(&saved).expect("record");
        let mut clock = DeviceClock::resume(
            server + 5,
            1,
            clock.high_water_unix_ts(),
            clock.confirmed_unix_ts(),
        );
        let refused = clock.take_answer(&answer(server - 60, true), &mut record, 2, 0, server + 6);
        assert!(refused.anchored.health.is_tampered());
        assert!(refused.acknowledged);
        assert!(!clock.is_confirmed());
        assert_eq!(clock.confirmed_unix_ts(), server);
    }

    #[test]
    fn a_step_of_more_than_five_minutes_is_not_followed_at_all() {
        for (step, follows) in [(300, true), (301, false)] {
            let (mut clock, mut record) = (enrolled(), AnswerRecord::default());
            // The anchor of the enrollment lies a little after it, so this is when trusted time is NOW + 600.
            let after = 600 + ANCHOR_MARGIN_SECS;
            clock.check(100 + after, NOW + after);
            let server = NOW + 600 - step;
            // The wall clock agrees with the server, or that alone would count as tampering.
            let taken =
                clock.take_answer(&answer(server, true), &mut record, 100 + after, 0, server);
            assert_eq!(!taken.anchored.health.is_tampered(), follows);
            assert_eq!(taken.findings.len(), usize::from(follows));
            assert_eq!(taken.anchored.health.trusted_now(), NOW + 600);
            assert!(taken.acknowledged, "it is an answer to this heartbeat");
            assert_eq!(record.followed_back_secs, if follows { step } else { 0 });
        }
    }

    #[test]
    fn the_first_answer_after_a_restart_may_be_a_little_behind_too() {
        let mut record = AnswerRecord::default();
        let mut clock = DeviceClock::resume(NOW + 40, 5, NOW + 30, NOW);
        let taken = clock.take_answer(&answer(NOW - 50, true), &mut record, 5, 0, NOW + 40);
        assert!(clock.is_verified());
        assert_eq!(taken.anchored.health.trusted_now(), NOW);
        // What the wall clock was ahead, and what the server's went back.
        assert_eq!(taken.anchored.set_back_secs, 40 + 50);
        assert_eq!(record.followed_back_secs, 50);
        assert_eq!(clock.check(27, NOW - 30).trusted_now(), NOW);
    }

    #[test]
    fn without_the_signature_no_clock_is_followed_and_that_is_reported_once() {
        let (mut clock, mut record) = (enrolled(), AnswerRecord::default());
        // A server that never signed its answers is no finding.
        let old = beat(&mut clock, &mut record, 60, NOW + 60, false);
        assert!(old.acknowledged && old.findings.is_empty());
        let signed = beat(&mut clock, &mut record, 120, NOW + 120, true);
        assert_eq!(signed.findings, []);

        let stopped = beat(&mut clock, &mut record, 180, NOW + 180, false);
        assert!(stopped.acknowledged);
        assert_eq!(stopped.findings, [AnswerFinding::AnswersNoLongerSigned]);
        let behind = beat(&mut clock, &mut record, 240, NOW + 200, false);
        assert!(!behind.acknowledged && behind.findings.is_empty());
        assert!(behind.anchored.health.is_tampered());
        assert_eq!(record.followed_back_secs, 0);

        // It signs again, and stops again.
        beat(&mut clock, &mut record, 300, NOW + 300, true);
        let again = beat(&mut clock, &mut record, 360, NOW + 360, false);
        assert_eq!(again.findings, [AnswerFinding::AnswersNoLongerSigned]);
    }

    #[test]
    fn a_wall_clock_that_was_changed_is_still_found_while_trusted_time_waits() {
        let (mut clock, mut record) = (enrolled(), AnswerRecord::default());
        beat(&mut clock, &mut record, 600, NOW + 400, true);
        assert!(!clock.check(710, NOW + 610).is_tampered());
        assert!(clock.check(720, NOW + 4_000).is_tampered());
    }
}
