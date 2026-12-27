//! Whether this device can enforce the strict limits and curfews of its policy, and what the server was told about it.
//!
//! Nothing closes apps yet (#262). So this reports why limits are not enforced, and never that they are. That nothing
//! is known to be wrong is no reason to say so.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use vigil_core::{
    AppLimitReport, Decision, DecisionReason, LimitMode, LimitProblemReason, PolicyBundle,
};

/// How long the foreground may be unknown before that is reported. Signing in takes a while, and so does a restart of
/// the program that says what is in front.
const FOREGROUND_TOLERANCE_SECS: u64 = 5 * 60;

/// How often the helper is asked whether it works.
const TEST_INTERVAL_SECS: u64 = 60 * 60;

/// How often it is asked after it failed.
const RETRY_INTERVAL_SECS: u64 = 5 * 60;

/// The state for one policy, and the reports so far. Times are readings of the daemon's monotonic clock in seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitWatch {
    /// The policy that this is about.
    policy_version: u64,
    /// Limits and curfews past which an app went on running.
    ran_past: BTreeSet<String>,
    /// The reports that the server was told and that still hold. The last one is what the console shows.
    told: Vec<AppLimitReport>,
    /// The limits and curfews that denied a running app at the last look.
    #[serde(skip)]
    denied: BTreeSet<String>,
    #[serde(skip)]
    test: Option<HelperTest>,
    /// When the foreground was last read, or when the daemon started.
    #[serde(skip)]
    foreground_read_at: u64,
    #[serde(skip)]
    now: u64,
}

/// The last answer of the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HelperTest {
    policy_version: u64,
    at: u64,
    result: Result<(), LimitProblemReason>,
}

/// Whether `policy` has a rule that would have to close an app.
#[must_use]
pub fn has_strict_rules(policy: &PolicyBundle) -> bool {
    let strict = |mode| mode == LimitMode::Strict;
    !policy.apps.schedules.is_empty() || policy.apps.limits.iter().any(|limit| strict(limit.mode))
}

/// The ID of the limit or curfew that denied an app, as the ally wrote it.
#[must_use]
pub fn limit_that_denied(decision: &Decision) -> Option<&str> {
    match decision {
        Decision::Deny(
            DecisionReason::LimitReached { limit_id: id, .. }
            | DecisionReason::ScheduleCurfew { schedule_id: id },
        ) => Some(id),
        _ => None,
    }
}

impl LimitWatch {
    /// Begin again if the policy in force is another one, because its limits are others.
    pub fn follow_policy(&mut self, version: u64) {
        if self.policy_version != version {
            self.policy_version = version;
            self.ran_past.clear();
            self.denied.clear();
        }
    }

    /// Start to wait for the foreground at `now`.
    pub const fn start(&mut self, now: u64) {
        self.foreground_read_at = now;
        self.now = now;
    }

    /// Note whether the foreground could be read at `now`. That nobody uses the computer counts as read.
    pub const fn note_foreground(&mut self, was_read: bool, now: u64) {
        self.now = now;
        if was_read {
            self.foreground_read_at = now;
        }
    }

    /// Note the limits and curfews that deny a running app at this look. One that did so at the last look too was not
    /// enforced.
    pub fn note_denied<'a>(&mut self, denied: impl Iterator<Item = &'a str>) {
        let denied: BTreeSet<String> = denied.map(str::to_owned).collect();
        let again = denied.intersection(&self.denied).cloned();
        self.ran_past.extend(again);
        self.denied = denied;
    }

    /// Whether the helper has to be asked again: at the start, for each policy, and from time to time.
    #[must_use]
    pub fn is_test_due(&self) -> bool {
        self.test.as_ref().is_none_or(|test| {
            let interval = match test.result {
                Ok(()) => TEST_INTERVAL_SECS,
                Err(_) => RETRY_INTERVAL_SECS,
            };
            test.policy_version != self.policy_version
                || self.now.saturating_sub(test.at) >= interval
        })
    }

    /// Note what the helper answered.
    pub fn note_test(&mut self, result: Result<(), LimitProblemReason>) {
        self.test = Some(HelperTest {
            policy_version: self.policy_version,
            at: self.now,
            result,
        });
    }

    /// Whether the server was ever told something.
    #[must_use]
    pub const fn has_reported(&self) -> bool {
        !self.told.is_empty()
    }

    /// Everything that is known to keep a limit from being enforced. Each limit has its own entry, so that a second one
    /// is not hidden behind the first.
    fn problems(&self) -> Vec<AppLimitReport> {
        // Before the first answer, not everything is known.
        let Some(test) = &self.test else {
            return Vec::new();
        };
        let unread_for = self.now.saturating_sub(self.foreground_read_at);
        let foreground = (unread_for > FOREGROUND_TOLERANCE_SECS)
            .then_some(LimitProblemReason::ForegroundUnknown);
        let general = test.result.err().into_iter().chain(foreground);
        let general = general.map(|problem| (None, problem));
        let limits = self.ran_past.iter();
        let limits = limits.map(|id| (Some(id.clone()), LimitProblemReason::StillRunning));
        general
            .chain(limits)
            .map(|(limit_id, problem)| AppLimitReport {
                policy_version: self.policy_version,
                limit_id,
                problem: Some(problem),
            })
            .collect()
    }

    /// The reports that the server has to get now, which count as told from here on.
    ///
    /// The console shows the latest one. So when that problem has ended and another one lasts, the other one is told
    /// again. When the last problem ends, nothing is told, because limits are not enforced even then.
    pub fn take_reports(&mut self) -> Vec<AppLimitReport> {
        let problems = self.problems();
        if problems.is_empty() {
            return Vec::new();
        }
        let latest = self.told.last();
        let latest_holds = latest.is_some_and(|latest| problems.contains(latest));
        self.told.retain(|told| problems.contains(told));
        let mut reports: Vec<AppLimitReport> = problems
            .into_iter()
            .filter(|problem| !self.told.contains(problem))
            .collect();
        if reports.is_empty() && !latest_holds {
            reports.extend(self.told.pop());
        }
        self.told.extend(reports.iter().cloned());
        reports
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::{
        AppLimit, AppSchedule, LimitKind, StarterProfileKind, Weekday, build_starter_policy,
    };

    use super::*;

    const MISSING: LimitProblemReason = LimitProblemReason::HelperMissing;
    const UNKNOWN: LimitProblemReason = LimitProblemReason::ForegroundUnknown;
    const RAN_ON: LimitProblemReason = LimitProblemReason::StillRunning;
    const NOTHING: Vec<(Option<String>, LimitProblemReason)> = Vec::new();

    fn watch() -> LimitWatch {
        let mut watch = LimitWatch::default();
        watch.start(1_000);
        watch.follow_policy(1);
        watch
    }

    fn told(watch: &mut LimitWatch) -> Vec<(Option<String>, LimitProblemReason)> {
        let reports = watch.take_reports().into_iter();
        let reports = reports.map(|report| {
            assert_eq!(report.policy_version, watch.policy_version);
            (report.limit_id, report.problem.expect("never enforced"))
        });
        reports.collect()
    }

    fn of(id: &str) -> (Option<String>, LimitProblemReason) {
        (Some(id.to_owned()), RAN_ON)
    }

    #[test]
    fn a_helper_that_works_says_nothing_about_an_unknown_foreground() {
        let mut watch = watch();
        watch.note_test(Ok(()));
        watch.note_foreground(false, 1_300);
        assert_eq!(told(&mut watch), NOTHING, "signing in takes a while");
        watch.note_foreground(false, 1_301);
        assert_eq!(told(&mut watch), [(None, UNKNOWN)]);
        assert_eq!(told(&mut watch), NOTHING, "once");
        watch.note_foreground(true, 1_400);
        assert_eq!(told(&mut watch), NOTHING, "that is not enforcement");
        watch.note_foreground(false, 1_700);
        assert_eq!(told(&mut watch), NOTHING, "a short gap");
    }

    #[test]
    fn the_helper_is_tested_again_from_time_to_time_and_for_each_policy() {
        let mut watch = watch();
        assert!(watch.is_test_due());
        assert_eq!(told(&mut watch), NOTHING, "nobody asked the helper yet");
        watch.note_test(Ok(()));
        for (now, due) in [(1_000, false), (4_599, false), (4_600, true)] {
            watch.note_foreground(true, now);
            assert_eq!(watch.is_test_due(), due, "{now}");
        }
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), [(None, MISSING)]);
        for (now, due) in [(4_899, false), (4_900, true)] {
            watch.note_foreground(true, now);
            assert_eq!(watch.is_test_due(), due, "{now}");
        }
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), NOTHING);
        watch.follow_policy(2);
        assert!(watch.is_test_due());
        assert_eq!(told(&mut watch), [(None, MISSING)], "about the new policy");
    }

    #[test]
    fn each_limit_that_an_app_ran_past_is_reported() {
        let mut watch = watch();
        watch.note_test(Ok(()));
        watch.note_denied(["games"].into_iter());
        assert_eq!(told(&mut watch), NOTHING, "it was only just reached");
        watch.note_denied(["games", "night"].into_iter());
        assert_eq!(told(&mut watch), [of("games")]);
        watch.note_denied(["night"].into_iter());
        assert_eq!(told(&mut watch), [of("night")], "for the same reason");
        // A helper that passes its test proves nothing about them.
        watch.note_test(Ok(()));
        watch.note_denied(std::iter::empty());
        assert_eq!(told(&mut watch), NOTHING);
        assert_eq!(watch.told.len(), 2);

        watch.follow_policy(2);
        watch.note_denied(["games"].into_iter());
        assert_eq!(told(&mut watch), NOTHING, "it has just begun to apply");
    }

    #[test]
    fn a_problem_that_lasts_is_told_again_when_a_later_one_has_ended() {
        let mut watch = watch();
        watch.note_test(Ok(()));
        for _ in 0..2 {
            watch.note_denied(["games"].into_iter());
        }
        assert_eq!(told(&mut watch), [of("games")]);
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), [(None, MISSING)]);
        watch.note_test(Ok(()));
        assert_eq!(told(&mut watch), [of("games")]);
        assert_eq!(told(&mut watch), NOTHING);
    }

    #[test]
    fn a_restart_repeats_nothing_and_forgets_nothing() {
        let mut watch = watch();
        watch.note_test(Err(MISSING));
        for _ in 0..2 {
            watch.note_denied(["games"].into_iter());
        }
        assert_eq!(told(&mut watch), [(None, MISSING), of("games")]);
        let saved = serde_json::to_string(&watch).expect("json");
        let mut watch: LimitWatch = serde_json::from_str(&saved).expect("state");
        watch.start(0);
        watch.follow_policy(1);
        assert!(watch.has_reported() && watch.is_test_due());
        assert_eq!(told(&mut watch), NOTHING);
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), NOTHING);
    }

    #[test]
    fn only_strict_rules_have_to_be_enforced() {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, 0, 1);
        policy.apps.schedules.clear();
        let limit = |mode| AppLimit {
            id: "games".to_owned(),
            apps: vec!["supertux".to_owned()],
            daily_budget_minutes: Some(60),
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode,
        };
        policy.apps.limits = vec![limit(LimitMode::Soft)];
        assert!(!has_strict_rules(&policy));
        policy.apps.limits.push(limit(LimitMode::Strict));
        assert!(has_strict_rules(&policy));
        policy.apps.limits.clear();
        policy.apps.schedules.push(AppSchedule {
            id: "night".to_owned(),
            apps: vec!["supertux".to_owned()],
            days: vec![Weekday::Mon],
            block_start_local: "21:00".to_owned(),
            block_end_local: "23:00".to_owned(),
            timezone: "UTC".to_owned(),
        });
        assert!(has_strict_rules(&policy), "a curfew is always strict");
    }

    #[test]
    fn a_denial_names_its_rule_as_the_ally_wrote_it() {
        let curfew = DecisionReason::ScheduleCurfew {
            schedule_id: "night".to_owned(),
        };
        let limit = DecisionReason::LimitReached {
            limit_id: "games".to_owned(),
            kind: LimitKind::DailyBudget,
        };
        assert_eq!(limit_that_denied(&Decision::Deny(curfew)), Some("night"));
        let denied = Decision::Deny(limit.clone());
        assert_eq!(limit_that_denied(&denied), Some("games"));
        assert_eq!(limit_that_denied(&Decision::Allow(limit)), None);
        let other = Decision::Deny(DecisionReason::ExplicitDeny);
        assert_eq!(limit_that_denied(&other), None);
    }
}
