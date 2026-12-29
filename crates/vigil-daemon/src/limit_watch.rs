//! Whether this device can enforce the strict limits and curfews of its policy, and what the server was told about it.
//!
//! That limits are enforced is said only if everything that this policy needs is known to work. That nothing is known to
//! be wrong is no reason to say so.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vigil_core::{
    AppLimitReport, Decision, DecisionReason, LimitMode, LimitProblemReason, PolicyBundle,
    closes_any_denied_app,
};

use crate::app_closing::{can_enforce_all, rules_for_never_closed};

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
    /// Limits and curfews that failed, and why. Each stays here until an app was closed for that very one.
    #[serde(default)]
    failed: BTreeMap<String, LimitProblemReason>,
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
    /// When a program was last seen in front, and not only that nobody uses the computer.
    #[serde(skip)]
    app_read_at: Option<u64>,
    #[serde(skip)]
    now: u64,
    /// What follows from the rules of the policy, once somebody looked.
    #[serde(skip)]
    rules: Option<Rules>,
}

/// What the rules of a policy ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rules {
    can_enforce_all: bool,
    /// The limits and curfews that name a program which is never closed.
    for_never_closed: BTreeSet<String>,
}

/// What a look said about the foreground.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForegroundRead {
    /// It could not be read, or not whose the window is.
    No,
    /// Nobody uses the computer, or no window is in front.
    NoApp,
    /// A program is in front.
    App,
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
    !policy.apps.schedules.is_empty()
        || policy.apps.limits.iter().any(|limit| strict(limit.mode))
        || closes_any_denied_app(&policy.apps)
}

/// The ID of the limit or curfew that denied an app, as the ally wrote it.
#[must_use]
pub fn limit_that_denied(decision: &Decision) -> Option<&str> {
    match decision {
        Decision::Deny(
            DecisionReason::LimitReached { limit_id: id, .. }
            | DecisionReason::ScheduleCurfew { schedule_id: id }
            | DecisionReason::CurfewTimeUnknown { schedule_id: id },
        ) => Some(id),
        _ => None,
    }
}

impl LimitWatch {
    /// Begin again if the policy in force is another one, because its limits are others.
    /// `gives_notice` is whether an app that runs can be closed, after a notice.
    pub fn follow_policy(&mut self, policy: &PolicyBundle, gives_notice: bool) {
        if self.policy_version != policy.policy_version {
            self.policy_version = policy.policy_version;
            self.failed.clear();
            self.denied.clear();
            self.rules = None;
        }
        self.rules.get_or_insert_with(|| Rules {
            can_enforce_all: can_enforce_all(&policy.apps, gives_notice),
            for_never_closed: rules_for_never_closed(&policy.apps)
                .map(str::to_owned)
                .collect(),
        });
    }

    /// The device can do something else than before, so look at the rules again.
    pub fn forget_rules(&mut self) {
        self.rules = None;
    }

    /// Start to wait for the foreground at `now`.
    pub const fn start(&mut self, now: u64) {
        self.foreground_read_at = now;
        self.now = now;
    }

    /// Note what a look at `now` said about the foreground.
    pub const fn note_foreground(&mut self, read: ForegroundRead, now: u64) {
        self.now = now;
        match read {
            ForegroundRead::No => return,
            ForegroundRead::NoApp => {}
            ForegroundRead::App => self.app_read_at = Some(now),
        }
        self.foreground_read_at = now;
    }

    /// Note the limits and curfews that deny an app at this look which goes on running. One that did so at the last look
    /// too was not enforced.
    pub fn note_denied<'a>(&mut self, denied: impl Iterator<Item = &'a str>) {
        let denied: BTreeSet<String> = denied.map(str::to_owned).collect();
        for again in denied.intersection(&self.denied) {
            self.failed
                .entry(again.clone())
                .or_insert(LimitProblemReason::StillRunning);
        }
        self.denied = denied;
    }

    /// Note that no app was closed for the limit or curfew `id`, and why.
    pub fn note_failed(&mut self, id: &str, problem: LimitProblemReason) {
        self.failed.insert(id.to_owned(), problem);
    }

    /// Note that an app was closed for the limit or curfew `id`. That says nothing about any other one.
    pub fn note_enforced(&mut self, id: &str) {
        self.failed.remove(id);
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

    /// Whether the helper worked when it was last asked.
    #[must_use]
    pub fn helper_works(&self) -> bool {
        self.test.as_ref().is_some_and(|test| test.result.is_ok())
    }

    /// Whether the server was ever told something.
    #[must_use]
    pub const fn has_reported(&self) -> bool {
        !self.told.is_empty()
    }

    /// Everything that is known to keep a limit from being enforced. Each limit has its own entry, so that a second one
    /// is not hidden behind the first.
    fn problems(&self) -> Vec<AppLimitReport> {
        let failed_test = self.test.as_ref().and_then(|test| test.result.err());
        let foreground = (!self.is_recent(self.foreground_read_at))
            .then_some(LimitProblemReason::ForegroundUnknown);
        let general = failed_test.into_iter().chain(foreground);
        let general = general.map(|problem| (None, problem));
        let mut limits = self.failed.clone();
        for id in self.rules.iter().flat_map(|rules| &rules.for_never_closed) {
            limits.insert(id.clone(), LimitProblemReason::Refused);
        }
        let limits = limits.into_iter().map(|(id, problem)| (Some(id), problem));
        general
            .chain(limits)
            .map(|(limit_id, problem)| self.report(limit_id, Some(problem)))
            .collect()
    }

    const fn report(
        &self,
        limit_id: Option<String>,
        problem: Option<LimitProblemReason>,
    ) -> AppLimitReport {
        AppLimitReport {
            policy_version: self.policy_version,
            limit_id,
            problem,
        }
    }

    const fn is_recent(&self, at: u64) -> bool {
        self.now.saturating_sub(at) <= FOREGROUND_TOLERANCE_SECS
    }

    /// Whether everything that the policy needs is known to work, if there are no [`Self::problems`]. Before it is said
    /// for the first time, a program has to have been seen in front. Nobody at the computer proves nothing.
    fn is_enforced(&self) -> bool {
        self.rules
            .as_ref()
            .is_some_and(|rules| rules.can_enforce_all)
            && (self.told.last() == Some(&self.report(None, None))
                || self.app_read_at.is_some_and(|at| self.is_recent(at)))
    }

    /// The reports that the server has to get now, which count as told from here on.
    ///
    /// The console shows the latest one. So when that problem has ended and another one lasts, the other one is told
    /// again. When the last problem ends, that is told only if the limits are enforced then.
    pub fn take_reports(&mut self) -> Vec<AppLimitReport> {
        // Before the first answer of the helper, not everything is known.
        if self.test.is_none() {
            return Vec::new();
        }
        let mut problems = self.problems();
        if problems.is_empty() {
            if !self.is_enforced() {
                return Vec::new();
            }
            problems.push(self.report(None, None));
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

    fn limit(id: &str) -> AppLimit {
        AppLimit {
            id: id.to_owned(),
            apps: vec!["supertux".to_owned()],
            daily_budget_minutes: Some(60),
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode: LimitMode::Strict,
        }
    }

    /// A policy with one budget.
    fn policy(version: u64) -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, 0, 1);
        policy.policy_version = version;
        policy.apps.schedules.clear();
        policy.apps.limits = vec![limit("games")];
        policy
    }

    /// A policy that this device can enforce as a whole.
    fn easy_policy(version: u64) -> PolicyBundle {
        let mut policy = policy(version);
        policy.apps.limits[0].daily_budget_minutes = None;
        policy.apps.limits[0].max_opens_per_day = Some(3);
        policy
    }

    fn watch() -> LimitWatch {
        let mut watch = LimitWatch::default();
        watch.start(1_000);
        watch.follow_policy(&policy(1), false);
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
        watch.note_foreground(ForegroundRead::No, 1_300);
        assert_eq!(told(&mut watch), NOTHING, "signing in takes a while");
        watch.note_foreground(ForegroundRead::No, 1_301);
        assert_eq!(told(&mut watch), [(None, UNKNOWN)]);
        assert_eq!(told(&mut watch), NOTHING, "once");
        watch.note_foreground(ForegroundRead::App, 1_400);
        assert_eq!(told(&mut watch), NOTHING, "that is not enforcement");
        watch.note_foreground(ForegroundRead::No, 1_700);
        assert_eq!(told(&mut watch), NOTHING, "a short gap");
    }

    #[test]
    fn the_helper_is_tested_again_from_time_to_time_and_for_each_policy() {
        let mut watch = watch();
        assert!(watch.is_test_due());
        assert_eq!(told(&mut watch), NOTHING, "nobody asked the helper yet");
        watch.note_test(Ok(()));
        for (now, due) in [(1_000, false), (4_599, false), (4_600, true)] {
            watch.note_foreground(ForegroundRead::App, now);
            assert_eq!(watch.is_test_due(), due, "{now}");
        }
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), [(None, MISSING)]);
        for (now, due) in [(4_899, false), (4_900, true)] {
            watch.note_foreground(ForegroundRead::App, now);
            assert_eq!(watch.is_test_due(), due, "{now}");
        }
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), NOTHING);
        watch.follow_policy(&policy(2), false);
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

        watch.follow_policy(&policy(2), false);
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
        watch.follow_policy(&policy(1), false);
        assert!(watch.has_reported() && watch.is_test_due());
        assert_eq!(told(&mut watch), NOTHING);
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), NOTHING);
    }

    #[test]
    fn only_strict_rules_have_to_be_enforced() {
        let mut policy = policy(1);
        let limit = |mode| AppLimit {
            mode,
            ..limit("games")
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
        let unknown = DecisionReason::CurfewTimeUnknown {
            schedule_id: "night".to_owned(),
        };
        assert_eq!(limit_that_denied(&Decision::Deny(unknown)), Some("night"));
        let denied = Decision::Deny(limit.clone());
        assert_eq!(limit_that_denied(&denied), Some("games"));
        assert_eq!(limit_that_denied(&Decision::Allow(limit)), None);
        let other = Decision::Deny(DecisionReason::ExplicitDeny);
        assert_eq!(limit_that_denied(&other), None);
    }

    fn is_told_enforced(watch: &mut LimitWatch) -> bool {
        let reports = watch.take_reports();
        reports.iter().any(|report| report.problem.is_none())
    }

    #[test]
    fn enforced_needs_a_passed_test_and_a_program_seen_in_front() {
        let mut watch = watch();
        watch.follow_policy(&easy_policy(2), false);
        watch.note_foreground(ForegroundRead::App, 1_010);
        assert!(!is_told_enforced(&mut watch), "nobody asked the helper");
        watch.note_test(Err(MISSING));
        assert!(!is_told_enforced(&mut watch));

        let mut watch = super::tests::watch();
        watch.follow_policy(&easy_policy(2), false);
        watch.note_test(Ok(()));
        assert!(!is_told_enforced(&mut watch), "nothing was read yet");
        watch.note_foreground(ForegroundRead::NoApp, 1_010);
        assert!(!is_told_enforced(&mut watch), "nobody used the computer");
        watch.note_foreground(ForegroundRead::No, 1_020);
        assert!(!is_told_enforced(&mut watch));
        watch.note_foreground(ForegroundRead::App, 1_030);
        assert!(is_told_enforced(&mut watch));
        assert_eq!(watch.take_reports(), [], "once");
        // Away from the computer for hours.
        watch.note_foreground(ForegroundRead::NoApp, 9_000);
        assert_eq!(watch.take_reports(), []);

        watch.note_foreground(ForegroundRead::No, 9_301);
        assert_eq!(told(&mut watch), [(None, UNKNOWN)]);
        watch.note_foreground(ForegroundRead::App, 9_400);
        assert!(is_told_enforced(&mut watch), "again");
        watch.note_test(Err(MISSING));
        assert_eq!(told(&mut watch), [(None, MISSING)]);
        watch.note_test(Ok(()));
        assert!(is_told_enforced(&mut watch));
        watch.follow_policy(&easy_policy(3), false);
        assert!(is_told_enforced(&mut watch), "about the new policy");
    }

    #[test]
    fn a_policy_with_more_than_this_device_can_do_is_never_enforced() {
        type Change = fn(&mut PolicyBundle);
        // Those are possible once notices were set up.
        let while_it_runs: [(&str, Change); 3] = [
            ("a budget", |p| p.apps.limits.push(limit("budget"))),
            ("blocked hours", |p| {
                p.apps.limits[0].blocked_schedules = vec![vigil_core::LimitSchedule {
                    days: vec![Weekday::Mon],
                    block_start_local: "21:00".to_owned(),
                    block_end_local: "23:00".to_owned(),
                }];
            }),
            ("a curfew", |p| {
                p.apps.schedules.push(AppSchedule {
                    id: "night".to_owned(),
                    apps: vec!["supertux".to_owned()],
                    days: vec![Weekday::Mon],
                    block_start_local: "21:00".to_owned(),
                    block_end_local: "23:00".to_owned(),
                    timezone: "UTC".to_owned(),
                });
            }),
        ];
        let never: [(&str, Change); 4] = [
            ("websites", |p| p.apps.limits[0].include_websites = true),
            ("a category that nothing knows", |p| {
                p.apps.limits[0].apps = vec!["category:social".to_owned()];
            }),
            ("a terminal", |p| {
                p.apps.limits[0].apps.push("kitty".to_owned());
            }),
            ("a desktop", |p| {
                p.apps.limits[0].apps = vec!["gnome-shell".to_owned()];
            }),
        ];
        let says_enforced = |policy: &PolicyBundle, gives_notice| {
            let mut watch = watch();
            watch.follow_policy(policy, gives_notice);
            watch.note_test(Ok(()));
            watch.note_foreground(ForegroundRead::App, 1_010);
            is_told_enforced(&mut watch)
        };
        let changed = |change: Change| {
            let mut policy = easy_policy(2);
            change(&mut policy);
            policy
        };
        for (what, change) in while_it_runs {
            assert!(!says_enforced(&changed(change), false), "{what}");
            assert!(says_enforced(&changed(change), true), "{what}");
        }
        for (what, change) in never {
            assert!(!says_enforced(&changed(change), false), "{what}");
            assert!(!says_enforced(&changed(change), true), "{what}");
        }
        let mut policy = easy_policy(2);
        policy.apps.limits[0]
            .apps
            .push("category:browsers".to_owned());
        policy.apps.limits.push(AppLimit {
            mode: LimitMode::Soft,
            ..limit("a warning")
        });
        assert!(says_enforced(&policy, false));
    }

    #[test]
    fn a_limit_on_a_program_that_is_never_closed_is_reported_before_it_is_reached() {
        let mut watch = watch();
        let mut policy = easy_policy(2);
        policy.apps.limits[0].apps.push("kitty".to_owned());
        watch.follow_policy(&policy, false);
        watch.note_test(Ok(()));
        let refused = (Some("games".to_owned()), LimitProblemReason::Refused);
        assert_eq!(told(&mut watch), [refused]);
        watch.note_enforced("games");
        assert_eq!(told(&mut watch), NOTHING, "the terminal is still in it");
    }

    #[test]
    fn a_limit_is_enforced_again_only_when_that_one_worked() {
        let mut watch = watch();
        let mut policy = easy_policy(2);
        policy.apps.limits.push(AppLimit {
            id: "chat".to_owned(),
            ..policy.apps.limits[0].clone()
        });
        watch.follow_policy(&policy, false);
        watch.note_test(Ok(()));
        watch.note_foreground(ForegroundRead::App, 1_010);
        assert!(is_told_enforced(&mut watch));
        let refused = LimitProblemReason::Refused;
        watch.note_failed("games", refused);
        watch.note_failed("chat", RAN_ON);
        assert_eq!(told(&mut watch).len(), 2, "each has its own entry");
        watch.note_enforced("chat");
        watch.note_test(Ok(()));
        let _ = told(&mut watch);
        assert!(!is_told_enforced(&mut watch));
        watch.note_enforced("games");
        assert!(is_told_enforced(&mut watch));
    }
}
