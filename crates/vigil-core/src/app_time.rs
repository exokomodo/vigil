//! How long the app in front may go on before the signed policy denies it.
//!
//! The answer is a forecast for a warning. [`PolicyEvaluator::evaluate_app_with_usage`] still decides at each
//! moment, and a warning that nobody saw changes nothing about that.

use crate::clock::ClockHealth;
use crate::grant_use::{GrantUses, records_use};
use crate::policy::{
    AppLimit, DecisionReason, LimitKind, LimitMode, LimitUsage, LocalTimeContext, PolicyEvaluator,
    UnlockGrant, Weekday, parse_hh_mm, targets_app, window_is_active,
};

/// How far ahead [`PolicyEvaluator::app_time_left`] looks.
pub const APP_TIME_LOOKAHEAD_SECS: u64 = SECS_PER_DAY;

const SECS_PER_DAY: u64 = 86_400;

/// How long an app that stays in front may go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppTimeLeft {
    /// Nothing denies the app within [`APP_TIME_LOOKAHEAD_SECS`].
    NoEnd,
    /// The app is denied from this moment on.
    Until {
        /// Unix timestamp (seconds), in trusted time. It is the current time if the app is denied already.
        ends_at: u64,
        /// What denies it then.
        reason: DecisionReason,
        /// The grant that lets the app run until then, if one does.
        grant_id: Option<String>,
    },
}

/// The app, the time and what was counted, for one forecast.
struct Forecast<'a, U> {
    evaluator: &'a PolicyEvaluator,
    app_id: &'a str,
    categories: &'a [&'a str],
    now: u64,
    utc_offset_min: Option<i32>,
    usage: U,
}

impl PolicyEvaluator {
    /// How long `app_id` may go on if it stays in front from now on.
    ///
    /// That is the earliest of the end of a strict limit's daily budget, the next curfew or blocked hours, and the
    /// end of a grant that lifts a rule which applies then. A `soft` limit ends nothing. The number of opens and the
    /// cool-down are left out, because they apply only when an app opens. Every other rule is treated as
    /// [`Self::evaluate_app_with_usage`] does, so a rule that depends on something unknown denies at once.
    ///
    /// Attach every grant, also the single-use ones. `uses` says which of those have begun. One that has not is
    /// taken to begin when the app would otherwise be denied. `usage` is what was counted up to now. Local time is
    /// taken to stay `utc_offset_min` minutes ahead of UTC, so an end after a change to or from summer time is off
    /// by the change until the caller asks again.
    #[must_use]
    pub fn app_time_left(
        &self,
        app_id: &str,
        app_categories: &[&str],
        clock: ClockHealth,
        utc_offset_min: Option<i32>,
        uses: &GrantUses,
        usage: impl Fn(&AppLimit) -> Option<LimitUsage>,
    ) -> AppTimeLeft {
        let now = clock.trusted_now();
        let app_id = app_id.trim();
        if clock.is_tampered() && self.policy().enforcement.fail_closed_on_clock_tamper {
            let decision = self.evaluate_app_with_usage(app_id, app_categories, clock, None, usage);
            return match decision {
                crate::Decision::Deny(reason) => AppTimeLeft::Until {
                    ends_at: now,
                    reason,
                    grant_id: None,
                },
                crate::Decision::Allow(_) => AppTimeLeft::NoEnd,
            };
        }

        let forecast = Forecast {
            evaluator: self,
            app_id,
            categories: app_categories,
            now,
            utc_offset_min,
            usage,
        };
        let horizon = now.saturating_add(APP_TIME_LOOKAHEAD_SECS);
        let mut uses = uses.clone();
        let mut at = now;
        let mut last_grant: Option<(&UnlockGrant, u64)> = None;
        // Each round moves `at` ahead or begins the use of one more grant.
        loop {
            if let Some((grant, end)) = self.granted_until(app_id, at, &uses) {
                if end >= horizon {
                    return AppTimeLeft::NoEnd;
                }
                at = end + 1;
                last_grant = Some((grant, at));
                continue;
            }
            let Some((ends_at, reason)) = forecast.next_denial(at) else {
                return AppTimeLeft::NoEnd;
            };
            if ends_at > horizon {
                return AppTimeLeft::NoEnd;
            }
            if ends_at > at {
                at = ends_at;
                continue;
            }
            if let Some(grant) = self.unused_grant(app_id, at, &uses) {
                uses.begin(grant, at);
                continue;
            }
            let grant = last_grant.filter(|(_, over_at)| *over_at == ends_at);
            return AppTimeLeft::Until {
                ends_at,
                reason,
                grant_id: grant.map(|(grant, _)| grant.grant_id.clone()),
            };
        }
    }

    /// The grant that covers `app_id` at `at` for the longest, if one does, and its last second.
    fn granted_until(
        &self,
        app_id: &str,
        at: u64,
        uses: &GrantUses,
    ) -> Option<(&UnlockGrant, u64)> {
        let covering = self.app_grants_at(app_id, at);
        let ends = covering.filter_map(|grant| {
            if records_use(grant) {
                let end = uses.ends_at(&grant.grant_id)?;
                Some((grant, end.min(grant.expires_at)))
            } else {
                Some((grant, grant.expires_at))
            }
        });
        ends.filter(|(_, end)| *end >= at)
            .max_by_key(|(_, end)| *end)
    }

    fn unused_grant(&self, app_id: &str, at: u64, uses: &GrantUses) -> Option<&UnlockGrant> {
        self.app_grants_at(app_id, at)
            .find(|grant| records_use(grant) && uses.ends_at(&grant.grant_id).is_none())
    }
}

impl<U: Fn(&AppLimit) -> Option<LimitUsage>> Forecast<'_, U> {
    /// The first moment from `at` on at which a rule denies the app, whatever the grants say.
    fn next_denial(&self, at: u64) -> Option<(u64, DecisionReason)> {
        let apps = &self.evaluator.policy().apps;
        let curfews = apps
            .schedules
            .iter()
            .filter(|curfew| {
                targets_app(
                    &curfew.apps,
                    self.app_id,
                    self.categories,
                    self.evaluator.app_names(),
                )
            })
            .filter_map(|curfew| {
                if self.utc_offset_min.is_none() {
                    let schedule_id = curfew.id.clone();
                    let reason = DecisionReason::CurfewTimeUnknown { schedule_id };
                    return curfew.blocks_at_some_time().then_some((at, reason));
                }
                let (start, end) = (&curfew.block_start_local, &curfew.block_end_local);
                let begins = self.next_window(&curfew.days, start, end, at)?;
                let schedule_id = curfew.id.clone();
                Some((begins, DecisionReason::ScheduleCurfew { schedule_id }))
            });
        let limits = apps
            .limits
            .iter()
            .filter(|limit| limit.mode == LimitMode::Strict)
            .filter(|limit| {
                limit.applies_to(self.app_id, self.categories, self.evaluator.app_names())
            })
            .filter_map(|limit| {
                let (reached, kind) = self.next_reached(limit, at)?;
                let limit_id = limit.id.clone();
                Some((reached, DecisionReason::LimitReached { limit_id, kind }))
            });
        // The first of several at the same moment, which is the one that the evaluator names.
        let first = curfews.chain(limits).min_by_key(|(begins, _)| *begins);
        let is_denied_by_name = self.evaluator.denies_app(self.app_id);
        if is_denied_by_name && first.as_ref().is_none_or(|(begins, _)| *begins > at) {
            return Some((at, DecisionReason::ExplicitDeny));
        }
        first
    }

    fn next_reached(&self, limit: &AppLimit, at: u64) -> Option<(u64, LimitKind)> {
        if !limit.blocked_schedules.is_empty() && self.utc_offset_min.is_none() {
            return Some((at, LimitKind::Unknown));
        }
        let blocked = limit
            .blocked_schedules
            .iter()
            .filter_map(|s| self.next_window(&s.days, &s.block_start_local, &s.block_end_local, at))
            .min()
            .map(|begins| (begins, LimitKind::BlockedSchedule));
        let used_up = if limit.needs_usage() {
            match (self.usage)(limit) {
                None => Some((at, LimitKind::Unknown)),
                Some(usage) => limit
                    .daily_budget_minutes
                    .and_then(|minutes| self.budget_end(u64::from(minutes) * 60, usage, at))
                    .map(|end| (end, LimitKind::DailyBudget)),
            }
        } else {
            None
        };
        blocked
            .into_iter()
            .chain(used_up)
            .min_by_key(|(begins, _)| *begins)
    }

    /// The first moment from `at` on at which a daily budget of `budget_secs` is used up. The app counts all the
    /// time from now on, and a new day begins with nothing used.
    fn budget_end(&self, budget_secs: u64, usage: LimitUsage, at: u64) -> Option<u64> {
        let left = budget_secs.saturating_sub(usage.foreground_secs_today);
        let today = at.max(self.now.saturating_add(left));
        let Some(offset) = self.utc_offset_min else {
            return Some(today);
        };
        let midnight = local_midnight(self.now, offset).saturating_add(SECS_PER_DAY);
        if today < midnight {
            return Some(today);
        }
        let tomorrow = at.max(midnight.saturating_add(budget_secs));
        (tomorrow < midnight.saturating_add(SECS_PER_DAY)).then_some(tomorrow)
    }

    /// The first moment from `at` on that lies in a window of local time, if there is one before the end of the next
    /// local day.
    fn next_window(&self, days: &[Weekday], start: &str, end: &str, at: u64) -> Option<u64> {
        let offset = self.utc_offset_min?;
        if window_is_active(days, start, end, LocalTimeContext::from_unix(at, offset)) {
            return Some(at);
        }
        let (start, end) = (parse_hh_mm(start)?, parse_hh_mm(end)?);
        // Equal times mean the whole day.
        let begins_after = if start == end {
            0
        } else {
            u64::from(start) * 60
        };
        let midnight = local_midnight(at, offset);
        [midnight, midnight.saturating_add(SECS_PER_DAY)]
            .into_iter()
            .map(|midnight| midnight.saturating_add(begins_after))
            .find(|begins| {
                *begins > at && days.contains(&LocalTimeContext::from_unix(*begins, offset).weekday)
            })
    }
}

/// The local midnight at or before `ts`.
pub(crate) fn local_midnight(ts: u64, utc_offset_min: i32) -> u64 {
    let since = i64::try_from(ts)
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(utc_offset_min) * 60)
        .rem_euclid(86_400)
        .unsigned_abs();
    ts.saturating_sub(since)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant_use::SINGLE_USE_SECS;
    use crate::{
        AppSchedule, ClockTamperReason, Decision, GrantScope, LimitSchedule, PolicyBundle,
        StarterProfileKind, build_starter_policy,
    };

    /// Friday 2026-12-25 00:00 UTC.
    const MIDNIGHT: u64 = 1_798_156_800;
    const MIN: u64 = 60;
    const NOON: u64 = MIDNIGHT + 720 * MIN;
    const GAME: &str = "org.example.game";
    const EVERY_DAY: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    fn limit(id: &str) -> AppLimit {
        AppLimit {
            id: id.to_owned(),
            apps: vec![GAME.to_owned()],
            daily_budget_minutes: None,
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode: LimitMode::Strict,
        }
    }

    fn budget(minutes: u32) -> AppLimit {
        AppLimit {
            daily_budget_minutes: Some(minutes),
            ..limit("budget")
        }
    }

    fn blocked(days: &[Weekday], start: &str, end: &str) -> AppLimit {
        AppLimit {
            blocked_schedules: vec![LimitSchedule {
                days: days.to_vec(),
                block_start_local: start.to_owned(),
                block_end_local: end.to_owned(),
            }],
            ..limit("hours")
        }
    }

    fn curfew(days: &[Weekday], start: &str, end: &str) -> AppSchedule {
        AppSchedule {
            id: "night".to_owned(),
            apps: vec!["category:games".to_owned()],
            days: days.to_vec(),
            block_start_local: start.to_owned(),
            block_end_local: end.to_owned(),
            timezone: "UTC".to_owned(),
        }
    }

    fn grant(id: &str, scope: GrantScope, from: u64, until: u64) -> UnlockGrant {
        UnlockGrant {
            grant_id: id.to_owned(),
            device_id: "dev_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope,
            reason: String::new(),
            not_before: from,
            expires_at: until,
            single_use: false,
        }
    }

    fn allow_game(id: &str, from: u64, until: u64) -> UnlockGrant {
        grant(id, GrantScope::AllowApp(GAME.to_owned()), from, until)
    }

    fn rules(limits: Vec<AppLimit>, schedules: Vec<AppSchedule>) -> PolicyBundle {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 30);
        policy.device_id = Some("dev_1".to_owned());
        policy.enforcement.fail_closed_on_clock_tamper = true;
        policy.apps.deny.clear();
        policy.apps.limits = limits;
        policy.apps.schedules = schedules;
        policy
    }

    fn used(secs: u64) -> LimitUsage {
        LimitUsage {
            foreground_secs_today: secs,
            ..LimitUsage::default()
        }
    }

    fn left(evaluator: &PolicyEvaluator, used_secs: u64) -> AppTimeLeft {
        left_with(
            evaluator,
            Some(0),
            &GrantUses::default(),
            Some(used(used_secs)),
        )
    }

    fn left_with(
        evaluator: &PolicyEvaluator,
        utc_offset_min: Option<i32>,
        uses: &GrantUses,
        usage: Option<LimitUsage>,
    ) -> AppTimeLeft {
        let clock = ClockHealth::Verified { trusted_now: NOON };
        evaluator.app_time_left(GAME, &["games"], clock, utc_offset_min, uses, |_| usage)
    }

    fn by_limit(ends_at: u64, limit_id: &str, kind: LimitKind) -> AppTimeLeft {
        let limit_id = limit_id.to_owned();
        AppTimeLeft::Until {
            ends_at,
            reason: DecisionReason::LimitReached { limit_id, kind },
            grant_id: None,
        }
    }

    /// The end of the budget, which is when `grant` is over.
    fn after(grant: &str, ends_at: u64) -> AppTimeLeft {
        let AppTimeLeft::Until { reason, .. } = by_limit(ends_at, "budget", LimitKind::DailyBudget)
        else {
            unreachable!("it has an end");
        };
        AppTimeLeft::Until {
            ends_at,
            reason,
            grant_id: Some(grant.to_owned()),
        }
    }

    fn by_curfew(ends_at: u64) -> AppTimeLeft {
        let schedule_id = "night".to_owned();
        AppTimeLeft::Until {
            ends_at,
            reason: DecisionReason::ScheduleCurfew { schedule_id },
            grant_id: None,
        }
    }

    #[test]
    fn the_earliest_strict_rule_ends_the_time() {
        let hours = blocked(&[Weekday::Fri], "13:00", "14:00");
        let night = curfew(&[Weekday::Fri], "12:30", "06:00");
        let of = |limits: &[&AppLimit], curfews: &[&AppSchedule]| {
            let limits = limits.iter().map(|&limit| limit.clone()).collect();
            let curfews = curfews.iter().map(|&curfew| curfew.clone()).collect();
            left(&PolicyEvaluator::new(rules(limits, curfews)), 30 * MIN)
        };
        let budget_end = by_limit(NOON + 15 * MIN, "budget", LimitKind::DailyBudget);
        assert_eq!(of(&[&hours, &budget(45)], &[&night]), budget_end);
        assert_eq!(
            of(&[&hours, &budget(120)], &[&night]),
            by_curfew(NOON + 30 * MIN)
        );
        assert_eq!(
            of(&[&hours, &budget(120)], &[]),
            by_limit(NOON + 60 * MIN, "hours", LimitKind::BlockedSchedule)
        );
        assert_eq!(
            of(&[&budget(30)], &[]),
            by_limit(NOON, "budget", LimitKind::DailyBudget),
            "denied already"
        );
        assert_eq!(of(&[], &[]), AppTimeLeft::NoEnd);
    }

    #[test]
    fn what_only_warns_or_is_about_opening_or_another_app_ends_nothing() {
        let soft = AppLimit {
            mode: LimitMode::Soft,
            ..budget(1)
        };
        let opening = AppLimit {
            max_opens_per_day: Some(1),
            cool_down_minutes: Some(10),
            ..limit("opens")
        };
        let other = AppLimit {
            apps: vec!["org.example.chat".to_owned(), "category:video".to_owned()],
            ..budget(1)
        };
        let evaluator = PolicyEvaluator::new(rules(vec![soft, opening, other], Vec::new()));
        let usage = Some(LimitUsage {
            foreground_secs_today: 3_600,
            opens_today: 5,
            last_session_ended_at: Some(NOON),
        });
        let uses = GrantUses::default();
        assert_eq!(
            left_with(&evaluator, Some(0), &uses, usage),
            AppTimeLeft::NoEnd
        );
    }

    #[test]
    fn an_app_that_is_denied_by_name_has_no_time() {
        let mut policy = rules(vec![budget(60)], Vec::new());
        policy.apps.deny = vec![GAME.to_owned()];
        let evaluator = PolicyEvaluator::new(policy);
        assert_eq!(
            left(&evaluator, 0),
            AppTimeLeft::Until {
                ends_at: NOON,
                reason: DecisionReason::ExplicitDeny,
                grant_id: None
            }
        );
        assert_eq!(
            left(&evaluator, 60 * MIN),
            by_limit(NOON, "budget", LimitKind::DailyBudget)
        );
    }

    #[test]
    fn a_new_day_brings_a_new_budget() {
        // Eleven hours are left at noon for a budget of 13, so the day ends first.
        let evaluator = PolicyEvaluator::new(rules(vec![budget(780)], Vec::new()));
        assert_eq!(
            left(&evaluator, 120 * MIN),
            by_limit(NOON + 660 * MIN, "budget", LimitKind::DailyBudget)
        );
        assert_eq!(left(&evaluator, 0), AppTimeLeft::NoEnd);
        let short = PolicyEvaluator::new(rules(vec![budget(90)], Vec::new()));
        let pause = grant("p", GrantScope::PauseFiltering, 0, NOON + 725 * MIN);
        assert_eq!(
            left(&short.with_grants(vec![pause]), 90 * MIN),
            by_limit(
                MIDNIGHT + 1_440 * MIN + 90 * MIN,
                "budget",
                LimitKind::DailyBudget
            )
        );
        // Where it is 23:00, an hour is left of the day and two hours of the budget.
        let late = PolicyEvaluator::new(rules(vec![budget(120)], Vec::new()));
        assert_eq!(
            left_with(&late, Some(660), &GrantUses::default(), Some(used(0))),
            by_limit(NOON + 180 * MIN, "budget", LimitKind::DailyBudget)
        );
    }

    #[test]
    fn what_is_unknown_is_never_time_left() {
        let uses = GrantUses::default();
        let counted = PolicyEvaluator::new(rules(vec![budget(60)], Vec::new()));
        let unknown = |id| by_limit(NOON, id, LimitKind::Unknown);
        assert_eq!(left_with(&counted, Some(0), &uses, None), unknown("budget"));
        let hours = blocked(&EVERY_DAY, "13:00", "14:00");
        let hours = PolicyEvaluator::new(rules(vec![hours], Vec::new()));
        assert_eq!(
            left_with(&hours, None, &uses, Some(used(0))),
            unknown("hours")
        );

        let night = curfew(&EVERY_DAY, "13:00", "14:00");
        let night_only = PolicyEvaluator::new(rules(Vec::new(), vec![night.clone()]));
        let night_unknown = |grant_id: Option<&str>, ends_at| AppTimeLeft::Until {
            ends_at,
            reason: DecisionReason::CurfewTimeUnknown {
                schedule_id: "night".to_owned(),
            },
            grant_id: grant_id.map(str::to_owned),
        };
        let without_time =
            |evaluator: &PolicyEvaluator| left_with(evaluator, None, &uses, Some(used(0)));
        assert_eq!(without_time(&night_only), night_unknown(None, NOON));
        let both = PolicyEvaluator::new(rules(vec![budget(60)], vec![night]));
        assert_eq!(without_time(&both), night_unknown(None, NOON));
        let granted = both.with_grants(vec![allow_game("g", 0, NOON + 9_000)]);
        assert_eq!(
            without_time(&granted),
            night_unknown(Some("g"), NOON + 9_001)
        );
        let never = PolicyEvaluator::new(rules(Vec::new(), vec![curfew(&[], "13:00", "14:00")]));
        assert_eq!(without_time(&never), AppTimeLeft::NoEnd);
    }

    #[test]
    fn a_clock_that_is_not_trusted_ends_the_time_if_the_policy_says_so() {
        let tampered = ClockHealth::Tampered {
            reason: ClockTamperReason::WallClockMovedBackwards,
            trusted_now: NOON,
            detected_wall_ts: 0,
        };
        let forecast = |fail_closed, app| {
            let mut policy = rules(vec![budget(60)], Vec::new());
            policy.enforcement.fail_closed_on_clock_tamper = fail_closed;
            let evaluator =
                PolicyEvaluator::new(policy).with_grants(vec![allow_game("g", 0, NOON + 9_000)]);
            let uses = GrantUses::default();
            evaluator.app_time_left(app, &[], tampered, Some(0), &uses, |_| Some(used(0)))
        };
        assert_eq!(
            forecast(true, GAME),
            AppTimeLeft::Until {
                ends_at: NOON,
                reason: DecisionReason::ClockTamperFailClosed,
                grant_id: None
            },
            "whatever a grant says"
        );
        assert_eq!(forecast(true, "org.example.other"), AppTimeLeft::NoEnd);
        assert_eq!(forecast(false, GAME), after("g", NOON + 9_001));
    }

    #[test]
    fn a_grant_moves_the_end_only_for_its_app_its_device_and_its_time() {
        let policy = rules(vec![budget(30)], Vec::new());
        let used_up = |grants| {
            let evaluator = PolicyEvaluator::new(policy.clone()).with_grants(grants);
            left(&evaluator, 30 * MIN)
        };
        let ends = |at| by_limit(at, "budget", LimitKind::DailyBudget);
        assert_eq!(
            used_up(vec![allow_game("g", 0, NOON + 600)]),
            after("g", NOON + 601)
        );
        // The second one takes over where the first one ends.
        assert_eq!(
            used_up(vec![
                allow_game("a", 0, NOON + 600),
                allow_game("b", NOON + 601, NOON + 900),
            ]),
            after("b", NOON + 901)
        );
        let pause = grant("p", GrantScope::PauseFiltering, 0, NOON + 60);
        assert_eq!(used_up(vec![pause]), after("p", NOON + 61));

        let other_app = GrantScope::AllowApp("org.example.chat".to_owned());
        let other_device = UnlockGrant {
            device_id: "dev_2".to_owned(),
            ..allow_game("d", 0, NOON + 600)
        };
        for useless in [
            grant("o", other_app, 0, NOON + 600),
            grant("t", GrantScope::TravelWindow, 0, NOON + 600),
            other_device,
            allow_game("expired", 0, NOON - 1),
            allow_game("later", NOON + 1, NOON + 600),
        ] {
            assert_eq!(used_up(vec![useless]), ends(NOON));
        }
        let forever = allow_game("g", 0, u64::MAX);
        assert_eq!(used_up(vec![forever]), AppTimeLeft::NoEnd);
    }

    #[test]
    fn a_single_use_grant_begins_when_the_app_would_be_denied() {
        let single = |id: &str, until| UnlockGrant {
            single_use: true,
            ..allow_game(id, 0, until)
        };
        let day = NOON + 86_000;
        let evaluator = PolicyEvaluator::new(rules(vec![budget(60)], Vec::new()))
            .with_grants(vec![single("one", day)]);
        let ends = |at| by_limit(at, "budget", LimitKind::DailyBudget);
        let mut uses = GrantUses::default();
        let half_used =
            |uses: &GrantUses| left_with(&evaluator, Some(0), uses, Some(used(30 * MIN)));
        assert_eq!(
            half_used(&uses),
            after("one", NOON + 30 * MIN + SINGLE_USE_SECS + 1)
        );
        assert_eq!(uses.ends_at("one"), None, "looking begins nothing");

        uses.begin(&single("one", day), NOON - 600);
        assert_eq!(
            half_used(&uses),
            after("one", NOON - 600 + SINGLE_USE_SECS + 1)
        );
        let mut spent = GrantUses::default();
        spent.begin(&single("one", day), NOON - 2 * SINGLE_USE_SECS);
        assert_eq!(half_used(&spent), ends(NOON + 30 * MIN));
    }

    /// The first moment of the next day at which the evaluator denies, found by asking it for every minute.
    fn asked_every_minute(evaluator: &PolicyEvaluator, used_secs: u64, offset: i32) -> AppTimeLeft {
        let day_of = |ts: u64| local_midnight(ts, offset);
        for minute in 0..=1_440 {
            let ts = NOON + minute * MIN;
            let usage = if day_of(ts) == day_of(NOON) {
                used_secs + minute * MIN
            } else {
                ts - day_of(ts)
            };
            let decision = evaluator.evaluate_app_with_usage(
                GAME,
                &["games"],
                ClockHealth::Verified { trusted_now: ts },
                Some(LocalTimeContext::from_unix(ts, offset)),
                |_| Some(used(usage)),
            );
            if let Decision::Deny(reason) = decision {
                return AppTimeLeft::Until {
                    ends_at: ts,
                    reason,
                    grant_id: None,
                };
            }
        }
        AppTimeLeft::NoEnd
    }

    #[test]
    fn the_forecast_is_what_the_evaluator_decides_later() {
        let windows = [
            ("22:30", "06:30"),
            ("00:00", "00:00"),
            ("09:00", "17:00"),
            ("12:01", "12:00"),
            ("00:00", "07:00"),
        ];
        let day_sets: [&[Weekday]; 4] = [&EVERY_DAY, &[Weekday::Fri], &[Weekday::Sat], &[]];
        for (start, end) in windows {
            for days in day_sets {
                for offset in [-720, -300, 0, 345, 840] {
                    for (minutes, used_min) in [(60, 0), (60, 60), (700, 10), (1_440, 0)] {
                        let policies = [
                            rules(vec![budget(minutes), blocked(days, start, end)], Vec::new()),
                            rules(vec![budget(minutes)], vec![curfew(days, start, end)]),
                        ];
                        for policy in policies {
                            let evaluator = PolicyEvaluator::new(policy);
                            let usage = Some(used(used_min * MIN));
                            let uses = GrantUses::default();
                            assert_eq!(
                                left_with(&evaluator, Some(offset), &uses, usage),
                                asked_every_minute(&evaluator, used_min * MIN, offset),
                                "{start} {end} {days:?} {offset} {minutes} {used_min}"
                            );
                        }
                    }
                }
            }
        }
    }
}
