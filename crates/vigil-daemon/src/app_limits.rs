//! Sessions of apps on this device today, the limits of the signed policy applied to them, and the
//! events about those limits that the server has not acknowledged.
//!
//! `vigil-core` decides. This keeps what the decision needs: foreground seconds, opens and the end of
//! the last session for each app since local midnight, kept across restarts so that a restart does not
//! hand out a new budget.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::usage::local_day;
use vigil_core::usage_collect::{categorize_app, reported_attributes};
use vigil_core::{
    AppCategory, AppId, AppLimit, ClockHealth, Decision, DecisionReason, LimitKind, LimitUsage,
    LocalTimeContext, PolicyEvaluator, UsageAttributes, UsageEvent, UsageEventId, UsageEventName,
};

/// Most events that are kept for the server. Past it the oldest is dropped and logged.
pub const MAX_PENDING_USAGE_EVENTS: usize = 2_000;

const SECS_PER_DAY: i64 = 86_400;

/// What happened today to one app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AppDay {
    /// The categories the app was opened with.
    categories: Vec<String>,
    /// Foreground seconds of sessions that ended today.
    foreground_secs: u64,
    /// Sessions opened today.
    opens: u32,
    /// When the last session ended.
    last_ended_at: Option<u64>,
    /// Up to when the open session was counted: when it began, was last seen, or local midnight.
    open_since: Option<u64>,
    /// Limits and curfews that the open session went past, so that each is reported once per session.
    overridden: BTreeSet<String>,
    /// What denied the open session when it was last checked, as [`rule_that_denied`] names it.
    #[serde(default)]
    denied_by: Option<String>,
}

impl AppDay {
    fn begin(&mut self, categories: &[&str], now: u64) {
        self.categories = categories.iter().map(|c| (*c).to_owned()).collect();
        if self.open_since.is_none() {
            self.open_since = Some(now);
            self.opens = self.opens.saturating_add(1);
            self.overridden.clear();
        }
    }

    fn foreground_at(&self, now: u64) -> u64 {
        self.foreground_secs + self.open_since.map_or(0, |since| now.saturating_sub(since))
    }
}

/// Counters for the local day, and the limit events that are still to be sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLimitTracker {
    /// The local day the counters are for, in days since 1970-01-01.
    day: Option<i64>,
    apps: BTreeMap<String, AppDay>,
    /// Limits reached today, as `<limit>:<kind>` or `<curfew>:curfew`, so that each is reported once a day.
    reported: BTreeSet<String>,
    pending: Vec<UsageEvent>,
}

/// When something happens: the trusted time and how far local time is ahead of UTC.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    /// The device's clock, as the agent checked it.
    pub clock: ClockHealth,
    /// Minutes that local time is ahead of UTC, or `None` if the device does not know. Without it,
    /// no limit that depends on the day or the hour can be shown to be unmet.
    pub utc_offset_min: Option<i32>,
}

impl Moment {
    fn now(self) -> u64 {
        self.clock.trusted_now()
    }

    /// The offset, if it is one that exists.
    fn offset(self) -> Option<i32> {
        self.utc_offset_min
            .filter(|min| (-720..=840).contains(min) && min % 15 == 0)
    }

    fn local_time(self) -> Option<LocalTimeContext> {
        self.offset()
            .map(|offset| LocalTimeContext::from_unix(self.now(), offset))
    }
}

/// Whether a session is starting or already running, which decides what counts against a limit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Launch,
    Running,
}

impl AppLimitTracker {
    /// Decide whether `app` may open now, and start its session if it may.
    ///
    /// `evaluator` holds the policy and every grant except the single-use ones. When it denies,
    /// `single_use_grant` is asked for a single-use grant that allows the app, so that one is used only
    /// when it is needed; it returns the grant's ID if its use begins or runs.
    ///
    /// A `strict` limit that is reached denies, and is reported. A `soft` one allows, and both reaching
    /// it and going on are reported.
    pub fn launch(
        &mut self,
        evaluator: &PolicyEvaluator,
        single_use_grant: impl FnOnce() -> Option<String>,
        app: &AppId,
        categories: &[&str],
        at: Moment,
    ) -> Decision {
        let now = at.now();
        self.roll(at);
        let decision = self.decide(
            evaluator,
            single_use_grant,
            app,
            categories,
            at,
            Check::Launch,
        );
        if let Decision::Allow(_) = decision {
            let day = self.apps.entry(app.as_str().to_owned()).or_default();
            day.begin(categories, now);
            day.denied_by = None;
        }
        self.report(&decision, app, categories, at);
        decision
    }

    /// Start the session of `app` although `decision` denied it, because the app runs and was not
    /// stopped.
    pub fn launch_denied(
        &mut self,
        decision: &Decision,
        app: &AppId,
        categories: &[&str],
        at: Moment,
    ) {
        self.roll(at);
        let day = self.apps.entry(app.as_str().to_owned()).or_default();
        day.begin(categories, at.now());
        day.denied_by = rule_that_denied(decision);
    }

    /// The apps with an open session.
    #[must_use]
    pub fn open_apps(&self) -> Vec<AppId> {
        self.apps
            .iter()
            .filter(|(_, day)| day.open_since.is_some())
            .filter_map(|(id, _)| AppId::try_from(id.clone()).ok())
            .collect()
    }

    /// Count `secs` of foreground time for the open session of `app`, up to now. The rest of the time
    /// since it was last counted was not seen, and is left out.
    pub fn add_time(&mut self, app: &AppId, secs: u64, at: Moment) {
        self.roll(at);
        let now = at.now();
        let today = at
            .offset()
            .map_or(secs, |offset| secs.min(since_midnight(now, offset)));
        if let Some(day) = self.apps.get_mut(app.as_str())
            && day.open_since.is_some()
        {
            day.foreground_secs = day.foreground_secs.saturating_add(today);
            day.open_since = Some(now);
        }
    }

    /// End the session of `app` at the time that [`Self::add_time`] last counted, or when it began.
    pub fn end_where_counted(&mut self, app: &AppId) {
        if let Some(day) = self.apps.get_mut(app.as_str())
            && let Some(counted_until) = day.open_since
        {
            end_session(day, counted_until);
        }
    }

    /// End the session of `app`.
    pub fn close(&mut self, app: &AppId, at: Moment) {
        self.roll(at);
        if let Some(day) = self.apps.get_mut(app.as_str()) {
            end_session(day, at.now());
        }
    }

    /// Decide again for every open session, with the time it has run so far. Returns the apps that are now
    /// denied, for a caller that can stop them. Their sessions go on, and count, until they are closed. A
    /// session that was denied before and still runs is reported once as overriding the limit. The opens and
    /// the cool-down are checked only when an app opens, so they never deny a session that is running.
    pub fn recheck(
        &mut self,
        evaluator: &PolicyEvaluator,
        mut single_use_grant: impl FnMut(&AppId) -> Option<String>,
        at: Moment,
    ) -> Vec<(AppId, Decision)> {
        self.roll(at);
        let open: Vec<(String, Vec<String>)> = self
            .apps
            .iter()
            .filter(|(_, day)| day.open_since.is_some())
            .map(|(id, day)| (id.clone(), day.categories.clone()))
            .collect();
        let mut stopped = Vec::new();
        for (id, categories) in open {
            let Ok(app) = AppId::try_from(id) else {
                continue;
            };
            let categories: Vec<&str> = categories.iter().map(String::as_str).collect();
            let decision = self.decide(
                evaluator,
                || single_use_grant(&app),
                &app,
                &categories,
                at,
                Check::Running,
            );
            self.report(&decision, &app, &categories, at);
            let granted = matches!(
                decision,
                Decision::Allow(DecisionReason::ActiveGrant { .. })
            );
            let went_on = self.apps.get_mut(app.as_str()).is_some_and(|day| {
                let before = std::mem::replace(&mut day.denied_by, rule_that_denied(&decision));
                before.is_some_and(|rule| !granted && day.overridden.insert(rule))
            });
            if went_on {
                self.push(UsageEventName::LimitOverridden, &app, &categories, at);
            }
            if decision.is_denied() {
                stopped.push((app, decision));
            }
        }
        stopped
    }

    /// The events to send next, oldest first.
    #[must_use]
    pub fn pending_events(&self) -> &[UsageEvent] {
        &self.pending[..self.pending.len().min(vigil_core::usage::MAX_USAGE_EVENTS)]
    }

    /// Forget the first `count` events, which the server stored.
    pub fn acknowledge(&mut self, count: usize) {
        self.pending.drain(..count.min(self.pending.len()));
    }

    fn decide(
        &self,
        evaluator: &PolicyEvaluator,
        single_use_grant: impl FnOnce() -> Option<String>,
        app: &AppId,
        categories: &[&str],
        at: Moment,
        check: Check,
    ) -> Decision {
        let decision = evaluator.evaluate_app_with_usage(
            app.as_str(),
            categories,
            at.clock,
            at.local_time(),
            |limit| self.usage(limit, at, check),
        );
        if decision.is_denied()
            && let Some(grant_id) = single_use_grant()
        {
            return Decision::Allow(DecisionReason::ActiveGrant { grant_id });
        }
        decision
    }

    /// Usage of all the apps that `limit` covers, or `None` if the local day is unknown.
    fn usage(&self, limit: &AppLimit, at: Moment, check: Check) -> Option<LimitUsage> {
        at.offset()?;
        let now = at.now();
        let covered = self.apps.iter().filter(|(id, day)| {
            let categories: Vec<&str> = day.categories.iter().map(String::as_str).collect();
            limit.applies_to(id, &categories)
        });
        let mut usage = LimitUsage::default();
        for (_, day) in covered {
            usage.foreground_secs_today += day.foreground_at(now);
            if check == Check::Launch {
                usage.opens_today = usage.opens_today.saturating_add(day.opens);
                usage.last_session_ended_at = usage.last_session_ended_at.max(day.last_ended_at);
            }
        }
        Some(usage)
    }

    /// Seconds that count against the daily budget of `limit` on the local day of `at`, or `None` if they are
    /// unknown. Unlike everything else here it starts no new day, because looking must not change what is reported.
    #[must_use]
    pub fn used_on_day(&self, limit: &AppLimit, at: Moment) -> Option<u64> {
        let today = local_day(at.now(), at.offset()?);
        match self.day {
            Some(day) if day > today => None,
            Some(day) if day == today => {
                let covered = self.apps.iter().filter(|(id, day)| {
                    let categories: Vec<&str> = day.categories.iter().map(String::as_str).collect();
                    limit.applies_to(id, &categories)
                });
                // The time since the open session was last seen is not counted yet, and may never be.
                Some(covered.map(|(_, day)| day.foreground_secs).sum())
            }
            _ => Some(0),
        }
    }

    /// Record the events that `decision` calls for.
    fn report(&mut self, decision: &Decision, app: &AppId, categories: &[&str], at: Moment) {
        if let Decision::Deny(DecisionReason::ScheduleCurfew { .. }) = decision
            && let Some(rule) = rule_that_denied(decision)
            && self.reported.insert(rule)
        {
            self.push(UsageEventName::LimitReached, app, categories, at);
        }
        let (Decision::Allow(DecisionReason::LimitReached { limit_id, kind })
        | Decision::Deny(DecisionReason::LimitReached { limit_id, kind })) = decision
        else {
            return;
        };
        if self
            .reported
            .insert(format!("{limit_id}:{}", kind.as_str()))
        {
            self.push(UsageEventName::LimitReached, app, categories, at);
        }
        if decision.is_allowed()
            && self
                .apps
                .get_mut(app.as_str())
                .is_some_and(|day| day.overridden.insert(limit_id.clone()))
        {
            self.push(UsageEventName::LimitOverridden, app, categories, at);
        }
        if *kind == LimitKind::Unknown {
            tracing::warn!(
                limit_id,
                "a limit applies but what it depends on is unknown"
            );
        }
    }

    fn push(&mut self, name: UsageEventName, app: &AppId, categories: &[&str], at: Moment) {
        let event_id = UsageEventId::try_from(format!("evt_{}", Uuid::new_v4().simple()))
            .expect("a UUID in simple form is an event ID");
        let (_, sensitive) = categorize_app(app);
        let attributes = if sensitive {
            reported_attributes(app)
        } else {
            UsageAttributes {
                app_id: Some(app.clone()),
                app_category: categories
                    .iter()
                    .find_map(|c| serde_json::from_value::<AppCategory>(serde_json::json!(c)).ok()),
                domain: None,
            }
        };
        self.pending.push(UsageEvent {
            event_id,
            ts: at.now(),
            utc_offset_min: at.offset().unwrap_or(0),
            name,
            attributes,
        });
        // ponytail: drops the oldest past the bound and only logs it; aggregate the dropped ones into
        // one event, as the outbox does for tamper events, if devices stay offline that long.
        if self.pending.len() > MAX_PENDING_USAGE_EVENTS {
            self.pending.remove(0);
            tracing::error!("a limit event was dropped because too many were waiting to be sent");
        }
    }

    /// Start a new day's counters once the local day moves on. A day earlier than the counters', as
    /// after a change of time zone, keeps them, so that changing the zone back gives no new budget.
    fn roll(&mut self, at: Moment) {
        let Some(offset) = at.offset() else {
            return;
        };
        let now = at.now();
        let today = local_day(now, offset);
        if self.day.is_some_and(|day| day >= today) {
            return;
        }
        let midnight = now.saturating_sub(since_midnight(now, offset));
        self.day = Some(today);
        self.reported.clear();
        self.apps.retain(|_, day| day.open_since.is_some());
        for day in self.apps.values_mut() {
            *day = AppDay {
                categories: std::mem::take(&mut day.categories),
                opens: 1,
                open_since: day.open_since.map(|since| since.max(midnight)),
                overridden: std::mem::take(&mut day.overridden),
                ..AppDay::default()
            };
        }
    }
}

/// Seconds since local midnight.
pub(crate) fn since_midnight(now: u64, utc_offset_min: i32) -> u64 {
    i64::try_from(now)
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(utc_offset_min) * 60)
        .rem_euclid(SECS_PER_DAY)
        .unsigned_abs()
}

/// The limit or curfew that denied, if one did. A curfew is written as `<curfew>:curfew`, which no limit
/// has as its ID.
fn rule_that_denied(decision: &Decision) -> Option<String> {
    match decision {
        Decision::Deny(DecisionReason::LimitReached { limit_id, .. }) => Some(limit_id.clone()),
        Decision::Deny(DecisionReason::ScheduleCurfew { schedule_id }) => {
            Some(format!("{schedule_id}:curfew"))
        }
        _ => None,
    }
}

fn end_session(day: &mut AppDay, now: u64) {
    if let Some(since) = day.open_since.take() {
        day.foreground_secs += now.saturating_sub(since);
        day.last_ended_at = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::{
        AppLimit, GrantScope, LimitMode, LimitSchedule, PolicyBundle, StarterProfileKind,
        UnlockGrant, Weekday, build_starter_policy,
    };

    use super::*;

    const NOTHING_STOPPED: Vec<(AppId, Decision)> = Vec::new();

    /// Friday 2026-12-25 00:00 UTC.
    const MIDNIGHT: u64 = 1_798_156_800;
    const MIN: u64 = 60;
    const GAME: &str = "org.example.game";
    const CHAT: &str = "org.example.chat";

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn at(ts: u64) -> Moment {
        Moment {
            clock: ClockHealth::Verified { trusted_now: ts },
            utc_offset_min: Some(0),
        }
    }

    #[test]
    fn looking_at_what_is_used_changes_nothing() {
        let rules = evaluator(vec![limit(LimitMode::Soft)], Vec::new());
        let games = limit(LimitMode::Soft);
        let mut tracker = AppLimitTracker::default();
        let noon = MIDNIGHT + 720 * MIN;
        assert_eq!(tracker.used_on_day(&games, at(noon)), Some(0));
        tracker.launch(&rules, || None, &app(GAME), &["games"], at(noon));
        tracker.launch(&rules, || None, &app(CHAT), &["messaging"], at(noon));
        tracker.add_time(&app(GAME), 15, at(noon));
        tracker.add_time(&app(CHAT), 15, at(noon));
        let before = tracker.clone();
        // The foreground was unknown for two hours, which are not counted.
        assert_eq!(tracker.used_on_day(&games, at(noon + 120 * MIN)), Some(15));
        let tomorrow = at(noon + 1_440 * MIN);
        assert_eq!(tracker.used_on_day(&games, tomorrow), Some(0));
        assert_eq!(tracker.used_on_day(&games, at(MIDNIGHT - 1)), None);
        let no_offset = Moment {
            utc_offset_min: None,
            ..at(noon)
        };
        assert_eq!(tracker.used_on_day(&games, no_offset), None);
        assert_eq!(tracker, before);
    }

    fn limit(mode: LimitMode) -> AppLimit {
        AppLimit {
            id: "games".to_owned(),
            apps: vec!["category:games".to_owned()],
            daily_budget_minutes: None,
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: None,
            mode,
        }
    }

    fn evaluator(limits: Vec<AppLimit>, grants: Vec<UnlockGrant>) -> PolicyEvaluator {
        let mut policy: PolicyBundle = build_starter_policy(
            StarterProfileKind::Standard,
            "pol",
            "usr",
            None,
            MIDNIGHT,
            1,
        );
        policy.apps.limits = limits;
        policy.apps.schedules.clear();
        PolicyEvaluator::new(policy).with_grants(grants)
    }

    fn no_grant() -> Option<String> {
        None
    }

    fn open(
        tracker: &mut AppLimitTracker,
        evaluator: &PolicyEvaluator,
        id: &str,
        ts: u64,
    ) -> Decision {
        tracker.launch(evaluator, no_grant, &app(id), &["games"], at(ts))
    }

    fn names(tracker: &AppLimitTracker) -> Vec<&'static str> {
        tracker
            .pending_events()
            .iter()
            .map(|e| e.name.as_str())
            .collect()
    }

    fn reached(kind: LimitKind) -> DecisionReason {
        DecisionReason::LimitReached {
            limit_id: "games".to_owned(),
            kind,
        }
    }

    #[test]
    fn a_strict_budget_blocks_from_its_last_second_across_the_apps_it_covers() {
        let rules = evaluator(
            vec![AppLimit {
                daily_budget_minutes: Some(30),
                ..limit(LimitMode::Strict)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        assert!(open(&mut tracker, &rules, GAME, MIDNIGHT).is_allowed());
        tracker.close(&app(GAME), at(MIDNIGHT + 20 * MIN));
        assert!(open(&mut tracker, &rules, CHAT, MIDNIGHT + 21 * MIN).is_allowed());
        tracker.close(&app(CHAT), at(MIDNIGHT + 31 * MIN - 1));

        assert!(
            open(&mut tracker, &rules, GAME, MIDNIGHT + 40 * MIN).is_allowed(),
            "one second is left"
        );
        assert_eq!(
            tracker.recheck(&rules, |_| None, at(MIDNIGHT + 40 * MIN)),
            NOTHING_STOPPED
        );
        let stopped = tracker.recheck(&rules, |_| None, at(MIDNIGHT + 40 * MIN + 1));
        assert_eq!(
            stopped,
            [(app(GAME), Decision::Deny(reached(LimitKind::DailyBudget)))]
        );
        assert_eq!(
            open(&mut tracker, &rules, GAME, MIDNIGHT + 50 * MIN),
            Decision::Deny(reached(LimitKind::DailyBudget))
        );
        assert_eq!(names(&tracker), ["vigil.limit.reached"], "reported once");
        let event = &tracker.pending_events()[0];
        assert_eq!(event.attributes.app_id, Some(app(GAME)));
        assert_eq!(event.attributes.app_category, Some(AppCategory::Games));
    }

    #[test]
    fn a_moderator_grant_lifts_a_strict_limit_and_a_single_use_one_only_when_needed() {
        let strict = AppLimit {
            max_opens_per_day: Some(1),
            ..limit(LimitMode::Strict)
        };
        let grant = UnlockGrant {
            grant_id: "grt_game".to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope: GrantScope::AllowApp(GAME.to_owned()),
            reason: String::new(),
            not_before: MIDNIGHT,
            expires_at: MIDNIGHT + 60 * MIN,
            single_use: false,
        };
        let budget = AppLimit {
            daily_budget_minutes: Some(1),
            ..limit(LimitMode::Strict)
        };
        let granted = evaluator(vec![budget], vec![grant]);
        let mut tracker = AppLimitTracker::default();
        open(&mut tracker, &granted, GAME, MIDNIGHT);
        tracker.close(&app(GAME), at(MIDNIGHT + 2 * MIN));
        assert_eq!(
            open(&mut tracker, &granted, GAME, MIDNIGHT + 3 * MIN),
            Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: "grt_game".to_owned()
            }),
            "the budget is used up, and the grant lifts it"
        );
        assert_eq!(
            tracker.recheck(&granted, |_| None, at(MIDNIGHT + 60 * MIN)),
            NOTHING_STOPPED
        );
        let stopped = tracker.recheck(&granted, |_| None, at(MIDNIGHT + 60 * MIN + 1));
        assert_eq!(stopped.len(), 1, "the session ends with the grant");
        assert_eq!(names(&tracker), ["vigil.limit.reached"]);

        let rules = evaluator(vec![strict], Vec::new());
        let mut tracker = AppLimitTracker::default();
        let mut asked = 0;
        tracker.launch(
            &rules,
            || {
                asked += 1;
                Some("grt_once".to_owned())
            },
            &app(GAME),
            &["games"],
            at(MIDNIGHT),
        );
        assert_eq!(asked, 0, "not needed for the first open");
        tracker.close(&app(GAME), at(MIDNIGHT + MIN));
        let decision = tracker.launch(
            &rules,
            || Some("grt_once".to_owned()),
            &app(GAME),
            &["games"],
            at(MIDNIGHT + 2 * MIN),
        );
        assert_eq!(
            decision,
            Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: "grt_once".to_owned()
            })
        );
        let stopped = tracker.recheck(&rules, |_| None, at(MIDNIGHT + 3 * MIN));
        assert!(stopped.is_empty(), "opens never end a running session");
        tracker.close(&app(GAME), at(MIDNIGHT + 4 * MIN));
        assert_eq!(
            open(&mut tracker, &rules, GAME, MIDNIGHT + 5 * MIN),
            Decision::Deny(reached(LimitKind::MaxOpens)),
            "a spent grant opens nothing"
        );
    }

    #[test]
    fn a_soft_limit_allows_and_reports_each_override_once_a_session() {
        let rules = evaluator(
            vec![AppLimit {
                daily_budget_minutes: Some(10),
                ..limit(LimitMode::Soft)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        open(&mut tracker, &rules, GAME, MIDNIGHT);
        assert_eq!(
            tracker.recheck(&rules, |_| None, at(MIDNIGHT + 10 * MIN)),
            NOTHING_STOPPED
        );
        assert_eq!(
            tracker.recheck(&rules, |_| None, at(MIDNIGHT + 11 * MIN)),
            NOTHING_STOPPED
        );
        assert_eq!(
            names(&tracker),
            ["vigil.limit.reached", "vigil.limit.overridden"]
        );
        tracker.close(&app(GAME), at(MIDNIGHT + 12 * MIN));
        assert_eq!(
            open(&mut tracker, &rules, GAME, MIDNIGHT + 13 * MIN),
            Decision::Allow(reached(LimitKind::DailyBudget))
        );
        assert_eq!(
            names(&tracker),
            [
                "vigil.limit.reached",
                "vigil.limit.overridden",
                "vigil.limit.overridden"
            ]
        );
        tracker.acknowledge(2);
        assert_eq!(names(&tracker), ["vigil.limit.overridden"]);
    }

    #[test]
    fn a_blocked_schedule_starts_on_its_first_minute_and_ends_before_its_last() {
        let rules = evaluator(
            vec![AppLimit {
                blocked_schedules: vec![LimitSchedule {
                    days: vec![Weekday::Fri],
                    block_start_local: "09:00".to_owned(),
                    block_end_local: "17:00".to_owned(),
                }],
                ..limit(LimitMode::Strict)
            }],
            Vec::new(),
        );
        let nine = MIDNIGHT + 9 * 60 * MIN;
        let five = MIDNIGHT + 17 * 60 * MIN;
        let mut tracker = AppLimitTracker::default();
        assert!(open(&mut tracker, &rules, GAME, nine - 1).is_allowed());
        assert_eq!(
            tracker.recheck(&rules, |_| None, at(nine - 1)),
            NOTHING_STOPPED
        );
        assert_eq!(tracker.recheck(&rules, |_| None, at(nine)).len(), 1);
        assert_eq!(
            open(&mut tracker, &rules, GAME, five - 1),
            Decision::Deny(reached(LimitKind::BlockedSchedule))
        );
        assert!(open(&mut tracker, &rules, GAME, five).is_allowed());
        // At UTC-1 it is still 16:00 there.
        let west = Moment {
            utc_offset_min: Some(-60),
            ..at(five)
        };
        tracker.close(&app(GAME), west);
        assert!(
            tracker
                .launch(&rules, no_grant, &app(GAME), &["games"], west)
                .is_denied()
        );
    }

    #[test]
    fn a_cool_down_and_opens_count_from_the_end_of_the_last_session() {
        let rules = evaluator(
            vec![AppLimit {
                cool_down_minutes: Some(15),
                max_opens_per_day: Some(2),
                ..limit(LimitMode::Strict)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        open(&mut tracker, &rules, GAME, MIDNIGHT);
        let ended = MIDNIGHT + 5 * MIN;
        tracker.close(&app(GAME), at(ended));
        assert_eq!(
            open(&mut tracker, &rules, GAME, ended + 15 * MIN - 1),
            Decision::Deny(reached(LimitKind::CoolDown))
        );
        assert!(open(&mut tracker, &rules, GAME, ended + 15 * MIN).is_allowed());
        tracker.close(&app(GAME), at(ended + 16 * MIN));
        assert_eq!(
            open(&mut tracker, &rules, GAME, ended + 60 * MIN),
            Decision::Deny(reached(LimitKind::MaxOpens))
        );
    }

    #[test]
    fn local_midnight_resets_the_day_and_an_unknown_offset_fails_closed() {
        let rules = evaluator(
            vec![AppLimit {
                daily_budget_minutes: Some(10),
                ..limit(LimitMode::Strict)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        let evening = MIDNIGHT + 23 * 60 * MIN;
        open(&mut tracker, &rules, GAME, evening);
        let tomorrow = MIDNIGHT + 24 * 60 * MIN;
        assert_eq!(tracker.recheck(&rules, |_| None, at(tomorrow - 1)).len(), 1);
        assert!(open(&mut tracker, &rules, GAME, tomorrow - 1).is_denied());
        assert!(open(&mut tracker, &rules, GAME, tomorrow).is_allowed());
        assert!(
            tracker
                .recheck(&rules, |_| None, at(tomorrow + 10 * MIN - 1))
                .is_empty(),
            "only today's time counts"
        );
        assert_eq!(
            tracker
                .recheck(&rules, |_| None, at(tomorrow + 10 * MIN))
                .len(),
            1
        );
        assert_eq!(names(&tracker).len(), 2, "reported again on the new day");

        let unknown = Moment {
            utc_offset_min: None,
            ..at(tomorrow + 30 * 60 * MIN)
        };
        assert_eq!(
            tracker.launch(&rules, no_grant, &app(GAME), &["games"], unknown),
            Decision::Deny(reached(LimitKind::Unknown))
        );
    }

    #[test]
    fn the_counters_survive_serialization() {
        let rules = evaluator(
            vec![AppLimit {
                daily_budget_minutes: Some(10),
                ..limit(LimitMode::Strict)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        open(&mut tracker, &rules, GAME, MIDNIGHT);
        tracker.close(&app(GAME), at(MIDNIGHT + 10 * MIN));
        open(&mut tracker, &rules, GAME, MIDNIGHT + 11 * MIN);
        let json = serde_json::to_string(&tracker).expect("json");
        let mut restored: AppLimitTracker = serde_json::from_str(&json).expect("read");
        assert_eq!(restored, tracker);
        assert!(open(&mut restored, &rules, GAME, MIDNIGHT + 12 * MIN).is_denied());
    }
}
