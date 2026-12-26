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

/// The time zone that is furthest ahead of UTC.
const LATEST_OFFSET_MIN: i32 = 840;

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

/// Use of websites without a break, so that going past a limit is reported once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WebsiteSession {
    category: AppCategory,
    overridden: BTreeSet<String>,
    denied_by: Option<String>,
}

/// Counters for the local day, and the limit events that are still to be sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLimitTracker {
    /// The local day the counters are for, in days since 1970-01-01.
    day: Option<i64>,
    /// How many minutes local time was ahead of UTC when that day began here. Files from before it was kept do not have
    /// it.
    #[serde(default)]
    day_offset_min: Option<i32>,
    apps: BTreeMap<String, AppDay>,
    /// Seconds today on websites, by the ID of the browser, empty if it is unknown, and by what they are for.
    #[serde(default)]
    websites: BTreeMap<String, BTreeMap<AppCategory, u64>>,
    /// The use of websites that the last sample found.
    #[serde(default)]
    website_session: Option<WebsiteSession>,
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
            .filter(|min| (-720..=LATEST_OFFSET_MIN).contains(min) && min % 15 == 0)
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

    /// Count `secs` up to now on websites of `category` in `browser`, or in an unknown one, against the limits that
    /// count websites, and report those that are reached. `None` for `category` ends the use of websites. This comes
    /// beside the session of the browser itself. Nothing can stop a website here, so a strict limit that is reached
    /// is reported, and gone past if the next sample finds the same use.
    pub fn follow_websites(
        &mut self,
        evaluator: &PolicyEvaluator,
        browser: Option<&AppId>,
        category: Option<AppCategory>,
        secs: u64,
        at: Moment,
    ) {
        self.roll(at);
        let Some(category) = category.filter(|c| *c != AppCategory::Browsers) else {
            self.website_session = None;
            return;
        };
        let Some(offset) = at.offset() else {
            return;
        };
        let browser = browser.map(AppId::as_str);
        let key = browser.unwrap_or_default().to_owned();
        let of_browser = self.websites.entry(key).or_default();
        *of_browser.entry(category).or_default() += secs.min(since_midnight(at.now(), offset));

        // An app may have been in front last, and nobody knows for how long. Only counted time decides here.
        let usage = |limit: &AppLimit| {
            Some(LimitUsage {
                foreground_secs_today: self.counted_secs(limit),
                ..LimitUsage::default()
            })
        };
        let decision = evaluator.evaluate_websites_with_usage(browser, category, at.clock, usage);
        let previous = self.website_session.take();
        let mut session = previous
            .filter(|session| session.category == category)
            .unwrap_or_else(|| WebsiteSession {
                category,
                overridden: BTreeSet::new(),
                denied_by: None,
            });
        let attributes = UsageAttributes {
            app_id: None,
            app_category: Some(category),
            domain: None,
        };
        let soft = self.report_reached(&decision, &attributes, at);
        let denied_before = std::mem::replace(&mut session.denied_by, rule_that_denied(&decision));
        let granted = matches!(
            decision,
            Decision::Allow(DecisionReason::ActiveGrant { .. })
        );
        for rule in soft.into_iter().chain(denied_before.filter(|_| !granted)) {
            if session.overridden.insert(rule) {
                self.push(UsageEventName::LimitOverridden, attributes.clone(), at);
            }
        }
        self.website_session = Some(session);
    }

    /// Follow trusted time, which was set back by `secs` to `now`. An open session goes on counting, a session that ended
    /// by the old time ended that much sooner, as did its events, and the counters are for the day that it is now. What they count stays.
    pub fn set_back(&mut self, secs: u64, now: u64) {
        for day in self.apps.values_mut() {
            day.open_since = day.open_since.map(|at| at.saturating_sub(secs));
            day.last_ended_at = day.last_ended_at.map(|at| {
                if at > now {
                    at.saturating_sub(secs)
                } else {
                    at
                }
            });
        }
        // The server does not store an event from the future.
        for event in &mut self.pending {
            if event.ts > now {
                event.ts = event.ts.saturating_sub(secs);
            }
        }
        // The offset at which the day began, so that a change of the time zone moves nothing here. Without one, the
        // latest day that it can be anywhere.
        let today = local_day(now, self.day_offset_min.unwrap_or(LATEST_OFFSET_MIN));
        self.day = self.day.map(|day| day.min(today));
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
                let attributes = attributes_of(&app, &categories);
                self.push(UsageEventName::LimitOverridden, attributes, at);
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
        usage.foreground_secs_today += self.website_secs(limit);
        Some(usage)
    }

    /// Seconds that were counted for `limit` so far. The time since the open session was last seen is not counted yet,
    /// and may never be.
    fn counted_secs(&self, limit: &AppLimit) -> u64 {
        let covered = self.apps.iter().filter(|(id, day)| {
            let categories: Vec<&str> = day.categories.iter().map(String::as_str).collect();
            limit.applies_to(id, &categories)
        });
        let in_apps: u64 = covered.map(|(_, day)| day.foreground_secs).sum();
        in_apps + self.website_secs(limit)
    }

    /// Seconds today on the websites that `limit` counts.
    fn website_secs(&self, limit: &AppLimit) -> u64 {
        let browsers = self.websites.iter();
        let counted = browsers.flat_map(|(browser, categories)| {
            let categories = categories.iter();
            let browser = Some(browser.as_str()).filter(|id| !id.is_empty());
            categories.filter(move |(category, _)| limit.counts_websites(browser, **category))
        });
        counted.map(|(_, secs)| secs).sum()
    }

    /// Seconds that count against the daily budget of `limit` on the local day of `at`, or `None` if they are
    /// unknown. Unlike everything else here it starts no new day, because looking must not change what is reported.
    #[must_use]
    pub fn used_on_day(&self, limit: &AppLimit, at: Moment) -> Option<u64> {
        let today = local_day(at.now(), at.offset()?);
        match self.day {
            Some(day) if day > today => None,
            Some(day) if day == today => Some(self.counted_secs(limit)),
            _ => Some(0),
        }
    }

    /// Record the events that `decision` about `app` calls for.
    fn report(&mut self, decision: &Decision, app: &AppId, categories: &[&str], at: Moment) {
        let attributes = attributes_of(app, categories);
        if let Some(limit_id) = self.report_reached(decision, &attributes, at)
            && self
                .apps
                .get_mut(app.as_str())
                .is_some_and(|day| day.overridden.insert(limit_id))
        {
            self.push(UsageEventName::LimitOverridden, attributes, at);
        }
    }

    /// Record once a day that the rule in `decision` was reached. Returns the limit if it only warns.
    fn report_reached(
        &mut self,
        decision: &Decision,
        attributes: &UsageAttributes,
        at: Moment,
    ) -> Option<String> {
        if let Decision::Deny(DecisionReason::ScheduleCurfew { .. }) = decision
            && let Some(rule) = rule_that_denied(decision)
            && self.reported.insert(rule)
        {
            self.push(UsageEventName::LimitReached, attributes.clone(), at);
        }
        let (Decision::Allow(DecisionReason::LimitReached { limit_id, kind })
        | Decision::Deny(DecisionReason::LimitReached { limit_id, kind })) = decision
        else {
            return None;
        };
        if self
            .reported
            .insert(format!("{limit_id}:{}", kind.as_str()))
        {
            self.push(UsageEventName::LimitReached, attributes.clone(), at);
        }
        if *kind == LimitKind::Unknown {
            tracing::warn!(
                limit_id,
                "a limit applies but what it depends on is unknown"
            );
        }
        decision.is_allowed().then(|| limit_id.clone())
    }

    fn push(&mut self, name: UsageEventName, attributes: UsageAttributes, at: Moment) {
        let event_id = UsageEventId::try_from(format!("evt_{}", Uuid::new_v4().simple()))
            .expect("a UUID in simple form is an event ID");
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
        self.day_offset_min = Some(offset);
        self.reported.clear();
        self.websites.clear();
        if let Some(session) = &mut self.website_session {
            session.denied_by = None;
        }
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

/// What an event about `app` says of it.
fn attributes_of(app: &AppId, categories: &[&str]) -> UsageAttributes {
    let (_, sensitive) = categorize_app(app);
    if sensitive {
        return reported_attributes(app);
    }
    UsageAttributes {
        app_id: Some(app.clone()),
        app_category: categories
            .iter()
            .find_map(|c| serde_json::from_value::<AppCategory>(serde_json::json!(c)).ok()),
        domain: None,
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
    fn a_session_goes_on_counting_when_time_is_set_back() {
        let rules = evaluator(vec![limit(LimitMode::Strict)], Vec::new());
        let games = limit(LimitMode::Strict);
        let mut tracker = AppLimitTracker::default();
        let noon = MIDNIGHT + 720 * MIN;
        tracker.launch(&rules, || None, &app(GAME), &["games"], at(noon));
        tracker.set_back(60 * MIN, noon - 60 * MIN);
        tracker.close(&app(GAME), at(noon - 50 * MIN));
        assert_eq!(
            tracker.used_on_day(&games, at(noon - 50 * MIN)),
            Some(10 * MIN)
        );
    }

    #[test]
    fn a_cool_down_follows_a_clock_that_is_set_back() {
        let cool_down = AppLimit {
            cool_down_minutes: Some(30),
            ..limit(LimitMode::Strict)
        };
        let rules = evaluator(vec![cool_down], Vec::new());
        let noon = MIDNIGHT + 720 * MIN;
        // The session ended before the restart with a fast clock, or after it.
        for ended in [noon, noon + 65 * MIN] {
            let mut tracker = AppLimitTracker::default();
            tracker.launch(&rules, || None, &app(GAME), &["games"], at(ended - MIN));
            tracker.close(&app(GAME), at(ended));
            tracker.set_back(60 * MIN, noon + 10 * MIN);
            for (minutes, allowed) in [(10, false), (29, false), (36, true)] {
                let now = at(noon + minutes * MIN);
                let mut tracker = tracker.clone();
                let decision = tracker.launch(&rules, || None, &app(GAME), &["games"], now);
                assert_eq!(decision.is_allowed(), allowed, "{ended} {minutes}");
            }
        }
    }

    #[test]
    fn the_day_follows_a_clock_that_is_set_back_and_not_the_time_zone() {
        let games = limit(LimitMode::Soft);
        let rules = evaluator(vec![limit(LimitMode::Soft)], Vec::new());
        let noon = MIDNIGHT + 720 * MIN;
        let day = 1_440 * MIN;
        for days in [1, 40] {
            let mut tracker = AppLimitTracker::default();
            let ahead = at(noon + days * day);
            tracker.launch(&rules, || None, &app(GAME), &["games"], ahead);
            tracker.add_time(&app(GAME), 90, ahead);
            tracker.close(&app(GAME), ahead);
            tracker.set_back(days * day, noon);
            assert_eq!(tracker.used_on_day(&games, at(noon)), Some(90));
            // Another zone gives no new budget on the way.
            let west = Moment {
                utc_offset_min: Some(-720),
                ..at(noon)
            };
            tracker.launch(&rules, || None, &app(CHAT), &["messaging"], west);
            tracker.launch(&rules, || None, &app(CHAT), &["messaging"], at(noon));
            assert_eq!(tracker.used_on_day(&games, at(noon)), Some(90));
            assert_eq!(tracker.used_on_day(&games, at(noon + day)), Some(0));

            // A file from before the offset was kept.
            let mut old = tracker.clone();
            old.day = Some(local_day(noon + days * day, 0));
            old.day_offset_min = None;
            old.set_back(days * day, noon);
            assert!(old.day <= Some(local_day(noon + day, 0)));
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
            include_websites: false,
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

    fn grant(scope: GrantScope) -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_game".to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope,
            reason: String::new(),
            not_before: MIDNIGHT,
            expires_at: MIDNIGHT + 60 * MIN,
            single_use: false,
        }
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

    /// Ten minutes a day of video.
    fn video_budget(mode: LimitMode) -> AppLimit {
        AppLimit {
            apps: vec!["category:video".to_owned()],
            daily_budget_minutes: Some(10),
            include_websites: true,
            ..limit(mode)
        }
    }

    /// `count` samples of a minute each, the first one a minute after `from`.
    fn browse(
        tracker: &mut AppLimitTracker,
        rules: &PolicyEvaluator,
        category: Option<AppCategory>,
        from: u64,
        count: u64,
    ) {
        for minute in 1..=count {
            let at = at(from + minute * MIN);
            tracker.follow_websites(rules, Some(&app("firefox")), category, MIN, at);
        }
    }

    const VIDEO: Option<AppCategory> = Some(AppCategory::Video);
    const REACHED_THEN_OVERRIDDEN: [&str; 2] = ["vigil.limit.reached", "vigil.limit.overridden"];

    #[test]
    fn websites_use_up_a_budget_that_includes_them_together_with_apps() {
        let noon = MIDNIGHT + 720 * MIN;
        let rules = evaluator(vec![video_budget(LimitMode::Strict)], Vec::new());
        let mut tracker = AppLimitTracker::default();
        let player = |tracker: &mut AppLimitTracker, ts| {
            tracker.launch(&rules, no_grant, &app("vlc"), &["video"], at(ts))
        };
        assert!(player(&mut tracker, noon).is_allowed());
        tracker.close(&app("vlc"), at(noon + 4 * MIN));
        browse(&mut tracker, &rules, VIDEO, noon + 10 * MIN, 5);
        browse(
            &mut tracker,
            &rules,
            Some(AppCategory::News),
            noon + 15 * MIN,
            30,
        );
        assert_eq!(names(&tracker).len(), 0, "a minute is left");

        browse(&mut tracker, &rules, VIDEO, noon + 60 * MIN, 1);
        assert_eq!(names(&tracker), ["vigil.limit.reached"]);
        let event = &tracker.pending_events()[0];
        assert_eq!(event.attributes.app_category, VIDEO);
        assert_eq!(
            (&event.attributes.app_id, &event.attributes.domain),
            (&None, &None)
        );
        browse(&mut tracker, &rules, VIDEO, noon + 61 * MIN, 5);
        assert_eq!(names(&tracker), REACHED_THEN_OVERRIDDEN);
        assert_eq!(
            player(&mut tracker, noon + 70 * MIN),
            Decision::Deny(reached(LimitKind::DailyBudget))
        );
        let video = video_budget(LimitMode::Strict);
        assert_eq!(
            tracker.used_on_day(&video, at(noon + 70 * MIN)),
            Some(15 * MIN)
        );

        // Coming back to such websites is going past the limit again.
        browse(&mut tracker, &rules, None, noon + 80 * MIN, 1);
        browse(&mut tracker, &rules, VIDEO, noon + 81 * MIN, 3);
        assert_eq!(names(&tracker)[2..], ["vigil.limit.overridden"]);

        let restored = serde_json::to_string(&tracker).expect("write");
        assert_eq!(
            serde_json::from_str::<AppLimitTracker>(&restored).expect("read"),
            tracker
        );
        let tomorrow = MIDNIGHT + 1_440 * MIN;
        browse(&mut tracker, &rules, VIDEO, tomorrow, 2);
        assert_eq!(
            tracker.used_on_day(&video, at(tomorrow + 2 * MIN)),
            Some(2 * MIN)
        );
    }

    #[test]
    fn a_soft_budget_for_websites_warns_and_a_pause_lifts_one() {
        let rules = evaluator(vec![video_budget(LimitMode::Soft)], Vec::new());
        let mut tracker = AppLimitTracker::default();
        browse(&mut tracker, &rules, VIDEO, MIDNIGHT, 15);
        assert_eq!(names(&tracker), REACHED_THEN_OVERRIDDEN);

        for (scope, events) in [
            (GrantScope::PauseFiltering, 0),
            (GrantScope::AllowApp("firefox".to_owned()), 2),
        ] {
            let grant = grant(scope.clone());
            let rules = evaluator(vec![video_budget(LimitMode::Strict)], vec![grant]);
            let mut tracker = AppLimitTracker::default();
            browse(&mut tracker, &rules, VIDEO, MIDNIGHT, 15);
            assert_eq!(names(&tracker).len(), events, "{scope:?}");
        }
    }

    #[test]
    fn websites_count_only_where_the_signed_limit_says_so_and_never_twice() {
        let noon = MIDNIGHT + 720 * MIN;
        let video = video_budget(LimitMode::Strict);
        let apps = |apps: &[&str]| apps.iter().map(|&app| app.to_owned()).collect::<Vec<_>>();
        for (limit, counted) in [
            (video.clone(), 20),
            (
                AppLimit {
                    include_websites: false,
                    ..video.clone()
                },
                0,
            ),
            (
                AppLimit {
                    apps: apps(&["category:games"]),
                    ..video.clone()
                },
                0,
            ),
            (
                // The session of the browser has these minutes already.
                AppLimit {
                    apps: apps(&["category:video", "category:browsers"]),
                    ..video.clone()
                },
                0,
            ),
            (
                AppLimit {
                    apps: apps(&["category:video", "firefox"]),
                    ..video
                },
                0,
            ),
        ] {
            let rules = evaluator(vec![limit.clone()], Vec::new());
            let mut tracker = AppLimitTracker::default();
            browse(&mut tracker, &rules, VIDEO, noon, 20);
            assert_eq!(
                tracker.used_on_day(&limit, at(noon + 20 * MIN)),
                Some(counted * MIN),
                "{limit:?}"
            );
            assert_eq!(names(&tracker).is_empty(), counted == 0, "{limit:?}");
        }
    }

    #[test]
    fn websites_in_an_unknown_browser_count_without_the_time_that_nobody_saw() {
        let noon = MIDNIGHT + 720 * MIN;
        let wide = AppLimit {
            apps: ["vlc", "category:video", "category:browsers"]
                .map(str::to_owned)
                .to_vec(),
            ..video_budget(LimitMode::Strict)
        };
        let rules = evaluator(vec![wide.clone()], Vec::new());
        let mut tracker = AppLimitTracker::default();
        tracker.launch(&rules, no_grant, &app("vlc"), &["uncategorized"], at(noon));
        tracker.add_time(&app("vlc"), 15, at(noon));
        // Two hours later the player may still be open. Nobody knows.
        let later = noon + 120 * MIN;
        tracker.follow_websites(&rules, None, VIDEO, 15, at(later));
        assert_eq!(names(&tracker).len(), 0);
        assert_eq!(tracker.used_on_day(&wide, at(later)), Some(30));
    }

    #[test]
    fn a_new_day_does_not_begin_with_going_past_the_limit_of_the_day_before() {
        let rules = evaluator(vec![video_budget(LimitMode::Strict)], Vec::new());
        let mut tracker = AppLimitTracker::default();
        let midnight = MIDNIGHT + 1_440 * MIN;
        browse(&mut tracker, &rules, VIDEO, midnight - 11 * MIN, 10);
        assert_eq!(names(&tracker), ["vigil.limit.reached"]);
        browse(&mut tracker, &rules, VIDEO, midnight, 5);
        assert_eq!(names(&tracker), ["vigil.limit.reached"]);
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
        let grant = grant(GrantScope::AllowApp(GAME.to_owned()));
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
