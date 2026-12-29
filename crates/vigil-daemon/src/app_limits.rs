//! Sessions of apps on this device today, the limits of the signed policy applied to them, and the
//! events about those limits that the server has not acknowledged.
//!
//! `vigil-core` decides. This keeps what the decision needs: foreground seconds, opens and the end of
//! the last session for each app since local midnight, kept across restarts so that a restart does not
//! hand out a new budget.
//!
//! Only time that the server confirmed since the daemon started begins a new day. Until then the counters of the saved
//! day go on, and what is counted meanwhile is also kept by itself, by the days of the device's own clock. Once the
//! server confirms the time, the counters that are right for the day stay.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::usage::{MAX_USAGE_EVENTS, local_day};
use vigil_core::usage_collect::{categorize_app, reported_attributes};
use vigil_core::{
    AppCategory, AppId, AppLimit, AppNames, ClockHealth, DEFAULT_MAX_WALL_DRIFT_SECS, Decision,
    DecisionReason, LimitKind, LimitUsage, LocalTimeContext, PolicyEvaluator, SendOrder,
    UNNAMED_BROWSER_APP_ID, UsageAttributes, UsageEvent, UsageEventId, UsageEventName,
    closes_denied_app, take_out,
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
    /// Whether the open session was denied when it began.
    #[serde(default)]
    began_denied: bool,
    /// What `last_ended_at` was before the open session.
    #[serde(default)]
    ended_before: Option<u64>,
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
    /// The day that the limits are held against.
    #[serde(flatten)]
    today: DayCounters,
    /// The same counters, but only from a later moment on, the earliest first. The first ones began with the
    /// first look at the time that the server had not confirmed, the others at a midnight of the device's own
    /// clock. Empty once the server has confirmed the time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    // ponytail: one more for each day without the server. Merge the oldest if devices run offline for years.
    since: Vec<Since>,
    /// The apps that may go on for a moment although they are denied, because a notice says so. Their use does not go
    /// past the limit.
    #[serde(skip)]
    with_notice: BTreeSet<String>,
}

/// Counters that began at a moment of time that the server had not confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Since {
    began: u64,
    counters: DayCounters,
    /// What denied an app by these counters, until the caller says whether the app runs all the same.
    #[serde(skip)]
    denied: Option<Decision>,
}

/// Counters for one local day, with the limit events that go with them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DayCounters {
    /// The local day the counters are for, in days since 1970-01-01.
    day: Option<i64>,
    /// How many minutes local time was ahead of UTC when that day began here. Files from before it was kept do not have
    /// it.
    #[serde(default)]
    day_offset_min: Option<i32>,
    apps: BTreeMap<String, AppDay>,
    /// Seconds today on websites, by the ID of the browser and by what they are for. One that nobody can name has
    /// the ID [`UNNAMED_BROWSER_APP_ID`].
    #[serde(default)]
    websites: BTreeMap<String, BTreeMap<AppCategory, u64>>,
    /// The use of websites that the last sample found.
    #[serde(default)]
    website_session: Option<WebsiteSession>,
    /// Limits reached today, as `<limit>:<kind>` or `<curfew>:curfew`, so that each is reported once a day.
    reported: BTreeSet<String>,
    pending: Vec<UsageEvent>,
    /// How far they went out. Not saved: a restart begins with the oldest again.
    #[serde(skip)]
    order: SendOrder,
}

/// When something happens: the trusted time and how far local time is ahead of UTC.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    /// The device's clock, as the agent checked it.
    pub clock: ClockHealth,
    /// Minutes that local time is ahead of UTC, or `None` if the device does not know. Without it,
    /// no limit that depends on the day or the hour can be shown to be unmet.
    pub utc_offset_min: Option<i32>,
    /// Whether the server has confirmed the time since the daemon started. Only then can a new day begin.
    pub confirmed: bool,
}

impl Moment {
    fn now(self) -> u64 {
        self.clock.trusted_now()
    }

    /// The offset, if it is one that exists.
    pub(crate) fn offset(self) -> Option<i32> {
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
        self.follow_day(at);
        let mut grant = None;
        let ask = || {
            grant = single_use_grant();
            grant.clone()
        };
        let decision =
            self.today
                .decide(evaluator, ask, app.as_str(), categories, at, Check::Launch);
        if decision.is_allowed() {
            self.today.start(false, &decision, app, categories, at);
        }
        self.today.report(&decision, app, categories, at);
        for since in &mut self.since {
            let counters = &mut since.counters;
            let grant = || grant.clone();
            let own = counters.decide(
                evaluator,
                grant,
                app.as_str(),
                categories,
                at,
                Check::Launch,
            );
            if decision.is_allowed() {
                let is_attempt = own.is_denied() && !stays_open(evaluator, app.as_str(), &own);
                counters.start(is_attempt, &own, app, categories, at);
            }
            counters.report(&own, app, categories, at);
            since.denied = decision.is_denied().then_some(own);
        }
        decision
    }

    /// Start the session of `app` although `decision` denied it, because the app runs and was not
    /// stopped.
    pub fn launch_denied(
        &mut self,
        evaluator: &PolicyEvaluator,
        decision: &Decision,
        app: &AppId,
        categories: &[&str],
        at: Moment,
    ) {
        self.follow_day(at);
        let is_attempt = |decision: &Decision| {
            decision.is_denied() && !stays_open(evaluator, app.as_str(), decision)
        };
        self.today
            .start(is_attempt(decision), decision, app, categories, at);
        for since in &mut self.since {
            let own = since.denied.take();
            let own = own.as_ref().unwrap_or(decision);
            since
                .counters
                .start(is_attempt(own), own, app, categories, at);
        }
    }

    /// The apps with an open session.
    #[must_use]
    pub fn open_apps(&self) -> Vec<AppId> {
        self.today.open_apps()
    }

    /// Decide again whether `app`, whose session was denied when it opened, might have opened now. Unlike
    /// [`Self::recheck`] this looks at the opens and the cool-down too. The session itself counts as an open.
    #[must_use]
    pub fn recheck_open(
        &self,
        evaluator: &PolicyEvaluator,
        single_use_grant: impl FnOnce() -> Option<String>,
        app: &AppId,
        categories: &[&str],
        at: Moment,
    ) -> Decision {
        let app = app.as_str();
        self.today.decide(
            evaluator,
            single_use_grant,
            app,
            categories,
            at,
            Check::Launch,
        )
    }

    /// Whether the limits and curfews of `evaluator` would let an app run that is open already. `app` may be empty, for
    /// any app of `categories`. That `apps.deny` names it counts only if the policy says to close it for that. This
    /// changes nothing.
    #[must_use]
    pub fn may_run(
        &self,
        evaluator: &PolicyEvaluator,
        app: &str,
        categories: &[&str],
        at: Moment,
    ) -> bool {
        let decision = self.recheck_running(evaluator, app, categories, at);
        decision.is_allowed() || stays_open(evaluator, app, &decision)
    }

    /// As [`Self::may_run`], with the reason.
    #[must_use]
    pub fn recheck_running(
        &self,
        evaluator: &PolicyEvaluator,
        app: &str,
        categories: &[&str],
        at: Moment,
    ) -> Decision {
        let running = Check::Running;
        self.today
            .decide(evaluator, || None, app, categories, at, running)
    }

    /// From here on only `apps` may go on for a moment although they are denied.
    pub fn set_with_notice(&mut self, apps: BTreeSet<String>) {
        self.with_notice = apps;
    }

    /// `app` was closed. If it was denied when it opened, that was only an attempt: it counts as no open and starts no
    /// cool-down. The time that it was in front stays counted.
    pub fn closed(&mut self, app: &AppId) {
        for counters in self.all() {
            counters.closed(app);
        }
    }

    /// `app` was in use past what denied it, although it was closed each time.
    pub fn went_past(&mut self, app: &AppId, categories: &[&str], at: Moment) {
        let attributes = attributes_of(app, categories);
        for counters in self.all() {
            counters.push(UsageEventName::LimitOverridden, attributes.clone(), at);
        }
    }

    /// Count `secs` of foreground time for the open session of `app`, up to now. The rest of the time
    /// since it was last counted was not seen, and is left out.
    pub fn add_time(&mut self, app: &AppId, secs: u64, at: Moment) {
        self.follow_day(at);
        for counters in self.all() {
            counters.add_time(app, secs, at);
        }
    }

    /// Count `secs` up to now on websites of `category` in `browser`, or in an unknown one, against the limits that
    /// count websites, and report those that are reached. `None` for `category` ends the use of websites. This comes
    /// beside the session of the browser itself. Nothing can stop a website here, so a strict limit that is reached
    /// is reported, and gone past if the next sample finds the same use.
    ///
    /// An unknown browser has no session that a sample of the foreground could drive, so this keeps one for it. Limits
    /// and curfews on `category:browsers` are held against it, but not the opens and the cool-down, because nobody saw
    /// it open. Those that name one browser cannot count it, see [`Self::uncounted_browser_secs`].
    pub fn follow_websites(
        &mut self,
        evaluator: &PolicyEvaluator,
        browser: Option<&AppId>,
        category: Option<AppCategory>,
        secs: u64,
        at: Moment,
    ) {
        self.follow_day(at);
        let unnamed = unnamed_browser();
        for counters in self.all() {
            if browser.is_none() {
                counters.follow_unnamed_browser(evaluator, &unnamed, category.is_some(), secs, at);
            }
            let browser = browser.unwrap_or(&unnamed);
            counters.follow_websites(evaluator, browser, category, secs, at);
        }
    }

    /// Follow trusted time, which was set back by `secs` to `now`. An open session goes on counting, a
    /// session that ended by the old time ended that much sooner, as did its events, and the counters are for
    /// the day that it is now. What they count stays.
    pub fn set_back(&mut self, secs: u64, now: u64) {
        for counters in self.all() {
            counters.set_back(secs, now);
        }
    }

    /// The server confirmed for the first time since the daemon started that it is `now`, where the device's own clock
    /// said `own_clock`. On the saved day its counters stay. On a later day, those stay that began last before
    /// midnight, or the earliest if all began after it, so that nothing counted since midnight is lost.
    pub fn confirm_time(&mut self, now: u64, own_clock: u64) {
        let mut since = std::mem::take(&mut self.since);
        let Some(offset) = since.last().and_then(|last| last.counters.day_offset_min) else {
            return;
        };
        let today = local_day(now, offset);
        if self.today.day.is_some_and(|day| day >= today) {
            return;
        }
        // A clock that was behind put each beginning too early. One that was ahead put it too late, which can only
        // count more. A small difference is the time that the answer took.
        let behind = now.saturating_sub(own_clock);
        let behind = if behind > DEFAULT_MAX_WALL_DRIFT_SECS {
            behind
        } else {
            0
        };
        let midnight = now.saturating_sub(since_midnight(now, offset));
        let right = since
            .iter()
            .rposition(|since| since.began.saturating_add(behind) <= midnight)
            .unwrap_or(0);
        let mut counters = since.swap_remove(right).counters;
        counters.day = Some(today);
        counters.day_offset_min = Some(offset);
        for day in counters.apps.values_mut() {
            day.foreground_secs = day.foreground_secs.min(now - midnight);
            day.open_since = day.open_since.map(|at| at.max(midnight));
        }
        self.today = counters;
    }

    /// End the session of `app` at the time that [`Self::add_time`] last counted, or when it began.
    pub fn end_where_counted(&mut self, app: &AppId) {
        for counters in self.all() {
            counters.end_where_counted(app);
        }
    }

    /// End the session of `app`.
    pub fn close(&mut self, app: &AppId, at: Moment) {
        self.follow_day(at);
        for counters in self.all() {
            counters.close(app, at);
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
        self.follow_day(at);
        let mut grants = BTreeMap::new();
        let ask = |app: &AppId| {
            let grant = single_use_grant(app);
            grants.insert(app.as_str().to_owned(), grant.clone());
            grant
        };
        let stopped = self.today.recheck(evaluator, ask, &self.with_notice, at);
        for since in &mut self.since {
            let used = |app: &AppId| grants.get(app.as_str()).cloned().flatten();
            since
                .counters
                .recheck(evaluator, used, &self.with_notice, at);
        }
        stopped
    }

    /// The events that wait for an answer that counts, oldest first. None before the server has confirmed the time,
    /// because the events depend on which day it is.
    #[must_use]
    pub fn pending_events(&self) -> &[UsageEvent] {
        if !self.since.is_empty() {
            return &[];
        }
        &self.today.pending
    }

    /// The events for the next heartbeat, as many as it may carry: the oldest, or after a refused answer
    /// first those that never went out.
    #[must_use]
    pub fn events_to_send(&self) -> Vec<UsageEvent> {
        let pending = self.pending_events();
        let places = self.today.order.next(pending.len(), MAX_USAGE_EVENTS);
        places.iter().map(|&at| pending[at].clone()).collect()
    }

    /// Whether some event never went out.
    #[must_use]
    pub fn has_never_sent(&self) -> bool {
        let waiting = self.pending_events().len();
        self.today.order.has_never_sent(waiting)
    }

    /// The clock refused the time of the answer to a heartbeat with [`Self::events_to_send`], which therefore stay.
    pub fn keep_after_refusal(&mut self) {
        let waiting = self.pending_events().len();
        self.today.order.keep(waiting, MAX_USAGE_EVENTS);
    }

    /// Forget the events in `sent`, which the server stored.
    pub fn acknowledge(&mut self, sent: &[UsageEvent]) {
        let sent: BTreeSet<&str> = sent.iter().map(|event| event.event_id.as_str()).collect();
        let DayCounters { pending, order, .. } = &mut self.today;
        let places: Vec<usize> = (0..pending.len())
            .filter(|&at| sent.contains(pending[at].event_id.as_str()))
            .collect();
        take_out(pending, order, &places);
    }

    /// Seconds that count against the daily budget of `limit` on the local day of `at`, or `None` if they are
    /// unknown, as on a day that has not begun here because the server has not confirmed the time. Time that
    /// was not measured is not in it. Unlike everything else here it starts no new day, because looking must not change
    /// what is reported.
    #[must_use]
    pub fn used_on_day(&self, limit: &AppLimit, at: Moment) -> Option<u64> {
        let today = local_day(at.now(), at.offset()?);
        match self.today.day {
            Some(day) if day > today => None,
            Some(day) if day == today => Some(self.today.counted_secs(limit)),
            _ => at.confirmed.then_some(0),
        }
    }

    /// What an app that runs has used of `limit`, or `None` if the local day is unknown.
    #[must_use]
    pub fn usage_while_running(&self, limit: &AppLimit, at: Moment) -> Option<LimitUsage> {
        self.today.usage(limit, at, Check::Running)
    }

    /// Seconds of the day in a browser that nobody could name and that may be the one that `limit` names. Nothing
    /// counts them for the limit.
    #[must_use]
    pub fn uncounted_browser_secs(&self, limit: &AppLimit) -> u64 {
        self.today.uncounted_browser_secs(limit)
    }

    fn all(&mut self) -> impl Iterator<Item = &mut DayCounters> {
        let since = self.since.iter_mut().map(|since| &mut since.counters);
        std::iter::once(&mut self.today).chain(since)
    }

    /// Start a new day's counters once the local day moves on by time that the server confirmed. By other time, keep
    /// the counters of the day and begin others beside them.
    fn follow_day(&mut self, at: Moment) {
        if at.confirmed || self.today.day.is_none() {
            self.today.roll(at);
        }
        let Some(offset) = at.offset().filter(|_| !at.confirmed) else {
            return;
        };
        let now = at.now();
        let day = local_day(now, offset);
        if self.since.is_empty() {
            let counters = self.today.beginning(day, offset, now);
            self.since.push(Since::new(now, counters));
        }
        // The ones that are right if the device's own clock is.
        let latest = match self.since.as_slice() {
            [.., last] if last.counters.day != self.today.day => &last.counters,
            _ => &self.today,
        };
        if latest.day.is_some_and(|latest| latest < day) {
            let midnight = now.saturating_sub(since_midnight(now, offset));
            let counters = latest.beginning(day, offset, midnight);
            self.since.push(Since::new(midnight, counters));
        }
    }
}

impl Since {
    const fn new(began: u64, counters: DayCounters) -> Self {
        Self {
            began,
            counters,
            denied: None,
        }
    }
}

impl DayCounters {
    /// Start the session of `app`, which opens because `decision` allows it, or although it denies it. `is_attempt` is
    /// whether it is to be closed at once.
    fn start(
        &mut self,
        is_attempt: bool,
        decision: &Decision,
        app: &AppId,
        categories: &[&str],
        at: Moment,
    ) {
        let day = self.apps.entry(app.as_str().to_owned()).or_default();
        if day.open_since.is_none() {
            day.began_denied = is_attempt;
            day.ended_before = day.last_ended_at;
        }
        day.begin(categories, at.now());
        day.denied_by = rule_that_denied(decision);
    }

    fn closed(&mut self, app: &AppId) {
        let Some(day) = self.apps.get_mut(app.as_str()) else {
            return;
        };
        if std::mem::take(&mut day.began_denied) {
            day.opens = day.opens.saturating_sub(1);
            day.last_ended_at = day.ended_before;
            day.open_since = None;
        } else {
            self.end_where_counted(app);
        }
    }

    fn open_apps(&self) -> Vec<AppId> {
        self.apps
            .iter()
            .filter(|(_, day)| day.open_since.is_some())
            .filter_map(|(id, _)| AppId::try_from(id.clone()).ok())
            .collect()
    }

    fn add_time(&mut self, app: &AppId, secs: u64, at: Moment) {
        let now = at.now();
        let today = self.of_this_day(secs, at);
        if let Some(day) = self.apps.get_mut(app.as_str())
            && day.open_since.is_some()
        {
            day.foreground_secs = day.foreground_secs.saturating_add(today);
            day.open_since = Some(now);
        }
    }

    /// Count `secs` up to now for the session of the browser that nobody can name, or end it if none is `in_front`.
    /// The time since another app was last seen in front is unknown, so only counted time decides.
    fn follow_unnamed_browser(
        &mut self,
        evaluator: &PolicyEvaluator,
        browser: &AppId,
        in_front: bool,
        secs: u64,
        at: Moment,
    ) {
        if !in_front {
            self.end_where_counted(browser);
            return;
        }
        if at.offset().is_none() {
            return;
        }
        let categories = [AppCategory::Browsers.as_str()];
        let day = self.apps.entry(browser.as_str().to_owned()).or_default();
        if day.open_since.is_none() {
            day.begin(&categories, at.now());
            day.denied_by = None;
        }
        self.add_time(browser, secs, at);
        let decision = evaluator.evaluate_app_with_usage(
            browser.as_str(),
            &categories,
            at.clock,
            at.local_time(),
            |limit| Some(self.counted_usage(limit)),
        );
        self.report_running(&decision, browser, &categories, false, at);
    }

    fn follow_websites(
        &mut self,
        evaluator: &PolicyEvaluator,
        browser: &AppId,
        category: Option<AppCategory>,
        secs: u64,
        at: Moment,
    ) {
        let Some(category) = category.filter(|c| *c != AppCategory::Browsers) else {
            self.website_session = None;
            return;
        };
        if at.offset().is_none() {
            return;
        }
        let secs = self.of_this_day(secs, at);
        let browser = browser.as_str();
        let of_browser = self.websites.entry(browser.to_owned()).or_default();
        *of_browser.entry(category).or_default() += secs;

        // An app may have been in front last, and nobody knows for how long. Only counted time decides here.
        let usage = |limit: &AppLimit| Some(self.counted_usage(limit));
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

    fn set_back(&mut self, secs: u64, now: u64) {
        for day in self.apps.values_mut() {
            day.open_since = day.open_since.map(|at| at.saturating_sub(secs));
            for ended in [&mut day.last_ended_at, &mut day.ended_before] {
                *ended = ended.map(|at| {
                    if at > now {
                        at.saturating_sub(secs)
                    } else {
                        at
                    }
                });
            }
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

    fn end_where_counted(&mut self, app: &AppId) {
        if let Some(day) = self.apps.get_mut(app.as_str())
            && let Some(counted_until) = day.open_since
        {
            end_session(day, counted_until);
        }
    }

    fn close(&mut self, app: &AppId, at: Moment) {
        if let Some(day) = self.apps.get_mut(app.as_str()) {
            end_session(day, at.now());
        }
    }

    fn recheck(
        &mut self,
        evaluator: &PolicyEvaluator,
        mut single_use_grant: impl FnMut(&AppId) -> Option<String>,
        with_notice: &BTreeSet<String>,
        at: Moment,
    ) -> Vec<(AppId, Decision)> {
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
                app.as_str(),
                &categories,
                at,
                Check::Running,
            );
            let has_notice = with_notice.contains(app.as_str());
            self.report_running(&decision, &app, &categories, has_notice, at);
            if decision.is_denied() {
                stopped.push((app, decision));
            }
        }
        stopped
    }

    /// How many of the `secs` up to now these counters count. Those from before midnight belong to the day
    /// before, which goes on here until the server has confirmed the time.
    fn of_this_day(&self, secs: u64, at: Moment) -> u64 {
        let Some(offset) = at.offset() else {
            return secs;
        };
        let now = at.now();
        if self.day.is_some_and(|day| day < local_day(now, offset)) {
            return secs;
        }
        secs.min(since_midnight(now, offset))
    }

    fn decide(
        &self,
        evaluator: &PolicyEvaluator,
        single_use_grant: impl FnOnce() -> Option<String>,
        app: &str,
        categories: &[&str],
        at: Moment,
        check: Check,
    ) -> Decision {
        let decision = evaluator.evaluate_app_with_usage(
            app,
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
            limit.applies_to(id, &categories, AppNames::LinuxProcesses)
        });
        let mut usage = LimitUsage::default();
        for (id, day) in covered {
            usage.foreground_secs_today += day.foreground_at(now);
            // Nobody saw a browser open or close that nobody can name.
            if check == Check::Launch && id != UNNAMED_BROWSER_APP_ID {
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
            limit.applies_to(id, &categories, AppNames::LinuxProcesses)
        });
        let in_apps: u64 = covered.map(|(_, day)| day.foreground_secs).sum();
        in_apps + self.website_secs(limit)
    }

    fn counted_usage(&self, limit: &AppLimit) -> LimitUsage {
        LimitUsage {
            foreground_secs_today: self.counted_secs(limit),
            ..LimitUsage::default()
        }
    }

    fn uncounted_browser_secs(&self, limit: &AppLimit) -> u64 {
        let unnamed = UNNAMED_BROWSER_APP_ID;
        let names_one = limit.apps.iter().any(|id| {
            AppId::try_from(id.trim().to_owned())
                .is_ok_and(|id| categorize_app(&id).0 == AppCategory::Browsers)
        });
        if !names_one
            || limit.applies_to(
                unnamed,
                &[AppCategory::Browsers.as_str()],
                AppNames::LinuxProcesses,
            )
        {
            return 0;
        }
        let in_front = self.apps.get(unnamed).map_or(0, |day| day.foreground_secs);
        in_front.saturating_sub(self.website_secs_in(unnamed, limit))
    }

    /// Seconds today on the websites that `limit` counts.
    fn website_secs(&self, limit: &AppLimit) -> u64 {
        let browsers = self.websites.keys();
        browsers.map(|id| self.website_secs_in(id, limit)).sum()
    }

    fn website_secs_in(&self, browser: &str, limit: &AppLimit) -> u64 {
        let categories = self.websites.get(browser).into_iter().flatten();
        categories
            .filter(|(category, _)| {
                limit.counts_websites(browser, **category, AppNames::LinuxProcesses)
            })
            .map(|(_, secs)| secs)
            .sum()
    }

    /// Record what `decision` about the open session of `app` calls for. A session that was denied before and still
    /// runs went past the limit, unless it `has_notice`.
    fn report_running(
        &mut self,
        decision: &Decision,
        app: &AppId,
        categories: &[&str],
        has_notice: bool,
        at: Moment,
    ) {
        self.report(decision, app, categories, at);
        let granted = matches!(
            decision,
            Decision::Allow(DecisionReason::ActiveGrant { .. })
        );
        let went_on = self.apps.get_mut(app.as_str()).is_some_and(|day| {
            let before = std::mem::replace(&mut day.denied_by, rule_that_denied(decision));
            before.is_some_and(|rule| !granted && !has_notice && day.overridden.insert(rule))
        });
        if went_on {
            let attributes = attributes_of(app, categories);
            self.push(UsageEventName::LimitOverridden, attributes, at);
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
        if let Decision::Deny(DecisionReason::CurfewTimeUnknown { schedule_id }) = decision {
            // Apart from the curfew itself, as for a limit.
            if self
                .reported
                .insert(format!("{schedule_id}:curfew_unknown"))
            {
                self.push(UsageEventName::LimitReached, attributes.clone(), at);
            }
            tracing::warn!(
                schedule_id,
                "a curfew counts as in force because the local time is unknown"
            );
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
            self.order.remove(0);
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
        *self = self.beginning(today, offset, midnight);
    }

    /// The counters for `day`, which begins here at `from`. Only open sessions go on, and the events wait as before.
    fn beginning(&self, day: i64, utc_offset_min: i32, from: u64) -> Self {
        let open = self.apps.iter().filter(|(_, app)| app.open_since.is_some());
        let apps = open.map(|(id, app)| {
            let app = AppDay {
                categories: app.categories.clone(),
                opens: 1,
                open_since: app.open_since.map(|since| since.max(from)),
                overridden: app.overridden.clone(),
                began_denied: app.began_denied,
                ..AppDay::default()
            };
            (id.clone(), app)
        });
        Self {
            day: Some(day),
            day_offset_min: Some(utc_offset_min),
            apps: apps.collect(),
            website_session: self.website_session.clone().map(|session| WebsiteSession {
                denied_by: None,
                ..session
            }),
            pending: self.pending.clone(),
            order: self.order.clone(),
            ..Self::default()
        }
    }
}

/// What stands for the browser when only its extension says that it is in front.
pub(crate) fn unnamed_browser() -> AppId {
    AppId::try_from(UNNAMED_BROWSER_APP_ID.to_owned()).expect("a constant app ID")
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
        Decision::Deny(
            DecisionReason::ScheduleCurfew { schedule_id }
            | DecisionReason::CurfewTimeUnknown { schedule_id },
        ) => Some(format!("{schedule_id}:curfew")),
        _ => None,
    }
}

/// Whether `decision` denies `app` only because `apps.deny` names it, and the policy does not say to close it for that.
pub(crate) fn stays_open(evaluator: &PolicyEvaluator, app: &str, decision: &Decision) -> bool {
    matches!(decision, Decision::Deny(DecisionReason::ExplicitDeny))
        && !closes_denied_app(&evaluator.policy().apps, app)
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
        AppLimit, AppSchedule, GrantScope, LimitMode, LimitSchedule, PolicyBundle,
        StarterProfileKind, UnlockGrant, Weekday, build_starter_policy,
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
            confirmed: true,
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
            old.today.day = Some(local_day(noon + days * day, 0));
            old.today.day_offset_min = None;
            old.set_back(days * day, noon);
            assert!(old.today.day <= Some(local_day(noon + day, 0)));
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

    /// `count` samples of a minute each in which the app in front is unknown, the first one a minute after `from`.
    fn browse_unnamed(
        tracker: &mut AppLimitTracker,
        rules: &PolicyEvaluator,
        category: Option<AppCategory>,
        from: u64,
        count: u64,
    ) {
        for minute in 1..=count {
            tracker.follow_websites(rules, None, category, MIN, at(from + minute * MIN));
        }
    }

    const UNLISTED: Option<AppCategory> = Some(AppCategory::Browsers);

    fn browser_budget(apps: &[&str], include_websites: bool) -> AppLimit {
        AppLimit {
            apps: apps.iter().map(|&app| app.to_owned()).collect(),
            include_websites,
            ..video_budget(LimitMode::Strict)
        }
    }

    #[test]
    fn a_limit_on_browsers_counts_one_that_nobody_can_name_each_second_once() {
        let noon = MIDNIGHT + 720 * MIN;
        for (apps, include_websites, counted) in [
            (&["category:browsers"][..], false, 6),
            (&["category:browsers"][..], true, 6),
            (&["category:browsers", "category:video"][..], true, 6),
            (&["category:browsers", "firefox"][..], true, 6),
            (&["category:video"][..], true, 4),
            (&["category:video"][..], false, 0),
        ] {
            let limit = browser_budget(apps, include_websites);
            let rules = evaluator(vec![limit.clone()], Vec::new());
            let mut tracker = AppLimitTracker::default();
            browse_unnamed(&mut tracker, &rules, UNLISTED, noon, 2);
            browse_unnamed(&mut tracker, &rules, VIDEO, noon + 2 * MIN, 4);
            // Nobody knows what these minutes went to.
            browse_unnamed(&mut tracker, &rules, None, noon + 6 * MIN, 30);
            let used = tracker.used_on_day(&limit, at(noon + 36 * MIN));
            assert_eq!(used, Some(counted * MIN), "{limit:?}");
            assert_eq!(names(&tracker).len(), 0);
        }
    }

    #[test]
    fn going_past_a_limit_on_browsers_is_reported_once_for_each_use_whatever_the_websites() {
        let noon = MIDNIGHT + 720 * MIN;
        let limit = browser_budget(&["category:browsers"], false);
        let rules = evaluator(vec![limit], Vec::new());
        let mut tracker = AppLimitTracker::default();
        browse_unnamed(&mut tracker, &rules, UNLISTED, noon, 9);
        assert_eq!(names(&tracker).len(), 0, "a minute is left");
        browse_unnamed(&mut tracker, &rules, VIDEO, noon + 9 * MIN, 1);
        assert_eq!(names(&tracker), ["vigil.limit.reached"]);
        browse_unnamed(&mut tracker, &rules, UNLISTED, noon + 10 * MIN, 3);
        browse_unnamed(&mut tracker, &rules, VIDEO, noon + 13 * MIN, 3);
        assert_eq!(names(&tracker), REACHED_THEN_OVERRIDDEN);
        let event = &tracker.pending_events()[0];
        assert_eq!(event.attributes.app_id, Some(app("web-browser")));
        assert_eq!(event.attributes.app_category, Some(AppCategory::Browsers));

        let written = serde_json::to_string(&tracker).expect("write");
        let mut tracker: AppLimitTracker = serde_json::from_str(&written).expect("read");
        browse_unnamed(&mut tracker, &rules, UNLISTED, noon + 16 * MIN, 3);
        assert_eq!(names(&tracker).len(), 2, "a restart is not another use");
        browse_unnamed(&mut tracker, &rules, None, noon + 19 * MIN, 1);
        browse_unnamed(&mut tracker, &rules, UNLISTED, noon + 20 * MIN, 3);
        assert_eq!(names(&tracker)[2..], ["vigil.limit.overridden"]);
    }

    #[test]
    fn blocked_hours_and_curfews_on_browsers_cover_one_that_nobody_can_name() {
        let noon = MIDNIGHT + 720 * MIN;
        let hours = LimitSchedule {
            days: vec![Weekday::Fri],
            block_start_local: "12:05".to_owned(),
            block_end_local: "13:00".to_owned(),
        };
        for target in ["category:browsers", "firefox"] {
            let blocked = AppLimit {
                daily_budget_minutes: None,
                blocked_schedules: vec![hours.clone()],
                ..browser_budget(&[target], false)
            };
            let mut policy = evaluator(vec![blocked.clone()], Vec::new())
                .policy()
                .clone();
            let by_limit = PolicyEvaluator::new(policy.clone());
            policy.apps.limits.clear();
            policy.apps.schedules = vec![AppSchedule {
                id: "night".to_owned(),
                timezone: "UTC".to_owned(),
                apps: vec![target.to_owned()],
                days: hours.days.clone(),
                block_start_local: hours.block_start_local.clone(),
                block_end_local: hours.block_end_local.clone(),
            }];
            for rules in [by_limit, PolicyEvaluator::new(policy)] {
                let mut tracker = AppLimitTracker::default();
                browse_unnamed(&mut tracker, &rules, UNLISTED, noon, 4);
                assert_eq!(names(&tracker).len(), 0, "{target}");
                browse_unnamed(&mut tracker, &rules, UNLISTED, noon + 4 * MIN, 5);
                let covered = target != "firefox";
                let expected: &[&str] = if covered {
                    &REACHED_THEN_OVERRIDDEN
                } else {
                    &[]
                };
                assert_eq!(names(&tracker), expected, "{target}");
            }
        }
    }

    #[test]
    fn a_curfew_without_the_local_time_is_reported_apart_from_the_curfew_itself() {
        let night = AppSchedule {
            id: "night".to_owned(),
            timezone: "UTC".to_owned(),
            apps: vec![GAME.to_owned()],
            days: vec![Weekday::Fri],
            block_start_local: "13:00".to_owned(),
            block_end_local: "14:00".to_owned(),
        };
        let mut policy = evaluator(Vec::new(), Vec::new()).policy().clone();
        policy.apps.schedules = vec![night];
        let rules = PolicyEvaluator::new(policy);
        let schedule_id = || "night".to_owned();
        let unknown = Decision::Deny(DecisionReason::CurfewTimeUnknown {
            schedule_id: schedule_id(),
        });
        let in_force = Decision::Deny(DecisionReason::ScheduleCurfew {
            schedule_id: schedule_id(),
        });
        let mut tracker = AppLimitTracker::default();
        let noon = MIDNIGHT + 720 * MIN;
        assert!(open(&mut tracker, &rules, GAME, noon).is_allowed());
        let without = |ts| Moment {
            utc_offset_min: None,
            ..at(ts)
        };
        for minute in [1, 2] {
            let stopped = tracker.recheck(&rules, |_| None, without(noon + minute * MIN));
            assert_eq!(stopped, [(app(GAME), unknown.clone())]);
        }
        assert_eq!(names(&tracker), REACHED_THEN_OVERRIDDEN);
        let granted = tracker.launch(
            &rules,
            || Some("grt_once".to_owned()),
            &app(GAME),
            &[],
            without(noon + 3 * MIN),
        );
        assert!(granted.is_allowed());

        let known = tracker.recheck(&rules, |_| None, at(noon + 5 * MIN));
        assert_eq!(known, NOTHING_STOPPED, "it has not begun");
        let stopped = tracker.recheck(&rules, |_| None, at(noon + 61 * MIN));
        assert_eq!(stopped, [(app(GAME), in_force)]);
        assert_eq!(names(&tracker)[2..], ["vigil.limit.reached"]);
    }

    #[test]
    fn a_browser_that_nobody_can_name_uses_no_opens_and_starts_no_cool_down() {
        let noon = MIDNIGHT + 720 * MIN;
        let limit = AppLimit {
            daily_budget_minutes: None,
            max_opens_per_day: Some(1),
            cool_down_minutes: Some(30),
            ..browser_budget(&["category:browsers"], false)
        };
        let rules = evaluator(vec![limit], Vec::new());
        let mut tracker = AppLimitTracker::default();
        for from in [0, 5, 10] {
            browse_unnamed(&mut tracker, &rules, UNLISTED, noon + from * MIN, 2);
            browse_unnamed(&mut tracker, &rules, None, noon + (from + 2) * MIN, 1);
        }
        let firefox = app("firefox");
        let opened = tracker.launch(
            &rules,
            no_grant,
            &firefox,
            &["browsers"],
            at(noon + 14 * MIN),
        );
        assert!(opened.is_allowed());
        assert_eq!(names(&tracker).len(), 0);
    }

    #[test]
    fn a_pause_lifts_a_limit_on_browsers_and_a_grant_for_one_of_them_does_not() {
        for (scope, events) in [
            (GrantScope::PauseFiltering, 0),
            (GrantScope::AllowApp("firefox".to_owned()), 2),
        ] {
            let limit = browser_budget(&["category:browsers"], false);
            let rules = evaluator(vec![limit], vec![grant(scope.clone())]);
            let mut tracker = AppLimitTracker::default();
            browse_unnamed(&mut tracker, &rules, UNLISTED, MIDNIGHT, 15);
            assert_eq!(names(&tracker).len(), events, "{scope:?}");
        }
    }

    #[test]
    fn a_limit_that_names_a_browser_misses_the_time_in_one_that_nobody_can_name() {
        let noon = MIDNIGHT + 720 * MIN;
        let named = browser_budget(&["firefox"], false);
        let with_video = browser_budget(&["firefox", "category:video"], true);
        let game = browser_budget(&[GAME], false);
        let rules = evaluator(vec![named.clone(), with_video.clone()], Vec::new());
        let mut tracker = AppLimitTracker::default();
        let seen = |tracker: &AppLimitTracker, limit: &AppLimit, ts| {
            (
                tracker.used_on_day(limit, at(ts)),
                tracker.uncounted_browser_secs(limit),
            )
        };

        browse_unnamed(&mut tracker, &rules, VIDEO, noon, 2);
        browse_unnamed(&mut tracker, &rules, UNLISTED, noon + 2 * MIN, 1);
        let now = noon + 3 * MIN;
        assert_eq!(seen(&tracker, &named, now), (Some(0), 3 * MIN));
        assert_eq!(seen(&tracker, &with_video, now), (Some(2 * MIN), MIN));
        assert_eq!(seen(&tracker, &game, now), (Some(0), 0));
        let browsers = browser_budget(&["category:browsers"], false);
        assert_eq!(seen(&tracker, &browsers, now), (Some(3 * MIN), 0));

        let tomorrow = MIDNIGHT + 1_440 * MIN;
        browse(&mut tracker, &rules, UNLISTED, tomorrow, 1);
        assert_eq!(seen(&tracker, &named, tomorrow + MIN), (Some(0), 0));
    }

    #[test]
    fn a_browser_that_nobody_can_name_counts_on_the_day_that_the_server_confirms() {
        let limit = browser_budget(&["category:browsers"], false);
        let rules = evaluator(vec![limit.clone()], Vec::new());
        let mut tracker = AppLimitTracker::default();
        browse_unnamed(&mut tracker, &rules, UNLISTED, MIDNIGHT + 720 * MIN, 5);
        let tomorrow = MIDNIGHT + 1_440 * MIN;
        for minute in 1..=3 {
            let unconfirmed = Moment {
                confirmed: false,
                ..at(tomorrow + minute * MIN)
            };
            tracker.follow_websites(&rules, None, UNLISTED, MIN, unconfirmed);
        }
        let now = tomorrow + 3 * MIN;
        tracker.confirm_time(now, now);
        assert_eq!(tracker.used_on_day(&limit, at(now)), Some(3 * MIN));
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
        let first_two = tracker.pending_events()[..2].to_vec();
        tracker.acknowledge(&first_two);
        assert_eq!(names(&tracker), ["vigil.limit.overridden"]);
    }

    #[test]
    fn after_a_refused_answer_the_events_that_never_went_out_come_first() {
        let rules = evaluator(
            vec![AppLimit {
                daily_budget_minutes: Some(1),
                ..limit(LimitMode::Soft)
            }],
            Vec::new(),
        );
        let mut tracker = AppLimitTracker::default();
        // One event for the limit, and one for each session after it.
        for minute in (0..320).step_by(2) {
            let now = MIDNIGHT + minute * MIN;
            open(&mut tracker, &rules, GAME, now);
            tracker.close(&app(GAME), at(now + 2 * MIN));
        }
        let all = tracker.pending_events().to_vec();
        assert_eq!(all.len(), 160);
        assert_eq!(tracker.events_to_send(), all[..MAX_USAGE_EVENTS]);
        tracker.keep_after_refusal();
        assert!(tracker.has_never_sent());
        let second = tracker.events_to_send();
        assert_eq!(second, [&all[..40], &all[100..]].concat());
        tracker.keep_after_refusal();
        assert!(!tracker.has_never_sent());
        assert_eq!(tracker.pending_events(), all);

        tracker.acknowledge(&second);
        assert_eq!(tracker.pending_events(), &all[40..100]);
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
    fn use_of_an_app_that_is_denied_by_name_counts_for_its_limits_until_it_is_closed() {
        const NOW: u64 = 1_797_532_800;
        let rule = AppLimit {
            apps: vec!["game".to_owned()],
            daily_budget_minutes: Some(1),
            cool_down_minutes: Some(10),
            ..limit(LimitMode::Strict)
        };
        let mut policy = evaluator(vec![rule.clone()], Vec::new()).policy().clone();
        policy.apps.deny = vec!["game".to_owned()];
        let rules = PolicyEvaluator::new(policy);
        let game = app("game");
        let mut tracker = AppLimitTracker::default();
        let decision = tracker.launch(&rules, no_grant, &game, &[], at(NOW));
        assert_eq!(decision, Decision::Deny(DecisionReason::ExplicitDeny));
        assert!(
            tracker.may_run(&rules, "game", &[], at(NOW)),
            "no limit is reached"
        );
        tracker.launch_denied(&rules, &decision, &game, &[], at(NOW));
        let stopped = tracker.recheck(&rules, |_| None, at(NOW + 60));
        let by = |kind| {
            Decision::Deny(DecisionReason::LimitReached {
                limit_id: rule.id.clone(),
                kind,
            })
        };
        assert_eq!(stopped, [(game.clone(), by(LimitKind::DailyBudget))]);
        assert!(!tracker.may_run(&rules, "game", &[], at(NOW + 60)));
        tracker.add_time(&game, 60, at(NOW + 60));
        tracker.closed(&game);
        // It was in use, and not only an attempt that a rule stopped.
        let mut only_opening = rules.policy().clone();
        only_opening.apps.limits[0].daily_budget_minutes = None;
        let only_opening = PolicyEvaluator::new(only_opening);
        let again = tracker.launch(&only_opening, no_grant, &game, &[], at(NOW + 70));
        assert_eq!(again, by(LimitKind::CoolDown));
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

    /// As [`at`], before the server has confirmed the time.
    fn unconfirmed(ts: u64) -> Moment {
        Moment {
            confirmed: false,
            ..at(ts)
        }
    }

    /// Two minutes of the game that end at `until`, as samples find it.
    fn play(tracker: &mut AppLimitTracker, rules: &PolicyEvaluator, until: Moment) {
        let decision = tracker.launch(rules, || None, &app(GAME), &["games"], until);
        if decision.is_denied() {
            tracker.launch_denied(rules, &decision, &app(GAME), &["games"], until);
        }
        tracker.add_time(&app(GAME), 2 * MIN, until);
        tracker.recheck(rules, |_| None, until);
        tracker.end_where_counted(&app(GAME));
    }

    fn a_budget() -> AppLimit {
        AppLimit {
            daily_budget_minutes: Some(5),
            ..limit(LimitMode::Strict)
        }
    }

    /// The device stopped at 20:00, after four minutes of the game that day.
    fn at_eight() -> (AppLimitTracker, PolicyEvaluator, u64) {
        let rules = evaluator(vec![a_budget()], Vec::new());
        let mut tracker = AppLimitTracker::default();
        let eight = MIDNIGHT + 1_200 * MIN;
        play(&mut tracker, &rules, at(eight - 60 * MIN));
        play(&mut tracker, &rules, at(eight));
        (tracker, rules, eight)
    }

    #[test]
    fn a_new_day_waits_until_the_server_confirms_the_time() {
        let (mut tracker, rules, _) = at_eight();
        let morning = MIDNIGHT + 1_920 * MIN;
        play(&mut tracker, &rules, unconfirmed(morning));
        let games = a_budget();
        assert_eq!(tracker.used_on_day(&games, unconfirmed(morning)), None);
        let decision = tracker.launch(
            &rules,
            || None,
            &app(GAME),
            &["games"],
            unconfirmed(morning + MIN),
        );
        assert!(decision.is_denied(), "the saved day goes on until then");
        assert_eq!(tracker.pending_events(), []);

        // It was a new day, and only what was used on it counts.
        let now = morning + 5 * MIN;
        tracker.confirm_time(now + 2, now);
        assert_eq!(tracker.used_on_day(&games, at(now + 2)), Some(2 * MIN));
        assert_eq!(tracker.pending_events(), [], "no limit was reached");
        play(&mut tracker, &rules, at(now + 10 * MIN));
        assert_eq!(
            tracker.used_on_day(&games, at(now + 10 * MIN)),
            Some(4 * MIN)
        );
    }

    #[test]
    fn a_clock_that_was_ahead_leaves_the_saved_day_with_all_that_was_used() {
        let (mut tracker, rules, eight) = at_eight();
        let ahead = eight + 3 * 1_440 * MIN;
        play(&mut tracker, &rules, unconfirmed(ahead));
        let now = eight + 10 * MIN;
        tracker.set_back(ahead - now, now);
        tracker.confirm_time(now, ahead);
        assert_eq!(tracker.used_on_day(&a_budget(), at(now)), Some(6 * MIN));
        let reached = tracker.pending_events();
        assert_eq!(reached.len(), 1);
        assert!(reached[0].ts <= now);
    }

    #[test]
    fn midnight_without_the_server_splits_what_was_used() {
        let (mut tracker, rules, _) = at_eight();
        let midnight = MIDNIGHT + 1_440 * MIN;
        play(&mut tracker, &rules, unconfirmed(midnight - 5 * MIN));
        // Half of these two minutes were before midnight.
        play(&mut tracker, &rules, unconfirmed(midnight + MIN));
        // A restart without the server changes nothing.
        let saved = serde_json::to_string(&tracker).expect("json");
        let mut tracker: AppLimitTracker = serde_json::from_str(&saved).expect("tracker");
        play(&mut tracker, &rules, unconfirmed(midnight + 10 * MIN));
        let now = midnight + 11 * MIN;
        tracker.confirm_time(now, now);
        assert_eq!(tracker.used_on_day(&a_budget(), at(now)), Some(3 * MIN));
        // The limit was reached before midnight, on the day that this belongs to.
        assert_eq!(tracker.pending_events().len(), 1);
        assert!(tracker.pending_events()[0].ts < midnight);
    }

    #[test]
    fn a_clock_that_was_behind_loses_nothing_that_was_used() {
        let (mut tracker, rules, eight) = at_eight();
        // The clock said 23:50 to 00:20 while it was 06:50 to 07:20 on the next day.
        let start = eight + 230 * MIN;
        play(&mut tracker, &rules, unconfirmed(start));
        play(&mut tracker, &rules, unconfirmed(start + 30 * MIN));
        tracker.confirm_time(start + 450 * MIN, start + 30 * MIN);
        let now = at(start + 450 * MIN);
        assert_eq!(tracker.used_on_day(&a_budget(), now), Some(4 * MIN));
    }

    #[test]
    fn days_without_the_server_end_on_the_right_one() {
        let (mut tracker, rules, eight) = at_eight();
        for day in 1..=4 {
            play(&mut tracker, &rules, unconfirmed(eight + day * 1_440 * MIN));
        }
        let last = eight + 4 * 1_440 * MIN + MIN;
        let mut held_up = tracker.clone();
        tracker.confirm_time(last, last);
        assert_eq!(tracker.used_on_day(&a_budget(), at(last)), Some(2 * MIN));

        // The clock was a day ahead, so the last two of these may have been today.
        let day_before = last - 1_440 * MIN;
        held_up.set_back(last - day_before, day_before);
        held_up.confirm_time(day_before, last);
        let used = held_up.used_on_day(&a_budget(), at(day_before));
        assert_eq!(used, Some(4 * MIN));
    }
}
