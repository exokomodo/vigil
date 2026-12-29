//! How an Android phone measures time in apps: from the events that Android keeps about activities and the screen.
//!
//! Android gives these only to an app with usage access, which the user grants in the settings and can take away. The
//! phone reads them before each heartbeat and hands them to [`AndroidUsage`], which it stores in between. While a policy
//! has daily budgets, it also reads them each time it checks its apps.
//!
//! Android stamps its events with the wall clock, and moves all of them along when that is changed. So the place up to
//! which events were counted is kept by the wall clock too, and moved with them. The time is reported by trusted
//! time, so that a changed clock does not move it to another day.
//!
//! The report gives each second to the app that was opened last, so that the hours add up. Daily budgets count every app on
//! the screen. Android [says](https://developer.android.com/guide/components/activities/activity-lifecycle) that a paused
//! activity can still be seen, as beside another one or in a small window above it, and that it is stopped once it cannot.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::app_uses::{DeniedUse, Opening};
use crate::day_counts::{CountedAt, DayCounts, Spent};
use crate::policy::{AppLimit, LimitUsage};
use crate::process_names::AppNames;
use crate::usage::{AppCategory, AppId, UsageReport};
use crate::usage_collect::{UsageAggregator, reported_category};

/// The constants of `UsageEvents.Event` that count here.
const ACTIVITY_RESUMED: i32 = 1;
const ACTIVITY_PAUSED: i32 = 2;
const SCREEN_INTERACTIVE: i32 = 15;
const SCREEN_NON_INTERACTIVE: i32 = 16;
const ACTIVITY_STOPPED: i32 = 23;
const DEVICE_SHUTDOWN: i32 = 26;
const DEVICE_STARTUP: i32 = 27;

/// The types of events to hand to [`AndroidUsage::collect`].
pub const ANDROID_EVENT_TYPES: [i32; 7] = [
    ACTIVITY_RESUMED,
    ACTIVITY_PAUSED,
    SCREEN_INTERACTIVE,
    SCREEN_NON_INTERACTIVE,
    ACTIVITY_STOPPED,
    DEVICE_SHUTDOWN,
    DEVICE_STARTUP,
];

/// Android moves its events along when the wall clock jumps by more than this.
const CLOCK_JUMP_MS: u64 = 2_000;

/// Events from this long before the last reading are read again. They are not counted again, but say what was open.
/// One can be missed otherwise, because Android stores it late or because the clock was adjusted a little.
const OVERLAP_MS: u64 = 60_000;

/// Android keeps events "for a few days". Older time counts as unread.
const KEPT_MS: u64 = 3 * 86_400_000;

/// For this long after a failed reading, daily budgets go by what was counted before. It is often a phone that has just
/// started.
const UNREADABLE_SECS: u64 = 60;

/// Android stops all activities when the screen goes off, and has a new event for each that is seen again. So one of which
/// it said nothing during this long with the screen off is gone, and its last event was lost.
const DARK_SECS: u64 = 60;

/// An event as Android gives it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AndroidEvent {
    /// `getEventType`.
    #[serde(rename = "type")]
    pub event_type: i32,
    /// `getTimeStamp`, in milliseconds by the wall clock.
    pub time_ms: u64,
    /// `getPackageName`.
    #[serde(default)]
    pub package: String,
    /// `getClassName`.
    #[serde(default)]
    pub class: String,
    /// `ApplicationInfo.category` of the package, if Android tells.
    #[serde(default)]
    pub category: Option<i32>,
}

/// Both clocks and the time zone at the moment that events are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidReading {
    /// `System.currentTimeMillis`.
    pub wall_ms: u64,
    /// `SystemClock.elapsedRealtime`.
    pub monotonic_ms: u64,
    /// `Settings.Global.BOOT_COUNT`.
    pub boot_count: u32,
    /// Minutes that local time is ahead of UTC.
    pub utc_offset_min: i32,
    /// Trusted time in Unix seconds.
    pub trusted_now: u64,
    /// Whether the server has confirmed the time since the app started. Only then can a new day begin for daily budgets.
    #[serde(default)]
    pub clock_confirmed: bool,
}

impl AndroidReading {
    const fn counted_at(&self) -> CountedAt {
        CountedAt {
            now: self.trusted_now,
            utc_offset_min: self.utc_offset_min,
            confirmed: self.clock_confirmed,
        }
    }
}

/// Why a device cannot measure time in apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageProblemReason {
    /// The user has not given usage access yet.
    AccessMissing,
    /// There was access, and it was taken away.
    AccessRemoved,
    /// There is access as far as the device can tell, and the system gave nothing.
    NotReadable,
    /// What was measured and not yet sent cannot be read any more.
    RecordLost,
}

/// The metadata of `USAGE_NOT_MEASURED`. It has no field for an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageProblemReport {
    /// Why time in apps is not measured.
    pub problem: UsageProblemReason,
}

impl UsageProblemReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub const fn kind(self) -> TamperEventKind {
        TamperEventKind::UsageNotMeasured
    }

    /// How severe it is. Something that worked and stopped is worse than something that was never set up.
    #[must_use]
    pub const fn severity(self) -> TelemetrySeverity {
        match self.problem {
            UsageProblemReason::AccessMissing | UsageProblemReason::NotReadable => {
                TelemetrySeverity::Warn
            }
            UsageProblemReason::AccessRemoved | UsageProblemReason::RecordLost => {
                TelemetrySeverity::HighTamper
            }
        }
    }
}

/// An activity that is on the screen.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Activity {
    package: String,
    class: String,
    #[serde(default)]
    category: Option<i32>,
    /// For how long the screen has been off since the last event of this activity.
    #[serde(default)]
    dark_secs: u64,
}

impl Activity {
    fn is_of(&self, event: &AndroidEvent) -> bool {
        self.package == event.package && self.class == event.class
    }
}

impl From<&AndroidEvent> for Activity {
    fn from(event: &AndroidEvent) -> Self {
        Self {
            package: event.package.clone(),
            class: event.class.clone(),
            category: event.category,
            dark_secs: 0,
        }
    }
}

/// Whether somebody can see an app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Power {
    #[default]
    On,
    ScreenOff,
    /// The phone was shut down.
    Off,
}

/// Counts the time that passed, asleep too, whatever the clock of the phone is set to.
///
/// Nobody can tell how long a phone was off until the server says what time it is. Until then only the time since the start
/// counts, so a wait between two uses can take longer, and never less.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
struct SteadyClock {
    ms: u64,
    /// Its time and trusted time when the server had last confirmed that, both in milliseconds.
    confirmed: Option<(u64, u64)>,
    /// Whether the phone was off since then.
    is_behind: bool,
}

impl SteadyClock {
    fn advance(&mut self, last: Option<AndroidReading>, now: &AndroidReading) {
        let Some(last) = last else {
            return;
        };
        let passed = now.monotonic_ms.checked_sub(last.monotonic_ms);
        let passed = passed.filter(|_| now.boot_count == last.boot_count);
        self.is_behind |= passed.is_none();
        self.ms += passed.unwrap_or(now.monotonic_ms);
        if !now.clock_confirmed {
            return;
        }
        let trusted = now.trusted_now.saturating_mul(1_000);
        if let Some((ms, at)) = self.confirmed.filter(|_| self.is_behind) {
            self.ms = self.ms.max(ms.saturating_add(trusted.saturating_sub(at)));
        }
        self.is_behind = false;
        self.confirmed = Some((self.ms, trusted));
    }

    const fn secs(self) -> u64 {
        self.ms / 1_000
    }
}

/// What an Android phone measured and the server has not confirmed, and what is needed to go on from there.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AndroidUsage {
    usage: UsageAggregator,
    /// When events were last read. Everything before is counted.
    last: Option<AndroidReading>,
    /// The activities that are resumed, the one opened last at the end. `None` if that is not known.
    resumed: Option<Vec<Activity>>,
    /// Those that were paused and not yet stopped.
    paused: Vec<Activity>,
    power: Power,
    problem: Option<UsageProblemReason>,
    had_access: bool,
    /// Whether there is time since the last confirmed report for which the app was known.
    measured: bool,
    /// Whether there is some for which it was not.
    unread: bool,
    /// The version of usage reports that the server reads. 0 until it said so, because an older one refuses the whole
    /// heartbeat.
    server_version: u32,
    /// What daily budgets are held against. The server gets nothing of it.
    days: DayCounts,
    /// Since when, by trusted time, Android has given no events although there is access.
    unreadable_since: Option<u64>,
    clock: SteadyClock,
    /// What the clock said at the reading before.
    clock_before: SteadyClock,
}

impl AndroidUsage {
    /// What was measured is lost, and time counts from `reading` on. Nobody knows what was used of the budgets of this day.
    #[must_use]
    pub fn starting_at(reading: AndroidReading) -> Self {
        Self {
            last: Some(reading),
            days: DayCounts::lost(),
            ..Self::default()
        }
    }

    /// The first moment to ask Android for events from, by its wall clock now and in milliseconds.
    #[must_use]
    pub fn events_from_ms(&self, reading: &AndroidReading) -> u64 {
        self.counted_until(reading)
            .unwrap_or(reading.wall_ms)
            .max(reading.wall_ms.saturating_sub(KEPT_MS))
            .min(reading.wall_ms)
            .saturating_sub(OVERLAP_MS)
    }

    /// Up to where events are counted, by the wall clock as it is now.
    fn counted_until(&self, now: &AndroidReading) -> Option<u64> {
        let last = self.last?;
        let passed = now.monotonic_ms.checked_sub(last.monotonic_ms);
        let Some(passed) = passed.filter(|_| now.boot_count == last.boot_count) else {
            // Nobody can tell how long the phone was off. Android does not move events along either.
            return Some(last.wall_ms);
        };
        let by_monotonic = now.wall_ms.saturating_sub(passed);
        let jumped = by_monotonic.abs_diff(last.wall_ms) > CLOCK_JUMP_MS;
        Some(if jumped { by_monotonic } else { last.wall_ms })
    }

    /// Count the time since the last reading.
    ///
    /// `access` is whether the user lets the app read events, or `None` if that cannot be found out. `events` are those from
    /// [`Self::events_from_ms`] to the reading, or `None` if Android gave none. Returns what to report, once for each
    /// problem.
    ///
    /// Time without access is never made up for later, although Android keeps its events: the user had said no.
    pub fn collect(
        &mut self,
        reading: AndroidReading,
        access: Option<bool>,
        events: Option<&[AndroidEvent]>,
    ) -> Option<UsageProblemReport> {
        let had_no_access = self.lacks_access();
        self.clock_before = self.clock;
        self.clock.advance(self.last, &reading);
        let problem = match (access, events) {
            (Some(true), Some(_)) => None,
            (Some(false), _) if self.had_access => Some(UsageProblemReason::AccessRemoved),
            (Some(false), _) => Some(UsageProblemReason::AccessMissing),
            _ if had_no_access => self.problem,
            _ => Some(UsageProblemReason::NotReadable),
        };
        let is_new = problem != self.problem;
        self.problem = problem;
        self.had_access |= access == Some(true);
        let since = self.unreadable_since.unwrap_or(reading.trusted_now);
        self.unreadable_since = (problem == Some(UsageProblemReason::NotReadable)).then_some(since);
        self.days
            .follow(reading.counted_at(), self.own_clock(&reading));
        if let Some(last) = self.last
            && is_new
            && problem == Some(UsageProblemReason::AccessRemoved)
        {
            let (from, until) = (last.trusted_now, reading.trusted_now);
            self.days
                .add(from, until, Spent::Hidden, reading.counted_at());
            self.days
                .hide_uses(self.clock_before.secs(), self.clock.secs());
        }

        match (self.counted_until(&reading), events) {
            (None, _) => self.lose_track(),
            (Some(from), Some(events)) if problem.is_none() && !had_no_access => {
                self.replay(from, events, &reading);
            }
            (Some(from), _) => {
                self.lose_track();
                self.end_uses_of_another_start(&reading);
                self.count(from, reading.wall_ms, &reading);
            }
        }
        self.days.finish(reading.counted_at());
        self.last = Some(reading);
        problem
            .filter(|_| is_new)
            .map(|problem| UsageProblemReport { problem })
    }

    /// What trusted time would be if it had gone on by itself since the last reading. After a restart nobody can tell.
    fn own_clock(&self, now: &AndroidReading) -> u64 {
        let last = self.last.filter(|last| last.boot_count == now.boot_count);
        last.and_then(|last| {
            let passed = now.monotonic_ms.checked_sub(last.monotonic_ms)?;
            Some(last.trusted_now + passed / 1_000)
        })
        .unwrap_or(now.trusted_now)
    }

    /// What was used today of the daily budget of `limit`, by apps alone. Time on websites is not in it, because the phone
    /// does not measure that. `None` if nobody knows.
    #[must_use]
    pub fn used_today(&self, limit: &AppLimit) -> Option<LimitUsage> {
        let is_unreadable = match (self.unreadable_since, self.last) {
            (Some(since), Some(last)) => last.trusted_now >= since + UNREADABLE_SECS,
            _ => false,
        };
        if self.lacks_access() || is_unreadable || self.last.is_none() {
            return None;
        }
        self.days.used(limit)
    }

    /// What decides whether `app` may be open now by all rules of `limit` about its use, and when it is held against them.
    /// `None` if nobody knows.
    pub(crate) fn usage_for(
        &self,
        limit: &AppLimit,
        app: &str,
        denied: &[DeniedUse],
    ) -> Option<(LimitUsage, Opening)> {
        let used = self.used_today(limit)?;
        let opening = self.days.opening(limit, app, denied, self.clock.secs());
        let used = LimitUsage {
            opens_today: opening.opens_before,
            last_session_ended_at: opening.last_ended_at,
            ..used
        };
        Some((used, opening))
    }

    /// The seconds until a use of an app that `limit` covers can be over, if one left the screen.
    pub(crate) fn next_end(&self, limit: &AppLimit) -> Option<u64> {
        self.days.next_end(limit)
    }

    /// The seconds since an unknown moment, by a clock that nobody can set.
    pub(crate) const fn steady_now(&self) -> u64 {
        self.clock.secs()
    }

    /// Forget what is about uses of another day.
    pub(crate) fn tidy(&self, denied: &mut Vec<DeniedUse>) {
        self.days.tidy(denied);
    }

    /// Whether the last reading failed and budgets still go by what was counted before.
    pub(crate) const fn is_waiting(&self) -> bool {
        self.unreadable_since.is_some()
    }

    /// The day that daily budgets are held against, in days since 1970-01-01.
    pub(crate) const fn budget_day(&self) -> Option<i64> {
        self.days.day()
    }

    /// The apps on the screen that `limit` covers.
    pub(crate) fn visible_apps(&self, limit: &AppLimit) -> Vec<AppId> {
        let mut apps = self.on_screen();
        apps.retain(|app, category| {
            limit.applies_to(app.as_str(), &[category.as_str()], AppNames::Whole)
        });
        apps.into_keys().collect()
    }

    /// The apps that somebody can see, with their categories: those with an activity that was opened and not yet stopped.
    fn on_screen(&self) -> BTreeMap<AppId, AppCategory> {
        if self.power != Power::On {
            return BTreeMap::new();
        }
        let resumed = self.resumed.as_deref().unwrap_or_default();
        let others = resumed.iter().chain(&self.paused);
        others
            .filter(|activity| activity.dark_secs < DARK_SECS)
            // Whatever is reported counts for budgets too.
            .chain(resumed.last())
            .filter_map(|activity| {
                let app = AppId::try_from(activity.package.clone()).ok()?;
                let category = reported_category(&app, category_of(activity));
                Some((app, category))
            })
            .collect()
    }

    fn lacks_access(&self) -> bool {
        matches!(
            self.problem,
            Some(UsageProblemReason::AccessMissing | UsageProblemReason::AccessRemoved)
        )
    }

    fn replay(&mut self, from: u64, events: &[AndroidEvent], reading: &AndroidReading) {
        let now = reading.wall_ms;
        if from > now {
            // The clock was set back while the phone was off. The events do not say what happened when.
            self.lose_track();
            self.end_uses_of_another_start(reading);
            self.count(from, now, reading);
            return;
        }
        let mut at = from.max(now.saturating_sub(KEPT_MS));
        if at > from {
            self.lose_track();
            self.count(from, at, reading);
        }
        let mut events: Vec<&AndroidEvent> = events.iter().filter(|e| e.time_ms <= now).collect();
        events.sort_by_key(|event| event.time_ms);
        // Android dates the first events after a start before its own event about the start. The clocks say better when
        // the phone came on.
        let booted = now.saturating_sub(reading.monotonic_ms);
        let mut boot = self
            .last
            .filter(|last| last.boot_count != reading.boot_count)
            .map(|_| booted);
        for event in events {
            if let Some(boot) = boot.take_if(|boot| *boot <= event.time_ms) {
                self.start_up(&mut at, boot, reading);
            }
            if event.event_type == DEVICE_STARTUP {
                if event.time_ms < booted {
                    self.start_up(&mut at, event.time_ms, reading);
                }
                continue;
            }
            if event.time_ms > at {
                self.count(at, event.time_ms, reading);
                at = event.time_ms;
            }
            self.apply(event);
            if event.time_ms >= from {
                // An app that was opened and closed within a second was opened too.
                let on_screen = self.on_screen();
                self.days
                    .see(&on_screen, self.steady_at(event.time_ms, reading));
            }
            if event.event_type == DEVICE_SHUTDOWN && event.time_ms <= from {
                // Android dates a shutdown to when it last stored events. The phone ran after that, because it was
                // read, and nobody knows for how long.
                self.lose_track();
            }
        }
        if let Some(boot) = boot {
            self.start_up(&mut at, boot, reading);
        }
        if self.power == Power::Off {
            // It runs, or nobody would ask.
            self.lose_track();
        }
        self.count(at, now, reading);
    }

    /// What the steady clock said at a moment of Android's wall clock since the last reading.
    fn steady_at(&self, at_ms: u64, reading: &AndroidReading) -> u64 {
        let ms = self.clock.ms;
        ms.saturating_sub(reading.wall_ms.saturating_sub(at_ms))
            .max(self.clock_before.ms)
            / 1_000
    }

    /// The phone came on at `boot`, and nothing was open.
    fn start_up(&mut self, at: &mut u64, boot: u64, reading: &AndroidReading) {
        if self.power != Power::Off {
            // It went off without storing its last events.
            self.lose_track();
        }
        if boot > *at {
            self.count(*at, boot, reading);
            *at = boot;
        }
        self.lose_track();
        self.resumed = Some(Vec::new());
        self.days.end_uses();
    }

    fn end_uses_of_another_start(&mut self, reading: &AndroidReading) {
        if self
            .last
            .is_some_and(|last| last.boot_count != reading.boot_count)
        {
            self.days.end_uses();
        }
    }

    fn lose_track(&mut self) {
        self.resumed = None;
        self.paused.clear();
        self.power = Power::On;
    }

    fn apply(&mut self, event: &AndroidEvent) {
        match event.event_type {
            ACTIVITY_RESUMED => {
                if self.power == Power::Off {
                    self.power = Power::On;
                }
                let resumed = self.resumed.get_or_insert_default();
                resumed.retain(|activity| !activity.is_of(event));
                resumed.push(event.into());
            }
            ACTIVITY_PAUSED => {
                self.close(event);
                self.paused.retain(|activity| !activity.is_of(event));
                self.paused.push(event.into());
            }
            ACTIVITY_STOPPED => {
                // It follows a pause, and by then another activity of the same class can be open. Without a pause, the
                // app crashed.
                match self.paused.iter().position(|a| a.is_of(event)) {
                    Some(place) => drop(self.paused.remove(place)),
                    None => self.close(event),
                }
            }
            SCREEN_INTERACTIVE => {
                self.power = Power::On;
                // Too short to say anything. Android need not have stopped them.
                for activity in self.activities() {
                    if activity.dark_secs < DARK_SECS {
                        activity.dark_secs = 0;
                    }
                }
            }
            SCREEN_NON_INTERACTIVE => self.power = Power::ScreenOff,
            DEVICE_SHUTDOWN => {
                self.lose_track();
                self.power = Power::Off;
            }
            _ => {}
        }
    }

    fn activities(&mut self) -> impl Iterator<Item = &mut Activity> {
        self.resumed.iter_mut().flatten().chain(&mut self.paused)
    }

    fn close(&mut self, event: &AndroidEvent) {
        if let Some(resumed) = &mut self.resumed {
            resumed.retain(|activity| !activity.is_of(event));
        }
    }

    /// Count the time between two moments of Android's wall clock, for what is open now.
    fn count(&mut self, from_ms: u64, until_ms: u64, reading: &AndroidReading) {
        if self.power == Power::Off {
            return;
        }
        // Rounding both ends, and not the length, keeps the sum right however often the app changes.
        let trusted = |ms: u64| {
            (reading.trusted_now * 1_000).saturating_sub(reading.wall_ms.saturating_sub(ms)) / 1_000
        };
        let until = trusted(until_ms);
        let from = if from_ms > until_ms {
            self.last.map_or(until, |last| last.trusted_now)
        } else {
            trusted(from_ms)
        };
        let secs = u32::try_from(until.saturating_sub(from)).unwrap_or(u32::MAX);
        if secs == 0 {
            return;
        }
        if self.power == Power::ScreenOff {
            for activity in self.activities() {
                activity.dark_secs = activity.dark_secs.saturating_add(u64::from(secs));
            }
        }
        let on_screen = self.on_screen();
        if !on_screen.is_empty() {
            let from = until - u64::from(secs);
            let spent = Spent::In(&on_screen);
            self.days.add(from, until, spent, reading.counted_at());
            self.days.pass(&on_screen, u64::from(secs));
            self.days.see(&on_screen, self.steady_at(until_ms, reading));
        }
        let offset = reading.utc_offset_min;
        let open = self.resumed.as_ref().map(|resumed| resumed.last());
        let app = open.flatten().map(|activity| {
            let app = AppId::try_from(activity.package.clone());
            app.map(|app| (app, category_of(activity)))
        });
        match (self.power == Power::ScreenOff, open.is_some(), app) {
            (true, ..) | (false, true, None) => {
                self.usage.record(until, offset, secs, None, true);
                self.measured = true;
            }
            (false, true, Some(Ok((app, category)))) => {
                self.usage.record_app(until, offset, secs, &app, category);
                self.measured = true;
            }
            (false, false, _) | (false, true, Some(Err(_))) => {
                self.usage.record_unread(until, Some(offset), secs);
                self.unread = true;
            }
        }
    }

    /// The usage for the next heartbeat, if the server reads it. `None` when nothing was measured since the last report,
    /// because an empty one would say that no app was used.
    #[must_use]
    pub fn report(&self, trusted_now: u64) -> Option<UsageReport> {
        let has_news = self.measured || (self.unread && self.server_version >= 2);
        (self.server_version > 0 && has_news).then(|| {
            self.usage
                .report(trusted_now)
                .readable_by(self.server_version)
        })
    }

    /// Take over the answer to a heartbeat. `sent` is what [`Self::report`] returned for it at `trusted_now`.
    ///
    /// `server_version` is the `usage_schema_version` of a verified answer. `None` stands for an answer without it and for
    /// no answer. The server may have been replaced by one that refuses usage, so the next heartbeat has none.
    pub fn settle(
        &mut self,
        sent: Option<&UsageReport>,
        trusted_now: u64,
        acknowledged: bool,
        server_version: Option<u32>,
    ) {
        self.server_version = server_version.unwrap_or(0);
        if let (Some(sent), true) = (sent, acknowledged && self.server_version > 0) {
            let read = sent.clone().readable_by(self.server_version);
            self.usage.acknowledge(&read, trusted_now);
            self.measured = false;
            self.unread &= self.server_version < 2;
        }
    }
}

/// What is not an app that somebody uses: home screens, settings and the dialogs of the system.
const SYSTEM_PACKAGES: &[&str] = &[
    "launcher",
    "com.android.settings",
    "com.android.systemui",
    "packageinstaller",
    "permissioncontroller",
    "com.exokomodo.vigil",
];

/// The category for an app that Vigil's own lists do not know.
fn category_of(activity: &Activity) -> AppCategory {
    let package = activity.package.to_ascii_lowercase();
    if crate::sensitive_apps::matches_any_pattern(&package, SYSTEM_PACKAGES) {
        return AppCategory::System;
    }
    // The constants of `ApplicationInfo`. The app itself or the store sets them.
    match activity.category {
        Some(0) => AppCategory::Games,
        Some(1) => AppCategory::Audio,
        Some(2) => AppCategory::Video,
        Some(3) => AppCategory::Creativity,
        // Android puts chat and email here too.
        Some(4) => AppCategory::Social,
        Some(5) => AppCategory::News,
        Some(6) => AppCategory::Travel,
        Some(7) => AppCategory::Productivity,
        _ => AppCategory::Uncategorized,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full hour in UTC.
    const T0: u64 = 1_790_000_000 / 3_600 * 3_600;
    const MIN: u64 = 60;

    /// A phone, whose clocks a test moves.
    struct Phone {
        usage: AndroidUsage,
        now: AndroidReading,
        /// All events, by the wall clock as it is now.
        events: Vec<AndroidEvent>,
        access: Option<bool>,
    }

    impl Phone {
        /// It was read once, and a server that reads version 2 has answered.
        fn new() -> Self {
            let mut phone = Self::unread();
            assert_eq!(phone.read(), None);
            phone.usage.settle(None, T0, true, Some(2));
            phone
        }

        fn unread() -> Self {
            Self {
                usage: AndroidUsage::default(),
                now: AndroidReading {
                    wall_ms: T0 * 1_000,
                    monotonic_ms: 5_000_000,
                    boot_count: 1,
                    utc_offset_min: 0,
                    trusted_now: T0,
                    clock_confirmed: true,
                },
                events: Vec::new(),
                access: Some(true),
            }
        }

        fn pass(&mut self, secs: u64) {
            self.now.wall_ms += secs * 1_000;
            self.now.monotonic_ms += secs * 1_000;
            self.now.trusted_now += secs;
        }

        fn event(&mut self, event_type: i32, package: &str, class: &str) {
            self.events.push(AndroidEvent {
                event_type,
                time_ms: self.now.wall_ms,
                package: package.to_owned(),
                class: class.to_owned(),
                category: (package == "org.game").then_some(0),
            });
        }

        /// It comes on now, and its first events are `boot_secs` later, in the order that Android gives them.
        fn restart(&mut self, boot_secs: u64) {
            self.now.boot_count += 1;
            self.now.monotonic_ms = 0;
            self.pass(boot_secs);
            self.open("org.home");
            self.event(DEVICE_STARTUP, "android", "");
            self.events.last_mut().expect("an event").time_ms += 5;
        }

        fn open(&mut self, package: &str) {
            self.event(ACTIVITY_RESUMED, package, "Main");
        }

        fn close(&mut self, package: &str) {
            self.event(ACTIVITY_PAUSED, package, "Main");
            self.event(ACTIVITY_STOPPED, package, "Main");
        }

        /// Read as the app does, with the state saved and loaded in between.
        fn read(&mut self) -> Option<UsageProblemReason> {
            let from = self.usage.events_from_ms(&self.now);
            let events: Vec<_> = self
                .events
                .iter()
                .filter(|e| (from..self.now.wall_ms).contains(&e.time_ms))
                .cloned()
                .collect();
            // Android gives an empty list to an app without access.
            let events = if self.access == Some(true) {
                events
            } else {
                Vec::new()
            };
            let found = self.usage.collect(self.now, self.access, Some(&events));
            let saved = serde_json::to_string(&self.usage).expect("state");
            self.usage = serde_json::from_str(&saved).expect("state");
            found.map(|report| report.problem)
        }

        /// Set the wall clock, as Android does it: its events move along.
        fn set_clock(&mut self, by_secs: i64) {
            let by = by_secs * 1_000;
            self.now.wall_ms = self.now.wall_ms.checked_add_signed(by).expect("time");
            for event in &mut self.events {
                event.time_ms = event.time_ms.checked_add_signed(by).expect("time");
            }
        }

        fn report(&self) -> UsageReport {
            self.usage.report(self.now.trusted_now).expect("a report")
        }

        fn unread_secs(&self) -> u32 {
            self.report().hours.iter().map(|h| h.unread_seconds).sum()
        }

        /// Seconds of each app in all hours, by name.
        fn apps(&self) -> Vec<(String, u32)> {
            let mut apps = std::collections::BTreeMap::new();
            for record in self.report().records {
                let app = record.attributes.app_id.expect("an app");
                *apps.entry(app.as_str().to_owned()).or_default() += record.foreground_seconds;
            }
            apps.into_iter().collect()
        }
    }

    fn app(name: &str, secs: u64) -> (String, u32) {
        (name.to_owned(), u32::try_from(secs).expect("seconds"))
    }

    #[test]
    fn time_goes_to_the_app_in_front_and_to_none_while_the_screen_is_off() {
        let mut phone = Phone::new();
        phone.open("org.game");
        phone.pass(10 * MIN);
        phone.close("org.game");
        phone.open("org.reader");
        phone.pass(5 * MIN);
        phone.event(SCREEN_NON_INTERACTIVE, "android", "");
        phone.pass(20 * MIN);
        phone.read();
        phone.event(SCREEN_INTERACTIVE, "android", "");
        phone.pass(2 * MIN);
        phone.read();
        assert_eq!(
            phone.apps(),
            [app("org.game", 10 * MIN), app("org.reader", 7 * MIN)]
        );
        assert_eq!(phone.unread_secs(), 0);
        let records = phone.report().records;
        let category = |name: &str| {
            let is_it = |id: &AppId| id.as_str() == name;
            let record = records
                .iter()
                .find(|r| r.attributes.app_id.as_ref().is_some_and(is_it));
            record.and_then(|r| r.attributes.app_category)
        };
        assert_eq!(category("org.game"), Some(AppCategory::Games));
        assert_eq!(category("org.reader"), Some(AppCategory::Uncategorized));
    }

    #[test]
    fn a_sensitive_app_is_reported_by_category_only_whatever_android_says() {
        let mut phone = Phone::new();
        phone.open("com.chase.sig.android");
        phone.events[0].category = Some(7);
        phone.pass(MIN);
        phone.read();
        let report = phone.report();
        assert_eq!(phone.apps(), [app("vigil.sensitive", MIN)]);
        assert_eq!(
            report.records[0].attributes.app_category,
            Some(AppCategory::Finance)
        );
        assert!(!serde_json::to_string(&report).unwrap().contains("chase"));
    }

    fn play_budget() -> AppLimit {
        serde_json::from_value(serde_json::json!({
            "id": "play", "apps": ["category:games"], "daily_budget_minutes": 30,
        }))
        .expect("a limit")
    }

    fn used(phone: &Phone) -> Option<u64> {
        let used = phone.usage.used_today(&play_budget());
        used.map(|used| used.foreground_secs_today)
    }

    /// The game is open, the clock says 23:00, and 10 minutes were used.
    fn at_eleven() -> Phone {
        let mut phone = Phone::new();
        phone.pass(86_400 - T0 % 86_400 + 23 * 60 * MIN);
        phone.read();
        phone.open("org.game");
        phone.pass(10 * MIN);
        phone.read();
        assert_eq!(used(&phone), Some(10 * MIN));
        phone
    }

    #[test]
    fn a_day_begins_at_local_midnight_and_only_with_what_was_used_after_it() {
        let mut phone = at_eleven();
        phone.pass(60 * MIN);
        phone.read();
        assert_eq!(used(&phone), Some(10 * MIN));
        // Setting the time zone back gives no second day, and what is used goes on counting.
        phone.now.utc_offset_min = -120;
        phone.pass(5 * MIN);
        phone.read();
        assert_eq!(used(&phone), Some(15 * MIN));
        phone.now.utc_offset_min = 0;
        phone.read();
        assert_eq!(used(&phone), Some(15 * MIN));
    }

    #[test]
    fn neither_a_restart_nor_a_changed_clock_gives_a_new_budget() {
        let mut phone = at_eleven();
        phone.set_clock(86_400);
        phone.read();
        assert_eq!(used(&phone), Some(10 * MIN));
        // Off and on, with the clock a day ahead and no server to ask.
        phone.event(DEVICE_SHUTDOWN, "android", "");
        phone.now.clock_confirmed = false;
        phone.now.trusted_now += 86_400;
        phone.restart(30);
        phone.open("org.game");
        phone.pass(5 * MIN);
        phone.read();
        assert_eq!(used(&phone), Some(15 * MIN));
        // The server says that it is still the same day.
        phone.now.clock_confirmed = true;
        phone.now.trusted_now -= 86_400;
        phone.read();
        assert_eq!(used(&phone), Some(15 * MIN));
    }

    #[test]
    fn midnight_without_the_server_counts_from_there_once_the_server_agrees() {
        let mut phone = at_eleven();
        phone.now.clock_confirmed = false;
        phone.pass(45 * MIN);
        phone.read();
        phone.pass(10 * MIN);
        phone.read();
        assert_eq!(used(&phone), Some(65 * MIN), "the day before goes on");
        phone.now.clock_confirmed = true;
        phone.pass(MIN);
        phone.read();
        assert_eq!(used(&phone), Some(6 * MIN));
    }

    #[test]
    fn a_clock_that_was_behind_loses_nothing_of_the_new_day() {
        let mut phone = at_eleven();
        phone.now.clock_confirmed = false;
        phone.pass(20 * MIN);
        phone.read();
        // It was 7 hours later in truth, so these 20 minutes were after midnight.
        phone.now.clock_confirmed = true;
        phone.now.trusted_now += 7 * 60 * MIN;
        phone.read();
        assert_eq!(used(&phone), Some(20 * MIN));
    }

    #[test]
    fn what_was_used_is_unknown_without_access_or_after_a_loss_and_never_zero() {
        let mut phone = at_eleven();
        phone.access = Some(false);
        phone.pass(MIN);
        phone.read();
        assert_eq!(used(&phone), None);
        phone.access = Some(true);
        phone.pass(MIN);
        phone.read();
        assert_eq!(used(&phone), Some(11 * MIN));

        phone.usage = AndroidUsage::starting_at(phone.now);
        phone.read();
        assert_eq!(used(&phone), None);
        phone.pass(20 * MIN);
        phone.read();
        assert_eq!(used(&phone), None);
        phone.pass(30 * MIN);
        phone.read();
        assert!(used(&phone).is_some(), "a new day");
    }

    fn budget_of(apps: &[&str]) -> AppLimit {
        serde_json::from_value(serde_json::json!({
            "id": "some", "apps": apps, "daily_budget_minutes": 30,
        }))
        .expect("a limit")
    }

    fn used_of(phone: &Phone, apps: &[&str]) -> u64 {
        let used = phone.usage.used_today(&budget_of(apps));
        used.expect("it is known").foreground_secs_today
    }

    #[test]
    fn every_app_on_the_screen_uses_its_budget_and_one_limit_counts_a_second_once() {
        let mut phone = Phone::new();
        phone.open("org.game");
        phone.pass(5 * MIN);
        phone.open("org.b");
        phone.pass(10 * MIN);
        phone.read();
        phone.pass(5 * MIN);
        phone.close("org.b");
        phone.pass(MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.game"]), 21 * MIN);
        assert_eq!(used_of(&phone, &["org.b"]), 15 * MIN);
        assert_eq!(used_of(&phone, &["org.b", "category:games"]), 21 * MIN);
        assert_eq!(used_of(&phone, &["org.c"]), 0);
        // The report still gives each second to one app.
        let reported = [app("org.b", 15 * MIN), app("org.game", 6 * MIN)];
        assert_eq!(phone.apps(), reported);
    }

    #[test]
    fn a_paused_app_counts_until_it_is_stopped_and_never_while_the_screen_is_off() {
        let mut phone = Phone::new();
        phone.open("org.video");
        phone.pass(MIN);
        phone.event(ACTIVITY_PAUSED, "org.video", "Main");
        phone.open("org.home");
        phone.pass(10 * MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.video"]), 11 * MIN);
        assert_eq!(
            phone.usage.visible_apps(&budget_of(&["org.video"])).len(),
            1
        );
        // The screen goes off and on so quickly that Android stops nothing.
        for _ in 0..3 {
            phone.event(SCREEN_NON_INTERACTIVE, "android", "");
            phone.pass(30);
            phone.read();
            assert_eq!(phone.usage.visible_apps(&budget_of(&["org.video"])), []);
            phone.event(SCREEN_INTERACTIVE, "android", "");
        }
        phone.pass(MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.video"]), 12 * MIN);
        phone.event(ACTIVITY_STOPPED, "org.video", "Main");
        phone.pass(5 * MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.video"]), 12 * MIN);
        let reported = [app("org.home", 16 * MIN), app("org.video", MIN)];
        assert_eq!(phone.apps(), reported);
    }

    #[test]
    fn an_app_whose_end_was_lost_stops_counting_once_the_screen_was_off() {
        let mut phone = Phone::new();
        phone.open("org.lost");
        phone.event(ACTIVITY_PAUSED, "org.lost", "Main");
        phone.open("org.beside");
        phone.open("org.home");
        phone.pass(MIN);
        phone.event(SCREEN_NON_INTERACTIVE, "android", "");
        phone.pass(8 * 60 * MIN);
        phone.read();
        // What is seen again has a new event, also one that comes before that of the screen.
        phone.open("org.beside");
        phone.open("org.home");
        phone.event(SCREEN_INTERACTIVE, "android", "");
        phone.pass(MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.lost"]), MIN);
        assert_eq!(used_of(&phone, &["org.beside"]), 2 * MIN);
        assert_eq!(used_of(&phone, &["org.home"]), 2 * MIN);
    }

    #[test]
    fn nothing_that_was_on_the_screen_counts_after_the_phone_was_off() {
        for has_shutdown in [true, false] {
            let mut phone = Phone::new();
            phone.open("org.game");
            phone.event(ACTIVITY_PAUSED, "org.game", "Main");
            phone.open("org.beside");
            phone.pass(MIN);
            phone.read();
            if has_shutdown {
                phone.event(DEVICE_SHUTDOWN, "android", "");
            }
            phone.pass(20 * MIN);
            phone.restart(20);
            phone.pass(MIN);
            phone.read();
            let used = used_of(&phone, &["org.game", "org.beside"]);
            assert_eq!(used, MIN, "{has_shutdown}");
        }
    }

    #[test]
    fn midnight_begins_a_new_day_for_apps_side_by_side_too() {
        let mut phone = at_eleven();
        phone.open("org.b");
        phone.now.clock_confirmed = false;
        phone.pass(55 * MIN);
        phone.read();
        assert_eq!(used_of(&phone, &["org.game", "org.b"]), 65 * MIN);
        phone.now.clock_confirmed = true;
        phone.read();
        for apps in [&["org.game"][..], &["org.b"], &["org.game", "org.b"]] {
            assert_eq!(used_of(&phone, apps), 5 * MIN);
        }
    }

    /// Opens today of an app, and for how many seconds a use of it has been over.
    fn opens_of(phone: &Phone, name: &str) -> (u32, Option<u64>) {
        let limit: AppLimit = serde_json::from_value(serde_json::json!({
            "id": "some", "apps": [name], "max_opens_per_day": 9, "cool_down_minutes": 9,
        }))
        .expect("a limit");
        // As another app of the limit would see it.
        let found = phone.usage.usage_for(&limit, "org.none", &[]);
        let (used, opening) = found.expect("it is known");
        let ended = used.last_session_ended_at;
        (used.opens_today, ended.map(|ended| opening.at - ended))
    }

    /// The home screen is open, and then the game for a minute.
    fn playing() -> Phone {
        let mut phone = Phone::new();
        phone.open("org.home");
        phone.pass(MIN);
        replace(&mut phone, "org.home", "org.game");
        phone.pass(MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, None));
        phone
    }

    /// `ActivityRecord` in Android pauses what is covered, opens the other and stops the first one later.
    fn replace(phone: &mut Phone, before: &str, app: &str) {
        phone.event(ACTIVITY_PAUSED, before, "Main");
        phone.open(app);
        phone.pass(1);
        phone.event(ACTIVITY_STOPPED, before, "Main");
    }

    #[test]
    fn coming_back_after_a_minute_elsewhere_is_another_open() {
        for (away, opens) in [(50, 1), (70, 2)] {
            let mut phone = playing();
            replace(&mut phone, "org.game", "org.home");
            phone.pass(away);
            phone.read();
            let ended = opens_of(&phone, "org.game").1;
            assert!(ended.is_some_and(|secs| secs.abs_diff(away) <= 1));
            replace(&mut phone, "org.home", "org.game");
            phone.pass(MIN);
            phone.read();
            assert_eq!(opens_of(&phone, "org.game").0, opens, "{away}");
        }
        // Also one that is shorter than a second.
        let mut phone = Phone::new();
        phone.open("org.home");
        phone.pass(MIN);
        phone.event(ACTIVITY_PAUSED, "org.home", "Main");
        phone.open("org.game");
        phone.close("org.game");
        phone.open("org.home");
        phone.pass(2 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, Some(2 * MIN)));
    }

    #[test]
    fn the_screen_going_off_and_on_is_no_open_however_long_it_takes() {
        // Android pauses and stops the app before or after it says that the screen is off.
        for stops_first in [true, false] {
            let mut phone = playing();
            for off in [5, 3 * 60 * MIN] {
                if stops_first {
                    phone.close("org.game");
                }
                phone.event(SCREEN_NON_INTERACTIVE, "android", "");
                if !stops_first {
                    phone.close("org.game");
                }
                phone.pass(off);
                phone.read();
                phone.event(SCREEN_INTERACTIVE, "android", "");
                // The lock screen is no activity.
                phone.pass(2 * MIN);
                phone.read();
                phone.open("org.game");
                phone.pass(MIN);
                phone.read();
                assert_eq!(opens_of(&phone, "org.game"), (1, None));
            }
            phone.close("org.game");
            phone.event(SCREEN_NON_INTERACTIVE, "android", "");
            phone.pass(60 * MIN);
            phone.event(SCREEN_INTERACTIVE, "android", "");
            phone.open("org.home");
            phone.pass(2 * MIN);
            phone.read();
            let expected = (1, Some(62 * MIN));
            assert_eq!(
                opens_of(&phone, "org.game"),
                expected,
                "it ended when it was last seen"
            );
        }
    }

    #[test]
    fn neither_a_rotation_nor_a_page_or_a_dialog_is_an_open() {
        let game = "org.game";
        let mut phone = playing();
        // `relaunchActivityLocked` makes the activity anew. It can also be stopped for that.
        phone.event(ACTIVITY_PAUSED, game, "Main");
        phone.event(ACTIVITY_RESUMED, game, "Main");
        phone.pass(MIN);
        phone.close(game);
        phone.event(ACTIVITY_RESUMED, game, "Main");
        phone.pass(MIN);
        // Another page of the app, and back.
        phone.event(ACTIVITY_PAUSED, game, "Main");
        phone.event(ACTIVITY_RESUMED, game, "Settings");
        phone.pass(1);
        phone.event(ACTIVITY_STOPPED, game, "Main");
        phone.pass(5 * MIN);
        phone.event(ACTIVITY_PAUSED, game, "Settings");
        phone.event(ACTIVITY_RESUMED, game, "Main");
        phone.event(ACTIVITY_STOPPED, game, "Settings");
        phone.pass(MIN);
        // The dialog for a permission. The app behind it is paused and not stopped.
        phone.event(ACTIVITY_PAUSED, game, "Main");
        phone.open("com.android.permissioncontroller");
        phone.pass(5 * MIN);
        phone.close("com.android.permissioncontroller");
        phone.event(ACTIVITY_RESUMED, game, "Main");
        phone.pass(MIN);
        // A page of the settings covers all of it.
        replace(&mut phone, game, "com.android.settings");
        phone.pass(40);
        replace(&mut phone, "com.android.settings", game);
        phone.pass(MIN);
        phone.read();
        assert_eq!(opens_of(&phone, game), (1, None));
    }

    #[test]
    fn an_app_beside_another_is_no_new_open_whichever_is_used() {
        let mut phone = playing();
        phone.open("org.b");
        phone.pass(5 * MIN);
        // A tap on the other half resumes it again, or says nothing at all.
        phone.open("org.game");
        phone.pass(5 * MIN);
        phone.open("org.b");
        phone.pass(5 * MIN);
        // A small window above the other app: paused, and later stopped.
        phone.event(ACTIVITY_PAUSED, "org.game", "Main");
        phone.pass(5 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, None));
        assert_eq!(opens_of(&phone, "org.b"), (1, None));
        phone.event(ACTIVITY_STOPPED, "org.game", "Main");
        phone.pass(2 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, Some(2 * MIN)));
    }

    #[test]
    fn a_restart_ends_a_use_and_the_time_off_counts_only_once_the_server_says_so() {
        for has_shutdown in [true, false] {
            let mut phone = playing();
            if has_shutdown {
                phone.event(DEVICE_SHUTDOWN, "android", "");
            }
            phone.now.clock_confirmed = false;
            phone.pass(60 * MIN);
            phone.restart(20);
            phone.pass(40);
            phone.read();
            let (opens, ended) = opens_of(&phone, "org.game");
            assert_eq!(opens, 1);
            assert!(ended.is_some_and(|secs| secs <= MIN), "{ended:?}");
            // The clock of the phone says that a day passed.
            phone.now.trusted_now += 86_400;
            phone.pass(MIN);
            phone.read();
            assert!(
                opens_of(&phone, "org.game")
                    .1
                    .is_some_and(|secs| secs <= 2 * MIN)
            );
            phone.now.trusted_now -= 86_400;
            phone.now.clock_confirmed = true;
            phone.pass(MIN);
            phone.read();
            assert_eq!(opens_of(&phone, "org.game"), (1, Some(63 * MIN)));
            replace(&mut phone, "org.home", "org.game");
            phone.pass(1);
            phone.read();
            assert_eq!(opens_of(&phone, "org.game").0, 2);
        }
    }

    #[test]
    fn a_changed_clock_neither_shortens_a_wait_nor_forgets_an_open() {
        for by_secs in [-86_400, -30, 7_200, 86_400] {
            for is_confirmed in [true, false] {
                let mut phone = playing();
                replace(&mut phone, "org.game", "org.home");
                phone.pass(5 * MIN);
                phone.read();
                phone.now.clock_confirmed = is_confirmed;
                phone.set_clock(by_secs);
                if !is_confirmed {
                    phone.now.trusted_now = phone.now.trusted_now.saturating_add_signed(by_secs);
                }
                phone.pass(MIN);
                phone.read();
                let (opens, ended) = opens_of(&phone, "org.game");
                assert_eq!(opens, 1, "{by_secs}");
                assert_eq!(ended, Some(6 * MIN), "{by_secs}");
            }
        }
    }

    #[test]
    fn time_without_access_counts_as_one_open_of_each_app_that_ended_just_now() {
        let mut phone = playing();
        phone.access = Some(false);
        phone.pass(10 * MIN);
        phone.read();
        phone.pass(5 * MIN);
        phone.access = Some(true);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (2, Some(5 * MIN)));
        assert_eq!(opens_of(&phone, "org.b"), (1, Some(5 * MIN)));
    }

    #[test]
    fn a_failed_reading_ends_no_use() {
        let mut phone = playing();
        phone.pass(30);
        phone.usage.collect(phone.now, Some(true), None);
        phone.pass(30);
        phone.open("org.game");
        phone.pass(MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, None));
    }

    #[test]
    fn an_app_that_goes_on_past_midnight_is_one_open_of_the_new_day() {
        let mut phone = at_eleven();
        phone.pass(60 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, None));

        // Not one that nobody saw again, and no wait goes on from the day before.
        let mut phone = at_eleven();
        phone.close("org.game");
        phone.event(SCREEN_NON_INTERACTIVE, "android", "");
        phone.pass(8 * 60 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (0, None));
        phone.event(SCREEN_INTERACTIVE, "android", "");
        phone.open("org.home");
        phone.pass(2 * MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (0, None));
        phone.open("org.game");
        phone.pass(MIN);
        phone.read();
        assert_eq!(opens_of(&phone, "org.game"), (1, None));
    }

    #[test]
    fn a_state_from_before_budgets_begins_to_count_now() {
        let mut phone = at_eleven();
        let mut saved = serde_json::to_value(&phone.usage).expect("state");
        let fields = saved.as_object_mut().expect("an object");
        fields.remove("days").expect("days");
        fields.remove("unreadable_since").expect("a field");
        phone.usage = serde_json::from_value(saved).expect("state");
        phone.pass(MIN);
        phone.read();
        assert_eq!(used(&phone), Some(MIN));
    }

    #[test]
    fn a_home_screen_is_part_of_the_system() {
        let activity = |package: &str| Activity {
            package: package.to_owned(),
            class: String::new(),
            category: Some(4),
            dark_secs: 0,
        };
        let home = activity("com.google.android.apps.nexuslauncher");
        assert_eq!(category_of(&home), AppCategory::System);
        assert_eq!(category_of(&activity("org.chat")), AppCategory::Social);
    }

    #[test]
    fn short_visits_add_up_without_rounding() {
        let mut phone = Phone::new();
        phone.open("org.a");
        for _ in 0..100 {
            for (from, to) in [("org.a", "org.b"), ("org.b", "org.a")] {
                phone.now.wall_ms += 1_500;
                phone.now.monotonic_ms += 1_500;
                phone.close(from);
                phone.open(to);
            }
        }
        phone.now.trusted_now += 300;
        phone.read();
        let total: u32 = phone.apps().iter().map(|(_, secs)| secs).sum();
        assert_eq!(total, 300);
    }

    #[test]
    fn the_stop_of_an_earlier_activity_does_not_close_one_of_the_same_class() {
        let mut phone = Phone::new();
        phone.open("org.chat");
        phone.pass(MIN);
        phone.event(ACTIVITY_PAUSED, "org.chat", "Main");
        phone.open("org.chat");
        phone.event(ACTIVITY_STOPPED, "org.chat", "Main");
        phone.pass(MIN);
        // A crash is a stop without a pause.
        phone.event(ACTIVITY_STOPPED, "org.chat", "Main");
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.apps(), [app("org.chat", 2 * MIN)]);
        assert_eq!(phone.unread_secs(), 0);
    }

    #[test]
    fn of_two_apps_side_by_side_the_other_one_goes_on_when_one_closes() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.open("org.b");
        phone.pass(MIN);
        phone.close("org.b");
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", MIN), app("org.b", MIN)]);
    }

    #[test]
    fn what_was_open_before_the_first_event_is_unknown() {
        let mut phone = Phone::new();
        phone.pass(3 * MIN);
        phone.open("org.a");
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.unread_secs(), 180);
        assert_eq!(phone.apps(), [app("org.a", MIN)]);
    }

    #[test]
    fn without_access_the_time_is_unread_and_that_is_reported_once() {
        let mut phone = Phone::unread();
        phone.access = Some(false);
        assert_eq!(phone.read(), Some(UsageProblemReason::AccessMissing));
        phone.usage.settle(None, T0, true, Some(2));
        phone.open("org.secret");
        phone.pass(10 * MIN);
        assert_eq!(phone.read(), None);
        assert_eq!(phone.unread_secs(), 600);
        assert_eq!(phone.report().records.len(), 0);

        // The time before stays unread, also what is within the overlap.
        phone.access = Some(true);
        phone.pass(30);
        assert_eq!(phone.read(), None);
        assert_eq!(phone.unread_secs(), 630);
        phone.pass(30);
        phone.open("org.a");
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.apps().last(), Some(&app("org.a", MIN)));

        phone.access = Some(false);
        phone.pass(MIN);
        assert_eq!(phone.read(), Some(UsageProblemReason::AccessRemoved));
        phone.pass(MIN);
        assert_eq!(phone.read(), None);
        phone.access = None;
        phone.pass(MIN);
        assert_eq!(phone.read(), None, "still the same as far as anyone knows");
    }

    #[test]
    fn an_answer_that_android_does_not_give_is_not_an_empty_one() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(MIN);
        phone.read();
        phone.pass(MIN);
        let found = phone.usage.collect(phone.now, Some(true), None);
        assert_eq!(
            found.map(|report| report.problem),
            Some(UsageProblemReason::NotReadable)
        );
        assert_eq!(phone.unread_secs(), 60);
        assert_eq!(phone.apps(), [app("org.a", MIN)]);
    }

    #[test]
    fn a_changed_clock_neither_repeats_nor_moves_time() {
        for by_secs in [-86_400, -3_600, -30, 30, 7_200, 86_400] {
            let mut phone = Phone::new();
            phone.open("org.a");
            phone.pass(10 * MIN);
            phone.read();
            phone.pass(MIN);
            phone.close("org.a");
            phone.open("org.b");
            phone.pass(MIN);
            phone.set_clock(by_secs);
            phone.pass(MIN);
            phone.read();
            phone.pass(MIN);
            phone.read();
            assert_eq!(
                phone.apps(),
                [app("org.a", 11 * MIN), app("org.b", 3 * MIN)],
                "{by_secs}"
            );
            assert_eq!(phone.unread_secs(), 0, "{by_secs}");
            let starts = phone.report().records;
            assert!(
                starts.iter().all(|r| r.start_unix_ts == T0),
                "the hour by trusted time"
            );
        }
    }

    #[test]
    fn small_adjustments_of_the_clock_lose_no_event() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(10 * MIN);
        phone.read();
        // Android moves its events only once the sum is more than two seconds.
        phone.set_clock(-2);
        phone.close("org.a");
        phone.events.iter_mut().for_each(|e| e.time_ms -= 1);
        phone.pass(10 * MIN);
        phone.read();
        let secs = phone.apps()[0].1;
        assert!((600..=602).contains(&secs), "{secs}");
    }

    #[test]
    fn the_phone_being_off_is_neither_use_nor_unread() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(5 * MIN);
        phone.event(DEVICE_SHUTDOWN, "android", "");
        phone.pass(20 * MIN);
        phone.restart(20);
        phone.pass(MIN);
        phone.close("org.home");
        phone.open("org.a");
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", 6 * MIN), app("org.home", MIN)]);
        assert_eq!(phone.unread_secs(), 0);
    }

    #[test]
    fn a_phone_that_went_off_without_a_shutdown_does_not_go_on_counting() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(5 * MIN);
        phone.read();
        phone.pass(20 * MIN);
        phone.restart(20);
        phone.pass(30);
        phone.read();
        // The start is read a second time here, within the overlap.
        phone.pass(20);
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", 5 * MIN), app("org.home", 50)]);
        assert_eq!(phone.unread_secs(), 1_200);
    }

    #[test]
    fn a_shutdown_dated_before_the_last_reading_does_not_hide_the_time_after_it() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(5 * MIN);
        phone.event(DEVICE_SHUTDOWN, "android", "");
        let shutdown = phone.events.pop().expect("an event");
        phone.pass(10);
        phone.read();
        phone.events.push(shutdown);
        phone.pass(5 * MIN);
        phone.restart(20);
        phone.pass(MIN);
        phone.read();
        assert_eq!(
            phone.apps(),
            [app("org.a", 5 * MIN + 10), app("org.home", MIN)]
        );
        assert_eq!(phone.unread_secs(), 300);
    }

    #[test]
    fn a_clock_set_back_while_the_phone_was_off_leaves_unread_time() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(5 * MIN);
        phone.read();
        phone.now.boot_count = 2;
        phone.now.monotonic_ms = 30_000;
        phone.now.wall_ms -= 86_400_000;
        phone.now.trusted_now += 120;
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", 5 * MIN)]);
        assert_eq!(phone.unread_secs(), 120);
    }

    #[test]
    fn time_that_android_no_longer_keeps_is_unread() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(5 * MIN);
        phone.read();
        phone.pass(5 * 86_400);
        phone.event(ACTIVITY_PAUSED, "org.a", "Main");
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", 5 * MIN)]);
        // The app was open when the last event was read, and nobody knows for how long.
        assert_eq!(phone.unread_secs(), 5 * 86_400);
    }

    #[test]
    fn a_report_is_sent_again_until_the_server_has_confirmed_it() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(50 * MIN);
        phone.read();
        let sent = phone.report();
        phone
            .usage
            .settle(Some(&sent), phone.now.trusted_now, false, Some(2));
        assert_eq!(phone.report(), sent);
        // No answer: nothing goes out until the server says again that it reads usage.
        phone
            .usage
            .settle(Some(&sent), phone.now.trusted_now, false, None);
        assert_eq!(phone.usage.report(phone.now.trusted_now), None);
        phone
            .usage
            .settle(None, phone.now.trusted_now, true, Some(2));
        assert_eq!(phone.report(), sent);

        // The hour goes on, and its total grows.
        phone
            .usage
            .settle(Some(&sent), phone.now.trusted_now, true, Some(2));
        assert_eq!(phone.usage.report(phone.now.trusted_now), None);
        phone.pass(20 * MIN);
        phone.read();
        let records = phone.report().records;
        let secs: Vec<_> = records.iter().map(|r| r.foreground_seconds).collect();
        assert_eq!(secs, [3_600, 600]);
        let sent = phone.report();
        phone
            .usage
            .settle(Some(&sent), phone.now.trusted_now, true, Some(2));
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.apps(), [app("org.a", 11 * MIN)]);
    }

    #[test]
    fn an_older_server_is_not_told_that_nothing_was_used() {
        let mut phone = Phone::unread();
        phone.access = Some(false);
        phone.read();
        phone.pass(MIN);
        phone.read();
        assert_eq!(phone.usage.report(phone.now.trusted_now), None);
        phone
            .usage
            .settle(None, phone.now.trusted_now, true, Some(1));
        assert_eq!(phone.usage.report(phone.now.trusted_now), None);
    }

    #[test]
    fn an_hour_keeps_its_time_zone_and_the_next_one_gets_the_new() {
        let mut phone = Phone::new();
        phone.open("org.a");
        phone.pass(10 * MIN);
        phone.read();
        phone.now.utc_offset_min = 330;
        phone.pass(80 * MIN);
        phone.read();
        let zones: Vec<_> = phone
            .report()
            .records
            .iter()
            .map(|r| (r.start_unix_ts - T0, r.utc_offset_min, r.foreground_seconds))
            .collect();
        assert_eq!(zones.iter().map(|z| z.2).sum::<u32>(), 90 * 60);
        assert_eq!(zones[0].1, 0);
        assert_eq!(zones.last().expect("a record").1, 330);
    }
}
