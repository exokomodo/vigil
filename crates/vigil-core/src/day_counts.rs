//! Seconds in apps, and their uses, on the local day that daily budgets are held against.
//!
//! Only time that the server confirmed since the app started begins a new day. Until then the counters of the saved day go
//! on, and what is counted meanwhile is also kept by itself, by the days of the device's own clock. So neither a restart nor
//! a changed clock gives a new budget.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::app_time::local_midnight;
use crate::app_uses::{AppUses, DeniedUse, Opening};
use crate::clock::DEFAULT_MAX_WALL_DRIFT_SECS;
use crate::policy::{AppLimit, LimitUsage};
use crate::process_names::AppNames;
use crate::usage::{AppCategory, AppId, local_day};

const SECS_PER_DAY: u64 = 86_400;

/// Which counters are right for the day once the server confirmed for the first time that it is `now`, where the
/// device's own clock said `own_clock`.
///
/// `began` has the moment at which each of them began by the own clock, the earliest first. Those stay that began last
/// before `midnight`, or the earliest if all began after it, so that nothing counted since midnight is lost.
#[must_use]
pub fn counters_for_confirmed_day(
    began: impl DoubleEndedIterator<Item = u64> + ExactSizeIterator,
    midnight: u64,
    now: u64,
    own_clock: u64,
) -> usize {
    // A clock that was behind put each beginning too early. One that was ahead put it too late, which can only
    // count more. A small difference is the time that the answer took.
    let behind = now.saturating_sub(own_clock);
    let behind = if behind > DEFAULT_MAX_WALL_DRIFT_SECS {
        behind
    } else {
        0
    };
    let mut began = began;
    began
        .rposition(|began| began.saturating_add(behind) <= midnight)
        .unwrap_or(0)
}

/// Seconds in which one app was the only one on the screen, and the category that it was reported with last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AppSecs {
    category: AppCategory,
    secs: u64,
}

/// Seconds in which several apps were on the screen at once. Kept apart, so that a limit on two of them counts each
/// second once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SharedSecs {
    /// Sorted. Each of them is in [`Counters::apps`] too, which has its category.
    names: Vec<String>,
    secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Counters {
    apps: BTreeMap<String, AppSecs>,
    #[serde(default)]
    shared: Vec<SharedSecs>,
    /// Seconds that count against every budget, because the user stopped the measuring.
    #[serde(default)]
    hidden: u64,
    #[serde(default)]
    uses: AppUses,
}

impl Counters {
    /// What a new day begins with.
    fn next_day(&self) -> Self {
        Self {
            uses: self.uses.next_day(),
            ..Self::default()
        }
    }

    fn know(&mut self, app: &AppId, category: AppCategory) {
        let entry = self.apps.entry(app.as_str().to_owned());
        entry.or_insert(AppSecs { category, secs: 0 }).category = category;
    }

    fn covers(&self, limit: &AppLimit, name: &str) -> bool {
        self.apps
            .get(name)
            .is_some_and(|app| limit.applies_to(name, &[app.category.as_str()], AppNames::Whole))
    }

    fn add(&mut self, secs: u64, spent: Spent<'_>) {
        match spent {
            Spent::In(on_screen) => {
                for (app, category) in on_screen {
                    self.know(app, *category);
                }
                self.add_to(on_screen.keys().map(AppId::as_str).collect(), secs);
            }
            Spent::Hidden => self.hidden = self.hidden.saturating_add(secs),
        }
    }

    /// `names` are sorted, and all of them are in `apps`.
    fn add_to(&mut self, names: Vec<&str>, secs: u64) {
        let counter = if let [name] = names[..] {
            self.apps.get_mut(name).map(|app| &mut app.secs)
        } else if let Some(place) = self.shared.iter().position(|s| s.names == names) {
            Some(&mut self.shared[place].secs)
        } else {
            let names = names.into_iter().map(str::to_owned).collect();
            self.shared.push(SharedSecs { names, secs: 0 });
            self.shared.last_mut().map(|shared| &mut shared.secs)
        };
        if let Some(counter) = counter {
            *counter = counter.saturating_add(secs);
        }
    }

    /// Seconds in which at least one app that `limit` covers was on the screen.
    fn used(&self, limit: &AppLimit) -> u64 {
        let covers = |name: &str| self.covers(limit, name);
        let alone = self.apps.iter().filter(|(name, _)| covers(name));
        let shared = self.shared.iter();
        let shared = shared.filter(|shared| shared.names.iter().any(|name| covers(name)));
        alone
            .map(|(_, app)| app.secs)
            .chain(shared.map(|shared| shared.secs))
            .fold(self.hidden, u64::saturating_add)
    }
}

/// Counters that began at a moment of time that the server had not confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Since {
    began: u64,
    day: i64,
    counters: Counters,
}

/// What some seconds were spent on.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Spent<'a> {
    /// All apps that were on the screen, at least one.
    In(&'a BTreeMap<AppId, AppCategory>),
    /// Nobody knows, because the user stopped the measuring.
    Hidden,
}

/// When a device counts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CountedAt {
    /// Trusted time.
    pub now: u64,
    pub utc_offset_min: i32,
    /// Whether the server has confirmed the time since the app started.
    pub confirmed: bool,
}

/// The counters of the day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DayCounts {
    /// The local day, in days since 1970-01-01.
    day: Option<i64>,
    /// How many minutes local time was ahead of UTC when that day began here.
    utc_offset_min: i32,
    today: Counters,
    /// The same, but only from a later moment on, the earliest first. Empty once the server has confirmed the time.
    since: Vec<Since>,
    /// Whether the counters of this day were lost.
    lost: bool,
}

impl DayCounts {
    /// Counters for a day of which nobody knows what was used.
    pub(crate) fn lost() -> Self {
        Self {
            lost: true,
            ..Self::default()
        }
    }

    pub(crate) const fn day(&self) -> Option<i64> {
        self.day
    }

    /// Settle which day it is, before the seconds up to `at` are added. `own_clock` is what the device's own clock would
    /// say if the server had not confirmed the time.
    pub(crate) fn follow(&mut self, at: CountedAt, own_clock: u64) {
        if !at.confirmed {
            return;
        }
        // The clock can have been ahead. By the offset at which the day began, so that a change of the time zone moves nothing.
        let latest = local_day(at.now, self.utc_offset_min);
        self.day = self.day.map(|day| day.min(latest));
        let mut since = std::mem::take(&mut self.since);
        let today = local_day(at.now, at.utc_offset_min);
        if since.is_empty() || self.day.is_some_and(|day| day >= today) {
            return;
        }
        let midnight = local_midnight(at.now, at.utc_offset_min);
        let began = since.iter().map(|since| since.began);
        let right = counters_for_confirmed_day(began, midnight, at.now, own_clock);
        let mut counters = since.swap_remove(right).counters;
        let alone = counters.apps.values_mut().map(|app| &mut app.secs);
        let shared = counters.shared.iter_mut().map(|shared| &mut shared.secs);
        for secs in alone.chain(shared) {
            *secs = (*secs).min(at.now - midnight);
        }
        self.begin(today, at.utc_offset_min);
        self.today = counters;
    }

    /// Begin the day of `at` if the server confirmed that it is there. To call after all seconds up to then were added.
    pub(crate) fn finish(&mut self, at: CountedAt) {
        let today = local_day(at.now, at.utc_offset_min);
        if self.day.is_none_or(|day| at.confirmed && day < today) {
            self.begin(today, at.utc_offset_min);
        }
    }

    fn begin(&mut self, day: i64, utc_offset_min: i32) {
        self.lost &= self.day.is_none();
        self.day = Some(day);
        self.utc_offset_min = utc_offset_min;
        self.today = self.today.next_day();
    }

    /// Add the time between two moments of trusted time, of which `at` is not before the last.
    pub(crate) fn add(&mut self, from: u64, until: u64, spent: Spent<'_>, at: CountedAt) {
        let offset = at.utc_offset_min;
        let mut from = from;
        while from < until {
            let midnight = local_midnight(from, offset);
            let end = until.min(midnight.saturating_add(SECS_PER_DAY));
            let day = local_day(from, offset);
            self.add_on_day(day, midnight, from, end - from, spent, at);
            from = end;
        }
    }

    fn add_on_day(
        &mut self,
        day: i64,
        midnight: u64,
        from: u64,
        secs: u64,
        spent: Spent<'_>,
        at: CountedAt,
    ) {
        if at.confirmed {
            if self.day.is_none_or(|known| known < day) {
                self.begin(day, at.utc_offset_min);
            }
            let is_today = self.day == Some(local_day(at.now, at.utc_offset_min));
            if is_today && self.day > Some(day) {
                // From before midnight, and today's counters are known already.
                return;
            }
            self.today.add(secs, spent);
            return;
        }
        if self.day.is_none() {
            self.begin(day, at.utc_offset_min);
        }
        // ponytail: one more for each day without the server, as on Linux.
        let began = match self.since.last() {
            None => Some(from),
            Some(last) => (last.day < day).then_some(midnight),
        };
        if let Some(began) = began {
            let latest = self.since.last().map_or(&self.today, |last| &last.counters);
            let counters = latest.next_day();
            self.since.push(Since {
                began,
                day,
                counters,
            });
        }
        self.today.add(secs, spent);
        for since in &mut self.since {
            since.counters.add(secs, spent);
        }
    }

    fn all(&mut self) -> impl Iterator<Item = &mut Counters> {
        let since = self.since.iter_mut().map(|since| &mut since.counters);
        std::iter::once(&mut self.today).chain(since)
    }

    /// These apps can be seen at `at`, by the steady clock.
    pub(crate) fn see(&mut self, on_screen: &BTreeMap<AppId, AppCategory>, at: u64) {
        for counters in self.all() {
            for (app, category) in on_screen {
                counters.know(app, *category);
                counters.uses.see(app.as_str(), at);
            }
        }
    }

    /// These apps, and no others, were on the screen for `secs`. To call after the time was added, which can begin a day.
    pub(crate) fn pass(&mut self, on_screen: &BTreeMap<AppId, AppCategory>, secs: u64) {
        for counters in self.all() {
            let is_seen = |name: &str| on_screen.keys().any(|app| app.as_str() == name);
            counters.uses.pass(secs, is_seen);
        }
    }

    /// The phone was off, so every use is over.
    pub(crate) fn end_uses(&mut self) {
        self.all().for_each(|counters| counters.uses.end_all());
    }

    /// The user stopped the measuring at some moment between these, by the steady clock.
    pub(crate) fn hide_uses(&mut self, from: u64, until: u64) {
        self.all()
            .for_each(|counters| counters.uses.hide(from, until));
    }

    /// What the opens and the wait of `limit` are held against for `app`.
    pub(crate) fn opening(
        &self,
        limit: &AppLimit,
        app: &str,
        denied: &[DeniedUse],
        now: u64,
    ) -> Opening {
        let covers = |name: &str| self.today.covers(limit, name);
        self.today.uses.opening(app, covers, denied, now)
    }

    /// The seconds until a use of an app that `limit` covers can be over.
    pub(crate) fn next_end(&self, limit: &AppLimit) -> Option<u64> {
        let covers = |name: &str| self.today.covers(limit, name);
        self.today.uses.next_end(covers)
    }

    /// Forget what is about uses of another day.
    pub(crate) fn tidy(&self, denied: &mut Vec<DeniedUse>) {
        self.today.uses.tidy(denied);
    }

    /// What was used of `limit` today, by apps alone. `None` if that is not known.
    pub(crate) fn used(&self, limit: &AppLimit) -> Option<LimitUsage> {
        if self.lost {
            return None;
        }
        Some(LimitUsage {
            foreground_secs_today: self.today.used(limit),
            ..LimitUsage::default()
        })
    }
}
