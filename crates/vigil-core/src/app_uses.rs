//! The uses of apps on one local day, for the number of opens a day and the wait between uses on a phone.
//!
//! A use begins when an app can be seen, and goes on while it can. It also goes on if the app is seen again before other
//! apps were on the screen for [`SAME_USE_SECS`] without it. So another page of the same app, a dialog, a permission page or a
//! quick look at a message begins no new use. Neither does the screen going off, however long it stays so, because no other app is
//! seen then. A use that is over ended when the app was last seen. A restart of the phone ends all.
//!
//! Times are seconds of a clock of the phone's own that nobody can set. See `SteadyClock` in `android_usage.rs`.

use serde::{Deserialize, Serialize};

/// For how long other apps have to be on the screen without an app until its use is over.
pub(crate) const SAME_USE_SECS: u64 = 60;

/// Android can take [10 seconds](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/wm/ActivityTaskSupervisor.java#183)
/// to stop an app that another one replaced. Two apps that can be seen together for no longer were opened one after the other.
const REPLACED_SECS: u64 = 15;

/// One use of an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AppUse {
    /// `None` for what happened while nobody could see which apps were open. It counts for each limit.
    app: Option<String>,
    began: u64,
    /// When the app was last seen.
    until: u64,
    /// For how long other apps have been on the screen since then.
    away_secs: u64,
    is_over: bool,
    /// Whether the app was seen on this day. A use from the day before counts only then.
    is_of_today: bool,
}

impl AppUse {
    fn is_running(&self, app: &str) -> bool {
        !self.is_over && self.app.as_deref() == Some(app)
    }

    /// The wait begins at once for the other apps of a limit. Only the app itself can come back.
    const fn has_left(&self) -> bool {
        self.is_over || self.away_secs > 0
    }

    /// Whether the app is gone, but could still come back without a new use.
    const fn may_return(&self) -> bool {
        !self.is_over && self.away_secs > 0
    }
}

/// A use that began although a strict limit did not allow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeniedUse {
    app: String,
    began: u64,
    /// Whether it counts, because a grant allowed it. Otherwise it was only an attempt, and the app was closed.
    counts: bool,
}

/// What the limits on opens look at when an app opens, or for a use that goes on, what they looked at when it began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Opening {
    pub(crate) opens_before: u32,
    pub(crate) last_ended_at: Option<u64>,
    /// The time that these are held against.
    pub(crate) at: u64,
    /// When the use that goes on began.
    pub(crate) running_since: Option<u64>,
    /// Whether the app of that use left the screen.
    pub(crate) has_left: bool,
}

/// All uses of a day, in the order in which they began.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct AppUses(Vec<AppUse>);

impl AppUses {
    /// `app` can be seen at `at`.
    pub(crate) fn see(&mut self, app: &str, at: u64) {
        if let Some(running) = self.0.iter_mut().find(|one| one.is_running(app)) {
            running.until = running.until.max(at);
            running.away_secs = 0;
            running.is_of_today = true;
        } else {
            self.0.push(AppUse {
                app: Some(app.to_owned()),
                began: at,
                until: at,
                away_secs: 0,
                is_over: false,
                is_of_today: true,
            });
        }
    }

    /// Other apps, and none for which `is_seen` holds, were on the screen for `secs`.
    pub(crate) fn pass(&mut self, secs: u64, is_seen: impl Fn(&str) -> bool) {
        for one in self.0.iter_mut().filter(|one| !one.is_over) {
            if !one.app.as_deref().is_some_and(&is_seen) {
                one.away_secs = one.away_secs.saturating_add(secs);
                one.is_over = one.away_secs >= SAME_USE_SECS;
            }
        }
        self.0.retain(|one| one.is_of_today || !one.is_over);
    }

    /// Every use is over.
    pub(crate) fn end_all(&mut self) {
        self.0.retain(|one| one.is_of_today);
        for one in &mut self.0 {
            one.is_over = true;
        }
    }

    /// Nobody could see what was open between these times.
    pub(crate) fn hide(&mut self, from: u64, until: u64) {
        self.end_all();
        self.0.push(AppUse {
            app: None,
            began: from,
            until,
            away_secs: 0,
            is_over: true,
            is_of_today: true,
        });
    }

    /// What a new day begins with: the uses that go on. As on Linux, no wait goes on from the day before.
    pub(crate) fn next_day(&self) -> Self {
        let going_on = self.0.iter().filter(|one| !one.is_over).cloned();
        Self(
            going_on
                .map(|one| AppUse {
                    is_of_today: false,
                    ..one
                })
                .collect(),
        )
    }

    /// What decides whether `app` may be open at `now`, by the uses of the apps that `covers` names.
    pub(crate) fn opening(
        &self,
        app: &str,
        covers: impl Fn(&str) -> bool,
        denied: &[DeniedUse],
        now: u64,
    ) -> Opening {
        let running = self.0.iter().position(|one| one.is_running(app));
        let since = running.map(|place| &self.0[place]);
        let at = since.map_or(now, |one| one.began);
        let is_attempt = |one: &AppUse| {
            let mut denied = denied.iter().filter(|denied| !denied.counts);
            denied.any(|denied| {
                denied.began == one.began && one.app.as_deref() == Some(denied.app.as_str())
            })
        };
        let before = self.0[..running.unwrap_or(self.0.len())].iter();
        let before = before.filter(|one| {
            one.is_of_today && one.app.as_deref().is_none_or(&covers) && !is_attempt(one)
        });
        let ended = before
            .clone()
            .filter(|one| one.has_left())
            .filter(|one| running.is_none() || one.until <= at.saturating_add(REPLACED_SECS));
        Opening {
            opens_before: u32::try_from(before.count()).unwrap_or(u32::MAX),
            last_ended_at: ended.map(|one| one.until.min(at)).max(),
            at,
            running_since: since.map(|one| one.began),
            has_left: since.is_some_and(AppUse::has_left),
        }
    }

    /// The seconds until the first use of an app that `covers` names can be over. `None` if none of them left the screen.
    pub(crate) fn next_end(&self, covers: impl Fn(&str) -> bool) -> Option<u64> {
        let left = self.0.iter().filter(|one| one.may_return());
        left.filter(|one| one.app.as_deref().is_some_and(&covers))
            .map(|one| SAME_USE_SECS.saturating_sub(one.away_secs))
            .min()
    }

    /// Remember a use that began although a limit did not allow it. What was first said about it stays.
    pub(crate) fn note_denied(denied: &mut Vec<DeniedUse>, app: &str, began: u64, counts: bool) {
        if !denied
            .iter()
            .any(|one| one.app == app && one.began == began)
        {
            denied.push(DeniedUse {
                app: app.to_owned(),
                began,
                counts,
            });
        }
    }

    /// Forget what is about uses of another day.
    pub(crate) fn tidy(&self, denied: &mut Vec<DeniedUse>) {
        denied.retain(|denied| {
            let mut uses = self.0.iter();
            uses.any(|one| {
                one.began == denied.began && one.app.as_deref() == Some(denied.app.as_str())
            })
        });
    }
}
