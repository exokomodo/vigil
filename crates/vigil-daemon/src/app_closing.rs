//! Which process may be closed because a limit, a curfew or the list of denied apps denies its app, and what became of
//! the orders.
//!
//! A process that started when its app was denied already is closed at once. One that ran before gets a notice first
//! ([`crate::notices`]), because closing it could lose work. If nobody set up a way to show notices, it goes on, and is
//! reported as not enforced ([`crate::limit_watch`]).
//!
//! Before a process is ended, its window is asked to close, as if the user had closed it ([`CloseJob::ask_window`]). That
//! is a kindness, so that the program can ask about unsaved work. Whether it helps or not, [`TIME_TO_CLOSE`] later the
//! daemon decides again and gives the order. If only the window belongs to the app, and the process may serve others,
//! the window is asked and the process stays.
//!
//! Times are hundredths of a second since the computer started, with the time that it was asleep. The kernel gives the
//! start of a process in them, and no change of the date moves them.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use vigil_core::{
    AppCategory, AppId, AppLimit, AppNames, AppsConfig, CloseOrder, CloserAnswer, DENIED_APPS_RULE,
    Decision, DecisionReason, LimitKind, LimitMode, LimitProblemReason, categorize_app,
    check_close_denied, closes_any_denied_app, closes_denied_app, kept_by_linux,
};

use crate::held_process::FrontProcess;
use crate::notices::{Notices, Standing, is_same_process};
use crate::usage::{FrontWindow, SessionReports};

/// How long an app that was asked to close has for it. A Wayland session hears of it within half of that.
pub const TIME_TO_CLOSE: Duration = Duration::from_secs(10);

const SECOND: u64 = 100;

/// After a longer time without a look nobody knows what was in front meanwhile. Looks are 15 seconds apart.
const LONGEST_GAP: u64 = 60 * SECOND;

/// How long a process is left alone after the helper refused to end it.
const REST_AFTER_REFUSAL: u64 = 5 * 60 * SECOND;

/// An app that comes back after it was closed more than [`MOST_CLOSES`] times in this time is in use, whatever the
/// helper answers.
const CLOSES_WINDOW: u64 = 5 * 60 * SECOND;
const MOST_CLOSES: usize = 3;

/// A process that has another name each time when it is to be closed gets this many orders before that is a problem.
const MOST_CHANGES: u32 = 3;

/// How many processes that were in front are remembered. Past it, the one that was in front longest ago is forgotten.
const MOST_KNOWN: usize = 4_096;

/// One look at the screen.
#[derive(Debug)]
pub struct Look {
    /// When it was.
    pub uptime: u64,
    /// The process in front, if that is certain.
    pub front: Option<FrontProcess>,
}

/// A process to close, and for which rule.
#[derive(Debug, Clone)]
pub struct CloseJob {
    process: FrontProcess,
    /// What to tell the helper.
    pub order: CloseOrder,
    /// Its app.
    pub app: AppId,
    /// The ID of the limit or curfew, as the ally wrote it, or [`DENIED_APPS_RULE`].
    pub limit_id: String,
    /// Whether only the window belongs to the app. The process stays then.
    pub only_window: bool,
    /// Whether to ask the window before the order.
    pub asks_first: bool,
    /// Whether the process ran before its app was denied, and had a notice.
    pub had_notice: bool,
}

impl CloseJob {
    /// The account whose session the app was in, if that is known.
    #[must_use]
    pub fn account(&self) -> Option<u32> {
        self.process.window.as_ref().map(FrontWindow::account)
    }

    /// Ask the window to close within [`TIME_TO_CLOSE`]. Returns whether there was a way to ask it. This blocks.
    #[must_use]
    pub fn ask_window(&self, sessions: &SessionReports) -> bool {
        let until = Instant::now() + TIME_TO_CLOSE;
        sessions.ask_to_close(&self.process, self.order.pid, until)
    }

    /// Whether the process has ended.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.process.has_ended()
    }
}

/// What denies the app in front.
#[derive(Debug, Clone, Copy)]
pub struct Denied<'a> {
    /// The app.
    pub app: &'a AppId,
    /// Its category.
    pub category: AppCategory,
    /// Whether the process has the name of the app, and not only its window.
    pub by_name: bool,
    /// What the policy says.
    pub decision: &'a Decision,
    /// The ID of the limit or curfew.
    pub limit_id: &'a str,
    /// The apps and limits of the policy.
    pub apps: &'a AppsConfig,
    /// Whether the helper that ends programs works. Without it no window is asked either.
    pub can_close: bool,
    /// Whether a way to show notices was set up. Without it an app that ran before stays.
    pub gives_notice: bool,
}

/// What follows from a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The process ran before its app was denied, or nobody knows. It stays.
    RanBefore,
    /// As [`Self::RanBefore`], but it is in front as this app for the first time, so its app is in use anew. It stays,
    /// and that is a problem to report.
    FirstInFront,
    /// As [`Self::RanBefore`], but it has a notice and is to be closed when that is over.
    HasNotice,
    /// It is to be closed.
    Close,
    /// As [`Self::Close`], and it is back so often that closing does not keep it from being used. Said once until that
    /// ends.
    CloseAgain,
    /// It has ended, or the helper answered about it a short time ago.
    Wait,
    /// It would have to be closed, and must not be.
    Refused,
}

/// What became of an order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The process has ended. `is_enforced` is false if the app came back too often.
    Closed {
        /// Whether that kept the app from being used.
        is_enforced: bool,
    },
    /// The process has another name by now. It is worth another look.
    Changed,
    /// It was not closed.
    Failed(LimitProblemReason),
}

/// What the looks so far say.
#[derive(Debug, Default)]
pub struct AppClosing {
    /// The look before this one.
    looked_at: Option<u64>,
    /// The one before that.
    looked_before: Option<u64>,
    /// Up to when nobody knows what was in front.
    blind_until: u64,
    /// Every app that a rule or a grant named since the start. The others go by their category.
    named: BTreeSet<String>,
    /// Since when each app or category that is denied now has been denied without a break.
    denied_since: BTreeMap<String, u64>,
    /// When each app was last in front, with its category.
    seen_in_front: BTreeMap<String, (AppCategory, u64)>,
    /// The processes that were in front, by number, start and app, and when each last was.
    known: BTreeMap<(u32, u64, String), u64>,
    /// A process that opened as this app although the opens were used up or in the cool-down. Those are not looked at
    /// again while it runs.
    opened_denied: Option<(CloseOrder, AppId)>,
    next: Option<CloseJob>,
    /// The notices of the processes that ran before.
    notices: Notices,
    /// The last job for a window only, once its time to close is over.
    asked: Option<CloseJob>,
    /// The last process that the helper did not end, and until when it is left alone.
    left_alone: Option<(CloseOrder, u64)>,
    /// The last process that had another name than in the order, and how often in a row.
    changed: Option<(CloseOrder, u32)>,
    /// When each app was closed, by limit and app.
    closes: BTreeMap<(String, String), Vec<u64>>,
    /// Those of them that came back too often.
    back_too_often: BTreeSet<(String, String)>,
}

impl AppClosing {
    /// Go on with the notices from before a restart.
    #[must_use]
    pub fn with_notices(notices: Notices) -> Self {
        Self {
            notices,
            ..Self::default()
        }
    }

    /// The notices that were given.
    #[must_use]
    pub const fn notices(&self) -> &Notices {
        &self.notices
    }

    /// The apps whose notice is not over at this look, or was until a moment ago.
    #[must_use]
    pub fn apps_with_notice(&self) -> BTreeSet<String> {
        let Some(now) = self.looked_at else {
            return BTreeSet::new();
        };
        self.notices.apps_with_time(now)
    }

    /// When the last look was.
    #[must_use]
    pub const fn looked_at(&self) -> Option<u64> {
        self.looked_at
    }

    /// Begin a look at `uptime`. `was_read` is whether it could tell what is in front.
    pub fn begin_look(&mut self, uptime: u64, was_read: bool) {
        self.next = None;
        let gap = self.looked_at.map(|last| uptime.saturating_sub(last));
        let long_gap = gap.is_none_or(|gap| gap > LONGEST_GAP);
        if long_gap {
            self.denied_since.clear();
        }
        if long_gap || !was_read {
            self.blind_until = uptime;
        }
        self.looked_before = self.looked_at.replace(uptime);
    }

    /// Nobody can say at this look what is denied. Whatever starts until the next one stays, because its app may have been
    /// allowed.
    pub fn forget_denials(&mut self) {
        self.denied_since.clear();
    }

    /// Note at this look for each app that `apps` or a grant for one of `granted` names, and for each category there,
    /// whether it `may_run`. That gets the app, which is empty for a category, and the category.
    pub fn note_denials<'a>(
        &mut self,
        apps: &AppsConfig,
        granted: impl Iterator<Item = &'a str>,
        mut may_run: impl FnMut(&str, Option<&str>) -> bool,
    ) {
        let Some(now) = self.looked_at else {
            return;
        };
        let limits = apps.limits.iter().flat_map(|limit| &limit.apps);
        let curfews = apps.schedules.iter().flat_map(|curfew| &curfew.apps);
        let by_name = apps.deny.iter().filter(|app| closes_denied_app(apps, app));
        let targets = limits.chain(curfews).chain(by_name);
        let mut note_name = |name: &str| {
            let name = name.trim();
            self.named.insert(name.to_owned());
            // A process with a long name goes by this one.
            self.named.extend(kept_by_linux(name));
        };
        targets.for_each(|name| note_name(name));
        granted.for_each(note_name);
        let before = std::mem::take(&mut self.denied_since);
        let denied = self.named.iter().filter(|name| {
            let category = name.strip_prefix(CATEGORY);
            !may_run(if category.is_some() { "" } else { name }, category)
        });
        self.denied_since = denied
            .map(|name| (name.clone(), before.get(name).copied().unwrap_or(now)))
            .collect();
    }

    /// Note which app this look found in front, and its process. Call it after [`Self::judge`].
    pub fn note_front(&mut self, front: &FrontProcess, app: &AppId, category: AppCategory) {
        let Some(now) = self.looked_at else {
            return;
        };
        self.seen_in_front
            .insert(app.as_str().to_owned(), (category, now));
        if let Some(order) = &front.order {
            self.known.insert(known_as(order, app), now);
        }
        if self.known.len() > MOST_KNOWN {
            let oldest = self.known.iter().min_by_key(|(_, at)| **at);
            if let Some(oldest) = oldest.map(|(process, _)| process.clone()) {
                self.known.remove(&oldest);
            }
        }
    }

    /// Whether `front` opened although the opens were used up or in the cool-down, and was not closed yet.
    #[must_use]
    pub fn opened_denied(&self, front: &FrontProcess) -> bool {
        let order = front.order.as_ref().zip(self.opened_denied.as_ref());
        order.is_some_and(|(order, (opened, _))| is_same_process(order, opened))
    }

    /// The process that [`Self::opened_denied`] is about may run as `app` now, so from here on it is one that ran before.
    pub fn let_go(&mut self, app: &AppId) {
        self.opened_denied.take_if(|(_, opened)| opened == app);
        self.forget_asked(app);
    }

    /// `app` may run now, so its window need not close any more.
    pub fn forget_asked(&mut self, app: &AppId) {
        self.asked.take_if(|job| job.app == *app);
    }

    /// What to do about the process in front, which `denied` is about.
    pub fn judge(&mut self, front: &FrontProcess, denied: &Denied<'_>) -> Verdict {
        let (Some(order), Some(now)) = (front.order.clone(), self.looked_at) else {
            return Verdict::RanBefore;
        };
        let mut had_notice = false;
        if self.opened_denied(front) || self.opened_too_often_or_too_soon(&order, denied) {
            self.opened_denied = Some((order.clone(), denied.app.clone()));
        } else if self
            .denied_since(denied.app, denied.category)
            .is_none_or(|since| order.start_time <= since)
        {
            match self.judge_running(front, &order, denied, now) {
                Some(verdict) => return verdict,
                None => had_notice = true,
            }
        }
        if self.is_left_alone(&order, now) || front.has_ended() {
            return Verdict::Wait;
        }
        let stays_open =
            |job: &CloseJob| is_same_process(&job.order, &order) && job.app == *denied.app;
        if front.is_above_reader
            || vigil_core::is_never_closed(&front.name)
            || (!denied.by_name
                && (!denied.can_close || self.asked.as_ref().is_some_and(stays_open)))
        {
            return Verdict::Refused;
        }
        let key = (denied.limit_id.to_owned(), denied.app.as_str().to_owned());
        let changed = self.changed.as_ref();
        let has_changed = changed.is_some_and(|(before, _)| is_same_process(before, &order));
        let is_back = self.recent_closes(&key, now) >= MOST_CLOSES;
        self.next = Some(CloseJob {
            process: front.clone(),
            order,
            app: denied.app.clone(),
            limit_id: denied.limit_id.to_owned(),
            only_window: !denied.by_name,
            asks_first: denied.can_close && !has_changed,
            had_notice,
        });
        if !is_back {
            self.back_too_often.remove(&key);
        } else if self.back_too_often.insert(key) {
            return Verdict::CloseAgain;
        }
        Verdict::Close
    }

    /// What to do about the process of `order`, in front, that ran before `denied` was so. `None` if its notice is over.
    fn judge_running(
        &mut self,
        front: &FrontProcess,
        order: &CloseOrder,
        denied: &Denied<'_>,
        now: u64,
    ) -> Option<Verdict> {
        let stays = if self.is_first_in_front(order, denied.app) {
            Verdict::FirstInFront
        } else {
            Verdict::RanBefore
        };
        if !denied.gives_notice || is_about_opening(denied.decision) {
            return Some(stays);
        }
        if front.is_above_reader || vigil_core::is_never_closed(&front.name) {
            return Some(Verdict::Refused);
        }
        let (app, limit_id) = (denied.app, denied.limit_id);
        match self.notices.standing(order, app, limit_id, now) {
            Some(Standing::Over) => return None,
            Some(Standing::Running) => {}
            // Nothing would close it when the notice is over.
            None if !denied.can_close => return Some(stays),
            None => {
                let only_window = !denied.by_name;
                self.notices
                    .give(front, order.clone(), app, limit_id, only_window, now);
            }
        }
        Some(Verdict::HasNotice)
    }

    /// Remember the process in front as `app`, if a strict rule covers that. So it can get its notice also when it is
    /// denied behind another window.
    pub fn remember(&mut self, front: &FrontProcess, app: &AppId, by_name: bool, is_covered: bool) {
        let can_be_closed = !front.is_above_reader && !vigil_core::is_never_closed(&front.name);
        self.notices
            .remember(front, app, by_name && is_covered && can_be_closed);
    }

    /// Whether the notices have to be saved. They count as saved from here on.
    pub const fn take_unsaved(&mut self) -> bool {
        self.notices.take_unsaved()
    }

    /// Go on with the notices, once [`Self::judge`] is done with the process and app in `front`. `denied_by` gets each app
    /// of [`Notices::apps`] and says which limit or curfew denies it while it runs. `is_in_use` is whether the user is
    /// there: a first notice waits for them if the app is not in front.
    ///
    /// A process that is not in front any more is closed too when its notice is over. If only the window belongs to the
    /// app, that waits until it is back, because nobody can see whether it is still there.
    pub fn follow_notices(
        &mut self,
        front: Option<(&FrontProcess, &AppId)>,
        can_close: bool,
        is_in_use: bool,
        denied_by: impl Fn(&AppId) -> Option<String>,
    ) {
        let Some(now) = self.looked_at else {
            return;
        };
        self.notices.look(front, now);
        for noticed in self.notices.behind(front) {
            let Some(limit_id) = denied_by(&noticed.app) else {
                continue;
            };
            let (order, app) = (&noticed.order, &noticed.app);
            match self.notices.standing(order, app, &limit_id, now) {
                None if can_close => self.notices.give_behind(&noticed, &limit_id, now),
                Some(Standing::Over)
                    if self.next.is_none()
                        && !self.is_left_alone(order, now)
                        && noticed.process.has_same_name() =>
                {
                    self.notices.note_tried(&noticed, now);
                    self.next = Some(CloseJob {
                        process: noticed.process,
                        order: noticed.order,
                        app: noticed.app,
                        limit_id,
                        only_window: false,
                        asks_first: can_close,
                        had_notice: true,
                    });
                }
                _ => {}
            }
        }
        let is_warned = can_close && is_in_use;
        let without = is_warned.then(|| self.notices.without_notice(front.map(|(front, _)| front)));
        for noticed in without.into_iter().flatten() {
            // One that started later was judged when it was in front.
            let ran_before = self
                .denied_since(&noticed.app, categorize_app(&noticed.app).0)
                .is_none_or(|since| noticed.order.start_time <= since);
            if let Some(limit_id) = denied_by(&noticed.app)
                && ran_before
                && noticed.process.has_same_name()
            {
                self.notices.give_behind(&noticed, &limit_id, now);
            }
        }
        self.notices.note_denied(denied_by);
    }

    fn is_left_alone(&self, order: &CloseOrder, now: u64) -> bool {
        let left_alone = self.left_alone.as_ref();
        left_alone.is_some_and(|(left, until)| left == order && now < *until)
    }

    /// The process that the last look found to close. Whoever takes it has to give the order.
    pub const fn take_job(&mut self) -> Option<CloseJob> {
        self.next.take()
    }

    /// The window of `job`, whose process stays, has had its time to close. The next look shows whether it did.
    pub fn note_window_asked(&mut self, job: CloseJob) {
        self.asked = Some(job);
    }

    /// Take the job for a window if this look shows that it is not in front any more. `front` is what is in front instead.
    /// Coming back counts against it as with an app that was closed.
    pub fn take_closed_window(
        &mut self,
        front: Option<(&FrontProcess, &AppId)>,
    ) -> Option<CloseJob> {
        let now = self.looked_at?;
        let is_there = |job: &mut CloseJob| {
            front.is_some_and(|(front, app)| {
                let order = front.order.as_ref();
                *app == job.app && order.is_none_or(|order| is_same_process(order, &job.order))
            })
        };
        let job = self.asked.take_if(|job| !is_there(job))?;
        let key = (job.limit_id.clone(), job.app.as_str().to_owned());
        self.closes.entry(key).or_default().push(now);
        Some(job)
    }

    /// Note at `now` what the helper answered to the order of `job`, or why it did not.
    pub fn finish(
        &mut self,
        job: &CloseJob,
        answer: Result<CloserAnswer, LimitProblemReason>,
        now: u64,
    ) -> Outcome {
        let failed = Outcome::Failed;
        match answer {
            // The daemon holds the process itself and need not believe the helper.
            Ok(CloserAnswer::Closed | CloserAnswer::AlreadyGone) if job.process.has_ended() => {
                self.changed = None;
                self.opened_denied = None;
                let key = (job.limit_id.clone(), job.app.as_str().to_owned());
                self.closes.entry(key.clone()).or_default().push(now);
                let is_enforced = self.recent_closes(&key, now) <= MOST_CLOSES;
                Outcome::Closed { is_enforced }
            }
            Ok(CloserAnswer::Closed | CloserAnswer::AlreadyGone | CloserAnswer::StillRunning) => {
                failed(LimitProblemReason::StillRunning)
            }
            Ok(CloserAnswer::Changed) => {
                self.leave_alone(job, now);
                let before = self.changed.take();
                let before = before.filter(|(order, _)| is_same_process(order, &job.order));
                let times = before.map_or(0, |(_, times)| times) + 1;
                self.changed = Some((job.order.clone(), times));
                if times < MOST_CHANGES {
                    Outcome::Changed
                } else {
                    failed(LimitProblemReason::StillRunning)
                }
            }
            Ok(CloserAnswer::Refused(_)) => {
                self.leave_alone(job, now);
                failed(LimitProblemReason::Refused)
            }
            // An answer to a question that nobody asked.
            Ok(CloserAnswer::SelfTestPassed) => failed(LimitProblemReason::NoAnswer),
            Err(problem) => failed(problem),
        }
    }

    fn leave_alone(&mut self, job: &CloseJob, now: u64) {
        self.left_alone = Some((job.order.clone(), now + REST_AFTER_REFUSAL));
    }

    fn recent_closes(&mut self, key: &(String, String), now: u64) -> usize {
        let Some(closes) = self.closes.get_mut(key) else {
            return 0;
        };
        closes.retain(|at| now.saturating_sub(*at) < CLOSES_WINDOW);
        closes.len()
    }

    fn denied_since(&self, app: &AppId, category: AppCategory) -> Option<u64> {
        let app = app.as_str();
        if self.named.contains(app) {
            return self.denied_since.get(app).copied();
        }
        let category = format!("{CATEGORY}{}", category.as_str());
        self.denied_since.get(&category).copied()
    }

    /// Whether the process of `order` started after the last session of the apps that the limit covers, and is denied
    /// for the number of opens or the cool-down. Coming back to a window counts as an open too, and closes nothing.
    fn opened_too_often_or_too_soon(&self, order: &CloseOrder, denied: &Denied<'_>) -> bool {
        let Decision::Deny(DecisionReason::LimitReached {
            limit_id,
            kind: LimitKind::MaxOpens | LimitKind::CoolDown,
        }) = denied.decision
        else {
            return false;
        };
        let limit = denied.apps.limits.iter().find(|l| l.id == *limit_id);
        limit.is_some_and(|limit| order.start_time > self.last_seen(limit))
    }

    /// Whether the process of `order` ran at the look before this one and was never in front as `app` until now. One that
    /// may have been there while nobody could look does not count.
    fn is_first_in_front(&self, order: &CloseOrder, app: &AppId) -> bool {
        let ran_before = self
            .looked_before
            .is_some_and(|look| order.start_time <= look);
        ran_before
            && order.start_time > self.blind_until
            && !self.known.contains_key(&known_as(order, app))
    }

    /// When an app that `limit` covers was last in front, or may have been.
    fn last_seen(&self, limit: &AppLimit) -> u64 {
        let seen = self.seen_in_front.iter();
        seen.filter(|(app, (category, _))| {
            limit.applies_to(app, &[category.as_str()], AppNames::LinuxProcesses)
        })
        .map(|(_, (_, at))| *at)
        .fold(self.blind_until, u64::max)
    }
}

/// How a rule names a category.
const CATEGORY: &str = "category:";

/// The key of the process of `order` in [`AppClosing::known`].
fn known_as(order: &CloseOrder, app: &AppId) -> (u32, u64, String) {
    (order.pid, order.start_time, app.as_str().to_owned())
}

/// Whether `decision` denies only that an app opens, and not that it runs.
#[must_use]
pub const fn is_about_opening(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::Deny(DecisionReason::LimitReached {
            kind: LimitKind::MaxOpens | LimitKind::CoolDown,
            ..
        })
    )
}

/// The IDs of the limits and curfews that `is_meant` is true of for one of their apps or categories.
fn rules_with(apps: &AppsConfig, is_meant: impl Fn(&str) -> bool) -> impl Iterator<Item = &str> {
    let limits = apps.limits.iter().filter(|l| l.mode == LimitMode::Strict);
    let limits = limits.map(|limit| (&limit.id, &limit.apps));
    let curfews = apps
        .schedules
        .iter()
        .map(|curfew| (&curfew.id, &curfew.apps));
    limits
        .chain(curfews)
        .filter(move |(_, apps)| apps.iter().any(|app| is_meant(app.trim())))
        .map(|(id, _)| id.as_str())
}

/// The IDs of the strict limits and curfews that name a program which Vigil never closes. [`DENIED_APPS_RULE`] is one of
/// them if the policy says to close a denied app that must not be closed.
pub fn rules_for_never_closed(apps: &AppsConfig) -> impl Iterator<Item = &str> {
    let by_name = check_close_denied(apps).err().map(|_| DENIED_APPS_RULE);
    rules_with(apps, vigil_core::is_never_closed).chain(by_name)
}

/// Whether this device can do everything that the strict rules in `apps` ask for.
///
/// A budget, blocked hours, a curfew and the list of denied apps also apply to an app that runs already, which is closed
/// only if the device `gives_notice`. Nothing closes a website. And a program belongs to no category that the device knows, except for
/// browsers.
#[must_use]
pub fn can_enforce_all(apps: &AppsConfig, gives_notice: bool) -> bool {
    let mut strict = apps.limits.iter().filter(|l| l.mode == LimitMode::Strict);
    let browsers = AppCategory::Browsers.as_str();
    let cannot = |app: &str| {
        app.strip_prefix(CATEGORY).is_some_and(|c| c != browsers)
            || vigil_core::is_never_closed(app)
    };
    let closes_running = !apps.schedules.is_empty() || closes_any_denied_app(apps);
    (gives_notice || !closes_running)
        && check_close_denied(apps).is_ok()
        && strict.all(|limit| {
            let runs_out =
                limit.daily_budget_minutes.is_some() || !limit.blocked_schedules.is_empty();
            (gives_notice || !runs_out) && !limit.include_websites
        })
        && rules_with(apps, cannot).next().is_none()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::process::Child;

    use vigil_core::{AppSchedule, CloserRefusal, Weekday};

    use super::*;
    use crate::held_process::start_sleep;

    const GAME: &str = "game";
    const BROWSERS: AppCategory = AppCategory::Browsers;
    const PLAIN: AppCategory = AppCategory::Uncategorized;

    /// A process of this test, which ends with it.
    struct Program(Child);

    impl Program {
        fn start() -> Self {
            Self(start_sleep())
        }

        /// As it would be if it had started at `start_time`.
        fn started_at(&self, start_time: u64) -> FrontProcess {
            let mut front = FrontProcess::open(self.0.id()).expect("it runs");
            front.order = Some(CloseOrder {
                pid: self.0.id(),
                start_time,
                uid: 1000,
                comm_b64: "Z2FtZQ==".to_owned(),
            });
            front
        }

        fn end(&mut self) {
            self.0.kill().expect("our own process");
            self.0.wait().expect("it ends");
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn limit(id: &str, apps: &[&str]) -> AppLimit {
        AppLimit {
            id: id.to_owned(),
            apps: apps.iter().map(|app| (*app).to_owned()).collect(),
            daily_budget_minutes: None,
            blocked_schedules: Vec::new(),
            max_opens_per_day: None,
            cool_down_minutes: Some(15),
            include_websites: false,
            mode: LimitMode::Strict,
        }
    }

    fn rules() -> AppsConfig {
        AppsConfig {
            limits: vec![
                limit("games", &[GAME, "chess"]),
                limit("web", &["category:browsers"]),
            ],
            ..AppsConfig::default()
        }
    }

    fn denial(id: &str, kind: LimitKind) -> Decision {
        Decision::Deny(DecisionReason::LimitReached {
            limit_id: id.to_owned(),
            kind,
        })
    }

    fn judge_as(
        closing: &mut AppClosing,
        front: &FrontProcess,
        kind: LimitKind,
        by_name: bool,
    ) -> Verdict {
        let denied = Denied {
            app: &app(GAME),
            category: PLAIN,
            by_name,
            decision: &denial("games", kind),
            limit_id: "games",
            apps: &rules(),
            can_close: true,
            gives_notice: false,
        };
        closing.judge(front, &denied)
    }

    fn judge(closing: &mut AppClosing, front: &FrontProcess, kind: LimitKind) -> Verdict {
        judge_as(closing, front, kind, true)
    }

    /// A look at which only the apps and categories in `denied` may not run.
    fn look(closing: &mut AppClosing, at: u64, denied: &[&str]) {
        closing.begin_look(at, true);
        closing.note_denials(&rules(), std::iter::empty(), |app, category| {
            let name = category.map_or(app.to_owned(), |c| format!("{CATEGORY}{c}"));
            !denied.contains(&name.as_str())
        });
    }

    /// A look every 15 seconds after `from` and up to `to`.
    fn looks(closing: &mut AppClosing, from: u64, to: u64, denied: &[&str]) {
        for at in (from..=to).step_by(1_500) {
            look(closing, at, denied);
        }
    }

    #[test]
    fn only_a_process_that_started_after_the_denial_is_closed() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        look(&mut closing, 10_000, &[]);
        look(&mut closing, 11_500, &[GAME]);
        look(&mut closing, 13_000, &[GAME]);
        for (start, expected) in [
            (5_000, Verdict::RanBefore),
            // Between two looks, so nobody knows whether it was denied then.
            (10_700, Verdict::FirstInFront),
            (11_500, Verdict::FirstInFront),
            (11_501, Verdict::Close),
        ] {
            let front = program.started_at(start);
            let verdict = judge(&mut closing, &front, LimitKind::DailyBudget);
            assert_eq!(verdict, expected, "{start}");
            assert_eq!(closing.take_job().is_some(), expected == Verdict::Close);
        }
    }

    #[test]
    fn whatever_started_while_its_app_was_allowed_stays() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        looks(&mut closing, 1_500, 6_000, &[GAME]);
        // A grant, or the end of the blocked hours, and then denied again.
        look(&mut closing, 7_500, &[]);
        look(&mut closing, 9_000, &[GAME]);
        let kind = LimitKind::BlockedSchedule;
        let during = program.started_at(8_000);
        assert_eq!(judge(&mut closing, &during, kind), Verdict::RanBefore);
        let after = program.started_at(9_100);
        assert_eq!(judge(&mut closing, &after, kind), Verdict::Close);
    }

    #[test]
    fn an_app_with_a_grant_of_its_own_does_not_go_by_its_category() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        let browser = app("firefox");
        let mut rules = rules();
        rules.limits.remove(0);
        let look = |closing: &mut AppClosing, at, granted: &[&str], allowed: &[&str]| {
            closing.begin_look(at, true);
            let granted = granted.iter().copied();
            closing.note_denials(&rules, granted, |app, _| allowed.contains(&app));
        };
        let decision = denial("web", LimitKind::BlockedSchedule);
        let judge = |closing: &mut AppClosing, start| {
            let apps = AppsConfig::default();
            let denied = Denied {
                app: &browser,
                category: BROWSERS,
                by_name: true,
                decision: &decision,
                limit_id: "web",
                apps: &apps,
                can_close: true,
                gives_notice: false,
            };
            closing.judge(&program.started_at(start), &denied)
        };
        look(&mut closing, 1_000, &[], &[]);
        assert_eq!(judge(&mut closing, 1_100), Verdict::Close);
        look(&mut closing, 2_500, &["firefox"], &["firefox"]);
        look(&mut closing, 4_000, &["firefox"], &["firefox"]);
        // The grant has ended and is gone.
        look(&mut closing, 5_500, &[], &[]);
        assert_eq!(judge(&mut closing, 3_000), Verdict::FirstInFront);
        assert_eq!(judge(&mut closing, 5_600), Verdict::Close);
    }

    #[test]
    fn a_window_whose_process_stays_is_asked_and_then_looked_for() {
        let mut closing = AppClosing::default();
        let (mut runtime, other) = (Program::start(), Program::start());
        look(&mut closing, 10_000, &[GAME]);
        look(&mut closing, 11_500, &[GAME]);
        let front = runtime.started_at(10_500);
        let other = other.started_at(500);
        let (game, editor) = (app(GAME), app("editor"));
        let kind = LimitKind::DailyBudget;
        let judge = |closing: &mut AppClosing| judge_as(closing, &front, kind, false);
        for time in 1..=MOST_CLOSES + 1 {
            let expected = if time > MOST_CLOSES {
                Verdict::CloseAgain
            } else {
                Verdict::Close
            };
            assert_eq!(judge(&mut closing), expected, "{time}");
            let job = closing.take_job().expect("a job");
            assert!(job.only_window && job.asks_first);
            closing.note_window_asked(job);
            let still_there = Some((&front, &game));
            assert!(closing.take_closed_window(still_there).is_none());
            assert_eq!(judge(&mut closing), Verdict::Refused, "it stays open");
            assert!(closing.take_job().is_none(), "never twice for one window");
            // The same process, but not this window, or another process.
            let instead = [(&front, &editor), (&other, &game)][time % 2];
            assert!(closing.take_closed_window(Some(instead)).is_some());
            assert!(closing.take_closed_window(None).is_none(), "said once");
        }
        judge(&mut closing);
        closing.note_window_asked(closing.next.clone().expect("a job"));
        runtime.end();
        assert!(closing.take_closed_window(None).is_some());
    }

    #[test]
    fn whatever_must_not_be_closed_is_not_asked_either() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        look(&mut closing, 10_000, &[GAME]);
        look(&mut closing, 11_500, &[GAME]);
        let denied = Denied {
            app: &app(GAME),
            category: PLAIN,
            by_name: true,
            decision: &denial("games", LimitKind::DailyBudget),
            limit_id: "games",
            apps: &rules(),
            can_close: true,
            gives_notice: false,
        };
        let front = program.started_at(10_500);
        let mut desktop = front.clone();
        desktop.is_above_reader = true;
        let mut terminal = front.clone();
        "foot".clone_into(&mut terminal.name);
        for by_name in [true, false] {
            for front in [&desktop, &terminal] {
                let denied = Denied { by_name, ..denied };
                assert_eq!(closing.judge(front, &denied), Verdict::Refused);
                assert!(closing.take_job().is_none());
            }
        }
        // Without the helper nothing is asked. The order still goes out, and its failure is reported.
        let can_close = false;
        let of_window = Denied {
            by_name: false,
            can_close,
            ..denied
        };
        assert_eq!(closing.judge(&front, &of_window), Verdict::Refused);
        assert!(closing.take_job().is_none());
        let denied = Denied {
            can_close,
            ..denied
        };
        assert_eq!(closing.judge(&front, &denied), Verdict::Close);
        assert!(!closing.take_job().expect("a job").asks_first);
    }

    #[test]
    fn coming_back_to_a_window_closes_nothing() {
        for kind in [LimitKind::CoolDown, LimitKind::MaxOpens] {
            let mut closing = AppClosing::default();
            let program = Program::start();
            look(&mut closing, 10_000, &[]);
            look(&mut closing, 11_500, &[]);
            let ran_before = program.started_at(10_500);
            closing.note_front(&ran_before, &app(GAME), PLAIN);
            // Something else is in front, and then the same process is back.
            look(&mut closing, 13_000, &[]);
            look(&mut closing, 14_500, &[]);
            assert_eq!(judge(&mut closing, &ran_before, kind), Verdict::RanBefore);
            assert!(!closing.opened_denied(&ran_before));

            let opened_again = program.started_at(13_100);
            assert_eq!(judge(&mut closing, &opened_again, kind), Verdict::Close);
            closing.note_front(&opened_again, &app(GAME), PLAIN);
            // The helper gave no answer. The process is still one that should not have opened.
            look(&mut closing, 16_000, &[]);
            assert!(closing.opened_denied(&opened_again));
            assert_eq!(judge(&mut closing, &opened_again, kind), Verdict::Close);
            closing.let_go(&app("editor"));
            assert!(closing.opened_denied(&opened_again), "not as this app");
            closing.let_go(&app(GAME));
            assert_eq!(judge(&mut closing, &opened_again, kind), Verdict::RanBefore);
        }
    }

    #[test]
    fn a_process_that_is_in_front_as_the_app_for_the_first_time_is_told_apart() {
        let program = Program::start();
        let mut closing = AppClosing::default();
        looks(&mut closing, 1_000, 10_000, &[]);
        let front = program.started_at(5_000);
        // Another process of the app was in front when the last open was used up.
        let other = Program::start();
        closing.note_front(&other.started_at(4_000), &app(GAME), PLAIN);
        looks(&mut closing, 11_500, 14_500, &[]);
        for kind in [LimitKind::CoolDown, LimitKind::DailyBudget] {
            assert_eq!(judge(&mut closing, &front, kind), Verdict::FirstInFront);
            assert!(closing.take_job().is_none(), "it stays");
        }
        // In front as another app is not the same.
        closing.note_front(&front, &app("editor"), PLAIN);
        let first = judge(&mut closing, &front, LimitKind::CoolDown);
        assert_eq!(first, Verdict::FirstInFront);

        closing.note_front(&front, &app(GAME), PLAIN);
        looks(&mut closing, 16_000, 17_500, &[]);
        let back = judge(&mut closing, &front, LimitKind::CoolDown);
        assert_eq!(back, Verdict::RanBefore, "it was there already");
        let started_since = program.started_at(17_000);
        let since = judge(&mut closing, &started_since, LimitKind::DailyBudget);
        assert_eq!(since, Verdict::RanBefore, "it may have opened just before");
    }

    #[test]
    fn a_process_that_may_have_been_in_front_unseen_is_not_called_new() {
        let program = Program::start();
        let front = program.started_at(5_000);
        // A daemon that starts, a look that could not tell, and a sleep.
        let mut restarted = AppClosing::default();
        looks(&mut restarted, 9_000, 13_500, &[]);
        let mut unread = AppClosing::default();
        looks(&mut unread, 1_000, 8_500, &[]);
        unread.begin_look(10_000, false);
        looks(&mut unread, 11_500, 14_500, &[]);
        let mut slept = AppClosing::default();
        looks(&mut slept, 1_000, 8_500, &[]);
        looks(&mut slept, 90_000, 93_000, &[]);
        for closing in [&mut restarted, &mut unread, &mut slept] {
            let verdict = judge(closing, &front, LimitKind::CoolDown);
            assert_eq!(verdict, Verdict::RanBefore);
        }
    }

    #[test]
    fn what_started_while_nobody_knew_what_is_denied_stays() {
        let program = Program::start();
        for (is_known, expected) in [(true, Verdict::Close), (false, Verdict::RanBefore)] {
            let mut closing = AppClosing::default();
            looks(&mut closing, 1_000, 4_000, &[GAME]);
            if !is_known {
                closing.forget_denials();
            }
            look(&mut closing, 5_500, &[GAME]);
            let front = program.started_at(4_700);
            let verdict = judge(&mut closing, &front, LimitKind::DailyBudget);
            assert_eq!(verdict, expected);
        }
    }

    #[test]
    fn the_processes_that_were_in_front_are_not_kept_for_ever() {
        let program = Program::start();
        let mut closing = AppClosing::default();
        for start_time in 0..=MOST_KNOWN as u64 {
            look(&mut closing, 10_000 + start_time, &[]);
            closing.note_front(&program.started_at(start_time), &app(GAME), PLAIN);
        }
        assert_eq!(closing.known.len(), MOST_KNOWN);
        let oldest = program.started_at(0).order.expect("order");
        assert!(!closing.known.contains_key(&known_as(&oldest, &app(GAME))));
    }

    #[test]
    fn a_cool_down_counts_from_every_app_that_the_limit_covers() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        look(&mut closing, 10_000, &[]);
        look(&mut closing, 11_500, &[]);
        let other = Program::start();
        closing.note_front(&other.started_at(10_800), &app("chess"), PLAIN);
        look(&mut closing, 13_000, &[]);
        closing.note_front(&other.started_at(10_700), &app("editor"), PLAIN);
        let kind = LimitKind::CoolDown;
        let before = program.started_at(11_000);
        assert_eq!(judge(&mut closing, &before, kind), Verdict::FirstInFront);
        let after = program.started_at(11_600);
        assert_eq!(judge(&mut closing, &after, kind), Verdict::Close);
    }

    #[test]
    fn what_started_while_nobody_could_look_stays() {
        let program = Program::start();
        let front = program.started_at(12_000);
        let kinds = [LimitKind::CoolDown, LimitKind::DailyBudget];

        let mut unread = AppClosing::default();
        look(&mut unread, 10_000, &[]);
        unread.begin_look(13_000, false);
        look(&mut unread, 14_500, &[]);
        let verdict = judge(&mut unread, &front, LimitKind::CoolDown);
        assert_eq!(verdict, Verdict::RanBefore);

        for kind in kinds {
            // The computer slept, or the daemon was held up.
            let mut gap = AppClosing::default();
            look(&mut gap, 10_000, &[GAME]);
            look(&mut gap, 16_001, &[GAME]);
            assert_eq!(judge(&mut gap, &front, kind), Verdict::RanBefore);
            // The daemon has just started.
            let mut start = AppClosing::default();
            look(&mut start, 13_000, &[GAME]);
            assert_eq!(judge(&mut start, &front, kind), Verdict::RanBefore);
            assert_eq!(
                judge(&mut AppClosing::default(), &front, kind),
                Verdict::RanBefore
            );
        }
    }

    #[test]
    fn the_daemon_refuses_what_would_close_more_than_the_app() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        look(&mut closing, 10_000, &[GAME]);
        let front = program.started_at(10_100);
        let kind = LimitKind::DailyBudget;
        let by_window_only = judge_as(&mut closing, &front, kind, false);
        assert_eq!(by_window_only, Verdict::Close);
        let job = closing.take_job().expect("a job");
        assert!(job.only_window, "the process gets no order");
        let mut desktop = front.clone();
        desktop.is_above_reader = true;
        assert_eq!(judge(&mut closing, &desktop, kind), Verdict::Refused);
        assert!(closing.take_job().is_none());
        let mut unknown = front;
        unknown.order = None;
        assert_eq!(judge(&mut closing, &unknown, kind), Verdict::RanBefore);
        assert!(closing.take_job().is_none());
    }

    #[test]
    fn a_process_that_has_ended_gets_no_order() {
        let mut closing = AppClosing::default();
        let mut program = Program::start();
        look(&mut closing, 10_000, &[GAME]);
        let front = program.started_at(10_100);
        program.end();
        let kind = LimitKind::DailyBudget;
        assert_eq!(judge(&mut closing, &front, kind), Verdict::Wait);
        assert!(closing.take_job().is_none());
    }

    #[test]
    fn a_job_is_only_for_the_look_that_found_it() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        look(&mut closing, 10_000, &[GAME]);
        let front = program.started_at(10_100);
        judge(&mut closing, &front, LimitKind::DailyBudget);
        look(&mut closing, 11_500, &[GAME]);
        assert!(closing.take_job().is_none(), "something else is in front");
    }

    /// The job for a process that is denied.
    fn job(closing: &mut AppClosing, program: &Program, at: u64) -> CloseJob {
        look(closing, at, &[GAME]);
        let front = program.started_at(at + 1);
        judge(closing, &front, LimitKind::DailyBudget);
        closing.take_job().expect("something to close")
    }

    #[test]
    fn the_daemon_sees_itself_whether_the_process_ended() {
        let mut closing = AppClosing::default();
        let mut program = Program::start();
        let job = job(&mut closing, &program, 10_000);
        let ran_on = Outcome::Failed(LimitProblemReason::StillRunning);
        for answer in [
            CloserAnswer::Closed,
            CloserAnswer::AlreadyGone,
            CloserAnswer::StillRunning,
        ] {
            assert_eq!(closing.finish(&job, Ok(answer), 10_100), ran_on);
        }
        let no_answer = LimitProblemReason::NoAnswer;
        for answer in [Ok(CloserAnswer::SelfTestPassed), Err(no_answer)] {
            let outcome = closing.finish(&job, answer, 10_100);
            assert_eq!(outcome, Outcome::Failed(no_answer));
        }
        program.end();
        let closed = Outcome::Closed { is_enforced: true };
        for answer in [CloserAnswer::Closed, CloserAnswer::AlreadyGone] {
            assert_eq!(closing.finish(&job, Ok(answer), 10_100), closed);
        }
    }

    #[test]
    fn a_process_that_was_refused_is_left_alone_for_a_while() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        let job = job(&mut closing, &program, 10_000);
        let refused = CloserAnswer::Refused(CloserRefusal::NeverClosed);
        let outcome = closing.finish(&job, Ok(refused), 10_100);
        assert_eq!(outcome, Outcome::Failed(LimitProblemReason::Refused));
        let front = program.started_at(10_001);
        let kind = LimitKind::DailyBudget;
        looks(&mut closing, 11_500, 40_000, &[GAME]);
        assert_eq!(judge(&mut closing, &front, kind), Verdict::Wait);
        let another = program.started_at(10_002);
        assert_eq!(judge(&mut closing, &another, kind), Verdict::Close);
        look(&mut closing, 40_101, &[GAME]);
        assert_eq!(judge(&mut closing, &front, kind), Verdict::Close, "again");
    }

    #[test]
    fn a_process_that_keeps_changing_its_name_is_a_problem() {
        let mut closing = AppClosing::default();
        let program = Program::start();
        let mut job = job(&mut closing, &program, 10_000);
        let mut finish = |job: &CloseJob| closing.finish(job, Ok(CloserAnswer::Changed), 10_100);
        assert_eq!(finish(&job), Outcome::Changed);
        assert_eq!(finish(&job), Outcome::Changed);
        assert_eq!(
            finish(&job),
            Outcome::Failed(LimitProblemReason::StillRunning)
        );
        job.order.start_time += 1;
        assert_eq!(finish(&job), Outcome::Changed, "another process");
    }

    #[test]
    fn closing_an_app_again_and_again_is_not_enforcement() {
        let mut closing = AppClosing::default();
        let mut close = |at: u64| {
            let mut program = Program::start();
            look(&mut closing, at, &[GAME]);
            let front = program.started_at(at + 1);
            let verdict = judge(&mut closing, &front, LimitKind::DailyBudget);
            let job = closing.take_job().expect("closed all the same");
            program.end();
            let outcome = closing.finish(&job, Ok(CloserAnswer::Closed), at + 100);
            (verdict, outcome == Outcome::Closed { is_enforced: true })
        };
        for at in [10_000, 11_500, 13_000] {
            assert_eq!(close(at), (Verdict::Close, true));
        }
        assert_eq!(close(14_500), (Verdict::CloseAgain, false));
        assert_eq!(close(16_000), (Verdict::Close, false), "said once");
        // Five minutes later it is an ordinary attempt again.
        assert_eq!(close(50_000), (Verdict::Close, true));
    }

    #[test]
    fn a_curfew_on_a_terminal_names_what_is_never_closed() {
        let mut apps = rules();
        assert_eq!(rules_for_never_closed(&apps).count(), 0);
        apps.schedules.push(AppSchedule {
            id: "night".to_owned(),
            apps: vec!["Konsole".to_owned()],
            days: vec![Weekday::Mon],
            block_start_local: "21:00".to_owned(),
            block_end_local: "23:00".to_owned(),
            timezone: "UTC".to_owned(),
        });
        assert_eq!(rules_for_never_closed(&apps).collect::<Vec<_>>(), ["night"]);
    }
}
