//! What became of the apps that `apps.deny` names, when the policy says to close them.
//!
//! The ally hears of the first time on a day that such an app was closed, and louder if one could not be closed. What
//! comes after that is counted, and the counts go out from time to time, so that an app which is opened again and again
//! makes no alert each time.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vigil_core::{AppId, CloseOrder, DeniedAppReport, LimitProblemReason, TelemetrySeverity};

/// How long new counts wait for others, so that they go out together.
const COUNTS_INTERVAL_SECS: u64 = 60 * 60;

/// The counts of one local day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedApps {
    /// The local day, in days since 1970-01-01. `None` before the first one is known.
    #[serde(default)]
    day: Option<i64>,
    /// The policy in force.
    #[serde(default)]
    policy_version: u64,
    #[serde(default)]
    apps: BTreeMap<String, OfApp>,
    /// Reports about days that are over.
    #[serde(default)]
    finished: Vec<(TelemetrySeverity, DeniedAppReport)>,
    /// The denied app that went on running at the last look.
    #[serde(skip)]
    ran_on: Option<(AppId, Process)>,
    /// When the last look was, as a Unix timestamp.
    #[serde(skip)]
    now: u64,
}

/// The number of a process and when it started. Both are zero if the device does not know the process.
type Process = (u32, u64);

/// What happened to one app on this day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OfApp {
    app: AppId,
    closed: u32,
    not_closed: u32,
    first_ts: u64,
    last_ts: u64,
    /// The process that was not closed, until the app is closed.
    open: Option<Process>,
    /// Why it could not be closed when that last happened.
    problem: Option<LimitProblemReason>,
    /// The counts that were reported last, and when.
    told: Option<(u32, u32, u64)>,
    told_closed: bool,
    told_not_closed: bool,
}

impl OfApp {
    fn report(&self, policy_version: u64, problem: Option<LimitProblemReason>) -> DeniedAppReport {
        DeniedAppReport {
            policy_version,
            app: self.app.clone(),
            times_closed: self.closed,
            times_not_closed: self.not_closed,
            first_ts: self.first_ts,
            last_ts: self.last_ts,
            problem,
        }
    }

    /// The report that is due at `now`, which counts as made from here on. `is_last` is whether no other will follow.
    fn take_report(
        &mut self,
        policy_version: u64,
        now: u64,
        is_last: bool,
    ) -> Option<(TelemetrySeverity, DeniedAppReport)> {
        let told = self
            .told
            .map(|(closed, not_closed, _)| (closed, not_closed));
        let is_new = told != Some((self.closed, self.not_closed));
        let is_due = is_last
            || self
                .told
                .is_none_or(|(_, _, at)| now.abs_diff(at) >= COUNTS_INTERVAL_SECS);
        let (severity, problem) = if self.not_closed > 0 && !self.told_not_closed {
            (TelemetrySeverity::HighTamper, self.problem)
        } else if self.closed > 0 && !self.told_closed {
            (TelemetrySeverity::Warn, None)
        } else if is_new && is_due {
            (TelemetrySeverity::Info, None)
        } else {
            return None;
        };
        self.told = Some((self.closed, self.not_closed, now));
        self.told_not_closed |= problem.is_some();
        self.told_closed |= severity == TelemetrySeverity::Warn;
        Some((severity, self.report(policy_version, problem)))
    }
}

fn process(order: Option<&CloseOrder>) -> Process {
    order.map_or((0, 0), |order| (order.pid, order.start_time))
}

impl DeniedApps {
    /// Take over at `now` the local `day` and the version of the policy in force. If the day is a new one, the counts of
    /// the old one are finished, and others begin.
    ///
    /// While the server does not read the reports, `can_report` is false, and the counts go on over midnight.
    pub fn follow(&mut self, day: i64, policy_version: u64, can_report: bool, now: u64) {
        self.now = now;
        if self.policy_version != policy_version {
            self.policy_version = policy_version;
            // Whether the app may run now is another question.
            for app in self.apps.values_mut() {
                app.open = None;
            }
        }
        if self.day == Some(day) || (!can_report && !self.apps.is_empty()) {
            return;
        }
        self.day = Some(day);
        for mut app in std::mem::take(&mut self.apps).into_values() {
            while let Some(report) = app.take_report(policy_version, now, true) {
                self.finished.push(report);
            }
        }
    }

    fn of(&mut self, app: &AppId) -> &mut OfApp {
        let now = self.now;
        let counts = self
            .apps
            .entry(app.as_str().to_owned())
            .or_insert_with(|| OfApp {
                app: app.clone(),
                closed: 0,
                not_closed: 0,
                first_ts: now,
                last_ts: now,
                open: None,
                problem: None,
                told: None,
                told_closed: false,
                told_not_closed: false,
            });
        counts.last_ts = now;
        counts
    }

    /// Note that `app` was closed.
    pub fn note_closed(&mut self, app: &AppId) {
        let counts = self.of(app);
        counts.closed = counts.closed.saturating_add(1);
        counts.open = None;
    }

    /// Note that the process of `order`, which is `app`, was not closed, and why. A process that stays open
    /// counts once.
    pub fn note_not_closed(
        &mut self,
        app: &AppId,
        order: Option<&CloseOrder>,
        problem: LimitProblemReason,
    ) {
        let process = process(order);
        let known = self.apps.get(app.as_str());
        if known.is_some_and(|counts| counts.open == Some(process)) {
            return;
        }
        let counts = self.of(app);
        counts.not_closed = counts.not_closed.saturating_add(1);
        counts.open = Some(process);
        counts.problem = Some(problem);
    }

    /// Note which denied app this look found that nothing closes, with its process. If the last look found the same, it was
    /// not closed. Returns whether that is so.
    pub fn note_ran_on(&mut self, found: Option<(&AppId, Option<&CloseOrder>)>) -> bool {
        let before = self.ran_on.take();
        self.ran_on = found.map(|(app, order)| (app.clone(), process(order)));
        if let Some((app, order)) = found
            && before == self.ran_on
        {
            self.note_not_closed(app, order, LimitProblemReason::StillRunning);
            return true;
        }
        false
    }

    /// Whether no app is known to be open although it should have been closed.
    #[must_use]
    pub fn none_is_open(&self) -> bool {
        self.apps.values().all(|app| app.open.is_none())
    }

    /// The reports that the server has to get, which count as told from here on.
    pub fn take_reports(&mut self) -> Vec<(TelemetrySeverity, DeniedAppReport)> {
        let mut reports = std::mem::take(&mut self.finished);
        for app in self.apps.values_mut() {
            while let Some(report) = app.take_report(self.policy_version, self.now, false) {
                reports.push(report);
            }
        }
        reports
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_200_000;
    const HOUR: u64 = COUNTS_INTERVAL_SECS;
    const REFUSED: LimitProblemReason = LimitProblemReason::Refused;
    const STILL_RUNNING: LimitProblemReason = LimitProblemReason::StillRunning;

    fn app(name: &str) -> AppId {
        AppId::try_from(name.to_owned()).expect("app id")
    }

    fn order(pid: u32) -> CloseOrder {
        CloseOrder {
            pid,
            start_time: 5,
            uid: 1_000,
            comm_b64: String::new(),
        }
    }

    fn apps() -> DeniedApps {
        let mut apps = DeniedApps::default();
        apps.follow(1, 3, true, NOW);
        apps
    }

    /// The same day and policy, at another time.
    fn at(apps: &mut DeniedApps, now: u64) -> &mut DeniedApps {
        apps.now = now;
        apps
    }

    /// Severity, app, times closed, times not closed and the problem of each report.
    type Told = (
        TelemetrySeverity,
        String,
        u32,
        u32,
        Option<LimitProblemReason>,
    );

    fn told(apps: &mut DeniedApps, now: u64) -> Vec<Told> {
        let reports = at(apps, now).take_reports().into_iter();
        let reports = reports.map(|(severity, report)| {
            assert!(severity >= report.kind().report_rule().min_severity);
            let app = report.app.as_str().to_owned();
            let (closed, not_closed) = (report.times_closed, report.times_not_closed);
            (severity, app, closed, not_closed, report.problem)
        });
        reports.collect()
    }

    fn opened(severity: TelemetrySeverity, app: &str, closed: u32, not_closed: u32) -> Told {
        (severity, app.to_owned(), closed, not_closed, None)
    }

    fn not_closed(app: &str, closed: u32, times: u32, problem: LimitProblemReason) -> Told {
        let severity = TelemetrySeverity::HighTamper;
        (severity, app.to_owned(), closed, times, Some(problem))
    }

    #[test]
    fn only_the_first_time_of_a_day_is_a_warning_and_later_ones_are_counted_together() {
        use TelemetrySeverity::{Info, Warn};
        let mut apps = apps();
        assert_eq!(told(&mut apps, NOW), []);
        at(&mut apps, NOW).note_closed(&app("game"));
        assert_eq!(told(&mut apps, NOW), [opened(Warn, "game", 1, 0)]);

        for minute in 1..=9 {
            at(&mut apps, NOW + minute * 60).note_closed(&app("game"));
            assert_eq!(told(&mut apps, NOW + minute * 60), []);
        }
        // Another app has its own first time.
        at(&mut apps, NOW + 600).note_closed(&app("chat"));
        assert_eq!(told(&mut apps, NOW + 600), [opened(Warn, "chat", 1, 0)]);
        assert_eq!(told(&mut apps, NOW + HOUR), [opened(Info, "game", 10, 0)]);
        assert_eq!(told(&mut apps, NOW + 9 * HOUR), [], "nothing is new");

        // What was not told yet is told when the day is over, and the next day has a first time again.
        at(&mut apps, NOW + 9 * HOUR).note_closed(&app("game"));
        assert_eq!(
            told(&mut apps, NOW + 9 * HOUR),
            [opened(Info, "game", 11, 0)]
        );
        at(&mut apps, NOW + 9 * HOUR + 1).note_closed(&app("game"));
        apps.follow(2, 3, true, NOW + 9 * HOUR + 2);
        at(&mut apps, NOW + 9 * HOUR + 3).note_closed(&app("game"));
        assert_eq!(
            told(&mut apps, NOW + 9 * HOUR + 3),
            [opened(Info, "game", 12, 0), opened(Warn, "game", 1, 0)]
        );
    }

    #[test]
    fn an_app_that_could_not_be_closed_is_told_at_once_and_a_process_counts_once() {
        use TelemetrySeverity::{Info, Warn};
        let mut apps = apps();
        let game = app("game");
        at(&mut apps, NOW).note_closed(&game);
        assert_eq!(told(&mut apps, NOW), [opened(Warn, "game", 1, 0)]);
        for look in 0..5 {
            at(&mut apps, NOW + look).note_not_closed(&game, Some(&order(7)), REFUSED);
        }
        assert!(!apps.none_is_open());
        assert_eq!(
            told(&mut apps, NOW + 5),
            [not_closed("game", 1, 1, REFUSED)]
        );

        at(&mut apps, NOW + 6).note_not_closed(&game, Some(&order(8)), STILL_RUNNING);
        assert_eq!(told(&mut apps, NOW + 6), [], "one alert a day");
        assert_eq!(
            told(&mut apps, NOW + 5 + HOUR),
            [opened(Info, "game", 1, 2)]
        );

        at(&mut apps, NOW + 7).note_closed(&app("chat"));
        assert!(!apps.none_is_open(), "another app says nothing about it");
        at(&mut apps, NOW + 8).note_closed(&game);
        assert!(apps.none_is_open());
    }

    #[test]
    fn an_app_that_nothing_closes_is_told_after_two_looks() {
        let mut apps = apps();
        let (game, chat) = (app("game"), app("chat"));
        at(&mut apps, NOW).note_ran_on(Some((&game, Some(&order(7)))));
        at(&mut apps, NOW + 15).note_ran_on(Some((&chat, None)));
        at(&mut apps, NOW + 30).note_ran_on(None);
        at(&mut apps, NOW + 45).note_ran_on(Some((&chat, None)));
        assert_eq!(told(&mut apps, NOW + 45), []);
        at(&mut apps, NOW + 60).note_ran_on(Some((&chat, None)));
        assert_eq!(
            told(&mut apps, NOW + 60),
            [not_closed("chat", 0, 1, STILL_RUNNING)]
        );
    }

    #[test]
    fn the_counts_wait_for_a_server_that_reads_them_and_survive_a_restart() {
        let mut apps = DeniedApps::default();
        apps.follow(1, 3, false, NOW);
        at(&mut apps, NOW).note_closed(&app("game"));
        apps.follow(2, 3, false, NOW + HOUR);
        at(&mut apps, NOW + HOUR).note_not_closed(&app("game"), Some(&order(7)), REFUSED);
        let json = serde_json::to_string(&apps).expect("json");
        let mut apps: DeniedApps = serde_json::from_str(&json).expect("read");
        apps.follow(2, 3, true, NOW + HOUR);
        assert_eq!(
            told(&mut apps, NOW + HOUR),
            [
                not_closed("game", 1, 1, REFUSED),
                opened(TelemetrySeverity::Warn, "game", 1, 1),
            ]
        );
    }

    #[test]
    fn new_rules_judge_an_open_app_again_and_keep_the_counts() {
        let mut apps = apps();
        at(&mut apps, NOW).note_not_closed(&app("game"), Some(&order(7)), REFUSED);
        apps.follow(1, 4, true, NOW);
        assert!(apps.none_is_open());
        assert_eq!(apps.take_reports()[0].1.policy_version, 4);
    }
}
