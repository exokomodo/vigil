//! Today's screen time by category, for the one account of this computer that an administrator named.
//!
//! It is for the user, and tells them nothing that their ally does not see: which apps the time went to is left out. The day goes by the clock that the user sees, and counts
//! nothing for the limits of the policy, which `app_limits` keeps by the trusted time.
//! Time that was not measured has numbers of its own and is never shown as time without use.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vigil_core::AppCategory;
use vigil_core::usage::local_day;

use crate::app_limits::since_midnight;
use crate::state::PauseState;

/// Where `vigil-daemon run` offers it, if an account is named. macOS has no `/run`, and the menu bar app asks there.
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_USAGE_SOCKET: &str = "/run/vigil/usage.sock";
/// Where `vigil-daemon run` offers it, if an account is named. macOS has no `/run`, and the menu bar app asks there.
#[cfg(target_os = "macos")]
pub const DEFAULT_USAGE_SOCKET: &str = "/var/run/vigil-usage.sock";

/// An answer that is older says nothing about now. A heartbeat to a server that does not answer can hold up the
/// samples for a while.
const MAX_AGE_SECS: u64 = 120;

/// The longest time that the daemon counts without saving it, if it could not be read. It looks every 15 seconds and
/// saves at the first look after five minutes.
pub(crate) const MAX_UNSAVED_SECS: u64 = 5 * 60 + 30;

/// A server that confirmed nothing for this long may not get the reports. Heartbeats are at most 15 minutes apart
/// unless an administrator changed that.
pub(crate) const REPORTS_LATE_SECS: u64 = 3_600;

/// Time in the apps of one category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryTime {
    /// The category.
    pub category: AppCategory,
    /// Seconds in the foreground today.
    pub seconds: u64,
}

/// A limit of the signed policy with a budget for each day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetToday {
    /// The ID of the limit in the policy.
    pub id: String,
    /// Seconds allowed for each day.
    pub budget_secs: u64,
    /// Seconds used today, as the limit counts them, or `None` if they are not known to the minute. Once they use up
    /// the budget, there may be more.
    pub used_secs: Option<u64>,
    /// Seconds that were measured for the limit, or `None` if nothing is known. If there is no `used_secs`, this is only
    /// the least that was used.
    #[serde(default)]
    pub used_at_least_secs: Option<u64>,
    /// Seconds that were not measured and in which the apps of the limit may have been in use.
    #[serde(default)]
    pub not_measured_secs: u64,
}

/// Less than this is not shown as time that was not measured, because everything is shown in minutes.
const SHOWN_FROM_SECS: u64 = 60;

impl BudgetToday {
    /// The budget of the limit `id`, of which `counted` was measured, if anything is known about this day, and
    /// `not_measured` may have been used too. If the foreground was never read today, a `counted` of zero says nothing.
    #[must_use]
    pub fn new(
        id: String,
        budget_secs: u64,
        counted: Option<u64>,
        not_measured: u64,
        foreground_read: bool,
    ) -> Self {
        let is_known = not_measured < SHOWN_FROM_SECS;
        let counted = counted.filter(|used| is_known || foreground_read || *used > 0);
        Self {
            id,
            budget_secs,
            used_secs: counted.filter(|used| is_known || *used >= budget_secs),
            used_at_least_secs: counted,
            not_measured_secs: not_measured,
        }
    }

    /// What is left, in words: the time, the most that it can be, or that it is unknown. The second part says why it
    /// is not exact.
    pub(crate) fn left(&self) -> (String, Option<String>) {
        let left = |used| duration(self.budget_secs.saturating_sub(used));
        match (self.used_secs, self.used_at_least_secs) {
            (Some(used), _) => (format!("{} left", left(used)), None),
            (None, Some(used)) => (
                format!("at most {} left", left(used)),
                Some(format!("{} not measured", duration(self.not_measured_secs))),
            ),
            (None, None) => ("unknown left".to_owned(), None),
        }
    }
}

/// What the daemon knows about today, from local midnight on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageToday {
    /// When this was true, by the clock of the device (Unix seconds).
    pub as_of_unix_ts: u64,
    /// Time by category, the longest first.
    pub categories: Vec<CategoryTime>,
    /// Seconds in all categories.
    pub total_secs: u64,
    /// Seconds for which the daemon ran and could not tell which app was in use.
    pub unknown_secs: u64,
    /// Seconds for which nobody used the computer, or no app was in the foreground.
    pub idle_secs: u64,
    /// Seconds since midnight that the daemon has no record of, for example because the computer was off or asleep,
    /// or the daemon did not run.
    pub no_record_secs: u64,
    /// The daily budgets of the policy.
    pub budgets: Vec<BudgetToday>,
    /// Whether the daemon found its firewall rules in force at its last check.
    pub firewall_enforced: Option<bool>,
    /// When the server last acknowledged a heartbeat, by the clock of the device (Unix seconds).
    pub last_heartbeat_ack_at: Option<u64>,
    /// Whether an ally paused blocking. It says neither who nor why.
    #[serde(default)]
    pub pause: PauseState,
}

/// The time of one local day as it adds up.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDay {
    /// In days since 1970-01-01.
    day: Option<i64>,
    seconds: BTreeMap<AppCategory, u64>,
    idle_secs: u64,
    unknown_secs: u64,
    /// Seconds in which the computer may have been in use while the daemon did not run.
    #[serde(default)]
    not_running_secs: u64,
    /// Whether the foreground could be read at least once.
    #[serde(default)]
    foreground_read: bool,
    /// Up to when this counted.
    #[serde(default)]
    until: Option<u64>,
    /// Whether the foreground could not be read at the last look. Such time is saved only now and then.
    #[serde(default)]
    is_unread: bool,
}

impl UsageDay {
    /// Whether the foreground could not be read at the last look.
    #[must_use]
    pub const fn is_unread(&self) -> bool {
        self.is_unread
    }

    /// Up to when this counted, if the foreground could not be read then and nobody stopped the daemon.
    #[must_use]
    pub fn unread_until(&self) -> Option<u64> {
        self.until.filter(|_| self.is_unread)
    }

    /// The daemon was asked to stop, and saves everything.
    pub const fn note_stop(&mut self) {
        self.is_unread = false;
    }

    /// Start again if `now` is on another local day.
    pub fn start(&mut self, now: u64, utc_offset_min: i32) {
        let day = Some(local_day(now, utc_offset_min));
        if self.day != day {
            *self = Self {
                day,
                ..Self::default()
            };
        }
    }

    /// Count the `secs` before `now` for an app of `category`, or as idle.
    pub fn note(
        &mut self,
        category: Option<AppCategory>,
        secs: u64,
        now: u64,
        utc_offset_min: i32,
    ) {
        self.start(now, utc_offset_min);
        let counter = match category {
            Some(category) => self.seconds.entry(category).or_default(),
            None => &mut self.idle_secs,
        };
        *counter = counter.saturating_add(secs.min(since_midnight(now, utc_offset_min)));
        self.until = Some(now);
        self.is_unread = false;
    }

    /// Count the `secs` before `now` for which the foreground could not be read. The local time may be unknown then
    /// too.
    pub fn note_unknown(&mut self, secs: u64, now: u64, utc_offset_min: Option<i32>) {
        let mut secs = secs;
        if let Some(offset) = utc_offset_min {
            self.start(now, offset);
            secs = secs.min(since_midnight(now, offset));
        }
        self.unknown_secs = self.unknown_secs.saturating_add(secs);
        self.until = Some(now);
        self.is_unread = true;
    }

    /// The foreground could be read today.
    pub const fn note_read(&mut self) {
        self.foreground_read = true;
    }

    /// The daemon starts at `now`. Count the time today since it last counted, but not from before the computer was
    /// started, `computer_up_secs` ago. If that is not known, the computer may have been on all the time. Before a power
    /// cut, the foreground may have been unread for a while that was not saved, and that counts too.
    pub fn note_start(&mut self, now: u64, utc_offset_min: i32, computer_up_secs: Option<u64>) {
        let unsaved = if self.is_unread { MAX_UNSAVED_SECS } else { 0 };
        let computer_up_secs = computer_up_secs.map(|up| up.saturating_add(unsaved));
        self.start(now, utc_offset_min);
        let since_counted = self
            .until
            .map_or(u64::MAX, |until| now.saturating_sub(until));
        let missed = since_counted
            .min(computer_up_secs.unwrap_or(u64::MAX))
            .min(self.no_record_secs(now, utc_offset_min));
        self.not_running_secs = self.not_running_secs.saturating_add(missed);
        self.until = Some(now);
    }

    /// Seconds today in which the computer may have been in use and nobody knows for what.
    #[must_use]
    pub const fn not_measured_secs(&self) -> u64 {
        self.unknown_secs.saturating_add(self.not_running_secs)
    }

    /// Whether the foreground could be read at least once today.
    #[must_use]
    pub const fn foreground_read(&self) -> bool {
        self.foreground_read
    }

    /// Seconds since midnight that nothing here accounts for, other than that the daemon did not run.
    fn no_record_secs(&self, now: u64, utc_offset_min: i32) -> u64 {
        let measured: u64 = self.seconds.values().sum();
        since_midnight(now, utc_offset_min)
            .saturating_sub(measured + self.idle_secs + self.unknown_secs)
    }

    /// The sums at `now`. What this does not know is left empty.
    #[must_use]
    pub fn totals(&self, now: u64, utc_offset_min: i32) -> UsageToday {
        let times = self.seconds.iter().filter(|(_, seconds)| **seconds > 0);
        let mut categories: Vec<CategoryTime> = times
            .map(|(&category, &seconds)| CategoryTime { category, seconds })
            .collect();
        categories.sort_by_key(|time| std::cmp::Reverse(time.seconds));
        let total_secs = categories.iter().map(|time| time.seconds).sum();
        UsageToday {
            as_of_unix_ts: now,
            categories,
            total_secs,
            unknown_secs: self.unknown_secs,
            idle_secs: self.idle_secs,
            no_record_secs: self.no_record_secs(now, utc_offset_min),
            ..UsageToday::default()
        }
    }
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageAnswer {
    /// The numbers.
    Today(UsageToday),
    /// The daemon does not know which day it is here, or has just started.
    NotKnown,
    /// Another account may read them, and not the one that asked.
    Refused,
}

impl UsageAnswer {
    /// The numbers, if they are from about `now`.
    ///
    /// # Errors
    ///
    /// Returns why there are none, for the user.
    pub fn current(self, now: u64) -> Result<UsageToday, &'static str> {
        match self {
            Self::Today(today) if today.as_of_unix_ts.abs_diff(now) <= MAX_AGE_SECS => Ok(today),
            Self::Today(_) => {
                Err("Vigil has not measured anything for a while. If this stays, tell your ally.")
            }
            Self::NotKnown => {
                Err("Vigil has no numbers for today yet. If this stays, tell your ally.")
            }
            Self::Refused => {
                Err("Only the account that an administrator chose can see these numbers.")
            }
        }
    }
}

/// Why there is no [`UsageAnswer`], for the user of a picture. The socket is there only while the daemon runs, and only
/// if somebody named the account for it.
#[must_use]
pub const fn no_answer_in_words(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => {
            "Vigil does not run, or no account was chosen to see these numbers. If this stays, tell your ally."
        }
        _ => "Vigil did not answer. If this stays, tell your ally.",
    }
}

/// Hours and minutes, rounded down.
pub(crate) fn duration(secs: u64) -> String {
    let (hours, minutes) = (secs / 3_600, secs / 60 % 60);
    if hours == 0 {
        format!("{minutes} min")
    } else {
        format!("{hours} h {minutes:02} min")
    }
}

/// The end of something that runs at `now`, such as `until 14:35`, or how long it still runs if the local time is not
/// known or the end is further away than tomorrow.
pub(crate) fn end_in_words(until: u64, now: u64, utc_offset_min: Option<i32>) -> String {
    let time = utc_offset_min.and_then(|offset| {
        let day = match local_day(until, offset) - local_day(now, offset) {
            0 => "",
            1 => "tomorrow at ",
            _ => return None,
        };
        let minute = i64::try_from(until / 60).ok()? + i64::from(offset);
        let (hour, minute) = (minute.div_euclid(60).rem_euclid(24), minute.rem_euclid(60));
        Some(format!("until {day}{hour:02}:{minute:02}"))
    });
    time.unwrap_or_else(|| format!("for another {}", duration(until.saturating_sub(now))))
}

/// How long ago the server confirmed a report, or `None` if that is not known. A time after `now` says nothing.
fn report_age(today: &UsageToday, now: u64) -> Option<u64> {
    now.checked_sub(today.last_heartbeat_ack_at?)
}

/// Whether the server confirmed a report lately. Not knowing is not enough.
fn reports_arrive(today: &UsageToday, now: u64) -> bool {
    report_age(today, now).is_some_and(|age| age <= REPORTS_LATE_SECS)
}

/// What does not show at `now` that the rules are in force and the reports arrive, the most serious first. It is empty
/// only if both are confirmed.
pub(crate) fn troubles(today: &UsageToday, now: u64) -> Vec<String> {
    let firewall = match today.firewall_enforced {
        Some(true) => None,
        Some(false) => Some(
            "Not protected. The filter's rules were missing or changed at the last check. Tell your ally."
                .to_owned(),
        ),
        None => Some(
            "Protection unknown. Nothing confirms that the filter's rules are in force. If this stays, tell your ally."
                .to_owned(),
        ),
    };
    let reports = (!reports_arrive(today, now)).then(|| {
        let last = report_age(today, now).map_or_else(
            || "It is unknown when the server last confirmed one".to_owned(),
            |age| format!("The server last confirmed one {} ago", duration(age)),
        );
        format!("Reports may not arrive. {last}. If this stays, tell your ally.")
    });
    firewall.into_iter().chain(reports).collect()
}

/// The pause at `now`. An end that is over is one that nobody has noted yet, or this clock is wrong.
const fn pause_at(today: &UsageToday, now: u64) -> PauseState {
    match today.pause {
        PauseState::Until(until) if until <= now => PauseState::Unknown,
        pause => pause,
    }
}

/// Until when an ally paused the filter, if a pause runs at `now`. That reporting goes on is said only while the server
/// confirms reports.
pub(crate) fn running_pause(
    today: &UsageToday,
    now: u64,
    utc_offset_min: Option<i32>,
) -> Option<String> {
    let PauseState::Until(until) = pause_at(today, now) else {
        return None;
    };
    let end = end_in_words(until, now, utc_offset_min);
    let reporting = if reports_arrive(today, now) {
        " Reporting goes on."
    } else {
        ""
    };
    Some(format!("The filter is paused {end}.{reporting}"))
}

/// What is left to say about today after the numbers: how much of the day has none, and what is in order or not known.
/// What [`troubles`] and [`running_pause`] say is not repeated.
pub(crate) fn more_lines(today: &UsageToday, now: u64) -> Vec<String> {
    let mut lines = vec![
        format!("Not in use: {}", duration(today.idle_secs)),
        format!(
            "No record, as when the computer is off: {}",
            duration(today.no_record_secs)
        ),
    ];
    if pause_at(today, now) == PauseState::Unknown {
        lines.push("Pause: unknown".to_owned());
    }
    if today.firewall_enforced == Some(true) {
        lines.push("Firewall: rules in force".to_owned());
    }
    if let Some(age) = report_age(today, now).filter(|_| reports_arrive(today, now)) {
        lines.push(format!(
            "Last report that the server confirmed: {} ago",
            duration(age)
        ));
    }
    lines
}

/// The lines that `vigil-daemon usage-today` prints at `now`, what is wrong first. Local time is `utc_offset_min` ahead
/// of UTC, if that is known.
#[must_use]
pub fn render_usage_lines(
    today: &UsageToday,
    now: u64,
    utc_offset_min: Option<i32>,
) -> Vec<String> {
    let mut lines = troubles(today, now);
    lines.extend(running_pause(today, now, utc_offset_min));
    lines.push(format!("Measured today: {}", duration(today.total_secs)));
    lines.extend(
        today
            .categories
            .iter()
            .map(|time| format!("  {}: {}", time.category.as_str(), duration(time.seconds))),
    );
    lines.push(format!("Unknown: {}", duration(today.unknown_secs)));
    lines.extend(today.budgets.iter().map(|budget| {
        let (left, why) = budget.left();
        let whole = duration(budget.budget_secs);
        let why = why.map_or_else(String::new, |why| format!(" ({why})"));
        format!("Limit {}: {left} of {whole}{why}", budget.id)
    }));
    lines.extend(more_lines(today, now));
    lines
}

#[cfg(unix)]
mod socket {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::process::Command;
    use tokio::sync::watch;
    use tokio::time::timeout;

    use serde::{Serialize, de::DeserializeOwned};

    use super::{UsageAnswer, UsageToday};
    use crate::browser_link::listen;

    /// How long either side waits for the other.
    const PATIENCE: Duration = Duration::from_secs(2);
    /// How long finding an account may take, and how long to wait before the next try.
    const LOOKUP_PATIENCE: Duration = Duration::from_secs(5);
    const LOOKUP_RETRY: Duration = Duration::from_mins(1);
    /// Far above what a policy with many limits or a full learning week needs.
    const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

    /// The number of the account `name`, which may be a number already.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if this computer has no such account, or does not know in time.
    pub async fn account_id(name: &str) -> io::Result<u32> {
        // A directory of accounts on the network may not answer.
        let mut lookup = Command::new("id");
        lookup.args(["-u", "--", name]).kill_on_drop(true);
        let output = timeout(LOOKUP_PATIENCE, lookup.output()).await??;
        let id = String::from_utf8_lossy(&output.stdout).trim().parse();
        match id {
            Ok(id) if output.status.success() => Ok(id),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "there is no such account",
            )),
        }
    }

    /// The number of the account `name`, once this computer knows it.
    pub async fn known_account(name: String) -> u32 {
        loop {
            match account_id(&name).await {
                Ok(account) => return account,
                Err(err) => tracing::warn!(
                    error = %err,
                    "the account that may ask for sites is not known yet"
                ),
            }
            tokio::time::sleep(LOOKUP_RETRY).await;
        }
    }

    /// Listen at `path` for the account `name`, once this computer knows it. `command` is what does not work until then.
    pub(crate) async fn offer(path: &Path, name: &str, command: &str) -> (UnixListener, u32) {
        loop {
            let opened = match account_id(name).await {
                Ok(account) => listen(path).map(|listener| (listener, account)),
                Err(err) => Err(err),
            };
            match opened {
                Ok(opened) => return opened,
                Err(err) => tracing::warn!(
                    error = %err,
                    command,
                    "no socket for a command of the user yet; it does not work"
                ),
            }
            tokio::time::sleep(LOOKUP_RETRY).await;
        }
    }

    /// Listen at `path` and answer the account `name` as [`serve_usage`] does, once this computer knows it.
    pub async fn offer_usage(
        path: PathBuf,
        name: String,
        today: watch::Receiver<Option<UsageToday>>,
    ) {
        let (listener, account) = offer(&path, &name, "usage-today").await;
        serve_usage(listener, account, today).await;
    }

    /// Tell everybody who connects what `today` holds then, if it is `account` or root. Runs until its task is
    /// aborted.
    pub async fn serve_usage(
        listener: UnixListener,
        account: u32,
        today: watch::Receiver<Option<UsageToday>>,
    ) {
        let answer = |may_read: bool| {
            if !may_read {
                return UsageAnswer::Refused;
            }
            let today = today.borrow().clone();
            today.map_or(UsageAnswer::NotKnown, UsageAnswer::Today)
        };
        serve_account(listener, account, answer).await;
    }

    /// Send everybody who connects what `answer` returns, which gets whether it is `account` or root. Runs until its
    /// task is aborted.
    pub(crate) async fn serve_account<A: Serialize>(
        listener: UnixListener,
        account: u32,
        answer: impl Fn(bool) -> A,
    ) {
        serve_accounts(listener, |asking| answer(asking == account || asking == 0)).await;
    }

    /// As [`serve_account`], for all accounts. `answer` gets the one that asks.
    async fn serve_accounts<A: Serialize>(listener: UnixListener, answer: impl Fn(u32) -> A) {
        loop {
            // One after the other. Whoever may not read gets a few bytes, which nobody has to wait for.
            let answered = match listener.accept().await {
                Ok((stream, _)) => send(stream, &answer).await,
                Err(err) => {
                    // Often too many open files, which passes.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Err(err)
                }
            };
            if let Err(err) = answered {
                tracing::debug!(error = %err, "could not answer a command of the user");
            }
        }
    }

    async fn send<A: Serialize>(
        mut stream: UnixStream,
        answer: impl Fn(u32) -> A,
    ) -> io::Result<()> {
        let asking = stream.peer_cred()?.uid();
        let json = serde_json::to_vec(&answer(asking))?;
        timeout(PATIENCE, stream.write_all(&json)).await?
    }

    /// Ask the daemon that listens at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if no daemon answers there in time, or not as expected.
    pub async fn ask_usage(path: &Path) -> io::Result<UsageAnswer> {
        ask(path).await
    }

    /// Read the answer of the daemon that listens at `path`.
    pub(crate) async fn ask<A: DeserializeOwned>(path: &Path) -> io::Result<A> {
        let ask = async {
            let stream = UnixStream::connect(path).await?;
            let mut json = Vec::new();
            stream.take(MAX_ANSWER_BYTES).read_to_end(&mut json).await?;
            Ok(serde_json::from_slice(&json)?)
        };
        timeout(PATIENCE, ask).await?
    }
}

#[cfg(unix)]
pub use socket::{account_id, ask_usage, known_account, offer_usage, serve_usage};
#[cfg(unix)]
pub(crate) use socket::{ask, offer, serve_account};

#[cfg(test)]
mod tests {
    use super::*;

    /// `launchd` and the install script make no directory for the sockets, so they go where macOS has one.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_sockets_of_a_mac_are_in_a_directory_that_it_has() {
        use crate::learning_week::DEFAULT_LEARNING_SOCKET;
        for socket in [DEFAULT_USAGE_SOCKET, DEFAULT_LEARNING_SOCKET] {
            let parent = std::path::Path::new(socket).parent().expect("a directory");
            assert!(parent.is_dir(), "{socket}");
            assert!(!socket.starts_with("/run/"), "{socket}");
        }
        assert_ne!(DEFAULT_USAGE_SOCKET, DEFAULT_LEARNING_SOCKET);
    }

    const NOW: u64 = 1_798_200_000;

    fn budget(counted: Option<u64>, not_measured: u64, foreground_read: bool) -> BudgetToday {
        BudgetToday::new(
            "games".to_owned(),
            1_800,
            counted,
            not_measured,
            foreground_read,
        )
    }

    #[test]
    fn what_is_left_is_exact_only_if_nothing_else_can_have_been_used() {
        for (counted, not_measured, foreground_read, used, line) in [
            (Some(600), 0, true, Some(600), "20 min left of 30 min"),
            // One failed sample changes nothing that is shown in minutes.
            (Some(600), 59, true, Some(600), "20 min left of 30 min"),
            (
                Some(600),
                1_200,
                true,
                None,
                "at most 20 min left of 30 min (20 min not measured)",
            ),
            (
                Some(0),
                60,
                true,
                None,
                "at most 30 min left of 30 min (1 min not measured)",
            ),
            (
                Some(1_800),
                7_200,
                true,
                Some(1_800),
                "0 min left of 30 min",
            ),
            // Only a browser said anything, and the limit does not count that.
            (Some(0), 7_200, false, None, "unknown left of 30 min"),
            (
                Some(60),
                7_200,
                false,
                None,
                "at most 29 min left of 30 min (2 h 00 min not measured)",
            ),
            (Some(0), 0, false, Some(0), "30 min left of 30 min"),
            (None, 0, true, None, "unknown left of 30 min"),
        ] {
            let budget = budget(counted, not_measured, foreground_read);
            assert_eq!(budget.used_secs, used, "{line}");
            let today = UsageToday {
                budgets: vec![budget],
                ..today()
            };
            let lines = render_usage_lines(&today, NOW, Some(0));
            assert!(
                lines.contains(&format!("Limit games: {line}")),
                "{line}: {lines:?}"
            );
        }
    }

    #[test]
    fn an_answer_from_before_the_bound_was_kept_can_be_read() {
        let old = r#"{"id":"games","budget_secs":1800,"used_secs":600}"#;
        let budget: BudgetToday = serde_json::from_str(old).expect("an older daemon");
        assert_eq!(budget.left(), ("20 min left".to_owned(), None));
    }

    #[test]
    fn time_without_the_daemon_counts_as_not_measured_unless_the_computer_was_off() {
        const HOUR: u64 = 3_600;
        let measured_until_ten = || {
            let mut day = UsageDay::default();
            day.note(Some(AppCategory::Games), 600, NOW - 2 * HOUR, 0);
            day
        };
        for (computer_up_secs, missed) in [
            (Some(9 * HOUR), 2 * HOUR),
            (Some(300), 300),
            (None, 2 * HOUR),
        ] {
            let mut day = measured_until_ten();
            day.note_start(NOW, 0, computer_up_secs);
            assert_eq!(day.not_measured_secs(), missed, "{computer_up_secs:?}");
            let totals = day.totals(NOW, 0);
            assert_eq!(totals.unknown_secs, 0);
            assert_eq!(totals.no_record_secs, 12 * HOUR - 600);
            // Asleep or not, the daemon runs from here on.
            day.note(Some(AppCategory::Games), 15, NOW + 5 * HOUR, 0);
            assert_eq!(day.not_measured_secs(), missed);
        }
        // The last minutes before a power cut may not have been saved if they could not be read.
        let mut unread = measured_until_ten();
        unread.note_unknown(0, NOW - 2 * HOUR, Some(0));
        unread.note_start(NOW, 0, Some(300));
        assert_eq!(unread.not_measured_secs(), 300 + MAX_UNSAVED_SECS);
        // Nothing of yesterday.
        let mut day = measured_until_ten();
        day.note_start(NOW + 13 * HOUR, 0, Some(40 * HOUR));
        assert_eq!(day.not_measured_secs(), HOUR);
        // A file from before the end was kept has time without saying until when.
        let mut old = measured_until_ten();
        old.until = None;
        old.note_start(NOW, 0, Some(40 * HOUR));
        assert_eq!(old.not_measured_secs(), 12 * HOUR - 600);
    }

    fn today() -> UsageToday {
        UsageToday {
            as_of_unix_ts: NOW,
            categories: vec![
                CategoryTime {
                    category: AppCategory::Browsers,
                    seconds: 3_900,
                },
                CategoryTime {
                    category: AppCategory::Finance,
                    seconds: 119,
                },
            ],
            total_secs: 4_019,
            unknown_secs: 600,
            idle_secs: 1_200,
            no_record_secs: 28_800,
            budgets: vec![budget(Some(2_000), 600, true)],
            firewall_enforced: Some(true),
            last_heartbeat_ack_at: Some(NOW - 60),
            pause: PauseState::Unknown,
        }
    }

    #[test]
    fn the_lines_name_what_was_not_measured() {
        assert_eq!(
            render_usage_lines(&today(), NOW, Some(0)),
            [
                "Measured today: 1 h 06 min",
                "  browsers: 1 h 05 min",
                "  finance: 1 min",
                "Unknown: 10 min",
                "Limit games: 0 min left of 30 min",
                "Not in use: 20 min",
                "No record, as when the computer is off: 8 h 00 min",
                "Pause: unknown",
                "Firewall: rules in force",
                "Last report that the server confirmed: 1 min ago",
            ]
        );
        let mut unsure = UsageToday {
            firewall_enforced: None,
            last_heartbeat_ack_at: Some(NOW + 60),
            ..today()
        };
        unsure.budgets = vec![budget(None, 600, true)];
        let lines = render_usage_lines(&unsure, NOW, Some(0));
        assert!(lines.contains(&"Limit games: unknown left of 30 min".to_owned()));
        assert_eq!(
            lines[..2],
            [
                "Protection unknown. Nothing confirms that the filter's rules are in force. If this stays, tell your ally.",
                "Reports may not arrive. It is unknown when the server last confirmed one. If this stays, tell your ally.",
            ]
        );
    }

    #[test]
    fn what_is_wrong_comes_first() {
        let wrong = UsageToday {
            firewall_enforced: Some(false),
            last_heartbeat_ack_at: Some(NOW - 18_000),
            ..today()
        };
        let lines = render_usage_lines(&wrong, NOW, None);
        assert_eq!(
            lines[..3],
            [
                "Not protected. The filter's rules were missing or changed at the last check. Tell your ally.",
                "Reports may not arrive. The server last confirmed one 5 h 00 min ago. If this stays, tell your ally.",
                "Measured today: 1 h 06 min",
            ]
        );
        assert!(!lines.iter().any(|line| line.starts_with("Firewall:")));
        assert_eq!(troubles(&today(), NOW), [""; 0]);
    }

    #[test]
    fn a_pause_is_shown_and_reporting_goes_on_only_if_the_server_confirms_it() {
        let first = |pause, last_heartbeat_ack_at, offset| {
            let today = UsageToday {
                last_heartbeat_ack_at,
                pause,
                ..today()
            };
            let mut lines = render_usage_lines(&today, NOW, offset);
            lines.retain(|line| line.contains("aus"));
            lines
        };
        // NOW is 12:00 UTC.
        let pause = PauseState::Until(NOW + 13_200);
        let confirmed = Some(NOW - 60);
        assert_eq!(
            first(pause, confirmed, Some(0)),
            ["The filter is paused until 15:40. Reporting goes on."]
        );
        assert_eq!(
            first(pause, confirmed, None),
            ["The filter is paused for another 3 h 40 min. Reporting goes on."]
        );
        for unconfirmed in [None, Some(NOW - REPORTS_LATE_SECS - 1), Some(NOW + 1)] {
            assert_eq!(
                first(pause, unconfirmed, Some(0)),
                ["The filter is paused until 15:40."]
            );
        }
        assert_eq!(first(PauseState::None, confirmed, Some(0)), [""; 0]);
        for unknown in [PauseState::Unknown, PauseState::Until(NOW)] {
            assert_eq!(first(unknown, confirmed, Some(0)), ["Pause: unknown"]);
        }
    }

    #[test]
    fn a_day_adds_up_to_the_time_since_midnight() {
        // 2026-12-25 12:00 UTC, which is 13:00 an hour further east.
        let mut day = UsageDay::default();
        day.note(Some(AppCategory::Games), 30, NOW, 60);
        day.note(Some(AppCategory::Browsers), 40, NOW + 40, 60);
        day.note(None, 50, NOW + 90, 60);
        day.note_unknown(60, NOW + 150, Some(60));
        let totals = day.totals(NOW + 200, 60);
        let time = |category, seconds| CategoryTime { category, seconds };
        assert_eq!(
            totals,
            UsageToday {
                as_of_unix_ts: NOW + 200,
                categories: vec![
                    time(AppCategory::Browsers, 40),
                    time(AppCategory::Games, 30)
                ],
                total_secs: 70,
                idle_secs: 50,
                unknown_secs: 60,
                no_record_secs: 13 * 3_600 + 200 - 180,
                ..UsageToday::default()
            }
        );
    }

    #[test]
    fn another_day_starts_again() {
        let midnight = NOW + 12 * 3_600;
        let mut day = UsageDay::default();
        day.note(Some(AppCategory::Games), 30, NOW, 0);
        day.note_unknown(15, NOW + 15, None);
        // Of these, 10 are of the new day.
        day.note(Some(AppCategory::Games), 30, midnight + 10, 0);
        let totals = day.totals(midnight + 10, 0);
        assert_eq!((totals.total_secs, totals.unknown_secs), (10, 0));
        assert_eq!(totals.no_record_secs, 0);
        // Yesterday's end of an unread stretch does not count today, nor is today's lost.
        day.start(NOW, 0);
        day.note_unknown(30, midnight + 10, Some(0));
        assert_eq!(day.not_measured_secs(), 10);
        // West of here it is still the day before, of which nothing is left.
        day.start(midnight + 20, -300);
        let totals = day.totals(midnight + 20, -300);
        assert_eq!(totals.total_secs, 0);
        assert_eq!(totals.no_record_secs, 19 * 3_600 + 20);
    }

    #[test]
    fn old_numbers_are_not_shown() {
        let answer = UsageAnswer::Today(today());
        assert!(answer.clone().current(NOW + MAX_AGE_SECS).is_ok());
        assert!(answer.clone().current(NOW + MAX_AGE_SECS + 1).is_err());
        assert!(answer.current(NOW - MAX_AGE_SECS - 1).is_err());
        assert!(UsageAnswer::NotKnown.current(NOW).is_err());
        assert!(UsageAnswer::Refused.current(NOW).is_err());
    }
}
