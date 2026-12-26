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

/// Where `vigil-daemon run` offers it, if an account is named.
pub const DEFAULT_USAGE_SOCKET: &str = "/run/vigil/usage.sock";

/// An answer that is older says nothing about now. A heartbeat to a server that does not answer can hold up the
/// samples for a while.
const MAX_AGE_SECS: u64 = 120;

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
    /// Seconds used today, as the limit counts them, or `None` if that is unknown.
    pub used_secs: Option<u64>,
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
}

/// The time of one local day as it adds up.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDay {
    /// In days since 1970-01-01.
    day: Option<i64>,
    seconds: BTreeMap<AppCategory, u64>,
    idle_secs: u64,
    unknown_secs: u64,
}

impl UsageDay {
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
    }

    /// Count `secs` for which the foreground could not be read. The local time may be unknown then too.
    pub fn note_unknown(&mut self, secs: u64) {
        self.unknown_secs = self.unknown_secs.saturating_add(secs);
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
        let recorded = total_secs + self.idle_secs + self.unknown_secs;
        UsageToday {
            as_of_unix_ts: now,
            categories,
            total_secs,
            unknown_secs: self.unknown_secs,
            idle_secs: self.idle_secs,
            no_record_secs: since_midnight(now, utc_offset_min).saturating_sub(recorded),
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
            Self::Today(_) => Err("the daemon has not measured anything for a while"),
            Self::NotKnown => Err("the daemon has no numbers for today yet"),
            Self::Refused => Err("the daemon shows them to another account only"),
        }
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

/// The lines that `vigil-daemon usage-today` prints at `now`.
#[must_use]
pub fn render_usage_lines(today: &UsageToday, now: u64) -> Vec<String> {
    let mut lines = vec![format!("Measured today: {}", duration(today.total_secs))];
    lines.extend(
        today
            .categories
            .iter()
            .map(|time| format!("  {}: {}", time.category.as_str(), duration(time.seconds))),
    );
    lines.push(format!("Not in use: {}", duration(today.idle_secs)));
    lines.push(format!("Unknown: {}", duration(today.unknown_secs)));
    lines.push(format!(
        "No record, as when the computer is off: {}",
        duration(today.no_record_secs)
    ));
    lines.extend(today.budgets.iter().map(|budget| {
        let left = budget.used_secs.map_or_else(
            || "unknown".to_owned(),
            |used| duration(budget.budget_secs.saturating_sub(used)),
        );
        let whole = duration(budget.budget_secs);
        format!("Limit {}: {left} left of {whole}", budget.id)
    }));
    let firewall = match today.firewall_enforced {
        Some(true) => "rules in force",
        Some(false) => "rules missing or changed",
        None => "unknown",
    };
    lines.push(format!("Firewall: {firewall}"));
    let heartbeat = today
        .last_heartbeat_ack_at
        .and_then(|at| now.checked_sub(at));
    lines.push(match heartbeat {
        Some(age) => format!(
            "Last report that the server confirmed: {} ago",
            duration(age)
        ),
        None => "Last report that the server confirmed: unknown".to_owned(),
    });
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

    use super::{UsageAnswer, UsageToday};
    use crate::browser_link::listen;

    /// How long either side waits for the other.
    const PATIENCE: Duration = Duration::from_secs(2);
    /// How long finding an account may take, and how long to wait before the next try.
    const LOOKUP_PATIENCE: Duration = Duration::from_secs(5);
    const LOOKUP_RETRY: Duration = Duration::from_mins(1);
    /// Far above what a policy with many limits needs.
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

    /// Listen at `path` and answer the account `name` as [`serve_usage`] does, once this computer knows it.
    pub async fn offer_usage(
        path: PathBuf,
        name: String,
        today: watch::Receiver<Option<UsageToday>>,
    ) {
        loop {
            let opened = match account_id(&name).await {
                Ok(account) => listen(&path).map(|listener| (listener, account)),
                Err(err) => Err(err),
            };
            match opened {
                Ok((listener, account)) => return serve_usage(listener, account, today).await,
                Err(err) => tracing::warn!(
                    error = %err,
                    "no socket for the usage of today yet; `vigil-daemon usage-today` does not work"
                ),
            }
            tokio::time::sleep(LOOKUP_RETRY).await;
        }
    }

    /// Tell everybody who connects what `today` holds then, if it is `account` or root. Runs until its task is
    /// aborted.
    pub async fn serve_usage(
        listener: UnixListener,
        account: u32,
        today: watch::Receiver<Option<UsageToday>>,
    ) {
        loop {
            // One after the other: an answer fits in the buffer of the socket, so nobody holds up the next.
            let answered = match listener.accept().await {
                Ok((stream, _)) => answer(stream, account, &today).await,
                Err(err) => {
                    // Often too many open files, which passes.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Err(err)
                }
            };
            if let Err(err) = answered {
                tracing::debug!(error = %err, "could not answer who asked for the usage of today");
            }
        }
    }

    async fn answer(
        mut stream: UnixStream,
        account: u32,
        today: &watch::Receiver<Option<UsageToday>>,
    ) -> io::Result<()> {
        let asking = stream.peer_cred()?.uid();
        let answer = if asking != account && asking != 0 {
            UsageAnswer::Refused
        } else {
            let today = today.borrow().clone();
            today.map_or(UsageAnswer::NotKnown, UsageAnswer::Today)
        };
        let json = serde_json::to_vec(&answer)?;
        timeout(PATIENCE, stream.write_all(&json)).await?
    }

    /// Ask the daemon that listens at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if no daemon answers there in time, or not as expected.
    pub async fn ask_usage(path: &Path) -> io::Result<UsageAnswer> {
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
pub use socket::{account_id, ask_usage, offer_usage, serve_usage};

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_200_000;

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
            budgets: vec![BudgetToday {
                id: "games".to_owned(),
                budget_secs: 1_800,
                used_secs: Some(2_000),
            }],
            firewall_enforced: Some(true),
            last_heartbeat_ack_at: Some(NOW - 60),
        }
    }

    #[test]
    fn the_lines_name_what_was_not_measured() {
        assert_eq!(
            render_usage_lines(&today(), NOW),
            [
                "Measured today: 1 h 06 min",
                "  browsers: 1 h 05 min",
                "  finance: 1 min",
                "Not in use: 20 min",
                "Unknown: 10 min",
                "No record, as when the computer is off: 8 h 00 min",
                "Limit games: 0 min left of 30 min",
                "Firewall: rules in force",
                "Last report that the server confirmed: 1 min ago",
            ]
        );
        let mut unsure = UsageToday {
            firewall_enforced: None,
            last_heartbeat_ack_at: Some(NOW + 60),
            ..today()
        };
        unsure.budgets[0].used_secs = None;
        let lines = render_usage_lines(&unsure, NOW);
        assert_eq!(
            lines[lines.len() - 3..],
            [
                "Limit games: unknown left of 30 min",
                "Firewall: unknown",
                "Last report that the server confirmed: unknown"
            ]
        );
    }

    #[test]
    fn a_day_adds_up_to_the_time_since_midnight() {
        // 2026-12-25 12:00 UTC, which is 13:00 an hour further east.
        let mut day = UsageDay::default();
        day.note(Some(AppCategory::Games), 30, NOW, 60);
        day.note(Some(AppCategory::Browsers), 40, NOW + 40, 60);
        day.note(None, 50, NOW + 90, 60);
        day.note_unknown(60);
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
        day.note_unknown(15);
        // Of these, 10 are of the new day.
        day.note(Some(AppCategory::Games), 30, midnight + 10, 0);
        let totals = day.totals(midnight + 10, 0);
        assert_eq!((totals.total_secs, totals.unknown_secs), (10, 0));
        assert_eq!(totals.no_record_secs, 0);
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
