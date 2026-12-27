//! Notes, in the learning week of a policy, which sites it will block once the week is over, so that the user and the
//! ally can go through them together.
//!
//! The notes say where a person was. So they stay on this device, in a file of their own that only the daemon's account
//! can read, and leave the daemon only on the socket for the account that an administrator named. Never add a name from
//! here to a heartbeat, an event, the journal, the daemon's state, the log or a request to the server.
//!
//! What was missed is noted too ([`LearningGap`]), because an empty list from such a week does not mean that nothing
//! was used.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use vigil_core::page_exclusions::private_site;
use vigil_core::{ExtensionState, PolicyBundle, SiteRequestError, exact_site, whole_site};

use crate::extension_watch::{ExtensionLook, ExtensionStates, ExtensionWatch, known_browsers};
use crate::state::StateStore;

/// Where the daemon answers `vigil-daemon learning-week`.
pub const DEFAULT_LEARNING_SOCKET: &str = "/run/vigil/learning.sock";

/// Most names in the notes, pages and lookups together.
pub const MAX_LEARNED_NAMES: usize = 2_000;

/// How long the notes are kept after the end of the week (14 days).
pub const KEPT_AFTER_WEEK_SECS: u64 = 14 * DAY_SECS;

const DAY_SECS: u64 = 86_400;
const HOUR_SECS: u64 = 3_600;

/// How often the notes say that the daemon still runs, if nothing else changes.
const SEEN_INTERVAL_SECS: u64 = 120;

/// How long the daemon may be off while the computer runs, as for an update, before the week counts as incomplete.
const MAX_ABSENCE_SECS: u64 = 600;

/// Why the notes do not hold everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearningGap {
    /// A browser ran without the extension, or it is not known whether one did.
    ExtensionOff,
    /// A list that the policy names was missing, so nobody can tell what will be blocked.
    ListMissing,
    /// The daemon did not run while the computer did.
    DaemonOff,
    /// Filtering was paused, and what a pause opens is not noted.
    Paused,
    /// The clock could not be trusted. Unlisted sites are blocked then.
    ClockNotTrusted,
    /// Earlier notes are gone, could not be read, or were never taken.
    NotesMissing,
}

impl LearningGap {
    const fn explain(self) -> &'static str {
        match self {
            Self::ExtensionOff => "a browser ran without the Vigil extension",
            Self::ListMissing => "a list of the policy was missing",
            Self::DaemonOff => "Vigil did not run for a while",
            Self::Paused => "filtering was paused",
            Self::ClockNotTrusted => "the clock of this computer was wrong",
            Self::NotesMissing => "earlier notes are missing or could not be read",
        }
    }
}

/// On how many days something was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Days {
    count: u32,
    /// The last of them, in days since 1970.
    last: u64,
}

impl Days {
    /// Whether `day` is a new one.
    fn add(&mut self, day: u64) -> bool {
        let is_new = day > self.last;
        if is_new {
            self.count += 1;
            self.last = day;
        }
        is_new
    }
}

/// The file. It has no `Debug`, so that it cannot end up in the log.
#[derive(Clone, Serialize, Deserialize)]
struct Notes {
    device_id: String,
    /// When they were begun.
    since: u64,
    /// The end of the week, which is when blocking starts.
    starts_at: u64,
    /// When the daemon last said that it runs.
    seen_at: u64,
    /// Sites that were opened as a page, as `domains.allow` takes them.
    sites: BTreeMap<String, Days>,
    /// Names that a program looked up, in the same form.
    names: BTreeMap<String, Days>,
    /// How often something new did not fit.
    left_out: u64,
    /// Whether something without a public name was used, such as a device at home.
    without_public_name: bool,
    gaps: BTreeSet<LearningGap>,
}

impl Notes {
    fn new(device_id: &str, starts_at: u64, now: u64) -> Self {
        Self {
            device_id: device_id.to_owned(),
            since: now,
            starts_at,
            seen_at: now,
            sites: BTreeMap::new(),
            names: BTreeMap::new(),
            left_out: 0,
            without_public_name: false,
            gaps: BTreeSet::new(),
        }
    }

    const fn is_over(&self, now: u64) -> bool {
        now >= self.starts_at
    }

    /// Returns whether that changed anything.
    fn note(&mut self, host: &str, is_page: bool, now: u64) -> bool {
        let site = match whole_site(host) {
            Err(SiteRequestError::SharedDomain) => exact_site(host),
            site => site,
        };
        let Ok(site) = site else {
            return !std::mem::replace(&mut self.without_public_name, true);
        };
        let day = now / DAY_SECS;
        let is_full = self.sites.len() + self.names.len() >= MAX_LEARNED_NAMES;
        let kept = if is_page {
            &mut self.sites
        } else {
            &mut self.names
        };
        if let Some(days) = kept.get_mut(&site) {
            return days.add(day);
        }
        if is_full {
            self.left_out = self.left_out.saturating_add(1);
            // A site that a person opened says more than a name that a program looked up.
            let least = self.names.iter().min_by_key(|(_, days)| days.count);
            let Some(least) = least.map(|(name, _)| name.clone()).filter(|_| is_page) else {
                return true;
            };
            self.names.remove(&least);
        }
        let kept = if is_page {
            &mut self.sites
        } else {
            &mut self.names
        };
        let first = Days {
            count: 1,
            last: day,
        };
        kept.insert(site, first);
        true
    }

    /// Whether `pattern` is one of the sites, or below one.
    fn is_part_of_a_site(&self, pattern: &str) -> bool {
        let name = pattern.strip_prefix("*.").unwrap_or(pattern);
        let mut above = std::iter::successors(Some(name), |name| {
            name.split_once('.').map(|(_, rest)| rest)
        });
        self.sites.contains_key(pattern)
            || above.any(|name| self.sites.contains_key(&format!("*.{name}")))
    }
}

/// What is known at a look at the device.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeviceNow {
    /// Trusted time, as a Unix timestamp in seconds.
    pub now: u64,
    /// Whether the clock can be trusted.
    pub clock_trusted: bool,
    /// Whether a grant pauses filtering.
    pub paused: bool,
    /// How long the computer has been on, if that is known.
    pub computer_up_secs: Option<u64>,
}

/// Whether an earlier run of the daemon may have left notes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Earlier {
    /// Nobody looked yet.
    #[default]
    NotRead,
    /// Nobody looked yet, and the policy that comes next was in force before a restart, so there should be some.
    Expected,
    Read,
}

/// What has to be done with the file.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum File {
    #[default]
    UpToDate,
    Write {
        /// Whether the last try failed.
        failed: bool,
    },
    Remove,
}

#[derive(Default)]
struct Inner {
    notes: Option<Notes>,
    earlier: Earlier,
    /// Whether the time since `seen_at` has yet to be judged.
    was_away: bool,
    file: File,
    watch: ExtensionWatch,
    extension: ExtensionStates,
}

impl Inner {
    /// Change the notes while the week runs. `change` returns whether it did.
    fn change(&mut self, now: u64, change: impl FnOnce(&mut Notes) -> bool) {
        let running = self.notes.as_mut().filter(|notes| !notes.is_over(now));
        if running.is_some_and(change) {
            self.has_changed();
        }
    }

    fn has_changed(&mut self) {
        if !matches!(self.file, File::Write { .. }) {
            self.file = File::Write { failed: false };
        }
    }

    fn begin(&mut self, notes: Notes) {
        self.notes = Some(notes);
        self.has_changed();
        self.was_away = false;
        self.watch = ExtensionWatch::default();
        self.extension = ExtensionStates::new();
    }

    fn drop_notes(&mut self) {
        self.notes = None;
        self.was_away = false;
        self.file = File::Remove;
    }

    /// Take over what an earlier run of the daemon noted for this device. Returns whether that failed.
    fn load(&mut self, device_id: &str, store: Option<&StateStore>) -> bool {
        if std::mem::replace(&mut self.earlier, Earlier::Read) == Earlier::Read {
            return false;
        }
        let bytes = match store.map(StateStore::load_learning_notes) {
            None | Some(Ok(None)) => return false,
            Some(Ok(Some(bytes))) => bytes,
            Some(Err(err)) => {
                tracing::error!(error = %err, "could not read the notes of the learning week");
                return true;
            }
        };
        match serde_json::from_slice::<Notes>(&bytes) {
            Ok(notes) if notes.device_id == device_id => {
                self.notes = Some(notes);
                self.was_away = true;
                false
            }
            // An earlier device in the same directory.
            Ok(_) => {
                self.file = File::Remove;
                false
            }
            Err(err) => {
                // The error itself can quote the file.
                let line = err.line();
                tracing::error!(line, "the notes of the learning week are damaged");
                true
            }
        }
    }
}

/// The notes of the learning week, if there is or was one lately. The DNS proxy and the link to the browser write them,
/// and the agent saves them.
#[derive(Default)]
pub struct LearningNotes(Mutex<Inner>);

impl LearningNotes {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().expect("learning notes lock")
    }

    /// Say that the policy that comes next was in force before a restart, so that there should be notes.
    pub(crate) fn resume(&self) {
        self.lock().earlier = Earlier::Expected;
    }

    /// Begin, continue or delete the notes, as `policy` says, which is put in force at `now`.
    pub(crate) fn follow(
        &self,
        policy: &PolicyBundle,
        device_id: &str,
        store: Option<&StateStore>,
        now: u64,
    ) {
        let mut inner = self.lock();
        let expected = inner.earlier == Earlier::Expected;
        let unreadable = inner.load(device_id, store);
        let starts_at = policy.unlisted_sites.as_ref().map(|s| s.starts_at);
        let week_running = inner.notes.as_ref().map(|notes| !notes.is_over(now));
        match (starts_at, week_running) {
            // The ally may have moved the end of the week, or ended it.
            (Some(starts_at), Some(true)) => inner.change(now, |notes| {
                let starts_at = starts_at.unwrap_or(now);
                std::mem::replace(&mut notes.starts_at, starts_at) != starts_at
            }),
            (Some(Some(starts_at)), _) if now < starts_at => {
                let mut notes = Notes::new(device_id, starts_at, now);
                if unreadable || (expected && week_running.is_none()) {
                    notes.gaps.insert(LearningGap::NotesMissing);
                }
                inner.begin(notes);
            }
            (Some(_), Some(false)) => {}
            (Some(Some(starts_at)), None)
                if now < starts_at.saturating_add(KEPT_AFTER_WEEK_SECS) =>
            {
                let mut notes = Notes::new(device_id, starts_at, now);
                notes.gaps.insert(LearningGap::NotesMissing);
                inner.begin(notes);
            }
            (None, _) | (Some(_), None) => inner.drop_notes(),
        }
        drop(inner);
        self.save(store, now);
    }

    /// Note that somebody opened a page at `host`.
    pub(crate) fn note_page(&self, host: &str, now: u64) {
        self.note(host, true, now);
    }

    /// Note that a program looked up `name`.
    pub(crate) fn note_lookup(&self, name: &str, now: u64) {
        self.note(name, false, now);
    }

    fn note(&self, host: &str, is_page: bool, now: u64) {
        let note = |notes: &mut Notes| notes.note(host, is_page, now);
        self.lock().change(now, note);
    }

    /// Note that something is missing, if the week still runs at `now`.
    pub(crate) fn add_gap(&self, gap: LearningGap, now: u64) {
        self.lock().change(now, |notes| notes.gaps.insert(gap));
    }

    /// Look for what makes the notes incomplete. `look` is `None` if nobody set up the extension.
    pub(crate) fn check(&self, moment: &DeviceNow, look: Option<&ExtensionLook>) {
        let mut inner = self.lock();
        let inner = &mut *inner;
        let now = moment.now;
        let Some(notes) = &mut inner.notes else {
            return;
        };
        if std::mem::take(&mut inner.was_away) {
            let up_since = moment
                .computer_up_secs
                .map_or(0, |up| now.saturating_sub(up));
            let away_since = notes.seen_at.max(up_since);
            let away = now.min(notes.starts_at).saturating_sub(away_since);
            if away > MAX_ABSENCE_SECS && notes.gaps.insert(LearningGap::DaemonOff) {
                inner.has_changed();
            }
        }
        let extension_off = look.is_none_or(|look| {
            let extension = &mut inner.extension;
            *extension = inner.watch.update(look, known_browsers(), extension);
            let is_off = |state: &ExtensionState| {
                matches!(state, ExtensionState::Missing | ExtensionState::Unknown)
            };
            extension.values().any(is_off)
        });
        for (is_so, gap) in [
            (extension_off, LearningGap::ExtensionOff),
            (moment.paused, LearningGap::Paused),
            (!moment.clock_trusted, LearningGap::ClockNotTrusted),
        ] {
            if is_so {
                inner.change(now, |notes| notes.gaps.insert(gap));
            }
        }
    }

    /// Save the notes if there is something new, and delete them once they are too old. A failure is logged, and the
    /// next call tries again.
    pub(crate) fn save(&self, store: Option<&StateStore>, now: u64) {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let is_too_old =
            |notes: &Notes| now >= notes.starts_at.saturating_add(KEPT_AFTER_WEEK_SECS);
        if inner.notes.as_ref().is_some_and(is_too_old) {
            inner.drop_notes();
        }
        let Some(store) = store else {
            return;
        };
        let Some(notes) = &mut inner.notes else {
            if inner.file == File::Remove {
                match store.remove_learning_notes() {
                    Ok(()) => inner.file = File::UpToDate,
                    Err(err) => tracing::error!(
                        error = %err,
                        "could not delete the notes of the learning week"
                    ),
                }
            }
            return;
        };
        let is_due = !notes.is_over(now) && now.saturating_sub(notes.seen_at) >= SEEN_INTERVAL_SECS;
        if !is_due && !matches!(inner.file, File::Write { .. }) {
            return;
        }
        // After a restart the time before this one has to be judged first.
        if !inner.was_away {
            notes.seen_at = now;
        }
        let bytes = serde_json::to_vec(notes);
        inner.file = File::UpToDate;
        // Lookups do not wait for the disk. Only the agent gets here, so nothing overtakes this.
        drop(guard);
        if let Err(err) = store.save_learning_notes(bytes) {
            tracing::error!(error = %err, "could not save the notes of the learning week");
            self.lock().file = File::Write { failed: true };
        }
    }

    /// Delete the notes, because Vigil has ended on this device.
    pub(crate) fn forget(&self, store: Option<&StateStore>) {
        self.lock().drop_notes();
        self.save(store, 0);
    }

    /// The notes for somebody who may read them.
    pub(crate) fn answer(&self, now: u64) -> LearningAnswer {
        let inner = self.lock();
        let Some(notes) = &inner.notes else {
            return LearningAnswer::NoWeek;
        };
        let mut week = LearningWeek {
            began_secs_ago: now.saturating_sub(notes.since),
            ends_in_secs: notes.starts_at.saturating_sub(now),
            deleted_in_secs: notes
                .starts_at
                .saturating_add(KEPT_AFTER_WEEK_SECS)
                .saturating_sub(now),
            incomplete: Vec::from_iter(notes.gaps.iter().copied()),
            left_out: notes.left_out,
            without_public_name: notes.without_public_name,
            not_saved: inner.file == File::Write { failed: true },
            ..LearningWeek::default()
        };
        let lookups = notes
            .names
            .iter()
            .filter(|(name, _)| !notes.is_part_of_a_site(name));
        for (allow, days) in &notes.sites {
            week.add(allow, days.count, true);
        }
        for (allow, days) in lookups {
            week.add(allow, days.count, false);
        }
        for list in [
            &mut week.sites,
            &mut week.names,
            &mut week.private_sites,
            &mut week.private_names,
        ] {
            list.sort_by(|a, b| b.days.cmp(&a.days).then_with(|| a.allow.cmp(&b.allow)));
        }
        LearningAnswer::Week(week)
    }
}

/// Something that will be blocked after the week.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedName {
    /// What to add to `domains.allow` to keep it open.
    pub allow: String,
    /// On how many days it was used, in UTC.
    pub days: u32,
}

/// The notes as the user sees them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningWeek {
    /// When the notes were begun.
    pub began_secs_ago: u64,
    /// When blocking starts. 0 if it has.
    pub ends_in_secs: u64,
    /// When the notes are deleted.
    pub deleted_in_secs: u64,
    /// Why the lists are incomplete. With any reason, an empty list means that nothing is known.
    pub incomplete: Vec<LearningGap>,
    /// Sites that somebody opened in a browser.
    pub sites: Vec<LearnedName>,
    /// Names that programs looked up and that belong to none of the sites.
    pub names: Vec<LearnedName>,
    /// The sites among them that are private, such as banks.
    pub private_sites: Vec<LearnedName>,
    /// The private ones among the names.
    pub private_names: Vec<LearnedName>,
    /// How many private ones there are that are not named here.
    pub private_hidden: usize,
    /// How often something new did not fit in the notes.
    pub left_out: u64,
    /// Whether something was used that has no public name, and that cannot be listed.
    pub without_public_name: bool,
    /// Whether the last changes could not be saved, so that a restart loses them.
    pub not_saved: bool,
}

impl LearningWeek {
    fn add(&mut self, allow: &str, days: u32, is_site: bool) {
        let is_private = private_site(allow.strip_prefix("*.").unwrap_or(allow)).is_some();
        let list = match (is_site, is_private) {
            (true, false) => &mut self.sites,
            (true, true) => &mut self.private_sites,
            (false, false) => &mut self.names,
            (false, true) => &mut self.private_names,
        };
        list.push(LearnedName {
            allow: allow.to_owned(),
            days,
        });
    }

    /// The same without the names of private sites, which are only counted.
    #[must_use]
    pub fn without_private(mut self) -> Self {
        self.private_hidden += self.private_sites.len() + self.private_names.len();
        self.private_sites.clear();
        self.private_names.clear();
        self
    }

    fn lists(&self) -> [&[LearnedName]; 4] {
        [
            &self.sites,
            &self.names,
            &self.private_sites,
            &self.private_names,
        ]
    }

    /// Everything that is named, in the order of the numbers in [`Self::render`].
    pub fn named(&self) -> impl Iterator<Item = &LearnedName> {
        self.lists().into_iter().flatten()
    }

    /// The text for a terminal, with a number before each name.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = if self.ends_in_secs > 0 {
            format!(
                "The learning week runs. Vigil starts to block unlisted sites in {}.\n",
                span(self.ends_in_secs)
            )
        } else {
            "The learning week is over. Vigil blocks what is listed here until your ally approves it.\n"
                .to_owned()
        };
        let _ = writeln!(
            text,
            "These notes were begun {} ago. They stay on this computer and are deleted in {}.",
            span(self.began_secs_ago),
            span(self.deleted_in_secs)
        );
        if !self.incomplete.is_empty() {
            text.push_str("\nTHE LIST IS INCOMPLETE. Something may be missing, because:\n");
            for gap in &self.incomplete {
                let _ = writeln!(text, "  - {}", gap.explain());
            }
        }
        if self.not_saved {
            text.push_str(
                "\nThe last notes could not be saved. They are lost if Vigil or the computer restarts.\n",
            );
        }
        let titles = [
            "Sites that were opened",
            "Names that programs looked up",
            "Private sites that were opened",
            "Private names that programs looked up",
        ];
        let mut number = 0;
        for (index, (title, list)) in titles.into_iter().zip(self.lists()).enumerate() {
            let is_private = index >= 2;
            if list.is_empty() {
                if !is_private {
                    let known = if self.incomplete.is_empty() {
                        "none"
                    } else {
                        "not known"
                    };
                    let _ = writeln!(text, "\n{title}: {known}");
                }
                continue;
            }
            let _ = writeln!(text, "\n{title}:");
            for entry in list {
                number += 1;
                let days = if entry.days == 1 { "day" } else { "days" };
                let _ = writeln!(
                    text,
                    "{number:>5}  {}  ({} {days})",
                    entry.allow, entry.days
                );
            }
        }
        if self.private_hidden > 0 {
            let _ = writeln!(
                text,
                "\nPrivate, such as health, banks, passwords and mail: {} not named here. To see them, add \
                 --show-private.",
                self.private_hidden
            );
        }
        if self.left_out > 0 {
            let _ = writeln!(
                text,
                "\nThe notes are full. {} times something new was used that did not fit.",
                self.left_out
            );
        }
        if self.without_public_name {
            text.push_str(
                "\nSomething without a public name was used too, such as a device at home. It cannot be listed here.\n",
            );
        }
        text
    }

    /// What the numbers in `choice` stand for, such as `1,3-5`, as lines for the policy file. An empty choice is none.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with `choice`.
    pub fn choose(&self, choice: &str) -> Result<String, String> {
        let named = Vec::from_iter(self.named());
        let mut chosen = BTreeSet::new();
        for part in choice.split([',', ' ', '\t', '\n', '\r']) {
            if part.is_empty() {
                continue;
            }
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let number = |text: &str| {
                let number = text.parse::<usize>().ok();
                number
                    .filter(|n| (1..=named.len()).contains(n))
                    .ok_or_else(|| format!("{text:?} is not a number from the list"))
            };
            let (first, last) = (number(first)?, number(last)?);
            if first > last {
                return Err(format!("{part:?} is the wrong way round"));
            }
            chosen.extend(first..=last);
        }
        let mut text =
            "# For your ally: add these to `allow` under `[domains]` in the policy, and sign it.\n\
                        allow = [\n"
                .to_owned();
        for number in chosen {
            let _ = writeln!(text, "    \"{}\",", named[number - 1].allow);
        }
        text.push_str("]\n");
        Ok(text)
    }
}

/// A length of time, rounded down.
fn span(secs: u64) -> String {
    let (count, unit) = match secs {
        DAY_SECS.. => (secs / DAY_SECS, "day"),
        HOUR_SECS.. => (secs / HOUR_SECS, "hour"),
        60.. => (secs / 60, "minute"),
        _ => return "less than a minute".to_owned(),
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

/// What the daemon says on its socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearningAnswer {
    /// The notes.
    Week(LearningWeek),
    /// There is no learning week, or its notes are deleted.
    NoWeek,
    /// The daemon does not tell the account that asked.
    Refused,
}

impl LearningAnswer {
    /// The notes.
    ///
    /// # Errors
    ///
    /// Returns why there are none.
    pub fn week(self) -> Result<LearningWeek, &'static str> {
        match self {
            Self::Week(week) => Ok(week),
            Self::NoWeek => {
                Err("there are no notes: no learning week runs, or it ended more than 14 days ago")
            }
            Self::Refused => Err(
                "the daemon shows these notes only to the account that an administrator named in \
                 VIGIL_LEARNING_ACCOUNT",
            ),
        }
    }
}

/// Listen at `path` and show the notes in `proxy` to the account `name`, once this computer knows it.
#[cfg(unix)]
pub async fn offer_learning(
    path: std::path::PathBuf,
    name: String,
    proxy: std::sync::Arc<crate::DnsProxy>,
) {
    let answer = |allowed| proxy.learning_answer(allowed);
    crate::usage_today::offer_to_account(&path, &name, "learning-week", answer).await;
}

/// Ask the daemon that listens at `path`.
///
/// # Errors
///
/// Returns [`std::io::Error`] if no daemon answers there in time, or not as expected.
#[cfg(unix)]
pub async fn ask_learning(path: &std::path::Path) -> std::io::Result<LearningAnswer> {
    crate::usage_today::ask(path).await
}

#[cfg(test)]
mod tests {
    use vigil_core::{StarterProfileKind, UnlistedSites, UnlistedSitesMode, build_starter_policy};

    use super::*;

    const T0: u64 = 1_797_552_000;
    const END: u64 = T0 + 7 * DAY_SECS;
    const DEVICE: &str = "dev_1";

    fn policy_without_section() -> PolicyBundle {
        let mut policy = policy(None);
        policy.unlisted_sites = None;
        policy
    }

    fn policy(starts_at: Option<u64>) -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, T0, 60);
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: "a".repeat(64),
            starts_at,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        policy
    }

    fn running(store: Option<&StateStore>) -> LearningNotes {
        let notes = LearningNotes::default();
        notes.follow(&policy(Some(END)), DEVICE, store, T0);
        notes
    }

    /// The daemon after a restart at `now`, with the same policy.
    fn restarted(store: &StateStore, now: u64) -> LearningNotes {
        let notes = LearningNotes::default();
        notes.resume();
        notes.follow(&policy(Some(END)), DEVICE, Some(store), now);
        notes
    }

    fn week(notes: &LearningNotes, now: u64) -> LearningWeek {
        notes.answer(now).week().expect("a week")
    }

    fn sites(week: &LearningWeek) -> Vec<(&str, u32)> {
        let sites = week.sites.iter();
        sites.map(|site| (site.allow.as_str(), site.days)).collect()
    }

    const fn device_at(now: u64) -> DeviceNow {
        DeviceNow {
            now,
            clock_trusted: true,
            paused: false,
            computer_up_secs: Some(DAY_SECS),
        }
    }

    fn store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(dir.path()).expect("open");
        (dir, store)
    }

    #[test]
    fn whole_sites_are_listed_with_their_days_and_apart_from_what_programs_looked_up() {
        let notes = running(None);
        for (host, day) in [
            ("www.club.co.uk", 0),
            ("club.co.uk", 0),
            ("club.co.uk", 1),
            ("sam.github.io", 1),
            ("github.io", 2),
        ] {
            notes.note_page(host, T0 + day * DAY_SECS);
        }
        for name in ["img.club.co.uk", "WWW.club.co.uk", "sync.app.test-app.com"] {
            notes.note_lookup(name, T0);
        }
        let week = week(&notes, T0 + 2 * DAY_SECS);
        assert_eq!(
            sites(&week),
            [
                ("*.club.co.uk", 2),
                ("*.sam.github.io", 1),
                ("github.io", 1)
            ]
        );
        let names = Vec::from_iter(week.names.iter().map(|name| name.allow.as_str()));
        assert_eq!(names, ["*.sync.app.test-app.com"]);
        assert!(!week.without_public_name);
        assert_eq!(week.incomplete, []);
    }

    #[test]
    fn names_that_no_website_has_are_only_mentioned() {
        let notes = running(None);
        for host in ["192.168.1.1", "printer", "nas.local"] {
            notes.note_page(host, T0);
        }
        let week = week(&notes, T0);
        assert_eq!(week.named().count(), 0);
        assert!(week.without_public_name);
        let text = week.render();
        assert!(text.contains("without a public name"), "{text}");
        assert!(!text.contains("nas"), "{text}");
    }

    #[test]
    fn the_notes_are_bounded_and_say_what_did_not_fit() {
        let notes = running(None);
        for i in 0..MAX_LEARNED_NAMES {
            notes.note_lookup(&format!("n{i}.example.com"), T0);
        }
        notes.note_lookup("one-more.example.com", T0);
        assert_eq!(week(&notes, T0).left_out, 1);
        // A page takes the place of a lookup.
        notes.note_page("site.example.org", T0);
        let full = week(&notes, T0);
        assert_eq!(sites(&full), [("*.site.example.org", 1)]);
        assert_eq!(full.named().count(), MAX_LEARNED_NAMES);
        assert_eq!(full.left_out, 2);
        assert!(full.render().contains("2 times something new"));
        for i in 0..MAX_LEARNED_NAMES {
            notes.note_page(&format!("p{i}.example.net"), T0);
        }
        let full = week(&notes, T0);
        assert_eq!(full.sites.len(), MAX_LEARNED_NAMES);
        assert_eq!(full.names, []);
    }

    #[test]
    fn nothing_is_noted_without_a_week_or_after_it() {
        let notes = LearningNotes::default();
        notes.follow(&policy_without_section(), DEVICE, None, T0);
        notes.note_page("example.org", T0);
        assert_eq!(notes.answer(T0), LearningAnswer::NoWeek);
        notes.follow(&policy(None), DEVICE, None, T0);
        notes.note_page("example.org", T0);
        assert_eq!(notes.answer(T0), LearningAnswer::NoWeek);

        let notes = running(None);
        notes.note_page("example.org", END - 1);
        notes.note_page("later.example.org", END);
        notes.add_gap(LearningGap::ListMissing, END);
        let week = week(&notes, END);
        assert_eq!(sites(&week), [("*.example.org", 1)]);
        assert_eq!(week.incomplete, []);
        assert_eq!(week.ends_in_secs, 0);
    }

    #[test]
    fn an_empty_list_with_a_gap_says_that_nothing_is_known() {
        let notes = running(None);
        let text = week(&notes, T0).render();
        assert!(text.contains("opened: none"), "{text}");
        assert!(!text.contains("INCOMPLETE"), "{text}");
        for gap in [
            LearningGap::ExtensionOff,
            LearningGap::ListMissing,
            LearningGap::DaemonOff,
            LearningGap::Paused,
            LearningGap::ClockNotTrusted,
            LearningGap::NotesMissing,
        ] {
            let notes = running(None);
            notes.add_gap(gap, T0);
            let text = week(&notes, T0).render();
            assert!(text.contains("INCOMPLETE"), "{text}");
            assert!(text.contains("opened: not known"), "{text}");
            assert!(!text.contains(": none"), "{text}");
        }
    }

    #[test]
    fn a_device_without_the_extension_a_pause_and_a_wrong_clock_make_it_incomplete() {
        let notes = running(None);
        let paused = DeviceNow {
            paused: true,
            ..device_at(T0)
        };
        let wrong = DeviceNow {
            clock_trusted: false,
            ..device_at(T0)
        };
        notes.check(&paused, None);
        assert_eq!(
            week(&notes, T0).incomplete,
            [LearningGap::ExtensionOff, LearningGap::Paused]
        );
        notes.check(&wrong, None);
        assert!(
            week(&notes, T0)
                .incomplete
                .contains(&LearningGap::ClockNotTrusted)
        );
    }

    #[test]
    fn the_notes_survive_a_restart_and_say_if_vigil_was_off() {
        let (_dir, store) = store();
        let notes = running(Some(&store));
        notes.note_page("example.org", T0);
        notes.save(Some(&store), T0);

        let later = T0 + 3 * MAX_ABSENCE_SECS;
        for (up, gap) in [
            // The computer was off itself.
            (Some(30), None),
            (Some(DAY_SECS), Some(LearningGap::DaemonOff)),
            (None, Some(LearningGap::DaemonOff)),
        ] {
            let notes = restarted(&store, later);
            let now = DeviceNow {
                computer_up_secs: up,
                ..device_at(later)
            };
            let look = ExtensionLook::default();
            notes.check(&now, Some(&look));
            let week = week(&notes, later);
            assert_eq!(sites(&week), [("*.example.org", 1)]);
            assert_eq!(week.incomplete, Vec::from_iter(gap), "{up:?}");
        }
    }

    #[test]
    fn missing_damaged_and_unreadable_notes_are_shown_as_such() {
        let (dir, store) = store();
        let file = dir.path().join("learning-week.json");
        let missing = [LearningGap::NotesMissing];
        assert_eq!(week(&restarted(&store, T0), T0).incomplete, missing);
        assert_eq!(week(&restarted(&store, END), END).incomplete, missing);

        std::fs::write(&file, "{\"sites\":\"secret.example\"}").expect("write");
        assert_eq!(week(&restarted(&store, T0), T0).incomplete, missing);

        std::fs::remove_file(&file).expect("remove");
        std::fs::create_dir(&file).expect("mkdir");
        let notes = restarted(&store, T0);
        let week = week(&notes, T0);
        assert_eq!(week.incomplete, missing);
        assert!(week.not_saved, "a directory is in the way");
        assert!(week.render().contains("could not be saved"));

        std::fs::remove_dir(&file).expect("rmdir");
        notes.save(Some(&store), T0);
        assert!(!notes.answer(T0).week().expect("week").not_saved);
        assert!(file.is_file());
    }

    #[test]
    fn the_file_is_deleted_with_the_section_two_weeks_later_and_with_vigil() {
        let ends: [fn(&LearningNotes, &StateStore); 3] = [
            |notes, store| notes.follow(&policy_without_section(), DEVICE, Some(store), T0 + 5),
            |notes, store| notes.save(Some(store), END + KEPT_AFTER_WEEK_SECS),
            |notes, store| notes.forget(Some(store)),
        ];
        for end in ends {
            let (dir, store) = store();
            let file = dir.path().join("learning-week.json");
            let notes = running(Some(&store));
            notes.note_page("example.org", T0);
            notes.save(Some(&store), END + KEPT_AFTER_WEEK_SECS - 1);
            assert!(file.exists());
            std::fs::write(dir.path().join("learning-week.json.tmp"), "half").expect("write");
            end(&notes, &store);
            assert_eq!(notes.answer(T0), LearningAnswer::NoWeek);
            let left = std::fs::read_dir(dir.path()).expect("read");
            let left = left.map(|entry| entry.expect("entry").file_name());
            assert_eq!(Vec::from_iter(left), ["lock"]);
        }
    }

    #[test]
    fn a_failed_deletion_is_tried_again() {
        let (dir, store) = store();
        let file = dir.path().join("learning-week.json");
        std::fs::create_dir(&file).expect("mkdir");
        let notes = LearningNotes::default();
        notes.follow(&policy_without_section(), DEVICE, Some(&store), T0);
        std::fs::remove_dir(&file).expect("rmdir");
        std::fs::write(&file, "old").expect("write");
        notes.save(Some(&store), T0);
        assert!(!file.exists());
    }

    #[test]
    fn notes_of_an_earlier_device_are_not_taken_over() {
        let (_dir, store) = store();
        let notes = running(Some(&store));
        notes.note_page("example.org", T0);
        notes.save(Some(&store), T0);
        let notes = LearningNotes::default();
        notes.follow(&policy(Some(END)), "dev_2", Some(&store), T0);
        assert_eq!(sites(&week(&notes, T0)), []);
    }

    #[test]
    fn another_policy_moves_the_end_and_a_second_week_starts_anew() {
        let notes = running(None);
        notes.note_page("example.org", T0);
        notes.follow(&policy(Some(END + 60)), DEVICE, None, T0 + 60);
        assert_eq!(week(&notes, T0).ends_in_secs, END + 60 - T0);
        // The ally ends it. What was noted is needed now.
        notes.follow(&policy(None), DEVICE, None, T0 + 120);
        let over = week(&notes, T0 + 120);
        assert_eq!((over.ends_in_secs, sites(&over).len()), (0, 1));
        notes.note_page("later.example.org", T0 + 130);
        assert_eq!(week(&notes, T0 + 130).sites.len(), 1);

        notes.follow(&policy(Some(END)), DEVICE, None, T0 + 180);
        let second = week(&notes, T0 + 180);
        assert_eq!(second.sites, []);
        assert_eq!(second.incomplete, []);
    }

    #[test]
    fn private_sites_come_last_and_are_only_counted_at_first() {
        let notes = running(None);
        for host in ["paypal.com", "club.example.org", "mail.example.org"] {
            notes.note_page(host, T0);
        }
        let week = week(&notes, T0);
        let text = week.render();
        let place = |name: &str| text.find(name).expect("named");
        assert!(place("club.example.org") < place("paypal.com"), "{text}");
        let folded = week.without_private();
        let text = folded.render();
        assert!(text.contains("2 not named here"), "{text}");
        for name in ["paypal", "mail.example"] {
            assert!(!text.contains(name), "{text}");
            let json = serde_json::to_string(&folded).expect("json");
            assert!(!json.contains(name), "{json}");
        }
        assert!(folded.choose("2").is_err(), "only what is shown");
    }

    #[test]
    fn the_choice_becomes_lines_that_a_policy_file_takes() {
        let notes = running(None);
        for host in ["a.example", "b.example", "c.example", "d.example"] {
            notes.note_page(&format!("{host}.org"), T0);
        }
        let week = week(&notes, T0);
        let lines = |choice: &str| {
            let text = week.choose(choice).expect("a choice");
            let table: toml::Table = toml::from_str(&text).expect("toml");
            let allow = table["allow"].as_array().expect("array").iter();
            allow
                .map(|name| name.as_str().expect("text")[2..3].to_owned())
                .collect::<String>()
        };
        assert_eq!(lines("4, 1-2 2\n"), "abd");
        assert_eq!(lines("\n"), "");
        for wrong in ["0", "5", "x", "3-1", "1-", "-1"] {
            assert!(week.choose(wrong).is_err(), "{wrong}");
        }
    }
}
