//! What would be blocked once the learning week of `unlisted_sites` is over, for the user to go through with their ally.
//!
//! The notes stay on the device, in a file of their own that only the daemon can read. No name in them may get into a
//! heartbeat, an event, the journal, the log or an alert. The one account that an administrator named can read them with
//! `vigil-daemon learning-week`, and root.

use std::collections::{BTreeMap, BTreeSet, HashSet, hash_map::RandomState};
use std::hash::BuildHasher as _;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use vigil_core::page_exclusions::{NotAnalysed, Page, check_may_analyse};
use vigil_core::{PolicyBundle, SiteRequestError, exact_site, normalize_domain, whole_site};

use crate::state::{StateError, StateStore};

/// Where `vigil-daemon run` offers the notes, if an account is named.
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_LEARNING_SOCKET: &str = "/run/vigil/learning.sock";
/// Where `vigil-daemon run` offers the notes, if an account is named. macOS has no `/run`, and the account for the screen
/// time gets these too unless another is named.
#[cfg(target_os = "macos")]
pub const DEFAULT_LEARNING_SOCKET: &str = "/var/run/vigil-learning.sock";

/// Most names in the notes, sites and lookups together.
pub const MAX_NAMES: usize = 2_000;

/// How long the notes are kept after blocking starts.
pub const KEPT_SECS: u64 = 14 * DAY_SECS;

const DAY_SECS: u64 = 86_400;
const FORMAT: u32 = 1;

/// How often the file is written at least, so that a restart can tell how long the daemon did not run.
const SAVE_SECS: u64 = 300;

/// Shorter times without the daemon are a restart.
const NOT_RUNNING_FROM_SECS: u64 = 600;

/// How many looks in a row a browser may run without the extension. Looks are 15 seconds apart.
const LOOKS_WITHOUT_EXTENSION: u32 = 20;

/// Most left out names that are told apart.
const MAX_LEFT_OUT: usize = 100_000;

/// Why something that would be blocked can be missing in the notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// A browser ran without the extension, or the daemon has no socket for it.
    ExtensionMissing,
    /// The list of known sites could not be used, so nobody can tell what would be blocked.
    ListMissing,
    /// The computer was on and the daemon did not run.
    NotRunning,
    /// The notes from before a restart were gone or damaged.
    NotesLost,
    /// The clock was not trusted, and blocking applies then.
    ClockNotTrusted,
    /// Filtering was paused. What programs look up then is not noted.
    Paused,
}

impl Gap {
    const fn in_words(self) -> &'static str {
        match self {
            Self::ExtensionMissing => "the Vigil extension was not connected in a browser that ran",
            Self::ListMissing => "the list of known sites could not be used",
            Self::NotRunning => "the daemon did not run for a while",
            Self::NotesLost => "earlier notes were lost",
            Self::ClockNotTrusted => "the clock of this computer was not trusted for a while",
            Self::Paused => "filtering was paused for a while",
        }
    }
}

/// On how many days something was opened or looked up. Days are those of UTC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Days {
    count: u32,
    last: u64,
}

/// What was noted. The names are entries for `domains.allow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningWeek {
    format: u32,
    /// When blocking starts (Unix seconds).
    starts_at: u64,
    /// When the notes begin.
    began_at: u64,
    /// When the notes were last saved.
    until: u64,
    /// What somebody opened as a page.
    sites: BTreeMap<String, Days>,
    /// What programs and parts of pages looked up.
    lookups: BTreeMap<String, Days>,
    /// Names for which there was no room. A restart may count one twice.
    left_out: u64,
    gaps: BTreeSet<Gap>,
    /// Whether the last changes are not in the file. Set only in what the daemon answers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    not_saved: bool,
}

impl LearningWeek {
    const fn new(starts_at: u64, now: u64) -> Self {
        Self {
            format: FORMAT,
            starts_at,
            began_at: now,
            until: now,
            sites: BTreeMap::new(),
            lookups: BTreeMap::new(),
            left_out: 0,
            gaps: BTreeSet::new(),
            not_saved: false,
        }
    }

    const fn is_over(&self, now: u64) -> bool {
        now >= self.starts_at.saturating_add(KEPT_SECS)
    }
}

/// The entry for `domains.allow` that opens `host`: the whole site, or the name alone if others can have sites below it
/// or it is not a public website. `None` if it is no name at all.
fn entry_for(host: &str) -> Option<String> {
    let host = normalize_domain(host);
    // Any account can send a name, and it is shown in a terminal.
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.:[]".contains(&b);
    if host.is_empty() || host.len() > 253 || !host.bytes().all(is_plain) || is_reverse(&host) {
        return None;
    }
    Some(match whole_site(&host) {
        Ok(site) => site,
        Err(SiteRequestError::SharedDomain) => exact_site(&host).unwrap_or(host),
        Err(_) => host,
    })
}

/// Whether `name` asks for the name of an address, which is no site.
fn is_reverse(name: &str) -> bool {
    name.rsplit('.').next() == Some("arpa")
}

/// `entry` without the `*.` for a whole site.
fn shown(entry: &str) -> &str {
    entry.strip_prefix("*.").unwrap_or(entry)
}

/// The entry of `names` that opens `entry` too, if there is one.
fn covering<'a>(names: &'a BTreeMap<String, Days>, entry: &str) -> Option<&'a String> {
    let above = std::iter::successors(Some(shown(entry)), |name| {
        name.split_once('.').map(|(_, rest)| rest)
    });
    let mut whole_sites = above.map(|name| format!("*.{name}"));
    let found = names.get_key_value(entry);
    let found = found.or_else(|| whole_sites.find_map(|site| names.get_key_value(&site)));
    found.map(|(entry, _)| entry)
}

#[derive(Debug, Default)]
struct Notes {
    week: Option<LearningWeek>,
    unsaved: bool,
    /// Whether the last try to write the file failed.
    save_failed: bool,
    /// Whether the notes are from before a restart that was not looked at yet.
    resumed: bool,
    looks_without_extension: u32,
    /// Hashes of the names that were left out since the start, so that each counts once.
    left_out: HashSet<u64>,
    hasher: RandomState,
}

impl Notes {
    fn note(&mut self, host: &str, now: u64, is_page: bool) {
        let Some((week, entry)) = self.week.as_mut().zip(entry_for(host)) else {
            return;
        };
        let names = if is_page { &week.sites } else { &week.lookups };
        let known = covering(names, &entry).cloned();
        if known.is_none() && week.sites.len() + week.lookups.len() >= MAX_NAMES {
            // What a person opened is worth more than what a program looked up.
            let rarest = week.lookups.iter().min_by_key(|(_, days)| days.count);
            let rarest = rarest.map(|(name, _)| name.clone());
            let out = match rarest.filter(|_| is_page) {
                Some(rarest) => {
                    week.lookups.remove(&rarest);
                    rarest
                }
                None => entry.clone(),
            };
            let is_full = self.left_out.len() >= MAX_LEFT_OUT;
            if !is_full && self.left_out.insert(self.hasher.hash_one(&out)) {
                week.left_out += 1;
                self.unsaved = true;
            }
            if out == entry {
                return;
            }
        }
        let names = if is_page {
            &mut week.sites
        } else {
            &mut week.lookups
        };
        let days = names.entry(known.unwrap_or(entry)).or_default();
        let today = now / DAY_SECS;
        if days.count == 0 || today > days.last {
            days.count += 1;
            days.last = today;
            self.unsaved = true;
        }
    }

    /// The notes can lack something from before blocking starts.
    fn miss(&mut self, gap: Gap, now: u64) {
        if let Some(week) = &mut self.week
            && now < week.starts_at
        {
            self.unsaved |= week.gaps.insert(gap);
        }
    }
}

/// The notes of the learning week, if there are any.
#[derive(Debug, Default)]
pub struct LearningNotes(Mutex<Notes>);

impl LearningNotes {
    fn lock(&self) -> MutexGuard<'_, Notes> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Somebody opened a page at `host`, which would be blocked later.
    pub(crate) fn note_site(&self, host: &str, now: u64) {
        self.lock().note(host, now, true);
    }

    /// Something looked up `name`, which would be blocked later.
    pub(crate) fn note_lookup(&self, name: &str, now: u64) {
        self.lock().note(name, now, false);
    }

    pub(crate) fn miss(&self, gap: Gap, now: u64) {
        self.lock().miss(gap, now);
    }

    /// Take over what was saved before a restart under `policy`, which is still in force.
    pub(crate) fn resume(&self, store: &StateStore, policy: &PolicyBundle, now: u64) {
        let Some(section) = &policy.unlisted_sites else {
            return;
        };
        let mut notes = self.lock();
        notes.resumed = true;
        let saved = store.learning_week();
        let was_there = !matches!(saved, Ok(None));
        match saved {
            Ok(Some(week)) if week.format == FORMAT => notes.week = Some(week),
            // The error can quote a name.
            Ok(Some(_)) | Err(_) => {
                tracing::warn!("the notes of the learning week cannot be read; starting again");
            }
            Ok(None) => {}
        }
        let runs = section.starts_at.filter(|start| {
            // Without a file, the device may have got the policy after the week.
            now < start.saturating_add(if was_there { KEPT_SECS } else { 0 })
        });
        if let (None, Some(starts_at)) = (&notes.week, runs) {
            let mut week = LearningWeek::new(starts_at, now);
            week.gaps.insert(Gap::NotesLost);
            notes.week = Some(week);
            notes.unsaved = true;
        }
    }

    /// `policy` is in force from `now` on. While a learning week runs, the ally can move its end or end it at once, and the
    /// notes stay. A week after that starts new ones, and a policy that blocks no unlisted sites removes them.
    pub fn follow_policy(&self, policy: &PolicyBundle, now: u64) {
        let mut notes = self.lock();
        let Some(section) = &policy.unlisted_sites else {
            *notes = Notes::default();
            return;
        };
        let ahead = section.starts_at.filter(|start| now < *start);
        if let Some(week) = notes.week.as_mut().filter(|week| now < week.starts_at) {
            let starts_at = ahead.unwrap_or(now);
            let is_moved = std::mem::replace(&mut week.starts_at, starts_at) != starts_at;
            notes.unsaved |= is_moved;
        } else if let Some(starts_at) = ahead {
            *notes = Notes {
                week: Some(LearningWeek::new(starts_at, now)),
                unsaved: true,
                ..Notes::default()
            };
        }
    }

    /// Look, every 15 seconds, for reasons why the notes can lack something. `computer_up_secs` is how long the computer
    /// has been on, if that is known, and `lacks_extension` whether a browser runs without the extension.
    pub(crate) fn follow(&self, computer_up_secs: Option<u64>, lacks_extension: bool, now: u64) {
        let mut notes = self.lock();
        if std::mem::take(&mut notes.resumed)
            && let Some(week) = &notes.week
        {
            let missed = now.saturating_sub(week.until);
            // It may have been on all the time if that is not known.
            let missed = missed.min(computer_up_secs.unwrap_or(u64::MAX));
            // What was missed after the week does not matter.
            let from = now.saturating_sub(missed);
            if missed >= NOT_RUNNING_FROM_SECS {
                notes.miss(Gap::NotRunning, from);
            }
        }
        notes.looks_without_extension = if lacks_extension {
            notes.looks_without_extension.saturating_add(1)
        } else {
            0
        };
        if notes.looks_without_extension > LOOKS_WITHOUT_EXTENSION {
            notes.miss(Gap::ExtensionMissing, now);
        }
    }

    /// Bring the file up to date, or remove it if the notes ended. `is_last` says that the daemon stops.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file cannot be written or removed. The notes are kept, and this can be called again.
    /// Until that works, [`Self::week`] says that they are not saved.
    pub(crate) fn save(
        &self,
        store: Option<&StateStore>,
        now: u64,
        is_last: bool,
    ) -> Result<(), StateError> {
        let mut notes = self.lock();
        if notes.week.as_ref().is_some_and(|week| week.is_over(now)) {
            *notes = Notes::default();
        }
        let Some(store) = store else { return Ok(()) };
        let (unsaved, resumed) = (notes.unsaved, notes.resumed);
        let Some(week) = &mut notes.week else {
            drop(notes);
            return store.remove_learning_week();
        };
        // Until a restart was looked at, the time of the last save is still needed.
        let is_due = unsaved || now >= week.until.saturating_add(SAVE_SECS);
        if !is_last && (resumed || !is_due) {
            return Ok(());
        }
        week.until = now.max(week.until);
        let week = week.clone();
        notes.unsaved = false;
        // Lookups do not wait for the disk. Only the agent saves, so nothing overtakes this.
        drop(notes);
        let saved = store.save_learning_week(&week);
        let mut notes = self.lock();
        notes.save_failed = saved.is_err();
        notes.unsaved |= saved.is_err();
        saved
    }

    /// Forget everything. The caller removes the file.
    pub(crate) fn forget(&self) {
        *self.lock() = Notes::default();
    }

    /// What is noted, or `None` without a learning week.
    #[must_use]
    pub fn week(&self) -> Option<LearningWeek> {
        let notes = self.lock();
        let mut week = notes.week.clone()?;
        week.not_saved = notes.save_failed;
        Some(week)
    }
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearningAnswer {
    /// The notes.
    Week(LearningWeek),
    /// The rules have no learning week, or its notes were deleted.
    NoWeek,
    /// Another account may read them, and not the one that asked.
    Refused,
}

impl LearningAnswer {
    /// The notes.
    ///
    /// # Errors
    ///
    /// Returns why there are none, for the user.
    pub fn week(self) -> Result<LearningWeek, &'static str> {
        match self {
            Self::Week(week) => Ok(week),
            Self::NoWeek => Err(
                "there are no notes of a learning week. The rules on this device have none, or it ended more than 14 \
                 days ago. Your ally can sign rules with a new one",
            ),
            Self::Refused => Err(
                "the daemon shows them to another account only. An administrator names it with \
                 --learning-account",
            ),
        }
    }
}

/// A name in the notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotedName {
    /// The name.
    pub name: String,
    /// The entry for `domains.allow` that opens it.
    pub allow: String,
    /// On how many days it was used.
    pub days: u32,
}

/// The notes as they are shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LearningList {
    /// When blocking starts (Unix seconds).
    pub starts_at: u64,
    /// When the notes begin.
    pub began_at: u64,
    /// Whether nothing is known to be missing. If not, an empty list says nothing.
    pub complete: bool,
    /// Why something can be missing.
    pub gaps: BTreeSet<Gap>,
    /// Sites that somebody opened, the most used first.
    pub sites: Vec<NotedName>,
    /// Names that were looked up without one of these sites being opened, the most used first.
    pub lookups: Vec<NotedName>,
    /// How many names of both kinds are about health, money, messages, passwords or getting help, and so are not among
    /// them.
    pub private_count: usize,
    /// Those names, if they were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<Vec<NotedName>>,
    /// About how many more names there were.
    pub left_out: u64,
    /// Whether the last changes could not be saved, so that a restart loses them.
    pub not_saved: bool,
}

/// Whether the use of `name` says something about health, money, messages, passwords or getting help.
fn is_private(name: &str) -> bool {
    let page = Page {
        url: &format!("https://{name}/"),
        fields: Some(&[]),
        frames: Some(&[]),
    };
    matches!(
        check_may_analyse(&page, Some(&[])),
        Err(NotAnalysed::Finance
            | NotAnalysed::Health
            | NotAnalysed::Messaging
            | NotAnalysed::PasswordManager
            | NotAnalysed::Help)
    )
}

impl LearningList {
    /// The list for `week`. The private names are left out unless `with_private`.
    #[must_use]
    pub fn new(week: &LearningWeek, with_private: bool) -> Self {
        let mut private = Vec::new();
        let mut list = |names: &BTreeMap<String, Days>, opened: &BTreeMap<String, Days>| {
            let names = names
                .iter()
                .filter(|(entry, _)| covering(opened, entry).is_none());
            let names = names.map(|(allow, days)| NotedName {
                name: shown(allow).to_owned(),
                allow: allow.clone(),
                days: days.count,
            });
            let (hidden, mut names): (Vec<_>, Vec<_>) =
                names.partition(|noted| is_private(&noted.name));
            private.extend(hidden);
            names.sort_by_key(|noted| std::cmp::Reverse(noted.days));
            names
        };
        let sites = list(&week.sites, &BTreeMap::new());
        let lookups = list(&week.lookups, &week.sites);
        private.sort_by_key(|noted| std::cmp::Reverse(noted.days));
        Self {
            starts_at: week.starts_at,
            began_at: week.began_at,
            complete: week.gaps.is_empty(),
            gaps: week.gaps.clone(),
            sites,
            lookups,
            private_count: private.len(),
            private: with_private.then_some(private),
            left_out: week.left_out,
            not_saved: week.not_saved,
        }
    }

    /// The lines that `vigil-daemon learning-week` prints at `now`.
    #[must_use]
    pub fn lines(&self, now: u64) -> Vec<String> {
        let mut lines = vec![if now < self.starts_at {
            let left = in_days(self.starts_at - now);
            format!("Until blocking starts: {left}. These would be blocked then.")
        } else {
            let left = in_days((self.starts_at + KEPT_SECS).saturating_sub(now));
            format!("Blocking has started. This list is deleted in {left}.")
        }];
        lines.push(format!(
            "Noted for: {}",
            in_days(now.min(self.starts_at).saturating_sub(self.began_at))
        ));
        lines.extend(
            self.gaps
                .iter()
                .map(|gap| format!("Incomplete: {}", gap.in_words())),
        );
        let mut section = |title: &str, names: &[NotedName], hidden: bool| {
            lines.push(format!("{title}:"));
            if names.is_empty() {
                lines.push(match (self.complete, hidden) {
                    (false, _) => "  not known, because the list is incomplete".to_owned(),
                    (true, true) => "  only private ones, see below".to_owned(),
                    (true, false) => "  none".to_owned(),
                });
            }
            lines.extend(names.iter().map(|noted| {
                let days = if noted.days == 1 { "day" } else { "days" };
                format!("  {}: {} {days}", noted.name, noted.days)
            }));
        };
        let has_private = self.private_count > 0;
        section("Sites that somebody opened", &self.sites, has_private);
        section(
            "Other names that programs or parts of pages looked up",
            &self.lookups,
            has_private,
        );
        if let Some(private) = self.private.as_deref().filter(|names| !names.is_empty()) {
            section(
                "About health, money, messages, passwords or getting help",
                private,
                false,
            );
        } else if has_private {
            lines.push(format!(
                "About health, money, messages, passwords or getting help: {}. To see them, add --show-private",
                self.private_count
            ));
        }
        if self.left_out > 0 {
            lines.push(format!(
                "Left out, because the list is full: about {}",
                self.left_out
            ));
        }
        if self.not_saved {
            lines.push(
                "Not saved: the last changes are lost if Vigil or this computer restarts now"
                    .to_owned(),
            );
        }
        lines
    }
}

/// The part of a policy file that opens `chosen`, which are names in `week`.
///
/// # Errors
///
/// Returns a message for the user if one is not in the notes.
pub fn allow_snippet(week: &LearningWeek, chosen: &[String]) -> Result<String, String> {
    let mut entries = BTreeSet::new();
    for name in chosen {
        let wanted = normalize_domain(shown(name.trim()));
        let mut noted = week.sites.keys().chain(week.lookups.keys());
        let entry = noted.find(|entry| shown(entry) == wanted).ok_or_else(|| {
            format!(
                "{wanted} is not in the list. Run `vigil-daemon learning-week --show-private` to see every name in it"
            )
        })?;
        entries.insert(entry);
    }
    // An entry has only letters, digits and a few signs, so it needs no escaping.
    let entries = entries.iter().map(|entry| format!("  \"{entry}\",\n"));
    let entries = entries.collect::<String>();
    Ok(format!(
        "# For your ally. Add these to `allow` under [domains] in the policy, and sign it.\n[domains]\nallow = [\n{entries}]\n"
    ))
}

fn in_days(secs: u64) -> String {
    let (days, hours) = (secs / DAY_SECS, secs % DAY_SECS / 3_600);
    format!("{days} d {hours} h")
}

#[cfg(unix)]
mod socket {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::net::UnixListener;

    use super::LearningAnswer;
    use crate::dns_proxy::DnsProxy;
    use crate::usage_today::{ask, offer, serve_account};

    fn answer(proxy: &DnsProxy, may_read: bool) -> LearningAnswer {
        if !may_read {
            return LearningAnswer::Refused;
        }
        let week = proxy.learning().week();
        week.map_or(LearningAnswer::NoWeek, LearningAnswer::Week)
    }

    /// Listen at `path` and answer the account `name` as [`serve_learning`] does, once this computer knows it.
    pub async fn offer_learning(path: PathBuf, name: String, proxy: Arc<DnsProxy>) {
        let (listener, account) = offer(&path, &name, "learning-week").await;
        serve_learning(listener, account, proxy).await;
    }

    /// Tell everybody who connects what is noted then, if it is `account` or root. Runs until its task is aborted.
    pub async fn serve_learning(listener: UnixListener, account: u32, proxy: Arc<DnsProxy>) {
        serve_account(listener, account, |may_read| answer(&proxy, may_read)).await;
    }

    /// Ask the daemon that listens at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if no daemon answers there in time, or not as expected.
    pub async fn ask_learning(path: &Path) -> io::Result<LearningAnswer> {
        ask(path).await
    }
}

#[cfg(unix)]
pub use socket::{ask_learning, offer_learning, serve_learning};

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{StarterProfileKind, UnlistedSites, UnlistedSitesMode, build_starter_policy};

    const NOW: u64 = 1_797_600_000;
    const START: u64 = NOW + 7 * DAY_SECS;

    fn policy(starts_at: Option<u64>) -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, NOW, 30);
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: "a".repeat(64),
            starts_at,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        policy
    }

    fn notes() -> LearningNotes {
        let notes = LearningNotes::default();
        notes.follow_policy(&policy(Some(START)), NOW);
        notes
    }

    fn list(notes: &LearningNotes) -> LearningList {
        LearningList::new(&notes.week().expect("a week"), false)
    }

    fn names(noted: &[NotedName]) -> Vec<(&str, u32)> {
        noted.iter().map(|n| (n.name.as_str(), n.days)).collect()
    }

    #[test]
    fn a_site_counts_each_day_once_and_with_what_is_below_it() {
        let notes = notes();
        for (host, now) in [
            ("www.Shop.example.", NOW),
            ("shop.example", NOW + 60),
            ("cart.shop.example", NOW + DAY_SECS),
            ("other.example", NOW),
            ("sam.github.io", NOW),
            ("192.0.2.7", NOW),
        ] {
            notes.note_site(host, now);
        }
        for name in [
            "img.shop.example",
            "api.example",
            "github.io",
            "7.2.0.192.in-addr.arpa",
            "\u{1b}[2J.example",
            "",
        ] {
            notes.note_lookup(name, NOW);
        }
        let list = list(&notes);
        assert_eq!(
            names(&list.sites),
            [
                ("shop.example", 2),
                ("other.example", 1),
                ("sam.github.io", 1),
                ("192.0.2.7", 1)
            ]
        );
        assert_eq!(names(&list.lookups), [("api.example", 1), ("github.io", 1)]);
        // Anybody can have a site below this one.
        assert_eq!(list.lookups[1].allow, "github.io");
    }

    #[test]
    fn a_full_list_keeps_sites_before_lookups_and_counts_what_it_leaves_out() {
        let notes = notes();
        for i in 0..MAX_NAMES {
            notes.note_lookup(&format!("n{i}.example"), NOW);
        }
        for _ in 0..3 {
            notes.note_lookup("late.example", NOW);
        }
        notes.note_site("site.example", NOW);
        let list = list(&notes);
        assert_eq!(names(&list.sites), [("site.example", 1)]);
        assert_eq!(list.lookups.len(), MAX_NAMES - 1);
        assert_eq!(list.left_out, 2);
        assert!(list.lines(NOW).concat().contains("list is full: about 2"));
    }

    #[test]
    fn private_names_are_counted_and_named_only_if_asked_for() {
        let notes = notes();
        for host in [
            "www.paypal.com",
            "bitwarden.com",
            "mail.club.example",
            "shop.example",
        ] {
            notes.note_site(host, NOW);
        }
        let week = notes.week().expect("a week");
        let hidden = LearningList::new(&week, false);
        assert_eq!(
            (names(&hidden.sites), hidden.private_count),
            (vec![("shop.example", 1)], 3)
        );
        let text = hidden.lines(NOW).join("\n") + &serde_json::to_string(&hidden).expect("json");
        assert!(
            !["paypal", "bitwarden", "mail.club"]
                .iter()
                .any(|name| text.contains(name)),
            "{text}"
        );
        let lines = LearningList::new(&week, true).lines(NOW);
        assert!(lines.concat().contains("paypal.com"), "{lines:?}");
    }

    #[test]
    fn an_empty_list_with_a_gap_is_not_known_and_never_none() {
        let notes = notes();
        assert!(list(&notes).lines(NOW).contains(&"  none".to_owned()));
        for _ in 0..=LOOKS_WITHOUT_EXTENSION {
            notes.follow(None, true, NOW);
        }
        let list = list(&notes);
        assert!(!list.complete);
        let lines = list.lines(NOW).join("\n");
        assert!(
            lines.contains("not known") && !lines.contains("none"),
            "{lines}"
        );
    }

    #[test]
    fn chosen_names_become_a_part_of_a_policy_file() {
        let notes = notes();
        notes.note_site("www.shop.example", NOW);
        notes.note_lookup("github.io", NOW);
        let week = notes.week().expect("a week");
        let chosen = ["Shop.example".to_owned(), "github.io".to_owned()];
        let snippet = allow_snippet(&week, &chosen).expect("snippet");
        assert!(
            snippet.ends_with("allow = [\n  \"*.shop.example\",\n  \"github.io\",\n]\n"),
            "{snippet}"
        );
        let refused = allow_snippet(&week, &["never.example".to_owned()]);
        assert!(refused.expect_err("not noted").contains("not in the list"));
    }

    #[test]
    fn notes_survive_a_restart_and_end_with_the_policy_or_after_two_weeks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("store");
        let file = tmp.path().join("learning-week.json");
        let first = notes();
        first.note_site("shop.example", NOW);
        first.save(Some(&store), NOW, false).expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file).expect("file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let resume = |now: u64, up: u64| {
            let notes = LearningNotes::default();
            notes.resume(&store, &policy(Some(START)), now);
            notes.follow_policy(&policy(Some(START)), now);
            notes.follow(Some(up), false, now);
            notes
        };
        // The computer was off, or the daemon was.
        assert!(list(&resume(NOW + 5_000, 30)).complete);
        assert_eq!(
            list(&resume(NOW + 5_000, 4_000)).gaps,
            [Gap::NotRunning].into()
        );
        let again = resume(NOW + 60, 9_000);
        assert_eq!(names(&list(&again).sites), [("shop.example", 1)]);
        assert!(list(&again).complete);

        // Blocking has started. The list is still needed.
        again
            .save(Some(&store), START + KEPT_SECS - 1, false)
            .expect("save");
        assert!(again.week().is_some() && file.exists());
        again
            .save(Some(&store), START + KEPT_SECS, false)
            .expect("save");
        assert!(again.week().is_none() && !file.exists());

        let mut plain = policy(None);
        plain.unlisted_sites = None;
        first.follow_policy(&plain, NOW + 100);
        first.save(Some(&store), NOW + 100, false).expect("save");
        assert!(!file.exists());
    }

    #[test]
    fn the_ally_can_move_the_end_or_end_the_week_early_and_the_notes_stay() {
        let notes = notes();
        notes.note_site("shop.example", NOW);
        for start in [START + DAY_SECS, NOW + 600] {
            notes.follow_policy(&policy(Some(start)), NOW + 60);
            let list = list(&notes);
            assert_eq!(names(&list.sites), [("shop.example", 1)]);
            assert_eq!((list.starts_at, list.began_at), (start, NOW));
        }
        // Without a start, or with one that is past, blocking begins at once.
        for starts_at in [None, Some(NOW - DAY_SECS)] {
            let notes = LearningNotes::default();
            notes.follow_policy(&policy(Some(START)), NOW);
            notes.note_site("shop.example", NOW);
            for now in [NOW + 90, NOW + 120] {
                notes.follow_policy(&policy(starts_at), now);
            }
            let list = list(&notes);
            assert_eq!(names(&list.sites), [("shop.example", 1)]);
            assert_eq!(list.starts_at, NOW + 90);
            assert!(list.lines(NOW + 120)[0].starts_with("Blocking has started"));
        }
        // A week after that has another list.
        notes.follow_policy(&policy(Some(START)), NOW + 700);
        assert_eq!(list(&notes).sites, []);
    }

    #[test]
    fn a_failed_save_is_shown_and_tried_again() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("store");
        let notes = notes();
        notes.note_site("shop.example", NOW);
        // A directory in its place cannot be replaced by a file.
        let file = tmp.path().join("learning-week.json");
        std::fs::create_dir(&file).expect("mkdir");
        for _ in 0..2 {
            assert!(notes.save(Some(&store), NOW, false).is_err());
            let list = list(&notes);
            assert!(list.not_saved);
            assert!(list.lines(NOW).concat().contains("Not saved"));
        }
        std::fs::remove_dir(&file).expect("rmdir");
        notes.save(Some(&store), NOW, false).expect("save");
        assert!(!list(&notes).not_saved);
        let saved = store.learning_week().expect("read").expect("a week");
        assert_eq!(saved, notes.week().expect("a week"));
    }

    #[test]
    fn notes_that_are_gone_or_damaged_are_a_gap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("store");
        let resumed = |now| {
            let notes = LearningNotes::default();
            notes.resume(&store, &policy(Some(START)), now);
            notes.week().map(|week| week.gaps)
        };
        assert_eq!(resumed(NOW), Some([Gap::NotesLost].into()));
        // The device may have got this policy after the week.
        assert_eq!(resumed(START), None);
        std::fs::write(tmp.path().join("learning-week.json"), "{").expect("write");
        assert_eq!(resumed(START), Some([Gap::NotesLost].into()));
    }
}
