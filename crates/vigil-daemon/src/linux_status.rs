//! What `vigil-daemon status` says on Linux.
//!
//! The protected person may run the command too. So it names no website, no category and no key, and what an account may
//! not read stays unknown for it. Unknown is never shown as good news.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vigil_core::usage::local_day;
use vigil_core::{
    CategoryListState, CategoryReport, EnforcementConfig, PolicyBundle, UnnamedConnections,
};

use crate::state::{
    DaemonState, PauseState, StateError, read_exit_proof, read_release_proof, read_saved,
    uncounted_release,
};
use crate::status::saved_policy;
use crate::usage_today::duration;

/// Added to twice the time between two heartbeats, before the last one counts as late. A failed one is tried again within
/// this time.
const SPARE_SECS: u64 = 5 * 60;

const UNKNOWN: &str = "unknown";
const NOT_READABLE: &str = "unknown, because this account may not read it";
const LOOK_AT_LOG: &str = "Look for the reason in the log: sudo journalctl -u vigil-daemon -n 50";
const TELL_ALLY: &str = "Tell your ally what you see here.";

/// The signed rules that the device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// There are none yet.
    None,
    /// There are some, and their signature is not the ally's.
    Invalid,
    /// Signed by the ally.
    Version(u64),
}

/// What is known about a device that is set up and not released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The rules.
    pub rules: Rules,
    /// When the server last confirmed a heartbeat, by the clock of the device (Unix seconds).
    pub heartbeat_at: Option<u64>,
    /// How often the rules ask for a heartbeat.
    pub heartbeat_interval_secs: u64,
    /// How many denied categories nothing blocks, or only in part. `None` if that is unknown.
    pub category_gaps: Option<usize>,
    /// Whether blocking was paused when the daemon last looked. It counts only while the daemon runs.
    pub pause: PauseState,
    /// The connections since the last report that no lookup explains. `None` if that is unknown.
    pub connections: Option<UnnamedConnections>,
}

impl Enrolled {
    /// What the daemon itself or its saved state says, with the policy whose signature was checked.
    #[must_use]
    pub fn new(
        rules: Rules,
        policy: Option<&PolicyBundle>,
        heartbeat_at: Option<u64>,
        categories: Option<&CategoryReport>,
        pause: PauseState,
        connections: Option<UnnamedConnections>,
    ) -> Self {
        let current = categories
            .filter(|report| policy.is_some_and(|p| p.policy_version == report.policy_version));
        Self {
            rules,
            heartbeat_at,
            heartbeat_interval_secs: policy.map_or_else(
                || EnforcementConfig::default().heartbeat_interval_sec,
                |policy| policy.enforcement.heartbeat_interval_sec,
            ),
            category_gaps: current.and_then(category_gaps),
            pause,
            connections,
        }
    }

    fn saved(state: &DaemonState) -> Self {
        let policy = saved_policy(state);
        let rules = match (&policy, &state.policy) {
            (Some(policy), _) => Rules::Version(policy.policy_version),
            (None, Some(_)) => Rules::Invalid,
            (None, None) => Rules::None,
        };
        let categories = state.categories_reported.as_ref();
        Self::new(
            rules,
            policy.as_ref(),
            state.last_heartbeat_ack_at,
            categories,
            state.pause,
            state.connection_count.so_far().cloned(),
        )
    }
}

fn category_gaps(report: &CategoryReport) -> Option<usize> {
    if report.list == CategoryListState::Unusable {
        return None;
    }
    let incomplete = report.incomplete.iter().flatten();
    let gaps: BTreeSet<&String> = report.not_blocked.iter().chain(incomplete).collect();
    Some(gaps.len())
}

/// Why the saved state says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// The account may not read it.
    NotAllowed,
    /// A newer version of Vigil wrote it.
    Newer,
    /// It is damaged, or the disk is.
    Damaged,
}

impl From<&StateError> for Unreadable {
    fn from(err: &StateError) -> Self {
        match err {
            StateError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied => {
                Self::NotAllowed
            }
            StateError::NewerFormat { .. } => Self::Newer,
            _ => Self::Damaged,
        }
    }
}

/// What the state directory says about this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Device {
    /// It cannot be read.
    Unreadable(Unreadable),
    /// There is no device and no release.
    NotSetUp,
    /// The device is set up and not released.
    Enrolled(Enrolled),
    /// A release ended Vigil. The server has not taken the report yet.
    Reporting,
    /// A release ended Vigil, and the report was delivered.
    Released,
    /// A release ended Vigil, and the server did not count it. The key and the state may be kept in a file.
    NotCounted(Option<PathBuf>),
    /// There is no device, and a release that does not pass the check.
    InvalidRelease,
}

impl Device {
    /// Read the state directory of the daemon. It changes nothing there.
    #[must_use]
    pub fn read(state_dir: &Path) -> Self {
        match read_saved(state_dir) {
            Err(err) => return Self::Unreadable(Unreadable::from(&err)),
            Ok(Some(state)) if state.released && state.release_not_counted => {
                return Self::NotCounted(None);
            }
            Ok(Some(state)) if state.released => return Self::Reporting,
            Ok(Some(state)) => return Self::Enrolled(Enrolled::saved(&state)),
            Ok(None) => {}
        }
        if let Some(kept) = uncounted_release(state_dir) {
            return Self::NotCounted(Some(kept));
        }
        let release = read_release_proof(state_dir);
        let release = release.map(|proof| proof.map(|proof| proof.verify().is_ok()));
        // Root's record of the device is not for everybody to read. `restore-system` compares the proof with it.
        let exit = read_exit_proof(state_dir);
        let exit = exit.map(|proof| proof.map(|proof| proof.verify(None).is_ok()));
        match (release, exit) {
            (Err(err), _) | (_, Err(err)) if Unreadable::from(&err) == Unreadable::NotAllowed => {
                Self::Unreadable(Unreadable::NotAllowed)
            }
            (Ok(None), Ok(None)) => Self::NotSetUp,
            (Ok(Some(true)), Ok(None | Some(true))) | (Ok(None), Ok(Some(true))) => Self::Released,
            _ => Self::InvalidRelease,
        }
    }
}

/// Where the lookups of this computer go. Every account can read that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolver {
    /// Nobody could tell.
    Unknown,
    /// To the address where Vigil answers, perhaps among others.
    Vigil,
    /// To other addresses only.
    Elsewhere,
}

impl Resolver {
    /// Read `resolv_conf`. Vigil answers at `vigil`.
    #[must_use]
    pub fn read(resolv_conf: &Path, vigil: SocketAddr) -> Self {
        fs::read_to_string(resolv_conf).map_or(Self::Unknown, |text| Self::of(&text, vigil.ip()))
    }

    fn of(text: &str, vigil: IpAddr) -> Self {
        let servers = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next())
        });
        let mut found = Self::Unknown;
        for server in servers {
            // An address with a zone, as in `fe80::1%eth0`, is never the one of Vigil.
            let address = server.map(|s| s.split('%').next().unwrap_or(s).parse::<IpAddr>());
            match address {
                Some(Ok(ip)) if ip == vigil || (vigil.is_unspecified() && ip.is_loopback()) => {
                    return Self::Vigil;
                }
                Some(Ok(_)) => found = Self::Elsewhere,
                _ => return Self::Unknown,
            }
        }
        found
    }
}

/// Everything that was found out. `None` means unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings {
    /// The time now (Unix seconds).
    pub now: u64,
    /// What `systemctl is-active` says about the service.
    pub service_state: Option<String>,
    /// Where a lookup was sent.
    pub lookup_addr: Option<SocketAddr>,
    /// Whether it was answered.
    pub lookups_answered: Option<bool>,
    /// What the state directory says.
    pub device: Device,
    /// The last confirmed heartbeat as the running daemon tells it, for an account that may not read the state.
    pub heartbeat_from_daemon: Option<u64>,
    /// Whether blocking is paused, as the running daemon tells it.
    pub pause_from_daemon: PauseState,
    /// Where the lookups of this computer go.
    pub resolver: Resolver,
    /// Minutes that local time is ahead of UTC.
    pub utc_offset_min: Option<i32>,
    /// Whether the daemon found its firewall rules in force at its last check.
    pub firewall_enforced: Option<bool>,
}

/// The answer in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The service runs, lookups are answered, there are rules, and the server hears from the device.
    Working,
    /// Something is wrong.
    Attention,
    /// Nothing is known to be wrong, but not everything could be found out.
    Unknown,
    /// This computer has not joined Vigil.
    NotSetUp,
    /// The key holders released this computer, or its person left alone.
    Released,
}

/// What is known about a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStatus {
    /// Nobody could tell.
    Unknown,
    /// The computer was not released.
    None,
    /// The computer was released, and the server is still to be told.
    Reporting,
    /// The computer was released, and the report was delivered.
    Reported,
    /// The computer was released, and the server did not count it.
    NotCounted,
}

/// The report, as `--json` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxStatusReport {
    /// `linux`.
    pub platform: String,
    /// The answer in one word.
    pub state: Verdict,
    /// The answer in one sentence.
    pub summary: String,
    /// When this was found out (Unix seconds).
    pub checked_at: u64,
    /// What `systemctl is-active` says about the service.
    pub service_state: Option<String>,
    /// Where a lookup was sent.
    pub lookup_addr: Option<SocketAddr>,
    /// Whether it was answered.
    pub lookups_answered: Option<bool>,
    /// Version of the rules.
    pub policy_version: Option<u64>,
    /// When the server last confirmed a heartbeat, by the clock of the device (Unix seconds).
    pub last_heartbeat_ack_at: Option<u64>,
    /// How long ago that was.
    pub last_heartbeat_ack_age_secs: Option<u64>,
    /// How many denied categories nothing blocks, or only in part.
    pub category_gaps: Option<usize>,
    /// Whether the daemon found its firewall rules in force at its last check.
    pub firewall_enforced: Option<bool>,
    /// How many TCP connections went to addresses that no allowed lookup gave, since `unnamed_since`. `None` if that is
    /// unknown.
    #[serde(default)]
    pub unnamed_connections: Option<u64>,
    /// The same for UDP.
    #[serde(default)]
    pub unnamed_udp: Option<u64>,
    /// When that count began (Unix seconds).
    #[serde(default)]
    pub unnamed_since: Option<u64>,
    /// For how many seconds since then nobody counted, if it was five minutes or more.
    #[serde(default)]
    pub unnamed_not_counted_secs: Option<u64>,
    /// Whether an ally paused blocking.
    pub paused: Option<bool>,
    /// When the pause ends (Unix seconds).
    pub paused_until: Option<u64>,
    /// What is known about a release.
    pub release: ReleaseStatus,
    /// Address of the console, if it was given.
    pub portal_url: Option<String>,
    /// What is wrong.
    pub issues: Vec<String>,
    /// What to do, in this order.
    pub next_steps: Vec<String>,
    /// The lines between the summary and the issues.
    #[serde(skip)]
    lines: Vec<String>,
}

/// Problems and what to do about them, each step once.
#[derive(Default)]
struct Advice {
    issues: Vec<String>,
    steps: Vec<String>,
}

impl Advice {
    fn issue(&mut self, issue: &str, steps: &[&str]) {
        self.issues.push(issue.to_owned());
        self.steps(steps);
    }

    fn steps(&mut self, steps: &[&str]) {
        for step in steps {
            if !self.steps.iter().any(|known| known == step) {
                self.steps.push((*step).to_owned());
            }
        }
    }
}

impl Findings {
    fn runs(&self) -> Option<bool> {
        match self.service_state.as_deref()? {
            "active" => Some(true),
            "inactive" | "failed" | "activating" | "deactivating" | "reloading" => Some(false),
            _ => None,
        }
    }

    const fn enrolled(&self) -> Option<&Enrolled> {
        match &self.device {
            Device::Enrolled(enrolled) => Some(enrolled),
            _ => None,
        }
    }

    fn heartbeat_at(&self) -> Option<u64> {
        match &self.device {
            Device::Enrolled(enrolled) => enrolled.heartbeat_at,
            Device::Unreadable(_) => self.heartbeat_from_daemon,
            _ => None,
        }
    }

    /// What the daemon saved counts only while it runs. An end that is over is one that nobody has noted yet, or this
    /// clock is wrong.
    fn pause(&self) -> PauseState {
        let saved = self
            .enrolled()
            .filter(|_| self.runs() == Some(true))
            .map_or(PauseState::Unknown, |enrolled| enrolled.pause);
        let pause = match saved {
            PauseState::Unknown => self.pause_from_daemon,
            known => known,
        };
        match pause {
            PauseState::Until(until) if until < self.now => PauseState::Unknown,
            pause => pause,
        }
    }

    /// `None` also while the service does not run, because nobody counts then.
    fn connections(&self) -> Option<&UnnamedConnections> {
        let enrolled = self.enrolled().filter(|_| self.runs() != Some(false))?;
        enrolled.connections.as_ref()
    }

    /// The end of a pause, such as `until 14:35`.
    fn pause_end(&self) -> Option<String> {
        let PauseState::Until(until) = self.pause() else {
            return None;
        };
        let time = self.utc_offset_min.and_then(|offset| {
            let day = match local_day(until, offset) - local_day(self.now, offset) {
                0 => "",
                1 => "tomorrow at ",
                _ => return None,
            };
            let minute = i64::try_from(until / 60).ok()? + i64::from(offset);
            let (hour, minute) = (minute.div_euclid(60).rem_euclid(24), minute.rem_euclid(60));
            Some(format!("until {day}{hour:02}:{minute:02}"))
        });
        Some(time.unwrap_or_else(|| format!("for another {}", duration(until - self.now))))
    }

    /// Whether nothing that this account sees says that the computer is set up now. A computer that is looks the same if
    /// somebody stopped the service and changed the resolver.
    fn may_have_no_device(&self) -> bool {
        self.device == Device::Unreadable(Unreadable::NotAllowed)
            && self.service_state.as_deref() == Some("inactive")
            && self.lookups_answered == Some(false)
            && self.resolver == Resolver::Elsewhere
    }

    /// `None` if there was none, or if it is after the present, so that its age cannot be trusted.
    fn heartbeat_age(&self) -> Option<u64> {
        self.now.checked_sub(self.heartbeat_at()?)
    }

    fn heartbeat_is_late(&self) -> Option<bool> {
        let interval = self.enrolled().map_or_else(
            || EnforcementConfig::default().heartbeat_interval_sec,
            |enrolled| enrolled.heartbeat_interval_secs,
        );
        let late_after = interval.saturating_mul(2).saturating_add(SPARE_SECS);
        self.heartbeat_age().map(|age| age > late_after)
    }

    const fn release(&self) -> ReleaseStatus {
        match self.device {
            Device::Unreadable(_) | Device::InvalidRelease => ReleaseStatus::Unknown,
            Device::NotSetUp | Device::Enrolled(_) => ReleaseStatus::None,
            Device::Reporting => ReleaseStatus::Reporting,
            Device::Released => ReleaseStatus::Reported,
            Device::NotCounted(_) => ReleaseStatus::NotCounted,
        }
    }

    /// The report for these findings.
    #[must_use]
    pub fn report(self, portal_url: Option<String>) -> LinuxStatusReport {
        let mut advice = Advice::default();
        let (state, summary) = match &self.device {
            Device::NotSetUp => self.not_set_up(&mut advice),
            Device::Reporting | Device::Released | Device::NotCounted(_) => {
                self.released(&mut advice)
            }
            Device::Enrolled(_) | Device::Unreadable(_) | Device::InvalidRelease => {
                self.protected(&mut advice)
            }
        };
        let enrolled = self.enrolled();
        let (paused, paused_until) = match self.pause() {
            PauseState::Unknown => (None, None),
            PauseState::None => (Some(false), None),
            PauseState::Until(until) => (Some(true), Some(until)),
        };
        let connections = self.connections();
        LinuxStatusReport {
            unnamed_connections: connections.map(UnnamedConnections::connections),
            unnamed_udp: connections.map(UnnamedConnections::udp),
            unnamed_since: connections.and_then(UnnamedConnections::since),
            unnamed_not_counted_secs: connections.and_then(UnnamedConnections::not_counted_secs),
            paused,
            paused_until,
            platform: "linux".to_owned(),
            state,
            summary,
            checked_at: self.now,
            policy_version: enrolled.and_then(|enrolled| match enrolled.rules {
                Rules::Version(version) => Some(version),
                _ => None,
            }),
            last_heartbeat_ack_at: self.heartbeat_at(),
            last_heartbeat_ack_age_secs: self.heartbeat_age(),
            category_gaps: enrolled.and_then(|enrolled| enrolled.category_gaps),
            release: self.release(),
            portal_url,
            issues: advice.issues,
            next_steps: advice.steps,
            lines: self.lines(),
            lookup_addr: self.lookup_addr,
            lookups_answered: self.lookups_answered,
            firewall_enforced: self.firewall_enforced,
            service_state: self.service_state,
        }
    }

    fn not_set_up(&self, advice: &mut Advice) -> (Verdict, String) {
        advice.steps(&[
            "To set it up, your ally saves the settings for this computer in the console. Then run: sudo vigil-daemon \
             set-up setup.vigil",
            "If this computer was set up before, what Vigil saved here is gone. Tell your ally, and do not set it up \
             again without them.",
        ]);
        if self.runs() == Some(true) || self.service_state.as_deref() == Some("activating") {
            advice.issue(
                "The service was started, but this computer has not joined Vigil",
                &[LOOK_AT_LOG],
            );
        }
        let summary = "This computer is not set up with Vigil. Vigil protects nothing here";
        (Verdict::NotSetUp, summary.to_owned())
    }

    fn released(&self, advice: &mut Advice) -> (Verdict, String) {
        match &self.device {
            Device::NotCounted(kept) => {
                advice.issue(
                    "Vigil has ended here, but the server did not count the release, so your ally sees this computer as tampered with",
                    &["Tell your ally that this computer was released and that the server did not count it."],
                );
                if let Some(kept) = kept {
                    advice.steps(&[&format!(
                        "Keep the file {} until you and your ally have settled this. It holds the key of this computer, \
                         so do not send it to anybody.",
                        kept.display()
                    )]);
                }
            }
            Device::Reporting => {
                advice.issue(
                    "The server has not confirmed yet that it knows of the release",
                    &["Leave the computer on and connected to the internet, then run this command again."],
                );
                if self.runs() != Some(true) {
                    advice.steps(&[
                        "If the service does not run, start it, so that it can report the release: sudo systemctl start \
                         vigil-daemon",
                    ]);
                }
            }
            _ => {}
        }
        if self.service_state.as_deref() == Some("failed") {
            advice.issue(
                "The service ended with an error, so some settings of the system may not be restored",
                &[
                    LOOK_AT_LOG,
                    "Once you have changed what the log names, run: sudo vigil-daemon restore-system",
                ],
            );
        }
        let summary = "This computer was released. Vigil no longer protects it";
        (Verdict::Released, summary.to_owned())
    }

    fn protected(&self, advice: &mut Advice) -> (Verdict, String) {
        self.check_state(advice);
        if self.may_have_no_device() {
            advice.steps(&["Tell your ally if you did not expect this."]);
            let summary = "Vigil does not run here. This computer may not be set up with Vigil, or it may have been \
                           released. An administrator can find out. If neither is so, Vigil does not protect it now, and \
                           your ally may be told that it is silent";
            return (Verdict::Unknown, summary.to_owned());
        }
        self.check_service(advice);
        self.check_lookups(advice);
        self.check_heartbeat(advice);
        if self.firewall_enforced == Some(false) {
            advice.issue(
                "The firewall rules were missing or changed when Vigil last looked. It tries to put them back",
                &["Run this command again in a few minutes.", TELL_ALLY],
            );
        }
        if self.enrolled().and_then(|e| e.category_gaps) > Some(0) {
            advice.issue(
                "Some kinds of websites that the rules deny are not blocked, or only in part",
                &["Ask your ally to look at this computer in the console, which names them."],
            );
        }

        if !advice.issues.is_empty() {
            let summary = match advice.issues.len() {
                1 => "Something is wrong with Vigil on this computer".to_owned(),
                count => format!("{count} things are wrong with Vigil on this computer"),
            };
            let summary = match self.pause_end() {
                Some(end) => format!("{summary}. Apart from that, an ally paused blocking {end}"),
                None => summary,
            };
            return (Verdict::Attention, summary);
        }
        let rules_known = self
            .enrolled()
            .is_some_and(|enrolled| matches!(enrolled.rules, Rules::Version(_)));
        let all_known = self.runs() == Some(true)
            && self.lookups_answered == Some(true)
            && self.heartbeat_is_late() == Some(false)
            && rules_known;
        if let Some(end) = self.pause_end() {
            let paused = format!("An ally paused blocking on this computer {end}");
            return if all_known {
                let summary = format!(
                    "{paused}. Vigil works apart from that, and reports to the server go on"
                );
                (Verdict::Working, summary)
            } else {
                let summary = format!(
                    "{paused}. Reports go on. Not everything could be checked. See what is unknown below"
                );
                (Verdict::Unknown, summary)
            };
        }
        if all_known {
            let summary = "Vigil works on this computer: it runs, answers lookups, has rules, and the server hears from it";
            return (Verdict::Working, summary.to_owned());
        }
        let summary =
            "No problem was found, but not everything could be checked. See what is unknown below";
        (Verdict::Unknown, summary.to_owned())
    }

    fn check_state(&self, advice: &mut Advice) {
        match &self.device {
            Device::Unreadable(Unreadable::NotAllowed) => advice.steps(&[
                "To see the rest, an administrator has to run: sudo vigil-daemon status. That is usually your ally.",
            ]),
            Device::Unreadable(Unreadable::Newer) => advice.issue(
                "What Vigil saved here is from a newer version than this program",
                &[
                    "Install the newer version of Vigil again. Do not delete what is in /var/lib/vigil.",
                    TELL_ALLY,
                ],
            ),
            Device::Unreadable(Unreadable::Damaged) => advice.issue(
                "What Vigil saved on this computer cannot be read, so Vigil may not start again",
                &[
                    "Do not delete what is in /var/lib/vigil. Without it, this computer has to join again as a new one.",
                    TELL_ALLY,
                    LOOK_AT_LOG,
                ],
            ),
            Device::InvalidRelease => advice.issue(
                "There is a release here that does not pass the check, and no device. Vigil protects nothing here",
                &[TELL_ALLY, LOOK_AT_LOG],
            ),
            Device::Enrolled(enrolled) => match enrolled.rules {
                Rules::None => advice.issue(
                    "This computer has no rules yet",
                    &["Ask your ally to sign and publish the rules in the console."],
                ),
                Rules::Invalid => advice.issue(
                    "The rules that are saved here do not have the right signature",
                    &[TELL_ALLY, LOOK_AT_LOG],
                ),
                Rules::Version(_) => {}
            },
            _ => {}
        }
    }

    fn check_service(&self, advice: &mut Advice) {
        let start =
            "Start the service: sudo systemctl start vigil-daemon. Then run this command again.";
        match self.service_state.as_deref() {
            Some("inactive" | "deactivating") => advice.issue(
                "The service of Vigil is stopped, so your ally may be told that this computer is silent",
                &[start, LOOK_AT_LOG, TELL_ALLY],
            ),
            Some("failed") => advice.issue(
                "The service of Vigil stopped with an error, so your ally may be told that this computer is silent",
                &[LOOK_AT_LOG, start, TELL_ALLY],
            ),
            Some("activating" | "reloading") => advice.issue(
                "The service of Vigil is starting. If this stays so, it fails again and again",
                &["Wait a minute, then run this command again.", LOOK_AT_LOG],
            ),
            _ => {}
        }
    }

    fn check_lookups(&self, advice: &mut Advice) {
        match (self.lookups_answered, self.runs()) {
            (Some(false), Some(true)) => advice.issue(
                "Lookups are not answered, so websites may not open",
                &[
                    "Check that the computer is connected to the internet. Without a connection Vigil cannot answer.",
                    LOOK_AT_LOG,
                ],
            ),
            (Some(false), _) => advice.issue(
                "Lookups are not answered, so websites may not open",
                &["Websites open again once the service runs."],
            ),
            (Some(true), _) if matches!(self.service_state.as_deref(), Some("inactive" | "failed")) => advice.issue(
                "Something answers lookups although the service of Vigil does not run",
                &[TELL_ALLY],
            ),
            _ => {}
        }
    }

    fn check_heartbeat(&self, advice: &mut Advice) {
        let wait = "If the computer was just started or woken up, wait a few minutes and run this command again.";
        let connection =
            "Check that the computer is connected to the internet and that your server runs.";
        if self.heartbeat_is_late() == Some(true) {
            advice.issue(
                "The server has not confirmed a report for a while, so your ally may be told that this computer is silent",
                &[wait, connection, LOOK_AT_LOG, TELL_ALLY],
            );
        } else if self.heartbeat_at().is_some() && self.heartbeat_age().is_none() {
            advice.issue(
                "The last confirmed report has a time that is still to come, so the clock of this computer is or was wrong",
                &["Check the date and the time of this computer."],
            );
        } else if self.enrolled().is_some_and(|e| e.heartbeat_at.is_none()) {
            advice.steps(&[wait, connection]);
        }
    }

    fn lines(&self) -> Vec<String> {
        let ended = matches!(
            self.device,
            Device::Reporting | Device::Released | Device::NotCounted(_)
        );
        let set_up = match &self.device {
            Device::Unreadable(Unreadable::NotAllowed) => NOT_READABLE,
            Device::Unreadable(_) => UNKNOWN,
            Device::Enrolled(_) => "yes",
            _ => "no",
        };
        let service = match self.service_state.as_deref() {
            Some("active") => "running",
            Some("activating" | "reloading") => "starting",
            Some("deactivating") => "stopping",
            Some("inactive") => "stopped",
            Some("failed") => "stopped with an error",
            _ => UNKNOWN,
        };
        let lookups = match self.lookups_answered {
            Some(true) => "answered",
            Some(false) if ended => "not answered by Vigil, as is right after a release",
            Some(false) => "not answered",
            None => UNKNOWN,
        };
        let at = self
            .lookup_addr
            .map_or_else(String::new, |addr| format!(" at {addr}"));
        let released = match self.release() {
            ReleaseStatus::Unknown if set_up == NOT_READABLE => NOT_READABLE,
            ReleaseStatus::Unknown => UNKNOWN,
            ReleaseStatus::None => "no",
            ReleaseStatus::Reporting => "yes, and the server is still to be told",
            ReleaseStatus::Reported => "yes, and the server was told",
            ReleaseStatus::NotCounted => "yes, but the server did not count it",
        };
        let mut lines = vec![
            "Platform: linux".to_owned(),
            format!("Set up: {set_up}"),
            format!("Released: {released}"),
            format!("Service: {service}"),
            format!("Lookups{at}: {lookups}"),
        ];
        if !matches!(self.device, Device::Enrolled(_) | Device::Unreadable(_)) {
            return lines;
        }
        let firewall = match self.firewall_enforced {
            Some(true) => "in force when Vigil last looked",
            Some(false) => "missing or changed when Vigil last looked",
            None => UNKNOWN,
        };
        lines.extend([
            format!("Rules: {}", self.rules()),
            format!("Pause: {}", self.pause_line()),
            format!(
                "Last report that the server confirmed: {}",
                self.heartbeat()
            ),
            format!("Firewall rules: {firewall}"),
            format!("Denied kinds of websites: {}", self.categories()),
            format!(
                "Connections that no lookup explains: {}",
                self.connections_line()
            ),
            "Protection level: unknown here. Your ally sees it in the console".to_owned(),
        ]);
        lines
    }

    fn rules(&self) -> String {
        match (&self.device, self.runs()) {
            (Device::Unreadable(Unreadable::NotAllowed), _) => NOT_READABLE.to_owned(),
            (Device::Enrolled(enrolled), runs) => match (enrolled.rules, runs) {
                (Rules::Version(version), Some(true)) => format!("version {version}, in force"),
                (Rules::Version(version), Some(false)) => {
                    format!("version {version} is saved, but the service does not run")
                }
                (Rules::Version(version), None) => {
                    format!("version {version} is saved. Whether it is in force is unknown")
                }
                (Rules::None, _) => "none yet".to_owned(),
                (Rules::Invalid, _) => "unknown, because the signature is wrong".to_owned(),
            },
            _ => UNKNOWN.to_owned(),
        }
    }

    fn pause_line(&self) -> String {
        match (self.pause(), &self.device) {
            (PauseState::None, _) => "none".to_owned(),
            (PauseState::Until(_), _) => {
                let end = self.pause_end().unwrap_or_default();
                format!("an ally paused blocking {end}")
            }
            (PauseState::Unknown, Device::Unreadable(Unreadable::NotAllowed)) => {
                format!("{NOT_READABLE}. The console shows a pause")
            }
            (PauseState::Unknown, _) => format!("{UNKNOWN}. The console shows a pause"),
        }
    }

    fn heartbeat(&self) -> String {
        match (self.heartbeat_age(), self.heartbeat_at(), &self.device) {
            (Some(age), ..) if age < 60 => "less than a minute ago".to_owned(),
            (Some(age), ..) => format!("{} ago", duration(age)),
            (None, Some(_), _) => "unknown, because its time is still to come".to_owned(),
            (None, None, Device::Enrolled(_)) => "unknown, because none is noted here".to_owned(),
            (None, None, Device::Unreadable(Unreadable::NotAllowed)) => NOT_READABLE.to_owned(),
            (None, None, _) => UNKNOWN.to_owned(),
        }
    }

    fn connections_line(&self) -> String {
        let Some(count) = self.connections() else {
            return match self.device {
                Device::Unreadable(Unreadable::NotAllowed) => NOT_READABLE.to_owned(),
                _ => UNKNOWN.to_owned(),
            };
        };
        let numbers = format!("{} and {} over UDP", count.connections(), count.udp());
        let since = count.since().and_then(|since| self.now.checked_sub(since));
        let since = since.map_or_else(String::new, |secs| {
            format!(" in the last {}", duration(secs))
        });
        let missed = count.not_counted_secs().map_or_else(String::new, |secs| {
            format!(". Nobody counted for {} of that", duration(secs))
        });
        format!("{numbers}{since}{missed}")
    }

    fn categories(&self) -> String {
        match (&self.device, self.enrolled().and_then(|e| e.category_gaps)) {
            (_, Some(0)) => "no gap was found".to_owned(),
            (_, Some(gaps)) => format!("{gaps} not blocked, or only in part"),
            (Device::Unreadable(Unreadable::NotAllowed), None) => NOT_READABLE.to_owned(),
            (_, None) => UNKNOWN.to_owned(),
        }
    }
}

impl LinuxStatusReport {
    /// The report as text.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = vec![format!("{}.", self.summary), String::new()];
        text.extend(self.lines.iter().cloned());
        text.extend(self.portal_url.iter().map(|url| format!("Console: {url}")));
        if !self.issues.is_empty() {
            text.extend([String::new(), "What is wrong:".to_owned()]);
            text.extend(self.issues.iter().map(|issue| format!("  - {issue}.")));
        }
        if !self.next_steps.is_empty() {
            text.extend([String::new(), "What to do:".to_owned()]);
            let steps = self.next_steps.iter().enumerate();
            text.extend(steps.map(|(index, step)| format!("  {}. {step}", index + 1)));
        }
        text.join("\n")
    }
}

/// What a file of `run --status-file` says about the firewall rules at `now`. An old one says nothing.
#[must_use]
pub fn firewall_in_snapshot(json: &str, now: u64) -> Option<bool> {
    let snapshot: LinuxStatusReport = serde_json::from_str(json).ok()?;
    let interval = EnforcementConfig::default().heartbeat_interval_sec;
    let age = now.checked_sub(snapshot.checked_at)?;
    snapshot
        .firewall_enforced
        .filter(|_| age <= interval * 2 + SPARE_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_600_000; // 13:20 UTC

    fn paused(until: u64, utc_offset_min: Option<i32>) -> Findings {
        Findings {
            now: NOW,
            service_state: None,
            lookup_addr: None,
            lookups_answered: None,
            device: Device::Unreadable(Unreadable::NotAllowed),
            heartbeat_from_daemon: None,
            pause_from_daemon: PauseState::Until(until),
            resolver: Resolver::Unknown,
            utc_offset_min,
            firewall_enforced: None,
        }
    }

    #[test]
    fn the_end_of_a_pause_is_a_local_time_if_that_is_known() {
        let end = |until, offset| paused(until, offset).pause_end();
        let midnight = NOW - NOW % 86_400;
        assert_eq!(
            end(midnight + 86_340, Some(0)).as_deref(),
            Some("until 23:59")
        );
        assert_eq!(
            end(midnight + 86_340, Some(60)).as_deref(),
            Some("until tomorrow at 00:59")
        );
        assert_eq!(
            end(midnight + 86_340, Some(-210)).as_deref(),
            Some("until 20:29")
        );
        assert_eq!(end(NOW + 900, None).as_deref(), Some("for another 15 min"));
        assert_eq!(
            end(NOW + 3 * 86_400, Some(0)).as_deref(),
            Some("for another 72 h 00 min")
        );
        assert_eq!(end(NOW - 1, Some(0)), None);
        assert_eq!(paused(NOW - 1, None).pause(), PauseState::Unknown);
    }

    #[test]
    fn the_number_of_connections_is_known_or_said_to_be_unknown() {
        let findings = |service: Option<&str>, connections| Findings {
            service_state: service.map(str::to_owned),
            device: Device::Enrolled(Enrolled::new(
                Rules::None,
                None,
                None,
                None,
                PauseState::None,
                connections,
            )),
            ..paused(NOW, None)
        };
        let mut count = UnnamedConnections::default();
        count.count(3, 40, None, NOW - 7_200);
        let line = |findings: Findings| {
            let text = findings.report(None).text();
            let line = text.lines().find_map(|line| {
                line.strip_prefix("Connections that no lookup explains: ")
                    .map(str::to_owned)
            });
            line.expect("line")
        };
        let known = findings(Some("active"), Some(count.clone()));
        let report = known.clone().report(None);
        assert_eq!(report.unnamed_connections, Some(3));
        assert_eq!(report.unnamed_udp, Some(40));
        assert_eq!(report.unnamed_since, Some(NOW - 7_200));
        assert_eq!(line(known), "3 and 40 over UDP in the last 2 h 00 min");
        count.miss(600);
        assert_eq!(
            line(findings(None, Some(count.clone()))),
            "3 and 40 over UDP in the last 2 h 00 min. Nobody counted for 10 min of that"
        );
        for unknown in [
            findings(Some("active"), None),
            findings(Some("inactive"), Some(count)),
        ] {
            assert_eq!(unknown.clone().report(None).unnamed_connections, None);
            assert_eq!(line(unknown), UNKNOWN);
        }
        assert_eq!(line(paused(NOW, None)), NOT_READABLE);
    }

    #[test]
    fn only_a_resolver_that_names_other_addresses_leads_elsewhere() {
        let vigil = "127.0.0.1".parse().expect("address");
        for (text, resolver) in [
            ("nameserver 192.0.2.1\n", Resolver::Elsewhere),
            (
                "# nameserver 127.0.0.1\nnameserver fe80::1%eth0\n",
                Resolver::Elsewhere,
            ),
            ("nameserver 127.0.0.1\noptions edns0\n", Resolver::Vigil),
            (
                "nameserver 192.0.2.1\nnameserver 127.0.0.1\n",
                Resolver::Vigil,
            ),
            ("", Resolver::Unknown),
            ("nameserver\n", Resolver::Unknown),
            ("nameserver 192.0.2.1\nnameserver here\n", Resolver::Unknown),
        ] {
            assert_eq!(Resolver::of(text, vigil), resolver);
        }
        let any = "0.0.0.0".parse().expect("address");
        assert_eq!(Resolver::of("nameserver 127.0.0.1", any), Resolver::Vigil);
    }
}
