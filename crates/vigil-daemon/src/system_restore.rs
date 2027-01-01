//! Puts back the settings of a Linux system after its device was released, or after its person left alone.
//!
//! The daemon has too few rights for this, so root runs it: the systemd unit after the daemon ended, or a person
//! with `vigil-daemon restore-system`. It does nothing without a release or a finished exit that the device verified, and
//! checks that again itself. The files it may change are fixed. One that somebody edited is left alone and reported.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::Value;
use vigil_core::{ExitEvidence, ReleaseError, SoloExitError, SoloExitProof};

#[cfg(target_os = "linux")]
use crate::dns_leftovers;
use crate::enrolled_device::{self, DEVICE_RECORD};
#[cfg(target_os = "linux")]
use crate::extension_setup::EXTENSION_FILES;
#[cfg(target_os = "linux")]
use crate::firewall::FirewallBackend;
use crate::state::{
    ReleaseProof, SavedEnd, StateError, holds_device, read_exit_proof, read_release_proof,
    read_unreported_end,
};
#[cfg(target_os = "linux")]
use crate::templates::{
    CHROMIUM_BROWSERS, EARLIER_POLKIT_RULES, FIREFOX_BROWSERS, FLATPAK_BROWSERS,
    POLKIT_RULE_TEMPLATE, SearchEngine, earlier_firefox_policies, firefox_policy,
};

/// Where every release and every exit is recorded, one JSON object in a line. Purging the package keeps it.
pub const RELEASE_LOG: &str = "/var/log/vigil-releases.jsonl";

#[cfg(target_os = "linux")]
pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Where the Linux guide keeps the resolver settings from before Vigil.
#[cfg(target_os = "linux")]
pub const RESOLV_CONF_BEFORE: &str = "/etc/vigil/resolv.conf.before";

/// Added to the name of a Firefox policy that was there before Vigil's.
#[cfg(target_os = "linux")]
const BEFORE_SUFFIX: &str = ".before-vigil";

/// The resolver settings of the Linux guide.
#[cfg(target_os = "linux")]
pub(crate) const VIGIL_RESOLV_CONF: [&str; 2] = ["nameserver 127.0.0.1", "options edns0"];

#[cfg(target_os = "linux")]
const POLKIT_RULE: &str = "/etc/polkit-1/rules.d/50-vigil-lockdown.rules";

/// The link that `systemctl enable` makes, and that starts the daemon with the computer.
#[cfg(target_os = "linux")]
const ENABLED_LINK: &str = "/etc/systemd/system/multi-user.target.wants/vigil-daemon.service";

/// What stays without filtering anything, and how to remove it.
#[cfg(target_os = "linux")]
const LEFTOVERS: [(&str, &str); 10] = [
    (
        "/etc/systemd/system/vigil-daemon.service",
        "from an installation by hand; delete this file",
    ),
    (
        "/etc/systemd/system/vigil-rules.service",
        "from an installation by hand; delete this file",
    ),
    (
        "/etc/systemd/system/vigil-closer.socket",
        "from an installation by hand; delete this file",
    ),
    (
        "/etc/systemd/system/vigil-closer@.service",
        "from an installation by hand; delete this file",
    ),
    (
        "/etc/systemd/system/vigil-rights-check.socket",
        "from an installation by hand; delete this file",
    ),
    (
        "/etc/systemd/system/vigil-rights-check@.service",
        "from an installation by hand; delete this file",
    ),
    (
        "/usr/share/polkit-1/rules.d/50-vigil-lockdown.rules",
        "part of the package, and limits who may manage services until it is gone; run: apt purge vigil-daemon, on Fedora: dnf remove vigil-daemon, or on Arch Linux: pacman -R vigil-daemon",
    ),
    (
        "/etc/vigil/daemon.env",
        "the settings of the daemon; delete them, or purge the package",
    ),
    (
        DEVICE_RECORD,
        "which device this computer was; delete it, or purge the package",
    ),
    (
        "/etc/vigil/lists.blk",
        "a category list that was copied here; delete it",
    ),
];

pub(crate) const UNSENT_REPORT: &str = "it was NOT SENT, so your allies may only see that this computer is silent. The service filters \
     nothing any more. It stays, starts with the computer and sends the report once the server answers. The guide says what \
     to do if the server is gone for good, under \"After a Release\"";

/// Why nothing was restored.
#[derive(Debug, thiserror::Error)]
pub enum RestoreRefused {
    /// The device is enrolled, or its state does not say clearly that Vigil ended.
    #[error(
        "{0} still holds a device. Only a release that its key holders signed, or a finished exit, ends that"
    )]
    StillEnrolled(PathBuf),

    /// Neither a release nor an exit was accepted on this computer.
    #[error("{0} has no release that the device accepted, and no finished exit")]
    NoRelease(PathBuf),

    /// What the daemon or root kept cannot be read.
    #[error(transparent)]
    State(#[from] StateError),

    /// The release does not pass the check that the daemon made.
    #[error("the release that was kept is not valid: {0}")]
    Invalid(#[from] ReleaseError),

    /// The exit does not pass the check.
    #[error("the exit that was kept is not valid: {0}")]
    InvalidExit(SoloExitError),

    /// The exit is not that of the device in root's record.
    #[error(
        "the exit that was kept does not belong to the device in {DEVICE_RECORD}: {0}. Only if it is certain that this \
         record is from an earlier device, an administrator can delete it and run: vigil-daemon restore-system"
    )]
    NotThisDevice(SoloExitError),

    /// What was kept is about different devices or exits.
    #[error("the state, the release and the exit that were kept do not belong together")]
    MixedUp,
}

/// What ended Vigil on this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum EndedBy {
    /// Its key holders signed a release.
    Release {
        /// The release.
        release_id: String,
    },
    /// Its person left alone.
    Exit {
        /// The exit.
        exit_id: String,
        /// What stands behind it.
        evidence: ExitEvidence,
        /// Whether the server signed that it has the notice of the end.
        end_has_receipt: bool,
    },
}

impl EndedBy {
    /// The name and the value of the ID in [`RELEASE_LOG`].
    fn id(&self) -> (&'static str, &str) {
        match self {
            Self::Release { release_id } => ("release_id", release_id),
            Self::Exit { exit_id, .. } => ("exit_id", exit_id),
        }
    }
}

/// A release or a finished exit that was checked here. The daemon may still have to report it.
#[derive(Debug)]
pub struct CheckedEnd {
    device_id: String,
    ended_by: EndedBy,
    ended_at: u64,
    report_is_pending: bool,
}

impl CheckedEnd {
    /// Check the release or the exit that the daemon left in `state_dir`. An exit is compared with the record of the
    /// device below `root`. If there are both, both have to be good and for the same device, and the release counts,
    /// because others signed it.
    ///
    /// A directory that still holds a device is accepted only if its state says that Vigil ended, with the very exit of
    /// the proof or by the key holders of the release. The server may never take the report of that.
    ///
    /// # Errors
    ///
    /// Returns [`RestoreRefused`] if there is a device for which Vigil has not ended, or neither a valid release nor a valid exit.
    pub fn read(state_dir: &Path, root: &Path) -> Result<Self, RestoreRefused> {
        if holds_device(state_dir) {
            return Self::read_unreported(state_dir, root);
        }
        let release = Self::read_release(state_dir)?;
        let exit = Self::read_exit(state_dir, root)?;
        if let (Some(release), Some(exit)) = (&release, &exit)
            && release.device_id != exit.device_id
        {
            return Err(RestoreRefused::MixedUp);
        }
        release
            .or(exit)
            .ok_or_else(|| RestoreRefused::NoRelease(state_dir.to_owned()))
    }

    fn read_unreported(state_dir: &Path, root: &Path) -> Result<Self, RestoreRefused> {
        let still_enrolled = || RestoreRefused::StillEnrolled(state_dir.to_owned());
        let ended = read_unreported_end(state_dir).ok_or_else(still_enrolled)?;
        // The checks say more precisely what is wrong with a proof that is not only another one.
        let (end, is_same) = match ended.ended_by {
            SavedEnd::Exit { exit_id } => {
                let proof = read_exit_proof(state_dir)?.ok_or_else(still_enrolled)?;
                let exit = proof.verify(Some(&ended.device));
                let is_same = exit.is_ok_and(|exit| exit.exit_id == exit_id);
                (Self::check_exit(&proof, root)?, is_same)
            }
            SavedEnd::Release { holders } => {
                let proof = read_release_proof(state_dir)?.ok_or_else(still_enrolled)?;
                let is_same = proof.device_id == ended.device.device_id && proof.holders == holders;
                (Self::check_release(&proof)?, is_same)
            }
        };
        if !is_same {
            return Err(RestoreRefused::MixedUp);
        }
        Ok(Self {
            report_is_pending: true,
            ..end
        })
    }

    fn read_release(state_dir: &Path) -> Result<Option<Self>, RestoreRefused> {
        let proof = read_release_proof(state_dir)?;
        proof.as_ref().map(Self::check_release).transpose()
    }

    fn check_release(proof: &ReleaseProof) -> Result<Self, RestoreRefused> {
        let grant = proof.verify()?;
        Ok(Self {
            device_id: grant.device_id,
            ended_by: EndedBy::Release {
                release_id: grant.release_id,
            },
            ended_at: proof.accepted_at,
            report_is_pending: false,
        })
    }

    fn read_exit(state_dir: &Path, root: &Path) -> Result<Option<Self>, RestoreRefused> {
        let proof = read_exit_proof(state_dir)?;
        proof
            .map(|proof| Self::check_exit(&proof, root))
            .transpose()
    }

    fn check_exit(proof: &SoloExitProof, root: &Path) -> Result<Self, RestoreRefused> {
        let known = enrolled_device::read(root)?;
        let exit = proof.verify(None).map_err(RestoreRefused::InvalidExit)?;
        let exit = match known {
            None => exit,
            Some(known) => proof
                .verify(Some(&known))
                .map_err(RestoreRefused::NotThisDevice)?,
        };
        Ok(Self {
            device_id: exit.device_id,
            ended_by: EndedBy::Exit {
                exit_id: exit.exit_id,
                evidence: exit.evidence,
                end_has_receipt: exit.end_has_receipt,
            },
            ended_at: exit.finished_at,
            report_is_pending: false,
        })
    }

    /// The device that was released or left.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// When the device accepted the release, or when the person finished the exit.
    #[must_use]
    pub const fn ended_at(&self) -> u64 {
        self.ended_at
    }

    /// Whether the daemon still has to tell the server about the end.
    #[must_use]
    pub const fn report_is_pending(&self) -> bool {
        self.report_is_pending
    }

    /// What ended Vigil.
    #[must_use]
    pub const fn ended_by(&self) -> &EndedBy {
        &self.ended_by
    }

    /// What is known about an exit and what is not, for whoever reads the log. `None` after a release.
    #[must_use]
    pub fn explanation(&self) -> Option<String> {
        let EndedBy::Exit {
            evidence,
            end_has_receipt,
            ..
        } = &self.ended_by
        else {
            return None;
        };
        let end = if *end_has_receipt {
            "It signed that for the end too."
        } else {
            "Nothing shows that it was told of the end."
        };
        Some(match evidence {
            ExitEvidence::ServerConfirmed => format!(
                "The person left alone after the wait. The server of this computer signed that it had the notices of the \
                 start and of the last day. {end}"
            ),
            ExitEvidence::ServerKeyUnconfirmed => format!(
                "Vigil's service says that the person left alone after the wait. A server signed that it had the notices of \
                 the start and of the last day, but {DEVICE_RECORD} is missing, so only the service says that it was the \
                 server of this computer. {end}"
            ),
            ExitEvidence::DeviceOnly => "Vigil's service says that the person left after 30 days without the server. \
                 Nothing else confirms that these days had passed. The allies may not have heard of it."
                .to_owned(),
        })
    }
}

/// What became of one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It is as it was before Vigil.
    Restored,
    /// Vigil had not changed it, or it was already restored.
    NothingToDo,
    /// It stays until somebody removes it, and filters nothing.
    Remains,
    /// It still has an effect, and somebody has to look at it.
    NotRestored,
    /// It could not be read, so nobody knows whether it still has an effect.
    NotChecked,
}

impl Outcome {
    /// Whether somebody has to look at it.
    const fn is_open(self) -> bool {
        matches!(self, Self::NotRestored | Self::NotChecked)
    }
}

/// One setting of the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// The file, or a name.
    pub what: String,
    /// What became of it.
    pub outcome: Outcome,
    /// The reason, or what is left to do.
    pub detail: String,
    /// A name that can be private, such as that of a Wi-Fi network. It is for the terminal of root, and never for the log.
    #[serde(skip)]
    pub only_for_root: Option<String>,
}

impl Step {
    pub(crate) fn new(
        what: impl Into<String>,
        outcome: Outcome,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            what: what.into(),
            outcome,
            detail: detail.into(),
            only_for_root: None,
        }
    }

    /// With a name for the terminal of root. Whoever can name a connection cannot control the terminal with it.
    #[cfg(target_os = "linux")]
    pub(crate) fn only_for_root(self, name: &str) -> Self {
        Self {
            only_for_root: Some(name.replace(char::is_control, "?")),
            ..self
        }
    }

    pub(crate) fn failed(what: &str, err: &dyn std::error::Error) -> Self {
        Self::new(what, Outcome::NotRestored, err.to_string())
    }
}

/// What is kept about a release or an exit on this computer.
#[derive(Debug, Serialize)]
pub struct RestoreReport {
    /// The device that was released or left.
    pub device_id: String,
    /// What ended Vigil on it.
    #[serde(flatten)]
    pub ended_by: EndedBy,
    /// When the device accepted the release, or when the person finished the exit, by the clock of the device.
    pub released_at: u64,
    /// When the settings were restored.
    pub restored_at: u64,
    /// Whether the server had not been told of the end then. The daemon goes on trying.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub report_is_pending: bool,
    /// Every setting that was looked at.
    pub steps: Vec<Step>,
}

impl RestoreReport {
    /// Whether nothing is left that still has an effect.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.steps.iter().all(|step| !step.outcome.is_open())
    }

    /// Whether everything was as before Vigil already.
    #[must_use]
    pub fn changed_nothing(&self) -> bool {
        self.steps
            .iter()
            .all(|step| step.outcome != Outcome::Restored && !step.outcome.is_open())
    }
}

/// Whether [`RELEASE_LOG`] below `root` has `end` already, with the report as it is now. A log that cannot be read
/// counts as one that does not.
#[must_use]
pub fn is_release_recorded(root: &Path, end: &CheckedEnd) -> bool {
    let (name, id) = end.ended_by.id();
    log_entries(root).any(|entry| {
        let was_pending = entry["report_is_pending"] == true;
        entry[name] == id && was_pending == end.report_is_pending
    })
}

/// Append `report` to [`RELEASE_LOG`] below `root`, which only root can read.
///
/// # Errors
///
/// Returns [`io::Error`] if the file cannot be written.
pub fn record_release_log(root: &Path, report: &RestoreReport) -> io::Result<()> {
    let mut line = serde_json::to_vec(report)?;
    line.push(b'\n');
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(root.join(RELEASE_LOG.trim_start_matches('/')))?;
    log.write_all(&line)?;
    log.sync_all()
}

/// Restores the settings below one root directory.
#[cfg(target_os = "linux")]
pub struct SystemRestore<'a> {
    root: &'a Path,
    firewall: &'a dyn FirewallBackend,
}

#[cfg(target_os = "linux")]
impl<'a> SystemRestore<'a> {
    /// `root` is `/`, except in tests.
    #[must_use]
    pub const fn new(root: &'a Path, firewall: &'a dyn FirewallBackend) -> Self {
        Self { root, firewall }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// Whether [`RELEASE_LOG`] has `end` already, with the report as it is now. A log that cannot be read counts as one that
    /// does not.
    #[must_use]
    pub fn is_recorded(&self, end: &CheckedEnd) -> bool {
        is_release_recorded(self.root, end)
    }

    /// Restore what Vigil changed. A step that fails does not hold back the others.
    #[must_use]
    pub fn run(&self, end: &CheckedEnd, now: u64) -> RestoreReport {
        let mut steps = vec![self.remove_firewall_table(), self.restore_resolver()];
        steps.extend(dns_leftovers::find(self.root));
        steps.extend(self.remove_browser_policies());
        steps.extend(self.remove_polkit_rule());
        if end.report_is_pending {
            // The daemon needs its unit, its settings and the start with the computer for that.
            steps.push(Step::new(
                "the report to the server",
                Outcome::Remains,
                UNSENT_REPORT,
            ));
        } else {
            steps.extend(self.disable_service());
            steps.extend(
                LEFTOVERS
                    .iter()
                    .filter(|(path, _)| exists(&self.at(path)))
                    .map(|(path, detail)| Step::new(*path, Outcome::Remains, *detail)),
            );
        }
        RestoreReport {
            device_id: end.device_id.clone(),
            ended_by: end.ended_by.clone(),
            released_at: end.ended_at,
            restored_at: now,
            report_is_pending: end.report_is_pending,
            steps,
        }
    }

    /// Append `report` to [`RELEASE_LOG`], which only root can read.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the file cannot be written.
    pub fn record(&self, report: &RestoreReport) -> io::Result<()> {
        record_release_log(self.root, report)
    }

    fn remove_firewall_table(&self) -> Step {
        const WHAT: &str = "firewall table inet vigil";
        match self.firewall.read_active_ruleset() {
            Ok(None) => Step::new(WHAT, Outcome::NothingToDo, "it is gone"),
            Ok(Some(_)) => match self.firewall.flush_vigil_table() {
                Ok(()) => Step::new(WHAT, Outcome::Restored, "removed"),
                Err(err) => Step::failed(WHAT, &err),
            },
            Err(err) => Step::failed(WHAT, &err),
        }
    }

    fn restore_resolver(&self) -> Step {
        let not_restored = |detail: String| Step::new(RESOLV_CONF, Outcome::NotRestored, detail);
        let current = self.at(RESOLV_CONF);
        let before = self.at(RESOLV_CONF_BEFORE);
        // A link is never Vigil's file, even if the program that writes the other end was told to name Vigil there.
        let has_earlier = before.is_symlink()
            || exists(&before)
                && !fs::read_to_string(&before).is_ok_and(|text| is_vigil_resolv_conf(&text));
        let written_by_another = || {
            Step::new(
                RESOLV_CONF,
                Outcome::NotRestored,
                "it is the link from before, but the program that writes the file behind it still names 127.0.0.1, where \
                 Vigil answered. Unless another resolver runs there, change that setting. If none is named here, look at \
                 the settings of that program. Then restart the network",
            )
        };

        if exists(&current) {
            let text = match fs::read_to_string(&current) {
                Ok(text) => text,
                Err(err) => return Step::failed(RESOLV_CONF, &err),
            };
            if !is_vigil_resolv_conf(&text) {
                return if settings(&text).any(|line| line == VIGIL_RESOLV_CONF[0]) {
                    not_restored(
                        "it still sends lookups to 127.0.0.1, where Vigil answered, but was edited; \
                         unless another resolver runs there, name one that works"
                            .to_owned(),
                    )
                } else {
                    Step::new(
                        RESOLV_CONF,
                        Outcome::NothingToDo,
                        "it does not have the settings of the guide",
                    )
                };
            }
        } else if !has_earlier {
            return Step::new(RESOLV_CONF, Outcome::NothingToDo, "there is no such file");
        }
        if !has_earlier && current.is_symlink() {
            return written_by_another();
        }
        if !has_earlier {
            return not_restored(format!(
                "nothing answers lookups any more, and there is no earlier file in {RESOLV_CONF_BEFORE}; run: \
                 chattr -i {RESOLV_CONF}, then name a resolver that works, or with systemd-resolved run: \
                 ln -sf ../run/systemd/resolve/stub-resolv.conf {RESOLV_CONF}. If another DNS setting is named \
                 here too, change that one first, because its program can write this file again"
            ));
        }
        // The guide makes the file immutable. Where that is not possible, neither is this, and the rename decides.
        let _ = Command::new("chattr")
            .arg("-i")
            .arg(&current)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match fs::rename(&before, &current) {
            Ok(())
                if current.is_symlink()
                    && fs::read_to_string(&current).is_ok_and(|t| is_vigil_resolv_conf(&t)) =>
            {
                written_by_another()
            }
            Ok(()) => Step::new(RESOLV_CONF, Outcome::Restored, "the earlier file is back"),
            Err(err) => Step::failed(RESOLV_CONF, &err),
        }
    }

    fn remove_browser_policies(&self) -> Vec<Step> {
        let engines = [
            None,
            Some(SearchEngine::DuckDuckGo),
            Some(SearchEngine::Google),
        ];
        let flatpak_paths = |kind: &'static str| {
            let browsers = FLATPAK_BROWSERS.iter().filter(move |b| b.kind == kind);
            browsers.flat_map(|b| b.paths.map(|(_, path)| path))
        };
        let mut steps = Vec::new();
        for browser in &CHROMIUM_BROWSERS {
            let known = engines.map(|engine| browser.policy(engine));
            for path in flatpak_paths(browser.kind).chain([browser.path]) {
                steps.extend(self.remove_policy(path, &known, |_| true));
            }
        }
        let known: Vec<_> = engines
            .into_iter()
            .flat_map(|engine| earlier_firefox_policies(engine).chain([firefox_policy(engine)]))
            .collect();
        for browser in &FIREFOX_BROWSERS {
            for path in flatpak_paths(browser.kind).chain([browser.path]) {
                steps.extend(self.remove_policy(path, &known, has_firefox_settings));
            }
        }
        // They set up Vigil's own extension and nothing else, whatever an administrator added.
        for path in EXTENSION_FILES {
            steps.extend(
                exists(&self.at(path)).then(|| removed(path, fs::remove_file(self.at(path)))),
            );
        }
        steps
    }

    /// Remove the policy at `path` if it is one of `known`. Another one is reported if `is_ours` says that it has
    /// settings of Vigil, and otherwise not mentioned.
    fn remove_policy(
        &self,
        path: &str,
        known: &[Result<String, serde_json::Error>],
        is_ours: impl Fn(&Value) -> bool,
    ) -> Option<Step> {
        let file = self.at(path);
        if !exists(&file) {
            return None;
        }
        let raw = match fs::read(&file) {
            Ok(raw) => raw,
            Err(err) => return Some(Step::failed(path, &err)),
        };
        let Ok(policy) = serde_json::from_slice::<Value>(&raw) else {
            let detail = "it is not valid JSON; look at it and delete it";
            return Some(Step::new(path, Outcome::NotRestored, detail));
        };
        let is_known = |policy: &Value| {
            known
                .iter()
                .flatten()
                .any(|text| serde_json::from_str::<Value>(text).is_ok_and(|ours| ours == *policy))
        };
        if !is_known(&policy) {
            return is_ours(&policy).then(|| {
                Step::new(
                    path,
                    Outcome::NotRestored,
                    "it has settings of Vigil but differs from what this version installs; \
                     take them out, or delete the file",
                )
            });
        }
        let before = self.at(&format!("{path}{BEFORE_SUFFIX}"));
        let earlier_is_ours = fs::read(&before)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .is_some_and(|earlier| is_known(&earlier));
        if exists(&before) && !earlier_is_ours {
            return Some(match fs::rename(&before, &file) {
                Ok(()) => Step::new(path, Outcome::Restored, "the earlier file is back"),
                Err(err) => Step::failed(path, &err),
            });
        }
        if earlier_is_ours && let Err(err) = fs::remove_file(&before) {
            tracing::warn!(error = %err, path, "could not remove a second copy of the policy");
        }
        Some(removed(path, fs::remove_file(&file)))
    }

    fn remove_polkit_rule(&self) -> Option<Step> {
        let file = self.at(POLKIT_RULE);
        if !exists(&file) {
            return None;
        }
        Some(match fs::read_to_string(&file) {
            Ok(text)
                if EARLIER_POLKIT_RULES
                    .iter()
                    .chain([&POLKIT_RULE_TEMPLATE])
                    .any(|ours| text.trim_end() == ours.trim_end()) =>
            {
                removed(POLKIT_RULE, fs::remove_file(&file))
            }
            Ok(_) => Step::new(
                POLKIT_RULE,
                Outcome::NotRestored,
                "it differs from the rule that this version installs; look at it and delete it",
            ),
            Err(err) => Step::failed(POLKIT_RULE, &err),
        })
    }

    /// Keep the daemon from starting with the computer. Without a device it would fail and be started again for ever.
    fn disable_service(&self) -> Option<Step> {
        let link = self.at(ENABLED_LINK);
        exists(&link).then(|| removed(ENABLED_LINK, fs::remove_file(&link)))
    }
}

/// Whether an entry of [`RELEASE_LOG`] below `root` has `value` under `name`.
pub(crate) fn log_has(root: &Path, name: &str, value: &str) -> bool {
    log_entries(root).any(|entry| entry[name] == value)
}

fn log_entries(root: &Path) -> impl Iterator<Item = Value> {
    let path = root.join(RELEASE_LOG.trim_start_matches('/'));
    let log = fs::read_to_string(path).unwrap_or_default();
    let entries: Vec<_> = log
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    entries.into_iter()
}

pub(crate) fn removed(path: &str, result: io::Result<()>) -> Step {
    match result {
        Ok(()) => Step::new(path, Outcome::Restored, "removed"),
        Err(err) => Step::failed(path, &err),
    }
}

/// Whether there is something at `path`, a link that leads nowhere included. What cannot be looked at counts as
/// there, so that the next step reports why.
pub(crate) fn exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e)
        if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory))
}

/// The lines of a settings file that are not empty or a comment.
#[cfg(target_os = "linux")]
fn settings(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
}

#[cfg(target_os = "linux")]
pub(crate) fn is_vigil_resolv_conf(text: &str) -> bool {
    settings(text).eq(VIGIL_RESOLV_CONF) || settings(text).eq([VIGIL_RESOLV_CONF[0]])
}

/// Whether a Firefox policy has the setting that keeps lookups in Vigil's proxy. Other settings of Vigil are common
/// in the files of administrators.
#[cfg(target_os = "linux")]
fn has_firefox_settings(policy: &Value) -> bool {
    policy["policies"]["DNSOverHTTPS"]["Enabled"] == false
}
