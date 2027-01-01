//! Puts back the settings of a Mac after its device was released, or after its person left alone.
//!
//! Root runs this with `vigil-daemon restore-system`. Just like [`crate::system_restore`] on Linux, it does nothing
//! without a release or a finished exit that the device verified, and checks that again itself via [`CheckedEnd`].
//! The files it may change are fixed. One that an administrator edited is left alone and reported.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::enrolled_device::DEVICE_RECORD;
use crate::mac_dns::MacDns;
use crate::macos::{
    MACOS_LAUNCHAGENT_LABEL, MACOS_LAUNCHAGENT_PLIST, MACOS_LAUNCHDAEMON_LABEL,
    MACOS_LAUNCHDAEMON_PLIST, matches_launchagent_plist, matches_launchdaemon_plist,
    render_macos_chrome_doh_plist, render_macos_firefox_doh_plist,
    render_macos_safari_restrictions_plist,
};
use crate::pf::PfBackend;
use crate::system_command::Commands;
use crate::system_restore::{
    CheckedEnd, Outcome, RestoreReport, Step, UNSENT_REPORT, exists, is_release_recorded,
    record_release_log, removed,
};

const LAUNCHCTL: &str = "/bin/launchctl";
const STAT: &str = "/usr/bin/stat";

/// Runtime XPC handoff snapshots written by [`crate::macos::SystemMacosBackend`].
const RUNTIME_SNAPSHOTS: [&str; 2] = [
    "/var/run/vigil/active_policy.json",
    "/var/run/vigil/active_grants.json",
];

/// What stays without filtering anything, and how to remove it.
const MACOS_LEFTOVERS: [(&str, &str); 3] = [
    (
        "/etc/vigil/daemon.env",
        "the settings of the daemon; delete this file",
    ),
    (DEVICE_RECORD, "which device this Mac was; delete this file"),
    (
        "/etc/vigil/lists.blk",
        "a category list that was copied here; delete this file",
    ),
];

#[derive(Clone, Copy)]
enum BrowserKind {
    Chrome,
    Firefox,
    Safari,
}

/// Managed browser policy plists that Vigil installs or re-applies on macOS.
const MACOS_BROWSER_POLICIES: [(&str, BrowserKind); 6] = [
    (
        "/Library/Preferences/com.google.Chrome.plist",
        BrowserKind::Chrome,
    ),
    (
        "/Library/Preferences/org.mozilla.firefox.plist",
        BrowserKind::Firefox,
    ),
    (
        "/Library/Preferences/com.apple.Safari.plist",
        BrowserKind::Safari,
    ),
    (
        "/Library/Managed Preferences/com.google.Chrome.plist",
        BrowserKind::Chrome,
    ),
    (
        "/Library/Managed Preferences/org.mozilla.firefox.plist",
        BrowserKind::Firefox,
    ),
    (
        "/Library/Managed Preferences/com.apple.Safari.plist",
        BrowserKind::Safari,
    ),
];

/// Restores the settings of a Mac below one root directory.
pub struct MacosSystemRestore<'a> {
    root: &'a Path,
    state_dir: &'a Path,
    commands: Arc<dyn Commands>,
}

impl<'a> MacosSystemRestore<'a> {
    /// `root` is `/` and `state_dir` is `/var/db/vigil`, except in tests.
    #[must_use]
    pub fn new(root: &'a Path, state_dir: &'a Path, commands: Arc<dyn Commands>) -> Self {
        Self {
            root,
            state_dir,
            commands,
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// Whether [`crate::system_restore::RELEASE_LOG`] has `end` already, with the report as it is now. A log that
    /// cannot be read counts as one that does not.
    #[must_use]
    pub fn is_recorded(&self, end: &CheckedEnd) -> bool {
        is_release_recorded(self.root, end)
    }

    /// Restore what Vigil changed on macOS. A step that fails does not hold back the others.
    #[must_use]
    pub fn run(&self, end: &CheckedEnd, now: u64) -> RestoreReport {
        let mut steps = vec![self.restore_pf(), self.restore_dns()];
        steps.extend(self.remove_browser_policies());
        steps.extend(self.remove_runtime_snapshots());
        steps.extend(self.remove_launchagent());
        if end.report_is_pending() {
            // The daemon needs its LaunchDaemon and settings to finish telling the server.
            steps.push(Step::new(
                "the report to the server",
                Outcome::Remains,
                UNSENT_REPORT,
            ));
        } else {
            steps.extend(self.remove_launchdaemon());
            steps.extend(
                MACOS_LEFTOVERS
                    .iter()
                    .filter(|(path, _)| exists(&self.at(path)))
                    .map(|(path, detail)| Step::new(*path, Outcome::Remains, *detail)),
            );
        }
        RestoreReport {
            device_id: end.device_id().to_owned(),
            ended_by: end.ended_by().clone(),
            released_at: end.ended_at(),
            restored_at: now,
            report_is_pending: end.report_is_pending(),
            steps,
        }
    }

    /// Append `report` to [`crate::system_restore::RELEASE_LOG`], which only root can read.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the file cannot be written.
    pub fn record(&self, report: &RestoreReport) -> io::Result<()> {
        record_release_log(self.root, report)
    }

    fn restore_pf(&self) -> Step {
        const WHAT: &str = "pf anchor of Vigil";
        let pf = PfBackend::for_restore(Arc::clone(&self.commands), self.state_dir.to_owned());
        match pf.restore() {
            Ok(true) => Step::new(WHAT, Outcome::Restored, "removed"),
            Ok(false) => Step::new(WHAT, Outcome::NothingToDo, "it is gone"),
            Err(err) => Step::failed(WHAT, &err),
        }
    }

    fn restore_dns(&self) -> Step {
        const WHAT: &str = "DNS settings of macOS";
        let mut dns = MacDns::new(Arc::clone(&self.commands), self.state_dir.to_owned(), false);
        match dns.restore_counted() {
            Ok((1.., _)) => Step::new(WHAT, Outcome::Restored, "the earlier DNS servers are back"),
            Ok((0, true)) => Step::new(WHAT, Outcome::Restored, "removed saved DNS settings"),
            Ok((0, false)) => Step::new(
                WHAT,
                Outcome::NothingToDo,
                "no network service sends lookups to Vigil",
            ),
            Err(err) => Step::failed(WHAT, &err),
        }
    }

    fn remove_browser_policies(&self) -> Vec<Step> {
        let chrome = render_macos_chrome_doh_plist(None);
        let firefox = render_macos_firefox_doh_plist(None);
        let safari = render_macos_safari_restrictions_plist();
        let mut steps = Vec::new();
        for (path, kind) in MACOS_BROWSER_POLICIES {
            let expected = match kind {
                BrowserKind::Chrome => chrome.as_str(),
                BrowserKind::Firefox => firefox.as_str(),
                BrowserKind::Safari => safari.as_str(),
            };
            if let Some(step) = self.remove_browser_plist(path, expected, kind) {
                steps.push(step);
            }
        }
        steps
    }

    fn remove_browser_plist(&self, path: &str, expected: &str, kind: BrowserKind) -> Option<Step> {
        let file = self.at(path);
        if !exists(&file) {
            return None;
        }
        let raw = match fs::read(&file) {
            Ok(raw) => raw,
            Err(err) => return Some(Step::failed(path, &err)),
        };
        let Ok(text) = std::str::from_utf8(&raw) else {
            return Some(Step::new(
                path,
                Outcome::NothingToDo,
                "it is not a text plist that this version installs; left intact",
            ));
        };
        if text.trim_end() == expected.trim_end() {
            return Some(removed(path, fs::remove_file(&file)));
        }
        if has_vigil_browser_settings(text, kind) {
            Some(Step::new(
                path,
                Outcome::NotRestored,
                "it has settings of Vigil but differs from what this version installs; \
                 take them out, or delete the file",
            ))
        } else {
            Some(Step::new(
                path,
                Outcome::NothingToDo,
                "it does not have Vigil's settings; left intact",
            ))
        }
    }

    fn remove_runtime_snapshots(&self) -> Vec<Step> {
        RUNTIME_SNAPSHOTS
            .iter()
            .filter_map(|path| {
                let file = self.at(path);
                exists(&file).then(|| removed(path, fs::remove_file(&file)))
            })
            .collect()
    }

    fn remove_launchdaemon(&self) -> Option<Step> {
        let target = format!("system/{MACOS_LAUNCHDAEMON_LABEL}");
        self.remove_launchd_plist(
            MACOS_LAUNCHDAEMON_PLIST,
            Some(&target),
            matches_launchdaemon_plist,
            "LaunchDaemon",
        )
    }

    fn remove_launchagent(&self) -> Option<Step> {
        let target = self
            .console_uid()
            .map(|uid| format!("gui/{uid}/{MACOS_LAUNCHAGENT_LABEL}"));
        self.remove_launchd_plist(
            MACOS_LAUNCHAGENT_PLIST,
            target.as_deref(),
            matches_launchagent_plist,
            "LaunchAgent",
        )
    }

    fn remove_launchd_plist(
        &self,
        path: &str,
        target: Option<&str>,
        matches_template: fn(&str) -> bool,
        kind: &str,
    ) -> Option<Step> {
        let file = self.at(path);
        if !exists(&file) {
            let target = target?;
            return match self.bootout_if_loaded(target) {
                Ok(true) => Some(Step::new(path, Outcome::Restored, "unloaded")),
                Ok(false) => None,
                Err(err) => Some(Step::new(
                    path,
                    Outcome::NotRestored,
                    format!("could not unload {target}: {err}"),
                )),
            };
        }
        let text = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(err) => return Some(Step::failed(path, &err)),
        };
        if !matches_template(&text) {
            return Some(Step::new(
                path,
                Outcome::NotRestored,
                format!(
                    "it differs from the {kind} that this version installs; look at it, then unload and delete it"
                ),
            ));
        }
        let unloaded = match target {
            Some(target) => match self.bootout_if_loaded(target) {
                Ok(unloaded) => unloaded,
                Err(err) => {
                    return Some(Step::new(
                        path,
                        Outcome::NotRestored,
                        format!("could not unload {target}: {err}"),
                    ));
                }
            },
            None => false,
        };
        Some(match fs::remove_file(&file) {
            Ok(()) => Step::new(
                path,
                Outcome::Restored,
                if unloaded {
                    "unloaded and removed"
                } else {
                    "removed"
                },
            ),
            Err(err) => Step::failed(path, &err),
        })
    }

    fn is_service_loaded(&self, target: &str) -> Result<bool, String> {
        let said = self
            .commands
            .run(LAUNCHCTL, &["print", target], "")
            .map_err(|err| format!("launchctl: {err}"))?;
        Ok(said.success)
    }

    fn bootout_if_loaded(&self, target: &str) -> Result<bool, String> {
        if !self.is_service_loaded(target)? {
            return Ok(false);
        }
        let said = self
            .commands
            .run(LAUNCHCTL, &["bootout", target], "")
            .map_err(|err| format!("launchctl: {err}"))?;
        if said.success {
            return Ok(true);
        }
        // On macOS, `launchctl bootout` can report "No such process" / "Could not find service" if the
        // service finished stopping between `print` and `bootout`, or "Operation now in progress" while
        // launchd finishes unloading asynchronously.
        let detail = said.stderr.trim();
        let in_progress = detail.contains("Operation now in progress");
        let gone = detail.contains("No such process") || detail.contains("Could not find service");
        if gone || in_progress || !self.is_service_loaded(target)? {
            return Ok(true);
        }
        let message = if detail.is_empty() {
            "launchctl bootout failed".to_owned()
        } else {
            detail.to_owned()
        };
        Err(message)
    }

    /// Numeric UID of the non-root user currently signed in at the macOS graphical console, if any.
    fn console_uid(&self) -> Option<u32> {
        let said = self
            .commands
            .run(STAT, &["-f", "%u", "/dev/console"], "")
            .ok()?;
        if !said.success {
            return None;
        }
        said.stdout
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|uid| *uid > 0)
    }
}

/// Whether a modified browser plist still contains settings that Vigil enforces.
fn has_vigil_browser_settings(text: &str, kind: BrowserKind) -> bool {
    let markers: &[&str] = match kind {
        BrowserKind::Chrome => &[
            "<key>DnsOverHttpsMode</key>",
            "<key>BuiltInDnsClientEnabled</key>",
            "<key>QuicAllowed</key>",
            "<key>IncognitoModeAvailability</key>",
            "<key>ForceGoogleSafeSearch</key>",
        ],
        BrowserKind::Firefox => &[
            "<key>DNSOverHTTPS</key>",
            "<key>DisablePrivateBrowsing</key>",
            "<key>IPProtectionAvailable</key>",
            "vigil@exokomodo.org",
        ],
        BrowserKind::Safari => &[
            "<key>PrivacyProxyEnabled</key>",
            "<key>WebKitPreferences.http3Enabled</key>",
        ],
    };
    markers.iter().any(|marker| text.contains(marker))
}
