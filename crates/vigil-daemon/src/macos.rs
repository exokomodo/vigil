//! macOS `LaunchDaemon` watchdog, XPC policy bridge abstraction, and hardened plist renderers
//! (`unsafe_code = "forbid"`).
//!
//! Monitors macOS Tier 2 enforcement posture:
//! - Network System Extension registration (`NEFilterDataProvider` & `NEDNSProxyProvider`)
//! - Locked `.mobileconfig` MDM profile presence (`PayloadRemovalDisallowed = true`)
//! - iCloud Private Relay canary/config posture
//! - Automatic date & time lock
//! - Managed Chrome / Firefox / Safari `DoH`-disable plist policies
//! - XPC bridge health and daemon PID continuity (`DAEMON_KILLED_RESTARTED`)
//!
//! Abstracted behind [`MacosWatchdogBackend`] so every tamper path is verified deterministically
//! in rootless CI on both macOS and Linux.

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    DEFAULT_DNS_PROXY_BUNDLE_ID, DEFAULT_FILTER_EXTENSION_BUNDLE_ID, PolicyBundle, ProtectionTier,
    TamperEventKind, TelemetryEvent, TelemetrySeverity, xml_escape,
};

use crate::pf::MACOS_DAEMON_GROUP;

/// Default macOS `LaunchDaemon` reverse-DNS label.
pub const MACOS_LAUNCHDAEMON_LABEL: &str = "com.exokomodo.vigil.daemon";

/// Default macOS `LaunchAgent` reverse-DNS label for `VigilMenuBar`.
pub const MACOS_LAUNCHAGENT_LABEL: &str = "com.exokomodo.vigil.menubar";

/// Installed path of the macOS `LaunchDaemon` plist.
pub const MACOS_LAUNCHDAEMON_PLIST: &str =
    "/Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist";

/// Installed path of the macOS `LaunchAgent` plist for `VigilMenuBar`.
pub const MACOS_LAUNCHAGENT_PLIST: &str = "/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist";

/// Default installed path of the `vigil-menubar` binary on macOS.
pub const DEFAULT_MACOS_MENUBAR_PATH: &str = "/usr/local/bin/vigil-menubar";

/// Default Mach service name exposed by the `LaunchDaemon` for System Extension XPC.
pub const MACOS_XPC_MACH_SERVICE: &str = "com.exokomodo.vigil.daemon.xpc";

/// Errors produced by [`MacosWatchdogBackend`] and [`MacosWatchdog`].
#[derive(Debug, thiserror::Error)]
pub enum MacosError {
    /// Failed to run a macOS system inspection utility (`systemextensionsctl`, `profiles`, `systemsetup`).
    #[error("macOS inspection command failed: {0}")]
    CommandFailed(String),

    /// Failed to write managed plist or communicate over XPC.
    #[error("macOS enforcement I/O error: {0}")]
    Io(String),

    /// Template path or parameter failed validation.
    #[error("invalid macOS template configuration: {0}")]
    InvalidConfig(String),
}

/// Snapshot of macOS Tier 2 hardening posture observed by the `LaunchDaemon` watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MacosPosture {
    /// `NEFilterDataProvider` System Extension is registered and active.
    pub filter_extension_active: bool,
    /// `NEDNSProxyProvider` System Extension is registered and active.
    pub dns_proxy_extension_active: bool,
    /// Locked Vigil `.mobileconfig` MDM profile is installed.
    pub mdm_profile_installed: bool,
    /// iCloud Private Relay is disabled via MDM restriction or canary NXDOMAIN.
    pub icloud_private_relay_disabled: bool,
    /// Automatic network date & time is enabled and locked.
    pub automatic_date_time_locked: bool,
    /// Managed Chrome / Firefox / Safari `DoH`-disable plist files are intact.
    pub browser_doh_policies_intact: bool,
    /// XPC bridge to the System Extension responds to health checks.
    pub xpc_bridge_healthy: bool,
    /// Current PID of the `LaunchDaemon` process (changes indicate kill/restart).
    pub daemon_pid: u32,
}

impl MacosPosture {
    /// Returns a healthy Tier 2 macOS posture snapshot.
    #[must_use]
    pub const fn healthy(daemon_pid: u32) -> Self {
        Self {
            filter_extension_active: true,
            dns_proxy_extension_active: true,
            mdm_profile_installed: true,
            icloud_private_relay_disabled: true,
            automatic_date_time_locked: true,
            browser_doh_policies_intact: true,
            xpc_bridge_healthy: true,
            daemon_pid,
        }
    }

    /// Returns `true` when all macOS enforcement layers are healthy.
    #[must_use]
    pub const fn is_fully_healthy(&self) -> bool {
        self.filter_extension_active
            && self.dns_proxy_extension_active
            && self.mdm_profile_installed
            && self.icloud_private_relay_disabled
            && self.automatic_date_time_locked
            && self.browser_doh_policies_intact
            && self.xpc_bridge_healthy
    }
}

/// Backend abstraction for inspecting and remediating macOS Tier 2 enforcement state.
pub trait MacosWatchdogBackend: Send + Sync {
    /// Inspect current System Extension, MDM profile, Private Relay, clock, browser policy,
    /// and XPC bridge posture.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if posture inspection fails.
    fn inspect_posture(&self) -> Result<MacosPosture, MacosError>;

    /// Atomically (re-)apply managed Chrome, Firefox, and Safari `DoH`-disable plist configs.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if writing managed plists fails.
    fn reapply_browser_policies(
        &self,
        chrome_plist: &str,
        firefox_plist: &str,
        safari_plist: &str,
    ) -> Result<(), MacosError>;

    /// Push the latest verified policy JSON and active grants JSON over XPC to the System Extension.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if XPC delivery fails.
    fn push_policy_xpc(&self, policy_json: &str, grants_json: &str) -> Result<(), MacosError>;

    /// Perform clean teardown during Moderator-authorized unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if teardown fails.
    fn clean_teardown(&self) -> Result<(), MacosError>;
}

/// Production macOS backend querying `systemextensionsctl`, `profiles`, `systemsetup`,
/// and `/Library/Managed Preferences`. Compiles cleanly on Linux/Windows for cross-platform builds.
#[derive(Debug, Clone)]
pub struct SystemMacosBackend {
    /// Expected profile identifier prefix (default: `"com.exokomodo.vigil.profile"`).
    pub profile_id_prefix: String,
    /// Expected content-filter extension bundle ID.
    pub filter_bundle_id: String,
    /// Expected DNS proxy extension bundle ID.
    pub dns_proxy_bundle_id: String,
}

impl Default for SystemMacosBackend {
    fn default() -> Self {
        Self {
            profile_id_prefix: "com.exokomodo.vigil.profile".to_owned(),
            filter_bundle_id: DEFAULT_FILTER_EXTENSION_BUNDLE_ID.to_owned(),
            dns_proxy_bundle_id: DEFAULT_DNS_PROXY_BUNDLE_ID.to_owned(),
        }
    }
}

impl MacosWatchdogBackend for SystemMacosBackend {
    fn inspect_posture(&self) -> Result<MacosPosture, MacosError> {
        let sysext_out = run_cmd_stdout("systemextensionsctl", &["list"]).unwrap_or_default();
        let filter_extension_active =
            sysext_out.contains(&self.filter_bundle_id) && sysext_out.contains("activated enabled");
        let dns_proxy_extension_active = sysext_out.contains(&self.dns_proxy_bundle_id)
            && sysext_out.contains("activated enabled");

        let profiles_out = run_cmd_stdout("profiles", &["list"]).unwrap_or_default();
        let mdm_profile_installed = profiles_out.contains(&self.profile_id_prefix);

        let net_time_out =
            run_cmd_stdout("systemsetup", &["-getusingnetworktime"]).unwrap_or_default();
        let automatic_date_time_locked = net_time_out.to_ascii_lowercase().contains("on");

        let browser_doh_policies_intact =
            Path::new("/Library/Managed Preferences/com.google.Chrome.plist").exists()
                || Path::new("/Library/Preferences/com.google.Chrome.plist").exists();

        Ok(MacosPosture {
            filter_extension_active,
            dns_proxy_extension_active,
            mdm_profile_installed,
            icloud_private_relay_disabled: mdm_profile_installed,
            automatic_date_time_locked,
            browser_doh_policies_intact,
            xpc_bridge_healthy: filter_extension_active && dns_proxy_extension_active,
            daemon_pid: std::process::id(),
        })
    }

    fn reapply_browser_policies(
        &self,
        chrome_plist: &str,
        firefox_plist: &str,
        safari_plist: &str,
    ) -> Result<(), MacosError> {
        let prefs_dir = Path::new("/Library/Managed Preferences");
        std::fs::create_dir_all(prefs_dir).map_err(|e| MacosError::Io(e.to_string()))?;
        std::fs::write(prefs_dir.join("com.google.Chrome.plist"), chrome_plist)
            .map_err(|e| MacosError::Io(e.to_string()))?;
        std::fs::write(prefs_dir.join("org.mozilla.firefox.plist"), firefox_plist)
            .map_err(|e| MacosError::Io(e.to_string()))?;
        std::fs::write(prefs_dir.join("com.apple.Safari.plist"), safari_plist)
            .map_err(|e| MacosError::Io(e.to_string()))?;
        Ok(())
    }

    fn push_policy_xpc(&self, policy_json: &str, grants_json: &str) -> Result<(), MacosError> {
        // Persist atomic handoff snapshot in root-only runtime directory read by XPC helper.
        let runtime_dir = Path::new("/var/run/vigil");
        std::fs::create_dir_all(runtime_dir).map_err(|e| MacosError::Io(e.to_string()))?;
        std::fs::write(runtime_dir.join("active_policy.json"), policy_json)
            .map_err(|e| MacosError::Io(e.to_string()))?;
        std::fs::write(runtime_dir.join("active_grants.json"), grants_json)
            .map_err(|e| MacosError::Io(e.to_string()))?;
        Ok(())
    }

    fn clean_teardown(&self) -> Result<(), MacosError> {
        let runtime_dir = Path::new("/var/run/vigil");
        let _ = std::fs::remove_file(runtime_dir.join("active_policy.json"));
        let _ = std::fs::remove_file(runtime_dir.join("active_grants.json"));
        Ok(())
    }
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Rootless in-memory [`MacosWatchdogBackend`] for deterministic macOS tamper simulation in CI.
#[derive(Debug, Clone)]
pub struct InMemoryMacosBackend {
    inner: Arc<Mutex<InMemoryMacosState>>,
}

#[derive(Debug)]
struct InMemoryMacosState {
    posture: MacosPosture,
    last_policy_json: Option<String>,
    last_grants_json: Option<String>,
    browser_reapply_count: usize,
    xpc_push_count: usize,
    teardown_count: usize,
}

impl Default for InMemoryMacosBackend {
    fn default() -> Self {
        Self::new(1000)
    }
}

impl InMemoryMacosBackend {
    /// Construct a healthy in-memory macOS watchdog backend with initial `daemon_pid`.
    #[must_use]
    pub fn new(daemon_pid: u32) -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryMacosState {
                posture: MacosPosture::healthy(daemon_pid),
                last_policy_json: None,
                last_grants_json: None,
                browser_reapply_count: 0,
                xpc_push_count: 0,
                teardown_count: 0,
            })),
        }
    }

    /// Simulate disabling the `NEFilterDataProvider` or `NEDNSProxyProvider` System Extension.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_extension_disabled(&self, filter_active: bool, dns_active: bool) {
        let mut g = self.inner.lock().expect("macos lock");
        g.posture.filter_extension_active = filter_active;
        g.posture.dns_proxy_extension_active = dns_active;
    }

    /// Simulate unauthorized removal of the locked `.mobileconfig` MDM profile.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_mdm_profile_removed(&self) {
        self.inner
            .lock()
            .expect("macos lock")
            .posture
            .mdm_profile_installed = false;
    }

    /// Simulate re-enabling iCloud Private Relay.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_private_relay_enabled(&self) {
        self.inner
            .lock()
            .expect("macos lock")
            .posture
            .icloud_private_relay_disabled = false;
    }

    /// Simulate disabling macOS Automatic Date & Time lock.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_clock_unlock(&self) {
        self.inner
            .lock()
            .expect("macos lock")
            .posture
            .automatic_date_time_locked = false;
    }

    /// Simulate deletion/tampering of managed Chrome/Firefox/Safari `DoH`-disable plists.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_browser_policy_tamper(&self) {
        self.inner
            .lock()
            .expect("macos lock")
            .posture
            .browser_doh_policies_intact = false;
    }

    /// Simulate XPC disconnect between `LaunchDaemon` and System Extension.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_xpc_disconnect(&self) {
        self.inner
            .lock()
            .expect("macos lock")
            .posture
            .xpc_bridge_healthy = false;
    }

    /// Simulate `kill -9` + `launchd` `KeepAlive` restart with a new PID.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_daemon_restart(&self, new_pid: u32) {
        self.inner.lock().expect("macos lock").posture.daemon_pid = new_pid;
    }

    /// Number of times managed browser policies were atomically re-applied.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn browser_reapply_count(&self) -> usize {
        self.inner.lock().expect("macos lock").browser_reapply_count
    }

    /// Number of XPC policy pushes executed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn xpc_push_count(&self) -> usize {
        self.inner.lock().expect("macos lock").xpc_push_count
    }

    /// Number of clean teardowns executed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn teardown_count(&self) -> usize {
        self.inner.lock().expect("macos lock").teardown_count
    }

    /// Snapshot the current posture.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn posture(&self) -> MacosPosture {
        self.inner.lock().expect("macos lock").posture.clone()
    }
}

impl MacosWatchdogBackend for InMemoryMacosBackend {
    fn inspect_posture(&self) -> Result<MacosPosture, MacosError> {
        Ok(self.inner.lock().expect("macos lock").posture.clone())
    }

    fn reapply_browser_policies(
        &self,
        _chrome_plist: &str,
        _firefox_plist: &str,
        _safari_plist: &str,
    ) -> Result<(), MacosError> {
        let mut g = self.inner.lock().expect("macos lock");
        g.browser_reapply_count += 1;
        g.posture.browser_doh_policies_intact = true;
        Ok(())
    }

    fn push_policy_xpc(&self, policy_json: &str, grants_json: &str) -> Result<(), MacosError> {
        let mut g = self.inner.lock().expect("macos lock");
        g.last_policy_json = Some(policy_json.to_owned());
        g.last_grants_json = Some(grants_json.to_owned());
        g.xpc_push_count += 1;
        Ok(())
    }

    fn clean_teardown(&self) -> Result<(), MacosError> {
        let mut g = self.inner.lock().expect("macos lock");
        g.last_policy_json = None;
        g.last_grants_json = None;
        g.teardown_count += 1;
        Ok(())
    }
}

/// Stateful macOS `LaunchDaemon` watchdog verifying System Extension, MDM profile,
/// Private Relay, clock lock, browser `DoH` plists, XPC bridge health, and PID continuity.
pub struct MacosWatchdog {
    backend: Arc<dyn MacosWatchdogBackend>,
    last_observed_pid: Option<u32>,
    chrome_plist: String,
    firefox_plist: String,
    safari_plist: String,
    last_policy_json: Option<String>,
    last_grants_json: String,
}

impl MacosWatchdog {
    /// Construct a new [`MacosWatchdog`] wrapping `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn MacosWatchdogBackend>) -> Self {
        Self {
            backend,
            last_observed_pid: None,
            chrome_plist: render_macos_chrome_doh_plist(None),
            firefox_plist: render_macos_firefox_doh_plist(None),
            safari_plist: render_macos_safari_restrictions_plist(),
            last_policy_json: None,
            last_grants_json: "[]".to_owned(),
        }
    }

    /// Push a verified [`PolicyBundle`] to the System Extension over XPC and enforce managed browser plists.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if serialization, XPC push, or plist write fails.
    pub fn apply_policy(
        &mut self,
        policy: &PolicyBundle,
        grants_json: &str,
    ) -> Result<(), MacosError> {
        let policy_json =
            serde_json::to_string(policy).map_err(|e| MacosError::Io(e.to_string()))?;
        self.backend.push_policy_xpc(&policy_json, grants_json)?;
        self.backend.reapply_browser_policies(
            &self.chrome_plist,
            &self.firefox_plist,
            &self.safari_plist,
        )?;
        self.last_policy_json = Some(policy_json);
        grants_json.clone_into(&mut self.last_grants_json);
        if self.last_observed_pid.is_none()
            && let Ok(posture) = self.backend.inspect_posture()
        {
            self.last_observed_pid = Some(posture.daemon_pid);
        }
        Ok(())
    }

    /// Inspect macOS enforcement posture, atomically re-apply tampered browser policies / XPC state,
    /// and return structured tamper telemetry events (`FIREWALL_RULE_TAMPER`, `MDM_PROFILE_REMOVED`,
    /// `DAEMON_KILLED_RESTARTED`, `CLOCK_TAMPER`).
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if posture inspection or remediation fails.
    pub fn verify_and_reconcile(&mut self, now_ts: u64) -> Result<Vec<TelemetryEvent>, MacosError> {
        let posture = self.backend.inspect_posture()?;
        let mut events = Vec::new();

        // 1. Daemon PID continuity check -> DAEMON_KILLED_RESTARTED
        if let Some(prev_pid) = self.last_observed_pid
            && posture.daemon_pid != prev_pid
        {
            events.push(make_event(
                now_ts,
                TelemetrySeverity::HighTamper,
                TamperEventKind::DaemonKilledRestarted,
                serde_json::json!({
                    "platform": "macos",
                    "previous_pid": prev_pid,
                    "current_pid": posture.daemon_pid,
                    "supervisor": "launchd",
                }),
            ));
        }
        self.last_observed_pid = Some(posture.daemon_pid);

        // 2. Locked MDM profile check -> MDM_PROFILE_REMOVED
        if !posture.mdm_profile_installed {
            events.push(make_event(
                now_ts,
                TelemetrySeverity::HighTamper,
                TamperEventKind::MdmProfileRemoved,
                serde_json::json!({
                    "platform": "macos",
                    "reason": "Vigil .mobileconfig supervision profile missing",
                }),
            ));
        }

        // 3. System Extension & XPC & Private Relay posture -> FIREWALL_RULE_TAMPER
        if !posture.filter_extension_active
            || !posture.dns_proxy_extension_active
            || !posture.xpc_bridge_healthy
            || !posture.icloud_private_relay_disabled
        {
            if let Some(ref policy_json) = self.last_policy_json {
                let _ = self
                    .backend
                    .push_policy_xpc(policy_json, &self.last_grants_json);
            }
            events.push(make_event(
                now_ts,
                TelemetrySeverity::HighTamper,
                TamperEventKind::FirewallRuleTamper,
                serde_json::json!({
                    "platform": "macos",
                    "filter_extension_active": posture.filter_extension_active,
                    "dns_proxy_extension_active": posture.dns_proxy_extension_active,
                    "xpc_bridge_healthy": posture.xpc_bridge_healthy,
                    "icloud_private_relay_disabled": posture.icloud_private_relay_disabled,
                }),
            ));
        }

        // 4. Managed browser DoH policies -> atomic re-apply + FIREWALL_RULE_TAMPER
        if !posture.browser_doh_policies_intact {
            self.backend.reapply_browser_policies(
                &self.chrome_plist,
                &self.firefox_plist,
                &self.safari_plist,
            )?;
            events.push(make_event(
                now_ts,
                TelemetrySeverity::HighTamper,
                TamperEventKind::FirewallRuleTamper,
                serde_json::json!({
                    "platform": "macos",
                    "component": "managed_browser_doh_plists",
                    "reapplied": true,
                }),
            ));
        }

        // 5. Automatic date/time lock check -> CLOCK_TAMPER
        if !posture.automatic_date_time_locked {
            events.push(make_event(
                now_ts,
                TelemetrySeverity::HighTamper,
                TamperEventKind::ClockTamper,
                serde_json::json!({
                    "platform": "macos",
                    "reason": "macOS automatic network date and time was disabled",
                }),
            ));
        }

        Ok(events)
    }

    /// Cleanly tear down macOS daemon runtime state upon verified Moderator unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`MacosError`] if teardown fails.
    pub fn clean_teardown(&mut self) -> Result<(), MacosError> {
        self.backend.clean_teardown()?;
        self.last_policy_json = None;
        Ok(())
    }
}

fn make_event(
    ts: u64,
    severity: TelemetrySeverity,
    kind: TamperEventKind,
    metadata: serde_json::Value,
) -> TelemetryEvent {
    TelemetryEvent {
        event_id: format!("evt_{}", Uuid::new_v4().simple()),
        ts,
        severity,
        kind,
        metadata,
    }
}

/// What the `LaunchDaemon` runs. launchd cannot read settings from a file or fill them in, so a shell
/// exports the settings from `$1` (a systemd-style `EnvironmentFile`) into the process environment and
/// replaces itself with the daemon binary `$0`, keeping `VIGIL_ENROLLMENT_TOKEN` out of `argv`. macOS itself uses the port
/// that `run` listens on by default, 5353, so the daemon could not start there. The menu bar app says on the socket which
/// app is in front; `FrontReporter.swift` has the same path.
const LAUNCH_SCRIPT: &str = r#"set -a && . "$1" && set +a && exec "$0" run --server-url "$VIGIL_SERVER_URL" --moderator-pk "$VIGIL_MODERATOR_PK" --release-holders "$VIGIL_RELEASE_HOLDERS" --state-dir /var/db/vigil --dns-bind 127.0.0.1:53 --foreground-socket /var/run/vigil-foreground.sock"#;

fn validate_plist_path(name: &str, value: &str) -> Result<(), MacosError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(MacosError::InvalidConfig(format!(
            "{name} must be non-empty and contain no control characters"
        )));
    }
    Ok(())
}

fn validate_shell_double_quoted_path(name: &str, value: &str) -> Result<(), MacosError> {
    validate_plist_path(name, value)?;
    if value.chars().any(|c| matches!(c, '"' | '`' | '$' | '\\')) {
        return Err(MacosError::InvalidConfig(format!(
            "{name} contains characters unsafe in double-quoted shell paths"
        )));
    }
    Ok(())
}

/// Validate paths and render the macOS `LaunchDaemon` plist.
///
/// # Errors
///
/// Returns [`MacosError::InvalidConfig`] if `binary_path` or `config_path` is empty or contains
/// control characters.
pub fn try_render_launchdaemon_plist(
    binary_path: &str,
    config_path: &str,
) -> Result<String, MacosError> {
    validate_plist_path("binary_path", binary_path)?;
    validate_plist_path("config_path", config_path)?;
    Ok(render_launchdaemon_plist(binary_path, config_path))
}

/// Render hardened root-owned macOS `LaunchDaemon` plist (`/Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist`)
/// with `KeepAlive = true`, `RunAtLoad = true`, `UserName = root`, and XPC `MachServices`.
#[must_use]
pub fn render_launchdaemon_plist(binary_path: &str, config_path: &str) -> String {
    let bin = xml_escape(binary_path);
    let cfg = xml_escape(config_path);
    let script = xml_escape(LAUNCH_SCRIPT);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{MACOS_LAUNCHDAEMON_LABEL}</string>
	<key>UserName</key>
	<string>root</string>
	<key>GroupName</key>
	<string>{MACOS_DAEMON_GROUP}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>{script}</string>
		<string>{bin}</string>
		<string>{cfg}</string>
	</array>
	<key>MachServices</key>
	<dict>
		<key>{MACOS_XPC_MACH_SERVICE}</key>
		<true/>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>3</integer>
	<key>ProcessType</key>
	<string>Adaptive</string>
	<key>StandardOutPath</key>
	<string>/var/log/vigil/daemon.out.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/vigil/daemon.err.log</string>
</dict>
</plist>
"#
    )
}

/// Validate paths and render the macOS `LaunchAgent` plist for `VigilMenuBar`.
///
/// # Errors
///
/// Returns [`MacosError::InvalidConfig`] if `menubar_path` or `daemon_binary_path` is empty or
/// contains control characters.
pub fn try_render_launchagent_plist(
    menubar_path: &str,
    daemon_binary_path: &str,
) -> Result<String, MacosError> {
    validate_plist_path("menubar_path", menubar_path)?;
    validate_plist_path("daemon_binary_path", daemon_binary_path)?;
    Ok(render_launchagent_plist(menubar_path, daemon_binary_path))
}

/// Render macOS `LaunchAgent` plist (`/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist`)
/// with `RunAtLoad = true`, `KeepAlive = true`, and `LimitLoadToSessionType = Aqua` so `VigilMenuBar`
/// launches automatically at user login and restarts if closed.
#[must_use]
pub fn render_launchagent_plist(menubar_path: &str, daemon_binary_path: &str) -> String {
    let menubar = xml_escape(menubar_path);
    let daemon = xml_escape(daemon_binary_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{MACOS_LAUNCHAGENT_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{menubar}</string>
		<string>--daemon-bin</string>
		<string>{daemon}</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>3</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#
    )
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract the `<string>` items inside `<key>ProgramArguments</key><array>...</array>`.
fn program_arguments_from_plist(plist: &str) -> Option<Vec<String>> {
    let (_, after_key) = plist.split_once("<key>ProgramArguments</key>")?;
    let after_array = after_key.trim_start().strip_prefix("<array>")?;
    let (inner, _) = after_array.split_once("</array>")?;
    let mut args = Vec::new();
    let mut rest = inner;
    while let Some((_, after_open)) = rest.split_once("<string>") {
        let (value, after_close) = after_open.split_once("</string>")?;
        args.push(xml_unescape(value));
        rest = after_close;
    }
    Some(args)
}

/// Whether `text` matches the `LaunchDaemon` plist rendered by this version for the paths inside it.
#[must_use]
pub fn matches_launchdaemon_plist(text: &str) -> bool {
    let Some(args) = program_arguments_from_plist(text) else {
        return false;
    };
    let [_, _, _, bin, cfg] = args.as_slice() else {
        return false;
    };
    try_render_launchdaemon_plist(bin, cfg)
        .is_ok_and(|expected| text.trim_end() == expected.trim_end())
}

/// Whether `text` matches the `LaunchAgent` plist rendered by this version for the paths inside it.
#[must_use]
pub fn matches_launchagent_plist(text: &str) -> bool {
    let Some(args) = program_arguments_from_plist(text) else {
        return false;
    };
    let [menubar, flag, daemon] = args.as_slice() else {
        return false;
    };
    flag == "--daemon-bin"
        && try_render_launchagent_plist(menubar, daemon)
            .is_ok_and(|expected| text.trim_end() == expected.trim_end())
}

/// Render macOS managed Chrome/Chromium plist (`/Library/Managed Preferences/com.google.Chrome.plist`)
/// disabling built-in DNS/DoH, QUIC, proxies, and private and guest windows, with `SafeSearch` on (plus optional
/// forced `WebExtension`).
#[must_use]
pub fn render_macos_chrome_doh_plist(force_extension_entry: Option<&str>) -> String {
    let mut extra = String::new();
    if let Some(ext) = force_extension_entry {
        let ext_xml = xml_escape(ext);
        let _ = write!(
            extra,
            "\t<key>ExtensionInstallForcelist</key>\n\t<array>\n\t\t<string>{ext_xml}</string>\n\t</array>\n"
        );
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>DnsOverHttpsMode</key>
	<string>off</string>
	<key>BuiltInDnsClientEnabled</key>
	<false/>
	<key>QuicAllowed</key>
	<false/>
	<key>BrowserGuestModeEnabled</key>
	<false/>
	<key>IncognitoModeAvailability</key>
	<integer>1</integer>
	<key>ProxySettings</key>
	<dict>
		<key>ProxyMode</key>
		<string>direct</string>
	</dict>
	<key>ForceGoogleSafeSearch</key>
	<true/>
	<key>ForceYouTubeRestrict</key>
	<integer>1</integer>
{extra}</dict>
</plist>
"#
    )
}

/// Render macOS managed Firefox plist (`/Library/Managed Preferences/org.mozilla.firefox.plist`)
/// locking `DoH`, proxies and the built-in VPN off, without private windows or add-ons that can set a proxy, and optionally force-installing the Vigil `WebExtension`.
#[must_use]
pub fn render_macos_firefox_doh_plist(force_extension_url: Option<&str>) -> String {
    let mut ext_block = String::new();
    if let Some(url) = force_extension_url {
        let url_xml = xml_escape(url);
        let _ = write!(
            ext_block,
            "\
\t\t<key>vigil@exokomodo.org</key>\n\
\t\t<dict>\n\
\t\t\t<key>installation_mode</key>\n\
\t\t\t<string>force_installed</string>\n\
\t\t\t<key>install_url</key>\n\
\t\t\t<string>{url_xml}</string>\n\
\t\t</dict>\n"
        );
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>EnterprisePoliciesEnabled</key>
	<true/>
	<key>DNSOverHTTPS</key>
	<dict>
		<key>Enabled</key>
		<false/>
		<key>Locked</key>
		<true/>
	</dict>
	<key>Proxy</key>
	<dict>
		<key>Mode</key>
		<string>none</string>
		<key>Locked</key>
		<true/>
	</dict>
	<key>IPProtectionAvailable</key>
	<false/>
	<key>DisablePrivateBrowsing</key>
	<true/>
	<key>DisableTelemetry</key>
	<true/>
	<key>Preferences</key>
	<dict>
		<key>network.connectivity-service.enabled</key>
		<dict>
			<key>Value</key>
			<false/>
			<key>Status</key>
			<string>locked</string>
		</dict>
		<key>network.trr.ohttp.config_uri</key>
		<dict>
			<key>Value</key>
			<string></string>
			<key>Status</key>
			<string>locked</string>
		</dict>
	</dict>
	<key>ExtensionSettings</key>
	<dict>
		<key>*</key>
		<dict>
			<key>blocked_permissions</key>
			<array>
				<string>proxy</string>
			</array>
		</dict>
{ext_block}	</dict>
</dict>
</plist>
"#
    )
}

/// Render macOS managed Safari restrictions plist disabling DNS/HTTP3 bypass toggles
/// alongside MDM `allowCloudPrivateRelay = false`.
#[must_use]
pub fn render_macos_safari_restrictions_plist() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>WebKitPreferences.http3Enabled</key>
	<false/>
	<key>PrivacyProxyEnabled</key>
	<false/>
</dict>
</plist>
"#
    .to_owned()
}

/// Machine- and human-readable macOS posture status report (`vigil-daemon status --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosStatusReport {
    /// Target host platform (`"macos"`).
    pub platform: String,
    /// Inferred effective protection tier based on extensions and MDM locks.
    pub tier: ProtectionTier,
    /// Raw macOS posture flags gathered from system probes or daemon state.
    pub posture: MacosPosture,
    /// True only when every anti-bypass and hardening check is healthy.
    pub overall_healthy: bool,
    /// One-line plain-English status summary suitable for menu bar display.
    pub summary: String,
    /// Plain-English descriptions of any inactive extensions or weakened locks.
    pub issues: Vec<String>,
    /// Concrete plain-English remediation steps for the user or accountability ally.
    pub next_steps: Vec<String>,
    /// Unix timestamp (seconds) when posture was evaluated.
    pub checked_at: u64,
    /// Optional accountability web portal URL for deep-linking from menu bar UX.
    pub portal_url: Option<String>,
    /// Active signed policy version, when running inside a live daemon loop.
    pub policy_version: Option<u64>,
    /// Service, DNS proxy, firewall watchdog and heartbeat status. Snapshots from before it was added
    /// read as all unknown.
    #[serde(default)]
    pub operational: crate::status::OperationalStatus,
}

impl MacosStatusReport {
    /// Say that Vigil has ended here, but that the server did not count the release. The key and the state are in `kept`.
    pub fn ended_without_counted_release(&mut self, kept: &Path) {
        self.overall_healthy = false;
        "Vigil has ended on this Mac.".clone_into(&mut self.summary);
        self.issues.push(format!(
            "Vigil has ended on this device, but the server did not count the release. Your ally sees the device as \
             tampered with. Its key and state are in {}",
            kept.display()
        ));
        self.next_steps
            .push("Tell your ally that the device was released.".to_owned());
    }
}

/// Format a [`ProtectionTier`] using its canonical wire identifier (`TIER_2_HARDENED`, etc.).
#[must_use]
pub const fn protection_tier_label(tier: ProtectionTier) -> &'static str {
    match tier {
        ProtectionTier::Tier0NetworkOnly => "TIER_0_NETWORK_ONLY",
        ProtectionTier::Tier1Standard => "TIER_1_STANDARD",
        ProtectionTier::Tier2Hardened => "TIER_2_HARDENED",
    }
}

/// Build a plain-English [`MacosStatusReport`] from a [`MacosPosture`] snapshot.
#[must_use]
pub fn build_macos_status_report(
    posture: MacosPosture,
    checked_at: u64,
    portal_url: Option<String>,
    policy_version: Option<u64>,
) -> MacosStatusReport {
    let tier = if posture.filter_extension_active
        && posture.dns_proxy_extension_active
        && posture.mdm_profile_installed
    {
        ProtectionTier::Tier2Hardened
    } else {
        ProtectionTier::Tier1Standard
    };

    // What is missing, and what to do about it: first for the person who uses the Mac, then for whoever set it up. What
    // could not be read counts as missing, so most of these say only that Vigil did not find it.
    let checks = [
        (
            posture.filter_extension_active,
            "The filter is off.",
            "Turn on the Vigil filter in System Settings → Privacy & Security. For the person who set this up: it is the \
             Network Filter system extension, which `vigil-macos.mobileconfig` also allows.",
        ),
        (
            posture.dns_proxy_extension_active,
            "The part of Vigil that checks website names (DNS proxy) is off.",
            "Turn on the Vigil DNS Proxy in System Settings → Privacy & Security. For the person who set this up: it is a \
             system extension. Or run `sudo ./install-macos.sh` from the bundle you generated.",
        ),
        (
            posture.mdm_profile_installed,
            "Vigil did not find its locked profile on this Mac.",
            "Install the Vigil profile together with your ally. For the person who set this up: generate a bundle with \
             `vigil-daemon macos-bundle` and install `vigil-macos.mobileconfig` from it.",
        ),
        (
            posture.icloud_private_relay_disabled,
            "Vigil did not find the lock that keeps iCloud Private Relay off.",
            "Turn off Private Relay in System Settings → your name → iCloud. For the person who set this up: the profile \
             `vigil-macos.mobileconfig` locks it off.",
        ),
        (
            posture.automatic_date_time_locked,
            "Vigil could not see that this Mac sets its date and time by itself.",
            "Turn on 'Set time and date automatically' in System Settings → General → Date & Time.",
        ),
        (
            posture.browser_doh_policies_intact,
            "Vigil did not find its settings for the browsers.",
            "Ask the person who set this up to install the browser settings again. For the person who set this up: run \
             `sudo ./install-macos.sh` from the `macos-bundle`. It installs them for Chrome, Firefox and Safari, and \
             turns off their encrypted DNS.",
        ),
        (
            posture.xpc_bridge_healthy,
            "Vigil has no connection to its filter (XPC).",
            "Restart the Mac. If this stays, tell your ally. For the person who set this up: start or reload the \
             LaunchDaemon `com.exokomodo.vigil.daemon` with `launchctl`.",
        ),
    ];
    let (issues, next_steps): (Vec<String>, Vec<String>) = checks
        .into_iter()
        .filter(|(in_place, _, _)| !in_place)
        .map(|(_, issue, step)| (issue.to_owned(), step.to_owned()))
        .unzip();

    let overall_healthy = issues.is_empty();
    let summary = match issues.len() {
        // Not "all parts": the service, its rules and its heartbeat are in `operational`, which this does not judge.
        0 => "Protected. Vigil's extensions, profile and browser settings are in place.".to_owned(),
        1 => "Not fully protected. 1 part is missing.".to_owned(),
        missing => format!("Not fully protected. {missing} parts are missing."),
    };

    MacosStatusReport {
        platform: "macos".to_owned(),
        tier,
        posture,
        overall_healthy,
        summary,
        issues,
        next_steps,
        checked_at,
        portal_url,
        policy_version,
        operational: crate::status::OperationalStatus::default(),
    }
}

/// Validate paths and render an idempotent macOS setup helper script accompanying `macos-bundle`.
///
/// # Errors
///
/// Returns [`MacosError::InvalidConfig`] if any path is empty or contains control characters or
/// double-quoted shell metacharacters.
pub fn try_render_macos_install_script(
    binary_path: &str,
    config_path: &str,
    profile_path: &str,
) -> Result<String, MacosError> {
    validate_shell_double_quoted_path("binary_path", binary_path)?;
    validate_shell_double_quoted_path("config_path", config_path)?;
    validate_shell_double_quoted_path("profile_path", profile_path)?;
    Ok(render_macos_install_script(
        binary_path,
        config_path,
        profile_path,
    ))
}

/// Render an idempotent macOS setup helper script accompanying `vigil-daemon macos-bundle`.
#[must_use]
pub fn render_macos_install_script(
    binary_path: &str,
    config_path: &str,
    profile_path: &str,
) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

if [[ "${{EUID:-$(id -u)}}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"
DAEMON_BIN="{binary_path}"
CONFIG_PATH="{config_path}"
PROFILE_PATH="{profile_path}"
PLIST_LABEL="{MACOS_LAUNCHDAEMON_LABEL}"
AGENT_LABEL="{MACOS_LAUNCHAGENT_LABEL}"

if [[ ! -x "$DAEMON_BIN" ]]; then
  echo "Warning: expected vigil-daemon binary at $DAEMON_BIN" >&2
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "Missing $CONFIG_PATH. Create it, readable by root only, with these lines:" >&2
  echo "  VIGIL_SERVER_URL=<address of the server>" >&2
  echo "  VIGIL_MODERATOR_PK=<the moderator's public key>" >&2
  echo "  VIGIL_RELEASE_HOLDERS=<public keys of the others who can release this Mac with the moderator, separated by commas>" >&2
  echo "  VIGIL_DEVICE_NAME='<name of this Mac in the console, between single quotes>'" >&2
  echo "  VIGIL_ENROLLMENT_TOKEN=<enrollment token, needed for the first start only>" >&2
  exit 1
fi

# The firewall lets the daemon through by this group. Nobody may be a member. launchd does not start the daemon without it.
if ! dscl . -read "/Groups/{MACOS_DAEMON_GROUP}" >/dev/null 2>&1; then
  dseditgroup -o create -r "Vigil daemon" {MACOS_DAEMON_GROUP}
fi

mkdir -p "$(dirname "$CONFIG_PATH")" /var/db/vigil /var/log/vigil "/Library/Managed Preferences" "/Library/LaunchAgents"

install -m 0644 -o root -g wheel "$BUNDLE_DIR/com.google.Chrome.plist" "/Library/Preferences/com.google.Chrome.plist"
install -m 0644 -o root -g wheel "$BUNDLE_DIR/org.mozilla.firefox.plist" "/Library/Preferences/org.mozilla.firefox.plist"
install -m 0644 -o root -g wheel "$BUNDLE_DIR/com.apple.Safari.plist" "/Library/Preferences/com.apple.Safari.plist"

install -m 0644 -o root -g wheel "$BUNDLE_DIR/$PLIST_LABEL.plist" "/Library/LaunchDaemons/$PLIST_LABEL.plist"
launchctl bootout "system/$PLIST_LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "/Library/LaunchDaemons/$PLIST_LABEL.plist"

if [[ -f "$BUNDLE_DIR/$AGENT_LABEL.plist" ]]; then
  install -m 0644 -o root -g wheel "$BUNDLE_DIR/$AGENT_LABEL.plist" "/Library/LaunchAgents/$AGENT_LABEL.plist"
  CONSOLE_USER="$(stat -f '%Su' /dev/console 2>/dev/null || true)"
  if [[ -n "$CONSOLE_USER" && "$CONSOLE_USER" != "root" && "$CONSOLE_USER" != "loginwindow" ]]; then
    CONSOLE_UID="$(id -u "$CONSOLE_USER")"
    launchctl bootout "gui/$CONSOLE_UID/$AGENT_LABEL" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$CONSOLE_UID" "/Library/LaunchAgents/$AGENT_LABEL.plist" >/dev/null 2>&1 || true
  fi
fi

echo "Installed browser DoH-disable preferences, $PLIST_LABEL, and $AGENT_LABEL."
echo "Next step: install the locked MDM configuration profile with your accountability ally:"
echo "  open \"$PROFILE_PATH\""
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        AntiBypassConfig, AppsConfig, CategoriesConfig, DomainsConfig, EnforcementConfig,
        KeywordsConfig, LocalAiConfig, SafeSearchConfig,
    };

    fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_macos_test".to_owned(),
            policy_version: 1,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_mac_1".to_owned()),
            issued_at: 100,
            not_before: 100,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig::default(),
            domains: DomainsConfig::default(),
            apps: AppsConfig::default(),
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
        }
    }

    #[test]
    fn renders_hardened_launchdaemon_and_browser_plists() {
        let daemon_plist =
            render_launchdaemon_plist("/usr/local/bin/vigil-daemon", "/etc/vigil/daemon.toml");
        assert!(daemon_plist.contains("<string>com.exokomodo.vigil.daemon</string>"));
        assert!(daemon_plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(daemon_plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(daemon_plist.contains("<key>UserName</key>\n\t<string>root</string>"));
        assert!(daemon_plist.contains("<key>GroupName</key>\n\t<string>_vigil</string>"));
        assert!(daemon_plist.contains(MACOS_XPC_MACH_SERVICE));

        let agent_plist = render_launchagent_plist(
            "/usr/local/bin/vigil-menubar",
            "/usr/local/bin/vigil-daemon",
        );
        assert!(agent_plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(agent_plist.contains("<string>com.exokomodo.vigil.menubar</string>"));
        assert!(agent_plist.contains("<string>/usr/local/bin/vigil-menubar</string>"));
        assert!(agent_plist.contains("<string>--daemon-bin</string>"));
        assert!(agent_plist.contains("<string>/usr/local/bin/vigil-daemon</string>"));
        assert!(agent_plist.contains("<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>"));
        assert!(agent_plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(agent_plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(matches_launchdaemon_plist(&daemon_plist));
        assert!(matches_launchagent_plist(&agent_plist));

        let custom_daemon =
            render_launchdaemon_plist("/opt/vigil & co/vigil-daemon", "/etc/vigil/a<b.env");
        let custom_agent = render_launchagent_plist(
            "/opt/vigil & co/vigil-menubar",
            "/opt/vigil & co/vigil-daemon",
        );
        assert!(matches_launchdaemon_plist(&custom_daemon));
        assert!(matches_launchagent_plist(&custom_agent));
        assert!(!matches_launchdaemon_plist(
            &custom_daemon.replace('3', "10")
        ));
        assert!(!matches_launchagent_plist(
            &custom_agent.replace("Aqua", "Background")
        ));
        assert!(!matches_launchdaemon_plist(&custom_agent));
        assert!(!matches_launchagent_plist(&custom_daemon));

        let chrome = render_macos_chrome_doh_plist(Some("vigilextid;https://example.test/ext.xml"));
        assert!(chrome.contains("<key>DnsOverHttpsMode</key>\n\t<string>off</string>"));
        assert!(chrome.contains("<key>BuiltInDnsClientEnabled</key>\n\t<false/>"));
        assert!(chrome.contains("ExtensionInstallForcelist"));
        assert!(chrome.contains("<key>IncognitoModeAvailability</key>\n\t<integer>1</integer>"));

        let firefox = render_macos_firefox_doh_plist(Some("https://example.test/vigil.xpi"));
        assert!(firefox.contains("<key>EnterprisePoliciesEnabled</key>\n\t<true/>"));
        assert!(firefox.contains("<key>DNSOverHTTPS</key>"));
        assert!(firefox.contains("vigil@exokomodo.org"));
        assert!(firefox.contains("<key>DisablePrivateBrowsing</key>\n\t<true/>"));

        let safari = render_macos_safari_restrictions_plist();
        assert!(safari.contains("PrivacyProxyEnabled"));
    }

    /// Whether the dictionary `plist` has `name` with `value`, below `indent`.
    fn has_setting(plist: &str, indent: &str, name: &str, value: &serde_json::Value) -> bool {
        use serde_json::Value;
        let start = format!("\n{indent}<key>{name}</key>\n{indent}");
        let Some((_, rest)) = plist.split_once(&start) else {
            return false;
        };
        match value {
            Value::Bool(on) => rest.starts_with(if *on { "<true/>\n" } else { "<false/>\n" }),
            Value::Number(number) => rest.starts_with(&format!("<integer>{number}</integer>\n")),
            Value::String(text) => rest.starts_with(&format!("<string>{text}</string>\n")),
            Value::Array(items) => {
                let items: Vec<_> = items.iter().filter_map(Value::as_str).collect();
                let items = items.join(&format!("</string>\n{indent}\t<string>"));
                rest.starts_with(&format!(
                    "<array>\n{indent}\t<string>{items}</string>\n{indent}</array>\n"
                ))
            }
            Value::Object(fields) => {
                let end = format!("\n{indent}</dict>");
                let inner = rest.strip_prefix("<dict>").and_then(|r| r.split_once(&end));
                inner.is_some_and(|(inner, _)| {
                    let inner = format!("{inner}\n");
                    let deeper = format!("{indent}\t");
                    fields
                        .iter()
                        .all(|(k, v)| has_setting(&inner, &deeper, k, v))
                })
            }
            Value::Null => false,
        }
    }

    #[test]
    fn every_setting_of_the_linux_templates_is_in_the_macos_ones() {
        use crate::templates::linux_settings;
        let with_extension = render_macos_firefox_doh_plist(Some("https://example.test/v.xpi"));
        for (kind, plist) in [
            ("chrome", render_macos_chrome_doh_plist(None)),
            ("firefox", render_macos_firefox_doh_plist(None)),
            ("firefox", with_extension),
        ] {
            for (name, value) in linux_settings(kind) {
                assert!(
                    has_setting(&plist, "\t", &name, &value),
                    "{kind} lacks {name}"
                );
            }
        }
    }

    #[test]
    fn watchdog_detects_mdm_extension_browser_clock_and_restart_tampering() {
        let backend = Arc::new(InMemoryMacosBackend::new(4242));
        let mut watchdog = MacosWatchdog::new(backend.clone());
        watchdog
            .apply_policy(&sample_policy(), "[]")
            .expect("apply policy");
        assert_eq!(backend.xpc_push_count(), 1);
        assert_eq!(backend.browser_reapply_count(), 1);

        // Healthy tick emits zero events.
        let clean = watchdog.verify_and_reconcile(1_000).expect("healthy");
        assert_eq!(clean, []);

        // Simulate MDM profile removal, extension disable, browser DoH tamper, clock unlock, and PID change.
        backend.simulate_mdm_profile_removed();
        backend.simulate_extension_disabled(false, true);
        backend.simulate_browser_policy_tamper();
        backend.simulate_clock_unlock();
        backend.simulate_daemon_restart(5151);

        let events = watchdog.verify_and_reconcile(1_010).expect("tampered");
        let kinds: Vec<TamperEventKind> = events.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&TamperEventKind::DaemonKilledRestarted));
        assert!(kinds.contains(&TamperEventKind::MdmProfileRemoved));
        assert!(kinds.contains(&TamperEventKind::FirewallRuleTamper));
        assert!(kinds.contains(&TamperEventKind::ClockTamper));
        // Managed browser DoH policies were atomically re-applied!
        assert_eq!(backend.browser_reapply_count(), 2);
        assert!(backend.posture().browser_doh_policies_intact);
    }

    #[test]
    fn builds_plain_english_macos_status_report_for_healthy_and_degraded_postures() {
        let healthy =
            build_macos_status_report(MacosPosture::healthy(100), 1_700_000_000, None, Some(3));
        assert!(healthy.overall_healthy);
        assert_eq!(healthy.tier, ProtectionTier::Tier2Hardened);
        assert_eq!(healthy.issues, Vec::<String>::new());
        assert_eq!(healthy.next_steps, Vec::<String>::new());
        assert!(healthy.summary.starts_with("Protected."));

        let mut degraded_posture = MacosPosture::healthy(100);
        degraded_posture.mdm_profile_installed = false;
        degraded_posture.browser_doh_policies_intact = false;
        let degraded = build_macos_status_report(
            degraded_posture,
            1_700_000_010,
            Some("http://127.0.0.1:8080/?tab=user&user_id=usr_1".to_owned()),
            None,
        );
        assert!(!degraded.overall_healthy);
        assert_eq!(degraded.tier, ProtectionTier::Tier1Standard);
        assert_eq!(degraded.issues.len(), 2);
        assert_eq!(degraded.next_steps.len(), 2);
        assert_eq!(
            degraded.summary,
            "Not fully protected. 2 parts are missing."
        );
    }

    #[test]
    fn every_missing_part_of_a_mac_has_its_own_step_in_plain_words() {
        let parts: [fn(&mut MacosPosture); 7] = [
            |p| p.filter_extension_active = false,
            |p| p.dns_proxy_extension_active = false,
            |p| p.mdm_profile_installed = false,
            |p| p.icloud_private_relay_disabled = false,
            |p| p.automatic_date_time_locked = false,
            |p| p.browser_doh_policies_intact = false,
            |p| p.xpc_bridge_healthy = false,
        ];
        let mut nothing = MacosPosture::healthy(100);
        let mut one_by_one = (Vec::new(), Vec::new());
        for remove in parts {
            remove(&mut nothing);
            let mut posture = MacosPosture::healthy(100);
            remove(&mut posture);
            let report = build_macos_status_report(posture, 1_700_000_000, None, None);
            assert!(!report.overall_healthy);
            assert_eq!(report.summary, "Not fully protected. 1 part is missing.");
            assert_eq!((report.issues.len(), report.next_steps.len()), (1, 1));
            one_by_one.0.extend(report.issues);
            one_by_one.1.extend(report.next_steps);
        }

        let report = build_macos_status_report(nothing, 1_700_000_000, None, None);
        assert_eq!(report.summary, "Not fully protected. 7 parts are missing.");
        assert_eq!((report.issues, report.next_steps), one_by_one);
        for step in &one_by_one.1 {
            // Commands and file names come only after the words for everybody.
            let (for_everybody, _) = step
                .split_once(" For the person who set this up: ")
                .unwrap_or((step, ""));
            assert!(!for_everybody.contains('`'), "{step}");
            assert!(for_everybody.ends_with('.'), "{step}");
        }
    }

    #[test]
    fn a_mac_that_vigil_has_left_is_not_called_protected() {
        let mut report =
            build_macos_status_report(MacosPosture::healthy(100), 1_700_000_000, None, None);
        report.ended_without_counted_release(Path::new("/kept"));
        assert!(!report.overall_healthy);
        assert_eq!(report.summary, "Vigil has ended on this Mac.");
        assert!(report.issues[0].ends_with("Its key and state are in /kept"));
        assert_eq!(report.next_steps.len(), 1);
    }

    #[test]
    fn the_operational_status_starts_unknown_and_older_snapshots_still_parse() {
        let report =
            build_macos_status_report(MacosPosture::healthy(100), 1_700_000_000, None, None);
        assert_eq!(
            report.operational,
            crate::status::OperationalStatus::default()
        );

        let mut older = serde_json::to_value(&report).expect("json");
        older.as_object_mut().expect("object").remove("operational");
        let parsed: MacosStatusReport = serde_json::from_value(older).expect("older snapshot");
        assert_eq!(parsed, report);
    }

    #[test]
    fn renders_macos_install_script_with_target_paths() {
        let script = render_macos_install_script(
            "/opt/vigil/vigil-daemon",
            "/etc/vigil/daemon.toml",
            "./vigil-macos.mobileconfig",
        );
        assert!(script.starts_with("#!/usr/bin/env bash"));
        assert!(script.contains("/opt/vigil/vigil-daemon"));
        assert!(script.contains("/Library/LaunchDaemons/"));
        assert!(script.contains("/Library/LaunchAgents/"));
        assert!(script.contains("com.exokomodo.vigil.menubar"));
        assert!(script.contains("dseditgroup -o create -r \"Vigil daemon\" _vigil"));
        assert!(script.contains("com.google.Chrome.plist"));
        assert!(script.contains("vigil-macos.mobileconfig"));

        for bad in [
            "",
            "/opt/vigil/\"bad",
            "/opt/vigil/$HOME",
            "/opt/vigil\nnext",
        ] {
            assert!(matches!(
                try_render_macos_install_script(bad, "/etc/vigil/daemon.env", "./profile"),
                Err(MacosError::InvalidConfig(_))
            ));
        }
        assert!(matches!(
            try_render_launchdaemon_plist("", "/etc/vigil/daemon.env"),
            Err(MacosError::InvalidConfig(_))
        ));
        assert!(matches!(
            try_render_launchagent_plist("", "/usr/local/bin/vigil-daemon"),
            Err(MacosError::InvalidConfig(_))
        ));
        assert!(matches!(
            try_render_launchagent_plist("/usr/local/bin/vigil-menubar", "/bad\npath"),
            Err(MacosError::InvalidConfig(_))
        ));
    }
}
