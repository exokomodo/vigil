//! Vigil cross-platform desktop enforcement daemon library (`vigil-daemon`).
//!
//! Combines:
//! - Local enforcing DNS resolver proxy (`dns_proxy`) with `SafeSearch`, CNAME-cloaking defense,
//!   ECH stripping, and anti-bypass telemetry;
//! - Linux `nftables` (`inet vigil`) declarative ruleset generator and drift watchdog (`firewall`);
//! - The same rules for `pf` (`pf`) and the DNS settings of a Mac (`mac_dns`), through its own programs
//!   (`system_command`);
//! - macOS `LaunchDaemon` watchdog, XPC policy bridge, and managed plist renderers (`macos`);
//! - Windows Filtering Platform (WFP) persistent filter compiler, tamper subscription watchdog,
//!   Service DACL SDDL, and Chrome/Edge/Firefox Group Policy templates (`windows`);
//! - Signed heartbeat, clock-tamper, grant verification, offline break-glass, and clean unenroll
//!   agent (`agent`);
//! - The queue of unacknowledged reports (`outbox`) and the state directory that keeps it, the
//!   device's identity and its sequence number across restarts (`state`);
//! - The signed, hash-chained journal that proves what happened while the server could not be reached
//!   (`journal`);
//! - The uses of single-use grants (`grant_ledger`);
//! - Today's app sessions under the policy's app limits, and the limit events to report (`app_limits`);
//! - The socket that hands signed grants to the browser extension (`browser_link`);
//! - The files that set that extension up in a browser (`extension_setup`);
//! - Whether a browser runs without it (`extension_watch`);
//! - Which app sessions a sample of the foreground starts, continues and ends (`app_sessions`);
//! - How many connections go to addresses that no allowed DNS answer named (`connection_watch`);
//! - Which process may be closed because its app is denied (`app_closing`);
//! - The compiled list behind the policy's denied categories (`category_list`);
//! - The check whether people on the device can become root (`health`);
//! - The socket over which a Wayland session says what is in front (`session_link`), and how it finds out (`wayland`,
//!   `desktop_front`, `session_bus`), and what a Mac says in its place (`mac_front`);
//! - Loading the firewall rules of the saved policy before the network is set up (`saved_rules`);
//! - Setting up a Linux computer with the file from the console (`set_up`);
//! - The exit of a person who leaves alone, and the clock that counts it (`solo_exit`). Nobody can start one yet;
//! - Root's record of which device this computer is (`enrolled_device`);
//! - Putting back the settings of a Linux (`system_restore`) or macOS (`macos_restore`) system after a release or an exit;
//! - What `vigil-daemon status` reports about the running daemon (`status`, `linux_status`);
//! - Samples of the foreground app and idle state, for usage reports (`usage`);
//! - Pictures of that time for a desktop bar (`usage_chart`);
//! - Today's time by category, for the user's own desktop (`usage_today`);
//! - What a policy will block after its learning week, for the user to go through with their ally (`learning_week`);
//! - Hardened `systemd`, Polkit, and managed browser policy templates (`templates`).

// The unit tests that need a server share the helpers of the integration tests, which name the crate.
#[cfg(test)]
extern crate self as vigil_daemon;

pub mod agent;
pub mod ally_requests;
pub mod app_closing;
pub mod app_limits;
pub mod app_sessions;
pub mod browser_findings;
pub mod browser_link;
pub mod browsers;
pub mod category_list;
#[cfg(unix)]
pub mod closer_link;
pub mod connection_watch;
pub mod denied_apps;
#[cfg(target_os = "linux")]
pub mod desktop_front;
#[cfg(target_os = "linux")]
pub mod desktop_names;
#[cfg(target_os = "linux")]
mod dns_leftovers;
pub mod dns_proxy;
#[cfg(unix)]
pub mod enrolled_device;
pub mod extension_setup;
pub mod extension_watch;
pub mod firewall;
#[cfg(target_os = "linux")]
mod flatpak;
pub mod grant_ledger;
pub mod health;
#[cfg(target_os = "linux")]
pub mod held_process;
#[cfg(not(target_os = "linux"))]
#[path = "held_process_elsewhere.rs"]
pub mod held_process;
#[cfg(target_os = "linux")]
pub mod helper_socket;
pub mod journal;
pub mod learning_week;
pub mod limit_watch;
pub mod linux_status;
pub mod mac_dns;
#[cfg(unix)]
pub mod mac_front;
pub mod macos;
#[cfg(unix)]
pub mod macos_restore;
#[cfg(target_os = "linux")]
pub mod notice_link;
pub mod notices;
pub mod offline_code;
pub mod outbox;
pub mod pf;
#[cfg(unix)]
pub mod rights_link;
pub mod saved_rules;
#[cfg(target_os = "linux")]
pub mod session_bus;
#[cfg(target_os = "linux")]
pub mod session_link;
#[cfg(target_os = "linux")]
pub mod set_up;
pub mod site_requests;
pub mod solo_exit;
pub mod state;
pub mod status;
pub mod system_command;
#[cfg(unix)]
pub mod system_restore;
pub mod templates;
pub mod usage;
pub mod usage_chart;
pub mod usage_today;
pub mod warnings;
#[cfg(target_os = "linux")]
pub mod wayland;
pub mod windows;
#[cfg(target_os = "linux")]
mod x_server;

pub use agent::{
    DaemonAgent, DaemonError, EnrollOptions, HeartbeatTickReport, heartbeat_interval, retry_delay,
};
pub use dns_proxy::{DnsProxy, DnsProxyError, UdpUpstreamResolver, UpstreamResolver};
pub use firewall::{
    FirewallBackend, FirewallError, FirewallWatchdog, InMemoryFirewallBackend, NftablesBackend,
    NftablesConfig, render_nftables_ruleset, ruleset_fingerprint, try_render_nftables_ruleset,
    validate_daemon_user, validate_nftables_config,
};
pub use macos::{
    DEFAULT_MACOS_MENUBAR_PATH, InMemoryMacosBackend, MACOS_LAUNCHAGENT_LABEL,
    MACOS_LAUNCHAGENT_PLIST, MACOS_LAUNCHDAEMON_LABEL, MACOS_LAUNCHDAEMON_PLIST,
    MACOS_XPC_MACH_SERVICE, MacosError, MacosPosture, MacosStatusReport, MacosWatchdog,
    MacosWatchdogBackend, SystemMacosBackend, build_macos_status_report, matches_launchagent_plist,
    matches_launchdaemon_plist, render_launchagent_plist, render_launchdaemon_plist,
    render_macos_chrome_doh_plist, render_macos_firefox_doh_plist, render_macos_install_script,
    render_macos_safari_restrictions_plist, try_render_launchagent_plist,
    try_render_launchdaemon_plist, try_render_macos_install_script,
};
pub use state::{StateError, StateStore};
pub use windows::{
    InMemoryWfpBackend, VIGIL_WFP_SUBLAYER_GUID, VIGIL_WFP_SUBLAYER_NAME,
    WINDOWS_DEFAULT_SERVICE_SID, WINDOWS_SERVICE_NAME, WfpAction, WfpBackend, WfpChangeCallback,
    WfpConfig, WfpError, WfpFilterChangeEvent, WfpFilterRule, WfpLayer, WfpProtocol, WfpRuleset,
    WfpWatchdog, WindowsBrowserPolicyOptions, compile_wfp_ruleset, render_service_dacl_sddl,
    render_service_hardening_commands, render_windows_browser_policies_reg,
    render_windows_firefox_policies_json, try_render_service_hardening_commands,
    validate_wfp_config,
};
