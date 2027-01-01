//! `vigil-daemon` — Linux Enforcement Daemon & Watchdog CLI entrypoint.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinError, JoinSet};
use vigil_core::{
    CloserAnswer, LimitProblemReason, MobileConfigOptions, ModeratorPublicKey, PolicyBundle,
    ReleaseKeyHolders, next_heartbeat_wait, refuse_unlisted_sites, render_mobileconfig,
};
#[cfg(not(target_os = "macos"))]
use vigil_daemon::NftablesBackend;
use vigil_daemon::ally_requests::{self, AllyCall};
#[cfg(target_os = "linux")]
use vigil_daemon::app_closing::TIME_TO_CLOSE;
use vigil_daemon::app_closing::{CloseJob, Look};
use vigil_daemon::browser_findings::{self, BrowserFinding};
#[cfg(unix)]
use vigil_daemon::browser_link;
use vigil_daemon::browsers::survey_browsers;
use vigil_daemon::category_list::DEFAULT_CATEGORY_LIST_PATH;
use vigil_daemon::extension_setup::{ExtensionBrowser, setup_files};
use vigil_daemon::extension_watch::{BrowserLinks, ExtensionLook};
use vigil_daemon::held_process::uptime_ticks;
use vigil_daemon::learning_week::DEFAULT_LEARNING_SOCKET;
#[cfg(unix)]
use vigil_daemon::learning_week::{LearningList, allow_snippet, ask_learning, offer_learning};
use vigil_daemon::linux_status::{
    Device, Enrolled, Findings, Resolver, Rules, Verdict, firewall_in_snapshot,
};
#[cfg(target_os = "macos")]
use vigil_daemon::mac_front::{receive_sessions, sample_foreground};
use vigil_daemon::macos::protection_tier_label;
#[cfg(target_os = "linux")]
use vigil_daemon::notice_link::{self, serve_notices};
use vigil_daemon::notices::{DEFAULT_NOTICE_SOCKET, NoticeFor};
use vigil_daemon::offline_code::{
    DEFAULT_OFFLINE_SOCKET, OFFLINE_SOCKET_ENV, OfflineCall, offline_calls,
};
#[cfg(unix)]
use vigil_daemon::offline_code::{OfflineAnswer, OfflineQuestion};
#[cfg(unix)]
use vigil_daemon::offline_code::{
    ask_offline, render_accepted_lines, render_challenge_lines, render_error_message, serve_offline,
};
#[cfg(target_os = "linux")]
use vigil_daemon::saved_rules::{SavedRules, load_saved_rules};
#[cfg(target_os = "linux")]
use vigil_daemon::session_link::{self, receive_sessions};
use vigil_daemon::site_requests::{self, SiteCall};
use vigil_daemon::state::{PauseState, read_saved, uncounted_release};
use vigil_daemon::status::{
    DNS_PROBE_TIMEOUT, probe_dns_proxy, probe_service_state, render_operational_lines,
    saved_policy_version,
};
use vigil_daemon::templates::{
    CHROMIUM_BROWSERS, CLOSER_SERVICE_TEMPLATE, CLOSER_SOCKET_TEMPLATE, FIREFOX_BROWSERS,
    FLATPAK_BROWSERS, POLKIT_RULE_TEMPLATE, RIGHTS_CHECK_SERVICE_TEMPLATE,
    RIGHTS_CHECK_SOCKET_TEMPLATE, RULES_SERVICE_TEMPLATE, SYSTEMD_UNIT_TEMPLATE, SearchEngine,
    firefox_policy,
};
#[cfg(not(target_os = "macos"))]
use vigil_daemon::usage::sample_foreground;
use vigil_daemon::usage::{SessionReports, USAGE_SAMPLE_INTERVAL, local_utc_offset};
use vigil_daemon::usage_chart::PictureLook;
#[cfg(unix)]
use vigil_daemon::usage_chart::{
    picture_data, picture_data_without_numbers, render_chart, render_ring,
    render_ring_without_numbers,
};
use vigil_daemon::usage_today::{DEFAULT_USAGE_SOCKET, UsageToday};
#[cfg(unix)]
use vigil_daemon::usage_today::{
    ask_usage, known_account, no_answer_in_words, offer_usage, render_usage_lines,
};
use vigil_daemon::{
    DEFAULT_MACOS_MENUBAR_PATH, DaemonAgent, DaemonError, EnrollOptions, FirewallBackend,
    HeartbeatTickReport, MACOS_LAUNCHAGENT_LABEL, MACOS_LAUNCHDAEMON_LABEL, MacosStatusReport,
    MacosWatchdogBackend, NftablesConfig, StateStore, SystemMacosBackend, UdpUpstreamResolver,
    build_macos_status_report, heartbeat_interval, render_macos_chrome_doh_plist,
    render_macos_firefox_doh_plist, render_macos_safari_restrictions_plist, retry_delay,
    try_render_launchagent_plist, try_render_launchdaemon_plist, try_render_macos_install_script,
    try_render_nftables_ruleset,
};

/// How often the foreground is sampled, and events, counters and usage saved between heartbeats.
const CHECKPOINT_INTERVAL: Duration = USAGE_SAMPLE_INTERVAL;

/// How soon the next heartbeat comes after a request to the ally that could not be sent.
const ALLY_RETRY_DELAY: Duration = Duration::from_mins(1);

/// Wait before the next heartbeat when there is more to report than the last one could say.
const FOLLOW_UP_DELAY: Duration = Duration::from_secs(1);

/// Exit code after a request to stop, as for a process that SIGTERM ended. A supervisor that did not make
/// the request can tell it from a release, which ends with 0, and start the daemon again.
const STOPPED_EXIT_CODE: u8 = 143;

/// Shortest time between two watchdog messages.
#[cfg(unix)]
const MIN_KEEPALIVE: Duration = Duration::from_millis(100);

#[derive(Debug, Parser)]
#[command(
    name = "vigil-daemon",
    version,
    about = "Vigil desktop enforcement daemon (local DNS proxy, platform hardening, signed heartbeats)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

const fn default_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Where the daemon keeps its state by default on this platform.
const fn default_state_dir() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/db/vigil"
    } else {
        "/var/lib/vigil"
    }
}

/// Where the daemon answers lookups. The packages for Linux and the `LaunchDaemon` for macOS use the usual port.
const fn default_lookup_address() -> &'static str {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        "127.0.0.1:53"
    } else {
        "127.0.0.1:5353"
    }
}

fn text_scale(text: &str) -> Result<f64, String> {
    let scale = text
        .parse()
        .ok()
        .filter(|scale: &f64| scale.is_finite() && *scale > 0.0);
    scale.ok_or_else(|| "it has to be a number above 0, such as 1.5".to_owned())
}

fn default_device_name() -> String {
    format!("{}-workstation", default_platform())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SetupFileKind {
    /// The managed settings of the extension.
    Settings,
    /// The file that names the helper program.
    Helper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PictureKind {
    /// A small ring for a bar.
    Ring,
    /// A larger chart with the numbers.
    Chart,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)] // There is one, and it is read once.
enum Commands {
    /// Print Linux hardening templates (systemd units, Polkit rule, managed browser policies).
    PrintTemplates {
        /// Template name: `systemd`, `rules-service`, `closer-socket`, `closer-service`, `rights-check-socket`,
        /// `rights-check-service`, `polkit`, `chromium`, `chrome`, `brave`, `edge`, `vivaldi`, `opera`,
        /// `whale`, `firefox`, `librewolf`, `zen`, `waterfox`, `floorp`, or `all`.
        #[arg(long, default_value = "all")]
        kind: String,

        /// Search engine for the address bar, in the browser policies. Browsers built on Chromium do not let
        /// the user change it. Without this option each browser keeps its own.
        #[arg(long)]
        search_engine: Option<SearchEngine>,
    },

    /// Print the two files that let the browser extension open what the ally allows on this device: its managed
    /// settings, with the keys to check with, and the file that names the helper program. Needs an enrolled
    /// device and, for the state directory, root.
    PrintExtensionSetup {
        /// The browser to set up.
        #[arg(long)]
        browser: ExtensionBrowser,

        /// ID of the extension, as `chrome://extensions` shows it. Firefox does not need it.
        #[arg(long)]
        extension_id: Option<String>,

        /// Print only this file, without its path.
        #[arg(long)]
        file: Option<SetupFileKind>,

        /// Path of the installed `vigil-browser-helper`.
        #[arg(long, default_value = "/usr/libexec/vigil-browser-helper")]
        helper_path: String,

        /// State directory of the daemon.
        #[arg(long, default_value = "/var/lib/vigil")]
        state_dir: PathBuf,
    },

    /// Render the declarative `inet vigil` `nftables` ruleset for a policy file (TOML or JSON).
    RenderNft {
        /// Path to policy file (`.toml` or `.json`).
        #[arg(long)]
        policy: PathBuf,

        /// System user exempted from outbound DNS rules.
        #[arg(long, default_value = "_vigil")]
        daemon_user: String,
    },

    /// Enroll this host, or continue as the device it already is, and run the live local DNS proxy + nftables watchdog + heartbeat loop.
    Run {
        /// Control-plane server URL (e.g., `https://vigil.example.org`).
        #[arg(long)]
        server_url: String,

        /// Single-use enrollment token generated by the Moderator. Needed on the first start only, and
        /// ignored once the state directory holds a device. When omitted, `VIGIL_ENROLLMENT_TOKEN` is
        /// read from the environment so service units do not expose the token on the command line.
        #[arg(long, allow_hyphen_values = true)]
        enrollment_token: Option<String>,

        /// Pinned Moderator Ed25519 public key (base64url). A device keeps the key it enrolled with.
        #[arg(long, allow_hyphen_values = true)]
        moderator_pk: String,

        /// Public keys (base64url, separated by commas) of the others who can release this device
        /// together with the pinned Moderator. Used at enrollment only. Without any, the device cannot be
        /// released until a second key holder is added.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        release_holders: String,

        /// How many key holders have to sign a release. At least 2. Used at enrollment only.
        #[arg(long, default_value_t = vigil_core::MIN_RELEASE_THRESHOLD)]
        release_threshold: u32,

        /// The name of this device in the console, used at enrollment only. When omitted, `VIGIL_DEVICE_NAME` is
        /// read from the environment. Without either, it is `linux-workstation` on Linux. It is never the hostname,
        /// which can hold a person's name.
        #[arg(long)]
        device_name: Option<String>,

        /// Platform identifier (`linux | macos | windows`).
        #[arg(long, default_value_t = default_platform().to_owned())]
        platform: String,

        /// Local UDP bind address for the enforcing DNS proxy.
        #[arg(long, default_value = "127.0.0.1:5353")]
        dns_bind: SocketAddr,

        /// Upstream DNS resolver socket address.
        #[arg(long, default_value = "9.9.9.9:53")]
        upstream_dns: SocketAddr,

        /// Directory for the device key, the sequence number and reports not sent yet.
        #[arg(long, default_value = "/var/lib/vigil")]
        state_dir: PathBuf,

        /// Compiled `lists.blk` for the categories that the policy denies. Used only if it is the list
        /// that the signed policy names in `categories.list_bundle_sha256`.
        #[arg(long, default_value = DEFAULT_CATEGORY_LIST_PATH)]
        category_list: PathBuf,

        /// Optional file path where daemon status JSON snapshots are persisted for `vigil-menubar`.
        #[arg(long)]
        status_file: Option<PathBuf>,

        /// Optional accountability portal URL recorded in status JSON snapshots.
        #[arg(long)]
        portal_url: Option<String>,

        /// Socket for the browser extension, which gets the grants and the time that were signed for this
        /// device there. Any account of this computer can connect. When omitted, `VIGIL_BROWSER_SOCKET` is read
        /// from the environment. Without either, no grant reaches the extension.
        #[arg(long)]
        browser_socket: Option<PathBuf>,

        /// Socket on which a session says which app is in front: a Wayland session with `vigil-daemon
        /// report-foreground`, and the one of a Mac with the menu bar app. When
        /// omitted, `VIGIL_FOREGROUND_SOCKET` is read from the environment. Without either, that is unknown in a
        /// Wayland session and on a Mac.
        #[arg(long)]
        foreground_socket: Option<PathBuf>,

        /// Socket for the notices that an app will be closed, which `vigil-daemon show-notices` shows. Each account gets only
        /// what is about its own session. When omitted, `VIGIL_NOTICE_SOCKET` is read from the environment. Without
        /// either, an app that runs when a strict limit is reached or a curfew begins is not closed.
        #[arg(long)]
        notice_socket: Option<PathBuf>,

        /// The account of this computer that may read today's screen time with `vigil-daemon usage-today`. When
        /// omitted, `VIGIL_USAGE_ACCOUNT` is read from the environment. Without either, nobody can.
        #[arg(long)]
        usage_account: Option<String>,

        /// Socket for `vigil-daemon usage-today`.
        #[arg(long, default_value = DEFAULT_USAGE_SOCKET)]
        usage_socket: PathBuf,

        /// The account that may read the list of a learning week with `vigil-daemon learning-week`, which names
        /// websites. When omitted, `VIGIL_LEARNING_ACCOUNT` is read from the environment. Without either, it is the
        /// account for the screen time. This account can also ask the ally for a site on the block page of the
        /// connected browser extension, and no other can.
        #[arg(long)]
        learning_account: Option<String>,

        /// Socket for `vigil-daemon learning-week`.
        #[arg(long, default_value = DEFAULT_LEARNING_SOCKET)]
        learning_socket: PathBuf,

        /// Socket for `vigil-daemon offline-code`. When omitted, `VIGIL_OFFLINE_SOCKET` is read from
        /// the environment, falling back to the platform default.
        #[arg(long)]
        offline_socket: Option<PathBuf>,

        /// Socket of `vigil-closer`, the helper that can end a program.
        #[arg(long, default_value = "/run/vigil-closer.sock")]
        closer_socket: PathBuf,

        /// Socket of `vigil-rights-check`, the helper that says whether a person can become root.
        #[arg(long, default_value = "/run/vigil-rights-check.sock")]
        rights_check_socket: PathBuf,

        /// Longest time between heartbeats in seconds. A policy that asks for more of them wins.
        #[arg(long, default_value_t = 900)]
        heartbeat_secs: u64,
    },

    /// Load the firewall rules of the policy that this device saved, and end. `vigil-rules.service` runs it while the
    /// computer starts, before any network is set up. Without a device, or after a release, it does nothing. Linux only.
    LoadRules {
        /// State directory of the daemon.
        #[arg(long, default_value = "/var/lib/vigil")]
        state_dir: PathBuf,
    },

    /// Set up this computer with the file that the console saved, start the daemon, and send the lookups of the system to
    /// it. Asks first whether the keys in the file are the right ones. Needs root, and an installed package. Linux only.
    SetUp {
        /// The file with the settings, which has the enrollment token. It is emptied once the computer joined.
        file: PathBuf,
    },

    /// Put back system settings (firewall, DNS, managed browser policies, and service configuration) after this device
    /// was released or finished a solo exit. Needs root. Linux and macOS.
    RestoreSystem {
        /// State directory of the daemon, which has the release.
        #[arg(long, default_value = default_state_dir())]
        state_dir: PathBuf,

        /// Do nothing, and do not fail, if the device was not released or this release was handled before. For the
        /// service supervisor, which runs this whenever the daemon ends.
        #[arg(long)]
        after_stop: bool,

        /// Directory that holds the files of the system.
        #[arg(long, default_value = "/")]
        root: PathBuf,
    },

    /// Tell the daemon which app is in front in this Wayland session, until the session ends. Start it with the
    /// session, as the user. Works with Hyprland, sway and KDE Plasma 6, and with GNOME if its Vigil extension is on.
    ReportForeground {
        /// Socket that the daemon got with `--foreground-socket`.
        #[arg(long, default_value = "/run/vigil/foreground.sock")]
        socket: PathBuf,
    },

    /// Show in this session when an app is about to be closed, until the session ends. Start it with the session, as the
    /// user. The app is closed whether this runs or not. Linux only.
    ShowNotices {
        /// Socket that the daemon got with `--notice-socket`.
        #[arg(long, default_value = DEFAULT_NOTICE_SOCKET)]
        socket: PathBuf,
    },

    /// Print today's screen time by category, what is left of each daily limit, and whether protection works. The
    /// daemon answers only the account that its `--usage-account` names, and root.
    UsageToday {
        /// Print JSON, for a widget of the desktop.
        #[arg(long)]
        json: bool,

        /// Print a picture as SVG. If there are no numbers, it is a ring with a question mark.
        #[arg(long, conflicts_with = "json")]
        svg: Option<PictureKind>,

        /// Print the slices of the ring and the bars and words of the chart as JSON, for an app that draws them
        /// itself, such as the menu bar app of a Mac. If there are no numbers, it says why.
        #[arg(long, conflicts_with_all = ["json", "svg"])]
        picture_json: bool,

        /// Draw the picture with colors for a light background.
        #[arg(long, requires = "svg")]
        light: bool,

        /// How large the text of the chart is, where 1 is ordinary and 2 is twice as large.
        #[arg(long, requires = "svg", default_value = "1", value_parser = text_scale)]
        text_scale: f64,

        /// Socket of the running daemon.
        #[arg(long, default_value = DEFAULT_USAGE_SOCKET)]
        socket: PathBuf,
    },

    /// Print the sites that will be blocked after the learning week, to go through with your ally. The list stays on
    /// this device. The daemon answers only the account that its `--learning-account` names, or else `--usage-account`,
    /// and root.
    LearningWeek {
        /// Print JSON.
        #[arg(long)]
        json: bool,

        /// Also name the sites about health, money, messages, passwords and getting help, which are only counted
        /// otherwise.
        #[arg(long, alias = "private")]
        show_private: bool,

        /// Print the part of a policy file that opens this site of the list, for your ally to sign. Can be repeated.
        #[arg(long, value_name = "SITE", conflicts_with_all = ["json", "show_private"])]
        allow: Vec<String>,

        /// Socket of the running daemon.
        #[arg(long, default_value = DEFAULT_LEARNING_SOCKET)]
        socket: PathBuf,
    },

    /// Display an offline break-glass challenge or enter an ally-issued code to pause filtering while offline.
    OfflineCode {
        /// Print the current offline challenge (default when `--code` is omitted).
        #[arg(long, conflicts_with = "code")]
        challenge: bool,

        /// Issue a fresh challenge instead of reusing the current pending one.
        #[arg(long, conflicts_with = "code")]
        new_challenge: bool,

        /// Ally-issued offline response code (`<action>-XXXX-XXXX`), or `-` to read it from stdin.
        #[arg(long, allow_hyphen_values = true)]
        code: Option<String>,

        /// Optional challenge string that `--code` was generated for. Defaults to the current pending challenge.
        #[arg(long, requires = "code", value_name = "CHALLENGE")]
        for_challenge: Option<String>,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,

        /// Socket of the running daemon. When omitted, `VIGIL_OFFLINE_SOCKET` is read from the environment,
        /// falling back to the platform default.
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Say whether Vigil works on this computer, and what to do if not. For Linux and macOS.
    Status {
        /// Output machine-readable JSON for `vigil-menubar` or scripts.
        #[arg(long)]
        json: bool,

        /// State directory of the running daemon, for its policy version and last acknowledged heartbeat.
        #[arg(long, default_value = "/var/lib/vigil")]
        state_dir: PathBuf,

        /// Address the daemon's DNS proxy listens on (its `--dns-bind`). One query is sent there.
        #[arg(long, default_value = default_lookup_address())]
        dns_addr: SocketAddr,

        /// The file that the daemon writes with `run --status-file`. On Linux only its firewall check is used, and only
        /// while it is recent.
        #[arg(long)]
        status_file: Option<PathBuf>,

        /// Socket of `usage-today`, where the running daemon says more. Used on Linux only.
        #[arg(long, default_value = DEFAULT_USAGE_SOCKET)]
        usage_socket: PathBuf,

        /// Where the resolver of this computer is set. Only tests have another file.
        #[arg(long, default_value = "/etc/resolv.conf", hide = true)]
        resolv_conf: PathBuf,

        /// Optional accountability web portal URL to include in the report.
        #[arg(long)]
        portal_url: Option<String>,
    },

    /// Print macOS `LaunchDaemon`, `VigilMenuBar` `LaunchAgent`, browser `DoH`-disable plists, and setup script templates.
    PrintMacosTemplates {
        /// Template kind: `launchdaemon`, `launchagent`, `chrome`, `firefox`, `safari`, `install-script`, or `all`.
        #[arg(long, default_value = "all")]
        kind: String,

        /// Path to `vigil-daemon` binary on macOS.
        #[arg(long, default_value = "/usr/local/bin/vigil-daemon")]
        binary_path: String,

        /// Path to `vigil-menubar` binary on macOS.
        #[arg(long, default_value = DEFAULT_MACOS_MENUBAR_PATH)]
        menubar_path: String,

        /// Path to the daemon settings file on macOS, with `VIGIL_SERVER_URL`, `VIGIL_MODERATOR_PK` and
        /// `VIGIL_ENROLLMENT_TOKEN`.
        #[arg(long, default_value = "/etc/vigil/daemon.env")]
        config_path: String,
    },

    /// Generate a turnkey macOS hardening bundle (`LaunchDaemon`, `LaunchAgent`, browser plists, install script, `.mobileconfig`).
    MacosBundle {
        /// Output directory where generated macOS files will be written.
        #[arg(long)]
        out_dir: PathBuf,

        /// Installed `vigil-daemon` binary path referenced by templates.
        #[arg(long, default_value = "/usr/local/bin/vigil-daemon")]
        binary_path: String,

        /// Installed `vigil-menubar` binary path referenced by the `LaunchAgent` plist.
        #[arg(long, default_value = DEFAULT_MACOS_MENUBAR_PATH)]
        menubar_path: String,

        /// Path to the daemon settings file referenced by templates.
        #[arg(long, default_value = "/etc/vigil/daemon.env")]
        config_path: String,

        /// Organization or accountability group display name for `.mobileconfig`.
        #[arg(long, default_value = "Vigil Accountability")]
        org: String,

        /// Control-plane URL embedded in the `.mobileconfig` supervision profile.
        #[arg(long, default_value = "https://vigil.example.org")]
        server_url: String,
    },
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("error: could not start: {err}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run_command());
    // Dropping it would wait for a look at the screen or a lookup that is still under way, and hold up a restart.
    runtime.shutdown_background();
    code
}

async fn run_command() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "vigil_daemon=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match Box::pin(execute(cli)).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn execute(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::PrintTemplates {
            kind,
            search_engine,
        } => {
            let firefox_policy = firefox_policy(search_engine).map_err(|e| e.to_string())?;
            match kind.as_str() {
                "systemd" => println!("{SYSTEMD_UNIT_TEMPLATE}"),
                "rules-service" => println!("{RULES_SERVICE_TEMPLATE}"),
                "closer-socket" => println!("{CLOSER_SOCKET_TEMPLATE}"),
                "closer-service" => println!("{CLOSER_SERVICE_TEMPLATE}"),
                "rights-check-socket" => println!("{RIGHTS_CHECK_SOCKET_TEMPLATE}"),
                "rights-check-service" => println!("{RIGHTS_CHECK_SERVICE_TEMPLATE}"),
                "polkit" => println!("{POLKIT_RULE_TEMPLATE}"),
                "all" => {
                    println!(
                        "=== /etc/systemd/system/vigil-daemon.service ===\n{SYSTEMD_UNIT_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/systemd/system/vigil-rules.service ===\n{RULES_SERVICE_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/systemd/system/vigil-closer.socket ===\n{CLOSER_SOCKET_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/systemd/system/vigil-closer@.service ===\n{CLOSER_SERVICE_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/systemd/system/vigil-rights-check.socket ===\n{RIGHTS_CHECK_SOCKET_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/systemd/system/vigil-rights-check@.service ===\n{RIGHTS_CHECK_SERVICE_TEMPLATE}"
                    );
                    println!(
                        "=== /etc/polkit-1/rules.d/50-vigil-lockdown.rules ===\n{POLKIT_RULE_TEMPLATE}"
                    );
                    for browser in &CHROMIUM_BROWSERS {
                        let policy = browser.policy(search_engine).map_err(|e| e.to_string())?;
                        println!("=== {} ===\n{policy}", browser.path);
                    }
                    for browser in &FIREFOX_BROWSERS {
                        println!("=== {} ===\n{firefox_policy}", browser.path);
                    }
                    for browser in &FLATPAK_BROWSERS {
                        let Some(path) = browser.path() else {
                            continue;
                        };
                        let chromium = CHROMIUM_BROWSERS.iter().find(|b| b.kind == browser.kind);
                        let policy = chromium
                            .map_or_else(|| Ok(firefox_policy.clone()), |b| b.policy(search_engine))
                            .map_err(|e| e.to_string())?;
                        println!("=== {path} ===\n{policy}");
                    }
                }
                other if FIREFOX_BROWSERS.iter().any(|b| b.kind == other) => {
                    println!("{firefox_policy}");
                }
                other => {
                    let Some(browser) = CHROMIUM_BROWSERS.iter().find(|b| b.kind == other) else {
                        let chromium = CHROMIUM_BROWSERS.map(|b| b.kind).join(", ");
                        let firefox = FIREFOX_BROWSERS.map(|b| b.kind).join(", ");
                        return Err(format!(
                            "unknown template '{other}' (expected systemd, rules-service, closer-socket, closer-service, rights-check-socket, rights-check-service, polkit, {chromium}, {firefox}, or all)"
                        ));
                    };
                    println!(
                        "{}",
                        browser.policy(search_engine).map_err(|e| e.to_string())?
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::PrintExtensionSetup {
            browser,
            extension_id,
            file,
            helper_path,
            state_dir,
        } => {
            let state = read_saved(&state_dir)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("no device is enrolled in {}", state_dir.display()))?;
            let [settings, helper] =
                setup_files(browser, extension_id.as_deref(), &state, &helper_path)?;
            match file {
                Some(SetupFileKind::Settings) => println!("{:#}", settings.content),
                Some(SetupFileKind::Helper) => println!("{:#}", helper.content),
                None => {
                    for file in [settings, helper] {
                        println!("=== {} ===\n{:#}", file.path, file.content);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::RenderNft {
            policy,
            daemon_user,
        } => {
            let raw = fs::read_to_string(&policy)
                .map_err(|e| format!("failed to read {}: {e}", policy.display()))?;
            let bundle = parse_policy_file(&raw)?;
            let cfg = NftablesConfig {
                daemon_user,
                ..NftablesConfig::default()
            };
            let rendered = try_render_nftables_ruleset(&bundle, &cfg).map_err(|e| e.to_string())?;
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            server_url,
            enrollment_token,
            moderator_pk,
            release_holders,
            release_threshold,
            device_name,
            platform,
            dns_bind,
            upstream_dns,
            state_dir,
            category_list,
            status_file,
            portal_url,
            browser_socket,
            foreground_socket,
            notice_socket,
            usage_account,
            usage_socket,
            learning_account,
            learning_socket,
            offline_socket,
            closer_socket,
            rights_check_socket,
            heartbeat_secs,
        } => {
            let usage_account = account_or_env(usage_account, "VIGIL_USAGE_ACCOUNT");
            let learning_account = account_or_env(learning_account, "VIGIL_LEARNING_ACCOUNT")
                .or_else(|| usage_account.clone());
            let pinned_mod_pk = ModeratorPublicKey::from_base64url(&moderator_pk)
                .map_err(|e| format!("invalid --moderator-pk: {e}"))?;
            let enrollment_token = resolve_enrollment_token(
                enrollment_token,
                std::env::var(ENROLLMENT_TOKEN_ENV).ok(),
            );
            Box::pin(run_daemon(RunOptions {
                enroll: EnrollOptions {
                    server_url,
                    enrollment_token,
                    device_name: resolve_device_name(
                        device_name,
                        std::env::var(DEVICE_NAME_ENV).ok(),
                    ),
                    platform,
                    os_version: std::env::consts::OS.to_owned(),
                    etc: PathBuf::from("/etc"),
                    release_holders: ReleaseKeyHolders::with_moderator(
                        &pinned_mod_pk,
                        &release_holders,
                        release_threshold,
                    )
                    .map_err(|e| {
                        format!("invalid --release-holders or --release-threshold: {e}")
                    })?,
                    pinned_moderator_pk: pinned_mod_pk,
                    nft_config: NftablesConfig {
                        local_dns_port: dns_bind.port(),
                        ..NftablesConfig::default()
                    },
                    category_list,
                },
                dns_bind,
                upstream_dns,
                state_dir,
                status_file,
                portal_url,
                browser_socket: browser_socket.or_else(|| path_from_env("VIGIL_BROWSER_SOCKET")),
                foreground_socket: foreground_socket
                    .or_else(|| path_from_env("VIGIL_FOREGROUND_SOCKET")),
                notice_socket: notice_socket.or_else(|| path_from_env("VIGIL_NOTICE_SOCKET")),
                usage: usage_account.zip(Some(usage_socket)),
                learning: learning_account.zip(Some(learning_socket)),
                offline_socket: offline_socket
                    .or_else(|| path_from_env(OFFLINE_SOCKET_ENV))
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_OFFLINE_SOCKET)),
                closer_socket,
                rights_check_socket,
                heartbeat_interval: Duration::from_secs(heartbeat_secs.max(10)),
            }))
            .await
            .map(|ended| match ended {
                Ended::Released => ExitCode::SUCCESS,
                Ended::Stopped => ExitCode::from(STOPPED_EXIT_CODE),
            })
        }
        Commands::LoadRules { state_dir } => load_rules(&state_dir),
        Commands::SetUp { file } => set_up(&file),
        Commands::RestoreSystem {
            state_dir,
            after_stop,
            root,
        } => restore_system(&state_dir, after_stop, &root),
        Commands::ReportForeground { socket } => report_foreground(socket).await,
        Commands::ShowNotices { socket } => show_notices(socket).await,
        Commands::UsageToday {
            json,
            svg,
            picture_json,
            light,
            text_scale,
            socket,
        } => {
            let form = match svg {
                Some(kind) => UsageForm::Svg(kind, PictureLook { light, text_scale }),
                None if picture_json => UsageForm::PictureJson,
                None if json => UsageForm::Json,
                None => UsageForm::Text,
            };
            print_usage_today(form, &socket)
                .await
                .map(|()| ExitCode::SUCCESS)
        }
        Commands::LearningWeek {
            json,
            show_private,
            allow,
            socket,
        } => print_learning_week(json, show_private, &allow, &socket)
            .await
            .map(|()| ExitCode::SUCCESS),
        Commands::OfflineCode {
            challenge: _,
            new_challenge,
            code,
            for_challenge,
            json,
            socket,
        } => {
            let socket = socket
                .or_else(|| path_from_env(OFFLINE_SOCKET_ENV))
                .unwrap_or_else(|| PathBuf::from(DEFAULT_OFFLINE_SOCKET));
            run_offline_code(new_challenge, code, for_challenge, json, &socket).await
        }
        Commands::Status {
            json,
            state_dir,
            dns_addr,
            status_file,
            usage_socket,
            resolv_conf,
            portal_url,
        } => {
            let status_file = status_file.as_deref();
            if cfg!(target_os = "macos") {
                print_macos_status(json, &state_dir, dns_addr, status_file, portal_url)
                    .map(|()| ExitCode::SUCCESS)
            } else if cfg!(target_os = "linux") {
                let asked = LinuxStatus {
                    json,
                    state_dir: &state_dir,
                    dns_addr,
                    status_file,
                    usage_socket: &usage_socket,
                    resolv_conf: &resolv_conf,
                    portal_url,
                };
                asked.print().await
            } else {
                Err(NO_STATUS.to_owned())
            }
        }
        Commands::PrintMacosTemplates {
            kind,
            binary_path,
            menubar_path,
            config_path,
        } => handle_print_macos_templates(&kind, &binary_path, &menubar_path, &config_path)
            .map(|()| ExitCode::SUCCESS),
        Commands::MacosBundle {
            out_dir,
            binary_path,
            menubar_path,
            config_path,
            org,
            server_url,
        } => handle_macos_bundle(
            &out_dir,
            &binary_path,
            &menubar_path,
            &config_path,
            org,
            server_url,
        )
        .map(|()| ExitCode::SUCCESS),
    }
}

/// Why the daemon ended without an error.
enum Ended {
    /// Enough key holders released the device, and the server answered the report.
    Released,
    /// The process was asked to stop.
    Stopped,
}

/// How soon to look at the screen again after an app was closed, because it may be back.
const LOOK_AGAIN: Duration = Duration::from_secs(2);

/// How often to look whether an app that was asked to close is gone.
#[cfg(target_os = "linux")]
const LOOK_WHETHER_GONE: Duration = Duration::from_millis(200);

/// How far a job is.
enum Progress {
    /// The window was asked to close, and had its time for it. With it comes how many minutes local time is ahead of UTC.
    Asked(CloseJob, Option<i32>),
    /// The helper that ends programs answered to the order.
    Answered(CloseJob, Result<CloserAnswer, LimitProblemReason>),
}

/// What the helper that ends programs was asked. It is asked beside everything else, because an answer may take a
/// while.
struct Closer {
    socket: PathBuf,
    sessions: SessionReports,
    tests: JoinSet<Result<(), LimitProblemReason>>,
    /// Never more than one, so that nobody can start many helpers.
    orders: JoinSet<Progress>,
}

impl Closer {
    fn new(socket: PathBuf, sessions: SessionReports) -> Self {
        Self {
            socket,
            sessions,
            tests: JoinSet::new(),
            orders: JoinSet::new(),
        }
    }

    /// Begin with what the agent has just found to close. Tell it whether the helper works if there is an
    /// answer, and ask again if it is time to.
    fn continue_with(&mut self, agent: &mut DaemonAgent) {
        if self.orders.is_empty()
            && let Some(job) = agent.take_close_job()
        {
            if job.asks_first {
                self.orders.spawn(ask_first(self.sessions.clone(), job));
            } else {
                self.order(job);
            }
        }
        if let Some(answer) = self.tests.try_join_next() {
            agent.note_closer_test(answer.unwrap_or(Err(LimitProblemReason::NoAnswer)));
        }
        if self.tests.is_empty() && agent.is_closer_test_due() {
            self.tests.spawn(test_closer(self.socket.clone()));
        }
    }

    fn order(&mut self, job: CloseJob) {
        self.orders.spawn(close_app(self.socket.clone(), job));
    }

    /// Go on after `progress` in the daemon that `started` then. Returns whether to look at the screen again soon.
    fn note(
        &mut self,
        agent: &mut DaemonAgent,
        progress: Result<Progress, JoinError>,
        started: Instant,
    ) -> bool {
        match progress {
            Err(_) => false,
            Ok(Progress::Asked(job, utc_offset_min)) => {
                let uptime = started.elapsed().as_secs();
                let job = agent.close_after_asking(job, utc_offset_min, uptime, unix_now());
                let is_done = job.is_none();
                if let Some(job) = job {
                    self.order(job);
                }
                is_done
            }
            Ok(Progress::Answered(job, answer)) => {
                uptime_ticks().is_some_and(|uptime| agent.note_close(&job, answer, uptime))
            }
        }
    }
}

struct RunOptions {
    enroll: EnrollOptions,
    dns_bind: SocketAddr,
    upstream_dns: SocketAddr,
    state_dir: PathBuf,
    status_file: Option<PathBuf>,
    portal_url: Option<String>,
    browser_socket: Option<PathBuf>,
    foreground_socket: Option<PathBuf>,
    notice_socket: Option<PathBuf>,
    /// The account that may ask with `usage-today`, and the socket for it.
    usage: Option<(String, PathBuf)>,
    /// The same for `learning-week`.
    learning: Option<(String, PathBuf)>,
    /// Socket for `offline-code`.
    offline_socket: PathBuf,
    closer_socket: PathBuf,
    rights_check_socket: PathBuf,
    heartbeat_interval: Duration,
}

/// How long the first heartbeat waits for the first answer of `vigil-rights-check`. Without one it reports a lower tier
/// than the computer has, and the ally is told so after every restart.
const FIRST_ANSWER_TIME: Duration = Duration::from_secs(3);

/// How long an answer counts beyond the longest time between two heartbeats. A new one replaces it before each planned
/// heartbeat, so only an unplanned one uses an older answer.
const ANSWER_SPARE_TIME: Duration = Duration::from_mins(1);

/// Asks `vigil-rights-check` some time before each heartbeat, beside everything else. So a slow helper holds up none.
struct RightsCheck {
    socket: PathBuf,
    valid_for: Duration,
    /// Never more than one.
    asked: JoinSet<Option<bool>>,
    /// Whether it was asked for the next heartbeat.
    is_asked: bool,
    answered_before: bool,
}

impl RightsCheck {
    /// Asks at once.
    fn new(socket: PathBuf, longest_interval: Duration) -> Self {
        let mut check = Self {
            socket,
            valid_for: longest_interval.saturating_add(ANSWER_SPARE_TIME),
            asked: JoinSet::new(),
            is_asked: false,
            answered_before: false,
        };
        check.ask();
        check
    }

    fn ask(&mut self) {
        self.is_asked = true;
        if self.asked.is_empty() {
            self.asked.spawn(ask_rights_check(self.socket.clone()));
        }
    }

    /// Wait for an answer, and ask when it is time to before `next_heartbeat`. Loses nothing if it is dropped.
    async fn next_answer(&mut self, next_heartbeat: tokio::time::Instant) -> Option<bool> {
        let ask_at = next_heartbeat.checked_sub(ASK_RIGHTS_BEFORE);
        let ask_at = ask_at.unwrap_or(next_heartbeat);
        loop {
            tokio::select! {
                Some(answer) = self.asked.join_next() => return answer.unwrap_or(None),
                () = tokio::time::sleep_until(ask_at), if !self.is_asked => self.ask(),
                else => std::future::pending().await,
            }
        }
    }

    /// Hand an answer to the agent. The first heartbeat waits for the first one.
    fn note(
        &mut self,
        agent: &mut DaemonAgent,
        answer: Option<bool>,
        next_heartbeat: &mut tokio::time::Instant,
    ) {
        agent.note_rights_check(answer, self.valid_for);
        if !std::mem::replace(&mut self.answered_before, true) {
            *next_heartbeat = tokio::time::Instant::now();
        }
    }
}

/// Enforce and report until the device is released or the process is asked to stop. A failure to reach
/// the server ends neither.
async fn run_daemon(options: RunOptions) -> Result<Ended, String> {
    #[cfg(unix)]
    keep_supervisor_informed();
    let mut stop = std::pin::pin!(stop_requested());
    let store = StateStore::open(&options.state_dir).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut agent = start_agent(store, &options).await?;
    if agent.is_released() {
        answer_lookups_until_reported(&agent, options.dns_bind).await;
        return report_release(&mut agent, options.heartbeat_interval, stop.as_mut()).await;
    }
    serve_dns(&agent, options.dns_bind).await?;
    let mut links = DaemonLinks::open(&options, &mut agent);
    let (status_file, portal_url) = (options.status_file, options.portal_url);
    let write_status = |agent: &DaemonAgent| {
        write_status(status_file.as_deref(), portal_url.as_deref(), agent);
    };
    write_status(&agent);

    let mut checkpoints = tokio::time::interval(CHECKPOINT_INTERVAL);
    let mut next_heartbeat = tokio::time::Instant::now() + FIRST_ANSWER_TIME;
    let mut rights = RightsCheck::new(options.rights_check_socket, options.heartbeat_interval);
    let mut failures = 0u32;
    let mut closer = Closer::new(options.closer_socket, links.sessions.clone());
    loop {
        tokio::select! {
            () = &mut stop => break,
            _ = checkpoints.tick() => {
                let uptime = started.elapsed().as_secs();
                let prev_pause = agent.pause();
                let utc_offset_min = tokio::select! {
                    () = &mut stop => break,
                    offset = checkpoint(&mut agent, uptime, links.browsers.as_ref(), &links.sessions) => offset,
                };
                if agent.pause() != prev_pause {
                    write_status(&agent);
                }
                links.user.publish(&mut agent, utc_offset_min, uptime);
                closer.continue_with(&mut agent);
                if let Some(wait) = until_notice_ends(&agent) {
                    checkpoints.reset_after(wait);
                }
                continue;
            }
            Some(progress) = closer.orders.join_next() => {
                if closer.note(&mut agent, progress, started) {
                    checkpoints.reset_after(LOOK_AGAIN);
                }
                continue;
            }
            Some(call) = links.asked.next() => {
                tokio::select! {
                    () = &mut stop => break,
                    () = take_ally_call(&mut agent, call, started, &mut next_heartbeat) => continue,
                }
            }
            Some(call) = links.offline_rx.recv() => {
                handle_offline_call(&mut agent, call, started, &links.user, &write_status);
                continue;
            }
            Some(finding) = links.found.recv() => {
                agent.take_finding(finding, started.elapsed().as_secs(), unix_now());
                continue;
            }
            answer = rights.next_answer(next_heartbeat) => {
                rights.note(&mut agent, answer, &mut next_heartbeat);
                continue;
            }
            () = tokio::time::sleep_until(next_heartbeat) => {}
        }
        rights.is_asked = false;
        let uptime = started.elapsed().as_secs();
        // Giving up on a heartbeat halfway loses nothing: its events are still queued, and its sequence
        // number is saved as used.
        let result = tokio::select! {
            () = &mut stop => break,
            result = agent.send_heartbeat(uptime, unix_now()) => result,
        };
        let interval = heartbeat_interval(agent.active_policy(), options.heartbeat_interval);
        let delay = match result {
            Ok(report) => {
                failures = 0;
                log_heartbeat(&report);
                write_status(&agent);
                delay_after_success(&report, interval)
            }
            Err(err) => {
                failures = failures.saturating_add(1);
                delay_after_failure(&err, failures, interval)
            }
        };
        if agent.is_released() {
            // The DNS proxy stays, and lets everything through. The report needs it to find the server.
            drop(links);
            return report_release(&mut agent, options.heartbeat_interval, stop.as_mut()).await;
        }
        next_heartbeat = tokio::time::Instant::now() + delay;
    }
    save_and_stop(&mut agent, &mut links.found, started);
    Ok(Ended::Stopped)
}

/// Local IPC listeners and channels owned by `run_daemon` until stop or release.
struct DaemonLinks {
    _browser_task: JoinSet<()>,
    _session_task: JoinSet<()>,
    browsers: Option<BrowserLinks>,
    sessions: SessionReports,
    asked: AskedOfAlly,
    found: mpsc::Receiver<BrowserFinding>,
    offline_rx: mpsc::Receiver<OfflineCall>,
    user: UserLinks,
}

impl DaemonLinks {
    fn open(options: &RunOptions, agent: &mut DaemonAgent) -> Self {
        let links = BrowserLinks::default();
        let (calls, site_calls, asked) = AskedOfAlly::new(options.learning.as_ref());
        let (finders, found) = browser_findings::browser_findings();
        let socket = options.browser_socket.as_deref();
        let browser_task = serve_browsers(socket, agent, &links, &calls, site_calls, finders);
        // Looked for even if the socket could not be opened, because the extension does not work then.
        let browsers = options.browser_socket.as_ref().map(|_| links);
        let sessions = SessionReports::default();
        let session_task = receive_foreground(options.foreground_socket.as_deref(), &sessions);
        let (offline_sender, offline_rx) = offline_calls();
        let user = UserLinks {
            usage: link_usage(options.usage.clone(), options.learning.clone(), agent),
            notices: link_notices(options.notice_socket.as_deref(), agent, calls),
            offline: link_offline(&options.offline_socket, offline_sender),
        };
        Self {
            _browser_task: browser_task,
            _session_task: session_task,
            browsers,
            sessions,
            asked,
            found,
            offline_rx,
            user,
        }
    }
}

fn handle_offline_call(
    agent: &mut DaemonAgent,
    call: OfflineCall,
    started: Instant,
    user_links: &UserLinks,
    write_status: &impl Fn(&DaemonAgent),
) {
    let uptime = started.elapsed().as_secs();
    if agent.take_offline_call(call, uptime, unix_now()) {
        write_status(agent);
        user_links.publish(agent, local_utc_offset(), uptime);
    }
}

async fn start_agent(store: StateStore, options: &RunOptions) -> Result<DaemonAgent, String> {
    let upstream = UdpUpstreamResolver::new(options.upstream_dns, Duration::from_secs(3));
    let (firewall, enroll) = (system_firewall(options), options.enroll.clone());
    let agent = DaemonAgent::start(store, enroll, 0, unix_now(), firewall, Arc::new(upstream))
        .await
        .map_err(|e| format!("could not start: {e}"))?;
    Ok(with_system_dns(agent, options))
}

#[cfg(target_os = "macos")]
fn system_firewall(options: &RunOptions) -> Arc<dyn FirewallBackend> {
    let url = reqwest::Url::parse(&options.enroll.server_url).ok();
    let port = url.and_then(|url| url.port_or_known_default());
    Arc::new(vigil_daemon::pf::PfBackend::new(
        Arc::new(vigil_daemon::system_command::SystemCommands),
        options.state_dir.clone(),
        options.upstream_dns,
        port.unwrap_or(443),
    ))
}

#[cfg(not(target_os = "macos"))]
fn system_firewall(_: &RunOptions) -> Arc<dyn FirewallBackend> {
    Arc::new(NftablesBackend)
}

/// Let `agent` send the lookups of the Mac to itself.
#[cfg(target_os = "macos")]
fn with_system_dns(mut agent: DaemonAgent, options: &RunOptions) -> DaemonAgent {
    agent.keep_system_dns(vigil_daemon::mac_dns::MacDns::new(
        Arc::new(vigil_daemon::system_command::SystemCommands),
        options.state_dir.clone(),
        options.dns_bind == SocketAddr::from(([127, 0, 0, 1], 53)),
    ));
    agent
}

/// Elsewhere an administrator does that.
#[cfg(not(target_os = "macos"))]
const fn with_system_dns(agent: DaemonAgent, _: &RunOptions) -> DaemonAgent {
    agent
}

async fn serve_dns(agent: &DaemonAgent, address: SocketAddr) -> Result<(), String> {
    let proxy = agent.dns_proxy();
    let bound = proxy.bind_and_serve(address).await;
    let (bound, _) = bound.map_err(|e| format!("failed to start local DNS proxy: {e}"))?;
    tracing::info!(
        device_id = agent.device_id(),
        dns = %bound,
        "vigil-daemon active"
    );
    Ok(())
}

/// Ask the window of `job` to close, and give it the time to do so. That time runs whether the question arrives or not.
#[cfg(target_os = "linux")]
async fn ask_first(sessions: SessionReports, job: CloseJob) -> Progress {
    let ask = job.clone();
    let deadline = tokio::time::Instant::now() + TIME_TO_CLOSE;
    // Not waited for, because an X server may not answer.
    tokio::task::spawn_blocking(move || {
        if !ask.ask_window(&sessions) {
            tracing::info!(pid = ask.order.pid, "no window could be asked to close");
        }
    });
    while tokio::time::Instant::now() < deadline {
        if job.has_ended() {
            return Progress::Answered(job, Ok(CloserAnswer::AlreadyGone));
        }
        tokio::time::sleep(LOOK_WHETHER_GONE).await;
    }
    let offset = tokio::task::spawn_blocking(local_utc_offset).await;
    Progress::Asked(job, offset.ok().flatten())
}

#[cfg(not(target_os = "linux"))]
async fn ask_first(_: SessionReports, job: CloseJob) -> Progress {
    std::future::ready(Progress::Asked(job, None)).await
}

#[cfg(unix)]
async fn close_app(socket: PathBuf, job: CloseJob) -> Progress {
    let answer = vigil_daemon::closer_link::close(&socket, job.order.clone()).await;
    Progress::Answered(job, answer)
}

#[cfg(not(unix))]
async fn close_app(_: PathBuf, job: CloseJob) -> Progress {
    let answer = Err(LimitProblemReason::HelperMissing);
    std::future::ready(Progress::Answered(job, answer)).await
}

#[cfg(unix)]
async fn test_closer(socket: PathBuf) -> Result<(), LimitProblemReason> {
    vigil_daemon::closer_link::self_test(&socket).await
}

#[cfg(not(unix))]
async fn test_closer(_: PathBuf) -> Result<(), LimitProblemReason> {
    std::future::ready(Err(LimitProblemReason::HelperMissing)).await
}

/// Longer than it takes to ask, so that the answer is there when the heartbeat is.
#[cfg(unix)]
const ASK_RIGHTS_BEFORE: Duration =
    vigil_daemon::rights_link::LONGEST.saturating_add(Duration::from_secs(5));
#[cfg(not(unix))]
const ASK_RIGHTS_BEFORE: Duration = Duration::ZERO;

#[cfg(unix)]
async fn ask_rights_check(socket: PathBuf) -> Option<bool> {
    vigil_daemon::rights_link::ask(&socket).await
}

#[cfg(not(unix))]
async fn ask_rights_check(_: PathBuf) -> Option<bool> {
    std::future::ready(None).await
}

fn write_status(path: Option<&Path>, portal_url: Option<&str>, agent: &DaemonAgent) {
    if let Some(path) = path
        && let Err(err) = persist_status_snapshot(path, portal_url, agent)
    {
        tracing::warn!(error = %err, "failed to write status snapshot");
    }
}

fn log_heartbeat(report: &HeartbeatTickReport) {
    if report.acknowledged {
        tracing::info!(
            seq = report.seq,
            policy_updated = report.policy_updated,
            tamper = report.firewall_tamper_remediated,
            "heartbeat acknowledged"
        );
    } else {
        tracing::warn!(
            seq = report.seq,
            "the answer has a time from before the heartbeat; its events are kept"
        );
    }
}

/// What people on this computer want from their ally.
struct AskedOfAlly {
    calls: mpsc::Receiver<AllyCall>,
    site_calls: mpsc::Receiver<SiteCall>,
    /// Looks up the account that may ask for sites.
    site_asker: JoinSet<u32>,
}

enum Asked {
    Ally(AllyCall),
    Site(SiteCall),
    /// This account may ask for sites.
    SiteAsker(u32),
}

impl AskedOfAlly {
    /// Also returns where the sockets put the questions. `learning` names the account that may ask for sites.
    fn new(
        learning: Option<&(String, PathBuf)>,
    ) -> (mpsc::Sender<AllyCall>, mpsc::Sender<SiteCall>, Self) {
        let (ally_sender, calls) = ally_requests::ally_calls();
        let (site_sender, site_calls) = site_requests::site_calls();
        let asked = Self {
            calls,
            site_calls,
            site_asker: find_site_asker(learning),
        };
        (ally_sender, site_sender, asked)
    }

    /// The next one. Nothing is lost if this is not waited for to the end.
    async fn next(&mut self) -> Option<Asked> {
        tokio::select! {
            Some(call) = self.calls.recv() => Some(Asked::Ally(call)),
            Some(call) = self.site_calls.recv() => Some(Asked::Site(call)),
            Some(Ok(account)) = self.site_asker.join_next() => Some(Asked::SiteAsker(account)),
            else => None,
        }
    }
}

/// Answer what somebody `asked`. After a new request for a site, and while a request to get in touch waits,
/// `next_heartbeat` comes sooner, because that tries again.
async fn take_ally_call(
    agent: &mut DaemonAgent,
    asked: Asked,
    started: Instant,
    next_heartbeat: &mut tokio::time::Instant,
) {
    let uptime = started.elapsed().as_secs();
    let is_urgent = match asked {
        Asked::Ally(call) => {
            agent.take_ally_call(call, uptime, unix_now()).await;
            agent.has_waiting_ally_requests()
        }
        Asked::Site(call) => agent.take_site_call(call, uptime, unix_now()).await,
        Asked::SiteAsker(account) => {
            agent.let_ask_for_sites(account);
            false
        }
    };
    if is_urgent {
        let soon = tokio::time::Instant::now() + ALLY_RETRY_DELAY;
        *next_heartbeat = soon.min(*next_heartbeat);
    }
}

/// Finds the number of the account that may ask for sites, which is the one that `learning` names.
#[cfg(unix)]
fn find_site_asker(learning: Option<&(String, PathBuf)>) -> JoinSet<u32> {
    learning
        .map(|(account, _)| known_account(account.clone()))
        .into_iter()
        .collect()
}

#[cfg(not(unix))]
fn find_site_asker(_: Option<&(String, PathBuf)>) -> JoinSet<u32> {
    JoinSet::new()
}

fn delay_after_success(report: &HeartbeatTickReport, interval: Duration) -> Duration {
    if report.more_to_report {
        FOLLOW_UP_DELAY
    } else {
        next_heartbeat_wait(interval, report.next_heartbeat_sec)
    }
}

/// How long to wait after `failures` heartbeats failed in a row, the last one with `err`.
fn delay_after_failure(err: &DaemonError, failures: u32, interval: Duration) -> Duration {
    let delay = retry_delay(failures, interval);
    tracing::warn!(
        error = %err,
        failures,
        retry_in_secs = delay.as_secs(),
        "heartbeat failed; its events are kept"
    );
    delay
}

/// Keep the findings that nobody has looked at yet, and save everything, before the daemon ends.
fn save_and_stop(
    agent: &mut DaemonAgent,
    found: &mut mpsc::Receiver<BrowserFinding>,
    started: Instant,
) {
    while let Ok(finding) = found.try_recv() {
        agent.take_finding(finding, started.elapsed().as_secs(), unix_now());
    }
    agent.stop();
    tracing::info!("stopping; the state is saved");
}

/// Open the socket for the browser extension, until the returned set is dropped. Everything else goes on without
/// it. `calls` takes what the extension asks of the ally, `site_calls` which sites it asks for, and `findings` what it
/// recognised.
#[cfg(unix)]
fn serve_browsers(
    path: Option<&Path>,
    agent: &DaemonAgent,
    links: &BrowserLinks,
    calls: &mpsc::Sender<AllyCall>,
    site_calls: mpsc::Sender<SiteCall>,
    findings: mpsc::Sender<BrowserFinding>,
) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    match path.map(browser_link::listen) {
        None => {}
        Some(Ok(listener)) => {
            tasks.spawn(browser_link::serve(
                listener,
                agent.browser_state(),
                agent.dns_proxy(),
                links.clone(),
                calls.clone(),
                site_calls,
                findings,
            ));
        }
        Some(Err(err)) => tracing::warn!(
            error = %err,
            "no socket for the browser extension; grants do not reach it"
        ),
    }
    tasks
}

#[cfg(not(unix))]
fn serve_browsers(
    path: Option<&Path>,
    _: &DaemonAgent,
    _: &BrowserLinks,
    _: &mpsc::Sender<AllyCall>,
    _: mpsc::Sender<SiteCall>,
    _: mpsc::Sender<BrowserFinding>,
) -> JoinSet<()> {
    if path.is_some() {
        tracing::warn!("--browser-socket is not available on this system");
    }
    JoinSet::new()
}

/// Open the socket on which a session says what is in front, until the returned set is dropped. Everything else goes
/// on without it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn receive_foreground(path: Option<&Path>, sessions: &SessionReports) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    match path.map(browser_link::listen) {
        None => {}
        Some(Ok(listener)) => {
            tasks.spawn(receive_sessions(listener, sessions.clone()));
        }
        Some(Err(err)) => tracing::warn!(
            error = %err,
            "no socket for what is in front; where only the session can say it, that stays unknown"
        ),
    }
    tasks
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn receive_foreground(path: Option<&Path>, _: &SessionReports) -> JoinSet<()> {
    if path.is_some() {
        tracing::warn!("--foreground-socket is not available on this system");
    }
    JoinSet::new()
}

/// How long the daemon has to join, and then to answer lookups.
#[cfg(target_os = "linux")]
const SETUP_PATIENCE: Duration = Duration::from_mins(1);

#[cfg(target_os = "linux")]
const LINUX_GUIDE: &str = "https://github.com/exokomodo/vigil/blob/main/docs/linux-hardening.md";

/// Set up this computer with the settings in `path`, if a person says that the keys are the right ones.
#[cfg(target_os = "linux")]
fn set_up(path: &Path) -> Result<ExitCode, String> {
    use vigil_daemon::set_up::{Settings, SettingsFile, Setup, ThisComputer, in_groups};

    let setup = Setup::new(
        Path::new("/"),
        Path::new("/var/lib/vigil"),
        &ThisComputer,
        SETUP_PATIENCE,
    );
    if !rustix::process::geteuid().is_root() {
        return Err("this changes the system, so run it with sudo".to_owned());
    }
    setup.check().map_err(|e| e.to_string())?;
    let unusable = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let (file, text) = SettingsFile::open(path).map_err(|e| unusable(&e))?;
    let settings = Settings::parse(&text).map_err(|e| unusable(&e))?;

    println!("This computer will join Vigil:\n");
    println!("  Server:                {}", settings.server_url());
    println!("  Name of this computer: {}", settings.device_name());
    println!("\n  Key 1, the key of your ally (moderator):");
    println!("      {}", in_groups(settings.moderator()));
    for (number, key) in (2..).zip(settings.holders()) {
        println!("  Key {number}, can help to release this computer:");
        println!("      {}", in_groups(key));
    }
    match settings.holders().len() {
        0 => println!(
            "\nNobody else can help to release this computer. It takes two people, so it cannot be released until \
             another key is added."
        ),
        1 => println!(
            "\nA release takes both of these keys. If one is lost, this computer can never be released. A third key \
             prevents that."
        ),
        _ => {}
    }
    println!(
        "\nThe computer will trust these keys, and the file came from the server. So compare every key with the copy that \
         its owner saved, one group after the other. The spaces are only there to help you."
    );
    if !says_yes("Is every key the right one? Type yes to go on: ")? {
        return Err("nothing was changed".to_owned());
    }

    println!("Joining. This can take a minute.");
    let mut is_empty = false;
    let finished = setup
        .run(&settings, || is_empty = file.empty())
        .map_err(|e| format!("{e}\nThe guide: {LINUX_GUIDE}"))?;
    println!("\nThis computer joined, and its lookups go through Vigil.");
    if !finished.is_locked {
        println!(
            "/etc/resolv.conf could not be locked, so another program can change it. If websites stop opening, look \
             whether it still names 127.0.0.1."
        );
    }
    println!("\nWhat is left to do:");
    if is_empty {
        println!(
            "- The file is empty now. If there is another copy, for example on a USB stick, delete it."
        );
    } else {
        println!("- The file could not be emptied. Delete it, and every other copy.");
    }
    println!(
        "- See in the console under \"Is Protection Working?\" whether all four checks say yes."
    );
    println!("- Restart the browsers.");
    println!(
        "- The person who uses this computer should have no administrator rights, or they can switch Vigil off. \
         The guide says how: {LINUX_GUIDE}"
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "linux"))]
fn set_up(_: &Path) -> Result<ExitCode, String> {
    Err("set-up works on Linux only".to_owned())
}

/// Ask a question. Anything but a whole yes counts as a no.
#[cfg(target_os = "linux")]
fn says_yes(question: &str) -> Result<bool, String> {
    use std::io::Write as _;

    print!("{question}");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

/// Put the rules of the saved policy in force, as the daemon does when it starts.
#[cfg(target_os = "linux")]
fn load_rules(state_dir: &Path) -> Result<ExitCode, String> {
    let loaded = load_saved_rules(
        state_dir,
        &NftablesConfig::default(),
        Arc::new(NftablesBackend),
    );
    match loaded.map_err(|e| format!("could not load the saved rules: {e}"))? {
        SavedRules::Loaded { policy_version } => {
            tracing::info!(
                policy_version,
                "the firewall rules of the saved policy are in force"
            );
        }
        SavedRules::NoDevice => tracing::info!("no device is enrolled, so there are no rules"),
        SavedRules::Ended => {
            tracing::info!("Vigil has ended on this device, so there are no rules");
        }
        SavedRules::NoPolicy => tracing::info!("the device has no policy yet"),
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "linux"))]
fn load_rules(_: &Path) -> Result<ExitCode, String> {
    Err("load-rules works on Linux only".to_owned())
}

/// Restore the settings below `root` if the device was released or its person left alone, and say what became of each.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn restore_system(state_dir: &Path, after_stop: bool, root: &Path) -> Result<ExitCode, String> {
    use vigil_daemon::system_restore::{
        CheckedEnd, Outcome, RELEASE_LOG, RestoreRefused, is_release_recorded, record_release_log,
    };

    let end = match CheckedEnd::read(state_dir, root) {
        Err(RestoreRefused::StillEnrolled(_)) if after_stop => {
            // The next stop tries again, and the service goes on without it.
            if let Err(err) = vigil_daemon::enrolled_device::note(root, state_dir) {
                eprintln!("could not note which device this is: {err}");
            }
            return Ok(ExitCode::SUCCESS);
        }
        Err(RestoreRefused::NoRelease(_)) if after_stop => return Ok(ExitCode::SUCCESS),
        end => end.map_err(|e| format!("nothing was changed: {e}"))?,
    };
    if after_stop && is_release_recorded(root, &end) && !end.report_is_pending() {
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(target_os = "linux")]
    let report = {
        let system = vigil_daemon::system_restore::SystemRestore::new(root, &NftablesBackend);
        system.run(&end, unix_now())
    };
    #[cfg(target_os = "macos")]
    let report = {
        let system = vigil_daemon::macos_restore::MacosSystemRestore::new(
            root,
            state_dir,
            Arc::new(vigil_daemon::system_command::SystemCommands),
        );
        system.run(&end, unix_now())
    };
    // Until the server has the report, this looks at every stop, because an upgrade can bring browser policies back.
    if after_stop && is_release_recorded(root, &end) && report.changed_nothing() {
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(explanation) = end.explanation() {
        println!("{explanation}");
    }
    // What the unit and the package print is kept in logs that others can read.
    let shows_names = !after_stop && std::io::IsTerminal::is_terminal(&std::io::stdout());
    for step in &report.steps {
        let outcome = match step.outcome {
            Outcome::Restored => "restored",
            Outcome::NothingToDo => "nothing to do",
            Outcome::Remains => "remains",
            Outcome::NotRestored => "NOT RESTORED",
            Outcome::NotChecked => "COULD NOT BE CHECKED",
        };
        println!("{outcome}: {}: {}", step.what, step.detail);
        if let Some(name) = step.only_for_root.as_ref().filter(|_| shows_names) {
            println!("  its name, which is not written down: {name}");
        }
    }
    record_release_log(root, &report).map_err(|e| format!("could not write {RELEASE_LOG}: {e}"))?;
    if !report.is_complete() {
        return Err(
            "some settings were not restored or could not be checked. After changing them, run: vigil-daemon restore-system"
                .to_owned(),
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn restore_system(_: &Path, _: bool, _: &Path) -> Result<ExitCode, String> {
    Err("restore-system works on Linux and macOS only".to_owned())
}

#[cfg(target_os = "linux")]
async fn report_foreground(socket: PathBuf) -> Result<ExitCode, String> {
    let report = move || session_link::report_foreground(&socket, |name| std::env::var(name).ok());
    let ended = tokio::task::spawn_blocking(report).await;
    let ended = ended.map_err(|e| e.to_string())?;
    ended
        .map(|()| ExitCode::SUCCESS)
        .map_err(|e| format!("cannot tell what is in front: {e}"))
}

#[cfg(not(target_os = "linux"))]
async fn report_foreground(_: PathBuf) -> Result<ExitCode, String> {
    std::future::ready(Err("report-foreground works on Linux only".to_owned())).await
}

#[cfg(target_os = "linux")]
async fn show_notices(socket: PathBuf) -> Result<ExitCode, String> {
    let show = move || notice_link::show_notices(&socket, |name| std::env::var(name).ok());
    let ended = tokio::task::spawn_blocking(show).await;
    let ended = ended.map_err(|e| e.to_string())?;
    ended
        .map(|()| ExitCode::SUCCESS)
        .map_err(|e| format!("cannot show notices: {e}"))
}

#[cfg(not(target_os = "linux"))]
async fn show_notices(_: PathBuf) -> Result<ExitCode, String> {
    std::future::ready(Err("show-notices works on Linux only".to_owned())).await
}

/// The path in the environment variable `name`, if it has one.
fn path_from_env(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os(name).filter(|path| !path.is_empty());
    path.map(PathBuf::from)
}

/// Sample the foreground, look for browsers that are not covered, then save what happened since the last heartbeat.
/// Without `links`, nobody asked for the extension. Returns how many minutes local time is ahead of UTC, if that is
/// known.
async fn checkpoint(
    agent: &mut DaemonAgent,
    uptime: u64,
    links: Option<&BrowserLinks>,
    sessions: &SessionReports,
) -> Option<i32> {
    let front = links.and_then(|links| links.front(Instant::now()));
    let sessions = sessions.clone();
    let look = move || {
        let (sample, front) = sample_foreground(&sessions).unzip();
        let look = uptime_ticks().map(|uptime| Look {
            uptime,
            front: front.flatten(),
        });
        let offset = sample.as_ref().map(|sample| sample.utc_offset_min);
        let offset = offset.or_else(local_utc_offset);
        (sample, look, offset)
    };
    let (sample, look, utc_offset_min) =
        tokio::task::spawn_blocking(look).await.unwrap_or_default();
    agent.note_unread_before_start(computer_up_secs(), utc_offset_min, unix_now());
    if let Some(offset) = utc_offset_min {
        agent.note_start(computer_up_secs(), offset, unix_now());
    }
    if let Some(look) = look {
        agent.begin_look(look);
    }
    agent.record_usage_beside(sample.as_ref(), front, utc_offset_min, uptime, unix_now());
    if cfg!(target_os = "linux") {
        let look = links.map(|links| ExtensionLook::take(Path::new("/proc"), links));
        agent.follow_learning_week(computer_up_secs(), look.as_ref(), uptime, unix_now());
        agent.report_browsers(survey_browsers(Path::new("/")), look.as_ref());
        agent.follow_findings(look.as_ref());
    } else {
        // Nobody looks for browsers there, so nobody can say that they report anything.
        agent.follow_findings(None);
    }
    agent.follow_pause(uptime, unix_now());
    agent.note_unwatched_before_start(computer_up_secs());
    agent.checkpoint();
    utc_offset_min
}

/// Seconds since the computer was started, with the time that it was asleep. `None` if this system does not say.
fn computer_up_secs() -> Option<u64> {
    let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
    uptime.split(['.', ' ']).next()?.parse().ok()
}

/// How long until the next notice is over, if that is before the next look. Then this is when to look again.
fn until_notice_ends(agent: &DaemonAgent) -> Option<Duration> {
    let wait = agent.next_notice_ends_in(uptime_ticks()?)?;
    (wait < CHECKPOINT_INTERVAL).then_some(wait)
}

/// What programs of the user can ask the daemon.
struct UserLinks {
    usage: Option<UsageLink>,
    notices: Option<NoticeLink>,
    offline: JoinSet<()>,
}

impl UserLinks {
    /// Say what `agent` knows now.
    fn publish(&self, agent: &mut DaemonAgent, utc_offset_min: Option<i32>, uptime: u64) {
        let _ = &self.offline;
        if let Some((today, _)) = &self.usage {
            today.send_replace(agent.usage_today(utc_offset_min, uptime, unix_now()));
        }
        if let Some((notices, _)) = &self.notices {
            notices.send_replace(agent.notices(uptime, unix_now()));
        }
    }
}

/// Where to put the notices, and the task that hands them out.
type NoticeLink = (watch::Sender<Vec<NoticeFor>>, JoinSet<()>);

/// Offer notices at `path` until the returned link is dropped. `agent` closes an app that runs only from here on, because
/// without the socket nobody could hear of it before. `calls` takes what the user asks of the ally there.
#[cfg(target_os = "linux")]
fn link_notices(
    path: Option<&Path>,
    agent: &mut DaemonAgent,
    calls: mpsc::Sender<AllyCall>,
) -> Option<NoticeLink> {
    let listener = browser_link::listen(path?);
    if let Err(err) = &listener {
        tracing::warn!(
            error = %err,
            "no socket for notices; an app that runs when its limit is reached is not closed"
        );
    }
    let (sender, notices) = watch::channel(Vec::new());
    let mut tasks = JoinSet::new();
    tasks.spawn(serve_notices(
        listener.ok()?,
        notices,
        calls,
        agent.console_address(),
    ));
    agent.give_notices();
    Some((sender, tasks))
}

#[cfg(not(target_os = "linux"))]
fn link_notices(
    path: Option<&Path>,
    _: &mut DaemonAgent,
    _: mpsc::Sender<AllyCall>,
) -> Option<NoticeLink> {
    if path.is_some() {
        tracing::warn!("--notice-socket is not available on this system");
    }
    None
}

/// Open the socket for `vigil-daemon offline-code` until the returned set is dropped. Everything else goes on
/// without it if the directory is missing or not writable.
#[cfg(unix)]
fn link_offline(path: &Path, calls: mpsc::Sender<OfflineCall>) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    match browser_link::listen(path) {
        Ok(listener) => {
            tasks.spawn(serve_offline(listener, calls));
        }
        Err(err) => tracing::warn!(
            error = %err,
            path = %path.display(),
            "no socket for offline-code; `vigil-daemon offline-code` will not reach this daemon"
        ),
    }
    tasks
}

#[cfg(not(unix))]
fn link_offline(_: &Path, _: mpsc::Sender<OfflineCall>) -> JoinSet<()> {
    JoinSet::new()
}

/// Where to put what one account can read about today, and the task that answers it.
type UsageLink = (watch::Sender<Option<UsageToday>>, JoinSet<()>);

/// The account that an option names, or else the variable `name`.
fn account_or_env(option: Option<String>, name: &str) -> Option<String> {
    option
        .or_else(|| std::env::var(name).ok())
        .filter(|account| !account.is_empty())
}

/// Offer today's usage and the notes of the learning week, each to its account at its socket if one is named, until the
/// returned link is dropped. Everything else goes on without it.
#[cfg(unix)]
fn link_usage(
    usage: Option<(String, PathBuf)>,
    learning: Option<(String, PathBuf)>,
    agent: &DaemonAgent,
) -> Option<UsageLink> {
    let (sender, today) = watch::channel(None);
    let mut tasks = JoinSet::new();
    if let Some((account, socket)) = usage {
        tasks.spawn(offer_usage(socket, account, today));
    }
    if let Some((account, socket)) = learning {
        tasks.spawn(offer_learning(socket, account, agent.dns_proxy()));
    }
    (!tasks.is_empty()).then_some((sender, tasks))
}

#[cfg(not(unix))]
fn link_usage(
    usage: Option<(String, PathBuf)>,
    learning: Option<(String, PathBuf)>,
    _: &DaemonAgent,
) -> Option<UsageLink> {
    if usage.or(learning).is_some() {
        tracing::warn!("--usage-account and --learning-account are not available on this system");
    }
    None
}

/// How `usage-today` prints what it gets.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(unix), allow(dead_code))] // Only Unix asks the daemon.
enum UsageForm {
    Text,
    Json,
    Svg(PictureKind, PictureLook),
    PictureJson,
}

#[cfg(unix)]
async fn print_usage_today(form: UsageForm, socket: &Path) -> Result<(), String> {
    let now = unix_now();
    let today = match ask_usage(socket).await {
        Ok(answer) => answer
            .current(now)
            .map_err(|reason| (reason, reason.to_owned())),
        Err(e) => Err((
            no_answer_in_words(e.kind()),
            format!("no answer from the daemon at {}: {e}", socket.display()),
        )),
    };
    let today = match today {
        Ok(today) => today,
        Err((reason, error)) => {
            // Whoever shows the picture may not look at the exit code.
            match form {
                UsageForm::Svg(_, look) => print!("{}", render_ring_without_numbers(reason, look)),
                UsageForm::PictureJson => print_json(&picture_data_without_numbers(reason))?,
                UsageForm::Text | UsageForm::Json => {}
            }
            return Err(error);
        }
    };
    let offset = local_utc_offset();
    match form {
        UsageForm::Svg(PictureKind::Ring, look) => {
            print!("{}", render_ring(&today, now, offset, look));
        }
        UsageForm::Svg(PictureKind::Chart, look) => {
            print!("{}", render_chart(&today, now, offset, look));
        }
        UsageForm::PictureJson => print_json(&picture_data(&today, now, offset))?,
        UsageForm::Json => print_json(&today)?,
        UsageForm::Text => println!("{}", render_usage_lines(&today, now, offset).join("\n")),
    }
    Ok(())
}

/// `value` as JSON on one line.
#[cfg(unix)]
fn print_json(value: &impl serde::Serialize) -> Result<(), String> {
    let json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

#[cfg(not(unix))]
async fn print_usage_today(_: UsageForm, _: &Path) -> Result<(), String> {
    std::future::ready(Err("this is not available on this system".to_owned())).await
}

#[cfg(unix)]
async fn print_learning_week(
    json: bool,
    show_private: bool,
    allow: &[String],
    socket: &Path,
) -> Result<(), String> {
    let answer = ask_learning(socket).await.map_err(|e| {
        format!(
            "no answer from the daemon at {}: {e}. Ask an administrator whether it runs with --learning-account and \
             your account, or VIGIL_LEARNING_ACCOUNT",
            socket.display()
        )
    })?;
    let week = answer.week()?;
    if !allow.is_empty() {
        print!("{}", allow_snippet(&week, allow)?);
        return Ok(());
    }
    let list = LearningList::new(&week, show_private);
    if json {
        let json = serde_json::to_string(&list).map_err(|e| e.to_string())?;
        println!("{json}");
        return Ok(());
    }
    println!("{}", list.lines(unix_now()).join("\n"));
    println!(
        "To open some of them, print what your ally has to sign: vigil-daemon learning-week --allow SITE --allow SITE"
    );
    Ok(())
}

#[cfg(not(unix))]
async fn print_learning_week(_: bool, _: bool, _: &[String], _: &Path) -> Result<(), String> {
    std::future::ready(Err("this is not available on this system".to_owned())).await
}

#[cfg(unix)]
async fn run_offline_code(
    new_challenge: bool,
    code: Option<String>,
    for_challenge: Option<String>,
    json: bool,
    socket: &Path,
) -> Result<ExitCode, String> {
    let question = match code {
        None => OfflineQuestion::Challenge { new: new_challenge },
        Some(raw) => {
            let resolved = if raw == "-" {
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| format!("failed to read offline code from stdin: {e}"))?;
                line.trim().to_owned()
            } else {
                raw.trim().to_owned()
            };
            if resolved.is_empty() {
                return Err("offline code cannot be empty".to_owned());
            }
            OfflineQuestion::Redeem {
                code: resolved,
                challenge: for_challenge,
            }
        }
    };

    let answer = ask_offline(socket, &question).await.map_err(|err| {
        format!(
            "no answer from the daemon at {}: {err}. Make sure vigil-daemon is running and \
             enrolled.",
            socket.display()
        )
    })?;

    if json {
        let formatted = serde_json::to_string_pretty(&answer).map_err(|e| e.to_string())?;
        println!("{formatted}");
        return Ok(if answer.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let now = unix_now();
    let offset = local_utc_offset();
    match &answer {
        OfflineAnswer::Challenge {
            device_id,
            challenge,
            counter,
            pause,
        } => {
            for line in render_challenge_lines(device_id, challenge, *counter, *pause, now, offset)
            {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        OfflineAnswer::Accepted {
            action,
            duration_secs,
            paused_until,
            ..
        } => {
            for line in render_accepted_lines(action, *duration_secs, *paused_until, now, offset) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        OfflineAnswer::RateLimited { .. } | OfflineAnswer::Refused { .. } => {
            let message =
                render_error_message(&answer).unwrap_or_else(|| "offline code refused".to_owned());
            Err(message)
        }
    }
}

#[cfg(not(unix))]
async fn run_offline_code(
    _: bool,
    _: Option<String>,
    _: Option<String>,
    _: bool,
    _: &Path,
) -> Result<ExitCode, String> {
    std::future::ready(Err(
        "offline-code is not available on this system".to_owned()
    ))
    .await
}

/// After a restart in the middle of a release, answer lookups again. The system may still send them here, those for
/// the server included.
async fn answer_lookups_until_reported(agent: &DaemonAgent, address: SocketAddr) {
    if let Err(err) = agent.dns_proxy().bind_and_serve(address).await {
        tracing::warn!(error = %err, "no DNS proxy while the release is reported");
    }
}

/// See that the server learns of a release, however long that takes. Enforcement has ended.
async fn report_release(
    agent: &mut DaemonAgent,
    heartbeat_interval: Duration,
    mut stop: Pin<&mut impl Future<Output = ()>>,
) -> Result<Ended, String> {
    let mut failures = 0u32;
    loop {
        // Giving up on the report halfway loses nothing: it is saved until the server has answered.
        let result = tokio::select! {
            () = &mut stop => break,
            result = agent.finish_release(unix_now()) => result,
        };
        let Err(err) = result else {
            tracing::info!("the release was verified and reported; exiting");
            return Ok(Ended::Released);
        };
        failures = failures.saturating_add(1);
        let delay = retry_delay(failures, heartbeat_interval);
        tracing::warn!(
            error = %err,
            retry_in_secs = delay.as_secs(),
            "the release is not reported yet; the report is kept"
        );
        if agent.should_let_root_restore() {
            // The unit starts the daemon again after any status but 0.
            tracing::info!(
                "ending, so that root can restore the system; the next start goes on with the report"
            );
            return Ok(Ended::Stopped);
        }
        tokio::select! {
            () = &mut stop => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
    tracing::warn!("stopped before the release was reported; the report is saved");
    Ok(Ended::Stopped)
}

/// Tell systemd at intervals that this process is running, if the unit sets `WatchdogSec`. A process
/// that was frozen is then killed and started again.
#[cfg(unix)]
fn keep_supervisor_informed() {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET").map(PathBuf::from) else {
        return;
    };
    let limit = std::env::var("WATCHDOG_USEC").ok();
    let Some(limit) = limit.and_then(|usec| usec.parse().ok()) else {
        return;
    };
    tokio::spawn(async move {
        let mut due = tokio::time::interval((Duration::from_micros(limit) / 2).max(MIN_KEEPALIVE));
        loop {
            due.tick().await;
            if let Err(err) = send_keepalive(&socket) {
                tracing::warn!(error = %err, "could not reach the systemd watchdog");
            }
        }
    });
}

/// Send one watchdog message as `sd_notify(3)` describes it.
#[cfg(unix)]
fn send_keepalive(socket: &Path) -> std::io::Result<()> {
    std::os::unix::net::UnixDatagram::unbound()?
        .send_to(b"WATCHDOG=1", socket)
        .map(drop)
}

/// Completes when the process is asked to end.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut interrupt = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn current_macos_status(
    portal_url: Option<String>,
    policy_version: Option<u64>,
) -> Result<MacosStatusReport, String> {
    let posture = SystemMacosBackend::default()
        .inspect_posture()
        .map_err(|e| format!("inspect macOS posture: {e}"))?;
    Ok(build_macos_status_report(
        posture,
        unix_now(),
        portal_url,
        policy_version,
    ))
}

/// Exit code of `status` on Linux after a report that does not say that Vigil works. An error of the command itself is 1.
const NOT_KNOWN_TO_WORK: u8 = 3;

const NO_STATUS: &str = "there is no status report for this system. Vigil does not protect it yet";

fn macos_snapshot(portal_url: Option<&str>, agent: &DaemonAgent) -> Result<Vec<u8>, String> {
    let policy_version = agent.active_policy().map(|policy| policy.policy_version);
    let mut report = current_macos_status(portal_url.map(str::to_owned), policy_version)?;
    report.operational.firewall_enforced = agent.last_firewall_check();
    report.operational.pause = agent.pause();
    report
        .operational
        .set_last_heartbeat_ack(agent.last_heartbeat_ack_at(), unix_now());
    serde_json::to_vec_pretty(&report).map_err(|e| format!("serialize status report: {e}"))
}

/// The daemon does not look at its own service or lookups, so they are unknown there.
fn linux_snapshot(portal_url: Option<&str>, agent: &DaemonAgent) -> Result<Vec<u8>, String> {
    let policy = agent.active_policy();
    let rules = policy.map_or(Rules::None, |policy| Rules::Version(policy.policy_version));
    let findings = Findings {
        now: unix_now(),
        service_state: None,
        lookup_addr: None,
        lookups_answered: None,
        device: Device::Enrolled(Enrolled::new(
            rules,
            policy,
            agent.last_heartbeat_ack_at(),
            None,
            PauseState::Unknown,
            agent.unnamed_connections().cloned(),
        )),
        heartbeat_from_daemon: None,
        pause_from_daemon: agent.pause(),
        resolver: Resolver::Unknown,
        utc_offset_min: None,
        firewall_enforced: agent.last_firewall_check(),
    };
    let report = findings.report(portal_url.map(str::to_owned));
    serde_json::to_vec_pretty(&report).map_err(|e| format!("serialize status report: {e}"))
}

/// Write what the running daemon knows about itself for `vigil-daemon status` and `vigil-menubar`.
fn persist_status_snapshot(
    status_file: &Path,
    portal_url: Option<&str>,
    agent: &DaemonAgent,
) -> Result<(), String> {
    let payload = if cfg!(target_os = "macos") {
        macos_snapshot(portal_url, agent)?
    } else if cfg!(target_os = "linux") {
        linux_snapshot(portal_url, agent)?
    } else {
        return Err(NO_STATUS.to_owned());
    };
    if let Some(parent) = status_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create status dir: {e}"))?;
    }
    fs::write(status_file, payload).map_err(|e| format!("write {}: {e}", status_file.display()))
}

/// What the running daemon says, if it offers `usage-today` and this account may ask.
#[cfg(unix)]
async fn current_usage(socket: &Path, now: u64) -> Option<UsageToday> {
    ask_usage(socket).await.ok()?.current(now).ok()
}

#[cfg(not(unix))]
async fn current_usage(_: &Path, _: u64) -> Option<UsageToday> {
    std::future::ready(None).await
}

/// What was asked of `status` on Linux.
struct LinuxStatus<'a> {
    json: bool,
    state_dir: &'a Path,
    dns_addr: SocketAddr,
    status_file: Option<&'a Path>,
    usage_socket: &'a Path,
    resolv_conf: &'a Path,
    portal_url: Option<String>,
}

impl LinuxStatus<'_> {
    async fn print(self) -> Result<ExitCode, String> {
        let Self {
            json,
            state_dir,
            dns_addr,
            status_file,
            usage_socket,
            resolv_conf,
            portal_url,
        } = self;
        let from_file = status_file.and_then(|path| {
            fs::read_to_string(path)
                .inspect_err(|e| eprintln!("warning: could not read {}: {e}", path.display()))
                .ok()
        });
        let usage = current_usage(usage_socket, unix_now()).await;
        let service_state = probe_service_state();
        let lookups_answered = probe_dns_proxy(dns_addr, DNS_PROBE_TIMEOUT);
        let device = Device::read(state_dir);
        // Read last, so that a heartbeat during the checks is not after it.
        let now = unix_now();
        let findings = Findings {
            now,
            service_state,
            lookup_addr: Some(dns_addr),
            lookups_answered,
            device,
            heartbeat_from_daemon: usage.as_ref().and_then(|usage| usage.last_heartbeat_ack_at),
            pause_from_daemon: usage
                .as_ref()
                .map_or(PauseState::Unknown, |usage| usage.pause),
            resolver: Resolver::read(resolv_conf, dns_addr),
            utc_offset_min: local_utc_offset(),
            firewall_enforced: usage
                .and_then(|usage| usage.firewall_enforced)
                .or_else(|| firewall_in_snapshot(&from_file?, now)),
        };
        let report = findings.report(portal_url);
        if json {
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("serialize status JSON: {e}"))?;
            println!("{json}");
        } else {
            println!("{}", report.text());
        }
        Ok(match report.state {
            Verdict::Working => ExitCode::SUCCESS,
            _ => ExitCode::from(NOT_KNOWN_TO_WORK),
        })
    }
}

fn print_macos_status(
    json: bool,
    state_dir: &Path,
    dns_addr: SocketAddr,
    status_file: Option<&Path>,
    portal_url: Option<String>,
) -> Result<(), String> {
    let mut report = if let Some(path) = status_file
        && path.exists()
    {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        serde_json::from_str::<MacosStatusReport>(&raw)
            .map_err(|e| format!("parse {}: {e}", path.display()))?
    } else {
        current_macos_status(portal_url.clone(), None)?
    };
    if let Some(url) = portal_url {
        report.portal_url = Some(url);
    }

    // The saved state is newer than any snapshot. What cannot be read stays as the snapshot says, or
    // unknown. The firewall check is known only from the daemon's snapshot.
    let saved = read_saved(state_dir).unwrap_or_else(|err| {
        eprintln!("warning: could not read the daemon's state ({err}); its policy version and heartbeat may show as unknown. Run as the daemon's user, or pass --state-dir");
        None
    });
    if let Some(version) = saved.as_ref().and_then(saved_policy_version) {
        report.policy_version = Some(version);
    }
    let now = unix_now();
    report.operational.denied_categories = saved
        .as_ref()
        .and_then(|state| state.categories_reported.clone());
    let pause = saved
        .as_ref()
        .map_or(PauseState::Unknown, |state| state.pause);
    let pause = match pause {
        PauseState::Unknown => report.operational.pause,
        other => other,
    };
    report.operational.pause = match pause {
        PauseState::Until(until) if until <= now => PauseState::Unknown,
        other => other,
    };
    let acked = saved
        .and_then(|state| state.last_heartbeat_ack_at)
        .or(report.operational.last_heartbeat_ack_at);
    report.operational.set_last_heartbeat_ack(acked, now);
    if let Some(kept) = uncounted_release(state_dir) {
        report.ended_without_counted_release(&kept);
    }
    report.operational.service_state = probe_service_state();
    report.operational.dns_proxy_addr = Some(dns_addr);
    report.operational.dns_proxy_responding = probe_dns_proxy(dns_addr, DNS_PROBE_TIMEOUT);

    if json {
        let formatted = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize status JSON: {e}"))?;
        println!("{formatted}");
    } else {
        println!("{}", report.summary);
        println!(
            "Platform: {} | Tier: {} | Healthy: {}",
            report.platform,
            protection_tier_label(report.tier),
            report.overall_healthy
        );
        for line in render_operational_lines(&report.operational, report.policy_version) {
            println!("{line}");
        }
        if let Some(url) = &report.portal_url {
            println!("Portal: {url}");
        }
        if !report.issues.is_empty() {
            println!("Issues:");
            for issue in &report.issues {
                println!("  - {issue}");
            }
        }
        if !report.next_steps.is_empty() {
            println!("Next Steps:");
            for step in &report.next_steps {
                println!("  - {step}");
            }
        }
    }
    Ok(())
}

const ENROLLMENT_TOKEN_ENV: &str = "VIGIL_ENROLLMENT_TOKEN";

fn resolve_enrollment_token(flag: Option<String>, from_env: Option<String>) -> String {
    flag.filter(|value| !value.is_empty())
        .or_else(|| from_env.filter(|value| !value.is_empty()))
        .unwrap_or_default()
}

const DEVICE_NAME_ENV: &str = "VIGIL_DEVICE_NAME";

fn resolve_device_name(flag: Option<String>, from_env: Option<String>) -> String {
    [flag, from_env]
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_owned())
        .find(|name| !name.is_empty())
        .unwrap_or_else(default_device_name)
}

fn handle_print_macos_templates(
    kind: &str,
    binary_path: &str,
    menubar_path: &str,
    config_path: &str,
) -> Result<(), String> {
    let daemon_plist =
        try_render_launchdaemon_plist(binary_path, config_path).map_err(|e| e.to_string())?;
    let agent_plist =
        try_render_launchagent_plist(menubar_path, binary_path).map_err(|e| e.to_string())?;
    let chrome = render_macos_chrome_doh_plist(None);
    let firefox = render_macos_firefox_doh_plist(None);
    let safari = render_macos_safari_restrictions_plist();
    let install_script =
        try_render_macos_install_script(binary_path, config_path, "./vigil-macos.mobileconfig")
            .map_err(|e| e.to_string())?;

    match kind {
        "launchdaemon" => println!("{daemon_plist}"),
        "launchagent" => println!("{agent_plist}"),
        "chrome" => println!("{chrome}"),
        "firefox" => println!("{firefox}"),
        "safari" => println!("{safari}"),
        "install-script" => println!("{install_script}"),
        "all" => {
            println!(
                "=== /Library/LaunchDaemons/{MACOS_LAUNCHDAEMON_LABEL}.plist ===\n{daemon_plist}"
            );
            println!(
                "=== /Library/LaunchAgents/{MACOS_LAUNCHAGENT_LABEL}.plist ===\n{agent_plist}"
            );
            println!("=== /Library/Preferences/com.google.Chrome.plist ===\n{chrome}");
            println!("=== /Library/Preferences/org.mozilla.firefox.plist ===\n{firefox}");
            println!("=== /Library/Preferences/com.apple.Safari.plist ===\n{safari}");
            println!("=== install-macos.sh ===\n{install_script}");
        }
        other => {
            return Err(format!(
                "unknown macOS template '{other}' (expected launchdaemon, launchagent, chrome, firefox, safari, install-script, or all)"
            ));
        }
    }
    Ok(())
}

fn handle_macos_bundle(
    out_dir: &Path,
    binary_path: &str,
    menubar_path: &str,
    config_path: &str,
    org: String,
    server_url: String,
) -> Result<(), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create bundle dir {}: {e}", out_dir.display()))?;

    let plist_name = format!("{MACOS_LAUNCHDAEMON_LABEL}.plist");
    let agent_plist_name = format!("{MACOS_LAUNCHAGENT_LABEL}.plist");
    let daemon_plist =
        try_render_launchdaemon_plist(binary_path, config_path).map_err(|e| e.to_string())?;
    let agent_plist =
        try_render_launchagent_plist(menubar_path, binary_path).map_err(|e| e.to_string())?;
    let chrome = render_macos_chrome_doh_plist(None);
    let firefox = render_macos_firefox_doh_plist(None);
    let safari = render_macos_safari_restrictions_plist();
    let install_script =
        try_render_macos_install_script(binary_path, config_path, "./vigil-macos.mobileconfig")
            .map_err(|e| e.to_string())?;

    let mut mc_opts = MobileConfigOptions::hardened_defaults(
        "dev_macos_template",
        "Mac",
        "EXOKOMODO1",
        server_url,
    );
    mc_opts.organization = org;
    let mobileconfig = render_mobileconfig(&mc_opts);

    for (name, body) in [
        (plist_name.as_str(), daemon_plist.as_str()),
        (agent_plist_name.as_str(), agent_plist.as_str()),
        ("com.google.Chrome.plist", chrome.as_str()),
        ("org.mozilla.firefox.plist", firefox.as_str()),
        ("com.apple.Safari.plist", safari.as_str()),
        ("install-macos.sh", install_script.as_str()),
        ("vigil-macos.mobileconfig", mobileconfig.as_str()),
    ] {
        let dest = out_dir.join(name);
        fs::write(&dest, body).map_err(|e| format!("write {}: {e}", dest.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let script_path = out_dir.join("install-macos.sh");
        let mut perms = fs::metadata(&script_path)
            .map_err(|e| format!("stat {}: {e}", script_path.display()))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms)
            .map_err(|e| format!("chmod {}: {e}", script_path.display()))?;
    }

    println!("Generated macOS hardening bundle in {}", out_dir.display());
    println!("Next steps:");
    println!(
        "  1. Review files and run: sudo {}/install-macos.sh",
        out_dir.display()
    );
    println!(
        "  2. Open and install the MDM profile with your ally: open {}/vigil-macos.mobileconfig",
        out_dir.display()
    );
    println!("  3. Check status anytime with: vigil-daemon status");
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reads a policy file that this daemon could enforce.
fn parse_policy_file(text: &str) -> Result<PolicyBundle, String> {
    let policy: PolicyBundle = serde_json::from_str(text)
        .or_else(|_| toml::from_str(text))
        .map_err(|e| format!("failed to parse policy: {e}"))?;
    refuse_unlisted_sites(&policy).map_err(|e| e.to_string())?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_file_with_unlisted_sites_gives_no_firewall_rules() {
        let plain = r#"
policy_id = "pol"
policy_version = 1
user_id = "usr"
issued_at = 0
not_before = 0
expires_at = 1
"#;
        let policy = parse_policy_file(plain).expect("policy");
        let digest = "a".repeat(64);
        let toml = format!(
            "{plain}[unlisted_sites]\nmode = \"known_sites\"\nlist_sha256 = \"{digest}\"\n"
        );
        let mut json = serde_json::to_value(policy).expect("json");
        json["unlisted_sites"] =
            serde_json::json!({ "mode": "approved_only", "list_sha256": digest });
        for listed in [toml, json.to_string()] {
            let refused = parse_policy_file(&listed).expect_err("refused");
            assert!(refused.contains("unlisted_sites"), "{refused}");
        }
    }

    const SERVER: &str = "https://vigil.example";
    /// A valid moderator key that starts with `-`, as about one key in 64 does.
    const DASH_KEY: &str = "-OHhEnf3sxselJzGhI9hXRZdXLonvVv5eOW-c63ayWI";

    /// Values for the settings that the service definitions refer to. `None` for the token models a
    /// `daemon.env` from which `VIGIL_ENROLLMENT_TOKEN` was removed after enrollment.
    fn settings(token: Option<&str>) -> Vec<(&'static str, String)> {
        let mut items = vec![
            ("VIGIL_SERVER_URL", SERVER.to_owned()),
            ("VIGIL_MODERATOR_PK", DASH_KEY.to_owned()),
            (
                "VIGIL_RELEASE_HOLDERS",
                token
                    .filter(|token| !token.is_empty())
                    .map_or("", |_| "-key-one,key-two")
                    .to_owned(),
            ),
        ];
        if let Some(token) = token {
            items.push((ENROLLMENT_TOKEN_ENV, token.to_owned()));
        }
        items
    }

    /// Parse a command line from a service definition, check that the enrollment secret never appears in
    /// `argv`, and verify that `resolve_enrollment_token` receives it from the environment.
    fn assert_runs(
        command_line: &[String],
        settings: &[(&str, String)],
        env_token: Option<String>,
        expected_dir: &str,
    ) {
        let expected_token = settings
            .iter()
            .find_map(|(name, value)| (*name == ENROLLMENT_TOKEN_ENV).then(|| value.clone()))
            .unwrap_or_default();
        assert!(
            !command_line.iter().any(|word| word == "--enrollment-token"),
            "service command line must not pass --enrollment-token in argv"
        );
        if !expected_token.is_empty() {
            assert!(
                !command_line
                    .iter()
                    .any(|word| word.contains(&expected_token)),
                "enrollment token leaked into argv"
            );
        }

        let cli = Cli::try_parse_from(command_line).expect("the daemon accepts the command line");
        let Commands::Run {
            server_url,
            enrollment_token,
            moderator_pk,
            release_holders,
            dns_bind,
            state_dir,
            category_list,
            ..
        } = cli.command
        else {
            panic!("the service does not run the daemon");
        };
        let resolved_token = resolve_enrollment_token(enrollment_token, env_token);
        assert_eq!(server_url, settings[0].1);
        assert_eq!(moderator_pk, settings[1].1);
        assert_eq!(release_holders, settings[2].1);
        assert_eq!(resolved_token, expected_token);
        assert_eq!(dns_bind, SocketAddr::from(([127, 0, 0, 1], 53)));
        assert_eq!(state_dir, Path::new(expected_dir));
        assert_eq!(category_list, Path::new("/etc/vigil/lists.blk"));
    }

    #[test]
    fn the_name_of_the_device_comes_from_the_settings() {
        let some = |name: &str| Some(name.to_owned());
        assert_eq!(resolve_device_name(None, some(" Desk ")), "Desk");
        assert_eq!(resolve_device_name(some("Flag"), some("Desk")), "Flag");
        // A settings file from before there was a name, and one where the line is empty.
        for from_env in [None, some(""), some("  ")] {
            assert_eq!(
                resolve_device_name(None, from_env),
                format!("{}-workstation", default_platform())
            );
        }
        // The daemon reads the file's environment, so the unit has nothing that an older file lacks.
        let command = SYSTEMD_UNIT_TEMPLATE
            .lines()
            .find(|line| line.starts_with("ExecStart="))
            .expect("ExecStart");
        assert!(!command.contains(DEVICE_NAME_ENV));
        assert!(SYSTEMD_UNIT_TEMPLATE.contains(DEVICE_NAME_ENV));
    }

    /// First start with a token, restart with an empty token, and restart after removing the token line.
    fn all_starts() -> [Vec<(&'static str, String)>; 3] {
        [
            settings(Some(&uuid::Uuid::new_v4().to_string())),
            settings(Some("")),
            settings(None),
        ]
    }

    #[test]
    fn offline_code_cli_parses_challenge_and_redeem_flags() {
        let cli = Cli::try_parse_from(["vigil-daemon", "offline-code"]).expect("default");
        assert!(matches!(
            cli.command,
            Commands::OfflineCode {
                challenge: false,
                new_challenge: false,
                code: None,
                for_challenge: None,
                json: false,
                socket: None,
            }
        ));

        let cli = Cli::try_parse_from([
            "vigil-daemon",
            "offline-code",
            "--code",
            "-",
            "--for-challenge",
            "AAAA-BBBB-CCCC-DDDD-EEEE",
            "--json",
            "--socket",
            "/tmp/offline.sock",
        ])
        .expect("redeem from stdin");
        let Commands::OfflineCode {
            code,
            for_challenge,
            json,
            socket,
            ..
        } = cli.command
        else {
            panic!("not offline-code");
        };
        assert_eq!(code.as_deref(), Some("-"));
        assert_eq!(for_challenge.as_deref(), Some("AAAA-BBBB-CCCC-DDDD-EEEE"));
        assert!(json);
        assert_eq!(socket.as_deref(), Some(Path::new("/tmp/offline.sock")));

        // `--challenge` and `--code` are mutually exclusive.
        assert!(
            Cli::try_parse_from([
                "vigil-daemon",
                "offline-code",
                "--challenge",
                "--code",
                "2-0000-0000",
            ])
            .is_err()
        );
    }

    #[test]
    fn run_accepts_keys_and_tokens_that_start_with_a_dash() {
        let cli = Cli::try_parse_from([
            "vigil-daemon",
            "run",
            "--server-url",
            SERVER,
            "--moderator-pk",
            DASH_KEY,
            "--enrollment-token",
            "-enr_token",
        ])
        .expect("the daemon accepts the command line");
        let Commands::Run {
            moderator_pk,
            enrollment_token,
            ..
        } = cli.command
        else {
            panic!("not the run command");
        };
        assert_eq!(moderator_pk, DASH_KEY);
        assert_eq!(enrollment_token.as_deref(), Some("-enr_token"));
    }

    #[test]
    fn the_systemd_unit_starts_the_daemon() {
        let value = |key: &str| {
            SYSTEMD_UNIT_TEMPLATE
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .expect("setting in the unit")
        };
        assert_eq!(value("EnvironmentFile="), "/etc/vigil/daemon.env");
        for settings in all_starts() {
            // As systemd does: a word is split off first, and `${NAME}` never splits further.
            let command_line: Vec<String> = value("ExecStart=")
                .split_whitespace()
                .map(|word| {
                    settings
                        .iter()
                        .fold(word.to_owned(), |word, (name, value)| {
                            word.replace(&format!("${{{name}}}"), value)
                        })
                })
                .collect();
            assert!(!command_line.iter().any(|word| word.contains('$')));
            let env_token = settings
                .iter()
                .find_map(|(name, val)| (*name == ENROLLMENT_TOKEN_ENV).then(|| val.clone()));
            assert_runs(&command_line, &settings, env_token, "/var/lib/vigil");
        }
    }

    #[test]
    fn the_systemd_unit_restores_the_system_as_root_after_the_daemon_ended() {
        let command = SYSTEMD_UNIT_TEMPLATE
            .lines()
            .find_map(|line| line.strip_prefix("ExecStopPost=+"))
            .expect("a step that runs with full rights");
        let cli = Cli::try_parse_from(command.split_whitespace()).expect("a valid command line");
        let Commands::RestoreSystem {
            state_dir,
            after_stop,
            root,
        } = cli.command
        else {
            panic!("not the step that restores the system");
        };
        assert!(after_stop);
        assert_eq!(state_dir, Path::new("/var/lib/vigil"));
        assert_eq!(root, Path::new("/"));
    }

    fn setting(unit: &str, name: &str) -> Option<String> {
        let mut values = unit
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='));
        let value = values.next().map(str::to_owned);
        assert_eq!(values.next(), None, "{name} is there twice");
        value
    }

    #[test]
    fn the_saved_rules_are_loaded_before_any_network_is_set_up() {
        let unit = |name: &str| setting(RULES_SERVICE_TEMPLATE, name).unwrap_or_default();
        let has = |name: &str, word: &str| unit(name).split(' ').any(|found| found == word);
        assert!(has("Before", "network-pre.target"));
        assert!(has("Before", "systemd-user-sessions.service"));
        // Nothing else asks for this target on every system, and without it the order means nothing.
        assert!(has("Wants", "network-pre.target"));
        // Its start removes all rules.
        assert!(has("After", "nftables.service"));
        // A network that comes before sysinit.target would otherwise wait for itself.
        assert_eq!(unit("DefaultDependencies"), "no");
        assert!(has("Before", "shutdown.target") && has("Conflicts", "shutdown.target"));
        assert_eq!(unit("RequiresMountsFor"), "/var/lib/vigil");
        for late in [
            "network-online.target",
            "network.target",
            "sysinit.target",
            "basic.target",
            ".socket",
        ] {
            assert!(!unit("After").contains(late), "{late}");
        }
        // Others wait until the command has ended, not only until it was started.
        assert_eq!(unit("Type"), "oneshot");

        let command = unit("ExecStart");
        let cli = Cli::try_parse_from(command.split_whitespace()).expect("a valid command line");
        let Commands::LoadRules { state_dir } = cli.command else {
            panic!("not the command that loads the rules");
        };
        assert_eq!(state_dir, Path::new("/var/lib/vigil"));
        assert_eq!(unit("ConditionPathExists"), "/var/lib/vigil/state.json");
    }

    /// Without a limit, systemd waits for ever for a unit of this type.
    #[test]
    fn loading_the_saved_rules_cannot_keep_the_network_away() {
        let secs = |name: &str| -> u32 {
            let value = setting(RULES_SERVICE_TEMPLATE, name).expect("a limit");
            value.parse().expect("seconds")
        };
        assert!(secs("TimeoutStartSec") + secs("TimeoutStopSec") <= 15);
        let mode = setting(RULES_SERVICE_TEMPLATE, "TimeoutStartFailureMode");
        assert_eq!(mode.as_deref(), Some("kill"));
        assert_eq!(setting(RULES_SERVICE_TEMPLATE, "Restart"), None);
        for unit in [RULES_SERVICE_TEMPLATE, SYSTEMD_UNIT_TEMPLATE] {
            for strict in ["Requires=", "RequiredBy=", "BindsTo=", "Requisite="] {
                assert!(
                    !unit.lines().any(|line| line.starts_with(strict)),
                    "{strict}"
                );
            }
        }
    }

    #[test]
    fn the_daemon_brings_the_unit_that_loads_the_rules() {
        let wanted = SYSTEMD_UNIT_TEMPLATE.lines();
        assert!(
            wanted
                .clone()
                .any(|line| line == "Wants=vigil-rules.service")
        );
        let mut after = wanted.filter_map(|line| line.strip_prefix("After="));
        assert!(after.any(|units| units.split(' ').any(|unit| unit == "vigil-rules.service")));
        // Enabled alone, it would load rules although the daemon was disabled after a release.
        assert!(!RULES_SERVICE_TEMPLATE.contains("[Install]"));
    }

    /// Without a limit of its own, a daemon that is stuck holds up a shutdown for the 90 seconds of systemd.
    #[test]
    fn the_systemd_unit_does_not_let_a_stuck_daemon_hold_up_a_shutdown() {
        let limit = SYSTEMD_UNIT_TEMPLATE
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .expect("a limit");
        let limit: u32 = limit.parse().expect("seconds");
        assert!((10..=20).contains(&limit));
    }

    /// Runs the job as launchd would, with a program in place of the daemon that prints its environment
    /// token and its arguments separately.
    #[cfg(unix)]
    #[test]
    fn the_launch_daemon_starts_the_daemon() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let program = tmp.path().join("vigil & daemon");
        fs::write(
            &program,
            "#!/bin/sh\nprintf '%s\\n' \"${VIGIL_ENROLLMENT_TOKEN-}\" \"$0\" \"$@\"\n",
        )
        .expect("program");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod");
        let config = tmp.path().join("daemon.env");

        let path = |path: &Path| path.to_str().expect("utf-8 path").to_owned();
        let plist =
            try_render_launchdaemon_plist(&path(&program), &path(&config)).expect("render plist");
        let (_, arguments) = plist
            .split_once("<key>ProgramArguments</key>")
            .expect("arguments");
        let (arguments, _) = arguments.split_once("</array>").expect("end of arguments");
        let arguments: Vec<String> = arguments
            .split("<string>")
            .skip(1)
            .map(|rest| {
                let (text, _) = rest.split_once("</string>").expect("end of string");
                text.replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&amp;", "&")
            })
            .collect();

        for settings in all_starts() {
            let lines: Vec<String> = settings
                .iter()
                .map(|(name, value)| format!("{name}={value}\n"))
                .collect();
            fs::write(&config, lines.concat()).expect("settings");
            let output = std::process::Command::new(&arguments[0])
                .args(&arguments[1..])
                .env_remove(ENROLLMENT_TOKEN_ENV)
                .output()
                .expect("run the job");
            assert!(output.status.success());
            let printed = String::from_utf8(output.stdout).expect("utf-8");
            let mut lines = printed.lines();
            let env_token = lines.next().map(str::to_owned);
            let command_line: Vec<String> = lines.map(str::to_owned).collect();
            assert_runs(&command_line, &settings, env_token, "/var/db/vigil");
        }
    }

    #[test]
    fn polkit_template_locks_down_unit_runtime_and_unit_file_actions() {
        for required in [
            "org.freedesktop.systemd1.manage-units",
            "org.freedesktop.systemd1.manage-unit-files",
            "org.freedesktop.systemd1.reload-daemon",
            "vigil-daemon.service",
            "vigil-rules.service",
            "vigil-closer.socket",
            "vigil-closer@",
            "vigil-rights-check.socket",
            "vigil-rights-check@",
            "nftables.service",
        ] {
            assert!(
                POLKIT_RULE_TEMPLATE.contains(required),
                "missing {required} in Polkit rule"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_watchdog_message_is_what_systemd_expects() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("notify");
        let systemd = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        send_keepalive(&path).expect("send");
        let mut message = [0; 64];
        let length = systemd.recv(&mut message).expect("receive");
        assert_eq!(message[..length], *b"WATCHDOG=1");
    }

    /// A helper that never answers must not be asked twice at once, and one that is not due is not asked.
    #[tokio::test(start_paused = true)]
    async fn the_check_of_rights_is_asked_once_for_each_heartbeat() {
        let nowhere = PathBuf::from("/nonexistent/check.sock");
        let mut check = RightsCheck::new(nowhere, Duration::from_mins(15));
        let began = tokio::time::Instant::now();
        let next_heartbeat = began + Duration::from_mins(1);
        assert_eq!(check.next_answer(next_heartbeat).await, None);
        assert_eq!(began.elapsed(), Duration::ZERO);

        // It was asked for this heartbeat.
        let again = check.next_answer(next_heartbeat);
        let again = tokio::time::timeout(Duration::from_mins(10), again).await;
        assert!(again.is_err());

        check.is_asked = false;
        let began = tokio::time::Instant::now();
        let next_heartbeat = began + Duration::from_mins(1);
        assert_eq!(check.next_answer(next_heartbeat).await, None);
        let waited = Duration::from_mins(1).saturating_sub(ASK_RIGHTS_BEFORE);
        assert!(began.elapsed() >= waited && began.elapsed() < Duration::from_secs(61));
    }
}
