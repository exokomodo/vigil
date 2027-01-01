//! The firewall rules of a Mac, for `pf`.
//!
//! They are in an anchor of their own, and nobody else's rules are changed. The main ruleset of macOS evaluates every anchor
//! below `com.apple`, so that is where it is. If the main ruleset does not reach it, because a program or a person loaded
//! another one, a line that does is put in front, and everything else in it stays.
//!
//! `pf` filters nothing while it is switched off, which it is on a new Mac. It counts who needs it, and Vigil holds a token.
//!
//! The daemon is root, as much else on a Mac is. So its exemption names a group that nothing else runs with, and only the
//! resolver and the port of the server.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use vigil_core::{
    DIRECT_DNS_PORTS, DOH_PORTS, KNOWN_TOR_PORTS, KNOWN_VPN_PORTS, PolicyBundle, known_doh_ipv4,
    known_doh_ipv6,
};

use crate::firewall::{FirewallBackend, FirewallError, NftablesConfig, join_ports, parse_ip_port};
use crate::state::replace_file;
use crate::system_command::{Commands, Said};

/// The group of the daemon on a Mac. Nobody is a member.
pub const MACOS_DAEMON_GROUP: &str = "_vigil";

const PFCTL: &str = "/sbin/pfctl";

/// The rules. Anchors below `com.apple` are evaluated in the order of their names, and this one comes first.
const ANCHOR: &str = "com.apple/000.com.exokomodo.vigil";

/// Holds the same rules for a moment, to see how `pfctl` prints them. Nothing evaluates it.
const REFERENCE: &str = "com.exokomodo.vigil.expected";

/// How the main ruleset of macOS reaches [`ANCHOR`].
const APPLE_ANCHORS: &str = "anchor \"com.apple/*\" all";

/// The addresses of known resolvers for DNS over HTTPS.
const DOH_TABLE: &str = "vigil_doh";

/// Where the token is kept, so that a daemon that starts again does not take another one.
const TOKEN_FILE: &str = "pf-token";

const IN_FORCE: &str = "pf is on, and evaluates the rules\n";

/// `pf` as the backend of the [`FirewallWatchdog`](crate::firewall::FirewallWatchdog).
pub struct PfBackend {
    commands: Arc<dyn Commands>,
    state_dir: PathBuf,
    upstream_dns: SocketAddr,
    server_port: u16,
}

impl PfBackend {
    /// `upstream_dns` is the resolver that the daemon asks, and `server_port` the port of its server.
    #[must_use]
    pub fn new(
        commands: Arc<dyn Commands>,
        state_dir: PathBuf,
        upstream_dns: SocketAddr,
        server_port: u16,
    ) -> Self {
        Self {
            commands,
            state_dir,
            upstream_dns,
            server_port,
        }
    }

    /// For restoring `pf` after a release, which needs no upstream address or server port.
    #[must_use]
    pub fn for_restore(commands: Arc<dyn Commands>, state_dir: PathBuf) -> Self {
        Self::new(
            commands,
            state_dir,
            SocketAddr::from(([127, 0, 0, 1], 53)),
            443,
        )
    }

    /// Remove Vigil's `pf` anchor and release its `pf` token if either is still present.
    /// Returns `true` if anything was removed, or `false` if `pf` had nothing of Vigil's left.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if `pfctl` fails or the saved token cannot be read or removed.
    pub fn restore(&self) -> Result<bool, FirewallError> {
        let has_rules = self.list(ANCHOR)?.is_some();
        let has_token = self.state_dir.join(TOKEN_FILE).exists();
        if !has_rules && !has_token {
            return Ok(false);
        }
        self.flush_vigil_table()?;
        Ok(true)
    }

    fn pfctl(&self, args: &[&str], input: &str) -> Result<Said, FirewallError> {
        let said = self
            .commands
            .run(PFCTL, args, input)
            .map_err(|err| FirewallError::CommandFailed(format!("pfctl: {err}")))?;
        if said.success {
            Ok(said)
        } else {
            Err(FirewallError::PfError(said.stderr.trim().to_owned()))
        }
    }

    fn load(&self, anchor: &str, ruleset: &str) -> Result<(), FirewallError> {
        self.pfctl(&["-a", anchor, "-f", "-"], ruleset).map(drop)
    }

    fn flush(&self, anchor: &str) -> Result<(), FirewallError> {
        self.pfctl(&["-a", anchor, "-F", "rules"], "")?;
        self.pfctl(&["-a", anchor, "-F", "Tables"], "").map(drop)
    }

    /// The rules and the addresses in `anchor`. `None` if it has no rules.
    fn list(&self, anchor: &str) -> Result<Option<String>, FirewallError> {
        let mut listing = self.pfctl(&["-a", anchor, "-s", "rules"], "")?.stdout;
        if listing.trim().is_empty() {
            return Ok(None);
        }
        if listing.contains(&format!("<{DOH_TABLE}>")) {
            let shown = self.pfctl(&["-a", anchor, "-t", DOH_TABLE, "-T", "show"], "")?;
            let mut addresses: Vec<&str> = shown.stdout.split_whitespace().collect();
            addresses.sort_unstable();
            let _ = writeln!(listing, "{DOH_TABLE}: {}", addresses.join(" "));
        }
        Ok(Some(listing))
    }

    /// The daemon's own lookups would be blocked if it ran with another group, and the Mac would find no name any more.
    fn check_group(&self) -> Result<(), FirewallError> {
        let said = self
            .commands
            .run("/usr/bin/id", &["-g", "-n"], "")
            .map_err(|err| FirewallError::CommandFailed(format!("id: {err}")))?;
        if said.success && said.stdout.trim() == MACOS_DAEMON_GROUP {
            return Ok(());
        }
        Err(FirewallError::InvalidConfig(format!(
            "vigil-daemon does not run with the group {MACOS_DAEMON_GROUP}, so the rules would block its own lookups"
        )))
    }

    fn main_rules(&self) -> Result<String, FirewallError> {
        Ok(self.pfctl(&["-s", "rules"], "")?.stdout)
    }

    /// Whether `pf` is on, and stays on as long as Vigil needs it.
    fn is_held(&self) -> Result<bool, FirewallError> {
        if !is_on(&self.pfctl(&["-s", "info"], "")?.stdout) {
            return Ok(false);
        }
        let Some(token) = self.token()? else {
            return Ok(false);
        };
        let held = self.pfctl(&["-s", "References"], "")?.stdout;
        Ok(held.split_whitespace().any(|word| word == token))
    }

    fn token(&self) -> Result<Option<String>, FirewallError> {
        match fs::read_to_string(self.state_dir.join(TOKEN_FILE)) {
            Ok(token) => Ok(Some(token.trim().to_owned()).filter(|token| is_token(token))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(token_error(&err)),
        }
    }

    fn switch_on(&self) -> Result<(), FirewallError> {
        let said = self.pfctl(&["-E"], "")?;
        let token = [&said.stdout, &said.stderr]
            .into_iter()
            .find_map(|text| read_token(text))
            .ok_or_else(|| FirewallError::PfError("pfctl -E gave no token".to_owned()))?;
        let temporary = format!("{TOKEN_FILE}.new");
        replace_file(&self.state_dir, TOKEN_FILE, &temporary, token.as_bytes())
            .map_err(|err| token_error(&err))
    }

    fn switch_off_if_nobody_needs_it(&self) -> Result<(), FirewallError> {
        if self.is_held()?
            && let Some(token) = self.token()?
        {
            self.pfctl(&["-X", &token], "")?;
        }
        match fs::remove_file(self.state_dir.join(TOKEN_FILE)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(token_error(&err)),
            _ => Ok(()),
        }
    }
}

fn token_error(err: &io::Error) -> FirewallError {
    FirewallError::CommandFailed(format!("the token of pf cannot be kept: {err}"))
}

fn is_on(info: &str) -> bool {
    info.lines()
        .any(|line| line.trim_start().starts_with("Status: Enabled"))
}

fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The number in the line `Token : 123` of `pfctl -E`.
fn read_token(said: &str) -> Option<String> {
    said.lines().find_map(|line| {
        let (name, token) = line.split_once(':')?;
        let token = token.trim();
        (name.trim() == "Token" && is_token(token)).then(|| token.to_owned())
    })
}

/// Lines of `pfctl -s rules` that are about packets being put together, and not about which may pass.
fn is_before_filter_rules(line: &str) -> bool {
    line.starts_with("scrub") || line.starts_with("no scrub")
}

/// Whether the main ruleset evaluates [`ANCHOR`] before anything that could end the evaluation: a quick rule, or an anchor,
/// which can have one.
fn reaches_anchor(main: &str) -> bool {
    let first_that_matters = main
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !is_before_filter_rules(line))
        .find(|line| {
            line.starts_with("anchor ") || line.split_whitespace().any(|word| word == "quick")
        });
    first_that_matters.is_some_and(|line| line == APPLE_ANCHORS || line == own_anchor_line())
}

fn own_anchor_line() -> String {
    format!("anchor \"{ANCHOR}\" all")
}

/// The main ruleset with a line in front that reaches [`ANCHOR`]. `None` if it has a part that its listing does not show in
/// full, which would be lost.
fn with_own_anchor(main: &str) -> Option<String> {
    if main.contains(['{', '}']) {
        return None;
    }
    let own = own_anchor_line();
    let (before, filter): (Vec<&str>, Vec<&str>) = main
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && *line != own)
        .partition(|line| is_before_filter_rules(line));
    let lines = before.into_iter().chain([own.as_str()]).chain(filter);
    Some(lines.fold(String::new(), |out, line| out + line + "\n"))
}

impl FirewallBackend for PfBackend {
    fn render(&self, policy: &PolicyBundle, _: &NftablesConfig) -> String {
        render_pf_rules(policy, self.upstream_dns, self.server_port)
    }

    fn name(&self) -> &'static str {
        "pf anchor of Vigil"
    }

    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        self.check_group()?;
        self.load(ANCHOR, ruleset)?;
        let main = self.main_rules()?;
        if !reaches_anchor(&main) {
            let main = with_own_anchor(&main).ok_or_else(|| {
                FirewallError::PfError(
                    "the main ruleset does not evaluate the rules of Vigil, and cannot be extended"
                        .to_owned(),
                )
            })?;
            // Only the filter rules. Everything else that is loaded stays.
            self.pfctl(&["-R", "-f", "-"], &main)?;
        }
        if !self.is_held()? {
            self.switch_on()?;
        }
        Ok(())
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        let Some(rules) = self.list(ANCHOR)? else {
            return Ok(None);
        };
        let is_in_force = reaches_anchor(&self.main_rules()?) && self.is_held()?;
        let state = if is_in_force {
            IN_FORCE
        } else {
            "pf is off, or does not evaluate the rules\n"
        };
        Ok(Some(format!("{state}{rules}")))
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        self.load(REFERENCE, ruleset)?;
        let listing = self.list(REFERENCE);
        if let Err(err) = self.flush(REFERENCE) {
            tracing::warn!(error = %err, "could not remove the pf rules for comparison");
        }
        Ok(format!("{IN_FORCE}{}", listing?.unwrap_or_default()))
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        self.flush(ANCHOR)?;
        self.switch_off_if_nobody_needs_it()
    }
}

/// The rules for `policy`, which are those of [`render_nftables_ruleset`](crate::firewall::render_nftables_ruleset) as far as
/// `pf` has them. A rule for outgoing packets also covers those that the Mac passes on for others.
#[must_use]
pub fn render_pf_rules(
    policy: &PolicyBundle,
    upstream_dns: SocketAddr,
    server_port: u16,
) -> String {
    let config = &policy.anti_bypass;
    let mut out = format!(
        "# Vigil rules for pf (policy_version={})\n",
        policy.policy_version
    );
    if config.block_doh_endpoints {
        let v4 = known_doh_ipv4().map(|ip| ip.to_string());
        let addresses: Vec<String> = v4
            .chain(known_doh_ipv6().map(|ip| ip.to_string()))
            .collect();
        let _ = writeln!(
            out,
            "table <{DOH_TABLE}> const {{ {} }}",
            addresses.join(", ")
        );
    }

    // Without a state, so that nothing of the daemon's can be used by another program after it.
    let own = format!("user root group {MACOS_DAEMON_GROUP}");
    let (upstream, port) = (upstream_dns.ip(), upstream_dns.port());
    if !upstream.is_loopback() {
        let _ = writeln!(
            out,
            "pass out quick proto udp from any to {upstream} port {port} {own} no state"
        );
        let _ = writeln!(
            out,
            "pass in quick proto udp from {upstream} port {port} to any {own} no state"
        );
    }
    let _ = writeln!(
        out,
        "pass out quick proto tcp from any to any port {server_port} {own} flags any no state"
    );

    if config.block_third_party_dns {
        let ports = join_ports(DIRECT_DNS_PORTS);
        write_block(&mut out, "return", "udp", "any", &ports);
        write_block(&mut out, "return", "tcp", "any", &ports);
    }
    if config.block_doh_endpoints {
        let ports = join_ports(DOH_PORTS);
        let table = format!("<{DOH_TABLE}>");
        write_block(&mut out, "return", "tcp", &table, &ports);
        write_block(&mut out, "drop", "udp", &table, &ports);
    }
    if policy.enforcement.block_quic_for_monitored {
        write_block(&mut out, "drop", "udp", "any", "443");
    }
    if config.block_unauthorized_vpn {
        let approved = config.allowed_vpn_endpoints.iter();
        for (ip, port) in approved.filter_map(|endpoint| parse_ip_port(endpoint)) {
            for (proto, flags) in [("udp", ""), ("tcp", " flags any")] {
                let _ = writeln!(
                    out,
                    "pass out quick proto {proto} from any to {ip} port {port}{flags} no state"
                );
            }
        }
        let ports = join_ports(&[KNOWN_VPN_PORTS, KNOWN_TOR_PORTS].concat());
        write_block(&mut out, "drop", "udp", "any", &ports);
        write_block(&mut out, "return", "tcp", "any", &ports);
    }
    out
}

/// `return` tells the program at once, and `drop` lets it wait.
fn write_block(out: &mut String, how: &str, proto: &str, to: &str, ports: &str) {
    let _ = writeln!(
        out,
        "block {how} out quick on ! lo0 proto {proto} from any to {to} port {{ {ports} }}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::FirewallWatchdog;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use vigil_core::{StarterProfileKind, TamperEventKind, build_starter_policy};

    /// What `/etc/pf.conf` of macOS loads.
    const APPLE_MAIN: &str =
        "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";

    /// A stand-in for `pfctl` and `id`.
    struct FakePf {
        group: &'static str,
        anchors: BTreeMap<String, String>,
        main: String,
        is_on: bool,
        tokens: Vec<u64>,
        next_token: u64,
    }

    #[derive(Clone)]
    struct Fake(Arc<Mutex<FakePf>>);

    impl Fake {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(FakePf {
                group: "_vigil",
                anchors: BTreeMap::new(),
                main: APPLE_MAIN.to_owned(),
                is_on: false,
                tokens: Vec::new(),
                next_token: 71,
            })))
        }

        fn change<T>(&self, change: impl FnOnce(&mut FakePf) -> T) -> T {
            change(&mut self.0.lock().expect("lock"))
        }
    }

    impl Commands for Fake {
        fn run(&self, program: &str, args: &[&str], input: &str) -> io::Result<Said> {
            let mut pf = self.0.lock().expect("lock");
            if program == "/usr/bin/id" {
                return Ok(Said {
                    success: true,
                    stdout: format!("{}\n", pf.group),
                    ..Said::default()
                });
            }
            assert_eq!(program, PFCTL);
            let mut stdout = String::new();
            match args {
                ["-a", anchor, "-f", "-"] => {
                    pf.anchors.insert((*anchor).to_owned(), input.to_owned());
                }
                ["-a", anchor, "-F", "rules"] => {
                    pf.anchors.remove(*anchor);
                }
                ["-a", _, "-F", "Tables"] => {}
                ["-a", anchor, "-s", "rules"] => {
                    let rules = pf.anchors.get(*anchor).cloned().unwrap_or_default();
                    let rules = rules
                        .lines()
                        .filter(|line| line.starts_with("pass") || line.starts_with("block"));
                    stdout = rules.fold(String::new(), |out, line| out + line + "\n");
                }
                ["-a", anchor, "-t", DOH_TABLE, "-T", "show"] => {
                    let rules = pf.anchors.get(*anchor).cloned().unwrap_or_default();
                    let table = rules.lines().find(|line| line.starts_with("table"));
                    let table = table.and_then(|line| line.split_once("{ "));
                    let table = table.expect("a table").1.trim_end_matches(" }");
                    stdout = table.replace(", ", "\n   ");
                }
                ["-s", "rules"] => stdout.clone_from(&pf.main),
                ["-R", "-f", "-"] => input.clone_into(&mut pf.main),
                ["-s", "info"] => {
                    let state = if pf.is_on { "Enabled" } else { "Disabled" };
                    stdout =
                        format!("Status: {state} for 0 days 00:00:01           Debug: Urgent\n");
                }
                ["-s", "References"] => {
                    stdout = "TOKENS:\nPID      Process Name                 TOKEN\n".to_owned();
                    for token in &pf.tokens {
                        let _ = writeln!(stdout, "123      pfctl                        {token}");
                    }
                }
                ["-E"] => {
                    let token = pf.next_token;
                    pf.next_token += 1;
                    pf.tokens.push(token);
                    pf.is_on = true;
                    return Ok(Said {
                        success: true,
                        stdout: String::new(),
                        stderr: format!("pf enabled\nToken : {token}\n"),
                    });
                }
                ["-X", token] => {
                    let token: u64 = token.parse().expect("a number");
                    pf.tokens.retain(|held| *held != token);
                    pf.is_on = !pf.tokens.is_empty();
                }
                _ => panic!("unknown command"),
            }
            Ok(Said {
                success: true,
                stdout,
                ..Said::default()
            })
        }
    }

    fn policy() -> PolicyBundle {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol_1", "usr_1", None, 0, 30);
        policy.anti_bypass.block_third_party_dns = true;
        policy.anti_bypass.block_doh_endpoints = true;
        policy.anti_bypass.block_unauthorized_vpn = true;
        policy.enforcement.block_quic_for_monitored = true;
        policy.anti_bypass.allowed_vpn_endpoints = vec!["198.51.100.10:51820".to_owned()];
        policy
    }

    fn upstream() -> SocketAddr {
        SocketAddr::from(([9, 9, 9, 9], 53))
    }

    fn backend(fake: &Fake, dir: &std::path::Path) -> Arc<PfBackend> {
        let commands = Arc::new(fake.clone());
        Arc::new(PfBackend::new(commands, dir.to_owned(), upstream(), 8443))
    }

    fn enforcing(fake: &Fake, dir: &std::path::Path) -> FirewallWatchdog {
        let mut watchdog = FirewallWatchdog::new(backend(fake, dir));
        watchdog
            .apply_policy(&policy(), &NftablesConfig::default())
            .expect("apply");
        watchdog
    }

    #[test]
    fn the_exemption_names_the_group_and_the_destination() {
        let rules = render_pf_rules(&policy(), upstream(), 8443);
        let passes: Vec<&str> = rules.lines().filter(|l| l.starts_with("pass")).collect();
        assert_eq!(
            passes,
            [
                "pass out quick proto udp from any to 9.9.9.9 port 53 user root group _vigil no state",
                "pass in quick proto udp from 9.9.9.9 port 53 to any user root group _vigil no state",
                "pass out quick proto tcp from any to any port 8443 user root group _vigil flags any no state",
                "pass out quick proto udp from any to 198.51.100.10 port 51820 no state",
                "pass out quick proto tcp from any to 198.51.100.10 port 51820 flags any no state",
            ]
        );
    }

    #[test]
    fn blocks_what_nftables_blocks_but_nothing_on_loopback() {
        let rules = render_pf_rules(&policy(), upstream(), 8443);
        let blocks: Vec<&str> = rules.lines().filter(|l| l.starts_with("block")).collect();
        let vpn = "500, 1194, 1701, 1723, 4500, 51820, 9001, 9030, 9050, 9150";
        assert_eq!(
            blocks,
            [
                "block return out quick on ! lo0 proto udp from any to any port { 53, 853 }".to_owned(),
                "block return out quick on ! lo0 proto tcp from any to any port { 53, 853 }".to_owned(),
                "block return out quick on ! lo0 proto tcp from any to <vigil_doh> port { 80, 443, 8443 }".to_owned(),
                "block drop out quick on ! lo0 proto udp from any to <vigil_doh> port { 80, 443, 8443 }".to_owned(),
                "block drop out quick on ! lo0 proto udp from any to any port { 443 }".to_owned(),
                format!("block drop out quick on ! lo0 proto udp from any to any port {{ {vpn} }}"),
                format!("block return out quick on ! lo0 proto tcp from any to any port {{ {vpn} }}"),
            ]
        );
        for address in known_doh_ipv4() {
            assert!(rules.contains(&address.to_string()));
        }
    }

    #[test]
    fn a_policy_that_blocks_none_of_it_has_no_block_rule() {
        let mut open = policy();
        open.anti_bypass.block_third_party_dns = false;
        open.anti_bypass.block_doh_endpoints = false;
        open.anti_bypass.block_unauthorized_vpn = false;
        open.enforcement.block_quic_for_monitored = false;
        let rules = render_pf_rules(&open, upstream(), 443);
        assert!(!rules.contains("block") && !rules.contains("table"));
    }

    #[test]
    fn switches_pf_on_once_and_gives_the_token_back() {
        let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
        assert!(enforcing(&fake, dir.path()).is_enforced());
        // A daemon that starts again goes on with the token.
        let mut watchdog = enforcing(&fake, dir.path());
        assert!(watchdog.is_enforced());
        assert_eq!(fake.change(|pf| pf.tokens.clone()), [71]);
        assert_eq!(fake.change(|pf| pf.main.clone()), APPLE_MAIN);

        watchdog.clean_teardown().expect("teardown");
        assert!(fake.change(|pf| pf.anchors.is_empty() && !pf.is_on));
        assert!(!dir.path().join(TOKEN_FILE).exists());
    }

    #[test]
    fn a_release_leaves_pf_on_for_others() {
        let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
        fake.change(|pf| (pf.is_on, pf.tokens) = (true, vec![5]));
        let mut watchdog = enforcing(&fake, dir.path());
        watchdog.clean_teardown().expect("teardown");
        assert_eq!(
            fake.change(|pf| (pf.is_on, pf.tokens.clone())),
            (true, vec![5])
        );
    }

    #[test]
    fn every_change_is_found_and_put_right() {
        type Change = fn(&mut FakePf);
        let changes: [(&str, Change); 6] = [
            ("rules flushed", |pf| pf.anchors.clear()),
            ("rule removed", |pf| {
                let rules = pf.anchors.get_mut(ANCHOR).expect("rules");
                *rules = rules.replacen("block return", "pass", 1);
            }),
            ("address removed", |pf| {
                let rules = pf.anchors.get_mut(ANCHOR).expect("rules");
                *rules = rules.replacen("1.1.1.1, ", "", 1);
            }),
            ("switched off", |pf| {
                pf.is_on = false;
                pf.tokens.clear();
            }),
            ("only others hold it", |pf| pf.tokens = vec![5]),
            ("main ruleset flushed", |pf| pf.main.clear()),
        ];
        for (name, change) in changes {
            let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
            let mut watchdog = enforcing(&fake, dir.path());
            assert!(watchdog.verify_and_reconcile(1).expect("check").is_none());
            fake.change(change);
            assert!(!watchdog.is_enforced(), "{name}");
            let event = watchdog.verify_and_reconcile(2).expect("check");
            let event = event.expect(name);
            assert_eq!(event.kind, TamperEventKind::FirewallRuleTamper);
            assert_eq!(event.metadata["target"], "pf anchor of Vigil");
            assert_eq!(event.metadata["reapplied"], true, "{name}");
            assert!(watchdog.is_enforced(), "{name}");
        }
    }

    #[test]
    fn other_rules_stay_when_the_main_ruleset_is_extended() {
        let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
        let theirs = "scrub in all fragment reassemble\npass quick on en0 all no state\nanchor \"com.apple/*\" all\n";
        fake.change(|pf| theirs.clone_into(&mut pf.main));
        assert!(enforcing(&fake, dir.path()).is_enforced());
        let main = fake.change(|pf| pf.main.clone());
        let (own, others): (Vec<&str>, Vec<&str>) =
            main.lines().partition(|line| *line == own_anchor_line());
        assert_eq!(own.len(), 1);
        assert_eq!(others, theirs.lines().collect::<Vec<_>>());
        assert_eq!(main.lines().nth(1), Some(own[0]));
    }

    #[test]
    fn a_main_ruleset_that_its_listing_does_not_show_in_full_is_left_alone() {
        let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
        let theirs = "anchor \"other\" all {\n  pass all\n}\n";
        fake.change(|pf| theirs.clone_into(&mut pf.main));
        let mut watchdog = FirewallWatchdog::new(backend(&fake, dir.path()));
        watchdog
            .apply_policy(&policy(), &NftablesConfig::default())
            .expect_err("nothing evaluates the rules");
        assert!(!watchdog.is_enforced());
        assert_eq!(fake.change(|pf| pf.main.clone()), theirs);
    }

    #[test]
    fn a_daemon_with_another_group_does_not_cut_the_mac_off() {
        let (fake, dir) = (Fake::new(), tempfile::tempdir().expect("dir"));
        fake.change(|pf| pf.group = "wheel");
        let mut watchdog = FirewallWatchdog::new(backend(&fake, dir.path()));
        watchdog
            .apply_policy(&policy(), &NftablesConfig::default())
            .expect_err("its own lookups would be blocked");
        assert!(!watchdog.is_enforced());
        assert!(fake.change(|pf| pf.anchors.is_empty() && !pf.is_on));
    }
}
