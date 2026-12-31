//! Linux `nftables` (`inet vigil`) declarative ruleset generator, applier, and drift watchdog.
//!
//! Abstracted behind [`FirewallBackend`] so flush/drift tamper detection and atomic
//! re-application are tested deterministically on both macOS and Linux without root.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use vigil_core::{
    AntiBypassDetector, BypassFinding, DIRECT_DNS_PORTS, DOH_PORTS, KNOWN_TOR_PORTS,
    KNOWN_VPN_PORTS, PolicyBundle, TamperEventKind, TelemetryEvent, TelemetrySeverity,
    known_doh_ipv4, known_doh_ipv6,
};

use crate::connection_watch::InMemoryConnections;

/// Errors produced when applying, inspecting, or flushing firewall rules.
#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    /// Failed to execute `nft` subprocess or I/O error.
    #[error("firewall command execution failed: {0}")]
    CommandFailed(String),

    /// `nft` returned a non-zero exit status.
    #[error("nftables returned non-zero status: {0}")]
    NftError(String),

    /// `pfctl` refused a command, or `pf` is not as it has to be.
    #[error("pf: {0}")]
    PfError(String),

    /// Configuration values for ruleset rendering failed validation.
    #[error("invalid firewall configuration: {0}")]
    InvalidConfig(String),
}

/// Configuration inputs for rendering the declarative `inet vigil` `nftables` ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftablesConfig {
    /// System username (or UID) running `vigil-daemon` exempted from outbound DNS blocks.
    pub daemon_user: String,
    /// Local loopback port where `vigil-daemon`'s DNS proxy listens.
    pub local_dns_port: u16,
    /// Optional control-plane server IP allowed outbound so heartbeats never break.
    pub control_plane_ip: Option<IpAddr>,
    /// Control-plane HTTP/HTTPS port.
    pub control_plane_port: u16,
}

impl Default for NftablesConfig {
    fn default() -> Self {
        Self {
            daemon_user: "_vigil".to_owned(),
            local_dns_port: 53,
            control_plane_ip: None,
            control_plane_port: 443,
        }
    }
}

/// Marks a table whose chains see no packets. `nft` prints it on a line of its own.
const DORMANT_FLAG: &str = "flags dormant";

/// Validate a POSIX daemon account name or numeric UID interpolated into `meta skuid`.
///
/// # Errors
///
/// Returns [`FirewallError::InvalidConfig`] if `user` is empty, exceeds length bounds, or contains
/// characters outside standard POSIX account names (`[a-zA-Z_][a-zA-Z0-9_-]{0,31}`) and numeric UIDs.
pub fn validate_daemon_user(user: &str) -> Result<(), FirewallError> {
    if user.is_empty() {
        return Err(FirewallError::InvalidConfig(
            "daemon_user must not be empty".to_owned(),
        ));
    }
    let is_uid = user.len() <= 10 && user.bytes().all(|b| b.is_ascii_digit());
    let mut chars = user.chars();
    let is_name = user.len() <= 32
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !is_uid && !is_name {
        return Err(FirewallError::InvalidConfig(
            "daemon_user must be a POSIX account name or numeric UID".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn is_valid_endpoint_for_firewall(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed != spec || trimmed.is_empty() {
        return false;
    }
    if let Some((_, port)) = parse_ip_port(trimmed) {
        return port > 0;
    }
    let Some((host, port_str)) = trimmed.split_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    port > 0
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Log each allowed VPN endpoint that the firewall rules leave out because it is malformed.
pub(crate) fn warn_about_unusable_endpoints(policy: &PolicyBundle) {
    for endpoint in &policy.anti_bypass.allowed_vpn_endpoints {
        if !is_valid_endpoint_for_firewall(endpoint) {
            tracing::warn!(%endpoint, "the firewall does not allow this malformed VPN endpoint");
        }
    }
}

/// Validate [`NftablesConfig`] and policy endpoint values before rendering an `nftables` ruleset.
///
/// # Errors
///
/// Returns [`FirewallError::InvalidConfig`] if `cfg.daemon_user` or any entry in
/// `policy.anti_bypass.allowed_vpn_endpoints` is malformed.
pub fn validate_nftables_config(
    policy: &PolicyBundle,
    cfg: &NftablesConfig,
) -> Result<(), FirewallError> {
    validate_daemon_user(&cfg.daemon_user)?;
    for endpoint in &policy.anti_bypass.allowed_vpn_endpoints {
        if !is_valid_endpoint_for_firewall(endpoint) {
            return Err(FirewallError::InvalidConfig(format!(
                "allowed VPN endpoint '{endpoint}' must be <host-or-ip>:<port> or [<ipv6>]:<port> with non-zero port"
            )));
        }
    }
    Ok(())
}

/// Validate inputs and render a deterministic, atomic `nftables` (`table inet vigil`) ruleset.
///
/// # Errors
///
/// Returns [`FirewallError::InvalidConfig`] if configuration values fail validation.
pub fn try_render_nftables_ruleset(
    policy: &PolicyBundle,
    cfg: &NftablesConfig,
) -> Result<String, FirewallError> {
    validate_nftables_config(policy, cfg)?;
    Ok(render_nftables_ruleset(policy, cfg))
}

/// Render a deterministic, atomic `nftables` (`table inet vigil`) ruleset from a verified [`PolicyBundle`].
#[must_use]
pub fn render_nftables_ruleset(policy: &PolicyBundle, cfg: &NftablesConfig) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# Vigil declarative nftables ruleset (policy_version={})",
        policy.policy_version
    );
    let _ = writeln!(out, "table inet vigil");
    let _ = writeln!(out, "delete table inet vigil");
    let _ = writeln!(out, "table inet vigil {{");

    // Known public DoH resolver IP sets
    if policy.anti_bypass.block_doh_endpoints {
        let v4_list: Vec<String> = known_doh_ipv4().map(|ip| ip.to_string()).collect();
        let v6_list: Vec<String> = known_doh_ipv6().map(|ip| ip.to_string()).collect();
        let _ = writeln!(out, "    set doh_v4 {{");
        let _ = writeln!(out, "        type ipv4_addr;");
        let _ = writeln!(out, "        elements = {{ {} }}", v4_list.join(", "));
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    set doh_v6 {{");
        let _ = writeln!(out, "        type ipv6_addr;");
        let _ = writeln!(out, "        elements = {{ {} }}", v6_list.join(", "));
        let _ = writeln!(out, "    }}");
    }

    let _ = writeln!(out, "    chain output {{");
    let _ = writeln!(
        out,
        "        type filter hook output priority 0; policy accept;"
    );
    // Always allow loopback (local DNS proxy, IPC)
    let _ = writeln!(out, "        oifname \"lo\" accept");
    // Always exempt the dedicated daemon user so upstream DNS & heartbeats succeed
    let _ = writeln!(out, "        meta skuid \"{}\" accept", cfg.daemon_user);

    // Always allow control-plane endpoint
    if let Some(cp_ip) = cfg.control_plane_ip {
        match cp_ip {
            IpAddr::V4(v4) => {
                let _ = writeln!(
                    out,
                    "        ip daddr {v4} tcp dport {} accept",
                    cfg.control_plane_port
                );
            }
            IpAddr::V6(v6) => {
                let _ = writeln!(
                    out,
                    "        ip6 daddr {v6} tcp dport {} accept",
                    cfg.control_plane_port
                );
            }
        }
    }

    write_dns_and_quic_rules(&mut out, policy);
    // Allow Moderator-approved work VPN IP endpoints before blocking unauthorized VPN/Tor ports
    if policy.anti_bypass.block_unauthorized_vpn {
        write_vpn_rules(&mut out, &policy.anti_bypass.allowed_vpn_endpoints);
    }
    let _ = writeln!(out, "    }}");

    // Traffic routed through this host for containers, virtual machines or a shared connection. The
    // loopback, daemon user and control-plane exemptions exist for the daemon's own traffic, which
    // is never forwarded, so none of them belongs here.
    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority 0; policy accept;"
    );
    write_dns_and_quic_rules(&mut out, policy);
    if policy.anti_bypass.block_unauthorized_vpn {
        write_forwarded_vpn_reply_rules(&mut out, &policy.anti_bypass.allowed_vpn_endpoints);
        write_vpn_rules(&mut out, &policy.anti_bypass.allowed_vpn_endpoints);
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

/// Blocking rules for direct DNS, `DoH` resolvers and QUIC, shared by every chain.
fn write_dns_and_quic_rules(out: &mut String, policy: &PolicyBundle) {
    // Block direct third-party DNS, DoT and DNS over QUIC
    if policy.anti_bypass.block_third_party_dns {
        let dns_ports = join_ports(DIRECT_DNS_PORTS);
        // `icmpx` answers in the packet's own family. `icmp` or `icmpv6` would make `nft` limit the
        // whole rule to that one family.
        let _ = writeln!(
            out,
            "        udp dport {{ {dns_ports} }} counter reject with icmpx type admin-prohibited comment \"vigil-block-direct-dns-doq\""
        );
        let _ = writeln!(
            out,
            "        tcp dport {{ {dns_ports} }} counter reject with tcp reset comment \"vigil-block-direct-dns-dot\""
        );
    }

    // Block known public DoH endpoints
    if policy.anti_bypass.block_doh_endpoints {
        let doh_ports = join_ports(DOH_PORTS);
        for (family, version) in [("ip", "v4"), ("ip6", "v6")] {
            let _ = writeln!(
                out,
                "        {family} daddr @doh_{version} tcp dport {{ {doh_ports} }} counter reject with tcp reset comment \"vigil-block-doh-{version}\""
            );
            let _ = writeln!(
                out,
                "        {family} daddr @doh_{version} udp dport {{ {doh_ports} }} counter drop comment \"vigil-block-doh-quic-{version}\""
            );
        }
    }

    // Downgrade QUIC (UDP/443) to inspectable TCP TLS SNI when enabled
    if policy.enforcement.block_quic_for_monitored {
        let _ = writeln!(
            out,
            "        udp dport 443 counter drop comment \"vigil-block-quic\""
        );
    }
}

/// Accept what a Moderator-approved VPN endpoint sends back to a forwarded client.
///
/// Both directions pass the `forward` hook, and VPN clients often use the VPN port as their source
/// port, so the port blocks would otherwise match the replies.
fn write_forwarded_vpn_reply_rules(out: &mut String, allowed_vpn_endpoints: &[String]) {
    for (ip, port) in allowed_vpn_endpoints
        .iter()
        .filter_map(|spec| parse_ip_port(spec))
    {
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        for proto in ["udp", "tcp"] {
            let _ = writeln!(
                out,
                "        {family} saddr {ip} {proto} sport {port} accept comment \"vigil-allow-vpn-reply\""
            );
        }
    }
}

pub(crate) fn join_ports(ports: &[u16]) -> String {
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    ports.join(", ")
}

fn write_vpn_rules(out: &mut String, allowed_vpn_endpoints: &[String]) {
    for allowed in allowed_vpn_endpoints {
        if let Some((ip, port)) = parse_ip_port(allowed) {
            match ip {
                IpAddr::V4(v4) => {
                    let _ = writeln!(
                        out,
                        "        ip daddr {v4} udp dport {port} accept comment \"vigil-allow-vpn\""
                    );
                    let _ = writeln!(
                        out,
                        "        ip daddr {v4} tcp dport {port} accept comment \"vigil-allow-vpn\""
                    );
                }
                IpAddr::V6(v6) => {
                    let _ = writeln!(
                        out,
                        "        ip6 daddr {v6} udp dport {port} accept comment \"vigil-allow-vpn\""
                    );
                    let _ = writeln!(
                        out,
                        "        ip6 daddr {v6} tcp dport {port} accept comment \"vigil-allow-vpn\""
                    );
                }
            }
        }
    }

    let vpn_ports = join_ports(&[KNOWN_VPN_PORTS, KNOWN_TOR_PORTS].concat());
    let _ = writeln!(
        out,
        "        udp dport {{ {vpn_ports} }} counter drop comment \"vigil-block-unauth-vpn-udp\""
    );
    let _ = writeln!(
        out,
        "        tcp dport {{ {vpn_ports} }} counter reject with tcp reset comment \"vigil-block-unauth-vpn-tcp\""
    );
}

/// Reduce a ruleset listing to what it means: indentation, blank lines, line breaks inside a set and
/// the order of a set's elements are dropped. Everything else is kept, in order.
fn canonical_listing(listing: &str) -> String {
    let mut out = String::with_capacity(listing.len());
    let mut lines = listing.lines().map(str::trim).filter(|l| !l.is_empty());
    while let Some(line) = lines.next() {
        let Some(first) = line.strip_prefix("elements = {") else {
            let _ = writeln!(out, "{line}");
            continue;
        };
        let mut body = first.to_owned();
        while !body.contains('}') {
            let Some(next) = lines.next() else { break };
            body.push_str(next);
        }
        let (elements, rest) = body.split_once('}').unwrap_or((&body, ""));
        let mut elements: Vec<&str> = elements.split(',').map(str::trim).collect();
        elements.sort_unstable();
        let _ = writeln!(out, "elements = {{ {} }}{rest}", elements.join(", "));
    }
    out
}

fn listing_fingerprint(listing: &str) -> String {
    ruleset_fingerprint(&canonical_listing(listing))
}

/// Deterministic SHA-256 fingerprint of a normalized ruleset string.
#[must_use]
pub fn ruleset_fingerprint(ruleset: &str) -> String {
    let digest = Sha256::digest(ruleset.trim().as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// OS firewall backend abstraction (`nftables` on Linux, `pf` on macOS, in-memory backend in tests).
pub trait FirewallBackend: Send + Sync {
    /// The rules for `policy`, as this backend reads them.
    fn render(&self, policy: &PolicyBundle, cfg: &NftablesConfig) -> String {
        render_nftables_ruleset(policy, cfg)
    }

    /// What a report calls the rules.
    fn name(&self) -> &'static str {
        "inet vigil"
    }

    /// Atomically apply the full declarative `inet vigil` ruleset.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if applying rules fails.
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError>;

    /// Inspect the currently active `inet vigil` ruleset (`None` if the table is missing/flushed).
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] on inspection failure.
    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError>;

    /// What [`Self::read_active_ruleset`] returns after `ruleset` was applied and nobody changed it,
    /// apart from formatting that [`FirewallWatchdog`] ignores. Must not read the live table, or a
    /// changed table would be taken for the expected one.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if the backend cannot tell.
    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError>;

    /// Cleanly delete the `inet vigil` table (used strictly during verified clean unenrollment).
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if deletion fails.
    fn flush_vigil_table(&self) -> Result<(), FirewallError>;

    /// The table that [`ConnectionWatch`](crate::connection_watch::ConnectionWatch) keeps, or `None` if this system
    /// cannot record connections.
    fn connection_table(&self) -> Option<Arc<dyn FirewallBackend>> {
        None
    }
}

/// Production Linux `nftables` backend invoking the `nft` binary atomically via stdin.
#[derive(Debug, Default, Clone, Copy)]
pub struct NftablesBackend;

/// Run `nft` with `args`, feeding it `input`.
fn run_nft(args: &[&str], input: &str) -> Result<Output, FirewallError> {
    let failed = |e: std::io::Error| FirewallError::CommandFailed(e.to_string());
    let mut child = Command::new("nft")
        .args(args)
        // `is_missing_table` reads the error text.
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(failed)?;
    }
    child.wait_with_output().map_err(failed)
}

fn nft_stdout(output: &Output) -> Result<String, FirewallError> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(FirewallError::NftError(stderr.trim().to_owned()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_missing_table(output: &Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("No such file or directory")
}

/// A table of the family `inet`, by its name.
pub(crate) struct NftTable(&'static str);

/// The rules that decide.
const RULES: NftTable = NftTable("vigil");

/// The rules that only record connections. A table of its own, because its contents change all the time and a
/// problem with it must not keep [`RULES`] from being loaded.
pub(crate) const CONNECTIONS: NftTable = NftTable("vigil_connections");

impl NftTable {
    fn load(ruleset: &str) -> Result<(), FirewallError> {
        nft_stdout(&run_nft(&["-f", "-"], ruleset)?).map(drop)
    }

    /// What `nft` prints about the table with `options`. `None` if there is no such table.
    fn list(&self, options: &[&str]) -> Result<Option<String>, FirewallError> {
        let output = run_nft(&[options, &["list", "table", "inet", self.0]].concat(), "")?;
        if is_missing_table(&output) {
            return Ok(None);
        }
        nft_stdout(&output).map(Some)
    }

    fn delete(&self) -> Result<(), FirewallError> {
        let output = run_nft(&["delete", "table", "inet", self.0], "")?;
        if is_missing_table(&output) {
            return Ok(());
        }
        nft_stdout(&output).map(drop)
    }

    /// `nft` rewrites rules when it lists them, so the generated text never equals a listing. The
    /// kernel and `nft` therefore produce the expected listing as well, from a second table that is
    /// dormant, so it filters nothing.
    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        Self::load(&self.reference_ruleset(ruleset))?;
        let name = format!("{}_expected", self.0);
        let reference = ["table", "inet", &name];
        let listing = run_nft(&[&["-s", "list"], &reference[..]].concat(), "");
        // Listed or not, the reference has served its purpose. The next load replaces a leftover.
        if let Err(err) = run_nft(&[&["delete"], &reference[..]].concat(), "")
            .and_then(|output| nft_stdout(&output))
        {
            tracing::warn!(error = %err, "could not remove the nftables reference table");
        }
        nft_stdout(&listing?).map(|listing| self.listing_as_live(&listing))
    }

    /// First line of the table as `nft` lists it, and as its ruleset opens it.
    fn header(&self) -> String {
        format!("table inet {} {{", self.0)
    }

    /// The same for the reference table that [`Self::expected_listing`] loads for a moment.
    fn reference_header(&self) -> String {
        format!("table inet {}_expected {{", self.0)
    }

    /// `ruleset` as the reference table: the same sets, chains and rules in a table that filters nothing.
    fn reference_ruleset(&self, ruleset: &str) -> String {
        let reference = self.reference_header();
        ruleset
            .replace(&self.header(), &format!("{reference}\n    {DORMANT_FLAG};"))
            .replace(
                &format!("table inet {}\n", self.0),
                &format!("{}\n", reference.trim_end_matches(" {")),
            )
    }

    /// The listing of a reference table as if it had been loaded as the live one.
    pub(crate) fn listing_as_live(&self, reference_listing: &str) -> String {
        reference_listing
            .replacen(&self.reference_header(), &self.header(), 1)
            .lines()
            .filter(|line| line.trim() != DORMANT_FLAG)
            .fold(String::new(), |out, line| out + line + "\n")
    }
}

impl FirewallBackend for NftablesBackend {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        NftTable::load(ruleset)
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        // `-s` leaves out packet counters. The text format is used because the JSON format of
        // nftables 1.0.9 does not show that a table is dormant.
        RULES.list(&["-s"])
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        RULES.expected_listing(ruleset)
    }

    /// The table that records connections goes too. Neither stays because the other could not be deleted.
    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        let connections = CONNECTIONS.delete();
        RULES.delete().and(connections)
    }

    fn connection_table(&self) -> Option<Arc<dyn FirewallBackend>> {
        cfg!(target_os = "linux").then(|| Arc::new(ConnectionTable) as Arc<dyn FirewallBackend>)
    }
}

/// The table `inet vigil_connections` of `nftables`.
#[derive(Debug, Clone, Copy)]
struct ConnectionTable;

impl FirewallBackend for ConnectionTable {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        NftTable::load(ruleset)
    }

    /// With its counter and what it recorded.
    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        CONNECTIONS.list(&[])
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        CONNECTIONS.expected_listing(ruleset)
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        CONNECTIONS.delete()
    }
}

/// Thread-safe in-memory [`FirewallBackend`] enabling deterministic `nft flush` & drift
/// tamper simulation on both macOS and Linux without root privileges.
#[derive(Debug, Default, Clone)]
pub struct InMemoryFirewallBackend {
    inner: Arc<Mutex<InMemoryFirewallState>>,
    connections: Option<Arc<InMemoryConnections>>,
}

#[derive(Debug, Default)]
struct InMemoryFirewallState {
    active_ruleset: Option<String>,
    apply_count: usize,
    flush_count: usize,
}

impl InMemoryFirewallBackend {
    /// Create an empty mock firewall backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One that also records the connections that a test makes in `connections`.
    #[must_use]
    pub fn recording(connections: Arc<InMemoryConnections>) -> Self {
        Self {
            connections: Some(connections),
            ..Self::default()
        }
    }

    /// Simulate an adversarial `nft flush ruleset` / `nft delete table inet vigil`.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_tamper_flush(&self) {
        self.inner.lock().expect("fw lock").active_ruleset = None;
    }

    /// Simulate an adversarial out-of-band rule modification.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_tamper_modify(&self, modified_ruleset: &str) {
        self.inner.lock().expect("fw lock").active_ruleset = Some(modified_ruleset.to_owned());
    }

    /// Number of atomic ruleset applications performed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn apply_count(&self) -> usize {
        self.inner.lock().expect("fw lock").apply_count
    }

    /// Number of clean table flushes performed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn flush_count(&self) -> usize {
        self.inner.lock().expect("fw lock").flush_count
    }

    /// Snapshot the currently active ruleset.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn active_ruleset(&self) -> Option<String> {
        self.inner.lock().expect("fw lock").active_ruleset.clone()
    }
}

impl FirewallBackend for InMemoryFirewallBackend {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        let mut guard = self.inner.lock().expect("fw lock");
        guard.active_ruleset = Some(ruleset.to_owned());
        guard.apply_count += 1;
        Ok(())
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        Ok(self.inner.lock().expect("fw lock").active_ruleset.clone())
    }

    fn expected_listing(&self, ruleset: &str) -> Result<String, FirewallError> {
        Ok(ruleset.to_owned())
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        let mut guard = self.inner.lock().expect("fw lock");
        guard.active_ruleset = None;
        guard.flush_count += 1;
        self.connections
            .iter()
            .try_for_each(|table| table.flush_vigil_table())
    }

    fn connection_table(&self) -> Option<Arc<dyn FirewallBackend>> {
        let table = Arc::clone(self.connections.as_ref()?);
        Some(table)
    }
}

/// A difference between the live and the expected rules.
struct Drift {
    finding: BypassFinding,
    observed_fingerprint: Option<String>,
}

/// Stateful firewall enforcer & drift watchdog.
pub struct FirewallWatchdog {
    backend: Arc<dyn FirewallBackend>,
    expected_ruleset: Option<String>,
    expected_fingerprint: Option<String>,
}

impl FirewallWatchdog {
    /// Create a new [`FirewallWatchdog`] wrapping `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn FirewallBackend>) -> Self {
        Self {
            backend,
            expected_ruleset: None,
            expected_fingerprint: None,
        }
    }

    /// Render and atomically apply the `inet vigil` ruleset for `policy`.
    ///
    /// If the backend fails, the ruleset is still the expected one, and [`Self::verify_and_reconcile`]
    /// reports that it is not in force and tries again.
    ///
    /// A VPN endpoint that cannot be used opens nothing and is logged. It is no reason to refuse the
    /// policy, because the device would then run without any of its firewall rules.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if `cfg` is invalid or applying the ruleset fails.
    pub fn apply_policy(
        &mut self,
        policy: &PolicyBundle,
        cfg: &NftablesConfig,
    ) -> Result<(), FirewallError> {
        validate_daemon_user(&cfg.daemon_user)?;
        warn_about_unusable_endpoints(policy);
        let ruleset = self.backend.render(policy, cfg);
        self.expected_fingerprint = None;
        let ruleset = self.expected_ruleset.insert(ruleset);
        self.backend.apply_ruleset(ruleset)
    }

    /// Inspect active firewall state; if flushed or drifted, atomically re-apply the expected
    /// ruleset and return a `FIREWALL_RULE_TAMPER` [`TelemetryEvent`]. Its `reapplied` field says
    /// whether that worked.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if it cannot tell whether the expected rules are in force. It then
    /// loads them again, in case they are not.
    pub fn verify_and_reconcile(
        &mut self,
        now_ts: u64,
    ) -> Result<Option<TelemetryEvent>, FirewallError> {
        let Some(expected_rules) = self.expected_ruleset.clone() else {
            return Ok(None);
        };

        let finding = match self.find_drift(&expected_rules) {
            Ok(None) => return Ok(None),
            Ok(Some(finding)) => finding,
            Err(err) => {
                if let Err(err) = self.backend.apply_ruleset(&expected_rules) {
                    tracing::error!(error = %err, "could not load the firewall rules again");
                }
                return Err(err);
            }
        };
        // Atomically re-apply ruleset before emitting tamper telemetry.
        let reapplied = self.backend.apply_ruleset(&expected_rules);
        Ok(Some(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::FirewallRuleTamper,
            metadata: serde_json::json!({
                "target": self.backend.name(),
                "reason": finding.finding.reason,
                "expected_fingerprint": self.expected_fingerprint,
                "observed_fingerprint": finding.observed_fingerprint,
                "reapplied": reapplied.is_ok(),
                "reapply_error": reapplied.err().map(|err| err.to_string()),
            }),
        }))
    }

    /// What a report calls the rules.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.backend.name()
    }

    /// Whether the rules of a policy are in force right now. False if there is no policy yet, or if
    /// nobody can tell.
    #[must_use]
    pub fn is_enforced(&mut self) -> bool {
        self.enforcement() == Some(true)
    }

    /// Whether the rules of a policy are in force right now: `None` if there is no policy yet or the
    /// live rules cannot be read, `Some(false)` if they are missing or changed.
    #[must_use]
    pub fn enforcement(&mut self) -> Option<bool> {
        let expected_rules = self.expected_ruleset.clone()?;
        self.find_drift(&expected_rules)
            .ok()
            .map(|drift| drift.is_none())
    }

    /// Compare the live rules with `expected_rules`.
    fn find_drift(&mut self, expected_rules: &str) -> Result<Option<Drift>, FirewallError> {
        let observed = self.backend.read_active_ruleset()?;
        let observed_fingerprint = observed.as_deref().map(listing_fingerprint);
        if let Some(observed) = &observed_fingerprint
            && self.expected_fingerprint.as_ref() != Some(observed)
        {
            // The expected listing is not known yet, or an upgraded `nft` prints rules differently.
            let expected = self.backend.expected_listing(expected_rules)?;
            self.expected_fingerprint = Some(listing_fingerprint(&expected));
        }
        let expected = self.expected_fingerprint.as_deref().unwrap_or_default();
        let finding =
            AntiBypassDetector::check_firewall_tamper(expected, observed_fingerprint.as_deref());
        Ok(finding.map(|finding| Drift {
            finding,
            observed_fingerprint,
        }))
    }

    /// Cleanly flush the `inet vigil` table during Moderator-authorized unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if flushing fails.
    pub fn clean_teardown(&mut self) -> Result<(), FirewallError> {
        self.backend.flush_vigil_table()?;
        self.expected_ruleset = None;
        self.expected_fingerprint = None;
        Ok(())
    }
}

pub(crate) fn parse_ip_port(spec: &str) -> Option<(IpAddr, u16)> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip_part, port_part)) = rest.split_once("]:")
    {
        let ip: IpAddr = ip_part.parse().ok()?;
        let port: u16 = port_part.parse().ok()?;
        return Some((ip, port));
    }
    let (ip_part, port_part) = trimmed.rsplit_once(':')?;
    let ip: IpAddr = ip_part.parse().ok()?;
    let port: u16 = port_part.parse().ok()?;
    Some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use vigil_core::{
        AntiBypassConfig, AppsConfig, CategoriesConfig, DomainsConfig, EnforcementConfig,
        KeywordsConfig, LocalAiConfig, SafeSearchConfig,
    };

    fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_fw_test".to_owned(),
            policy_version: 1,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_1".to_owned()),
            issued_at: 100,
            not_before: 100,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig {
                allowed_vpn_endpoints: vec!["198.51.100.10:51820".to_owned()],
                ..AntiBypassConfig::default()
            },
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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Family {
        V4,
        V6,
    }

    /// Whether `nft` applies `rule` to `family`. A match on an address, or a reject type that exists
    /// in one family only, limits the whole rule to that family.
    fn covers_family(rule: &str, family: Family) -> bool {
        let other_family_only = match family {
            Family::V4 => ["ip6 ", "nfproto ipv6", "with icmpv6 "],
            Family::V6 => ["ip ", "nfproto ipv4", "with icmp "],
        };
        !other_family_only.iter().any(|token| rule.contains(token))
    }

    /// Protocol and destination ports that `rule` matches.
    fn matched_ports(rule: &str) -> Option<(&'static str, Vec<u16>)> {
        let (proto, rest) = ["udp", "tcp"].into_iter().find_map(|proto| {
            let (_, rest) = rule.split_once(&format!("{proto} dport "))?;
            Some((proto, rest))
        })?;
        let ports = match rest.strip_prefix('{') {
            Some(set) => set.split_once('}')?.0,
            None => rest.split_once(' ')?.0,
        };
        let ports = ports
            .split(',')
            .map(|port| port.trim().parse().expect("numeric port"))
            .collect();
        Some((proto, ports))
    }

    const CHAINS: [&str; 2] = ["output", "forward"];

    /// Rules of `chain`, in order.
    fn chain_rules<'a>(ruleset: &'a str, chain: &str) -> Vec<&'a str> {
        let header = format!("chain {chain} {{");
        let mut lines = ruleset
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != header)
            .skip(1);
        assert_eq!(
            lines.next(),
            Some(format!("type filter hook {chain} priority 0; policy accept;").as_str())
        );
        lines.take_while(|line| *line != "}").collect()
    }

    fn is_blocking(rule: &str) -> bool {
        rule.contains(" reject ") || rule.contains(" drop ")
    }

    /// Every blocked (protocol, port, limited to known resolver addresses) for `family` in `chain`.
    fn blocked(ruleset: &str, chain: &str, family: Family) -> BTreeSet<(&'static str, u16, bool)> {
        chain_rules(ruleset, chain)
            .into_iter()
            .filter(|rule| is_blocking(rule))
            .filter(|rule| covers_family(rule, family))
            .flat_map(|rule| {
                let (proto, ports) = matched_ports(rule).expect("blocking rule names its ports");
                let known_resolvers_only = rule.contains("@doh_");
                ports
                    .into_iter()
                    .map(move |port| (proto, port, known_resolvers_only))
            })
            .collect()
    }

    #[test]
    fn direct_dns_dot_and_doq_are_blocked_in_every_chain_and_family() {
        let rendered = render_nftables_ruleset(&sample_policy(), &NftablesConfig::default());
        for chain in CHAINS {
            for family in [Family::V4, Family::V6] {
                let blocked = blocked(&rendered, chain, family);
                for (proto, port) in [("udp", 53), ("tcp", 53), ("udp", 853), ("tcp", 853)] {
                    assert!(
                        blocked.contains(&(proto, port, false)),
                        "{proto}/{port} must be blocked in {chain} over {family:?}:\n{rendered}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_blocked_port_is_blocked_in_every_chain_and_family() {
        let rendered = render_nftables_ruleset(&sample_policy(), &NftablesConfig::default());
        let expected = blocked(&rendered, "output", Family::V4);
        assert!(expected.contains(&("tcp", 443, true)));
        assert!(expected.contains(&("udp", 443, false)));
        assert!(expected.contains(&("udp", 51820, false)));
        for chain in CHAINS {
            for family in [Family::V4, Family::V6] {
                assert_eq!(expected, blocked(&rendered, chain, family));
            }
        }
    }

    #[test]
    fn known_doh_addresses_are_blocked_on_every_shared_port_in_every_chain_and_family() {
        let rendered = render_nftables_ruleset(&sample_policy(), &NftablesConfig::default());
        let expected: BTreeSet<_> = DOH_PORTS
            .iter()
            .flat_map(|&port| [("tcp", port, true), ("udp", port, true)])
            .collect();
        for chain in CHAINS {
            for family in [Family::V4, Family::V6] {
                let on_known_resolvers: BTreeSet<_> = blocked(&rendered, chain, family)
                    .into_iter()
                    .filter(|(_, _, known_resolvers_only)| *known_resolvers_only)
                    .collect();
                assert_eq!(expected, on_known_resolvers, "{chain} over {family:?}");
            }
        }

        let set_elements = |set: &str| -> BTreeSet<IpAddr> {
            let (_, body) = rendered
                .split_once(&format!("set {set} {{"))
                .expect("set present");
            let (_, elements) = body.split_once("elements = {").expect("set elements");
            let (elements, _) = elements.split_once('}').expect("closed set");
            elements
                .split(',')
                .map(|ip| ip.trim().parse().expect("address"))
                .collect()
        };
        assert_eq!(
            set_elements("doh_v4"),
            known_doh_ipv4().map(IpAddr::V4).collect()
        );
        assert_eq!(
            set_elements("doh_v6"),
            known_doh_ipv6().map(IpAddr::V6).collect()
        );
    }

    #[test]
    fn local_proxy_and_daemon_user_are_exempt_before_any_blocking_rule() {
        let rendered = render_nftables_ruleset(&sample_policy(), &NftablesConfig::default());
        let rules = chain_rules(&rendered, "output");
        let first_block = rules
            .iter()
            .position(|rule| is_blocking(rule))
            .expect("a blocking rule");
        for exemption in ["oifname \"lo\" accept", "meta skuid \"_vigil\" accept"] {
            let position = rules
                .iter()
                .position(|rule| *rule == exemption)
                .expect("exemption present");
            assert!(position < first_block);
        }
    }

    #[test]
    fn forwarded_traffic_is_exempt_only_for_approved_vpn_endpoints() {
        let mut policy = sample_policy();
        policy
            .anti_bypass
            .allowed_vpn_endpoints
            .push("[2001:db8::10]:1194".to_owned());
        let cfg = NftablesConfig {
            control_plane_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            ..NftablesConfig::default()
        };
        let rendered = render_nftables_ruleset(&policy, &cfg);
        let rules = chain_rules(&rendered, "forward");
        let accepted: Vec<&str> = rules
            .iter()
            .filter_map(|rule| rule.split_once(" accept").map(|(matched, _)| matched))
            .collect();
        assert_eq!(
            accepted,
            [
                "ip saddr 198.51.100.10 udp sport 51820",
                "ip saddr 198.51.100.10 tcp sport 51820",
                "ip6 saddr 2001:db8::10 udp sport 1194",
                "ip6 saddr 2001:db8::10 tcp sport 1194",
                "ip daddr 198.51.100.10 udp dport 51820",
                "ip daddr 198.51.100.10 tcp dport 51820",
                "ip6 daddr 2001:db8::10 udp dport 1194",
                "ip6 daddr 2001:db8::10 tcp dport 1194",
            ]
        );
        // The exemptions relax the VPN port blocks only, so every other block comes first.
        let first_accept = rules
            .iter()
            .position(|rule| rule.contains(" accept "))
            .expect("an approved endpoint");
        assert!(
            rules[first_accept..]
                .iter()
                .filter(|rule| is_blocking(rule))
                .all(|rule| rule.contains("vigil-block-unauth-vpn"))
        );
    }

    #[test]
    fn renders_nftables_rules_and_detects_flush_and_drift_tamper() {
        let backend = Arc::new(InMemoryFirewallBackend::new());
        let mut watchdog = FirewallWatchdog::new(backend.clone());
        let policy = sample_policy();
        let cfg = NftablesConfig {
            daemon_user: "_vigil".to_owned(),
            local_dns_port: 53,
            control_plane_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            control_plane_port: 8443,
        };

        watchdog.apply_policy(&policy, &cfg).expect("apply policy");
        assert_eq!(backend.apply_count(), 1);
        let rendered = backend.active_ruleset().expect("active ruleset");
        assert!(rendered.contains("table inet vigil"));
        assert!(rendered.contains("1.1.1.1"));
        assert!(rendered.contains("198.51.100.10 udp dport 51820 accept"));
        assert!(rendered.contains("udp dport 443 counter drop"));
        assert!(rendered.contains("10.0.0.5 tcp dport 8443 accept"));

        // Healthy state produces no tamper event.
        assert!(
            watchdog
                .verify_and_reconcile(1_000)
                .expect("healthy reconcile")
                .is_none()
        );

        // Simulate `nft flush ruleset` -> watchdog atomically re-applies and emits FIREWALL_RULE_TAMPER.
        backend.simulate_tamper_flush();
        let tamper_evt = watchdog
            .verify_and_reconcile(1_010)
            .expect("flush reconcile")
            .expect("tamper event emitted");
        assert_eq!(tamper_evt.kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(tamper_evt.severity, TelemetrySeverity::HighTamper);
        assert_eq!(backend.apply_count(), 2);
        assert_eq!(backend.active_ruleset().as_deref(), Some(rendered.as_str()));

        // Simulate modified/drifted ruleset -> watchdog atomically re-applies and emits tamper event.
        backend.simulate_tamper_modify("table inet vigil { chain output { policy accept; } }");
        let drift_evt = watchdog
            .verify_and_reconcile(1_020)
            .expect("drift reconcile")
            .expect("drift tamper event emitted");
        assert_eq!(drift_evt.kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(backend.apply_count(), 3);

        // Clean teardown flushes table.
        watchdog.clean_teardown().expect("clean teardown");
        assert_eq!(backend.flush_count(), 1);
        assert!(backend.active_ruleset().is_none());
    }

    /// Listings that nftables 1.0.9 printed for the rules of one policy: from the dormant reference
    /// table, from the live table, and from the live table after each of the changes named.
    mod captured {
        pub const REFERENCE: &str = include_str!("../testdata/nft/reference.txt");
        pub const UNCHANGED: &str = include_str!("../testdata/nft/unchanged.txt");
        pub const RULE_REMOVED: &str = include_str!("../testdata/nft/rule_removed.txt");
        pub const ACCEPT_ADDED: &str = include_str!("../testdata/nft/accept_added.txt");
        pub const ELEMENT_CHANGED: &str = include_str!("../testdata/nft/element_changed.txt");
        pub const DORMANT: &str = include_str!("../testdata/nft/dormant.txt");
    }

    /// Prints rules the way `nft` does, or fails.
    #[derive(Default)]
    struct ListingBackend {
        live: Mutex<Option<String>>,
        unreadable: AtomicBool,
        load_fails: AtomicBool,
        loads: AtomicUsize,
    }

    impl FirewallBackend for ListingBackend {
        fn apply_ruleset(&self, _: &str) -> Result<(), FirewallError> {
            self.loads.fetch_add(1, Ordering::Relaxed);
            if self.load_fails.load(Ordering::Relaxed) {
                return Err(FirewallError::NftError("load".to_owned()));
            }
            *self.live.lock().expect("live") = Some(captured::UNCHANGED.to_owned());
            Ok(())
        }

        fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
            if self.unreadable.load(Ordering::Relaxed) {
                return Err(FirewallError::NftError("list".to_owned()));
            }
            Ok(self.live.lock().expect("live").clone())
        }

        fn expected_listing(&self, _: &str) -> Result<String, FirewallError> {
            Ok(RULES.listing_as_live(captured::REFERENCE))
        }

        fn flush_vigil_table(&self) -> Result<(), FirewallError> {
            *self.live.lock().expect("live") = None;
            Ok(())
        }
    }

    fn listing_watchdog() -> (Arc<ListingBackend>, FirewallWatchdog) {
        let backend = Arc::new(ListingBackend::default());
        let mut watchdog = FirewallWatchdog::new(backend.clone());
        watchdog
            .apply_policy(&sample_policy(), &NftablesConfig::default())
            .expect("apply policy");
        (backend, watchdog)
    }

    #[test]
    fn rules_as_nft_lists_them_are_not_reported_as_changed() {
        let (backend, mut watchdog) = listing_watchdog();
        for now in 0..3 {
            let event = watchdog.verify_and_reconcile(now).expect("reconcile");
            assert_eq!(event, None);
        }
        assert_eq!(backend.loads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn every_change_to_the_listed_rules_is_reported_and_undone() {
        for live in [
            None,
            Some(captured::RULE_REMOVED),
            Some(captured::ACCEPT_ADDED),
            Some(captured::ELEMENT_CHANGED),
            Some(captured::DORMANT),
        ] {
            let (backend, mut watchdog) = listing_watchdog();
            *backend.live.lock().expect("live") = live.map(str::to_owned);
            let event = watchdog.verify_and_reconcile(1).expect("reconcile");
            let event = event.expect("tamper event");
            assert_eq!(event.kind, TamperEventKind::FirewallRuleTamper);
            assert_eq!(event.metadata["reapplied"], true);
            assert_eq!(watchdog.verify_and_reconcile(2).expect("reconcile"), None);
        }
    }

    #[test]
    fn element_order_and_line_breaks_do_not_matter_but_elements_do() {
        let listing = "set s {\n\telements = { 1.1.1.1, 1.0.0.1,\n\t\t     8.8.8.8 }\n}\n";
        let same = "set s {\n  elements = { 8.8.8.8, 1.0.0.1, 1.1.1.1 }\n}";
        let fewer = "set s {\n  elements = { 8.8.8.8, 1.0.0.1 }\n}";
        assert_eq!(canonical_listing(listing), canonical_listing(same));
        assert_ne!(canonical_listing(listing), canonical_listing(fewer));
        // A listing that was cut short is not an endless loop, and not the same rules.
        let cut = "set s {\n  elements = { 8.8.8.8, 1.0.0.1,";
        assert_ne!(canonical_listing(listing), canonical_listing(cut));
    }

    #[test]
    fn the_reference_table_holds_the_same_rules_and_never_touches_the_live_one() {
        let rendered = render_nftables_ruleset(&sample_policy(), &NftablesConfig::default());
        let reference = RULES.reference_ruleset(&rendered);
        assert_eq!(reference.matches("table inet vigil_expected").count(), 3);
        assert_eq!(reference.matches("table inet vigil").count(), 3);
        assert_eq!(reference.matches(DORMANT_FLAG).count(), 1);
        for chain in CHAINS {
            assert_eq!(
                chain_rules(&reference, chain),
                chain_rules(&rendered, chain)
            );
        }
    }

    #[test]
    fn rules_that_cannot_be_read_are_an_error_and_are_loaded_again() {
        let (backend, mut watchdog) = listing_watchdog();
        assert!(watchdog.is_enforced());
        backend.unreadable.store(true, Ordering::Relaxed);
        assert!(watchdog.verify_and_reconcile(1).is_err());
        assert!(!watchdog.is_enforced());
        assert_eq!(backend.loads.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn enforcement_is_unknown_without_a_policy_or_a_readable_table() {
        let mut idle = FirewallWatchdog::new(Arc::new(ListingBackend::default()));
        assert_eq!(idle.enforcement(), None);

        let (backend, mut watchdog) = listing_watchdog();
        assert_eq!(watchdog.enforcement(), Some(true));
        *backend.live.lock().expect("live") = None;
        assert_eq!(watchdog.enforcement(), Some(false));
        backend.unreadable.store(true, Ordering::Relaxed);
        assert_eq!(watchdog.enforcement(), None);
    }

    #[test]
    fn rules_that_cannot_be_loaded_are_reported_until_they_are() {
        let (backend, mut watchdog) = listing_watchdog();
        *backend.live.lock().expect("live") = None;
        backend.load_fails.store(true, Ordering::Relaxed);
        for now in 1..3 {
            let event = watchdog.verify_and_reconcile(now).expect("reconcile");
            assert_eq!(event.expect("tamper event").metadata["reapplied"], false);
            assert!(!watchdog.is_enforced());
        }

        // The same holds when the first load for a policy fails.
        let mut fresh = FirewallWatchdog::new(backend.clone());
        fresh
            .apply_policy(&sample_policy(), &NftablesConfig::default())
            .expect_err("load fails");
        backend.load_fails.store(false, Ordering::Relaxed);
        let event = fresh.verify_and_reconcile(3).expect("reconcile");
        assert_eq!(event.expect("tamper event").metadata["reapplied"], true);
        assert_eq!(fresh.verify_and_reconcile(4).expect("reconcile"), None);
    }

    #[test]
    fn known_answer_ruleset_fingerprint() {
        assert_eq!(
            ruleset_fingerprint("table inet vigil {\n}\n"),
            "c7c348a72feb9747806f06a2c1f2c6270d572525c7a2c578f7c81b38b32e9cdb"
        );
    }

    #[test]
    fn ruleset_validation_accepts_posix_accounts_and_rejects_malformed_inputs() {
        let policy = sample_policy();
        for valid_user in ["_vigil", "root", "vigil-daemon", "999"] {
            let cfg = NftablesConfig {
                daemon_user: valid_user.to_owned(),
                ..NftablesConfig::default()
            };
            assert!(try_render_nftables_ruleset(&policy, &cfg).is_ok());
        }

        let backend = Arc::new(InMemoryFirewallBackend::new());
        let mut watchdog = FirewallWatchdog::new(backend.clone());
        for bad_user in [
            "",
            "\" accept\n}",
            "_vigil; drop",
            "user name",
            "-leading-dash",
            &"a".repeat(33),
        ] {
            let cfg = NftablesConfig {
                daemon_user: bad_user.to_owned(),
                ..NftablesConfig::default()
            };
            assert!(matches!(
                try_render_nftables_ruleset(&policy, &cfg),
                Err(FirewallError::InvalidConfig(_))
            ));
            assert!(matches!(
                watchdog.apply_policy(&policy, &cfg),
                Err(FirewallError::InvalidConfig(_))
            ));
        }
        assert_eq!(backend.apply_count(), 0);

        let mut host_vpn_policy = sample_policy();
        host_vpn_policy.anti_bypass.allowed_vpn_endpoints =
            vec!["vpn.example.org:51820".to_owned()];
        assert!(try_render_nftables_ruleset(&host_vpn_policy, &NftablesConfig::default()).is_ok());

        for bad_endpoint in [
            "",
            "198.51.100.10:0",
            "198.51.100.10",
            "vpn; accept:443",
            "bad host:51820",
        ] {
            let mut bad_vpn_policy = sample_policy();
            bad_vpn_policy.anti_bypass.allowed_vpn_endpoints = vec![bad_endpoint.to_owned()];
            assert!(matches!(
                try_render_nftables_ruleset(&bad_vpn_policy, &NftablesConfig::default()),
                Err(FirewallError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn an_unusable_vpn_endpoint_opens_nothing_and_does_not_keep_the_other_rules_out() {
        let backend = Arc::new(InMemoryFirewallBackend::new());
        let mut watchdog = FirewallWatchdog::new(backend.clone());
        let mut policy = sample_policy();
        policy.anti_bypass.allowed_vpn_endpoints = Vec::new();
        let without_vpn = render_nftables_ruleset(&policy, &NftablesConfig::default());

        policy.anti_bypass.allowed_vpn_endpoints =
            vec!["198.51.100.10".to_owned(), "vpn; accept:443".to_owned()];
        watchdog
            .apply_policy(&policy, &NftablesConfig::default())
            .expect("the ruleset is applied");
        assert_eq!(backend.apply_count(), 1);
        assert_eq!(
            watchdog.expected_ruleset.as_deref(),
            Some(without_vpn.as_str())
        );
        assert!(watchdog.is_enforced());
    }
}
