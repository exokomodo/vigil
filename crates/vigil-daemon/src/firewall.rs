//! Linux `nftables` (`inet vigil`) declarative ruleset generator, applier, and drift watchdog.
//!
//! Abstracted behind [`FirewallBackend`] so flush/drift tamper detection and atomic
//! re-application are tested deterministically on both macOS and Linux without root.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use vigil_core::{
    AntiBypassDetector, DIRECT_DNS_PORTS, DOH_PORTS, KNOWN_TOR_PORTS, KNOWN_VPN_PORTS,
    PolicyBundle, TamperEventKind, TelemetryEvent, TelemetrySeverity, known_doh_ipv4,
    known_doh_ipv6,
};

/// Errors produced when applying, inspecting, or flushing firewall rules.
#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    /// Failed to execute `nft` subprocess or I/O error.
    #[error("firewall command execution failed: {0}")]
    CommandFailed(String),

    /// `nft` returned a non-zero exit status.
    #[error("nftables returned non-zero status: {0}")]
    NftError(String),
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

fn join_ports(ports: &[u16]) -> String {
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

/// OS firewall backend abstraction (`nftables` on Linux, in-memory backend in tests).
pub trait FirewallBackend: Send + Sync {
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

    /// Cleanly delete the `inet vigil` table (used strictly during verified clean unenrollment).
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if deletion fails.
    fn flush_vigil_table(&self) -> Result<(), FirewallError>;
}

/// Production Linux `nftables` backend invoking the `nft` binary atomically via stdin.
#[derive(Debug, Default, Clone, Copy)]
pub struct NftablesBackend;

impl FirewallBackend for NftablesBackend {
    fn apply_ruleset(&self, ruleset: &str) -> Result<(), FirewallError> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| FirewallError::CommandFailed(e.to_string()))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ruleset.as_bytes())
                .map_err(|e| FirewallError::CommandFailed(e.to_string()))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| FirewallError::CommandFailed(e.to_string()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FirewallError::NftError(stderr.trim().to_owned()));
        }
        Ok(())
    }

    fn read_active_ruleset(&self) -> Result<Option<String>, FirewallError> {
        let output = Command::new("nft")
            .args(["list", "table", "inet", "vigil"])
            .output()
            .map_err(|e| FirewallError::CommandFailed(e.to_string()))?;
        if !output.status.success() {
            // Table missing (e.g., after `nft flush ruleset` or `nft delete table inet vigil`).
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
    }

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        let output = Command::new("nft")
            .args(["delete", "table", "inet", "vigil"])
            .output()
            .map_err(|e| FirewallError::CommandFailed(e.to_string()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.contains("No such file or directory") {
                return Err(FirewallError::NftError(stderr.trim().to_owned()));
            }
        }
        Ok(())
    }
}

/// Thread-safe in-memory [`FirewallBackend`] enabling deterministic `nft flush` & drift
/// tamper simulation on both macOS and Linux without root privileges.
#[derive(Debug, Default, Clone)]
pub struct InMemoryFirewallBackend {
    inner: Arc<Mutex<InMemoryFirewallState>>,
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

    fn flush_vigil_table(&self) -> Result<(), FirewallError> {
        let mut guard = self.inner.lock().expect("fw lock");
        guard.active_ruleset = None;
        guard.flush_count += 1;
        Ok(())
    }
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
    /// # Errors
    ///
    /// Returns [`FirewallError`] if applying the ruleset fails.
    pub fn apply_policy(
        &mut self,
        policy: &PolicyBundle,
        cfg: &NftablesConfig,
    ) -> Result<(), FirewallError> {
        let ruleset = render_nftables_ruleset(policy, cfg);
        let fp = ruleset_fingerprint(&ruleset);
        self.backend.apply_ruleset(&ruleset)?;
        self.expected_ruleset = Some(ruleset);
        self.expected_fingerprint = Some(fp);
        Ok(())
    }

    /// Inspect active firewall state; if flushed or drifted, atomically re-apply the expected
    /// ruleset and return a `FIREWALL_RULE_TAMPER` [`TelemetryEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`FirewallError`] if inspecting or re-applying fails.
    pub fn verify_and_reconcile(
        &self,
        now_ts: u64,
    ) -> Result<Option<TelemetryEvent>, FirewallError> {
        let (Some(expected_rules), Some(expected_fp)) =
            (&self.expected_ruleset, &self.expected_fingerprint)
        else {
            return Ok(None);
        };

        let observed = self.backend.read_active_ruleset()?;
        let observed_fp = observed.as_deref().map(ruleset_fingerprint);

        if let Some(finding) =
            AntiBypassDetector::check_firewall_tamper(expected_fp, observed_fp.as_deref())
        {
            // Atomically re-apply ruleset before emitting tamper telemetry.
            self.backend.apply_ruleset(expected_rules)?;
            return Ok(Some(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: now_ts,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::FirewallRuleTamper,
                metadata: serde_json::json!({
                    "target": finding.target,
                    "reason": finding.reason,
                    "expected_fingerprint": expected_fp,
                    "observed_fingerprint": observed_fp,
                    "reapplied": true,
                }),
            }));
        }

        Ok(None)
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

fn parse_ip_port(spec: &str) -> Option<(IpAddr, u16)> {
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

    #[test]
    fn known_answer_ruleset_fingerprint() {
        assert_eq!(
            ruleset_fingerprint("table inet vigil {\n}\n"),
            "c7c348a72feb9747806f06a2c1f2c6270d572525c7a2c578f7c81b38b32e9cdb"
        );
    }
}
