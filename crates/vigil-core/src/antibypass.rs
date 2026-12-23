//! Layer 4 anti-bypass and tamper detector (Design 0001 Sections 2.3 & 3.1).
//!
//! Flags known public `DoH` resolver IPs and domains, iCloud Private Relay canaries,
//! direct third-party DNS/DoT bypass attempts, unauthorized VPN ports/endpoints,
//! and policy/firewall tamper signals.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::crypto::PolicyVersionGuard;
use crate::policy::{AntiBypassConfig, normalize_domain};

/// Destination ports of direct DNS, blocked over both UDP and TCP when `block_third_party_dns` is
/// active: plain DNS (53), and `DoT` (TCP) and DNS over QUIC (UDP), which share 853.
pub const DIRECT_DNS_PORTS: &[u16] = &[53, 853];

/// Well-known public `DoH` resolver IPv4 addresses blocked when `block_doh_endpoints` is active.
pub const KNOWN_DOH_IPV4: &[Ipv4Addr] = &[
    // Cloudflare
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    // Google
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    // Quad9
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
    // OpenDNS / Cisco Umbrella
    Ipv4Addr::new(208, 67, 222, 222),
    Ipv4Addr::new(208, 67, 220, 220),
    // AdGuard DNS
    Ipv4Addr::new(94, 140, 14, 14),
    Ipv4Addr::new(94, 140, 15, 15),
    // NextDNS
    Ipv4Addr::new(45, 90, 28, 0),
    Ipv4Addr::new(45, 90, 30, 0),
    // Mullvad DNS
    Ipv4Addr::new(194, 242, 2, 2),
    Ipv4Addr::new(194, 242, 2, 3),
    // ControlD
    Ipv4Addr::new(76, 76, 2, 0),
];

/// Well-known public `DoH` resolver IPv6 addresses blocked when `block_doh_endpoints` is active.
pub const KNOWN_DOH_IPV6: &[Ipv6Addr] = &[
    // Cloudflare
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    // Google
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
    // Quad9
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
    // AdGuard
    Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff),
    Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad2, 0x00ff),
    // NextDNS
    Ipv6Addr::new(0x2a07, 0xa8c0, 0, 0, 0, 0, 0, 0),
    Ipv6Addr::new(0x2a07, 0xa8c1, 0, 0, 0, 0, 0, 0),
    // ControlD
    Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x0011),
    Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x0022),
];

/// Well-known public `DoH` resolver hostnames.
pub const KNOWN_DOH_DOMAINS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.opendns.com",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "freedns.controld.com",
    "doh.cleanbrowsing.org",
    "use-application-dns.net",
];

/// iCloud Private Relay canary domains (returning `NXDOMAIN` signals Apple OS to disable Private Relay).
pub const ICLOUD_PRIVATE_RELAY_DOMAINS: &[&str] = &[
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "mask-canary.icloud.com",
];

/// Standard VPN protocol ports (`WireGuard`, `OpenVPN`, `IKEv2`/`IPsec`, `L2TP`, `PPTP`).
pub const KNOWN_VPN_PORTS: &[u16] = &[500, 1194, 1701, 1723, 4500, 51_820];

/// Tor OR/Dir/SOCKS ports flagged as bypass vectors.
pub const KNOWN_TOR_PORTS: &[u16] = &[9001, 9030, 9050, 9150];

/// Severity levels for accountability, tamper, and dead-man's-switch telemetry (Design 0001 Section 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TelemetrySeverity {
    /// Informational lifecycle event (e.g., enrollment verified, clean unenroll).
    Info,
    /// Moderate warning (e.g., repeated blocked attempts, offline unlock used).
    Warn,
    /// High-priority tamper or circumvention attempt requiring moderator attention.
    HighTamper,
    /// Critical dead-man's-switch missed-heartbeat alert.
    CriticalDeadman,
}

impl TelemetrySeverity {
    /// Wire/database canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::HighTamper => "HIGH_TAMPER",
            Self::CriticalDeadman => "CRITICAL_DEADMAN",
        }
    }

    /// Parse a severity label from database or configuration text.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_uppercase().as_str() {
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "HIGH_TAMPER" => Some(Self::HighTamper),
            "CRITICAL_DEADMAN" => Some(Self::CriticalDeadman),
            _ => None,
        }
    }
}

/// Structured tamper and anti-bypass event kinds (Design 0001 Section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TamperEventKind {
    /// Attempt to uninstall the Vigil client or revoke OS protection.
    UninstallAttempt,
    /// MDM supervision/configuration profile removed.
    MdmProfileRemoved,
    /// Always-On VPN lockdown disabled or revoked.
    VpnLockdownRevoked,
    /// Android Accessibility guard revoked.
    AccessibilityRevoked,
    /// `nftables` / WFP firewall table flushed or modified out of band.
    FirewallRuleTamper,
    /// Daemon process killed and restarted by supervisor/watchdog.
    DaemonKilledRestarted,
    /// Device booted into Safe Mode.
    SafeModeBoot,
    /// Wall-clock or monotonic drift tampering detected.
    ClockTamper,
    /// Attempted installation of an older or conflicting policy bundle.
    PolicyRollbackAttempt,
    /// Attempt to contact a public `DoH` resolver or canary endpoint.
    BypassDohAttempt,
    /// Attempt to connect to an unauthorized VPN or Tor endpoint.
    BypassVpnAttempt,
    /// Attempted QUIC (UDP/443) bypass on monitored traffic.
    BypassQuicAttempt,
    /// Attempt to contact a third-party DNS (`53`) or `DoT` (`853`) server directly.
    BypassDnsAttempt,
    /// Attempted launch of an unauthorized browser.
    UnauthorizedBrowserLaunched,
    /// Moderator-authorized offline break-glass unlock redeemed.
    OfflineUnlockUsed,
    /// Moderator-authorized clean device unenrollment completed.
    CleanUnenroll,
    /// Dead-man's-switch heartbeat grace window exceeded.
    CriticalDeadman,
    /// Home-enrolled device continues heartbeating while silent on the self-hosted DNS gateway.
    GatewayWitnessMissing,
    /// Optional on-device local AI classifier emitted a sustained metadata-only alert.
    LocalAiFlagged,
}

impl TamperEventKind {
    /// Canonical uppercase event identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UninstallAttempt => "UNINSTALL_ATTEMPT",
            Self::MdmProfileRemoved => "MDM_PROFILE_REMOVED",
            Self::VpnLockdownRevoked => "VPN_LOCKDOWN_REVOKED",
            Self::AccessibilityRevoked => "ACCESSIBILITY_REVOKED",
            Self::FirewallRuleTamper => "FIREWALL_RULE_TAMPER",
            Self::DaemonKilledRestarted => "DAEMON_KILLED_RESTARTED",
            Self::SafeModeBoot => "SAFE_MODE_BOOT",
            Self::ClockTamper => "CLOCK_TAMPER",
            Self::PolicyRollbackAttempt => "POLICY_ROLLBACK_ATTEMPT",
            Self::BypassDohAttempt => "BYPASS_DOH_ATTEMPT",
            Self::BypassVpnAttempt => "BYPASS_VPN_ATTEMPT",
            Self::BypassQuicAttempt => "BYPASS_QUIC_ATTEMPT",
            Self::BypassDnsAttempt => "BYPASS_DNS_ATTEMPT",
            Self::UnauthorizedBrowserLaunched => "UNAUTHORIZED_BROWSER_LAUNCHED",
            Self::OfflineUnlockUsed => "OFFLINE_UNLOCK_USED",
            Self::CleanUnenroll => "CLEAN_UNENROLL",
            Self::CriticalDeadman => "CRITICAL_DEADMAN",
            Self::GatewayWitnessMissing => "GATEWAY_WITNESS_MISSING",
            Self::LocalAiFlagged => "LOCAL_AI_FLAGGED",
        }
    }
}

/// Result produced when [`AntiBypassDetector`] identifies a circumvention or tamper event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassFinding {
    /// Specific tamper/bypass classification.
    pub kind: TamperEventKind,
    /// Recommended telemetry severity.
    pub severity: TelemetrySeverity,
    /// Target domain, IP, port, or policy detail that triggered the finding.
    pub target: String,
    /// Human-readable explanation for audit timelines.
    pub reason: String,
}

/// Policy-driven detector for Layer 4 anti-bypass and tamper signals.
#[derive(Debug, Clone)]
pub struct AntiBypassDetector {
    config: AntiBypassConfig,
}

impl AntiBypassDetector {
    /// Create a new detector configured from a verified [`AntiBypassConfig`].
    #[must_use]
    pub const fn new(config: AntiBypassConfig) -> Self {
        Self { config }
    }

    /// Borrow the underlying [`AntiBypassConfig`].
    #[must_use]
    pub const fn config(&self) -> &AntiBypassConfig {
        &self.config
    }

    /// Inspect a queried or SNI hostname for `DoH` resolver endpoints and iCloud Private Relay canaries.
    #[must_use]
    pub fn check_domain(&self, domain: &str) -> Option<BypassFinding> {
        let norm = normalize_domain(domain);

        if self.config.block_icloud_private_relay
            && ICLOUD_PRIVATE_RELAY_DOMAINS
                .iter()
                .any(|d| matches_domain_or_subdomain(&norm, d))
        {
            return Some(BypassFinding {
                kind: TamperEventKind::BypassDohAttempt,
                severity: TelemetrySeverity::Warn,
                target: norm,
                reason: "iCloud Private Relay canary domain blocked by anti-bypass policy"
                    .to_owned(),
            });
        }

        if self.config.block_doh_endpoints
            && KNOWN_DOH_DOMAINS
                .iter()
                .any(|d| matches_domain_or_subdomain(&norm, d))
        {
            return Some(BypassFinding {
                kind: TamperEventKind::BypassDohAttempt,
                severity: TelemetrySeverity::HighTamper,
                target: norm,
                reason: "public DNS-over-HTTPS resolver domain blocked by anti-bypass policy"
                    .to_owned(),
            });
        }

        None
    }

    /// Inspect an outbound network connection attempt for third-party DNS/DoT, public `DoH` IPs,
    /// unauthorized VPN/Tor endpoints, or QUIC bypass.
    #[must_use]
    pub fn check_connection(
        &self,
        dst_ip: Option<IpAddr>,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        block_quic: bool,
    ) -> Option<BypassFinding> {
        let host_norm = dst_host.map(normalize_domain);

        // 1. Direct outbound third-party DNS (53), DoT (TCP 853) or DNS over QUIC (UDP 853)
        if self.config.block_third_party_dns && DIRECT_DNS_PORTS.contains(&dst_port) {
            let target = format_endpoint(dst_ip, host_norm.as_deref(), dst_port);
            return Some(BypassFinding {
                kind: TamperEventKind::BypassDnsAttempt,
                severity: TelemetrySeverity::HighTamper,
                target,
                reason: format!("direct outbound DNS/DoT connection on port {dst_port} blocked"),
            });
        }

        // 2. Known public DoH resolver IPv4/IPv6 endpoints (ports 443 / 8443 / 80)
        if self.config.block_doh_endpoints
            && matches!(dst_port, 80 | 443 | 8443)
            && let Some(ip) = dst_ip
            && is_known_doh_ip(ip)
        {
            return Some(BypassFinding {
                kind: TamperEventKind::BypassDohAttempt,
                severity: TelemetrySeverity::HighTamper,
                target: format!("{ip}:{dst_port}"),
                reason: format!("connection to known public DoH resolver IP {ip} blocked"),
            });
        }

        // 3. Domain-based DoH / Private Relay checks if SNI/host is known
        if let Some(ref host) = host_norm
            && let Some(finding) = self.check_domain(host)
        {
            return Some(finding);
        }

        // 4. Unauthorized VPN / Tor ports unless explicitly allowlisted by Moderator
        if self.config.block_unauthorized_vpn
            && (KNOWN_VPN_PORTS.contains(&dst_port) || KNOWN_TOR_PORTS.contains(&dst_port))
        {
            if self.is_vpn_endpoint_allowed(dst_ip, host_norm.as_deref(), dst_port) {
                return None;
            }
            let target = format_endpoint(dst_ip, host_norm.as_deref(), dst_port);
            return Some(BypassFinding {
                kind: TamperEventKind::BypassVpnAttempt,
                severity: TelemetrySeverity::HighTamper,
                target,
                reason: format!("unauthorized VPN/Tor endpoint on port {dst_port} blocked"),
            });
        }

        // 5. QUIC UDP/443 downgrade enforcement
        if block_quic && is_udp && dst_port == 443 {
            let target = format_endpoint(dst_ip, host_norm.as_deref(), dst_port);
            return Some(BypassFinding {
                kind: TamperEventKind::BypassQuicAttempt,
                severity: TelemetrySeverity::Info,
                target,
                reason: "UDP/443 QUIC blocked to enforce TLS SNI inspection".to_owned(),
            });
        }

        None
    }

    /// Detect policy version downgrade tampering relative to the persisted [`PolicyVersionGuard`].
    #[must_use]
    pub fn check_policy_rollback(
        guard: &PolicyVersionGuard,
        incoming_version: u64,
    ) -> Option<BypassFinding> {
        if let Err(err) = guard.check_monotonic(incoming_version) {
            return Some(BypassFinding {
                kind: TamperEventKind::PolicyRollbackAttempt,
                severity: TelemetrySeverity::HighTamper,
                target: format!("v{incoming_version} < v{}", err.last_applied_version),
                reason: err.to_string(),
            });
        }
        None
    }

    /// Detect out-of-band firewall rule deletion or tampering (`nft flush`, modified ruleset).
    #[must_use]
    pub fn check_firewall_tamper(
        expected_fingerprint: &str,
        observed_fingerprint: Option<&str>,
    ) -> Option<BypassFinding> {
        match observed_fingerprint {
            None => Some(BypassFinding {
                kind: TamperEventKind::FirewallRuleTamper,
                severity: TelemetrySeverity::HighTamper,
                target: "inet vigil".to_owned(),
                reason: "Vigil firewall table missing or flushed out-of-band".to_owned(),
            }),
            Some(actual) if actual != expected_fingerprint => Some(BypassFinding {
                kind: TamperEventKind::FirewallRuleTamper,
                severity: TelemetrySeverity::HighTamper,
                target: "inet vigil".to_owned(),
                reason: format!(
                    "Vigil firewall ruleset drifted (expected {expected_fingerprint}, observed {actual})"
                ),
            }),
            Some(_) => None,
        }
    }

    fn is_vpn_endpoint_allowed(
        &self,
        dst_ip: Option<IpAddr>,
        dst_host: Option<&str>,
        dst_port: u16,
    ) -> bool {
        for allowed in &self.config.allowed_vpn_endpoints {
            let trimmed = allowed.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(ip) = dst_ip {
                let ip_str = ip.to_string();
                let ip_port = format!("{ip_str}:{dst_port}");
                let bracketed = format!("[{ip_str}]:{dst_port}");
                if trimmed == ip_str || trimmed == ip_port || trimmed == bracketed {
                    return true;
                }
            }
            if let Some(host) = dst_host {
                let host_port = format!("{host}:{dst_port}");
                if trimmed == host || trimmed == host_port {
                    return true;
                }
            }
        }
        false
    }
}

/// Returns `true` if `ip` is a known public `DoH` resolver IP address.
#[must_use]
pub fn is_known_doh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => KNOWN_DOH_IPV4.contains(&v4),
        IpAddr::V6(v6) => KNOWN_DOH_IPV6.contains(&v6),
    }
}

fn matches_domain_or_subdomain(domain: &str, candidate: &str) -> bool {
    domain == candidate
        || (domain.len() > candidate.len()
            && domain.ends_with(candidate)
            && domain.as_bytes()[domain.len() - candidate.len() - 1] == b'.')
}

fn format_endpoint(dst_ip: Option<IpAddr>, dst_host: Option<&str>, dst_port: u16) -> String {
    match (dst_host, dst_ip) {
        (Some(host), _) => format!("{host}:{dst_port}"),
        (None, Some(ip)) => format!("{ip}:{dst_port}"),
        (None, None) => format!("*:{dst_port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_public_doh_ips_and_domains_and_icloud_private_relay() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());

        let doh_domain = detector
            .check_domain("dns.google")
            .expect("dns.google flagged");
        assert_eq!(doh_domain.kind, TamperEventKind::BypassDohAttempt);
        assert_eq!(doh_domain.severity, TelemetrySeverity::HighTamper);

        let sub_doh = detector
            .check_domain("abc123.dns.nextdns.io")
            .expect("subdomain of nextdns flagged");
        assert_eq!(sub_doh.kind, TamperEventKind::BypassDohAttempt);

        let relay = detector
            .check_domain("mask.icloud.com")
            .expect("iCloud private relay flagged");
        assert_eq!(relay.kind, TamperEventKind::BypassDohAttempt);

        let doh_ip = detector
            .check_connection(
                Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                None,
                443,
                false,
                false,
            )
            .expect("1.1.1.1:443 flagged");
        assert_eq!(doh_ip.kind, TamperEventKind::BypassDohAttempt);

        let doh_ipv6 = detector
            .check_connection(
                Some(IpAddr::V6(Ipv6Addr::new(
                    0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888,
                ))),
                None,
                443,
                false,
                false,
            )
            .expect("Google IPv6 DoH flagged");
        assert_eq!(doh_ipv6.kind, TamperEventKind::BypassDohAttempt);

        // Normal domain is allowed.
        assert!(detector.check_domain("docs.rs").is_none());
    }

    #[test]
    fn flags_unauthorized_vpn_while_honoring_moderator_allowlist() {
        let cfg = AntiBypassConfig {
            allowed_vpn_endpoints: vec![
                "vpn.company.example:51820".to_owned(),
                "198.51.100.42:1194".to_owned(),
            ],
            ..AntiBypassConfig::default()
        };
        let detector = AntiBypassDetector::new(cfg);

        // Unauthorized WireGuard endpoint blocked.
        let unauth = detector
            .check_connection(
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
                Some("wg.mullvad.net"),
                51_820,
                true,
                false,
            )
            .expect("unauthorized WireGuard flagged");
        assert_eq!(unauth.kind, TamperEventKind::BypassVpnAttempt);

        // Allowlisted work VPN permitted.
        assert!(
            detector
                .check_connection(None, Some("vpn.company.example"), 51_820, true, false)
                .is_none()
        );
        assert!(
            detector
                .check_connection(
                    Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
                    None,
                    1194,
                    true,
                    false
                )
                .is_none()
        );

        // Direct DNS and DoT blocked.
        let direct_dns = detector
            .check_connection(
                Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
                None,
                53,
                true,
                false,
            )
            .expect("direct DNS blocked");
        assert_eq!(direct_dns.kind, TamperEventKind::BypassDnsAttempt);
    }

    #[test]
    fn direct_dns_ports_are_blocked_over_udp_and_tcp_in_both_families() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());
        let disabled = AntiBypassDetector::new(AntiBypassConfig {
            block_third_party_dns: false,
            ..AntiBypassConfig::default()
        });
        for ip in ["192.0.2.53", "2001:db8::53"] {
            let ip: IpAddr = ip.parse().expect("test address");
            for port in [53, 853] {
                for is_udp in [true, false] {
                    let finding = detector
                        .check_connection(Some(ip), None, port, is_udp, false)
                        .expect("direct DNS blocked");
                    assert_eq!(finding.kind, TamperEventKind::BypassDnsAttempt);
                    assert!(
                        disabled
                            .check_connection(Some(ip), None, port, is_udp, false)
                            .is_none()
                    );
                }
            }
        }
    }

    #[test]
    fn detects_policy_rollback_and_firewall_tamper() {
        let guard = PolicyVersionGuard::new(5, None);
        let rollback =
            AntiBypassDetector::check_policy_rollback(&guard, 4).expect("rollback v4 < v5 flagged");
        assert_eq!(rollback.kind, TamperEventKind::PolicyRollbackAttempt);
        assert!(AntiBypassDetector::check_policy_rollback(&guard, 5).is_none());

        let flushed = AntiBypassDetector::check_firewall_tamper("abc123", None)
            .expect("missing table flagged");
        assert_eq!(flushed.kind, TamperEventKind::FirewallRuleTamper);

        let drifted = AntiBypassDetector::check_firewall_tamper("abc123", Some("def456"))
            .expect("drifted table flagged");
        assert_eq!(drifted.kind, TamperEventKind::FirewallRuleTamper);

        assert!(AntiBypassDetector::check_firewall_tamper("abc123", Some("abc123")).is_none());
    }
}
