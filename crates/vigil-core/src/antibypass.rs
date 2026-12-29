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

/// Destination ports blocked over both UDP and TCP on known `DoH` resolver addresses when
/// `block_doh_endpoints` is active: `DoH` itself (443), the alternative HTTPS port (8443) and
/// unencrypted HTTP (80). Over UDP these are the HTTP/3 forms.
pub const DOH_PORTS: &[u16] = &[80, 443, 8443];

/// A public encrypted DNS service: the addresses and the hostnames that reach it.
///
/// Keeping both on one record is what stops a provider from being blocked by name but not by
/// address, or the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DohProvider {
    /// Provider name, for documentation and test output.
    pub name: &'static str,
    /// Resolver IPv4 addresses.
    pub ipv4: &'static [Ipv4Addr],
    /// Resolver IPv6 addresses.
    pub ipv6: &'static [Ipv6Addr],
    /// Resolver hostnames. A listed name also covers its subdomains.
    pub hostnames: &'static [&'static str],
}

/// Well-known public `DoH` providers blocked when `block_doh_endpoints` is active.
///
/// Add an entry only after checking it against something the provider publishes itself, and add its
/// addresses and hostnames together.
pub const DOH_PROVIDERS: &[DohProvider] = &[
    // Source: the 1.1.1.1 pages in `cloudflare/cloudflare-docs`.
    DohProvider {
        name: "Cloudflare",
        ipv4: &[
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 0, 0, 1),
            // Malware filter
            Ipv4Addr::new(1, 1, 1, 2),
            Ipv4Addr::new(1, 0, 0, 2),
            // Malware and adult content filter
            Ipv4Addr::new(1, 1, 1, 3),
            Ipv4Addr::new(1, 0, 0, 3),
        ],
        ipv6: &[
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112),
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002),
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113),
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003),
        ],
        hostnames: &[
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "1dot1dot1dot1.cloudflare-dns.com",
            "security.cloudflare-dns.com",
            "family.cloudflare-dns.com",
            "one.one.one.one",
        ],
    },
    // Source: `net/dns/public/doh_provider_entry.cc` in `chromium/chromium`, which Google maintains.
    DohProvider {
        name: "Google",
        ipv4: &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)],
        ipv6: &[
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
            // DNS64
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x0064),
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x6464),
        ],
        hostnames: &[
            "dns.google",
            "dns.google.com",
            "dns64.dns.google",
            "8888.google",
        ],
    },
    // Source: `docs/en/services.md` in `Quad9DNS/documentation`.
    DohProvider {
        name: "Quad9",
        ipv4: &[
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::new(149, 112, 112, 112),
            Ipv4Addr::new(9, 9, 9, 10),
            Ipv4Addr::new(149, 112, 112, 10),
            Ipv4Addr::new(9, 9, 9, 11),
            Ipv4Addr::new(149, 112, 112, 11),
            Ipv4Addr::new(9, 9, 9, 12),
            Ipv4Addr::new(149, 112, 112, 12),
        ],
        ipv6: &[
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0010),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0x00fe, 0x0010),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0011),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0x00fe, 0x0011),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0012),
            Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0x00fe, 0x0012),
        ],
        hostnames: &[
            "dns.quad9.net",
            "dns9.quad9.net",
            "dns10.quad9.net",
            "dns11.quad9.net",
            "dns12.quad9.net",
        ],
    },
    // Source for the addresses: `opendns/OpenResolve`. No source of its own could be read for its
    // IPv6 addresses.
    DohProvider {
        name: "OpenDNS",
        ipv4: &[
            Ipv4Addr::new(208, 67, 222, 222),
            Ipv4Addr::new(208, 67, 220, 220),
        ],
        ipv6: &[],
        hostnames: &["doh.opendns.com"],
    },
    // Source: `AdguardTeam/KnowledgeBaseDNS`.
    DohProvider {
        name: "AdGuard",
        ipv4: &[
            Ipv4Addr::new(94, 140, 14, 14),
            Ipv4Addr::new(94, 140, 15, 15),
            // Family protection
            Ipv4Addr::new(94, 140, 14, 15),
            Ipv4Addr::new(94, 140, 15, 16),
            // Non-filtering
            Ipv4Addr::new(94, 140, 14, 140),
            Ipv4Addr::new(94, 140, 14, 141),
            // Private service
            Ipv4Addr::new(94, 140, 14, 49),
            Ipv4Addr::new(94, 140, 14, 59),
        ],
        ipv6: &[
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad2, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xbad1, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xbad2, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0001, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0002, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ded, 0x00ff),
            Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0dad, 0x00ff),
        ],
        hostnames: &[
            "dns.adguard.com",
            "dns-unfiltered.adguard.com",
            "dns.adguard-dns.com",
            "family.adguard-dns.com",
            "unfiltered.adguard-dns.com",
            "d.adguard-dns.com",
        ],
    },
    // Source: `run.go` in `nextdns/nextdns`.
    DohProvider {
        name: "NextDNS",
        ipv4: &[Ipv4Addr::new(45, 90, 28, 0), Ipv4Addr::new(45, 90, 30, 0)],
        ipv6: &[
            Ipv6Addr::new(0x2a07, 0xa8c0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2a07, 0xa8c1, 0, 0, 0, 0, 0, 0),
        ],
        hostnames: &["dns.nextdns.io", "dns1.nextdns.io", "dns2.nextdns.io"],
    },
    // Source: the profiles in `mullvad/encrypted-dns-profiles`. Mullvad announced that the public
    // service closed on 2 November 2026. The entries stay until the addresses are known to be unused.
    DohProvider {
        name: "Mullvad",
        ipv4: &[
            Ipv4Addr::new(194, 242, 2, 2),
            Ipv4Addr::new(194, 242, 2, 3),
            Ipv4Addr::new(194, 242, 2, 4),
            Ipv4Addr::new(194, 242, 2, 5),
            Ipv4Addr::new(194, 242, 2, 6),
            Ipv4Addr::new(194, 242, 2, 9),
        ],
        ipv6: &[
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0002),
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0003),
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0004),
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0005),
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0006),
            Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0009),
        ],
        hostnames: &["dns.mullvad.net", "doh.mullvad.net"],
    },
    // Source: `config.go` and `resolver.go` in `Control-D-Inc/ctrld`.
    DohProvider {
        name: "ControlD",
        ipv4: &[
            Ipv4Addr::new(76, 76, 2, 0),
            Ipv4Addr::new(76, 76, 2, 11),
            Ipv4Addr::new(76, 76, 2, 22),
        ],
        ipv6: &[
            Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x0011),
            Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x0022),
        ],
        hostnames: &["freedns.controld.com", "dns.controld.com"],
    },
    // Source for the addresses: `dnstest.sh` in `cleanbrowsing/dnsperftest`.
    DohProvider {
        name: "CleanBrowsing",
        ipv4: &[Ipv4Addr::new(185, 228, 168, 168)],
        ipv6: &[Ipv6Addr::new(0x2a0d, 0x2a00, 0x0001, 0, 0, 0, 0, 0x0001)],
        hostnames: &["doh.cleanbrowsing.org"],
    },
];

/// The name Firefox looks up to learn whether the network objects to its built-in `DoH`. It belongs
/// to no resolver, so it has no address.
pub const FIREFOX_DOH_CANARY_DOMAIN: &str = "use-application-dns.net";

/// IPv4 addresses of every provider in [`DOH_PROVIDERS`].
pub fn known_doh_ipv4() -> impl Iterator<Item = Ipv4Addr> {
    DOH_PROVIDERS.iter().flat_map(|p| p.ipv4).copied()
}

/// IPv6 addresses of every provider in [`DOH_PROVIDERS`].
pub fn known_doh_ipv6() -> impl Iterator<Item = Ipv6Addr> {
    DOH_PROVIDERS.iter().flat_map(|p| p.ipv6).copied()
}

/// Hostnames of every provider in [`DOH_PROVIDERS`], and [`FIREFOX_DOH_CANARY_DOMAIN`].
pub fn known_doh_domains() -> impl Iterator<Item = &'static str> {
    DOH_PROVIDERS
        .iter()
        .flat_map(|p| p.hostnames)
        .copied()
        .chain([FIREFOX_DOH_CANARY_DOMAIN])
}

/// iCloud Private Relay canary domains (returning `NXDOMAIN` signals Apple OS to disable Private Relay).
pub const ICLOUD_PRIVATE_RELAY_DOMAINS: &[&str] = &[
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "mask-canary.icloud.com",
];

/// Standard VPN protocol ports (`WireGuard`, `OpenVPN`, `IKEv2`/`IPsec`, `L2TP`, `PPTP`).
pub const KNOWN_VPN_PORTS: &[u16] = &[500, 1194, 1701, 1723, 4500, 51_820];

/// Domains of the VPN services that browsers have built in, blocked by `block_unauthorized_vpn`.
///
/// Add one only if it serves nothing but the VPN, because every name below it is blocked too.
pub const BROWSER_VPN_DOMAINS: &[&str] = &[
    // Opera
    "sec-tunnel.com",
];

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
    /// A known browser on the device is not confirmed to have Vigil's settings, or runs without a connection from the
    /// extension.
    BrowserNotCovered,
    /// Every known browser has Vigil's settings, or fewer lack them than in the last report.
    BrowsersCovered,
    /// The policy denies a category that nothing on the device blocks, or for which its list lacks well-known sites.
    CategoryNotBlocked,
    /// The denied categories were checked, and none is known to be without effect.
    CategoriesChecked,
    /// The device could not enforce a strict limit or a curfew of the policy.
    AppLimitNotEnforced,
    /// The device can enforce the strict limits and curfews of the policy.
    AppLimitsEnforced,
    /// An app that the policy denies was open: somebody opened it, or it ran already when the policy arrived. The
    /// metadata says how often today, and what the device did.
    DeniedAppOpened,
    /// An app that the policy denies and closes was open, and the device could not close it.
    DeniedAppNotClosed,
    /// The phone blocks every installed app that it checks for the policy, or none is installed.
    AppsBlocked,
    /// An installed app that the policy blocks can still be opened, or the phone could not find out.
    AppNotBlocked,
    /// The device cannot measure the time spent in apps.
    UsageNotMeasured,
    /// The phone has a user or profile besides the one that Vigil covers, or the device could not find out.
    OtherProfileFound,
    /// How many connections in a day went to an address that no DNS answer named.
    UnnamedConnections,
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
    /// A device journal sent for backfill was missing entries, out of order or did not verify.
    JournalChainBroken,
    /// A device was heard from after a moderator closed the entry of its unfinished setup.
    ClosedSetupReported,
    /// The protection tier of a device is lower than in its last report, so its protection is easier to remove.
    ProtectionTierLowered,
    /// What a device says about [leaving alone](crate::solo_exit) does not match the notices that the server has.
    ExitNoticeMismatch,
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
            Self::BrowserNotCovered => "BROWSER_NOT_COVERED",
            Self::BrowsersCovered => "BROWSERS_COVERED",
            Self::CategoryNotBlocked => "CATEGORY_NOT_BLOCKED",
            Self::CategoriesChecked => "CATEGORIES_CHECKED",
            Self::AppLimitNotEnforced => "APP_LIMIT_NOT_ENFORCED",
            Self::AppLimitsEnforced => "APP_LIMITS_ENFORCED",
            Self::DeniedAppOpened => "DENIED_APP_OPENED",
            Self::DeniedAppNotClosed => "DENIED_APP_NOT_CLOSED",
            Self::AppsBlocked => "APPS_BLOCKED",
            Self::AppNotBlocked => "APP_NOT_BLOCKED",
            Self::UsageNotMeasured => "USAGE_NOT_MEASURED",
            Self::OtherProfileFound => "OTHER_PROFILE_FOUND",
            Self::UnnamedConnections => "UNNAMED_CONNECTIONS",
            Self::OfflineUnlockUsed => "OFFLINE_UNLOCK_USED",
            Self::CleanUnenroll => "CLEAN_UNENROLL",
            Self::CriticalDeadman => "CRITICAL_DEADMAN",
            Self::GatewayWitnessMissing => "GATEWAY_WITNESS_MISSING",
            Self::LocalAiFlagged => "LOCAL_AI_FLAGGED",
            Self::JournalChainBroken => "JOURNAL_CHAIN_BROKEN",
            Self::ClosedSetupReported => "CLOSED_SETUP_REPORTED",
            Self::ProtectionTierLowered => "PROTECTION_TIER_LOWERED",
            Self::ExitNoticeMismatch => "EXIT_NOTICE_MISMATCH",
        }
    }

    /// Who may report this kind, and how severe it is at least.
    #[must_use]
    pub const fn report_rule(self) -> EventReportRule {
        let (device_may_report, min_severity) = match self {
            // Browsers try QUIC on their own, some apps connect to fixed addresses, and a clean release is what a moderator asked for.
            // Of a denied app that was closed, a device sends the first of a day at `Warn` and later counts at `Info`.
            Self::BypassQuicAttempt
            | Self::BrowsersCovered
            | Self::CategoriesChecked
            | Self::AppLimitsEnforced
            | Self::DeniedAppOpened
            | Self::AppsBlocked
            | Self::UnnamedConnections
            | Self::CleanUnenroll => (true, TelemetrySeverity::Info),
            // `BypassDohAttempt` covers iCloud Private Relay lookups, which Apple devices make
            // without anyone asking.
            Self::BypassDohAttempt
            | Self::UnauthorizedBrowserLaunched
            | Self::BrowserNotCovered
            | Self::CategoryNotBlocked
            | Self::AppLimitNotEnforced
            | Self::AppNotBlocked
            | Self::UsageNotMeasured
            | Self::OfflineUnlockUsed
            | Self::LocalAiFlagged => (true, TelemetrySeverity::Warn),
            Self::UninstallAttempt
            | Self::MdmProfileRemoved
            | Self::VpnLockdownRevoked
            | Self::AccessibilityRevoked
            | Self::FirewallRuleTamper
            | Self::DaemonKilledRestarted
            | Self::SafeModeBoot
            | Self::ClockTamper
            | Self::PolicyRollbackAttempt
            | Self::DeniedAppNotClosed
            | Self::BypassVpnAttempt
            | Self::OtherProfileFound
            | Self::BypassDnsAttempt => (true, TelemetrySeverity::HighTamper),
            // Both say that a device was silent, which only the server can observe. A broken journal is
            // found by the server while checking it, and a device cannot vouch for its own journal.
            Self::GatewayWitnessMissing | Self::JournalChainBroken => {
                (false, TelemetrySeverity::HighTamper)
            }
            Self::ClosedSetupReported | Self::ProtectionTierLowered | Self::ExitNoticeMismatch => {
                (false, TelemetrySeverity::Warn)
            }
            Self::CriticalDeadman => (false, TelemetrySeverity::CriticalDeadman),
        };
        EventReportRule {
            device_may_report,
            min_severity,
        }
    }
}

/// What the server accepts when a device reports a [`TamperEventKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventReportRule {
    /// Whether a device may report the kind. If not, only the server records it.
    pub device_may_report: bool,
    /// The lowest severity the kind is recorded at. A device may report a higher one.
    pub min_severity: TelemetrySeverity,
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

    /// Inspect a queried or SNI hostname for `DoH` resolver endpoints, iCloud Private Relay canaries and
    /// [`BROWSER_VPN_DOMAINS`].
    ///
    /// A host in `allowed_vpn_endpoints`, alone or with port 443, is not blocked as a VPN.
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
            && known_doh_domains().any(|d| matches_domain_or_subdomain(&norm, d))
        {
            return Some(BypassFinding {
                kind: TamperEventKind::BypassDohAttempt,
                severity: TelemetrySeverity::HighTamper,
                target: norm,
                reason: "public DNS-over-HTTPS resolver domain blocked by anti-bypass policy"
                    .to_owned(),
            });
        }

        if self.config.block_unauthorized_vpn
            && BROWSER_VPN_DOMAINS
                .iter()
                .any(|d| matches_domain_or_subdomain(&norm, d))
            && !self.is_vpn_endpoint_allowed(None, Some(&norm), 443)
        {
            return Some(BypassFinding {
                kind: TamperEventKind::BypassVpnAttempt,
                severity: TelemetrySeverity::HighTamper,
                target: norm,
                reason: "domain of a browser's VPN blocked by anti-bypass policy".to_owned(),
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
            && DOH_PORTS.contains(&dst_port)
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

    /// Decide on a recognized QUIC Initial packet in which no server name can be read.
    ///
    /// Policy blocks QUIC so that connections fall back to TLS, where the name can be read. With
    /// `block_quic` set, a QUIC connection without a readable name is therefore refused on every port,
    /// not only on the one [`Self::check_connection`] looks at. An endpoint in
    /// `allowed_vpn_endpoints` is exempt.
    #[must_use]
    pub fn check_unnamed_quic(
        &self,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        block_quic: bool,
    ) -> Option<BypassFinding> {
        if !block_quic || self.is_vpn_endpoint_allowed(dst_ip, None, dst_port) {
            return None;
        }
        Some(BypassFinding {
            kind: TamperEventKind::BypassQuicAttempt,
            severity: TelemetrySeverity::Info,
            target: format_endpoint(dst_ip, None, dst_port),
            reason: "QUIC connection without a readable server name blocked".to_owned(),
        })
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
        IpAddr::V4(v4) => known_doh_ipv4().any(|known| known == v4),
        IpAddr::V6(v6) => known_doh_ipv6().any(|known| known == v6),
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
    use std::collections::BTreeSet;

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
    fn blocks_the_vpn_domains_of_browsers_unless_the_policy_allows_them() {
        let with = |block: bool, allowed: &[&str]| {
            AntiBypassDetector::new(AntiBypassConfig {
                block_unauthorized_vpn: block,
                allowed_vpn_endpoints: allowed.iter().map(ToString::to_string).collect(),
                ..AntiBypassConfig::default()
            })
        };
        let detector = with(true, &[]);
        for domain in BROWSER_VPN_DOMAINS {
            for name in [
                (*domain).to_owned(),
                format!("api.{domain}"),
                format!("API.{domain}."),
            ] {
                let finding = detector.check_domain(&name).expect(&name);
                assert_eq!(finding.kind, TamperEventKind::BypassVpnAttempt);
                assert_eq!(finding.severity, TelemetrySeverity::HighTamper);
            }
            let finding = detector
                .check_connection(None, Some(domain), 443, false, false)
                .expect("the server name of a connection");
            assert_eq!(finding.kind, TamperEventKind::BypassVpnAttempt);

            assert!(detector.check_domain(&format!("not{domain}")).is_none());
            assert!(
                detector
                    .check_domain(&format!("{domain}.example"))
                    .is_none()
            );
            assert!(with(false, &[]).check_domain(domain).is_none());
            let port = format!("{domain}:443");
            for allowed in [*domain, &port] {
                assert!(with(true, &[allowed]).check_domain(domain).is_none());
            }
            let other = format!("{domain}:51820");
            for allowed in ["vpn.company.example", &other] {
                assert!(with(true, &[allowed]).check_domain(domain).is_some());
            }
        }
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
    fn unnamed_quic_follows_the_quic_setting_and_the_vpn_allowlist() {
        let allowed = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        let detector = AntiBypassDetector::new(AntiBypassConfig {
            allowed_vpn_endpoints: vec![format!("{allowed}:8443")],
            ..AntiBypassConfig::default()
        });

        for ip in [Some(other), None] {
            let finding = detector
                .check_unnamed_quic(ip, 8443, true)
                .expect("blocked");
            assert_eq!(finding.kind, TamperEventKind::BypassQuicAttempt);
        }
        assert_eq!(detector.check_unnamed_quic(Some(other), 8443, false), None);
        assert_eq!(detector.check_unnamed_quic(Some(allowed), 8443, true), None);
        assert!(
            detector
                .check_unnamed_quic(Some(allowed), 9443, true)
                .is_some()
        );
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
    fn every_doh_provider_is_listed_by_address_and_by_hostname() {
        for provider in DOH_PROVIDERS {
            let name = provider.name;
            assert_ne!(provider.hostnames.len(), 0, "{name} needs a hostname");
            assert_ne!(provider.ipv4.len(), 0, "{name} needs an IPv4 address");
        }
        let without_ipv6: Vec<&str> = DOH_PROVIDERS
            .iter()
            .filter(|provider| provider.ipv6.is_empty())
            .map(|provider| provider.name)
            .collect();
        // Its IPv6 addresses have not been checked against a source of its own.
        assert_eq!(without_ipv6, ["OpenDNS"]);
    }

    #[test]
    fn doh_providers_do_not_repeat_or_share_entries() {
        let addresses: Vec<IpAddr> = known_doh_ipv4()
            .map(IpAddr::V4)
            .chain(known_doh_ipv6().map(IpAddr::V6))
            .collect();
        let distinct: BTreeSet<&IpAddr> = addresses.iter().collect();
        assert_eq!(distinct.len(), addresses.len());

        let hostnames: Vec<&str> = known_doh_domains().collect();
        let distinct: BTreeSet<&&str> = hostnames.iter().collect();
        assert_eq!(distinct.len(), hostnames.len());
        for hostname in hostnames {
            assert_eq!(normalize_domain(hostname), hostname);
        }
    }

    #[test]
    fn every_listed_doh_address_and_hostname_is_blocked() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());
        for hostname in known_doh_domains() {
            let finding = detector.check_domain(hostname).expect("hostname blocked");
            assert_eq!(finding.kind, TamperEventKind::BypassDohAttempt);
        }
        for ip in known_doh_ipv4()
            .map(IpAddr::V4)
            .chain(known_doh_ipv6().map(IpAddr::V6))
        {
            for &port in DOH_PORTS {
                for is_udp in [true, false] {
                    let finding = detector
                        .check_connection(Some(ip), None, port, is_udp, false)
                        .expect("address blocked");
                    assert_eq!(finding.kind, TamperEventKind::BypassDohAttempt);
                }
            }
        }
    }

    #[test]
    fn controld_and_nextdns_are_blocked_by_every_published_address_and_hostname() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());
        for ip in [
            "76.76.2.0",
            "76.76.2.11",
            "76.76.2.22",
            "2606:1a40::11",
            "2606:1a40::22",
            "45.90.28.0",
            "45.90.30.0",
            "2a07:a8c0::",
            "2a07:a8c1::",
        ] {
            assert!(is_known_doh_ip(ip.parse().expect("test address")), "{ip}");
        }
        for hostname in [
            "freedns.controld.com",
            "dns.controld.com",
            "dns.nextdns.io",
            "dns1.nextdns.io",
            "dns2.nextdns.io",
        ] {
            assert!(detector.check_domain(hostname).is_some(), "{hostname}");
        }
        for unrelated in ["controld.com", "nextdns.io", "adguard-dns.com"] {
            assert!(detector.check_domain(unrelated).is_none(), "{unrelated}");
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

    #[test]
    fn detector_findings_meet_the_minimum_severity_of_their_kind() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());
        let ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
        let findings = [
            detector.check_domain("mask.icloud.com"),
            detector.check_domain("dns.google"),
            detector.check_connection(ip, None, 53, true, false),
            detector.check_connection(ip, None, 51_820, true, false),
            detector.check_connection(ip, None, 443, true, true),
            AntiBypassDetector::check_policy_rollback(&PolicyVersionGuard::new(5, None), 4),
            AntiBypassDetector::check_firewall_tamper("abc123", None),
        ];
        for finding in findings {
            let finding = finding.expect("finding");
            let rule = finding.kind.report_rule();
            assert!(rule.device_may_report);
            assert!(finding.severity >= rule.min_severity);
        }
    }

    #[test]
    fn some_kinds_are_for_the_server_to_find() {
        for kind in [
            TamperEventKind::CriticalDeadman,
            TamperEventKind::GatewayWitnessMissing,
            TamperEventKind::JournalChainBroken,
            TamperEventKind::ClosedSetupReported,
            TamperEventKind::ProtectionTierLowered,
            TamperEventKind::ExitNoticeMismatch,
        ] {
            assert!(!kind.report_rule().device_may_report);
        }
    }
}
