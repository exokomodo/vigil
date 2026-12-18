//! Vigil Linux enforcement daemon library (`vigil-daemon`).
//!
//! Combines:
//! - Local enforcing DNS resolver proxy (`dns_proxy`) with `SafeSearch`, CNAME-cloaking defense,
//!   ECH stripping, and anti-bypass telemetry;
//! - Linux `nftables` (`inet vigil`) declarative ruleset generator and drift watchdog (`firewall`);
//! - Signed heartbeat, clock-tamper, grant verification, offline break-glass, and clean unenroll
//!   agent (`agent`);
//! - Hardened `systemd`, Polkit, and managed Chromium/Firefox DoH-disable templates (`templates`).

pub mod agent;
pub mod dns_proxy;
pub mod firewall;
pub mod templates;

pub use agent::{DaemonAgent, DaemonError, EnrollOptions, HeartbeatTickReport};
pub use dns_proxy::{DnsProxy, DnsProxyError, UdpUpstreamResolver, UpstreamResolver};
pub use firewall::{
    FirewallBackend, FirewallError, FirewallWatchdog, InMemoryFirewallBackend, NftablesBackend,
    NftablesConfig, render_nftables_ruleset, ruleset_fingerprint,
};
