//! Windows Filtering Platform (WFP) declarative filter compiler, tamper watchdog,
//! Service DACL SDDL renderer, and Chrome/Edge/Firefox Group Policy generators
//! (`unsafe_code = "forbid"`).
//!
//! Compiles cleanly without warnings on Linux, macOS, and Windows. Windows-only
//! service/WFP bindings are cleanly gated behind `#[cfg(target_os = "windows")]`, while
//! all WFP rule compilation, precedence evaluation, tamper callback handling
//! (`FwpmFilterSubscribeChanges0`), and atomic re-application are verified rootlessly
//! across all OSes via [`InMemoryWfpBackend`].

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vigil_core::{
    DOH_PORTS, KNOWN_TOR_PORTS, KNOWN_VPN_PORTS, PolicyBundle, TamperEventKind, TelemetryEvent,
    TelemetrySeverity, known_doh_ipv4, known_doh_ipv6,
};

/// Deterministic GUID for the Vigil persistent WFP sublayer (`VIGIL_WFP_SUBLAYER`).
pub const VIGIL_WFP_SUBLAYER_GUID: &str = "7e41b8c0-2f6a-4c3d-9e5a-1b8f4d9c2026";

/// Display name for the Vigil WFP sublayer.
pub const VIGIL_WFP_SUBLAYER_NAME: &str = "VIGIL_WFP_SUBLAYER";

/// Default Windows Service name for `vigil-daemon`.
pub const WINDOWS_SERVICE_NAME: &str = "VigilDaemon";

/// Default Windows Service SID (`NT SERVICE\VigilDaemon`).
pub const WINDOWS_DEFAULT_SERVICE_SID: &str = "NT SERVICE\\VigilDaemon";

/// Errors produced by [`WfpBackend`] and [`WfpWatchdog`].
#[derive(Debug, thiserror::Error)]
pub enum WfpError {
    /// Failed to install or reconcile WFP sublayer/filters.
    #[error("WFP engine error: {0}")]
    Engine(String),

    /// Failed to register a WFP filter change subscription.
    #[error("WFP change subscription failed: {0}")]
    Subscription(String),

    /// Configuration or template parameter failed validation.
    #[error("invalid Windows enforcement configuration: {0}")]
    InvalidConfig(String),
}

/// Target WFP filtering layer (Win32 `FWPM_LAYER_*` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WfpLayer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (Application Layer Enforcement IPv4 outbound connect).
    #[serde(rename = "FWPM_LAYER_ALE_AUTH_CONNECT_V4")]
    AleAuthConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (Application Layer Enforcement IPv6 outbound connect).
    #[serde(rename = "FWPM_LAYER_ALE_AUTH_CONNECT_V6")]
    AleAuthConnectV6,
    /// `FWPM_LAYER_OUTBOUND_TRANSPORT_V4` (IPv4 outbound transport packets).
    #[serde(rename = "FWPM_LAYER_OUTBOUND_TRANSPORT_V4")]
    OutboundTransportV4,
    /// `FWPM_LAYER_OUTBOUND_TRANSPORT_V6` (IPv6 outbound transport packets).
    #[serde(rename = "FWPM_LAYER_OUTBOUND_TRANSPORT_V6")]
    OutboundTransportV6,
}

impl WfpLayer {
    /// Canonical Win32 WFP layer constant name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AleAuthConnectV4 => "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            Self::AleAuthConnectV6 => "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            Self::OutboundTransportV4 => "FWPM_LAYER_OUTBOUND_TRANSPORT_V4",
            Self::OutboundTransportV6 => "FWPM_LAYER_OUTBOUND_TRANSPORT_V6",
        }
    }
}

/// Transport protocol matched by a WFP filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum WfpProtocol {
    /// Any IP protocol.
    Any,
    /// TCP (`IPPROTO_TCP = 6`).
    Tcp,
    /// UDP (`IPPROTO_UDP = 17`).
    Udp,
}

/// Enforcement action for a WFP filter (`FWP_ACTION_PERMIT` vs `FWP_ACTION_BLOCK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpAction {
    /// `FWP_ACTION_PERMIT`
    #[serde(rename = "FWP_ACTION_PERMIT")]
    Permit,
    /// `FWP_ACTION_BLOCK`
    #[serde(rename = "FWP_ACTION_BLOCK")]
    Block,
}

/// Declarative single boot-time persistent WFP filter specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterRule {
    /// Stable deterministic identifier for tamper diffing.
    pub id: String,
    /// Human-readable WFP filter display name.
    pub name: String,
    /// WFP filtering layer.
    pub layer: WfpLayer,
    /// Action (`FWP_ACTION_PERMIT` or `FWP_ACTION_BLOCK`).
    pub action: WfpAction,
    /// Explicit WFP filter weight (higher weight wins within `VIGIL_WFP_SUBLAYER`).
    pub weight: u64,
    /// Persistent boot-time flag (`FWPM_FILTER_FLAG_PERSISTENT`).
    pub persistent: bool,
    /// Optional Windows Service SID exemption (e.g., `NT SERVICE\VigilDaemon`).
    pub match_service_sid: Option<String>,
    /// Optional remote IP address filter condition.
    pub remote_ip: Option<IpAddr>,
    /// Optional remote port filter condition.
    pub remote_port: Option<u16>,
    /// Transport protocol filter condition.
    pub protocol: WfpProtocol,
    /// Whether this rule matches loopback (`127.0.0.1` / `::1`).
    pub loopback_only: bool,
}

/// Compiled declarative WFP sublayer and filter table derived from a [`PolicyBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpRuleset {
    /// Sublayer GUID (`VIGIL_WFP_SUBLAYER_GUID`).
    pub sublayer_guid: String,
    /// Sublayer name (`VIGIL_WFP_SUBLAYER`).
    pub sublayer_name: String,
    /// Sublayer persistence flag (`FWPM_SUBLAYER_FLAG_PERSISTENT`).
    pub sublayer_persistent: bool,
    /// Policy version that generated this WFP ruleset.
    pub policy_version: u64,
    /// Ordered declarative WFP filters.
    pub filters: Vec<WfpFilterRule>,
}

impl WfpRuleset {
    /// Deterministic SHA-256 hex fingerprint over the compiled sublayer and filter rules.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let serialized = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&serialized);
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    /// Evaluate a simulated outbound connection against this WFP ruleset (highest weight wins).
    #[must_use]
    pub fn evaluate_connection(
        &self,
        service_sid: Option<&str>,
        remote_ip: IpAddr,
        remote_port: u16,
        protocol: WfpProtocol,
    ) -> WfpAction {
        let is_v4 = remote_ip.is_ipv4();
        let is_loopback = remote_ip.is_loopback();

        let mut best: Option<(u64, WfpAction)> = None;
        for rule in &self.filters {
            let layer_matches = match rule.layer {
                WfpLayer::AleAuthConnectV4 | WfpLayer::OutboundTransportV4 => is_v4,
                WfpLayer::AleAuthConnectV6 | WfpLayer::OutboundTransportV6 => !is_v4,
            };
            if !layer_matches {
                continue;
            }
            if rule.loopback_only && !is_loopback {
                continue;
            }
            if let Some(ref req_sid) = rule.match_service_sid
                && service_sid != Some(req_sid.as_str())
            {
                continue;
            }
            if let Some(req_ip) = rule.remote_ip
                && req_ip != remote_ip
            {
                continue;
            }
            if let Some(req_port) = rule.remote_port
                && req_port != remote_port
            {
                continue;
            }
            if rule.protocol != WfpProtocol::Any && rule.protocol != protocol {
                continue;
            }
            if best.is_none_or(|(w, _)| rule.weight > w) {
                best = Some((rule.weight, rule.action));
            }
        }

        best.map_or(WfpAction::Permit, |(_, action)| action)
    }
}

/// Configuration inputs for compiling Windows WFP filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpConfig {
    /// Windows Service SID permitted to reach upstream DNS and control plane.
    pub service_sid: String,
    /// Optional control-plane IP permitted outbound so heartbeats never break.
    pub control_plane_ip: Option<IpAddr>,
    /// Control-plane port (default: `443`).
    pub control_plane_port: u16,
}

impl Default for WfpConfig {
    fn default() -> Self {
        Self {
            service_sid: WINDOWS_DEFAULT_SERVICE_SID.to_owned(),
            control_plane_ip: None,
            control_plane_port: 443,
        }
    }
}

/// Filter ID prefix, display name, protocol and port of each direct DNS block. Covers every port in
/// `vigil_core::DIRECT_DNS_PORTS` over UDP and TCP.
const DIRECT_DNS_FILTERS: [(&str, &str, WfpProtocol, u16); 4] = [
    (
        "vigil-block-dns-udp53",
        "Block Direct Outbound UDP/53 DNS",
        WfpProtocol::Udp,
        53,
    ),
    (
        "vigil-block-dns-tcp53",
        "Block Direct Outbound TCP/53 DNS",
        WfpProtocol::Tcp,
        53,
    ),
    (
        "vigil-block-dot-tcp853",
        "Block Direct Outbound TCP/853 DoT",
        WfpProtocol::Tcp,
        853,
    ),
    (
        "vigil-block-doq-udp853",
        "Block Direct Outbound UDP/853 DNS over QUIC",
        WfpProtocol::Udp,
        853,
    ),
];

/// Compile a verified [`PolicyBundle`] into a boot-time persistent [`WfpRuleset`] spanning
/// `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` and `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compile_wfp_ruleset(policy: &PolicyBundle, cfg: &WfpConfig) -> WfpRuleset {
    let mut filters = Vec::new();

    // 1. Highest priority (weight 1000): permit Vigil service SID & loopback across ALE/Transport.
    for (suffix, layer) in [
        ("ale-v4", WfpLayer::AleAuthConnectV4),
        ("ale-v6", WfpLayer::AleAuthConnectV6),
        ("tx-v4", WfpLayer::OutboundTransportV4),
        ("tx-v6", WfpLayer::OutboundTransportV6),
    ] {
        filters.push(WfpFilterRule {
            id: format!("vigil-permit-service-{suffix}"),
            name: format!("Permit Vigil Service SID ({})", layer.as_str()),
            layer,
            action: WfpAction::Permit,
            weight: 1000,
            persistent: true,
            match_service_sid: Some(cfg.service_sid.clone()),
            remote_ip: None,
            remote_port: None,
            protocol: WfpProtocol::Any,
            loopback_only: false,
        });
        filters.push(WfpFilterRule {
            id: format!("vigil-permit-loopback-{suffix}"),
            name: format!("Permit Loopback ({})", layer.as_str()),
            layer,
            action: WfpAction::Permit,
            weight: 950,
            persistent: true,
            match_service_sid: None,
            remote_ip: None,
            remote_port: None,
            protocol: WfpProtocol::Any,
            loopback_only: true,
        });
    }

    // 2. Permit control-plane IP (weight 900) so heartbeats remain reachable.
    if let Some(cp_ip) = cfg.control_plane_ip {
        let layer = if cp_ip.is_ipv4() {
            WfpLayer::AleAuthConnectV4
        } else {
            WfpLayer::AleAuthConnectV6
        };
        filters.push(WfpFilterRule {
            id: format!("vigil-permit-control-plane-{cp_ip}"),
            name: "Permit Vigil Control Plane".to_owned(),
            layer,
            action: WfpAction::Permit,
            weight: 900,
            persistent: true,
            match_service_sid: None,
            remote_ip: Some(cp_ip),
            remote_port: Some(cfg.control_plane_port),
            protocol: WfpProtocol::Tcp,
            loopback_only: false,
        });
    }

    // 3. Block unauthorized direct outbound DNS (53), DoT (TCP 853) and DNS over QUIC (UDP 853) (weight 600).
    if policy.anti_bypass.block_third_party_dns {
        for (suffix, layer) in [
            ("v4", WfpLayer::OutboundTransportV4),
            ("v6", WfpLayer::OutboundTransportV6),
            ("ale-v4", WfpLayer::AleAuthConnectV4),
            ("ale-v6", WfpLayer::AleAuthConnectV6),
        ] {
            for (id, name, protocol, port) in DIRECT_DNS_FILTERS {
                filters.push(WfpFilterRule {
                    id: format!("{id}-{suffix}"),
                    name: name.to_owned(),
                    layer,
                    action: WfpAction::Block,
                    weight: 600,
                    persistent: true,
                    match_service_sid: None,
                    remote_ip: None,
                    remote_port: Some(port),
                    protocol,
                    loopback_only: false,
                });
            }
        }
    }

    // 4. Block known public DoH IPv4 and IPv6 resolver endpoints (weight 550).
    if policy.anti_bypass.block_doh_endpoints {
        let resolvers = known_doh_ipv4()
            .map(IpAddr::V4)
            .chain(known_doh_ipv6().map(IpAddr::V6));
        for ip in resolvers {
            let (suffix, family, layer) = if ip.is_ipv4() {
                ("v4", "IPv4", WfpLayer::AleAuthConnectV4)
            } else {
                ("v6", "IPv6", WfpLayer::AleAuthConnectV6)
            };
            for &port in DOH_PORTS {
                for proto in [WfpProtocol::Tcp, WfpProtocol::Udp] {
                    filters.push(WfpFilterRule {
                        id: format!("vigil-block-doh-{suffix}-{ip}-{proto:?}-{port}"),
                        name: format!("Block Public DoH {family} {}", SocketAddr::new(ip, port)),
                        layer,
                        action: WfpAction::Block,
                        weight: 550,
                        persistent: true,
                        match_service_sid: None,
                        remote_ip: Some(ip),
                        remote_port: Some(port),
                        protocol: proto,
                        loopback_only: false,
                    });
                }
            }
        }
    }

    // 5. Block QUIC UDP/443 when `block_quic_for_monitored` is enabled (weight 500).
    if policy.enforcement.block_quic_for_monitored {
        for (suffix, layer) in [
            ("v4", WfpLayer::OutboundTransportV4),
            ("v6", WfpLayer::OutboundTransportV6),
        ] {
            filters.push(WfpFilterRule {
                id: format!("vigil-block-quic-udp443-{suffix}"),
                name: "Block Outbound UDP/443 QUIC for SNI Enforcement".to_owned(),
                layer,
                action: WfpAction::Block,
                weight: 500,
                persistent: true,
                match_service_sid: None,
                remote_ip: None,
                remote_port: Some(443),
                protocol: WfpProtocol::Udp,
                loopback_only: false,
            });
        }
    }

    // 6. Unauthorized VPN / Tor ports (weight 400), honoring Moderator `allowed_vpn_endpoints` (weight 450).
    if policy.anti_bypass.block_unauthorized_vpn {
        for allowed in &policy.anti_bypass.allowed_vpn_endpoints {
            if let Some((ip, port)) = parse_ip_port(allowed) {
                let layer = if ip.is_ipv4() {
                    WfpLayer::AleAuthConnectV4
                } else {
                    WfpLayer::AleAuthConnectV6
                };
                for proto in [WfpProtocol::Udp, WfpProtocol::Tcp] {
                    filters.push(WfpFilterRule {
                        id: format!("vigil-allow-vpn-{ip}-{proto:?}-{port}"),
                        name: format!("Permit Moderator-Allowlisted VPN {ip}:{port}"),
                        layer,
                        action: WfpAction::Permit,
                        weight: 450,
                        persistent: true,
                        match_service_sid: None,
                        remote_ip: Some(ip),
                        remote_port: Some(port),
                        protocol: proto,
                        loopback_only: false,
                    });
                }
            }
        }

        for &port in KNOWN_VPN_PORTS.iter().chain(KNOWN_TOR_PORTS.iter()) {
            for (suffix, layer) in [
                ("v4", WfpLayer::AleAuthConnectV4),
                ("v6", WfpLayer::AleAuthConnectV6),
            ] {
                for proto in [WfpProtocol::Udp, WfpProtocol::Tcp] {
                    filters.push(WfpFilterRule {
                        id: format!("vigil-block-vpn-{suffix}-{proto:?}-{port}"),
                        name: format!("Block Unauthorized VPN/Tor Port {port}"),
                        layer,
                        action: WfpAction::Block,
                        weight: 400,
                        persistent: true,
                        match_service_sid: None,
                        remote_ip: None,
                        remote_port: Some(port),
                        protocol: proto,
                        loopback_only: false,
                    });
                }
            }
        }
    }

    WfpRuleset {
        sublayer_guid: VIGIL_WFP_SUBLAYER_GUID.to_owned(),
        sublayer_name: VIGIL_WFP_SUBLAYER_NAME.to_owned(),
        sublayer_persistent: true,
        policy_version: policy.policy_version,
        filters,
    }
}

/// Event delivered by a WFP change subscription (`FwpmFilterSubscribeChanges0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterChangeEvent {
    /// Change type (`"DELETE"`, `"MODIFY"`, `"SUBLAYER_DELETE"`).
    pub change_type: String,
    /// Affected filter or sublayer identifier.
    pub target_id: String,
    /// Unix timestamp when the tamper change occurred.
    pub ts: u64,
}

/// Callback invoked by [`WfpBackend`] when an out-of-band WFP filter change occurs.
pub type WfpChangeCallback = Arc<dyn Fn(WfpFilterChangeEvent) + Send + Sync>;

/// OS abstraction for Windows Filtering Platform (`Fwpm*` engine & change subscription).
pub trait WfpBackend: Send + Sync {
    /// Atomically install or replace `VIGIL_WFP_SUBLAYER` and all boot-time persistent filters.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError::Engine`] if WFP transaction commit fails.
    fn apply_ruleset(&self, ruleset: &WfpRuleset) -> Result<(), WfpError>;

    /// Compute the SHA-256 fingerprint of the currently active WFP ruleset (`None` if missing).
    ///
    /// # Errors
    ///
    /// Returns [`WfpError::Engine`] if enumerating WFP filters fails.
    fn read_active_fingerprint(&self) -> Result<Option<String>, WfpError>;

    /// Register a `FwpmFilterSubscribeChanges0`-equivalent tamper callback.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError::Subscription`] if subscription registration fails.
    fn subscribe_filter_changes(&self, callback: WfpChangeCallback) -> Result<(), WfpError>;

    /// Cleanly delete `VIGIL_WFP_SUBLAYER` and all Vigil filters during authorized unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError::Engine`] if teardown fails.
    fn remove_sublayer(&self) -> Result<(), WfpError>;
}

/// Rootless thread-safe in-memory [`WfpBackend`] simulating `FwpmFilterSubscribeChanges0`
/// tamper deletion/modification callbacks and atomic re-application in CI.
#[derive(Clone, Default)]
pub struct InMemoryWfpBackend {
    inner: Arc<Mutex<InMemoryWfpState>>,
}

#[derive(Default)]
struct InMemoryWfpState {
    active_ruleset: Option<WfpRuleset>,
    callbacks: Vec<WfpChangeCallback>,
    apply_count: usize,
    remove_count: usize,
}

impl std::fmt::Debug for InMemoryWfpBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock().expect("wfp lock");
        f.debug_struct("InMemoryWfpBackend")
            .field("has_ruleset", &g.active_ruleset.is_some())
            .field("apply_count", &g.apply_count)
            .field("remove_count", &g.remove_count)
            .finish()
    }
}

impl InMemoryWfpBackend {
    /// Construct an empty rootless in-memory WFP backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot the currently active [`WfpRuleset`].
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn active_ruleset(&self) -> Option<WfpRuleset> {
        self.inner.lock().expect("wfp lock").active_ruleset.clone()
    }

    /// Number of atomic WFP ruleset applications executed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn apply_count(&self) -> usize {
        self.inner.lock().expect("wfp lock").apply_count
    }

    /// Number of clean sublayer removals executed.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn remove_count(&self) -> usize {
        self.inner.lock().expect("wfp lock").remove_count
    }

    /// Simulate adversarial deletion of a single WFP filter (`FwpmFilterDeleteById0`),
    /// firing subscribed `FwpmFilterSubscribeChanges0` callbacks.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_filter_deleted(&self, filter_id: &str, ts: u64) {
        let callbacks = {
            let mut g = self.inner.lock().expect("wfp lock");
            if let Some(ref mut rs) = g.active_ruleset {
                rs.filters.retain(|r| r.id != filter_id);
            }
            g.callbacks.clone()
        };
        let evt = WfpFilterChangeEvent {
            change_type: "DELETE".to_owned(),
            target_id: filter_id.to_owned(),
            ts,
        };
        for cb in callbacks {
            cb(evt.clone());
        }
    }

    /// Simulate adversarial modification of a WFP filter (changing `Block` -> `Permit`),
    /// firing subscribed `FwpmFilterSubscribeChanges0` callbacks.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_filter_modified(&self, filter_id: &str, ts: u64) {
        let callbacks = {
            let mut g = self.inner.lock().expect("wfp lock");
            if let Some(ref mut rs) = g.active_ruleset
                && let Some(rule) = rs.filters.iter_mut().find(|r| r.id == filter_id)
            {
                rule.action = WfpAction::Permit;
            }
            g.callbacks.clone()
        };
        let evt = WfpFilterChangeEvent {
            change_type: "MODIFY".to_owned(),
            target_id: filter_id.to_owned(),
            ts,
        };
        for cb in callbacks {
            cb(evt.clone());
        }
    }

    /// Simulate adversarial deletion of the entire `VIGIL_WFP_SUBLAYER`.
    #[allow(clippy::missing_panics_doc)]
    pub fn simulate_sublayer_deleted(&self, ts: u64) {
        let callbacks = {
            let mut g = self.inner.lock().expect("wfp lock");
            g.active_ruleset = None;
            g.callbacks.clone()
        };
        let evt = WfpFilterChangeEvent {
            change_type: "SUBLAYER_DELETE".to_owned(),
            target_id: VIGIL_WFP_SUBLAYER_NAME.to_owned(),
            ts,
        };
        for cb in callbacks {
            cb(evt.clone());
        }
    }
}

impl WfpBackend for InMemoryWfpBackend {
    fn apply_ruleset(&self, ruleset: &WfpRuleset) -> Result<(), WfpError> {
        let mut g = self.inner.lock().expect("wfp lock");
        g.active_ruleset = Some(ruleset.clone());
        g.apply_count += 1;
        Ok(())
    }

    fn read_active_fingerprint(&self) -> Result<Option<String>, WfpError> {
        let g = self.inner.lock().expect("wfp lock");
        Ok(g.active_ruleset.as_ref().map(WfpRuleset::fingerprint))
    }

    fn subscribe_filter_changes(&self, callback: WfpChangeCallback) -> Result<(), WfpError> {
        self.inner
            .lock()
            .expect("wfp lock")
            .callbacks
            .push(callback);
        Ok(())
    }

    fn remove_sublayer(&self) -> Result<(), WfpError> {
        let mut g = self.inner.lock().expect("wfp lock");
        g.active_ruleset = None;
        g.remove_count += 1;
        Ok(())
    }
}

/// Stateful Windows WFP enforcer & `FwpmFilterSubscribeChanges0` tamper watchdog.
pub struct WfpWatchdog {
    backend: Arc<dyn WfpBackend>,
    expected: Arc<Mutex<Option<(WfpRuleset, String)>>>,
    tamper_events: Arc<Mutex<Vec<TelemetryEvent>>>,
}

impl WfpWatchdog {
    /// Construct a [`WfpWatchdog`] and subscribe to live WFP filter change notifications
    /// so any out-of-band deletion/modification triggers immediate atomic re-application
    /// and enqueues a `FIREWALL_RULE_TAMPER` alert.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError::Subscription`] if subscribing to WFP filter changes fails.
    #[allow(clippy::missing_panics_doc)]
    pub fn new(backend: Arc<dyn WfpBackend>) -> Result<Self, WfpError> {
        let expected: Arc<Mutex<Option<(WfpRuleset, String)>>> = Arc::new(Mutex::new(None));
        let tamper_events: Arc<Mutex<Vec<TelemetryEvent>>> = Arc::new(Mutex::new(Vec::new()));

        let cb_backend = Arc::clone(&backend);
        let cb_expected = Arc::clone(&expected);
        let cb_events = Arc::clone(&tamper_events);

        backend.subscribe_filter_changes(Arc::new(move |change| {
            let expected_snapshot = cb_expected.lock().expect("expected lock").clone();
            if let Some((ruleset, expected_fp)) = expected_snapshot {
                let reapplied = cb_backend.apply_ruleset(&ruleset).is_ok();
                cb_events.lock().expect("events lock").push(TelemetryEvent {
                    event_id: format!("evt_{}", Uuid::new_v4().simple()),
                    ts: change.ts,
                    severity: TelemetrySeverity::HighTamper,
                    kind: TamperEventKind::FirewallRuleTamper,
                    metadata: serde_json::json!({
                        "platform": "windows",
                        "sublayer": VIGIL_WFP_SUBLAYER_NAME,
                        "change_type": change.change_type,
                        "target_id": change.target_id,
                        "expected_fingerprint": expected_fp,
                        "reapplied": reapplied,
                    }),
                });
            }
        }))?;

        Ok(Self {
            backend,
            expected,
            tamper_events,
        })
    }

    /// Compile and atomically apply boot-time persistent WFP filters for `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError`] if `cfg` is invalid or the WFP transaction commit fails.
    #[allow(clippy::missing_panics_doc)]
    pub fn apply_policy(
        &self,
        policy: &PolicyBundle,
        cfg: &WfpConfig,
    ) -> Result<WfpRuleset, WfpError> {
        validate_wfp_config(cfg)?;
        crate::firewall::warn_about_unusable_endpoints(policy);
        let ruleset = compile_wfp_ruleset(policy, cfg);
        let fp = ruleset.fingerprint();
        self.backend.apply_ruleset(&ruleset)?;
        *self.expected.lock().expect("expected lock") = Some((ruleset.clone(), fp));
        Ok(ruleset)
    }

    /// Drain tamper events captured asynchronously by the WFP filter-change callback and
    /// also perform a periodic fingerprint drift reconciliation check.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError`] if reading or re-applying the active WFP ruleset fails.
    #[allow(clippy::missing_panics_doc)]
    pub fn drain_and_reconcile(&self, now_ts: u64) -> Result<Vec<TelemetryEvent>, WfpError> {
        let mut events = std::mem::take(&mut *self.tamper_events.lock().expect("events lock"));

        let expected_snapshot = self.expected.lock().expect("expected lock").clone();
        if let Some((ruleset, expected_fp)) = expected_snapshot {
            let observed_fp = self.backend.read_active_fingerprint()?;
            if observed_fp.as_deref() != Some(expected_fp.as_str()) {
                self.backend.apply_ruleset(&ruleset)?;
                events.push(TelemetryEvent {
                    event_id: format!("evt_{}", Uuid::new_v4().simple()),
                    ts: now_ts,
                    severity: TelemetrySeverity::HighTamper,
                    kind: TamperEventKind::FirewallRuleTamper,
                    metadata: serde_json::json!({
                        "platform": "windows",
                        "sublayer": VIGIL_WFP_SUBLAYER_NAME,
                        "change_type": "DRIFT_DETECTED",
                        "expected_fingerprint": expected_fp,
                        "observed_fingerprint": observed_fp,
                        "reapplied": true,
                    }),
                });
            }
        }

        Ok(events)
    }

    /// Cleanly remove `VIGIL_WFP_SUBLAYER` during Moderator-authorized unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`WfpError`] if sublayer deletion fails.
    #[allow(clippy::missing_panics_doc)]
    pub fn clean_teardown(&self) -> Result<(), WfpError> {
        *self.expected.lock().expect("expected lock") = None;
        self.backend.remove_sublayer()?;
        Ok(())
    }
}

/// Hardened Windows Service DACL SDDL string for `VigilDaemon`.
///
/// - `SY` (`LOCAL SYSTEM`): Full control (`CCDCLCSWRPWPDTLOCRSDRCWDWO`).
/// - `WD` (Everyone) & `BU` (Built-in Users): Explicit **DENY** (`D;`) on
///   `STOP` (`WP`), `PAUSE` (`DT`), `DELETE` (`SD`), and `WRITE_DAC` (`WD`),
///   while allowing status query/read (`CCLCSWRPLO`).
/// - `BA` (Built-in Administrators): Read/start/config (`CCLCSWRPLOCR`), explicit deny on
///   non-SYSTEM `STOP`/`PAUSE`/`DELETE`/`WRITE_DAC` so even accidental admin stop requires
///   deliberate Moderator unenrollment or SYSTEM elevation.
#[must_use]
pub fn render_service_dacl_sddl() -> &'static str {
    "D:(D;;WPDTSDWD;;;WD)(D;;WPDTSDWD;;;BU)(D;;WPDTSDWD;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLO;;;BU)(A;;CCLCSWRPLOCR;;;BA)"
}

/// Validate [`WfpConfig`] before compiling WFP filters.
///
/// # Errors
///
/// Returns [`WfpError::InvalidConfig`] if `cfg.service_sid` is invalid.
pub fn validate_wfp_config(cfg: &WfpConfig) -> Result<(), WfpError> {
    if cfg.service_sid.trim().is_empty() || cfg.service_sid.chars().any(char::is_control) {
        return Err(WfpError::InvalidConfig(
            "service_sid must be non-empty and contain no control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate `service_name` and `binary_path` and render hardened Windows Service installation commands.
///
/// # Errors
///
/// Returns [`WfpError::InvalidConfig`] if `service_name` or `binary_path` contains invalid characters.
pub fn try_render_service_hardening_commands(
    service_name: &str,
    binary_path: &str,
) -> Result<String, WfpError> {
    if service_name.is_empty()
        || service_name.len() > 256
        || !service_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(WfpError::InvalidConfig(
            "service_name must contain only ASCII letters, digits, '_' or '-'".to_owned(),
        ));
    }
    if binary_path.trim().is_empty()
        || binary_path
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '%' | '&' | '|' | '<' | '>'))
    {
        return Err(WfpError::InvalidConfig(
            "binary_path contains characters unsafe in Windows service commands".to_owned(),
        ));
    }
    Ok(render_service_hardening_commands(service_name, binary_path))
}

/// Render hardened Windows Service installation, crash-recovery (`sc failure`), and DACL
/// lockdown (`sc sdset`) commands for Moderator Administrator setup.
#[must_use]
pub fn render_service_hardening_commands(service_name: &str, binary_path: &str) -> String {
    let sddl = render_service_dacl_sddl();
    format!(
        r#"REM Vigil Tier-2 Windows Service Hardening Script (Run as Elevated Moderator)
sc.exe create {service_name} binPath= "\"{binary_path}\" --config \"C:\ProgramData\Vigil\daemon.toml\"" start= auto obj= LocalSystem DisplayName= "Vigil Accountability & Content Filter"
sc.exe description {service_name} "ExoKomodo Vigil persistent WFP anti-bypass and DNS enforcement service."
sc.exe failure {service_name} reset= 86400 actions= restart/3000/restart/3000/restart/5000
sc.exe failureflag {service_name} 1
sc.exe sdset {service_name} "{sddl}"
sc.exe start {service_name}
"#
    )
}

/// Options for rendering Windows Group Policy browser lockdown templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsBrowserPolicyOptions {
    /// Disable Incognito / `InPrivate` / Private Browsing bypass modes.
    pub disable_incognito: bool,
    /// Disable Guest profile bypasses in Chrome and Edge.
    pub disable_guest_mode: bool,
    /// Optional Chromium/Edge `ExtensionInstallForcelist` value (`<ext_id>;<update_url>`).
    pub chromium_force_extension: Option<String>,
    /// Optional Firefox XPI install URL for `vigil@exokomodo.org`.
    pub firefox_extension_url: Option<String>,
}

impl Default for WindowsBrowserPolicyOptions {
    fn default() -> Self {
        Self {
            disable_incognito: true,
            disable_guest_mode: true,
            chromium_force_extension: None,
            firefox_extension_url: None,
        }
    }
}

/// Render Windows Registry (`.reg`) Group Policy file locking Chrome and Edge:
/// - `DnsOverHttpsMode = "off"`
/// - `BuiltInDnsClientEnabled = dword:00000000`
/// - `QuicAllowed = dword:00000000`
/// - `ProxySettings` without a proxy, and `SafeSearch` on
/// - Optional Guest/Incognito disable & forced Vigil `WebExtension` install.
#[must_use]
pub fn render_windows_browser_policies_reg(opts: &WindowsBrowserPolicyOptions) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");

    for (browser_key, incognito_key, own_settings) in [
        (
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome",
            "IncognitoModeAvailability",
            "",
        ),
        (
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge",
            "InPrivateModeAvailability",
            "\"ForceBingSafeSearch\"=dword:00000002\r\n",
        ),
    ] {
        let _ = write!(
            out,
            "[{browser_key}]\r\n\
\"DnsOverHttpsMode\"=\"off\"\r\n\
\"BuiltInDnsClientEnabled\"=dword:00000000\r\n\
\"QuicAllowed\"=dword:00000000\r\n\
\"ProxySettings\"=\"{{\\\"ProxyMode\\\":\\\"direct\\\"}}\"\r\n\
\"ForceGoogleSafeSearch\"=dword:00000001\r\n\
\"ForceYouTubeRestrict\"=dword:00000001\r\n\
{own_settings}"
        );
        if opts.disable_guest_mode {
            out.push_str("\"BrowserGuestModeEnabled\"=dword:00000000\r\n");
        }
        if opts.disable_incognito {
            let _ = write!(out, "\"{incognito_key}\"=dword:00000001\r\n");
        }
        out.push_str("\r\n");

        if let Some(ref ext) = opts.chromium_force_extension {
            let escaped = ext.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = write!(
                out,
                "[{browser_key}\\ExtensionInstallForcelist]\r\n\"1\"=\"{escaped}\"\r\n\r\n"
            );
        }
    }

    out
}

/// Render Windows Firefox Enterprise `distribution\policies.json` disabling `DoH`, proxies, add-ons that can
/// set one, and the built-in VPN,
/// optionally disabling Private Browsing, and force-installing the Vigil `WebExtension`.
#[must_use]
pub fn render_windows_firefox_policies_json(opts: &WindowsBrowserPolicyOptions) -> String {
    let mut policies = serde_json::Map::new();
    policies.insert(
        "DNSOverHTTPS".to_owned(),
        serde_json::json!({
            "Enabled": false,
            "Locked": true,
        }),
    );
    policies.insert(
        "Proxy".to_owned(),
        serde_json::json!({ "Mode": "none", "Locked": true }),
    );
    policies.insert("IPProtectionAvailable".to_owned(), false.into());
    policies.insert("DisableTelemetry".to_owned(), true.into());
    policies.insert(
        "Preferences".to_owned(),
        serde_json::json!({
            "network.connectivity-service.enabled": { "Value": false, "Status": "locked" },
            "network.trr.ohttp.config_uri": { "Value": "", "Status": "locked" }
        }),
    );
    if opts.disable_incognito {
        policies.insert(
            "DisablePrivateBrowsing".to_owned(),
            serde_json::Value::Bool(true),
        );
    }
    let mut extensions = serde_json::json!({ "*": { "blocked_permissions": ["proxy"] } });
    if let Some(ref url) = opts.firefox_extension_url {
        extensions["vigil@exokomodo.org"] = serde_json::json!({
            "installation_mode": "force_installed",
            "install_url": url,
        });
    }
    policies.insert("ExtensionSettings".to_owned(), extensions);
    let root = serde_json::json!({ "policies": policies });
    serde_json::to_string_pretty(&root).unwrap_or_else(|_| "{}".to_owned())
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

/// Windows-only Win32 Service Control Manager & WFP engine integration stub cleanly gated
/// so Linux and macOS targets compile with zero warnings and zero `unsafe` code.
#[cfg(target_os = "windows")]
pub mod win32_service {
    use super::{WfpBackend, WfpChangeCallback, WfpError, WfpRuleset};

    /// Placeholder Windows native WFP backend delegating to the Win32 `fwpuclnt.dll` / `netsh`
    /// host integration layer when deployed as a `LOCAL SYSTEM` Windows Service.
    #[derive(Debug, Default, Clone)]
    pub struct SystemWindowsWfpBackend;

    impl WfpBackend for SystemWindowsWfpBackend {
        fn apply_ruleset(&self, _ruleset: &WfpRuleset) -> Result<(), WfpError> {
            Err(WfpError::Engine(
                "SystemWindowsWfpBackend requires elevated LOCAL SYSTEM WFP engine handle"
                    .to_owned(),
            ))
        }

        fn read_active_fingerprint(&self) -> Result<Option<String>, WfpError> {
            Ok(None)
        }

        fn subscribe_filter_changes(&self, _callback: WfpChangeCallback) -> Result<(), WfpError> {
            Ok(())
        }

        fn remove_sublayer(&self) -> Result<(), WfpError> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use vigil_core::{
        AntiBypassConfig, AppsConfig, CategoriesConfig, DIRECT_DNS_PORTS, DomainsConfig,
        EnforcementConfig, KeywordsConfig, LocalAiConfig, SafeSearchConfig,
    };

    fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_win_test".to_owned(),
            policy_version: 3,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_win_1".to_owned()),
            issued_at: 100,
            not_before: 100,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig {
                allowed_vpn_endpoints: vec!["198.51.100.20:51820".to_owned()],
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

    #[test]
    fn wfp_compiler_enforces_dns_doh_quic_and_vpn_allowlist_precedence() {
        let policy = sample_policy();
        let cfg = WfpConfig {
            service_sid: WINDOWS_DEFAULT_SERVICE_SID.to_owned(),
            control_plane_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))),
            control_plane_port: 8443,
        };
        let rs = compile_wfp_ruleset(&policy, &cfg);
        assert_eq!(rs.sublayer_name, VIGIL_WFP_SUBLAYER_NAME);
        assert!(rs.sublayer_persistent);
        assert!(rs.filters.iter().all(|f| f.persistent));

        // Direct DNS blocked for standard user, permitted for Vigil Service SID.
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
                WfpProtocol::Udp
            ),
            WfpAction::Block
        );
        assert_eq!(
            rs.evaluate_connection(
                Some(WINDOWS_DEFAULT_SERVICE_SID),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
                WfpProtocol::Udp
            ),
            WfpAction::Permit
        );

        // Known DoH IPv4 and IPv6 blocked.
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                443,
                WfpProtocol::Tcp
            ),
            WfpAction::Block
        );
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                443,
                WfpProtocol::Tcp
            ),
            WfpAction::Block
        );

        // QUIC UDP/443 blocked when `block_quic_for_monitored` is true.
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443,
                WfpProtocol::Udp
            ),
            WfpAction::Block
        );

        // Unauthorized WireGuard blocked; allowlisted corporate VPN permitted.
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                51_820,
                WfpProtocol::Udp
            ),
            WfpAction::Block
        );
        assert_eq!(
            rs.evaluate_connection(
                None,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                51_820,
                WfpProtocol::Udp
            ),
            WfpAction::Permit
        );
    }

    #[test]
    fn wfp_compiler_blocks_direct_dns_dot_and_doq_in_every_layer() {
        let ruleset = compile_wfp_ruleset(&sample_policy(), &WfpConfig::default());
        for &port in DIRECT_DNS_PORTS {
            for protocol in [WfpProtocol::Udp, WfpProtocol::Tcp] {
                for layer in [
                    WfpLayer::AleAuthConnectV4,
                    WfpLayer::AleAuthConnectV6,
                    WfpLayer::OutboundTransportV4,
                    WfpLayer::OutboundTransportV6,
                ] {
                    assert!(
                        ruleset.filters.iter().any(|f| f.layer == layer
                            && f.action == WfpAction::Block
                            && f.protocol == protocol
                            && f.remote_port == Some(port)
                            && f.remote_ip.is_none()),
                        "{protocol:?}/{port} must be blocked in {layer:?}"
                    );
                }
                for (ip, service_sid, expected) in [
                    ("192.0.2.53", None, WfpAction::Block),
                    ("2001:db8::53", None, WfpAction::Block),
                    ("127.0.0.1", None, WfpAction::Permit),
                    ("::1", None, WfpAction::Permit),
                    (
                        "2001:db8::53",
                        Some(WINDOWS_DEFAULT_SERVICE_SID),
                        WfpAction::Permit,
                    ),
                ] {
                    let ip: IpAddr = ip.parse().expect("test address");
                    assert_eq!(
                        ruleset.evaluate_connection(service_sid, ip, port, protocol),
                        expected,
                        "{protocol:?}/{port} to {ip}"
                    );
                }
            }
        }
    }

    #[test]
    fn wfp_compiler_blocks_known_doh_addresses_on_every_shared_port_in_both_families() {
        let mut policy = sample_policy();
        policy.enforcement.block_quic_for_monitored = false;
        let ruleset = compile_wfp_ruleset(&policy, &WfpConfig::default());

        let protocols = [WfpProtocol::Tcp, WfpProtocol::Udp];
        let resolvers: Vec<IpAddr> = known_doh_ipv4()
            .map(IpAddr::V4)
            .chain(known_doh_ipv6().map(IpAddr::V6))
            .collect();
        for &ip in &resolvers {
            for &port in DOH_PORTS {
                for protocol in protocols {
                    assert_eq!(
                        ruleset.evaluate_connection(None, ip, port, protocol),
                        WfpAction::Block,
                        "{protocol:?}/{port} to {ip}"
                    );
                    assert_eq!(
                        ruleset.evaluate_connection(
                            Some(WINDOWS_DEFAULT_SERVICE_SID),
                            ip,
                            port,
                            protocol
                        ),
                        WfpAction::Permit
                    );
                }
            }
        }
        // Nothing beyond the shared definition is blocked by address.
        assert_eq!(
            ruleset
                .filters
                .iter()
                .filter(|f| f.action == WfpAction::Block && f.remote_ip.is_some())
                .count(),
            resolvers.len() * DOH_PORTS.len() * protocols.len()
        );
    }

    #[test]
    fn wfp_watchdog_subscription_reapplies_atomically_on_filter_delete_and_modify() {
        let backend = Arc::new(InMemoryWfpBackend::new());
        let watchdog = WfpWatchdog::new(backend.clone()).expect("watchdog");
        let ruleset = watchdog
            .apply_policy(&sample_policy(), &WfpConfig::default())
            .expect("apply wfp");
        let expected_fp = ruleset.fingerprint();
        assert_eq!(backend.apply_count(), 1);

        // Simulate `FwpmFilterDeleteById0` tamper -> callback atomically re-applies immediately!
        backend.simulate_filter_deleted("vigil-block-dns-udp53-v4", 2_000);
        assert_eq!(backend.apply_count(), 2);
        assert_eq!(
            backend.read_active_fingerprint().expect("fp").as_deref(),
            Some(expected_fp.as_str())
        );

        // Simulate modifying a Block rule -> Permit -> callback re-applies & queues tamper event!
        backend.simulate_filter_modified("vigil-block-quic-udp443-v4", 2_010);
        assert_eq!(backend.apply_count(), 3);

        let events = watchdog.drain_and_reconcile(2_020).expect("drain");
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| e.kind == TamperEventKind::FirewallRuleTamper)
        );

        watchdog.clean_teardown().expect("teardown");
        assert_eq!(backend.remove_count(), 1);
        assert!(backend.active_ruleset().is_none());
    }

    #[test]
    fn renders_hardened_service_sddl_recovery_and_gpo_templates() {
        let sddl = render_service_dacl_sddl();
        assert!(sddl.contains("(D;;WPDTSDWD;;;WD)"));
        assert!(sddl.contains("(D;;WPDTSDWD;;;BU)"));
        assert!(sddl.contains("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"));

        let cmds = render_service_hardening_commands(
            WINDOWS_SERVICE_NAME,
            r"C:\Program Files\Vigil\vigil-daemon.exe",
        );
        assert!(cmds.contains("sc.exe failure VigilDaemon"));
        assert!(cmds.contains("sc.exe sdset VigilDaemon"));

        let opts = WindowsBrowserPolicyOptions {
            disable_incognito: true,
            disable_guest_mode: true,
            chromium_force_extension: Some(
                "vigilextid;https://vigil.example.test/updates.xml".to_owned(),
            ),
            firefox_extension_url: Some("https://vigil.example.test/vigil.xpi".to_owned()),
        };
        let reg = render_windows_browser_policies_reg(&opts);
        assert!(reg.contains(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome]"));
        assert!(reg.contains(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]"));
        assert!(reg.contains("\"DnsOverHttpsMode\"=\"off\""));
        assert!(reg.contains("\"BuiltInDnsClientEnabled\"=dword:00000000"));
        assert!(reg.contains("\"IncognitoModeAvailability\"=dword:00000001"));
        assert!(reg.contains("ExtensionInstallForcelist"));

        let ff = render_windows_firefox_policies_json(&opts);
        let parsed: serde_json::Value = serde_json::from_str(&ff).expect("valid firefox json");
        assert_eq!(parsed["policies"]["DNSOverHTTPS"]["Enabled"], false);
        assert_eq!(parsed["policies"]["DNSOverHTTPS"]["Locked"], true);
        assert_eq!(parsed["policies"]["DisablePrivateBrowsing"], true);
        assert_eq!(
            parsed["policies"]["ExtensionSettings"]["vigil@exokomodo.org"]["installation_mode"],
            "force_installed"
        );
    }

    #[test]
    fn every_setting_of_the_linux_templates_is_in_the_windows_ones() {
        use crate::templates::linux_settings;
        use serde_json::Value;

        let opts = WindowsBrowserPolicyOptions::default();
        let reg = render_windows_browser_policies_reg(&opts);
        for (kind, key) in [("chrome", r"Google\Chrome"), ("edge", r"Microsoft\Edge")] {
            let header = format!("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\{key}]\r\n");
            let (_, section) = reg.split_once(&header).expect("section");
            let (section, _) = section.split_once("\r\n\r\n").expect("end");
            for (name, value) in linux_settings(kind) {
                let value = match &value {
                    Value::Bool(on) => format!("dword:{:08x}", u8::from(*on)),
                    Value::Number(number) => format!("dword:{:08x}", number.as_u64().expect("u64")),
                    Value::String(text) => format!("\"{text}\""),
                    // The vendors keep a dictionary as the text of a JSON object.
                    other => format!("\"{}\"", other.to_string().replace('"', "\\\"")),
                };
                let line = format!("\"{name}\"={value}");
                assert!(section.lines().any(|l| l == line), "{kind} lacks {line}");
            }
        }

        let firefox = render_windows_firefox_policies_json(&opts);
        let mut firefox: Value = serde_json::from_str(&firefox).expect("json");
        // The Linux templates do not install the extension.
        if let Some(extensions) = firefox["policies"]["ExtensionSettings"].as_object_mut() {
            extensions.remove("vigil@exokomodo.org");
        }
        for (name, value) in linux_settings("firefox") {
            assert_eq!(firefox["policies"][&name], value, "{name}");
        }
    }

    #[test]
    fn known_answer_wfp_ruleset_fingerprint() {
        let ruleset = WfpRuleset {
            sublayer_guid: "guid".to_owned(),
            sublayer_name: "name".to_owned(),
            sublayer_persistent: true,
            policy_version: 7,
            filters: Vec::new(),
        };
        assert_eq!(
            ruleset.fingerprint(),
            "501f1108b675ffd56a2348776b408c73bb920840eda6dcfa59d6f101e95d6997"
        );
    }

    #[test]
    fn windows_template_and_wfp_validation_reject_malformed_inputs() {
        assert!(
            try_render_service_hardening_commands(
                WINDOWS_SERVICE_NAME,
                r"C:\Program Files\Vigil\vigil-daemon.exe",
            )
            .is_ok()
        );
        for bad_service in ["", "Vigil Daemon", "Vigil&calc", "Vigil\nNext"] {
            assert!(matches!(
                try_render_service_hardening_commands(bad_service, r"C:\Vigil\vigil-daemon.exe"),
                Err(WfpError::InvalidConfig(_))
            ));
        }
        for bad_bin in ["", "C:\\Vigil\\\"bad.exe", "C:\\Vigil\\%PATH%\\vigil.exe"] {
            assert!(matches!(
                try_render_service_hardening_commands(WINDOWS_SERVICE_NAME, bad_bin),
                Err(WfpError::InvalidConfig(_))
            ));
        }
    }
}
