//! What `vigil-daemon status` reports about a running daemon: its service, its DNS proxy, its firewall
//! watchdog and its last heartbeat. Each answer can be "unknown", and is then never shown as healthy.
//! `macos` and `linux_status` make a report of them.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vigil_core::{
    CategoryListState, CategoryReport, ModeratorPublicKey, PolicyBundle, TYPE_A, build_query,
    verify_policy_with_unlisted_sites,
};

use crate::state::{DaemonState, PauseState};

/// Name looked up to see whether the DNS proxy answers. Under `.invalid` (RFC 6761), so that it never
/// resolves and is never a person's lookup.
pub const STATUS_PROBE_NAME: &str = "vigil-status-probe.invalid";

/// How long the DNS proxy may take to answer the status probe.
pub const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// What `vigil-daemon status` found out about the daemon. `None` in any field means unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalStatus {
    /// What the service manager says about the daemon's service: `active` from systemd, the `state`
    /// from launchd, `running` or `stopped` from the Windows service manager, or `not installed`.
    pub service_state: Option<String>,
    /// Whether the local DNS proxy answered a query just now.
    pub dns_proxy_responding: Option<bool>,
    /// Address the DNS query was sent to.
    pub dns_proxy_addr: Option<SocketAddr>,
    /// Whether the daemon found its firewall rules in force at its last check.
    pub firewall_enforced: Option<bool>,
    /// When the server last acknowledged a heartbeat, by the device's wall clock (Unix seconds).
    pub last_heartbeat_ack_at: Option<u64>,
    /// Seconds between that acknowledgment and the time of the report.
    pub last_heartbeat_ack_age_secs: Option<u64>,
    /// What the daemon found out about the denied categories of the policy in force.
    #[serde(default)]
    pub denied_categories: Option<CategoryReport>,
    /// Whether blocking is paused (from a signed grant or offline code).
    #[serde(default)]
    pub pause: PauseState,
}

impl OperationalStatus {
    /// Set when the last heartbeat was acknowledged, and its age at `now`. A time after `now` has no
    /// age that can be trusted, so the age is unknown.
    pub fn set_last_heartbeat_ack(&mut self, acked_at: Option<u64>, now: u64) {
        self.last_heartbeat_ack_at = acked_at;
        self.last_heartbeat_ack_age_secs = acked_at.and_then(|at| now.checked_sub(at));
    }
}

/// The lines `vigil-daemon status` prints about the daemon's operation.
#[must_use]
pub fn render_operational_lines(
    op: &OperationalStatus,
    policy_version: Option<u64>,
) -> Vec<String> {
    const UNKNOWN: &str = "unknown";
    let dns_label = op.dns_proxy_addr.map_or_else(
        || "DNS proxy".to_owned(),
        |addr| format!("DNS proxy ({addr})"),
    );
    let dns = match op.dns_proxy_responding {
        Some(true) => "responding",
        Some(false) => "not responding",
        None => UNKNOWN,
    };
    let firewall = match op.firewall_enforced {
        Some(true) => "rules in force",
        Some(false) => "rules missing or changed",
        None => UNKNOWN,
    };
    let heartbeat = match (op.last_heartbeat_ack_age_secs, op.last_heartbeat_ack_at) {
        (Some(age), _) => format!("{age}s ago"),
        (None, Some(at)) => format!("unknown (recorded at {at}, after the current time)"),
        (None, None) => UNKNOWN.to_owned(),
    };
    let pause = match op.pause {
        PauseState::Unknown => UNKNOWN.to_owned(),
        PauseState::None => "none".to_owned(),
        PauseState::Until(until) => format!("paused until {until}"),
    };
    vec![
        format!(
            "Service: {}",
            op.service_state.as_deref().unwrap_or(UNKNOWN)
        ),
        format!("{dns_label}: {dns}"),
        format!("Firewall watchdog: {firewall}"),
        format!(
            "Policy version: {}",
            policy_version.map_or_else(|| UNKNOWN.to_owned(), |v| v.to_string())
        ),
        format!("Last acknowledged heartbeat: {heartbeat}"),
        format!(
            "Denied categories: {}",
            denied_categories(op.denied_categories.as_ref(), policy_version)
        ),
        format!("Pause: {pause}"),
    ]
}

/// What `report` says about the denied categories, if it is about the policy in force.
fn denied_categories(report: Option<&CategoryReport>, policy_version: Option<u64>) -> String {
    let current = report.filter(|report| Some(report.policy_version) == policy_version);
    let Some(report) = current else {
        return "unknown".to_owned();
    };
    let names = |names: &BTreeSet<String>| names.iter().cloned().collect::<Vec<_>>().join(", ");
    let mut problems = Vec::new();
    if !report.not_blocked.is_empty() {
        problems.push(format!("nothing blocks {}", names(&report.not_blocked)));
    }
    if let Some(incomplete) = report.incomplete.as_ref().filter(|names| !names.is_empty()) {
        let names = names(incomplete);
        problems.push(format!("the list lacks well-known sites for {names}"));
    }
    if !problems.is_empty() {
        return problems.join("; ");
    }
    match (report.list, &report.incomplete) {
        (CategoryListState::NotNamed, _) => "the policy denies none",
        (CategoryListState::InUse, Some(_)) => "the list has the well-known sites of all",
        (CategoryListState::InUse, None) => "all have sites in the list",
        (CategoryListState::Unusable, _) => "unknown, because the list cannot be used",
    }
    .to_owned()
}

/// The active policy in saved daemon state, verified against the moderator key pinned there. `None` when there is no
/// policy or it does not verify.
#[must_use]
pub fn saved_policy(state: &DaemonState) -> Option<PolicyBundle> {
    let key = ModeratorPublicKey::from_base64url(&state.moderator_pk_b64).ok()?;
    let verified = verify_policy_with_unlisted_sites(state.policy.as_ref()?, &key).ok()?;
    Some(verified.policy)
}

/// The version of [`saved_policy`].
#[must_use]
pub fn saved_policy_version(state: &DaemonState) -> Option<u64> {
    saved_policy(state).map(|policy| policy.policy_version)
}

/// Send one DNS query to the proxy at `addr` and wait up to `timeout` for its answer. `None` when the
/// query could not be sent at all.
///
/// The proxy forwards the name to its upstream resolver, so a proxy whose upstream is unreachable does
/// not answer either. The query counts as one lookup in the daemon's counters.
#[must_use]
pub fn probe_dns_proxy(addr: SocketAddr, timeout: Duration) -> Option<bool> {
    let (any, loopback): (SocketAddr, SocketAddr) = if addr.is_ipv4() {
        (
            (Ipv4Addr::UNSPECIFIED, 0).into(),
            (Ipv4Addr::LOCALHOST, addr.port()).into(),
        )
    } else {
        (
            (Ipv6Addr::UNSPECIFIED, 0).into(),
            (Ipv6Addr::LOCALHOST, addr.port()).into(),
        )
    };
    let target = if addr.ip().is_unspecified() {
        loopback
    } else {
        addr
    };
    let socket = UdpSocket::bind(any).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.connect(target).ok()?;
    let id = u16::try_from(std::process::id() & 0xffff).unwrap_or(1);
    let query = build_query(id, STATUS_PROBE_NAME, TYPE_A).ok()?;
    if socket.send(&query).is_err() {
        return Some(false);
    }
    let mut answer = [0u8; 512];
    // A refused or timed-out receive means nobody answered.
    Some(
        socket
            .recv(&mut answer)
            .is_ok_and(|len| len >= 2 && answer[..2] == query[..2]),
    )
}

/// The state that `systemctl is-active` printed, such as `active` or `failed`.
#[must_use]
pub fn parse_systemctl_is_active(stdout: &str) -> Option<String> {
    let state = stdout.lines().next()?.trim();
    (!state.is_empty()).then(|| state.to_owned())
}

/// The `state` in what `launchctl print system/<label>` printed, such as `running`.
#[must_use]
pub fn parse_launchctl_print(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let value = line.trim().strip_prefix("state = ")?.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// The state in what `sc query <service>` printed, such as `running`, or `not installed`.
#[must_use]
pub fn parse_sc_query(stdout: &str) -> Option<String> {
    // 1060 is ERROR_SERVICE_DOES_NOT_EXIST.
    if stdout.contains("FAILED 1060") {
        return Some("not installed".to_owned());
    }
    stdout.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "STATE")
            .then(|| value.split_whitespace().last())
            .flatten()
            .map(str::to_ascii_lowercase)
    })
}

/// Ask the platform's service manager for the state of the daemon's service. `None` when it could not
/// be asked or its answer could not be read.
#[must_use]
pub fn probe_service_state() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("systemctl")
            .args(["is-active", "vigil-daemon"])
            .output()
            .ok()?;
        parse_systemctl_is_active(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(target_os = "macos")]
    {
        let target = format!("system/{}", crate::macos::MACOS_LAUNCHDAEMON_LABEL);
        let output = Command::new("launchctl")
            .args(["print", &target])
            .output()
            .ok()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return stderr
                .contains("Could not find service")
                .then(|| "not loaded".to_owned());
        }
        parse_launchctl_print(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(windows)]
    {
        let output = Command::new("sc")
            .args(["query", crate::windows::WINDOWS_SERVICE_NAME])
            .output()
            .ok()?;
        parse_sc_query(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use vigil_core::{ModeratorKeypair, StarterProfileKind, build_starter_policy, sign_policy};

    fn known() -> OperationalStatus {
        let mut op = OperationalStatus {
            service_state: Some("active".to_owned()),
            dns_proxy_responding: Some(true),
            dns_proxy_addr: Some("127.0.0.1:53".parse().expect("addr")),
            firewall_enforced: Some(true),
            ..OperationalStatus::default()
        };
        op.set_last_heartbeat_ack(Some(1_000), 1_042);
        op.denied_categories = Some(report(&[], Some(&[])));
        op.pause = PauseState::None;
        op
    }

    fn report(not_blocked: &[&str], incomplete: Option<&[&str]>) -> CategoryReport {
        let set = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
        CategoryReport {
            policy_version: 7,
            list: CategoryListState::InUse,
            not_blocked: set(not_blocked),
            incomplete: incomplete.map(set),
        }
    }

    #[test]
    fn denied_categories_are_fine_only_if_a_report_on_this_policy_says_so() {
        let line = |report: &CategoryReport| denied_categories(Some(report), Some(7));
        let mut lacking = report(&["dating"], Some(&["adult", "gambling"]));
        assert_eq!(
            line(&lacking),
            "nothing blocks dating; the list lacks well-known sites for adult, gambling"
        );
        assert_eq!(denied_categories(Some(&lacking), Some(8)), "unknown");
        assert_eq!(denied_categories(Some(&lacking), None), "unknown");
        lacking.not_blocked.clear();
        assert_eq!(
            line(&lacking),
            "the list lacks well-known sites for adult, gambling"
        );
        assert_eq!(line(&report(&[], None)), "all have sites in the list");
        let unusable = CategoryReport {
            list: CategoryListState::Unusable,
            ..report(&[], None)
        };
        assert_eq!(line(&unusable), "unknown, because the list cannot be used");
    }

    #[test]
    fn renders_every_known_field() {
        assert_eq!(
            render_operational_lines(&known(), Some(7)),
            [
                "Service: active",
                "DNS proxy (127.0.0.1:53): responding",
                "Firewall watchdog: rules in force",
                "Policy version: 7",
                "Last acknowledged heartbeat: 42s ago",
                "Denied categories: the list has the well-known sites of all",
                "Pause: none",
            ]
        );
        let mut paused = known();
        paused.pause = PauseState::Until(2_000);
        assert_eq!(
            render_operational_lines(&paused, Some(7))[6],
            "Pause: paused until 2000"
        );
    }

    #[test]
    fn renders_failures_as_failures() {
        let mut op = known();
        op.service_state = Some("failed".to_owned());
        op.dns_proxy_responding = Some(false);
        op.firewall_enforced = Some(false);
        let lines = render_operational_lines(&op, Some(7));
        assert_eq!(lines[0], "Service: failed");
        assert_eq!(lines[1], "DNS proxy (127.0.0.1:53): not responding");
        assert_eq!(lines[2], "Firewall watchdog: rules missing or changed");
    }

    #[test]
    fn renders_every_unknown_field_as_unknown() {
        assert_eq!(
            render_operational_lines(&OperationalStatus::default(), None),
            [
                "Service: unknown",
                "DNS proxy: unknown",
                "Firewall watchdog: unknown",
                "Policy version: unknown",
                "Last acknowledged heartbeat: unknown",
                "Denied categories: unknown",
                "Pause: unknown",
            ]
        );
    }

    #[test]
    fn an_unknown_dns_answer_keeps_the_address() {
        let mut op = known();
        op.dns_proxy_responding = None;
        assert_eq!(
            render_operational_lines(&op, None)[1],
            "DNS proxy (127.0.0.1:53): unknown"
        );
    }

    #[test]
    fn a_heartbeat_acknowledged_in_the_future_has_an_unknown_age() {
        let mut op = OperationalStatus::default();
        op.set_last_heartbeat_ack(Some(2_000), 1_000);
        assert_eq!(op.last_heartbeat_ack_at, Some(2_000));
        assert_eq!(op.last_heartbeat_ack_age_secs, None);
        assert_eq!(
            render_operational_lines(&op, None)[4],
            "Last acknowledged heartbeat: unknown (recorded at 2000, after the current time)"
        );
        op.set_last_heartbeat_ack(None, 1_000);
        assert_eq!(op.last_heartbeat_ack_age_secs, None);
    }

    #[test]
    fn unknown_fields_serialize_as_null_and_old_snapshots_parse() {
        let json = serde_json::to_value(OperationalStatus::default()).expect("json");
        for field in [
            "service_state",
            "dns_proxy_responding",
            "dns_proxy_addr",
            "firewall_enforced",
            "last_heartbeat_ack_at",
            "last_heartbeat_ack_age_secs",
            "denied_categories",
        ] {
            assert!(json[field].is_null(), "{field} should be null");
        }
        let parsed: OperationalStatus = serde_json::from_str("{}").expect("empty object");
        assert_eq!(parsed, OperationalStatus::default());
    }

    #[test]
    fn the_saved_policy_version_is_read_only_when_it_verifies() {
        let moderator = ModeratorKeypair::generate();
        let impostor = ModeratorKeypair::generate();
        let policy = PolicyBundle {
            policy_version: 9,
            ..build_starter_policy(
                StarterProfileKind::Standard,
                "pol",
                "usr_1",
                None,
                1_000,
                10,
            )
        };
        let blank = String::new;
        let mut state = DaemonState::new(
            "dev_1".to_owned(),
            blank(),
            blank(),
            moderator.public_key().to_base64url(),
            blank(),
            vigil_core::ReleaseKeyHolders::from_single_key(moderator.public_key().clone()),
        );
        assert_eq!(saved_policy_version(&state), None);
        state.policy = Some(sign_policy(&policy, &moderator).expect("sign"));
        assert_eq!(saved_policy_version(&state), Some(9));
        state.policy = Some(sign_policy(&policy, &impostor).expect("sign"));
        assert_eq!(saved_policy_version(&state), None);
    }

    /// A resolver on loopback that answers each query with `answer(query)`.
    fn resolver(answer: fn(&[u8]) -> Option<Vec<u8>>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = socket.local_addr().expect("addr");
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                if let Some(reply) = answer(&buf[..len]) {
                    let _ = socket.send_to(&reply, peer);
                }
            }
        });
        addr
    }

    const SHORT: Duration = Duration::from_millis(200);

    #[test]
    fn a_proxy_that_answers_is_responding() {
        let addr = resolver(|query| {
            assert_eq!(
                vigil_core::parse_query(query).expect("query").name,
                STATUS_PROBE_NAME
            );
            Some(vigil_core::build_nxdomain_response(query).expect("answer"))
        });
        assert_eq!(probe_dns_proxy(addr, SHORT), Some(true));
    }

    #[test]
    fn a_proxy_that_is_silent_or_answers_another_query_is_not_responding() {
        assert_eq!(probe_dns_proxy(resolver(|_| None), SHORT), Some(false));
        let wrong_id = resolver(|query| {
            let mut reply = vigil_core::build_nxdomain_response(query).expect("answer");
            reply[0] ^= 0xff;
            Some(reply)
        });
        assert_eq!(probe_dns_proxy(wrong_id, SHORT), Some(false));
    }

    #[test]
    fn nothing_listening_is_not_responding() {
        let addr = UdpSocket::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr");
        assert_eq!(probe_dns_proxy(addr, SHORT), Some(false));
    }

    #[test]
    fn reads_service_states() {
        assert_eq!(
            parse_systemctl_is_active("active\n").as_deref(),
            Some("active")
        );
        assert_eq!(
            parse_systemctl_is_active("failed\n").as_deref(),
            Some("failed")
        );
        assert_eq!(parse_systemctl_is_active(""), None);

        let launchctl = "system/com.exokomodo.vigil.daemon = {\n\tactive count = 1\n\tpath = /Library/LaunchDaemons/com.exokomodo.vigil.daemon.plist\n\tstate = running\n\n\tprogram = /bin/sh\n";
        assert_eq!(parse_launchctl_print(launchctl).as_deref(), Some("running"));
        assert_eq!(parse_launchctl_print("nothing useful"), None);

        let sc = "\r\nSERVICE_NAME: VigilDaemon\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        STATE              : 4  RUNNING\r\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\r\n";
        assert_eq!(parse_sc_query(sc).as_deref(), Some("running"));
        assert_eq!(
            parse_sc_query(
                "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n"
            )
            .as_deref(),
            Some("not installed")
        );
        assert_eq!(parse_sc_query("Access is denied."), None);
    }
}
