//! Connections without a site name that can be read, and those to addresses that no DNS answer named. The ally gets
//! numbers once a day.

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::tcp_relay::{Greeting, read_first_bytes};

const DAY_SECS: u64 = 24 * 3_600;

/// Shorter times without counting are not reported. Every start of a computer has a few seconds of them.
const MISSED_SECS_TO_REPORT: u64 = 5 * 60;

/// Why nobody can say which site a connection is for.
///
/// No rule for a site can decide on such a connection. The rules for addresses and ports do, and the setting for QUIC. The
/// signed policy has no setting that blocks the others, so they are allowed with this mark, which a caller has to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnnamedReason {
    /// There is no name in what was read, or nothing was read.
    NoName,
    /// It begins like a TLS greeting and cannot be read.
    Unreadable,
}

impl UnnamedReason {
    /// The reason for a TCP connection to `port` that starts with `received`, in which nobody found a site name.
    #[must_use]
    pub fn of_tcp(port: u16, received: &[u8]) -> Self {
        // Only a TLS greeting: the caller may have given a part from the middle of a connection.
        let is_tls = received.first() == Some(&0x16);
        if is_tls && read_first_bytes(port, received) == Greeting::Unreadable {
            Self::Unreadable
        } else {
            Self::NoName
        }
    }
}

/// The count that is not reported yet. The device keeps it across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnnamedConnections {
    #[serde(default)]
    connections: u64,
    #[serde(default)]
    udp: u64,
    /// `None` until a caller gives a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unreadable: Option<u64>,
    /// When the count began. `None` before the first call.
    #[serde(default)]
    since: Option<u64>,
    /// Seconds in which connections could be made and nobody counted them.
    #[serde(default, skip_serializing_if = "is_zero")]
    missed_secs: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // `serde` asks for a reference.
const fn is_zero(secs: &u64) -> bool {
    *secs == 0
}

/// The metadata of `UNNAMED_CONNECTIONS`. It has numbers only: no address and no app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnnamedConnectionsReport {
    /// Over TCP.
    pub connections: u64,
    /// UDP flows. They have a number of their own, because calls between two phones are among them.
    pub udp: u64,
    /// TCP connections to public addresses that the device ended because their start could not be read. `None` if it
    /// did not count them, which is not 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<u64>,
    /// The whole days that the number is for. More than one if the device was off.
    pub days: u64,
    /// For how many seconds of that time the device could not count, if it was five minutes or more. There may have been
    /// more connections then. Left out by a client that does not measure it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_counted_secs: Option<u64>,
}

impl UnnamedConnectionsReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub const fn kind(self) -> TamperEventKind {
        TamperEventKind::UnnamedConnections
    }

    /// How severe it is. Some apps do this on their own, so it alerts nobody.
    #[must_use]
    pub const fn severity(self) -> TelemetrySeverity {
        TelemetrySeverity::Info
    }
}

impl UnnamedConnections {
    /// The TCP connections since [`Self::since`].
    #[must_use]
    pub const fn connections(&self) -> u64 {
        self.connections
    }

    /// The UDP flows since [`Self::since`].
    #[must_use]
    pub const fn udp(&self) -> u64 {
        self.udp
    }

    /// When the count began. `None` if it has not.
    #[must_use]
    pub const fn since(&self) -> Option<u64> {
        self.since
    }

    /// For how many seconds since then nobody counted, if that is long enough to be reported.
    #[must_use]
    pub fn not_counted_secs(&self) -> Option<u64> {
        (self.missed_secs >= MISSED_SECS_TO_REPORT).then_some(self.missed_secs)
    }

    /// Nobody counted for `secs`.
    pub const fn miss(&mut self, secs: u64) {
        self.missed_secs = self.missed_secs.saturating_add(secs);
    }

    /// Add those since the last call. Returns what to report now, as [`Self::take_report`] does.
    pub fn add(
        &mut self,
        connections: u64,
        udp: u64,
        unreadable: Option<u64>,
        now: u64,
    ) -> Option<UnnamedConnectionsReport> {
        self.count(connections, udp, unreadable, now);
        self.take_report(now)
    }

    /// Add those since the last call, for a later report.
    pub fn count(&mut self, connections: u64, udp: u64, unreadable: Option<u64>, now: u64) {
        self.connections = self.connections.saturating_add(connections);
        self.udp = self.udp.saturating_add(udp);
        if let Some(more) = unreadable {
            self.unreadable = Some(self.unreadable.unwrap_or(0).saturating_add(more));
        }
        // A clock that was put right can be behind.
        self.since = Some(self.since.map_or(now, |since| since.min(now)));
    }

    /// What to report now, after which the count begins again: once a day, and also if there were none, so that a device
    /// that does not count is not taken for one without any.
    pub fn take_report(&mut self, now: u64) -> Option<UnnamedConnectionsReport> {
        let days = now.saturating_sub(self.since?) / DAY_SECS;
        if days == 0 {
            return None;
        }
        let report = UnnamedConnectionsReport {
            connections: self.connections,
            udp: self.udp,
            unreadable: self.unreadable,
            days,
            not_counted_secs: self.not_counted_secs(),
        };
        *self = Self {
            since: Some(now),
            ..Self::default()
        };
        Some(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::{build_test_client_hello_handshake, wrap_tls_records};

    const T0: u64 = 1_800_000_000;

    #[test]
    fn a_day_gives_one_number() {
        let mut state = UnnamedConnections::default();
        let mut add = |connections, now| {
            // Each number is kept apart.
            let report = state.add(connections, 10 * connections, Some(100 * connections), now);
            // As a restart does.
            let saved = serde_json::to_string(&state).expect("json");
            state = serde_json::from_str(&saved).expect("state");
            report.map(|report| {
                assert_eq!(report.udp, 10 * report.connections);
                assert_eq!(report.unreadable, Some(100 * report.connections));
                (report.connections, report.days)
            })
        };
        assert_eq!(add(2, T0), None);
        assert_eq!(add(3, T0 + DAY_SECS - 1), None);
        assert_eq!(add(1, T0 + DAY_SECS), Some((6, 1)));
        assert_eq!(add(0, T0 + DAY_SECS + 1), None);
        assert_eq!(add(0, T0 + 2 * DAY_SECS), Some((0, 1)));
        assert_eq!(add(4, T0 + 5 * DAY_SECS + 9), Some((4, 3)));
    }

    #[test]
    fn a_clock_that_goes_back_loses_nothing() {
        let mut state = UnnamedConnections::default();
        assert_eq!(state.add(2, 0, None, T0), None);
        assert_eq!(state.add(1, 0, None, 100), None);
        let report = state.add(0, 0, None, 100 + DAY_SECS).expect("a day later");
        assert_eq!(report.connections, 3);
    }

    #[test]
    fn a_number_that_nobody_gave_is_left_out_and_not_zero() {
        // As a version from before that number saved it.
        let before = format!(r#"{{"connections":2,"udp":3,"since":{T0}}}"#);
        let mut state: UnnamedConnections = serde_json::from_str(&before).expect("state");
        assert_eq!(serde_json::to_string(&state).expect("json"), before);
        let report = state.add(0, 0, None, T0 + DAY_SECS).expect("a day later");
        let text = serde_json::to_string(&report).expect("json");
        assert_eq!(text, r#"{"connections":2,"udp":3,"days":1}"#);

        state.add(0, 0, Some(0), T0 + DAY_SECS);
        state.add(0, 0, None, T0 + DAY_SECS);
        let report = state.add(0, 0, None, T0 + 2 * DAY_SECS);
        assert_eq!(report.expect("a day later").unreadable, Some(0));
    }

    #[test]
    fn a_greeting_that_cannot_be_read_is_told_from_one_without_a_name() {
        let hello = |name| wrap_tls_records(&build_test_client_hello_handshake(name), 100);
        let whole = hello(None);
        let mut damaged = whole.clone();
        // The length of the session ID, which now goes past the end.
        damaged[5 + 4 + 34] = 0xFF;
        for port in [443, 8443, 80] {
            for (received, reason) in [
                (&whole[..], UnnamedReason::NoName),
                (&damaged, UnnamedReason::Unreadable),
                (&[0x16, 9, 9, 0, 1, 1], UnnamedReason::Unreadable),
                (b"SSH-2.0-x", UnnamedReason::NoName),
                (&[0x17, 3, 3, 0, 1, 1], UnnamedReason::NoName),
                (b"", UnnamedReason::NoName),
            ] {
                assert_eq!(UnnamedReason::of_tcp(port, received), reason, "{port}");
            }
        }
    }

    #[test]
    fn a_report_says_for_how_long_nobody_counted() {
        for (missed, said) in [(299, None), (300, Some(300))] {
            let mut state = UnnamedConnections::default();
            assert_eq!(state.add(0, 0, None, T0), None);
            state.miss(missed - 1);
            state.miss(1);
            let saved = serde_json::to_string(&state).expect("json");
            state = serde_json::from_str(&saved).expect("state");
            let report = state.add(0, 0, None, T0 + DAY_SECS).expect("a day later");
            assert_eq!(report.not_counted_secs, said);
            let next = state
                .add(0, 0, None, T0 + 2 * DAY_SECS)
                .expect("two days later");
            assert_eq!(next.not_counted_secs, None);
        }
    }

    #[test]
    fn a_state_and_a_report_from_before_it_was_measured_stay_as_they_were() {
        let state = r#"{"connections":1,"udp":2,"since":3}"#;
        let read: UnnamedConnections = serde_json::from_str(state).expect("state");
        assert_eq!(serde_json::to_string(&read).expect("json"), state);
        let report = r#"{"connections":1,"udp":2,"days":3}"#;
        let read: UnnamedConnectionsReport = serde_json::from_str(report).expect("report");
        assert_eq!(serde_json::to_string(&read).expect("json"), report);
    }

    #[test]
    fn the_server_accepts_the_reports_at_their_severity() {
        let report = UnnamedConnectionsReport {
            connections: 1,
            udp: 1,
            unreadable: Some(1),
            days: 1,
            not_counted_secs: None,
        };
        let rule = report.kind().report_rule();
        assert!(rule.device_may_report);
        assert_eq!(report.severity(), rule.min_severity);
    }
}
