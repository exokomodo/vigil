//! Connections to addresses that no DNS answer named. The ally gets their number once a day.

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};

const DAY_SECS: u64 = 24 * 3_600;

/// The count that is not reported yet. The device keeps it across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnnamedConnections {
    #[serde(default)]
    connections: u64,
    #[serde(default)]
    udp: u64,
    /// When the count began. `None` before the first call.
    #[serde(default)]
    since: Option<u64>,
}

/// The metadata of `UNNAMED_CONNECTIONS`. It has numbers only: no address and no app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnnamedConnectionsReport {
    /// Over TCP.
    pub connections: u64,
    /// UDP flows. They have a number of their own, because calls between two phones are among them.
    pub udp: u64,
    /// The whole days that the number is for. More than one if the device was off.
    pub days: u64,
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
    /// Add those since the last call. Returns what to report now: once a day, and also if there were none, so that a
    /// device that does not count is not taken for one without any.
    pub fn add(
        &mut self,
        connections: u64,
        udp: u64,
        now: u64,
    ) -> Option<UnnamedConnectionsReport> {
        self.connections = self.connections.saturating_add(connections);
        self.udp = self.udp.saturating_add(udp);
        // A clock that was put right can be behind.
        let since = self.since.map_or(now, |since| since.min(now));
        self.since = Some(since);
        let days = (now - since) / DAY_SECS;
        (days > 0).then(|| {
            self.since = Some(now);
            UnnamedConnectionsReport {
                connections: std::mem::take(&mut self.connections),
                udp: std::mem::take(&mut self.udp),
                days,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn a_day_gives_one_number() {
        let mut state = UnnamedConnections::default();
        let mut add = |connections, now| {
            // Each number is kept apart.
            let report = state.add(connections, 10 * connections, now);
            // As a restart does.
            let saved = serde_json::to_string(&state).expect("json");
            state = serde_json::from_str(&saved).expect("state");
            report.map(|report| {
                assert_eq!(report.udp, 10 * report.connections);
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
        assert_eq!(state.add(2, 0, T0), None);
        assert_eq!(state.add(1, 0, 100), None);
        let report = state.add(0, 0, 100 + DAY_SECS).expect("a day later");
        assert_eq!(report.connections, 3);
    }

    #[test]
    fn the_server_accepts_the_reports_at_their_severity() {
        let report = UnnamedConnectionsReport {
            connections: 1,
            udp: 1,
            days: 1,
        };
        let rule = report.kind().report_rule();
        assert!(rule.device_may_report);
        assert_eq!(report.severity(), rule.min_severity);
    }
}
