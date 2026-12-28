//! Counting connections to addresses that no allowed DNS answer named, and telling the ally how many there were.

use std::net::IpAddr;

use uuid::Uuid;
use vigil_core::{
    TamperEventKind, TelemetryEvent, TelemetrySeverity, UnnamedConnections, is_public,
};

use super::DaemonAgent;
use crate::connection_watch::{ConnectionCount, ConnectionWatch, CountReport};
use crate::firewall::FirewallBackend;

/// The parts of [`DaemonAgent`] that count connections.
pub(super) struct Connections {
    watch: ConnectionWatch,
    /// Not reported yet.
    pub(super) count: ConnectionCount,
    /// Whether the server's last answer said that it reads reports about them.
    pub(super) server_reads: bool,
    /// The server, if its URL has an address in place of a name.
    server: Option<IpAddr>,
    /// Seconds from the last save of the daemon before this one to the start, until it is noted.
    unwatched_before_start: Option<u64>,
}

impl Connections {
    pub(super) fn new(firewall: &dyn FirewallBackend, daemon_user: &str, server_url: &str) -> Self {
        let host = reqwest::Url::parse(server_url).ok();
        let host = host.as_ref().and_then(reqwest::Url::host_str);
        Self {
            watch: ConnectionWatch::new(firewall, daemon_user),
            count: ConnectionCount::default(),
            server_reads: false,
            server: host.and_then(|host| host.trim_matches(['[', ']']).parse().ok()),
            unwatched_before_start: None,
        }
    }
}

impl DaemonAgent {
    /// Go on with the `count` that was saved at `saved_at`.
    pub(super) fn resume_connections(&mut self, count: ConnectionCount, saved_at: u64, now: u64) {
        self.connections.count = count;
        // If the clock was set back meanwhile, nobody knows how long it was.
        self.connections.unwatched_before_start =
            Some(now.checked_sub(saved_at).unwrap_or(u64::MAX));
    }

    /// Say once after the start, before the first checkpoint, how long the computer has been on. The time in which it
    /// was on and no daemon ran is reported as time in which nobody counted connections.
    pub fn note_unwatched_before_start(&mut self, computer_up_secs: Option<u64>) {
        if let Some(secs) = self.connections.unwatched_before_start.take() {
            // Without either, there is no telling how long it was.
            let most = computer_up_secs.unwrap_or(if secs == u64::MAX { 0 } else { secs });
            self.connections.count.miss(secs.min(most));
        }
    }

    /// As [`Self::look_at_connections`], if the last look is a minute old.
    pub(super) fn look_at_connections_if_due(&mut self, uptime: u64) -> bool {
        self.connections.watch.is_due(uptime) && self.look_at_connections(uptime)
    }

    /// Look before a heartbeat, and let it carry the report that is due.
    pub(super) fn count_connections(&mut self, uptime: u64) {
        self.look_at_connections(uptime);
        self.report_connections();
    }

    /// Count the connections since the last look, at `uptime` by the monotonic clock. A pause changes nothing about it.
    /// Returns whether there is something to save.
    fn look_at_connections(&mut self, uptime: u64) -> bool {
        if self.released {
            return false;
        }
        let (server, proxy) = (self.connections.server, &self.dns_proxy);
        let is_explained = |address: IpAddr| {
            !is_public(address) || Some(address) == server || proxy.has_named(address)
        };
        let Some(found) = self.connections.watch.look(uptime, is_explained) else {
            return false;
        };
        let now = self.clock.high_water_unix_ts();
        let was_failing = self.connections.count.is_failing();
        let changed = self.connections.count.add(&found, now);
        if let Some(err) = found.failure.as_ref().filter(|_| !was_failing) {
            tracing::warn!(error = %err, "could not record connections, so their number is unknown");
        }
        if found.was_changed {
            self.queue_connection_event(
                TelemetrySeverity::HighTamper,
                TamperEventKind::FirewallRuleTamper,
                serde_json::json!({
                    "target": "inet vigil_connections",
                    "reason": "The rules that count connections were removed or changed",
                    "reapplied": found.failure.is_none(),
                }),
            );
        }
        changed || found.was_changed
    }

    /// Queue the report that is due, if the server knows it. Until then the count goes on.
    fn report_connections(&mut self) {
        let waits = self.connections.unwatched_before_start.is_some();
        if !self.connections.server_reads || waits {
            return;
        }
        let now = self.clock.high_water_unix_ts();
        let metadata = match self.connections.count.take_report(now) {
            Some(CountReport::Numbers(report)) => serde_json::json!(report),
            Some(CountReport::Unknown) => serde_json::json!({}),
            None => return,
        };
        let kind = TamperEventKind::UnnamedConnections;
        self.queue_connection_event(kind.report_rule().min_severity, kind, metadata);
    }

    fn queue_connection_event(
        &mut self,
        severity: TelemetrySeverity,
        kind: TamperEventKind,
        metadata: serde_json::Value,
    ) {
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: self.clock.high_water_unix_ts(),
            severity,
            kind,
            metadata,
        });
    }

    /// The connections since the last report that no allowed DNS answer explains. `None` if that is unknown.
    #[must_use]
    pub fn unnamed_connections(&self) -> Option<&UnnamedConnections> {
        self.connections.count.so_far()
    }
}
