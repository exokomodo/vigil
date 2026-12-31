//! Keeping the lookups of a Mac at the proxy, and telling the ally when they went elsewhere.

use uuid::Uuid;
use vigil_core::{TamperEventKind, TelemetryEvent, TelemetrySeverity};

use super::{DaemonAgent, DaemonError};
use crate::mac_dns::{DnsLook, MacDns};

/// What [`DaemonAgent`] knows about the DNS settings of the system.
#[derive(Default)]
pub(super) struct SystemDns {
    /// `None` on a system whose settings the daemon does not change.
    settings: Option<MacDns>,
    /// Whether every lookup came to the proxy at the last look.
    is_enforced: bool,
    /// Whether the last report says that some do not, and nothing has changed about that.
    is_reported: bool,
    /// Whether a change was reported since the last heartbeat, which is once for each.
    change_is_reported: bool,
    /// How many services were changed since that report.
    unreported_changes: usize,
}

impl SystemDns {
    /// Whether the lookups come to the proxy, as far as the daemon sees to that.
    pub(super) const fn is_enforced(&self) -> bool {
        self.settings.is_none() || self.is_enforced
    }
}

impl DaemonAgent {
    /// Send the lookups of the system to the proxy as long as there is a policy, and give them back after a release.
    pub fn keep_system_dns(&mut self, settings: MacDns) {
        self.system_dns.settings = Some(settings);
    }

    /// Put back what was changed about the lookups of the system. The look before a heartbeat is a thorough one. Returns
    /// whether there is something to save.
    pub(super) fn look_at_system_dns(&mut self, before_heartbeat: bool) -> bool {
        if self.released || self.active_policy.is_none() {
            return false;
        }
        let dns = &mut self.system_dns;
        let Some(settings) = &mut dns.settings else {
            return false;
        };
        let result = settings.enforce(before_heartbeat);
        let changed = result.as_ref().map_or(0, |look| look.changed);
        let tells_change = changed > 0 && !dns.change_is_reported;
        dns.unreported_changes += changed;
        if before_heartbeat {
            dns.change_is_reported = false;
        }
        let mut reports = Vec::new();
        if dns.unreported_changes > 0 && (before_heartbeat || tells_change) {
            let services = std::mem::take(&mut dns.unreported_changes);
            dns.change_is_reported = !before_heartbeat;
            reports.push(serde_json::json!({
                "reason": "The DNS settings were changed, and set again",
                "services": services,
            }));
        }
        let problem = match &result {
            // macOS has not followed yet, so the next look tells.
            Ok(look) if look.not_set == 0 && look.elsewhere.is_none() => None,
            Ok(look) => Some((!look.is_enforced()).then(|| {
                serde_json::json!({
                    "reason": "Some lookups do not go to Vigil",
                    "services": look.not_set,
                    "other_resolvers": look.elsewhere,
                })
            })),
            Err(err) => Some(Some(serde_json::json!({
                "reason": "The DNS settings could not be checked",
                "error": err.to_string(),
            }))),
        };
        dns.is_enforced = result.as_ref().is_ok_and(DnsLook::is_enforced);
        if let Some(problem) = problem {
            let was_reported = std::mem::replace(&mut dns.is_reported, problem.is_some());
            if !was_reported {
                reports.extend(problem);
            }
        }
        if let Err(err) = result {
            tracing::error!(error = %err, "could not check the DNS settings");
        }
        let any = !reports.is_empty();
        let ts = self.clock.high_water_unix_ts();
        for mut metadata in reports {
            metadata["target"] = "DNS settings of macOS".into();
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::FirewallRuleTamper,
                metadata,
            });
        }
        any
    }

    /// Give the system its earlier DNS servers back. Only after a release or a finished exit.
    pub(super) fn restore_system_dns(&mut self) -> Result<(), DaemonError> {
        match &mut self.system_dns.settings {
            Some(settings) if self.released => Ok(settings.restore()?),
            _ => Ok(()),
        }
    }
}
