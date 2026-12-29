//! Keeps what the browser extension recognised until the server has it, if the rules in force ask for that.

use super::DaemonAgent;
use crate::browser_findings::BrowserFinding;
use crate::extension_watch::ExtensionLook;

impl DaemonAgent {
    /// Whether the rules in force ask for findings. A pause changes nothing about it.
    pub(super) fn wants_findings(&self) -> bool {
        let policy = self.active_policy.as_ref();
        !self.released && !self.unenrolled && policy.is_some_and(|policy| policy.local_ai.enabled)
    }

    /// Queue what the extension found, and save it. Without rules that ask for it, nothing is kept. What cannot be saved
    /// stays in memory, and the next [`Self::checkpoint`] tries again.
    pub fn take_finding(&mut self, found: BrowserFinding, monotonic_secs: u64, wall_unix_ts: u64) {
        if !self.wants_findings() {
            return;
        }
        let now = self.clock.peek(monotonic_secs, wall_unix_ts).trusted_now();
        let Some(finding) = self.recent_findings.take(found, now) else {
            return;
        };
        self.pending_events.push(finding.to_telemetry_event());
        self.usage_unsaved |= !self.save(false);
    }

    /// Note which browsers report findings. `look` is `None` if browsers cannot connect to this daemon.
    pub fn follow_findings(&mut self, look: Option<&ExtensionLook>) {
        self.analysis_watch.update(self.wants_findings(), look);
    }
}
