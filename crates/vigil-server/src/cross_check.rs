//! Cross-checks of the signals that the server stores for each device. A disagreement is kept as a finding,
//! attached to the silent period of the gap ledger that it helps explain.

use serde::{Deserialize, Serialize};
use vigil_core::PolicyBundle;
use vigil_core::cross_check::evaluate;

use crate::AppState;
use crate::db::DbError;

/// Most findings without a silent period in one page of the gap ledger.
pub const UNATTACHED_LIMIT: usize = 100;

/// A stored finding. It holds labels and times only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCheckFinding {
    /// Position in the list of findings.
    pub id: u64,
    /// The device whose signals disagree.
    pub device_id: String,
    /// The silent period that it helps explain.
    pub gap_id: Option<u64>,
    /// The rule, as [`vigil_core::FindingRule::as_str`] names it. Kept as stored, so a name from a newer
    /// server is not lost.
    pub rule: String,
    /// The version of the rules that found it.
    pub rules_version: u32,
    /// `low`, `medium` or `high`, as stored.
    pub confidence: String,
    /// Start of the time it is about.
    pub started_at: u64,
    /// End of that time.
    pub ended_at: u64,
    /// When the server found it.
    pub detected_at: u64,
}

/// Compare the signals of every enrolled device and store what disagrees. Returns how many findings are new.
///
/// # Errors
///
/// Returns [`DbError`] if a query or insert fails.
pub fn sweep(state: &AppState) -> Result<usize, DbError> {
    let now = state.clock.now_unix_ts();
    let rules = &state.cross_check_rules;
    let since = now.saturating_sub(rules.lookback_secs());
    let mut added = 0;
    for device in state.db.list_devices(None)? {
        if device.unenrolled_at.is_some() {
            continue;
        }
        // ponytail: uses the current policy, not the one in force at the time of the signals. Keep the
        // policy version in each heartbeat's row if a changed policy causes wrong findings.
        let analysis_required = state
            .db
            .get_latest_policy(&device.user_id, Some(&device.id))?
            .and_then(|p| serde_json::from_str::<PolicyBundle>(&p.payload_jcs).ok())
            .is_some_and(|p| p.local_ai.enabled);
        let timeline = state
            .db
            .cross_check_timeline(&device.id, since, analysis_required)?;
        let findings = evaluate(&timeline, rules);
        added += state
            .db
            .record_findings(&device.id, &findings, rules.version, now)?;
    }
    Ok(added)
}
