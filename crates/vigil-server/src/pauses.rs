//! For how long a grant or an offline code relaxed something on a device. It never relaxes reporting.

use serde::{Deserialize, Serialize};
use vigil_core::{GrantScope, OfflineAction};

use crate::gaps::{Gap, GapCover, GapGrant, Period, covered_secs};

/// What an offline code for a release was called. Earlier versions of the daemon report it.
const OFFLINE_RELEASE: &str = "clean_unenroll";

/// The time that grants and offline codes gave a user's devices within a window. Overlapping ones on the
/// same device count once, and the devices are added up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseSummary {
    /// Seconds in which a grant or an offline code allowed all domains.
    pub paused_sec: u64,
    /// Seconds of travel windows.
    pub travel_sec: u64,
    /// Grants and offline codes that are in neither number because this server cannot read what they did.
    pub unreadable_count: u64,
}

/// The pauses and travel windows that run on a user's devices, for the console.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunningPauses {
    /// Those that this server can read, also ones that the device refused or did not fetch.
    pub pauses: Vec<RunningPause>,
    /// Devices for which a grant or an offline code may run that this server cannot read.
    pub unreadable_device_ids: Vec<String>,
}

/// A pause or travel window that has begun and is not over. Whether the device is paused also depends on what
/// the device did with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunningPause {
    /// The device.
    pub device_id: String,
    /// What it relaxes.
    pub kind: GapCover,
    /// When it ends.
    pub until: u64,
    /// The grant behind it. `None` for an offline code, which the device reported as used.
    pub given: Option<GivenPause>,
}

/// Where a running pause came from, and what the device did with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GivenPause {
    /// Name of the moderator who signed it.
    pub by_name: String,
    /// Whether they have a role that may act for the user now. Without one, the server neither hands the grant
    /// out nor counts it as a travel window.
    pub issuer_may_act: bool,
    /// Whether it answered an access request.
    pub answered_request: bool,
    /// When the device first fetched it, if this server saw it.
    pub fetched_at: Option<u64>,
    /// When the device reported that it does not apply it.
    pub refused_at: Option<u64>,
}

/// The time in which one grant or offline code applied to a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Relaxation {
    pub device_id: String,
    /// `None` for an offline code.
    pub grant_id: Option<String>,
    pub kind: GapCover,
    pub period: Period,
}

/// What a grant with this scope covers, or `None` if it leaves both filtering as a whole and the
/// dead-man's switch alone.
pub(crate) const fn cover_of(scope: &GrantScope) -> Option<GapCover> {
    match scope {
        GrantScope::TravelWindow => Some(GapCover::TravelWindow),
        GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => Some(GapCover::Pause),
        GrantScope::AllowDomain(_) | GrantScope::AllowApp(_) | GrantScope::Unenroll => None,
    }
}

/// How long the offline code in the metadata of an `OFFLINE_UNLOCK_USED` event pauses filtering: 0 for a
/// release, `None` if the metadata does not say.
pub(crate) fn offline_pause_secs(metadata_json: &str) -> Option<u64> {
    let metadata: serde_json::Value = serde_json::from_str(metadata_json).ok()?;
    let action = metadata.get("action")?.as_str()?;
    if action == OFFLINE_RELEASE {
        return Some(0);
    }
    let action: OfflineAction = action.parse().ok()?;
    Some(action.pause().0)
}

/// When an offline code was used that was reported at `received_at`. The device's clock can be wrong, so
/// its `event_ts` counts only within the time in which the report can have come about.
pub(crate) fn offline_use_at(event_ts: u64, previous_report_at: u64, received_at: u64) -> u64 {
    event_ts.max(previous_report_at).min(received_at)
}

/// How much of `within` the periods cover together.
fn union_secs(mut periods: Vec<Period>, within: Period) -> u64 {
    periods.sort_unstable();
    let mut end = 0;
    for (from, to) in &mut periods {
        *from = end.max(*from);
        end = end.max(*to);
    }
    covered_secs(&periods, within)
}

pub(crate) fn summarize(
    relaxations: &[Relaxation],
    unreadable_count: u64,
    within: Period,
) -> PauseSummary {
    let mut devices: Vec<&str> = relaxations.iter().map(|r| r.device_id.as_str()).collect();
    devices.sort_unstable();
    devices.dedup();
    let total = |kind| {
        devices
            .iter()
            .map(|device| {
                let periods = relaxations
                    .iter()
                    .filter(|r| r.device_id == *device && r.kind == kind)
                    .map(|r| r.period)
                    .collect();
                union_secs(periods, within)
            })
            .sum()
    };
    PauseSummary {
        paused_sec: total(GapCover::Pause),
        travel_sec: total(GapCover::TravelWindow),
        unreadable_count,
    }
}

/// The grants and offline codes that applied during a part of `gap`.
pub(crate) fn grants_during(relaxations: &[Relaxation], gap: &Gap) -> Vec<GapGrant> {
    let within = (
        gap.started_at,
        gap.started_at.saturating_add(gap.duration_sec),
    );
    relaxations
        .iter()
        .filter(|r| r.device_id == gap.device_id)
        .map(|r| GapGrant {
            kind: r.kind,
            grant_id: r.grant_id.clone(),
            covered_sec: covered_secs(&[r.period], within),
        })
        .filter(|grant| grant.covered_sec > 0)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relaxation(device: &str, kind: GapCover, period: Period) -> Relaxation {
        Relaxation {
            device_id: device.to_owned(),
            grant_id: None,
            kind,
            period,
        }
    }

    #[test]
    fn overlapping_periods_count_once() {
        for (periods, secs) in [
            (vec![], 0),
            (vec![(10, 20), (10, 20)], 10),
            (vec![(30, 50), (10, 40)], 40),
            (vec![(10, 90), (20, 30), (40, 50)], 80),
            (vec![(10, 20), (20, 30), (40, 50)], 30),
            (vec![(0, 15), (85, 500)], 20),
        ] {
            assert_eq!(union_secs(periods.clone(), (10, 100)), secs, "{periods:?}");
        }
    }

    #[test]
    fn devices_are_added_up_and_travel_is_kept_apart() {
        let relaxations = [
            relaxation("laptop", GapCover::Pause, (10, 30)),
            relaxation("phone", GapCover::Pause, (10, 30)),
            relaxation("laptop", GapCover::Pause, (20, 40)),
            relaxation("laptop", GapCover::TravelWindow, (0, 100)),
        ];
        assert_eq!(
            summarize(&relaxations, 2, (0, 50)),
            PauseSummary {
                paused_sec: 50,
                travel_sec: 50,
                unreadable_count: 2,
            }
        );
    }

    #[test]
    fn the_length_of_an_offline_pause_comes_from_the_reported_action() {
        for (metadata, secs) in [
            (r#"{"action":"captive_15m"}"#, Some(900)),
            (r#"{"action":"pause_1h"}"#, Some(3_600)),
            (r#"{"action":"pause_24h"}"#, Some(86_400)),
            (r#"{"action":"allow_temp_network"}"#, Some(3_600)),
            (r#"{"action":"clean_unenroll"}"#, Some(0)),
            (r#"{"action":"pause_1y"}"#, None),
            (r#"{"action":7}"#, None),
            ("{}", None),
            ("not json", None),
        ] {
            assert_eq!(offline_pause_secs(metadata), secs, "{metadata}");
        }
    }

    #[test]
    fn a_device_cannot_move_a_pause_out_of_the_time_since_its_last_report() {
        assert_eq!(offline_use_at(150, 100, 200), 150);
        assert_eq!(offline_use_at(0, 100, 200), 100);
        assert_eq!(offline_use_at(u64::MAX, 100, 200), 200);
    }
}
