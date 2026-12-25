//! The gap ledger: what counts as silence, and what the server can say about its cause.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use vigil_core::{MAX_HEARTBEAT_INTERVAL_SECS, PolicyBundle};

use crate::AppState;
use crate::api::{
    ApiError, USER_SUMMARY_LIMIT, authenticate_moderator, authenticate_user,
    enforce_user_rate_limit, ensure_moderator_assigned, record_view,
};
use crate::cross_check::CrossCheckFinding;
use crate::db::RecordKind;

/// Longest delay of a heartbeat that does not count as silence, in seconds.
const MAX_LATENESS_SECS: u64 = 60;

/// Closed gaps on one page of the list.
const PAGE_SIZE: usize = 100;

/// What a row of the ledger records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    /// An expected heartbeat did not arrive in time.
    Silence,
    /// A heartbeat arrived in time, but sequence numbers before it are missing.
    Sequence,
}

impl GapKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Silence => "silence",
            Self::Sequence => "sequence",
        }
    }

    pub(crate) fn parse(text: &str) -> Self {
        if text == "sequence" {
            Self::Sequence
        } else {
            Self::Silence
        }
    }
}

/// The best explanation the evidence supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapCause {
    /// The evidence is missing or contradicts itself, or the gap is still open.
    Unknown,
    /// While this server was running, the device was never overdue.
    ServerDown,
    /// The device reports a lower uptime than before.
    Restarted,
    /// The uptime that the device reports grew by less than the time that passed.
    StoppedOrAsleep,
    /// The device reports that it kept running.
    Disconnected,
    /// As [`Self::Disconnected`], and a travel window covered all of it.
    TravelWindow,
    /// As [`Self::Disconnected`], and a pause of filtering covered all of it.
    Pause,
    /// The device sent a signed journal that covers the gap without a break: it was running but could
    /// not reach this server. Set when the journal is verified, never by [`classify`].
    OfflineJournalIntact,
}

impl GapCause {
    const ALL: [Self; 8] = [
        Self::Unknown,
        Self::ServerDown,
        Self::Restarted,
        Self::StoppedOrAsleep,
        Self::Disconnected,
        Self::TravelWindow,
        Self::Pause,
        Self::OfflineJournalIntact,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::ServerDown => "server_down",
            Self::Restarted => "restarted",
            Self::StoppedOrAsleep => "stopped_or_asleep",
            Self::Disconnected => "disconnected",
            Self::TravelWindow => "travel_window",
            Self::Pause => "pause",
            Self::OfflineJournalIntact => "offline_journal_intact",
        }
    }

    pub(crate) fn parse(text: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|cause| cause.as_str() == text)
            .unwrap_or(Self::Unknown)
    }
}

/// What a grant or an offline code relaxed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapCover {
    /// A `travel_window` grant.
    TravelWindow,
    /// A `pause_filtering` or `captive_portal_bypass` grant, or an offline code that pauses filtering.
    Pause,
}

impl GapCover {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::TravelWindow => "travel_window",
            Self::Pause => "pause",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::TravelWindow, Self::Pause]
            .into_iter()
            .find(|cover| cover.as_str() == text)
    }
}

/// A grant or an offline code that applied during a gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapGrant {
    /// What it relaxed.
    pub kind: GapCover,
    /// The grant. `None` for an offline code, which only the report of the device shows.
    pub grant_id: Option<String>,
    /// Seconds of the gap in which it applied.
    pub covered_sec: u64,
}

/// One row of the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// Position in the ledger.
    pub id: u64,
    /// The device that was silent.
    pub device_id: String,
    /// What the row records.
    pub kind: GapKind,
    /// The best explanation the evidence supports.
    pub cause: GapCause,
    /// When the last heartbeat before the gap arrived, or the device was enrolled.
    pub started_at: u64,
    /// When the next heartbeat arrived or the device was released. `None` while the gap is open.
    pub ended_at: Option<u64>,
    /// Seconds from the start to the end, or until now.
    pub duration_sec: u64,
    /// Seconds of the duration in which this server was not running.
    pub server_down_sec: u64,
    /// Whether the gap ended with the release of the device and not with a heartbeat.
    pub ended_by_release: bool,
    /// The kind of grant that was active for the whole gap.
    pub covered_by: Option<GapCover>,
    /// Every grant and offline code that applied during a part of the gap.
    pub grants: Vec<GapGrant>,
    /// Sequence numbers missing between the heartbeats before and after.
    pub skipped_heartbeats: Option<u64>,
    /// Uptime that the device reported before the gap.
    pub uptime_before_sec: Option<u64>,
    /// Uptime that the device reported after the gap.
    pub uptime_after_sec: Option<u64>,
    /// Disagreements between signals that help explain the gap. Without one, the cause is all there is.
    pub findings: Vec<CrossCheckFinding>,
}

/// A period in which a device reported that content analysis did not run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisGap {
    /// Position in the ledger.
    pub id: u64,
    /// The device that reported it.
    pub device_id: String,
    /// The reported state, `unrecognized` for one this server does not know, or `missing` when the
    /// heartbeat had none.
    pub state: String,
    /// When the last heartbeat before the state was reported arrived, or when the state before it ended.
    pub started_at: u64,
    /// When a heartbeat reported another state, or the device was released. `None` while it lasts.
    pub ended_at: Option<u64>,
    /// Seconds from the start to the end, or until now.
    pub duration_sec: u64,
    /// Whether it ended with the release of the device and not with a heartbeat.
    pub ended_by_release: bool,
}

/// Part of a user's ledger: on the first page every open gap, then closed ones, latest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapPage {
    /// The gaps.
    pub gaps: Vec<Gap>,
    /// On the first page, every period without content analysis that has not ended, then the latest
    /// ended ones. Empty on later pages.
    pub analysis: Vec<AnalysisGap>,
    /// How many older ones there are.
    pub older: u64,
    /// The `before` value that lists them.
    pub next_before: Option<u64>,
    /// On the first page, the latest findings of the user's devices that explain no gap.
    pub findings: Vec<CrossCheckFinding>,
}

/// The gaps of all of a user's devices within a window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilenceSummary {
    /// Silent periods that overlap the window.
    pub gap_count: u64,
    /// Those that have not ended.
    pub open_gap_count: u64,
    /// Heartbeats that arrived in time but after missing sequence numbers.
    pub sequence_gap_count: u64,
    /// Silent seconds in the window while this server was running.
    pub silent_sec: u64,
    /// Silent seconds in the window while it was not.
    pub server_down_sec: u64,
}

/// A period from the first to the second time.
pub(crate) type Period = (u64, u64);

fn lateness(interval_sec: u64) -> u64 {
    interval_sec.min(MAX_LATENESS_SECS)
}

/// The heartbeat interval a policy asks for, or the default without one.
pub(crate) fn policy_interval(policy: Option<&PolicyBundle>) -> u64 {
    policy
        .map_or_else(
            || vigil_core::EnforcementConfig::default().heartbeat_interval_sec,
            |p| p.enforcement.heartbeat_interval_sec,
        )
        .clamp(1, MAX_HEARTBEAT_INTERVAL_SECS)
}

/// An interval read from the database, where an earlier version may have stored a longer one.
pub(crate) fn stored_interval(interval_sec: u64) -> u64 {
    interval_sec.min(MAX_HEARTBEAT_INTERVAL_SECS)
}

/// Longest time between two heartbeats that is not silence.
pub(crate) fn allowed_silence(interval_sec: u64) -> u64 {
    interval_sec.saturating_add(lateness(interval_sec))
}

/// How much of `within` the `outages` cover. They are in order and do not overlap.
pub(crate) fn covered_secs(outages: &[Period], within: Period) -> u64 {
    outages
        .iter()
        .map(|&(from, to)| to.min(within.1).saturating_sub(from.max(within.0)))
        .sum()
}

/// The longest part of `within` without an outage.
fn longest_listening(outages: &[Period], within: Period) -> u64 {
    let mut since = within.0;
    let mut longest = 0;
    for &(from, to) in outages {
        longest = longest.max(from.min(within.1).saturating_sub(since));
        since = since.max(to);
    }
    longest.max(within.1.saturating_sub(since))
}

/// What the server knows when a gap ends with a heartbeat.
pub(crate) struct Evidence<'a> {
    pub kind: GapKind,
    pub period: Period,
    pub interval_sec: u64,
    pub outages: &'a [Period],
    /// Whether outages were recorded throughout the period.
    pub outages_known: bool,
    pub uptime_before: Option<u64>,
    pub uptime_after: u64,
    pub covered_by: Option<GapCover>,
}

pub(crate) fn classify(evidence: &Evidence<'_>) -> GapCause {
    let &Evidence {
        kind,
        period,
        interval_sec,
        outages,
        uptime_after: after,
        ..
    } = evidence;
    if !evidence.outages_known {
        return GapCause::Unknown;
    }
    let silence = kind == GapKind::Silence;
    if silence
        && covered_secs(outages, period) > 0
        && longest_listening(outages, period) <= allowed_silence(interval_sec)
    {
        return GapCause::ServerDown;
    }
    let Some(before) = evidence.uptime_before else {
        return GapCause::Unknown;
    };
    let elapsed = period.1.saturating_sub(period.0);
    let margin = lateness(interval_sec);
    let most = elapsed.saturating_add(margin);
    let Some(gained) = after.checked_sub(before) else {
        return if after <= most {
            GapCause::Restarted
        } else {
            GapCause::Unknown
        };
    };
    if gained > most {
        GapCause::Unknown
    } else if gained.saturating_add(margin) < elapsed {
        GapCause::StoppedOrAsleep
    } else {
        match evidence.covered_by.filter(|_| silence) {
            Some(GapCover::TravelWindow) => GapCause::TravelWindow,
            Some(GapCover::Pause) => GapCause::Pause,
            None => GapCause::Disconnected,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct GapQuery {
    before: Option<u64>,
}

pub(crate) async fn mod_user_gaps(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<GapQuery>,
) -> Result<Json<GapPage>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let page = state
        .db
        .list_gaps_for_user(&user_id, query.before, PAGE_SIZE, now)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Gaps)?;
    Ok(Json(page))
}

pub(crate) async fn user_gaps(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<GapQuery>,
) -> Result<Json<GapPage>, ApiError> {
    let (_, session_user_id) = authenticate_user(&state, &headers)?;
    if session_user_id != user_id {
        return Err(ApiError::Forbidden(
            "not authorized for this user".to_owned(),
        ));
    }
    enforce_user_rate_limit(&state, "gaps", &user_id, USER_SUMMARY_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let page = state
        .db
        .list_gaps_for_user(&user_id, query.before, PAGE_SIZE, now)?;
    state.db.append_audit_log(
        "user",
        &user_id,
        "USER_GAPS_VIEWED",
        Some(&user_id),
        &serde_json::json!({}),
        now,
    )?;
    Ok(Json(page))
}

#[cfg(test)]
mod tests {
    use super::{Evidence, GapCause, GapCover, GapKind, classify, covered_secs, longest_listening};

    const RAN: Evidence<'_> = Evidence {
        kind: GapKind::Silence,
        period: (10_000, 12_000),
        interval_sec: 900,
        outages: &[],
        outages_known: true,
        uptime_before: Some(500),
        uptime_after: 2_500,
        covered_by: None,
    };

    #[test]
    fn uptime_decides_between_a_restart_a_stop_and_a_lost_connection() {
        for (before, after, cause) in [
            (Some(500), 2_500, GapCause::Disconnected),
            (Some(500), 2_440, GapCause::Disconnected),
            (Some(500), 2_439, GapCause::StoppedOrAsleep),
            (Some(0), 0, GapCause::StoppedOrAsleep),
            (Some(500), 0, GapCause::Restarted),
            (Some(500), 499, GapCause::Restarted),
        ] {
            let evidence = Evidence {
                uptime_before: before,
                uptime_after: after,
                ..RAN
            };
            assert_eq!(classify(&evidence), cause, "{before:?} {after}");
        }
    }

    #[test]
    fn missing_or_impossible_evidence_is_unknown_even_under_a_grant() {
        for (before, after, outages_known) in [
            (None, 2_500, true),
            (Some(500), 2_561, true),
            (Some(9_000), 2_061, true),
            (Some(500), 2_500, false),
        ] {
            let evidence = Evidence {
                uptime_before: before,
                uptime_after: after,
                outages_known,
                covered_by: Some(GapCover::TravelWindow),
                ..RAN
            };
            assert_eq!(classify(&evidence), GapCause::Unknown, "{before:?} {after}");
        }
    }

    #[test]
    fn a_grant_explains_only_the_silence_of_a_client_that_kept_running() {
        for (cover, cause) in [
            (GapCover::TravelWindow, GapCause::TravelWindow),
            (GapCover::Pause, GapCause::Pause),
        ] {
            let covered = Evidence {
                covered_by: Some(cover),
                ..RAN
            };
            assert_eq!(classify(&covered), cause);
            let restarted = Evidence {
                uptime_after: 3,
                ..covered
            };
            assert_eq!(classify(&restarted), GapCause::Restarted);
        }
        let sequence = Evidence {
            kind: GapKind::Sequence,
            covered_by: Some(GapCover::Pause),
            ..RAN
        };
        assert_eq!(classify(&sequence), GapCause::Disconnected);
    }

    #[test]
    fn a_server_outage_explains_a_gap_only_if_the_device_was_never_overdue_around_it() {
        for (outage, cause) in [
            ((10_900, 11_100), GapCause::ServerDown),
            ((10_960, 11_100), GapCause::ServerDown),
            ((10_961, 11_100), GapCause::Disconnected),
            ((10_500, 11_039), GapCause::Disconnected),
            ((9_000, 9_900), GapCause::Disconnected),
        ] {
            let evidence = Evidence {
                outages: &[outage],
                ..RAN
            };
            assert_eq!(classify(&evidence), cause, "{outage:?}");
        }
    }

    #[test]
    fn outages_are_measured_within_the_period() {
        let outages = [(0, 10), (20, 30), (95, 200)];
        assert_eq!(covered_secs(&outages, (5, 100)), 20);
        assert_eq!(longest_listening(&outages, (5, 100)), 65);
        assert_eq!(longest_listening(&[], (5, 100)), 95);
        assert_eq!(longest_listening(&outages, (96, 100)), 0);
    }

    #[test]
    fn causes_and_kinds_are_read_back_as_they_were_stored() {
        for cause in GapCause::ALL {
            assert_eq!(GapCause::parse(cause.as_str()), cause);
        }
        for kind in [GapKind::Silence, GapKind::Sequence] {
            assert_eq!(GapKind::parse(kind.as_str()), kind);
        }
        assert_eq!(GapCause::parse("from_a_newer_version"), GapCause::Unknown);
    }
}
