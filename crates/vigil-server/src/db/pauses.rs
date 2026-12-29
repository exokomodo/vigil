//! Which grants and offline codes applied to a user's devices, and when.

use rusqlite::{Connection, params};
use vigil_core::GrantScope;

use super::{Database, DbError, from_i64, is_acting_role, to_i64};
use crate::gaps::{GapCover, Period};
use crate::grant_limits::MAX_TRAVEL_WINDOW_SECS;
use crate::pauses::{
    GivenPause, PauseSummary, Relaxation, RunningPause, RunningPauses, cover_of,
    offline_pause_secs, offline_use_at, summarize,
};

/// Which heartbeat `h` is the last before the event `e`. No use of an offline code is taken to be earlier than it, so
/// it is not [deleted](Database::delete_heartbeats_before).
pub(super) const HEARTBEAT_BEFORE_EVENT: &str = "WHERE h.device_id = e.device_id AND h.seq <= e.seq
    AND h.received_at < e.received_at
    ORDER BY h.seq DESC LIMIT 1";

/// Longest pause that an offline code gives.
pub(super) const LONGEST_OFFLINE_PAUSE_SECS: u64 = 86_400;

/// What applied to the devices of a user, and which grants and codes could not be read.
#[derive(Default)]
pub(super) struct Relaxations {
    pub(super) known: Vec<Relaxation>,
    unreadable: Vec<Unreadable>,
}

/// A grant or an offline code whose effect this server cannot read.
struct Unreadable {
    device_id: String,
    /// When it is over at the latest.
    until: u64,
}

impl Relaxations {
    /// Read everything that applied within a period, earliest first. Whether the issuer may still act does not matter,
    /// because a device that already has the grant goes on applying it.
    pub(super) fn read(conn: &Connection, user_id: &str, within: Period) -> Result<Self, DbError> {
        let mut found = Self::default();
        found.read_grants(conn, user_id, within)?;
        found.read_offline_codes(conn, user_id, within)?;
        found.known.sort_by_key(|r| r.period);
        Ok(found)
    }

    fn read_grants(
        &mut self,
        conn: &Connection,
        user_id: &str,
        within: Period,
    ) -> Result<(), DbError> {
        let mut stmt = conn.prepare(
            "SELECT g.id, g.device_id, g.scope_json, g.not_before, MAX(g.not_before, g.created_at),
                    MIN(g.expires_at, COALESCE(g.revoked_at, g.expires_at),
                        COALESCE(d.unenrolled_at, g.expires_at))
             FROM unlock_grants g JOIN devices d ON d.id = g.device_id
             WHERE d.user_id = ?1 AND g.expires_at > ?2 AND g.not_before < ?3
             ORDER BY g.id",
        )?;
        let mut rows = stmt.query(params![user_id, to_i64(within.0), to_i64(within.1)])?;
        while let Some(row) = rows.next()? {
            let scope_json: String = row.get(2)?;
            let not_before = from_i64(row.get(3)?);
            let (from, mut to) = (from_i64(row.get(4)?), from_i64(row.get(5)?));
            let Ok(scope) = serde_json::from_str::<GrantScope>(&scope_json) else {
                if overlaps((from, to), within) {
                    self.unreadable.push(Unreadable {
                        device_id: row.get(1)?,
                        until: to,
                    });
                }
                continue;
            };
            let Some(kind) = cover_of(&scope) else {
                continue;
            };
            if kind == GapCover::TravelWindow {
                to = to.min(not_before.saturating_add(MAX_TRAVEL_WINDOW_SECS));
            }
            if overlaps((from, to), within) {
                self.known.push(Relaxation {
                    device_id: row.get(1)?,
                    grant_id: Some(row.get(0)?),
                    kind,
                    period: (from, to),
                });
            }
        }
        Ok(())
    }

    fn read_offline_codes(
        &mut self,
        conn: &Connection,
        user_id: &str,
        within: Period,
    ) -> Result<(), DbError> {
        let mut stmt = conn.prepare(&format!(
            "SELECT e.device_id, e.event_ts, e.received_at, e.metadata_json, d.unenrolled_at,
                    COALESCE((SELECT h.received_at FROM heartbeats h {HEARTBEAT_BEFORE_EVENT}),
                             d.enrolled_at)
             FROM tamper_events e JOIN devices d ON d.id = e.device_id
             WHERE d.user_id = ?1 AND e.kind = 'OFFLINE_UNLOCK_USED' AND e.received_at > ?2
             ORDER BY e.received_at, e.id"
        ))?;
        let since = within.0.saturating_sub(LONGEST_OFFLINE_PAUSE_SECS);
        let mut rows = stmt.query(params![user_id, to_i64(since)])?;
        while let Some(row) = rows.next()? {
            let received_at = from_i64(row.get(2)?);
            let from = offline_use_at(from_i64(row.get(1)?), from_i64(row.get(5)?), received_at);
            let Some(secs) = offline_pause_secs(&row.get::<_, String>(3)?) else {
                if received_at >= within.0 {
                    self.unreadable.push(Unreadable {
                        device_id: row.get(0)?,
                        until: received_at.saturating_add(LONGEST_OFFLINE_PAUSE_SECS),
                    });
                }
                continue;
            };
            let released_at = row.get::<_, Option<i64>>(4)?.map_or(u64::MAX, from_i64);
            let period = (from, from.saturating_add(secs).min(released_at));
            if overlaps(period, within) {
                self.known.push(Relaxation {
                    device_id: row.get(0)?,
                    grant_id: None,
                    kind: GapCover::Pause,
                    period,
                });
            }
        }
        Ok(())
    }
}

fn overlaps(period: Period, within: Period) -> bool {
    period.0.max(within.0) < period.1.min(within.1)
}

impl Database {
    /// Add up the pauses and travel windows of a user's devices from `window_start` until `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn summarize_pauses(
        &self,
        user_id: &str,
        window_start: u64,
        now: u64,
    ) -> Result<PauseSummary, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let within = (window_start, now);
        let found = Relaxations::read(&conn, user_id, within)?;
        let unreadable = u64::try_from(found.unreadable.len()).unwrap_or(u64::MAX);
        Ok(summarize(&found.known, unreadable, within))
    }

    /// The pauses and travel windows of a user's devices that have begun and are not over at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn running_pauses(&self, user_id: &str, now: u64) -> Result<RunningPauses, DbError> {
        let conn = self.conn.lock().expect("db lock");
        // An offline code that cannot be read may still run if it was used within the longest pause.
        let since = now.saturating_sub(LONGEST_OFFLINE_PAUSE_SECS);
        let found = Relaxations::read(&conn, user_id, (since, now.saturating_add(1)))?;
        let mut pauses = Vec::new();
        for relaxation in found.known.into_iter().filter(|r| r.period.1 > now) {
            pauses.push(RunningPause {
                given: relaxation
                    .grant_id
                    .map(|id| given_pause(&conn, &id, user_id))
                    .transpose()?,
                device_id: relaxation.device_id,
                kind: relaxation.kind,
                until: relaxation.period.1,
            });
        }
        let mut unreadable_device_ids: Vec<_> = found
            .unreadable
            .into_iter()
            .filter(|u| u.until > now)
            .map(|u| u.device_id)
            .collect();
        unreadable_device_ids.sort_unstable();
        unreadable_device_ids.dedup();
        Ok(RunningPauses {
            pauses,
            unreadable_device_ids,
        })
    }
}

/// Who signed a grant, and what its device did with it.
fn given_pause(conn: &Connection, grant_id: &str, user_id: &str) -> Result<GivenPause, DbError> {
    let given = conn.query_row(
        "SELECT m.display_name, a.role, p.fetched_at, p.refused_at,
                EXISTS (SELECT 1 FROM access_requests ar WHERE ar.grant_id = g.id)
         FROM unlock_grants g
         JOIN moderators m ON m.id = g.moderator_id
         LEFT JOIN moderator_assignments a ON a.moderator_id = g.moderator_id AND a.user_id = ?2
         LEFT JOIN grant_pickups p ON p.grant_id = g.id
         WHERE g.id = ?1",
        params![grant_id, user_id],
        |r| {
            let role: Option<String> = r.get(1)?;
            Ok(GivenPause {
                by_name: r.get(0)?,
                issuer_may_act: role.is_some_and(|role| is_acting_role(&role)),
                fetched_at: r.get::<_, Option<i64>>(2)?.map(from_i64),
                refused_at: r.get::<_, Option<i64>>(3)?.map(from_i64),
                answered_request: r.get(4)?,
            })
        },
    )?;
    Ok(given)
}
