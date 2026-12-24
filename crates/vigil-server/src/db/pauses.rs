//! Which grants and offline codes applied to a user's devices, and when.

use rusqlite::{Connection, params};
use vigil_core::GrantScope;

use super::{Database, DbError, from_i64, to_i64};
use crate::gaps::{GapCover, Period};
use crate::grant_limits::MAX_TRAVEL_WINDOW_SECS;
use crate::pauses::{
    PauseSummary, Relaxation, cover_of, offline_pause_secs, offline_use_at, summarize,
};

/// Longest pause that an offline code gives.
const LONGEST_OFFLINE_PAUSE_SECS: u64 = 86_400;

/// What applied to the devices of a user, and how many grants and codes could not be read.
#[derive(Default)]
pub(super) struct Relaxations {
    pub(super) known: Vec<Relaxation>,
    unreadable: u64,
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
                self.unreadable += u64::from(overlaps((from, to), within));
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
        let mut stmt = conn.prepare(
            "SELECT e.device_id, e.event_ts, e.received_at, e.metadata_json, d.unenrolled_at,
                    COALESCE((SELECT h.received_at FROM heartbeats h
                              WHERE h.device_id = e.device_id AND h.seq <= e.seq
                                AND h.received_at < e.received_at
                              ORDER BY h.seq DESC LIMIT 1), d.enrolled_at)
             FROM tamper_events e JOIN devices d ON d.id = e.device_id
             WHERE d.user_id = ?1 AND e.kind = 'OFFLINE_UNLOCK_USED' AND e.received_at > ?2
             ORDER BY e.received_at, e.id",
        )?;
        let since = within.0.saturating_sub(LONGEST_OFFLINE_PAUSE_SECS);
        let mut rows = stmt.query(params![user_id, to_i64(since)])?;
        while let Some(row) = rows.next()? {
            let received_at = from_i64(row.get(2)?);
            let from = offline_use_at(from_i64(row.get(1)?), from_i64(row.get(5)?), received_at);
            let Some(secs) = offline_pause_secs(&row.get::<_, String>(3)?) else {
                self.unreadable += u64::from(received_at >= within.0);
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
        Ok(summarize(&found.known, found.unreadable, within))
    }
}
