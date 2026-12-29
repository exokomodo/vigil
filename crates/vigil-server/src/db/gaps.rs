//! Storage of the gap ledger and of the times at which this server was not running.

use rusqlite::{Connection, OptionalExtension, params};
use vigil_core::{ContentAnalysisState, GrantScope};

use super::cross_check::{attached_findings, unattached_findings};
use super::pauses::Relaxations;
use super::{Database, DbError, NewHeartbeat, WriteTransaction, active_grants, from_i64, to_i64};
use crate::gaps::{
    AnalysisGap, Evidence, Gap, GapCause, GapCover, GapKind, GapPage, Period, SilenceSummary,
    allowed_silence, classify, covered_secs, policy_interval, stored_interval,
};
use crate::grant_limits::MAX_TRAVEL_WINDOW_SECS;
use crate::pauses::{cover_of, grants_during};

/// `REPLACE` deletes rows without running delete triggers, so inserts are guarded as well. The one exception, for the
/// ledger and for whatever else is permanent, is in [`super::record_deletion`].
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS gaps (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id          TEXT NOT NULL REFERENCES devices(id),
        kind               TEXT NOT NULL,
        cause              TEXT NOT NULL DEFAULT 'unknown',
        started_at         INTEGER NOT NULL,
        detected_at        INTEGER NOT NULL,
        ended_at           INTEGER CHECK (ended_at >= started_at),
        server_down_sec    INTEGER NOT NULL DEFAULT 0,
        covered_by         TEXT,
        after_seq          INTEGER NOT NULL,
        next_seq           INTEGER,
        uptime_before_sec  INTEGER,
        uptime_after_sec   INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_gaps_device ON gaps (device_id, id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_gaps_one_open ON gaps (device_id) WHERE ended_at IS NULL;

    CREATE TRIGGER IF NOT EXISTS gaps_never_deleted BEFORE DELETE ON gaps
    WHEN OLD.device_id NOT IN (SELECT id FROM devices_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS gaps_never_replaced BEFORE INSERT ON gaps
    WHEN EXISTS (SELECT 1 FROM gaps WHERE id = NEW.id)
      OR (NEW.ended_at IS NULL
          AND EXISTS (SELECT 1 FROM gaps WHERE device_id = NEW.device_id AND ended_at IS NULL))
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS gaps_only_closed_once BEFORE UPDATE ON gaps
    WHEN OLD.ended_at IS NOT NULL
      OR NEW.ended_at IS NULL
      OR NEW.id IS NOT OLD.id
      OR NEW.device_id IS NOT OLD.device_id
      OR NEW.kind IS NOT OLD.kind
      OR NEW.started_at IS NOT OLD.started_at
      OR NEW.detected_at IS NOT OLD.detected_at
      OR NEW.after_seq IS NOT OLD.after_seq
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TABLE IF NOT EXISTS server_outages (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at  INTEGER NOT NULL,
        ended_at    INTEGER NOT NULL CHECK (ended_at > started_at)
    );

    CREATE TRIGGER IF NOT EXISTS server_outages_never_deleted BEFORE DELETE ON server_outages
    BEGIN SELECT RAISE(ABORT, 'server outages are permanent'); END;

    CREATE TRIGGER IF NOT EXISTS server_outages_never_replaced BEFORE INSERT ON server_outages
    WHEN EXISTS (SELECT 1 FROM server_outages WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'server outages are permanent'); END;

    CREATE TRIGGER IF NOT EXISTS server_outages_never_changed BEFORE UPDATE ON server_outages
    BEGIN SELECT RAISE(ABORT, 'server outages are permanent'); END;

    CREATE TABLE IF NOT EXISTS server_presence (
        id             INTEGER PRIMARY KEY CHECK (id = 1),
        first_seen_at  INTEGER NOT NULL,
        last_seen_at   INTEGER NOT NULL,
        next_due_at    INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS analysis_gaps (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id         TEXT NOT NULL REFERENCES devices(id),
        state             TEXT NOT NULL,
        started_at        INTEGER NOT NULL,
        ended_at          INTEGER CHECK (ended_at >= started_at),
        ended_by_release  INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_analysis_gaps_device ON analysis_gaps (device_id, id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_analysis_gaps_one_open ON analysis_gaps (device_id)
        WHERE ended_at IS NULL;

    CREATE TRIGGER IF NOT EXISTS analysis_gaps_never_deleted BEFORE DELETE ON analysis_gaps
    WHEN OLD.device_id NOT IN (SELECT id FROM devices_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS analysis_gaps_never_replaced BEFORE INSERT ON analysis_gaps
    WHEN EXISTS (SELECT 1 FROM analysis_gaps WHERE id = NEW.id)
      OR (NEW.ended_at IS NULL
          AND EXISTS (SELECT 1 FROM analysis_gaps WHERE device_id = NEW.device_id AND ended_at IS NULL))
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS analysis_gaps_only_closed_once BEFORE UPDATE ON analysis_gaps
    WHEN OLD.ended_at IS NOT NULL
      OR NEW.ended_at IS NULL
      OR NEW.id IS NOT OLD.id
      OR NEW.device_id IS NOT OLD.device_id
      OR NEW.state IS NOT OLD.state
      OR NEW.started_at IS NOT OLD.started_at
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TABLE IF NOT EXISTS heartbeat_schedules (
        device_id     TEXT PRIMARY KEY REFERENCES devices(id),
        interval_sec  INTEGER NOT NULL
    );
";

const GAP_COLUMNS: &str = "g.id, g.device_id, g.kind, g.cause, g.started_at, g.ended_at,
    g.server_down_sec, g.covered_by, g.after_seq, g.next_seq, g.uptime_before_sec, g.uptime_after_sec,
    j.gap_id";

struct Overdue {
    device_id: String,
    since: u64,
    last_seq: u64,
    interval_sec: u64,
}

struct Previous {
    received_at: u64,
    seq: u64,
    uptime_sec: Option<u64>,
}

impl WriteTransaction<'_> {
    /// Record the gap that an accepted heartbeat ends, if there is one, and when to expect the next
    /// heartbeat.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_heartbeat_gap(
        &self,
        hb: &NewHeartbeat<'_>,
        next_interval_sec: u64,
    ) -> Result<(), DbError> {
        let conn = &self.0;
        let previous = previous_heartbeat(conn, hb)?;
        let interval_sec = heartbeat_interval(conn, hb.device_id)?;
        let open: Option<(i64, i64)> = conn
            .query_row(
                "SELECT id, started_at FROM gaps WHERE device_id = ?1 AND ended_at IS NULL",
                params![hb.device_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let started_at = open.map_or(previous.received_at, |(_, at)| from_i64(at));
        let period = (started_at, hb.received_at.max(started_at));
        let silent = open.is_some() || period.1 - period.0 > allowed_silence(interval_sec);
        if silent || hb.seq > previous.seq.saturating_add(1) {
            let kind = if silent {
                GapKind::Silence
            } else {
                GapKind::Sequence
            };
            let outages = outages_within(conn, period)?;
            let covered_by = covering_grant(conn, hb.device_id, period)?;
            let cause = classify(&Evidence {
                kind,
                period,
                interval_sec,
                outages: &outages,
                outages_known: outages_known_since(conn, started_at)?,
                uptime_before: previous.uptime_sec,
                uptime_after: hb.monotonic_uptime_sec,
                covered_by,
            });
            let server_down_sec = to_i64(covered_secs(&outages, period));
            let covered_by = covered_by.map(GapCover::as_str);
            let uptime_before_sec = previous.uptime_sec.map(to_i64);
            let uptime_after_sec = to_i64(hb.monotonic_uptime_sec);
            if let Some((id, _)) = open {
                conn.execute(
                    "UPDATE gaps SET ended_at = ?2, cause = ?3, server_down_sec = ?4, covered_by = ?5,
                        next_seq = ?6, uptime_before_sec = ?7, uptime_after_sec = ?8
                     WHERE id = ?1",
                    params![
                        id,
                        to_i64(period.1),
                        cause.as_str(),
                        server_down_sec,
                        covered_by,
                        to_i64(hb.seq),
                        uptime_before_sec,
                        uptime_after_sec,
                    ],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO gaps (device_id, kind, cause, started_at, detected_at, ended_at,
                        server_down_sec, covered_by, after_seq, next_seq, uptime_before_sec,
                        uptime_after_sec)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        hb.device_id,
                        kind.as_str(),
                        cause.as_str(),
                        to_i64(period.0),
                        to_i64(period.1),
                        server_down_sec,
                        covered_by,
                        to_i64(previous.seq),
                        to_i64(hb.seq),
                        uptime_before_sec,
                        uptime_after_sec,
                    ],
                )?;
            }
        }
        conn.execute(
            "INSERT INTO heartbeat_schedules (device_id, interval_sec) VALUES (?1, ?2)
             ON CONFLICT(device_id) DO UPDATE SET interval_sec = excluded.interval_sec",
            params![hb.device_id, to_i64(next_interval_sec)],
        )?;
        Ok(())
    }

    /// Record a period without content analysis: `state` is the one an accepted heartbeat reported,
    /// `unrecognized`, or `missing` if it reported none. Any state but `running` opens a period that
    /// starts at the heartbeat before, unless one with the same state is open. A different state ends it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_analysis_gap(&self, hb: &NewHeartbeat<'_>, state: &str) -> Result<(), DbError> {
        let conn = &self.0;
        let open: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, state FROM analysis_gaps WHERE device_id = ?1 AND ended_at IS NULL",
                params![hb.device_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let started_at = match open {
            Some((_, ref open_state)) if open_state == state => return Ok(()),
            Some((id, _)) => {
                conn.execute(
                    "UPDATE analysis_gaps SET ended_at = MAX(started_at, ?2) WHERE id = ?1",
                    params![id, to_i64(hb.received_at)],
                )?;
                hb.received_at
            }
            None => previous_heartbeat(conn, hb)?
                .received_at
                .min(hb.received_at),
        };
        if state != ContentAnalysisState::Running.as_str() {
            conn.execute(
                "INSERT INTO analysis_gaps (device_id, state, started_at) VALUES (?1, ?2, ?3)",
                params![hb.device_id, state, to_i64(started_at)],
            )?;
        }
        Ok(())
    }

    /// Whether nothing has been accepted from an enrolled device since heartbeat `last_seq`, and its silence is
    /// still to be reported: nobody closed its unfinished setup.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_still_silent(&self, device_id: &str, last_seq: u64) -> Result<bool, DbError> {
        let silent = self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM devices
                 WHERE id = ?1 AND last_heartbeat_seq = ?2 AND unenrolled_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM closed_setups WHERE device_id = ?1 AND reopened_at IS NULL)",
            params![device_id, to_i64(last_seq)],
            |r| r.get(0),
        )?;
        Ok(silent)
    }
}

impl Database {
    /// Record that this server is running and will say so again by `next_due_at`. The time since it
    /// last did is an outage if the server is `starting`, or if it is later than it said.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_server_presence(
        &self,
        now: u64,
        next_due_at: u64,
        starting: bool,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            let last =
                tx.0.query_row(
                    "SELECT last_seen_at, next_due_at FROM server_presence WHERE id = 1",
                    [],
                    |r| Ok((from_i64(r.get(0)?), from_i64(r.get(1)?))),
                )
                .optional()?;
            if let Some((last_seen_at, due_at)) = last
                && now > last_seen_at
                && (starting || now > due_at)
            {
                tx.0.execute(
                    "INSERT INTO server_outages (started_at, ended_at) VALUES (?1, ?2)",
                    params![to_i64(last_seen_at), to_i64(now)],
                )?;
            }
            tx.0.execute(
                "INSERT INTO server_presence (id, first_seen_at, last_seen_at, next_due_at)
                 VALUES (1, ?1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                   last_seen_at = excluded.last_seen_at, next_due_at = excluded.next_due_at",
                params![to_i64(now), to_i64(next_due_at)],
            )?;
            Ok(())
        })
    }

    /// Open a gap for every device whose heartbeat is overdue, and close those of released devices.
    /// Returns how many were opened.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn update_open_gaps(&self, now: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            close_gaps_of_released_devices(&tx.0)?;
            let overdue = overdue_devices(&tx.0, now)?;
            for device in &overdue {
                tx.0.execute(
                    "INSERT INTO gaps (device_id, kind, started_at, detected_at, after_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        device.device_id,
                        GapKind::Silence.as_str(),
                        to_i64(device.since),
                        to_i64(now),
                        to_i64(device.last_seq),
                    ],
                )?;
            }
            Ok(overdue.len())
        })
    }

    /// List the gaps of a user's devices: every open one unless `before` is given, then up to `limit`
    /// closed ones with an ID below `before`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_gaps_for_user(
        &self,
        user_id: &str,
        before: Option<u64>,
        limit: usize,
        now: u64,
    ) -> Result<GapPage, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut gaps = if before.is_none() {
            select_gaps(
                &conn,
                user_id,
                "g.ended_at IS NULL ORDER BY g.id DESC",
                params![user_id],
                now,
            )?
        } else {
            Vec::new()
        };
        let closed = select_gaps(
            &conn,
            user_id,
            "g.ended_at IS NOT NULL AND g.id < ?2 ORDER BY g.id DESC LIMIT ?3",
            params![
                user_id,
                before.map_or(i64::MAX, to_i64),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            now,
        )?;
        let last = closed.last().map(|gap| gap.id);
        gaps.extend(closed);
        let analysis = if before.is_none() {
            select_analysis_gaps(&conn, user_id, limit, now)?
        } else {
            Vec::new()
        };
        let older = match last {
            Some(id) => conn.query_row(
                "SELECT COUNT(*) FROM gaps g JOIN devices d ON d.id = g.device_id
                 WHERE d.user_id = ?1 AND g.ended_at IS NOT NULL AND g.id < ?2",
                params![user_id, to_i64(id)],
                |r| Ok(from_i64(r.get(0)?)),
            )?,
            None => 0,
        };
        Ok(GapPage {
            gaps,
            analysis,
            older,
            next_before: last.filter(|_| older > 0),
            findings: if before.is_none() {
                unattached_findings(&conn, user_id)?
            } else {
                Vec::new()
            },
        })
    }

    /// Add up the gaps of a user's devices from `window_start` until `now`, which may be in the past.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn summarize_gaps(
        &self,
        user_id: &str,
        window_start: u64,
        now: u64,
    ) -> Result<SilenceSummary, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let gaps = select_gaps(
            &conn,
            user_id,
            "(g.ended_at IS NULL OR g.ended_at >= ?2)",
            params![user_id, to_i64(window_start)],
            now,
        )?;
        let outages = outages_within(&conn, (window_start, now))?;
        let mut summary = SilenceSummary::default();
        for gap in gaps.into_iter().filter(|gap| gap.started_at < now) {
            if gap.kind == GapKind::Sequence {
                summary.sequence_gap_count += 1;
                continue;
            }
            let from = gap.started_at.max(window_start);
            let to = gap.ended_at.unwrap_or(now).min(now).max(from);
            let server_down = covered_secs(&outages, (from, to));
            summary.gap_count += 1;
            summary.open_gap_count += u64::from(gap.ended_at.is_none());
            summary.server_down_sec += server_down;
            summary.silent_sec += (to - from).saturating_sub(server_down);
        }
        Ok(summary)
    }

    /// Seconds from `from` to `to` in which this server was not running.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn server_down_secs(&self, from: u64, to: u64) -> Result<u64, DbError> {
        let conn = self.conn.lock().expect("db lock");
        Ok(covered_secs(
            &outages_within(&conn, (from, to))?,
            (from, to),
        ))
    }

    /// When a device was last recorded as missing.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn last_missing_report_at(&self, device_id: &str) -> Result<Option<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let at: Option<i64> = conn.query_row(
            "SELECT MAX(received_at) FROM tamper_events
             WHERE device_id = ?1 AND kind = 'CRITICAL_DEADMAN'",
            params![device_id],
            |r| r.get(0),
        )?;
        Ok(at.map(from_i64))
    }

    /// The devices of a user that were recorded as missing at `at`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn devices_reported_missing_at(
        &self,
        user_id: &str,
        at: u64,
    ) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut query = conn.prepare(
            "SELECT DISTINCT d.id FROM devices d JOIN tamper_events e ON e.device_id = d.id
             WHERE d.user_id = ?1 AND e.kind = 'CRITICAL_DEADMAN' AND e.received_at = ?2
             ORDER BY d.enrolled_at, d.id",
        )?;
        let ids = query.query_map(params![user_id, to_i64(at)], |r| r.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }
}

fn previous_heartbeat(conn: &Connection, hb: &NewHeartbeat<'_>) -> Result<Previous, DbError> {
    let previous = conn
        .query_row(
            "SELECT received_at, seq, monotonic_uptime_sec FROM heartbeats
             WHERE device_id = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT 1",
            params![hb.device_id, to_i64(hb.seq)],
            |r| {
                Ok(Previous {
                    received_at: from_i64(r.get(0)?),
                    seq: from_i64(r.get(1)?),
                    uptime_sec: Some(from_i64(r.get(2)?)),
                })
            },
        )
        .optional()?;
    if let Some(previous) = previous {
        return Ok(previous);
    }
    let enrolled_at = conn.query_row(
        "SELECT enrolled_at FROM devices WHERE id = ?1",
        params![hb.device_id],
        |r| r.get(0),
    )?;
    Ok(Previous {
        received_at: from_i64(enrolled_at),
        seq: 0,
        uptime_sec: None,
    })
}

pub(super) fn heartbeat_interval(conn: &Connection, device_id: &str) -> Result<u64, DbError> {
    let interval = conn
        .query_row(
            "SELECT interval_sec FROM heartbeat_schedules WHERE device_id = ?1",
            params![device_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(interval.map_or_else(
        || policy_interval(None),
        |sec| stored_interval(from_i64(sec)),
    ))
}

fn overdue_devices(conn: &Connection, now: u64) -> Result<Vec<Overdue>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT d.id, COALESCE(d.last_heartbeat_at, d.enrolled_at), d.last_heartbeat_seq,
                s.interval_sec
         FROM devices d
         LEFT JOIN heartbeat_schedules s ON s.device_id = d.id
         WHERE d.unenrolled_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM gaps g WHERE g.device_id = d.id AND g.ended_at IS NULL)",
    )?;
    let devices = stmt
        .query_map([], |r| {
            Ok(Overdue {
                device_id: r.get(0)?,
                since: from_i64(r.get(1)?),
                last_seq: from_i64(r.get(2)?),
                interval_sec: r.get::<_, Option<i64>>(3)?.map_or_else(
                    || policy_interval(None),
                    |sec| stored_interval(from_i64(sec)),
                ),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(devices
        .into_iter()
        .filter(|d| now.saturating_sub(d.since) > allowed_silence(d.interval_sec))
        .collect())
}

fn close_gaps_of_released_devices(conn: &Connection) -> Result<(), DbError> {
    let open = conn
        .prepare(
            "SELECT g.id, g.started_at, MAX(d.unenrolled_at, g.started_at)
             FROM gaps g JOIN devices d ON d.id = g.device_id
             WHERE g.ended_at IS NULL AND d.unenrolled_at IS NOT NULL",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (from_i64(r.get(1)?), from_i64(r.get(2)?)),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, period) in open {
        let server_down = covered_secs(&outages_within(conn, period)?, period);
        conn.execute(
            "UPDATE gaps SET ended_at = ?2, server_down_sec = ?3 WHERE id = ?1",
            params![id, to_i64(period.1), to_i64(server_down)],
        )?;
    }
    conn.execute(
        "UPDATE analysis_gaps
         SET ended_at = MAX(started_at,
                 (SELECT unenrolled_at FROM devices d WHERE d.id = analysis_gaps.device_id)),
             ended_by_release = 1
         WHERE ended_at IS NULL AND device_id IN
             (SELECT id FROM devices WHERE unenrolled_at IS NOT NULL)",
        [],
    )?;
    Ok(())
}

/// The outages that overlap `within`, oldest first. If this server is late in saying that it runs, the
/// time since it last did counts as one.
pub(super) fn outages_within(conn: &Connection, within: Period) -> Result<Vec<Period>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT started_at, ended_at FROM server_outages WHERE ended_at > ?1 AND started_at < ?2
         UNION ALL
         SELECT last_seen_at, ?2 FROM server_presence WHERE next_due_at < ?2 AND last_seen_at < ?2
         ORDER BY 1",
    )?;
    let rows = stmt.query_map(params![to_i64(within.0), to_i64(within.1)], |r| {
        Ok((from_i64(r.get(0)?), from_i64(r.get(1)?)))
    })?;
    let mut outages: Vec<Period> = Vec::new();
    for row in rows {
        let (from, to) = row?;
        let from = outages.last().map_or(from, |last| from.max(last.1));
        if to > from {
            outages.push((from, to));
        }
    }
    Ok(outages)
}

fn outages_known_since(conn: &Connection, since: u64) -> Result<bool, DbError> {
    let known = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM server_presence WHERE first_seen_at <= ?1)",
        params![to_i64(since)],
        |r| r.get(0),
    )?;
    Ok(known)
}

/// The grant that was issued before `period` and active for all of it.
fn covering_grant(
    conn: &Connection,
    device_id: &str,
    period: Period,
) -> Result<Option<GapCover>, DbError> {
    let mut cover = None;
    for grant in active_grants(conn, device_id, period.1)? {
        if grant.created_at > period.0 || grant.not_before > period.0 {
            continue;
        }
        let scope = serde_json::from_str::<GrantScope>(&grant.scope_json).ok();
        match scope.as_ref().and_then(cover_of) {
            Some(GapCover::TravelWindow)
                if period.1 <= grant.not_before.saturating_add(MAX_TRAVEL_WINDOW_SECS) =>
            {
                return Ok(Some(GapCover::TravelWindow));
            }
            Some(GapCover::Pause) => cover = Some(GapCover::Pause),
            _ => {}
        }
    }
    Ok(cover)
}

/// Read the gaps of a user, who is also the first parameter, that match `condition`, a fixed piece of SQL.
fn select_gaps(
    conn: &Connection,
    user_id: &str,
    condition: &str,
    values: &[&dyn rusqlite::ToSql],
    now: u64,
) -> Result<Vec<Gap>, DbError> {
    let mut gaps = conn
        .prepare(&format!(
            "SELECT {GAP_COLUMNS} FROM gaps g JOIN devices d ON d.id = g.device_id
             LEFT JOIN gap_journals j ON j.gap_id = g.id
             WHERE d.user_id = ?1 AND {condition}"
        ))?
        .query_map(values, |r| map_gap(r, now))?
        .collect::<Result<Vec<_>, _>>()?;
    for gap in gaps.iter_mut().filter(|gap| gap.ended_at.is_none()) {
        let period = (gap.started_at, now);
        gap.server_down_sec = covered_secs(&outages_within(conn, period)?, period);
    }
    if let Some(since) = gaps.iter().map(|gap| gap.started_at).min() {
        let relaxations = Relaxations::read(conn, user_id, (since, now))?;
        for gap in &mut gaps {
            gap.grants = grants_during(&relaxations.known, gap);
        }
    }
    let ids = gaps.iter().map(|gap| gap.id);
    if let (Some(first), Some(last)) = (ids.clone().min(), ids.max()) {
        for finding in attached_findings(conn, user_id, (first, last))? {
            if let Some(gap) = gaps.iter_mut().find(|gap| Some(gap.id) == finding.gap_id) {
                gap.findings.push(finding);
            }
        }
    }
    Ok(gaps)
}

fn map_gap(r: &rusqlite::Row<'_>, now: u64) -> rusqlite::Result<Gap> {
    let optional = |column| r.get::<_, Option<i64>>(column).map(|v| v.map(from_i64));
    let started_at = from_i64(r.get(4)?);
    let ended_at = optional(5)?;
    let after_seq = from_i64(r.get(8)?);
    let next_seq = optional(9)?;
    Ok(Gap {
        id: from_i64(r.get(0)?),
        device_id: r.get(1)?,
        kind: GapKind::parse(&r.get::<_, String>(2)?),
        cause: if r.get::<_, Option<i64>>(12)?.is_some() {
            GapCause::OfflineJournalIntact
        } else {
            GapCause::parse(&r.get::<_, String>(3)?)
        },
        started_at,
        ended_at,
        duration_sec: ended_at.unwrap_or(now).saturating_sub(started_at),
        server_down_sec: from_i64(r.get(6)?),
        ended_by_release: ended_at.is_some() && next_seq.is_none(),
        covered_by: r
            .get::<_, Option<String>>(7)?
            .as_deref()
            .and_then(GapCover::parse),
        grants: Vec::new(),
        skipped_heartbeats: next_seq.map(|next| next.saturating_sub(after_seq.saturating_add(1))),
        uptime_before_sec: optional(10)?,
        uptime_after_sec: optional(11)?,
        findings: Vec::new(),
    })
}

/// The periods without content analysis of a user's devices: every open one, then up to `limit` ended
/// ones, latest first.
fn select_analysis_gaps(
    conn: &Connection,
    user_id: &str,
    limit: usize,
    now: u64,
) -> Result<Vec<AnalysisGap>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT * FROM (
             SELECT a.id, a.device_id, a.state, a.started_at, a.ended_at, a.ended_by_release
             FROM analysis_gaps a JOIN devices d ON d.id = a.device_id
             WHERE d.user_id = ?1 AND a.ended_at IS NULL
             UNION ALL
             SELECT * FROM (
                 SELECT a.id, a.device_id, a.state, a.started_at, a.ended_at, a.ended_by_release
                 FROM analysis_gaps a JOIN devices d ON d.id = a.device_id
                 WHERE d.user_id = ?1 AND a.ended_at IS NOT NULL
                 ORDER BY a.id DESC LIMIT ?2))
         ORDER BY ended_at IS NOT NULL, id DESC",
    )?;
    let gaps = stmt
        .query_map(
            params![user_id, i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| {
                let started_at = from_i64(r.get(3)?);
                let ended_at = r.get::<_, Option<i64>>(4)?.map(from_i64);
                Ok(AnalysisGap {
                    id: from_i64(r.get(0)?),
                    device_id: r.get(1)?,
                    state: r.get(2)?,
                    started_at,
                    ended_at,
                    duration_sec: ended_at.unwrap_or(now).saturating_sub(started_at),
                    ended_by_release: r.get(5)?,
                })
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(gaps)
}
