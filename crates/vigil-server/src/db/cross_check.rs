//! Storage of cross-check findings, and the timeline of signals that they are found in.

use rusqlite::{Connection, params};
use vigil_core::cross_check::{Finding, HeartbeatSignal, Silence, Timeline, UsageSignal};
use vigil_core::usage::{AppId, USAGE_BUCKET_SECS};
use vigil_core::usage_collect::categorize_app;
use vigil_core::{AppCategory, HealthFlags, TelemetryCounters};

use super::{Database, DbError, from_i64, to_i64};
use crate::cross_check::{
    CrossCheckFinding, StoredEvidence, UNATTACHED_LIMIT, confidence_label, read_evidence,
    rule_summary,
};
use crate::gaps::{GapKind, allowed_silence, policy_interval};

/// A finding is kept like the gap ledger: never deleted or changed. Each rule finds a period of a device,
/// and a silent period, at most once.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS cross_check_findings (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id      TEXT NOT NULL REFERENCES devices(id),
        gap_id         INTEGER REFERENCES gaps(id),
        rule           TEXT NOT NULL,
        rules_version  INTEGER NOT NULL,
        confidence     TEXT NOT NULL,
        started_at     INTEGER NOT NULL,
        ended_at       INTEGER NOT NULL CHECK (ended_at >= started_at),
        detected_at    INTEGER NOT NULL,
        evidence_json  TEXT,
        UNIQUE (device_id, rule, started_at)
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_cross_check_findings_gap
        ON cross_check_findings (gap_id, rule) WHERE gap_id IS NOT NULL;

    CREATE TRIGGER IF NOT EXISTS cross_check_findings_never_deleted BEFORE DELETE ON cross_check_findings
    WHEN OLD.device_id NOT IN (SELECT id FROM devices_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'cross-check findings are permanent'); END;

    CREATE TRIGGER IF NOT EXISTS cross_check_findings_never_replaced BEFORE INSERT ON cross_check_findings
    WHEN EXISTS (SELECT 1 FROM cross_check_findings WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'cross-check findings are permanent'); END;

    CREATE TRIGGER IF NOT EXISTS cross_check_findings_never_changed BEFORE UPDATE ON cross_check_findings
    BEGIN SELECT RAISE(ABORT, 'cross-check findings are permanent'); END;
";

const FINDING_COLUMNS: &str = "f.id, f.device_id, f.gap_id, f.rule, f.rules_version, f.confidence,
    f.started_at, f.ended_at, f.detected_at, f.evidence_json";

/// Schema version 2: findings keep the evidence they were drawn from. Findings stored before have none.
pub(super) fn upgrade(tx: &rusqlite::Transaction<'_>) -> Result<(), DbError> {
    if !tx.column_exists(None, "cross_check_findings", "evidence_json")? {
        tx.execute_batch("ALTER TABLE cross_check_findings ADD COLUMN evidence_json TEXT;")?;
    }
    Ok(())
}

impl Database {
    /// The signals of a device since `since`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if a query fails or a stored heartbeat cannot be read.
    #[allow(clippy::missing_panics_doc)]
    pub fn cross_check_timeline(
        &self,
        device_id: &str,
        since: u64,
        analysis_required: bool,
    ) -> Result<Timeline, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let heartbeats = conn
            .prepare(
                "SELECT received_at, counters_json, health_flags_json FROM heartbeats
                 WHERE device_id = ?1 AND received_at >= ?2",
            )?
            .query_map(params![device_id, to_i64(since)], |r| {
                Ok((
                    from_i64(r.get(0)?),
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .map(|row| {
                let (received_at, counters, health) = row?;
                let counters: TelemetryCounters = serde_json::from_str(&counters)?;
                let health: HealthFlags = serde_json::from_str(&health)?;
                Ok(HeartbeatSignal {
                    received_at,
                    dns_queries: counters.dns_queries_total,
                    analysis_state: health.local_ai_state.and_then(|s| s.state()),
                })
            })
            .collect::<Result<_, DbError>>()?;
        let usage = conn
            .prepare(
                "SELECT bucket_start, app_category, app_id, SUM(foreground_seconds) FROM usage_records
                 WHERE device_id = ?1 AND bucket_start >= ?2
                 GROUP BY bucket_start, app_category, app_id",
            )?
            .query_map(
                params![
                    device_id,
                    to_i64(since.saturating_sub(u64::from(USAGE_BUCKET_SECS)))
                ],
                |r| {
                    let category = r.get::<_, String>(1)?;
                    let app = r.get::<_, Option<String>>(2)?;
                    let app = app.and_then(|app| AppId::try_from(app).ok());
                    let browsers = AppCategory::Browsers;
                    Ok(UsageSignal {
                        bucket_start: from_i64(r.get(0)?),
                        in_browser: category == browsers.as_str()
                            || app.is_some_and(|app| categorize_app(&app).0 == browsers),
                        foreground_seconds: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(u32::MAX),
                    })
                },
            )?
            .collect::<Result<_, _>>()?;
        Ok(Timeline {
            heartbeats,
            usage,
            silences: silences(&conn, device_id, since)?,
            gateway_last_query_at: conn
                .query_row(
                    "SELECT MAX(last_dns_query_at) FROM gateway_witness WHERE device_id = ?1",
                    params![device_id],
                    |r| r.get::<_, Option<i64>>(0),
                )?
                .map(from_i64),
            analysis_required,
        })
    }

    /// The findings of a user's devices about time that starts from `start` and before `until`, oldest
    /// first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn findings_between(
        &self,
        user_id: &str,
        start: u64,
        until: u64,
    ) -> Result<Vec<CrossCheckFinding>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        read_findings(
            &conn,
            "f.started_at >= ?2 AND f.started_at < ?3 ORDER BY f.started_at, f.id",
            params![user_id, to_i64(start), to_i64(until)],
        )
    }

    /// Store the findings that are new. Returns how many were.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_findings(
        &self,
        device_id: &str,
        findings: &[Finding],
        rules_version: u32,
        now: u64,
    ) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let mut added = 0;
            for finding in findings {
                added += tx.0.execute(
                    "INSERT OR IGNORE INTO cross_check_findings
                        (device_id, gap_id, rule, rules_version, confidence, started_at, ended_at,
                         detected_at, evidence_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        device_id,
                        finding.gap_id.map(to_i64),
                        finding.rule.as_str(),
                        rules_version,
                        finding.confidence.as_str(),
                        to_i64(finding.started_at),
                        to_i64(finding.ended_at),
                        to_i64(now),
                        serde_json::to_string(&StoredEvidence {
                            evidence: finding.evidence.clone(),
                            unavailable: finding.unavailable.clone(),
                        })?,
                    ],
                )?;
            }
            Ok(added)
        })
    }
}

/// The findings attached to the gaps with IDs from `first` to `last`, of the devices of a user.
pub(super) fn attached_findings(
    conn: &Connection,
    user_id: &str,
    (first, last): (u64, u64),
) -> Result<Vec<CrossCheckFinding>, DbError> {
    read_findings(
        conn,
        "f.gap_id BETWEEN ?2 AND ?3 ORDER BY f.id",
        params![user_id, to_i64(first), to_i64(last)],
    )
}

/// The latest findings of a user's devices that explain no gap.
pub(super) fn unattached_findings(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<CrossCheckFinding>, DbError> {
    read_findings(
        conn,
        "f.gap_id IS NULL ORDER BY f.id DESC LIMIT ?2",
        params![user_id, i64::try_from(UNATTACHED_LIMIT).unwrap_or(i64::MAX)],
    )
}

/// Read the findings of a user, who is also the first parameter, that match `condition`, a fixed piece of
/// SQL.
fn read_findings(
    conn: &Connection,
    condition: &str,
    values: &[&dyn rusqlite::ToSql],
) -> Result<Vec<CrossCheckFinding>, DbError> {
    let findings = conn
        .prepare(&format!(
            "SELECT {FINDING_COLUMNS} FROM cross_check_findings f JOIN devices d ON d.id = f.device_id
             WHERE d.user_id = ?1 AND {condition}"
        ))?
        .query_map(values, |r| {
            let rule: String = r.get(3)?;
            let confidence: String = r.get(5)?;
            let (evidence, unavailable) = read_evidence(r.get::<_, Option<String>>(9)?.as_deref());
            Ok(CrossCheckFinding {
                id: from_i64(r.get(0)?),
                device_id: r.get(1)?,
                gap_id: r.get::<_, Option<i64>>(2)?.map(from_i64),
                summary: rule_summary(&rule),
                confidence_label: confidence_label(&confidence),
                rule,
                rules_version: r.get(4)?,
                confidence,
                started_at: from_i64(r.get(6)?),
                ended_at: from_i64(r.get(7)?),
                detected_at: from_i64(r.get(8)?),
                evidence,
                unavailable,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(findings)
}

/// The silent periods of a device that last until `since` or later.
fn silences(conn: &Connection, device_id: &str, since: u64) -> Result<Vec<Silence>, DbError> {
    // ponytail: the heartbeat interval in force now, not the one when the gap opened. Store it on the gap
    // if policies change the interval often enough to matter.
    let silences = conn
        .prepare(
            "SELECT g.id, g.started_at, g.ended_at, s.interval_sec
             FROM gaps g LEFT JOIN heartbeat_schedules s ON s.device_id = g.device_id
             WHERE g.device_id = ?1 AND g.kind = ?2 AND (g.ended_at IS NULL OR g.ended_at >= ?3)",
        )?
        .query_map(
            params![device_id, GapKind::Silence.as_str(), to_i64(since)],
            |r| {
                let interval = r
                    .get::<_, Option<i64>>(3)?
                    .map_or_else(|| policy_interval(None), from_i64);
                Ok(Silence {
                    gap_id: from_i64(r.get(0)?),
                    started_at: from_i64(r.get(1)?),
                    ended_at: r.get::<_, Option<i64>>(2)?.map(from_i64),
                    allowed_silence_sec: allowed_silence(interval),
                })
            },
        )?
        .collect::<Result<_, _>>()?;
    Ok(silences)
}
