//! Windows in which further alerts of one kind about one device are counted, and the summaries still to send.

use rusqlite::{OptionalExtension, Row, Transaction, params};
use vigil_core::{ContentFinding, TelemetrySeverity};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

/// How long further alerts of a kind about a device are counted after the first one was sent.
pub const GROUP_WINDOW_SECS: u64 = 15 * 60;

/// How long after a failed attempt a summary is sent again.
pub const SUMMARY_RETRY_SECS: u64 = 15 * 60;

/// How often a summary is tried before the server gives up and records that.
pub const SUMMARY_ATTEMPTS: u32 = 5;

/// A device has at most one open window for each kind, and for content findings one for each category and
/// action. These two are empty for any other kind. `closed` is 1 as soon as nothing may be added.
/// A row is deleted when its summary reached every channel, or was given up.
///
/// `found_from` and `found_to` are when the first and the last counted finding was made. The other times are when
/// something arrived here. [`upgrade`] creates the index, because an older database has not all of its columns yet.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS alert_groups (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id        TEXT NOT NULL REFERENCES devices(id),
        kind             TEXT NOT NULL,
        started_at       INTEGER NOT NULL,
        closed           INTEGER NOT NULL DEFAULT 0,
        sent_severity    TEXT NOT NULL,
        held             INTEGER NOT NULL DEFAULT 0,
        held_severity    TEXT,
        last_held_at     INTEGER,
        attempts         INTEGER NOT NULL DEFAULT 0,
        last_attempt_at  INTEGER,
        delivered_to     TEXT NOT NULL DEFAULT '[]',
        category         TEXT NOT NULL DEFAULT '',
        action           TEXT NOT NULL DEFAULT '',
        found_from       INTEGER,
        found_to         INTEGER
    );
";

/// Schema version 9: content findings are counted by category and action. Counts that are running go on.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    if !tx.column_exists(None, "alert_groups", "category")? {
        tx.execute_batch(
            "ALTER TABLE alert_groups ADD COLUMN category TEXT NOT NULL DEFAULT '';
             ALTER TABLE alert_groups ADD COLUMN action TEXT NOT NULL DEFAULT '';
             ALTER TABLE alert_groups ADD COLUMN found_from INTEGER;
             ALTER TABLE alert_groups ADD COLUMN found_to INTEGER;",
        )?;
    }
    tx.execute_batch(
        "DROP INDEX IF EXISTS alert_groups_open;
         CREATE UNIQUE INDEX alert_groups_open ON alert_groups(device_id, kind, category, action)
             WHERE closed = 0;",
    )?;
    Ok(())
}

/// The alerts that were counted in one window, for the message that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAlerts {
    /// The row, for [`Database::record_summary_result`].
    pub id: i64,
    /// The device they are about.
    pub device_id: String,
    /// Its user.
    pub user_id: String,
    /// The kind of all of them.
    pub kind: String,
    /// The highest severity among them.
    pub severity: TelemetrySeverity,
    /// How many there were.
    pub count: u64,
    /// When the alert that opened the window was sent.
    pub started_at: u64,
    /// When the last one was counted.
    pub last_at: u64,
    /// The channels that have the summary already.
    pub delivered_to: Vec<String>,
    /// What they have in common, if they are content findings.
    pub findings: Option<HeldFindings>,
}

/// What [`HeldAlerts`] about content findings have in common.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFindings {
    /// The name of their category.
    pub category: String,
    /// When the first of them was made, by the clock of the device but never after it arrived.
    pub found_from: u64,
    /// When the last of them was made.
    pub found_to: u64,
}

/// A stored severity. One that cannot be read is an error, so that the alert is sent.
fn severity(row: &Row<'_>, column: &str) -> rusqlite::Result<TelemetrySeverity> {
    let text: String = row.get(column)?;
    TelemetrySeverity::parse(&text)
        .ok_or_else(|| rusqlite::Error::InvalidParameterName(format!("{column} is no severity")))
}

fn read_held(row: &Row<'_>) -> rusqlite::Result<HeldAlerts> {
    let started_at = from_i64(row.get("started_at")?);
    let time = |column| {
        row.get::<_, Option<i64>>(column)
            .map(|at| at.map_or(started_at, from_i64))
    };
    let category: String = row.get("category")?;
    let findings = if category.is_empty() {
        None
    } else {
        Some(HeldFindings {
            category,
            found_from: time("found_from")?,
            found_to: time("found_to")?,
        })
    };
    Ok(HeldAlerts {
        id: row.get("id")?,
        device_id: row.get("device_id")?,
        user_id: row.get("user_id")?,
        kind: row.get("kind")?,
        severity: severity(row, "held_severity")?,
        count: from_i64(row.get("held")?),
        started_at,
        last_at: time("last_held_at")?,
        // Sending it again to a channel that has it is better than leaving one out.
        delivered_to: serde_json::from_str(&row.get::<_, String>("delivered_to")?)
            .unwrap_or_default(),
        findings,
    })
}

impl WriteTransaction<'_> {
    /// Count an alert that is about to be sent, if one of the same kind about the same device, at the same
    /// severity or above, was sent in the last [`GROUP_WINDOW_SECS`]. Returns whether it was counted. If
    /// not, the caller sends it, and it opens a window or raises the severity of the open one.
    ///
    /// A content `finding` is counted only with others of the same category and action. The window goes by when
    /// alerts arrive, also for findings that were made long before.
    ///
    /// A window also ends when the clock is behind its start.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if a window cannot be read or stored. The caller then has to send the alert.
    pub fn count_repeated_alert(
        &self,
        device_id: &str,
        kind: &str,
        finding: Option<&ContentFinding>,
        alert_severity: TelemetrySeverity,
        now: u64,
    ) -> Result<bool, DbError> {
        let (category, action) =
            finding.map_or(("", ""), |f| (f.category.as_str(), f.action.as_str()));
        let open = self
            .0
            .query_row(
                "SELECT id, started_at, sent_severity, held, held_severity FROM alert_groups
                  WHERE device_id = ?1 AND kind = ?2 AND category = ?3 AND action = ?4 AND closed = 0",
                params![device_id, kind, category, action],
                |row| {
                    let held = from_i64(row.get("held")?);
                    let highest = match held {
                        0 => None,
                        _ => Some(severity(row, "held_severity")?),
                    };
                    Ok((
                        row.get::<_, i64>("id")?,
                        from_i64(row.get("started_at")?),
                        severity(row, "sent_severity")?,
                        held,
                        highest,
                    ))
                },
            )
            .optional()?;
        if let Some((id, started_at, sent, held, highest)) = open {
            if (started_at..started_at.saturating_add(GROUP_WINDOW_SECS)).contains(&now) {
                if alert_severity > sent {
                    self.0.execute(
                        "UPDATE alert_groups SET sent_severity = ?2 WHERE id = ?1",
                        params![id, alert_severity.as_str()],
                    )?;
                    return Ok(false);
                }
                let highest = highest.map_or(alert_severity, |h| h.max(alert_severity));
                // The clock of the device may be ahead.
                let found_at = finding.map(|f| to_i64(f.found_at.min(now)));
                self.0.execute(
                    "UPDATE alert_groups SET held = ?2, held_severity = ?3, last_held_at = ?4,
                            found_from = MIN(COALESCE(found_from, ?5), ?5),
                            found_to = MAX(COALESCE(found_to, ?5), ?5)
                      WHERE id = ?1",
                    params![
                        id,
                        to_i64(held + 1),
                        highest.as_str(),
                        to_i64(now),
                        found_at
                    ],
                )?;
                return Ok(true);
            }
            self.0.execute(
                "UPDATE alert_groups SET closed = 1 WHERE id = ?1",
                params![id],
            )?;
        }
        self.0.execute(
            "INSERT INTO alert_groups (device_id, kind, category, action, started_at, sent_severity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                device_id,
                kind,
                category,
                action,
                to_i64(now),
                alert_severity.as_str()
            ],
        )?;
        Ok(false)
    }
}

impl Database {
    /// Close the windows that ended, and return the summaries to send now. The attempt is recorded before
    /// it is made, so a server that stops during it tries again.
    ///
    /// A window in which nothing was counted is deleted. So is a summary that did not reach every channel in
    /// [`SUMMARY_ATTEMPTS`] attempts, with an `ALERT_SUMMARY_NOT_SENT` audit entry. A row that cannot be read
    /// is logged and left, and does not affect the others.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn claim_alert_summaries(&self, now: u64) -> Result<Vec<HeldAlerts>, DbError> {
        self.in_transaction(|tx| {
            let conn = &tx.0;
            let at = to_i64(now);
            conn.execute(
                "UPDATE alert_groups SET closed = 1
                  WHERE closed = 0 AND (started_at > ?1 OR started_at <= ?1 - ?2)",
                params![at, to_i64(GROUP_WINDOW_SECS)],
            )?;
            conn.execute("DELETE FROM alert_groups WHERE closed = 1 AND held = 0", [])?;
            let due: Vec<(u32, HeldAlerts)> = conn
                .prepare(
                    "SELECT g.*, d.user_id FROM alert_groups g JOIN devices d ON d.id = g.device_id
                      WHERE g.closed = 1
                        AND (g.last_attempt_at IS NULL OR g.last_attempt_at > ?1
                             OR g.last_attempt_at <= ?1 - ?2)
                      ORDER BY g.id",
                )?
                .query_map(params![at, to_i64(SUMMARY_RETRY_SECS)], |row| {
                    Ok((row.get("attempts")?, read_held(row)?))
                })?
                .filter_map(|row| {
                    row.inspect_err(
                        |err| tracing::error!(error = %err, "a count of alerts cannot be read"),
                    )
                    .ok()
                })
                .collect();
            let mut claimed = Vec::new();
            for (attempts, held) in due {
                if attempts >= SUMMARY_ATTEMPTS {
                    tx.append_audit_log(
                        "system",
                        "alert-summary",
                        "ALERT_SUMMARY_NOT_SENT",
                        Some(&held.device_id),
                        &serde_json::json!({
                            "alert": held.kind,
                            "severity": held.severity,
                            "alert_count": held.count,
                            "attempts": attempts,
                            "delivered": held.delivered_to.len(),
                        }),
                        now,
                    )?;
                    conn.execute("DELETE FROM alert_groups WHERE id = ?1", params![held.id])?;
                    continue;
                }
                conn.execute(
                    "UPDATE alert_groups SET attempts = attempts + 1, last_attempt_at = ?2
                      WHERE id = ?1",
                    params![held.id, at],
                )?;
                claimed.push(held);
            }
            Ok(claimed)
        })
    }

    /// Record which channels have a summary now. The row is deleted if no delivery failed.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn record_summary_result(
        &self,
        id: i64,
        delivered_to: &[String],
        failed: usize,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        if failed == 0 {
            conn.execute("DELETE FROM alert_groups WHERE id = ?1", params![id])?;
        } else {
            conn.execute(
                "UPDATE alert_groups SET delivered_to = ?2 WHERE id = ?1",
                params![id, serde_json::to_string(delivered_to)?],
            )?;
        }
        Ok(())
    }
}
