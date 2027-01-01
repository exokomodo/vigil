//! Alerts that a channel does not have yet, and when they are sent to it again.

use rusqlite::{OptionalExtension as _, Row, params};
use vigil_core::{TamperEventKind, TelemetrySeverity};

use super::{Database, DbError, WriteTransaction, channel_takes, from_i64, to_i64};
use crate::notify::{ABOUT_NOTHING, AlertKind, AlertMessage, NoticeKind, SEVERAL_DEVICES};
use crate::solo_exit_alerts::EXIT_KINDS;

/// Longest wait between two attempts, also if the destination asks for a longer one.
pub const LONGEST_RETRY_WAIT_SECS: u64 = 3_600;

/// How often an alert is tried on one channel, which takes about three days.
pub const ALERT_ATTEMPTS: u32 = 78;

/// Kinds whose rows are stored together with what the alert is about, before it is dispatched.
const STORED_BEFORE: [AlertKind; 6] = [
    AlertKind::Notice(NoticeKind::AskedToGetInTouch),
    AlertKind::Notice(NoticeKind::DeviceEnrolled),
    AlertKind::Notice(NoticeKind::HoldSet),
    AlertKind::Notice(NoticeKind::HoldRenewed),
    AlertKind::Notice(NoticeKind::HoldEndsSoon),
    AlertKind::Notice(NoticeKind::HoldEnded),
];

/// Kinds that say that a device is silent. They are of no use any more once the device is released.
const SILENCE_KINDS: [&str; 3] = [
    TamperEventKind::CriticalDeadman.as_str(),
    TamperEventKind::GatewayWitnessMissing.as_str(),
    AlertKind::Notice(NoticeKind::GatewayUsedWhileSilent).as_str(),
];

/// One row for each alert and channel, from before the first attempt until the channel has it. It holds what
/// the alert is about and none of its text.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS alert_retries (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id       TEXT NOT NULL REFERENCES alert_channels(id),
        user_id          TEXT NOT NULL,
        device_id        TEXT NOT NULL,
        kind             TEXT NOT NULL,
        severity         TEXT NOT NULL,
        raised_at        INTEGER NOT NULL,
        attempts         INTEGER NOT NULL DEFAULT 1,
        next_attempt_at  INTEGER NOT NULL
    );
";

/// An alert to send again to one channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueAlert {
    /// The row.
    pub id: i64,
    /// The channel that lacks it.
    pub channel_id: String,
    /// The user it is about.
    pub user_id: String,
    /// The device it is about, or what stands for several.
    pub device_id: String,
    /// Its kind.
    pub kind: String,
    /// Its severity.
    pub severity: TelemetrySeverity,
    /// When it was raised.
    pub raised_at: u64,
    /// The number of this attempt. The first one was 1.
    pub attempt: u32,
    /// Whether the device sent a heartbeat after the alert was raised.
    pub heard_since: bool,
}

/// The wait after an attempt: a minute after the first, then twice as long each time, up to
/// [`LONGEST_RETRY_WAIT_SECS`].
fn wait_after(attempt: u32) -> u64 {
    60_u64
        .checked_shl(attempt.saturating_sub(1).min(10))
        .map_or(LONGEST_RETRY_WAIT_SECS, |wait| {
            wait.min(LONGEST_RETRY_WAIT_SECS)
        })
}

fn read_due(row: &Row<'_>) -> rusqlite::Result<DueAlert> {
    Ok(DueAlert {
        id: row.get("id")?,
        channel_id: row.get("channel_id")?,
        user_id: row.get("user_id")?,
        device_id: row.get("device_id")?,
        kind: row.get("kind")?,
        // One that cannot be read must not keep the alert from being sent.
        severity: TelemetrySeverity::parse(&row.get::<_, String>("severity")?)
            .unwrap_or(TelemetrySeverity::CriticalDeadman),
        raised_at: from_i64(row.get("raised_at")?),
        attempt: row.get::<_, u32>("attempts")?.saturating_add(1),
        heard_since: row.get("heard_since")?,
    })
}

impl WriteTransaction<'_> {
    /// Store a message that is about no user and no device for each channel that takes it, of one moderator or
    /// of all. [`send_again`](crate::alert_retries::send_again) makes the first attempt too. Returns how many
    /// channels get it.
    pub(super) fn queue_message(
        &self,
        moderator_id: Option<&str>,
        kind: AlertKind,
        severity: TelemetrySeverity,
        now: u64,
    ) -> Result<usize, DbError> {
        let channels = self
            .0
            .prepare(
                "SELECT id, enabled, min_severity FROM alert_channels
                  WHERE ?1 IS NULL OR moderator_id = ?1",
            )?
            .query_map(params![moderator_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    channel_takes(row.get(1)?, &row.get::<_, String>(2)?, severity),
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut queued = 0;
        for (channel_id, _) in channels.into_iter().filter(|(_, takes)| *takes) {
            self.queue_first_attempt(&channel_id, ABOUT_NOTHING, kind, severity, now)?;
            queued += 1;
        }
        Ok(queued)
    }

    /// Store that `channel_id` lacks a message about `user_id` and no device.
    /// [`send_again`](crate::alert_retries::send_again) makes the first attempt too.
    pub(crate) fn queue_first_attempt(
        &self,
        channel_id: &str,
        user_id: &str,
        kind: AlertKind,
        severity: TelemetrySeverity,
        now: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO alert_retries
                 (channel_id, user_id, device_id, kind, severity, raised_at, attempts, next_attempt_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?6)",
            params![
                channel_id,
                user_id,
                ABOUT_NOTHING,
                kind.as_str(),
                severity.as_str(),
                to_i64(now)
            ],
        )?;
        Ok(())
    }

    /// Record that `channel_id` is about to get `alert` for the first time, and return the row.
    pub(super) fn add_alert_retry(
        &self,
        channel_id: &str,
        alert: &AlertMessage,
    ) -> Result<i64, DbError> {
        self.0.execute(
            "INSERT INTO alert_retries
                 (channel_id, user_id, device_id, kind, severity, raised_at, next_attempt_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                channel_id,
                alert.user_id,
                alert.device_id,
                alert.kind.as_str(),
                alert.severity.as_str(),
                to_i64(alert.timestamp),
                to_i64(alert.timestamp.saturating_add(wait_after(1))),
            ],
        )?;
        Ok(self.0.last_insert_rowid())
    }

    /// The row that was stored for `alert` together with what it is about.
    fn stored_alert_retry(
        &self,
        channel_id: &str,
        alert: &AlertMessage,
    ) -> Result<Option<i64>, DbError> {
        let row = self.0.query_row(
            "SELECT id FROM alert_retries
              WHERE channel_id = ?1 AND user_id = ?2 AND kind = ?3 AND raised_at = ?4 AND device_id = ?5
                AND attempts = 1
              ORDER BY id LIMIT 1",
            params![
                channel_id,
                alert.user_id,
                alert.kind.as_str(),
                to_i64(alert.timestamp),
                alert.device_id,
            ],
            |row| row.get(0),
        );
        Ok(row.optional()?)
    }
}

impl Database {
    /// Record that `channel_id` is about to get `alert` for the first time, and return the row. An earlier
    /// alert about the same silence of a device is replaced. For a request to get in touch, a new device, a
    /// hold and an exit, the row is there already, from [`Self::insert_asked_check_in`], [`Self::log_enrollment`],
    /// [`WriteTransaction::mark_hold_told`] and `WriteTransaction::queue_for_every_ally`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn store_alert_retry(
        &self,
        channel_id: &str,
        alert: &AlertMessage,
    ) -> Result<i64, DbError> {
        let kind = alert.kind.as_str();
        self.in_transaction(|tx| {
            if SILENCE_KINDS.contains(&kind) {
                tx.0.execute(
                    "DELETE FROM alert_retries
                      WHERE channel_id = ?1 AND device_id = ?2 AND kind = ?3
                        AND raised_at > (SELECT COALESCE(last_heartbeat_at, 0) FROM devices WHERE id = ?2)",
                    params![channel_id, alert.device_id, kind],
                )?;
                // The daily alert about several devices. Each was reported on its own first.
                tx.0.execute(
                    "DELETE FROM alert_retries
                      WHERE channel_id = ?1 AND user_id = ?2 AND kind = ?3 AND device_id = ?4 AND ?4 = ?5",
                    params![channel_id, alert.user_id, kind, SEVERAL_DEVICES, alert.device_id],
                )?;
            }
            if (STORED_BEFORE.contains(&alert.kind) || EXIT_KINDS.contains(&alert.kind))
                && let Some(id) = tx.stored_alert_retry(channel_id, alert)?
            {
                return Ok(id);
            }
            tx.add_alert_retry(channel_id, alert)
        })
    }

    /// The alerts to send again now. The attempt is recorded before it is made, as for
    /// [`Self::claim_alert_summaries`].
    ///
    /// An alert about the silence of a device that was released is dropped. One that was tried
    /// [`ALERT_ATTEMPTS`] times is given up, with an `ALERT_GIVEN_UP` audit entry. A row that cannot be read is
    /// logged and left.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn claim_alert_retries(&self, now: u64) -> Result<Vec<DueAlert>, DbError> {
        self.in_transaction(|tx| {
            let conn = &tx.0;
            conn.execute(
                "DELETE FROM alert_retries
                  WHERE kind IN (?1, ?2)
                    AND device_id IN (SELECT id FROM devices WHERE unenrolled_at IS NOT NULL)",
                params![SILENCE_KINDS[0], SILENCE_KINDS[1]],
            )?;
            // A time further away than the longest wait means that the clock was set back.
            let due: Vec<DueAlert> = conn
                .prepare(
                    "SELECT r.*, COALESCE(d.last_heartbeat_at >= r.raised_at, 0) AS heard_since
                       FROM alert_retries r LEFT JOIN devices d ON d.id = r.device_id
                      WHERE r.next_attempt_at <= ?1 OR r.next_attempt_at > ?1 + ?2
                      ORDER BY r.id",
                )?
                .query_map(
                    params![to_i64(now), to_i64(LONGEST_RETRY_WAIT_SECS)],
                    read_due,
                )?
                .filter_map(|row| {
                    row.inspect_err(
                        |err| tracing::error!(error = %err, "an alert to send again cannot be read"),
                    )
                    .ok()
                })
                .collect();
            let mut claimed = Vec::new();
            for alert in due {
                if alert.attempt > ALERT_ATTEMPTS {
                    tx.append_audit_log(
                        "system",
                        "alert-dispatcher",
                        "ALERT_GIVEN_UP",
                        Some(&alert.channel_id),
                        &serde_json::json!({
                            "alert": alert.kind,
                            "severity": alert.severity,
                            "device_id": alert.device_id,
                            "raised_at": alert.raised_at,
                            "attempts": ALERT_ATTEMPTS,
                        }),
                        now,
                    )?;
                    conn.execute("DELETE FROM alert_retries WHERE id = ?1", params![alert.id])?;
                    continue;
                }
                conn.execute(
                    "UPDATE alert_retries SET attempts = ?2, next_attempt_at = ?3 WHERE id = ?1",
                    params![
                        alert.id,
                        alert.attempt,
                        to_i64(now.saturating_add(wait_after(alert.attempt)))
                    ],
                )?;
                claimed.push(alert);
            }
            Ok(claimed)
        })
    }

    /// Do not try an alert again before `until`, if that is later than planned.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn postpone_alert_retry(&self, id: i64, until: u64) -> Result<(), DbError> {
        self.conn.lock().expect("db lock").execute(
            "UPDATE alert_retries SET next_attempt_at = MAX(next_attempt_at, ?2) WHERE id = ?1",
            params![id, to_i64(until)],
        )?;
        Ok(())
    }

    /// Stop sending an alert again: its channel has it, or does not want it any more.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn finish_alert_retry(&self, id: i64) -> Result<(), DbError> {
        self.conn
            .lock()
            .expect("db lock")
            .execute("DELETE FROM alert_retries WHERE id = ?1", params![id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ALERT_ATTEMPTS, wait_after};

    #[test]
    fn the_wait_doubles_up_to_an_hour_and_all_attempts_take_three_days() {
        let waits: Vec<u64> = (1..=8).map(wait_after).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1_920, 3_600, 3_600]);
        assert_eq!(wait_after(u32::MAX), 3_600);
        let days = (1..=ALERT_ATTEMPTS).map(wait_after).sum::<u64>() / 86_400;
        assert_eq!(days, 3);
    }
}
