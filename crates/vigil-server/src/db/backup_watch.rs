//! Whether backups of the server have stopped, and that its moderators were told.

use rusqlite::{OptionalExtension as _, params};
use vigil_core::TelemetrySeverity;

use super::{Database, DbError, channel_takes, from_i64, to_i64};
use crate::backups::STOPPED_AFTER_SECS;
use crate::notify::{ABOUT_NOTHING, AlertKind, NoticeKind};

const STOPPED: &str = AlertKind::Notice(NoticeKind::BackupsStopped).as_str();
const RUN_AGAIN: &str = AlertKind::Notice(NoticeKind::BackupsRunAgain).as_str();

/// Channels take this level unless their moderator changed it. Both messages have it, so whoever hears the
/// first hears the second.
const SEVERITY: TelemetrySeverity = TelemetrySeverity::Warn;

/// At most one row. `newest_at` is when the newest copy seen was made, or when the server first looked if it has
/// seen none. `stopped` is 1 from the message that backups have stopped until the one that they run again.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS backup_watch (
        id         INTEGER PRIMARY KEY CHECK (id = 1),
        newest_at  INTEGER NOT NULL,
        stopped    INTEGER NOT NULL
    );
";

impl Database {
    /// Record a look at the backups. `newest` is when the newest copy was made, or `None` if none was found or the
    /// directory could not be read. If backups have stopped or run again since the last look, a message for each
    /// channel that takes it is stored in the same transaction, for
    /// [`send_again`](crate::alert_retries::send_again) to send, and the notice is returned.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn record_backup_look(
        &self,
        newest: Option<u64>,
        now: u64,
    ) -> Result<Option<NoticeKind>, DbError> {
        self.in_transaction(|tx| {
            let conn = &tx.0;
            let before = conn
                .query_row("SELECT newest_at, stopped FROM backup_watch", [], |row| {
                    Ok((from_i64(row.get(0)?), row.get::<_, bool>(1)?))
                })
                .optional()?;
            let was_stopped = before.is_some_and(|(_, stopped)| stopped);
            // A time in the future comes from a clock that was wrong, and would put off the message.
            let newest_at = newest
                .or(before.map(|(newest_at, _)| newest_at))
                .map_or(now, |at| at.min(now));
            let old = now - newest_at > STOPPED_AFTER_SECS;
            // Only a copy shows that backups run again.
            let stopped = old || (was_stopped && newest.is_none());
            if before != Some((newest_at, stopped)) {
                conn.execute(
                    "INSERT OR REPLACE INTO backup_watch (id, newest_at, stopped) VALUES (1, ?1, ?2)",
                    params![to_i64(newest_at), stopped],
                )?;
            }
            if stopped == was_stopped {
                return Ok(None);
            }
            let (notice, kind) = if stopped {
                (NoticeKind::BackupsStopped, STOPPED)
            } else {
                (NoticeKind::BackupsRunAgain, RUN_AGAIN)
            };
            // What a channel still lacks is out of date now.
            conn.execute(
                "DELETE FROM alert_retries WHERE kind IN (?1, ?2)",
                params![STOPPED, RUN_AGAIN],
            )?;
            let channels = conn
                .prepare("SELECT id, enabled, min_severity FROM alert_channels")?
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        channel_takes(row.get(1)?, &row.get::<_, String>(2)?, SEVERITY),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (channel_id, _) in channels.into_iter().filter(|(_, takes)| *takes) {
                conn.execute(
                    "INSERT INTO alert_retries
                         (channel_id, user_id, device_id, kind, severity, raised_at, attempts, next_attempt_at)
                     VALUES (?1, ?2, ?2, ?3, ?4, ?5, 0, ?5)",
                    params![channel_id, ABOUT_NOTHING, kind, SEVERITY.as_str(), to_i64(now)],
                )?;
            }
            Ok(Some(notice))
        })
    }

    /// Forget when the newest copy was made, because the operator no longer names a directory. That backups have
    /// stopped is kept, so that it is not said again if the directory is only left out for a while.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn forget_backup_looks(&self) -> Result<(), DbError> {
        self.conn
            .lock()
            .expect("db lock")
            .execute("DELETE FROM backup_watch WHERE stopped = 0", [])?;
        Ok(())
    }
}
