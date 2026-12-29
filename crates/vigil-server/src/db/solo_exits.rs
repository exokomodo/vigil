//! Exits of people who leave alone: the notices of each device, who has seen them, and what its heartbeats say.

use std::collections::HashMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use vigil_core::{ExitStep, SignedExitMessage};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};
use crate::notify::AlertMessage;

/// `refused_at` is when the device said that it had finished before it could have. Such an exit never counts as finished.
///
/// `least_wait_secs` is the shortest wait that was allowed when a heartbeat first named the exit.
///
/// `solo_exit_reports` has one row for each device that ever said something about an exit, or did not say it when it
/// should have.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS solo_exits (
        exit_id            TEXT PRIMARY KEY,
        device_id          TEXT NOT NULL REFERENCES devices(id),
        wait_secs          INTEGER NOT NULL,
        declared_at        INTEGER NOT NULL,
        way                TEXT,
        refused_at         INTEGER,
        half_time_told_at  INTEGER,
        overdue_told_at    INTEGER,
        repeated_at        INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_solo_exits_device ON solo_exits (device_id, declared_at);

    CREATE TABLE IF NOT EXISTS solo_exit_notices (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        exit_id        TEXT NOT NULL REFERENCES solo_exits(exit_id),
        step           TEXT NOT NULL,
        notice_sha256  TEXT NOT NULL,
        payload_jcs    TEXT NOT NULL,
        signature_b64  TEXT NOT NULL,
        received_at    INTEGER NOT NULL,
        allies_told    INTEGER NOT NULL,
        UNIQUE (exit_id, step)
    );

    CREATE TABLE IF NOT EXISTS solo_exit_seen (
        exit_id       TEXT NOT NULL REFERENCES solo_exits(exit_id),
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        seen_at       INTEGER NOT NULL,
        PRIMARY KEY (exit_id, moderator_id)
    );

    CREATE TABLE IF NOT EXISTS solo_exit_reports (
        device_id              TEXT PRIMARY KEY REFERENCES devices(id),
        exit_id                TEXT,
        last_step              TEXT,
        without_server_since   INTEGER,
        least_wait_secs        INTEGER,
        difference             TEXT,
        told_at                INTEGER,
        refused_notice_sha256  TEXT
    );
";

/// How the exits of the device `d` ended, as JSON of [`LeftAlone`], or `NULL`. One that was finished comes first.
pub(super) const LEFT_ALONE: &str =
    "(SELECT json_object('way', x.way, 'refused_at', x.refused_at) FROM solo_exits x
      WHERE x.device_id = d.id AND (x.way IS NOT NULL OR x.refused_at IS NOT NULL)
      ORDER BY x.way IS NULL, x.rowid DESC LIMIT 1)";

/// Whether the person of the device `d` left alone, which is no release by the key holders.
pub(super) const HAS_LEFT_ALONE: &str =
    "EXISTS (SELECT 1 FROM solo_exits x WHERE x.device_id = d.id AND x.way IS NOT NULL)";

/// What became of the exit of a person who left alone, or said so. Such a device is not one that key holders released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftAlone {
    /// `after_the_wait` or `without_server`. `None` if the server accepted no finished exit.
    pub way: Option<String>,
    /// When the device said that an exit was finished, and the server did not accept that.
    pub refused_at: Option<u64>,
}

/// An ally who said that they have seen an exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SeenBy {
    pub(crate) moderator_id: String,
    pub(crate) display_name: String,
    pub(crate) seen_at: u64,
}

/// A notice that the server refused. The step and the reason are fixed words of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RefusedNotice {
    pub(crate) exit_id: String,
    pub(crate) step: String,
    pub(crate) reason: String,
    pub(crate) refused_at: u64,
}

/// The notices of a device that the server refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RefusedNotices {
    /// Newest first.
    pub(crate) latest: Vec<RefusedNotice>,
    pub(crate) total: u64,
    /// For each known exit that the device said was finished when it was not, when it first said so.
    pub(crate) finished: HashMap<String, u64>,
}

/// A notice that the server has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredNotice {
    pub(crate) step: ExitStep,
    pub(crate) sha256: String,
    pub(crate) received_at: u64,
    pub(crate) allies_told: u32,
}

/// An exit with its notices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExitRecord {
    pub(crate) exit_id: String,
    pub(crate) device_id: String,
    pub(crate) wait_secs: u64,
    /// When the server received the declaration.
    pub(crate) declared_at: u64,
    /// How it was finished, if it was.
    pub(crate) way: Option<String>,
    pub(crate) refused_at: Option<u64>,
    pub(crate) half_time_told_at: Option<u64>,
    pub(crate) overdue_told_at: Option<u64>,
    pub(crate) repeated_at: Option<u64>,
    /// Oldest first, and never empty.
    pub(crate) notices: Vec<StoredNotice>,
}

impl ExitRecord {
    pub(crate) fn last(&self) -> Option<&StoredNotice> {
        self.notices.last()
    }

    pub(crate) fn last_step(&self) -> Option<ExitStep> {
        self.last().map(|notice| notice.step)
    }

    pub(crate) fn is_running(&self) -> bool {
        self.last_step().is_some_and(ExitStep::is_running)
    }
}

/// What the last heartbeat said about an exit, compared with the notices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReportRecord {
    pub(crate) exit_id: Option<String>,
    pub(crate) last_step: Option<ExitStep>,
    /// Since when the device has lacked what it needs from the server, as far as the server can tell.
    pub(crate) without_server_since: Option<u64>,
    /// The shortest wait that was allowed when a heartbeat first named the exit.
    pub(crate) least_wait_secs: Option<u64>,
    pub(crate) difference: Option<String>,
    /// When the allies were last told of the difference.
    pub(crate) told_at: Option<u64>,
}

/// A policy that was published for a device, as far as the wait of an exit needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyForWait {
    pub(crate) version: u64,
    pub(crate) sha256: String,
    pub(crate) payload_jcs: String,
}

/// The policy that a device had in its last accepted heartbeat. The version is 0 if it had none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportedPolicy {
    pub(crate) version: u64,
    /// `None` if the device named no digest.
    pub(crate) sha256: Option<String>,
}

/// Something that the allies are told once about an exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToldOnce {
    HalfTime,
    Overdue,
    Repeated,
}

const EXIT_COLUMNS: &str = "exit_id, device_id, wait_secs, declared_at, way, refused_at,
                            half_time_told_at, overdue_told_at, repeated_at";

fn read_exit(r: &Row<'_>) -> rusqlite::Result<ExitRecord> {
    let time = |column| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(column)?.map(from_i64));
    Ok(ExitRecord {
        exit_id: r.get(0)?,
        device_id: r.get(1)?,
        wait_secs: from_i64(r.get(2)?),
        declared_at: from_i64(r.get(3)?),
        way: r.get(4)?,
        refused_at: time(5)?,
        half_time_told_at: time(6)?,
        overdue_told_at: time(7)?,
        repeated_at: time(8)?,
        notices: Vec::new(),
    })
}

fn read_step(column: usize, text: &str) -> rusqlite::Result<ExitStep> {
    ExitStep::parse(text).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(column, "step".to_owned(), rusqlite::types::Type::Text)
    })
}

impl WriteTransaction<'_> {
    fn with_notices(&self, exit: Option<ExitRecord>) -> Result<Option<ExitRecord>, DbError> {
        let Some(mut exit) = exit else {
            return Ok(None);
        };
        exit.notices = self
            .0
            .prepare(
                "SELECT step, notice_sha256, received_at, allies_told FROM solo_exit_notices
                  WHERE exit_id = ?1 ORDER BY id",
            )?
            .query_map([&exit.exit_id], |r| {
                Ok(StoredNotice {
                    step: read_step(0, &r.get::<_, String>(0)?)?,
                    sha256: r.get(1)?,
                    received_at: from_i64(r.get(2)?),
                    allies_told: r.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(Some(exit))
    }

    /// The exit with this ID, of whatever device.
    pub(crate) fn solo_exit(&self, exit_id: &str) -> Result<Option<ExitRecord>, DbError> {
        let exit = self
            .0
            .query_row(
                &format!("SELECT {EXIT_COLUMNS} FROM solo_exits WHERE exit_id = ?1"),
                [exit_id],
                read_exit,
            )
            .optional()?;
        self.with_notices(exit)
    }

    /// The exit that the device declared last.
    pub(crate) fn latest_solo_exit(&self, device_id: &str) -> Result<Option<ExitRecord>, DbError> {
        let exit = self
            .0
            .query_row(
                &format!(
                    "SELECT {EXIT_COLUMNS} FROM solo_exits WHERE device_id = ?1 ORDER BY rowid DESC LIMIT 1"
                ),
                [device_id],
                read_exit,
            )
            .optional()?;
        self.with_notices(exit)
    }

    /// The exits that the device declared last, newest first, and how many there are in all.
    pub(crate) fn solo_exits_of(
        &self,
        device_id: &str,
        limit: u32,
    ) -> Result<(Vec<ExitRecord>, u64), DbError> {
        let exits = self
            .0
            .prepare(&format!(
                "SELECT {EXIT_COLUMNS} FROM solo_exits WHERE device_id = ?1 ORDER BY rowid DESC LIMIT ?2"
            ))?
            .query_map(params![device_id, limit], read_exit)?
            .collect::<Result<Vec<_>, _>>()?;
        let exits = exits
            .into_iter()
            .filter_map(|exit| self.with_notices(Some(exit)).transpose())
            .collect::<Result<_, _>>()?;
        let total = self.0.query_row(
            "SELECT COUNT(*) FROM solo_exits WHERE device_id = ?1",
            [device_id],
            |r| r.get(0),
        )?;
        Ok((exits, from_i64(total)))
    }

    /// The allies who said that they have seen the exit, also those who are no longer assigned.
    pub(crate) fn exit_seen_by(&self, exit_id: &str) -> Result<Vec<SeenBy>, DbError> {
        self.0
            .prepare(
                "SELECT s.moderator_id, m.display_name, s.seen_at
                   FROM solo_exit_seen s JOIN moderators m ON m.id = s.moderator_id
                  WHERE s.exit_id = ?1 ORDER BY s.seen_at, s.moderator_id",
            )?
            .query_map([exit_id], |r| {
                Ok(SeenBy {
                    moderator_id: r.get(0)?,
                    display_name: r.get(1)?,
                    seen_at: from_i64(r.get(2)?),
                })
            })?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    /// The notices of the device that the server refused, with the `limit` latest ones in full.
    pub(crate) fn refused_exit_notices(
        &self,
        device_id: &str,
        limit: u32,
    ) -> Result<RefusedNotices, DbError> {
        // The audit log has no index for this, so it is only read if there is something to find.
        let any: bool = self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM solo_exit_reports
                             WHERE device_id = ?1 AND refused_notice_sha256 IS NOT NULL)",
            [device_id],
            |r| r.get(0),
        )?;
        if !any {
            return Ok(RefusedNotices::default());
        }
        let latest = self
            .0
            .prepare(
                "SELECT details_json ->> 'exit_id', details_json ->> 'step', details_json ->> 'reason', created_at
                   FROM audit_log WHERE action = 'SOLO_EXIT_NOTICE_REFUSED' AND target_id = ?1
                  ORDER BY id DESC LIMIT ?2",
            )?
            .query_map(params![device_id, limit], |r| {
                Ok(RefusedNotice {
                    exit_id: r.get(0)?,
                    step: r.get(1)?,
                    reason: r.get(2)?,
                    refused_at: from_i64(r.get(3)?),
                })
            })?
            .collect::<Result<_, _>>()?;
        let total = self.0.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'SOLO_EXIT_NOTICE_REFUSED' AND target_id = ?1",
            [device_id],
            |r| r.get(0),
        )?;
        let finished = self
            .0
            .prepare(
                "SELECT x.exit_id, MIN(a.created_at)
                   FROM audit_log a JOIN solo_exits x ON x.exit_id = a.details_json ->> 'exit_id'
                  WHERE a.action = 'SOLO_EXIT_NOTICE_REFUSED' AND a.target_id = ?1 AND x.device_id = ?1
                    AND a.details_json ->> 'step' = 'finished'
                  GROUP BY x.exit_id",
            )?
            .query_map([device_id], |r| Ok((r.get(0)?, from_i64(r.get(1)?))))?
            .collect::<Result<_, _>>()?;
        Ok(RefusedNotices {
            latest,
            total: from_i64(total),
            finished,
        })
    }

    /// The last step of each exit that the device declared since `since`, oldest first.
    pub(crate) fn recent_exit_steps(
        &self,
        device_id: &str,
        since: u64,
    ) -> Result<Vec<ExitStep>, DbError> {
        self.0
            .prepare(
                "SELECT (SELECT step FROM solo_exit_notices n WHERE n.exit_id = x.exit_id ORDER BY n.id DESC LIMIT 1)
                   FROM solo_exits x WHERE x.device_id = ?1 AND x.declared_at >= ?2 ORDER BY x.rowid",
            )?
            .query_map(params![device_id, to_i64(since)], |r| {
                read_step(0, &r.get::<_, String>(0)?)
            })?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    pub(crate) fn insert_solo_exit(
        &self,
        exit_id: &str,
        device_id: &str,
        wait_secs: u64,
        now: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO solo_exits (exit_id, device_id, wait_secs, declared_at) VALUES (?1, ?2, ?3, ?4)",
            params![exit_id, device_id, to_i64(wait_secs), to_i64(now)],
        )?;
        Ok(())
    }

    pub(crate) fn insert_exit_notice(
        &self,
        exit_id: &str,
        notice: &StoredNotice,
        message: &SignedExitMessage,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO solo_exit_notices
                 (exit_id, step, notice_sha256, payload_jcs, signature_b64, received_at, allies_told)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                exit_id,
                notice.step.as_str(),
                notice.sha256,
                message.payload_jcs,
                message.signature_ed25519,
                to_i64(notice.received_at),
                notice.allies_told,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn set_exit_way(&self, exit_id: &str, way: &str) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE solo_exits SET way = ?2 WHERE exit_id = ?1",
            params![exit_id, way],
        )?;
        Ok(())
    }

    /// Note that the device said too early that the exit was finished.
    pub(crate) fn refuse_exit(&self, exit_id: &str, now: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE solo_exits SET refused_at = COALESCE(refused_at, ?2) WHERE exit_id = ?1",
            params![exit_id, to_i64(now)],
        )?;
        Ok(())
    }

    /// Store for every enabled channel of every ally of the user, in any role, that it lacks `alert`. Returns how many
    /// allies have such a channel, without those whom the user invited and nobody approved.
    pub(crate) fn queue_for_every_ally(&self, alert: &AlertMessage) -> Result<u32, DbError> {
        let channels = self.ally_channels(&alert.user_id)?;
        for (channel_id, _) in &channels {
            self.add_alert_retry(channel_id, alert)?;
        }
        let mut allies: Vec<String> = channels.into_iter().map(|(_, ally)| ally).collect();
        allies.dedup();
        let mut told = 0;
        for ally in allies {
            told += u32::from(!self.awaits_approval(&ally, &alert.user_id)?);
        }
        Ok(told)
    }

    /// Every enabled channel of every ally of `user_id`, in any role, with the ID of the ally.
    pub(super) fn ally_channels(&self, user_id: &str) -> Result<Vec<(String, String)>, DbError> {
        self.0
            .prepare(
                "SELECT c.id, c.moderator_id
                   FROM alert_channels c JOIN moderator_assignments a ON a.moderator_id = c.moderator_id
                  WHERE a.user_id = ?1 AND c.enabled = 1 ORDER BY c.moderator_id, c.id",
            )?
            .query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    /// Record that an ally has seen the notices of an exit. Returns `false` if they had said so before.
    pub(crate) fn mark_exit_seen(
        &self,
        exit_id: &str,
        moderator_id: &str,
        now: u64,
    ) -> Result<bool, DbError> {
        let added = self.0.execute(
            "INSERT OR IGNORE INTO solo_exit_seen (exit_id, moderator_id, seen_at) VALUES (?1, ?2, ?3)",
            params![exit_id, moderator_id, to_i64(now)],
        )?;
        Ok(added == 1)
    }

    pub(crate) fn is_exit_seen(&self, exit_id: &str) -> Result<bool, DbError> {
        Ok(self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM solo_exit_seen WHERE exit_id = ?1)",
            [exit_id],
            |r| r.get(0),
        )?)
    }

    /// Record that the allies are told of `what`. Returns `false` if they were before.
    pub(crate) fn mark_exit_told(
        &self,
        exit_id: &str,
        what: ToldOnce,
        now: u64,
    ) -> Result<bool, DbError> {
        let sql = match what {
            ToldOnce::HalfTime => {
                "UPDATE solo_exits SET half_time_told_at = ?2 WHERE exit_id = ?1 AND half_time_told_at IS NULL"
            }
            ToldOnce::Overdue => {
                "UPDATE solo_exits SET overdue_told_at = ?2 WHERE exit_id = ?1 AND overdue_told_at IS NULL"
            }
            ToldOnce::Repeated => {
                "UPDATE solo_exits SET repeated_at = ?2 WHERE exit_id = ?1 AND repeated_at IS NULL"
            }
        };
        Ok(self.0.execute(sql, params![exit_id, to_i64(now)])? == 1)
    }

    /// When the device last sent a heartbeat, or was enrolled.
    pub(crate) fn last_contact(&self, device_id: &str) -> Result<u64, DbError> {
        let at = self.0.query_row(
            "SELECT COALESCE(last_heartbeat_at, enrolled_at) FROM devices WHERE id = ?1",
            [device_id],
            |r| r.get(0),
        )?;
        Ok(from_i64(at))
    }

    /// The policy in the last accepted heartbeat of the device, or `None` if there was no heartbeat.
    pub(crate) fn reported_policy(
        &self,
        device_id: &str,
    ) -> Result<Option<ReportedPolicy>, DbError> {
        Ok(self
            .0
            .query_row(
                "SELECT d.active_policy_version, r.policy_sha256
                   FROM devices d LEFT JOIN device_policy_reports r ON r.device_id = d.id
                  WHERE d.id = ?1 AND d.last_heartbeat_at IS NOT NULL",
                [device_id],
                |r| {
                    Ok(ReportedPolicy {
                        version: from_i64(r.get(0)?),
                        sha256: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Every policy that the device can verify, in the order of [`Database::get_latest_policy`], newest first.
    pub(crate) fn policies_for_wait(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Vec<PolicyForWait>, DbError> {
        self.0
            .prepare(
                "SELECT version, payload_sha256, payload_jcs FROM policies
                  WHERE user_id = ?1 AND (device_id = ?2 OR device_id IS NULL)
                    AND NOT EXISTS (
                        SELECT 1 FROM device_moderator_pins p
                        WHERE p.device_id = ?2 AND p.moderator_key_id <> policies.moderator_key_id
                    )
                  ORDER BY version DESC, (device_id IS NOT NULL) DESC",
            )?
            .query_map([user_id, device_id], |r| {
                Ok(PolicyForWait {
                    version: from_i64(r.get(0)?),
                    sha256: r.get(1)?,
                    payload_jcs: r.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    pub(crate) fn exit_report(&self, device_id: &str) -> Result<Option<ReportRecord>, DbError> {
        Ok(self
            .0
            .query_row(
                "SELECT exit_id, last_step, without_server_since, difference, told_at, least_wait_secs
                   FROM solo_exit_reports WHERE device_id = ?1",
                [device_id],
                |r| {
                    let time =
                        |c| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(c)?.map(from_i64));
                    let step: Option<String> = r.get(1)?;
                    Ok(ReportRecord {
                        exit_id: r.get(0)?,
                        last_step: step.map(|step| read_step(1, &step)).transpose()?,
                        without_server_since: time(2)?,
                        difference: r.get(3)?,
                        told_at: time(4)?,
                        least_wait_secs: time(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn store_exit_report(
        &self,
        device_id: &str,
        report: &ReportRecord,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO solo_exit_reports
                 (device_id, exit_id, last_step, without_server_since, difference, told_at, least_wait_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (device_id) DO UPDATE SET
                 exit_id = excluded.exit_id, last_step = excluded.last_step,
                 without_server_since = excluded.without_server_since,
                 difference = excluded.difference, told_at = excluded.told_at,
                 least_wait_secs = excluded.least_wait_secs",
            params![
                device_id,
                report.exit_id,
                report.last_step.map(ExitStep::as_str),
                report.without_server_since.map(to_i64),
                report.difference,
                report.told_at.map(to_i64),
                report.least_wait_secs.map(to_i64),
            ],
        )?;
        Ok(())
    }

    /// Record which notice of the device was refused last. Returns `false` if it is the same as before, so that a device
    /// that sends it again and again is not reported each time.
    pub(crate) fn note_refused_notice(
        &self,
        device_id: &str,
        sha256: &str,
    ) -> Result<bool, DbError> {
        let changed = self.0.execute(
            "INSERT INTO solo_exit_reports (device_id, refused_notice_sha256) VALUES (?1, ?2)
             ON CONFLICT (device_id) DO UPDATE SET refused_notice_sha256 = excluded.refused_notice_sha256
               WHERE refused_notice_sha256 IS NOT excluded.refused_notice_sha256",
            params![device_id, sha256],
        )?;
        Ok(changed == 1)
    }

    /// A time as `YYYY-MM-DD HH:MM UTC`.
    pub(crate) fn utc_minute(&self, at: u64) -> Result<String, DbError> {
        Ok(self.0.query_row(
            "SELECT strftime('%Y-%m-%d %H:%M UTC', ?1, 'unixepoch')",
            [to_i64(at)],
            |r| r.get(0),
        )?)
    }
}

impl Database {
    /// The device and the exit ID of every exit that runs, on devices that were not released.
    #[allow(clippy::missing_panics_doc)]
    pub(crate) fn running_solo_exits(&self) -> Result<Vec<(String, String)>, DbError> {
        self.conn
            .lock()
            .expect("db lock")
            .prepare(
                "SELECT x.device_id, x.exit_id FROM solo_exits x JOIN devices d ON d.id = x.device_id
                  WHERE d.unenrolled_at IS NULL
                    AND NOT EXISTS (SELECT 1 FROM solo_exit_notices n WHERE n.exit_id = x.exit_id
                                       AND n.step IN ('finished', 'cancelled', 'lapsed'))
                  ORDER BY x.rowid",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }
}
