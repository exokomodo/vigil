//! Which moderator opened which part of a user's record, on which day.

use rusqlite::params;
use serde::Serialize;

use super::{Database, DbError, from_i64, to_i64};

const SECS_PER_DAY: u64 = 86_400;

/// Days that [`ModeratorViews::days_viewed`] looks back over, with today.
pub const VIEW_WINDOW_DAYS: u64 = 7;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS record_views (
        user_id       TEXT NOT NULL REFERENCES users(id),
        moderator_id  TEXT NOT NULL REFERENCES moderators(id),
        day           INTEGER NOT NULL,
        kind          TEXT NOT NULL,
        PRIMARY KEY (user_id, moderator_id, day, kind)
    ) WITHOUT ROWID;
";

/// A part of a user's record that a moderator can open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// The dashboard, which has a digest of every assigned user.
    Overview,
    /// The accountability digest.
    Digest,
    /// Usage by app and website.
    Usage,
    /// The week of time use.
    TimeUse,
    /// Silent periods.
    Gaps,
    /// Reported events.
    Events,
    /// Devices, with those managed over Apple MDM.
    Devices,
    /// Access and release requests.
    Requests,
    /// Check-ins.
    CheckIns,
    /// Who holds which passcode.
    HeldPasscodes,
    /// Audit entries about the user.
    Audit,
    /// The policy in force, as compared with a new one.
    Policy,
    /// What the user suggested to block.
    BlockSuggestions,
}

impl RecordKind {
    /// The name that the database and the audit log use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Digest => "digest",
            Self::Usage => "usage",
            Self::TimeUse => "time_use",
            Self::Gaps => "gaps",
            Self::Events => "events",
            Self::Devices => "devices",
            Self::Requests => "requests",
            Self::CheckIns => "check_ins",
            Self::HeldPasscodes => "held_passcodes",
            Self::Audit => "audit",
            Self::Policy => "policy",
            Self::BlockSuggestions => "block_suggestions",
        }
    }
}

/// How lately a moderator opened a user's record. It has days and never times, because a time would
/// show the user when nobody is looking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeratorViews {
    /// The moderator's display name.
    pub display_name: String,
    /// When the UTC day of the latest view began (Unix seconds). `None` if no view was recorded.
    pub last_viewed_day: Option<u64>,
    /// On how many of the last [`VIEW_WINDOW_DAYS`] days, with today, the record was opened.
    pub days_viewed: u64,
}

/// Somebody who helps a user, as the user sees them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllyOfUser {
    /// The moderator's display name.
    pub display_name: String,
    /// What they are for the user now.
    pub role: String,
    /// When they got their first role for the user (Unix seconds).
    pub since_at: u64,
    /// Whether the user invited them, and no primary ally has approved them yet.
    pub awaits_approval: bool,
}

impl Database {
    /// Everybody who has a role for `user_id`, in the order in which they came.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_allies_of(&self, user_id: &str) -> Result<Vec<AllyOfUser>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT m.display_name, a.role, a.created_at,
                    EXISTS (SELECT 1 FROM unapproved_allies n
                             WHERE n.moderator_id = a.moderator_id AND n.user_id = a.user_id)
               FROM moderator_assignments a JOIN moderators m ON m.id = a.moderator_id
              WHERE a.user_id = ?1 ORDER BY a.created_at, m.id",
        )?;
        let rows = stmt.query_map([user_id], |r| {
            Ok(AllyOfUser {
                display_name: r.get(0)?,
                role: r.get(1)?,
                since_at: from_i64(r.get(2)?),
                awaits_approval: r.get(3)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Record that a moderator sees `kind` of `user_id`'s record, or of every assigned user's when it is
    /// `None`. The first view of a day also writes `RECORD_VIEWED` to the audit log.
    ///
    /// Call it before the data leaves the server, and send nothing if it fails.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_view(
        &self,
        moderator_id: &str,
        user_id: Option<&str>,
        kind: RecordKind,
        now: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            let first_today =
                tx.0.prepare(
                    "INSERT INTO record_views (user_id, moderator_id, day, kind)
                     SELECT user_id, moderator_id, ?3, ?4 FROM moderator_assignments
                      WHERE moderator_id = ?1 AND (?2 IS NULL OR user_id = ?2)
                     ON CONFLICT DO NOTHING
                     RETURNING user_id",
                )?
                .query_map(
                    params![
                        moderator_id,
                        user_id,
                        to_i64(now / SECS_PER_DAY),
                        kind.as_str()
                    ],
                    |r| r.get(0),
                )?
                .collect::<Result<Vec<String>, _>>()?;
            for user in first_today {
                tx.append_audit_log(
                    "moderator",
                    moderator_id,
                    "RECORD_VIEWED",
                    Some(&user),
                    &serde_json::json!({ "kind": kind.as_str() }),
                    now,
                )?;
            }
            Ok(())
        })
    }

    /// How lately each moderator assigned to `user_id` opened the user's record. An ally whose account was deleted stays in
    /// the list as long as one of their views is within [`VIEW_WINDOW_DAYS`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_moderator_views(
        &self,
        user_id: &str,
        now: u64,
    ) -> Result<Vec<ModeratorViews>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT m.display_name, MAX(v.day), COUNT(DISTINCT CASE WHEN v.day > ?2 THEN v.day END)
               FROM (SELECT user_id, moderator_id FROM moderator_assignments
                     UNION
                     SELECT v.user_id, v.moderator_id
                       FROM record_views v JOIN deleted_ally_accounts d ON d.moderator_id = v.moderator_id
                      WHERE v.day > ?2) a
               JOIN moderators m ON m.id = a.moderator_id
               LEFT JOIN record_views v
                 ON v.user_id = a.user_id AND v.moderator_id = a.moderator_id
              WHERE a.user_id = ?1
              GROUP BY m.id
              ORDER BY m.display_name, m.id",
        )?;
        let before_window = to_i64(now / SECS_PER_DAY) - to_i64(VIEW_WINDOW_DAYS);
        let rows = stmt.query_map(params![user_id, before_window], |r| {
            let last_day: Option<i64> = r.get(1)?;
            Ok(ModeratorViews {
                display_name: r.get(0)?,
                last_viewed_day: last_day.map(|day| from_i64(day) * SECS_PER_DAY),
                days_viewed: from_i64(r.get(2)?),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}
