//! How long each kind of data is kept, a shorter time that waits, and up to which day the entries of a person ended.
//! [`crate::end_dates`] has the rules in words.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension as _, Row, Transaction, params};
use serde::{Deserialize, Serialize};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};
use crate::end_dates::{NOTICE_SECS, SECS_PER_DAY};

/// Created only by the upgrade step and not at every start. If a table is lost, reading it fails and nothing is deleted.
///
/// `days` of `NULL` is no end, and 0 means that nothing was stored before the first start. So the first value that the
/// operator gives is shorter than what a database in use had, and longer than what a new one had.
///
/// `entry_deletions` has a row for each person and kind. `deleted_before` is `NULL` while nothing ended. If the row is
/// missing, nobody knows whether something did.
const SCHEMA: &str = "
    CREATE TABLE kept_times (
        data          TEXT PRIMARY KEY CHECK (data IN ('time_in_apps', 'heartbeats', 'entries')),
        days          INTEGER,
        next_days     INTEGER,
        announced_at  INTEGER,
        last_cutoff   INTEGER,
        CHECK ((next_days IS NULL) = (announced_at IS NULL)),
        CHECK (next_days IS NULL OR days IS NULL OR next_days < days)
    );

    CREATE TABLE entry_deletions (
        user_id         TEXT NOT NULL REFERENCES users(id),
        kind            TEXT NOT NULL CHECK (kind IN (
                            'events', 'check_ins', 'access_requests', 'suggestions', 'log_entries', 'time_in_apps')),
        deleted_before  INTEGER,
        PRIMARY KEY (user_id, kind)
    );

    CREATE TRIGGER entry_deletions_begin AFTER INSERT ON users
    BEGIN
        INSERT INTO entry_deletions (user_id, kind) VALUES
            (NEW.id, 'events'), (NEW.id, 'check_ins'), (NEW.id, 'access_requests'), (NEW.id, 'suggestions'),
            (NEW.id, 'log_entries'), (NEW.id, 'time_in_apps');
    END;
";

/// Schema version 11. No earlier version deleted entries, but each deleted time in apps and did not note for whom.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    if tx.table_exists(None, "kept_times")? {
        return Ok(());
    }
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(
        "INSERT INTO kept_times (data, days)
         SELECT d.data, CASE WHEN EXISTS (SELECT 1 FROM users) OR EXISTS (SELECT 1 FROM moderators) THEN NULL ELSE 0 END
           FROM (SELECT 'time_in_apps' AS data UNION SELECT 'heartbeats' UNION SELECT 'entries') d;
         INSERT INTO entry_deletions (user_id, kind)
         SELECT u.id, k.kind FROM users u, (
             SELECT 'events' AS kind UNION SELECT 'check_ins' UNION SELECT 'access_requests'
             UNION SELECT 'suggestions' UNION SELECT 'log_entries') k;",
    )?;
    Ok(())
}

/// What a time is for. Each has an option of the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptData {
    /// Reported time in apps and websites.
    TimeInApps,
    /// Heartbeats of devices.
    Heartbeats,
    /// Events, check-ins, answered requests and suggestions, and most entries of the log.
    Entries,
}

impl KeptData {
    /// All of them.
    pub const ALL: [Self; 3] = [Self::TimeInApps, Self::Heartbeats, Self::Entries];

    const fn as_str(self) -> &'static str {
        match self {
            Self::TimeInApps => "time_in_apps",
            Self::Heartbeats => "heartbeats",
            Self::Entries => "entries",
        }
    }
}

/// A kind of entry of which [`EntriesDeleted`] has the date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Reported events.
    Events,
    /// Check-ins and notes to them.
    CheckIns,
    /// Requests for access that were answered.
    AccessRequests,
    /// Suggestions that were answered.
    Suggestions,
    /// Entries of the log.
    LogEntries,
    /// Time in apps and websites.
    TimeInApps,
}

impl EntryKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::CheckIns => "check_ins",
            Self::AccessRequests => "access_requests",
            Self::Suggestions => "suggestions",
            Self::LogEntries => "log_entries",
            Self::TimeInApps => "time_in_apps",
        }
    }
}

/// How long data of one kind is kept, and what will change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KeptTime {
    /// Of which data.
    pub data: KeptData,
    /// Days that apply now. `None` while it has no end, which is so after the update of an older server.
    pub days: Option<u32>,
    /// A shorter time that was announced.
    pub next: Option<NextTime>,
}

/// A shorter time that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NextTime {
    /// Days from then on.
    pub days: u32,
    /// From when at the earliest. It is later if the server is off in the meantime.
    pub from: u64,
}

/// Up to when entries of one kind ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Deleted {
    /// Entries from before this time ended on schedule and are not shown any more. `None` if none did.
    pub before: Option<u64>,
}

/// What ended on schedule in the record of one person. A kind is `None` if the server does not know. It is the same with
/// and without a [hold](crate::holds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntriesDeleted {
    /// The person.
    pub user_id: String,
    /// Events.
    pub events: Option<Deleted>,
    /// Check-ins.
    pub check_ins: Option<Deleted>,
    /// Answered requests for access.
    pub access_requests: Option<Deleted>,
    /// Answered suggestions.
    pub suggestions: Option<Deleted>,
    /// Entries of the log.
    pub log_entries: Option<Deleted>,
    /// Time in apps. The time is midnight in UTC of the first day that is kept.
    pub time_in_apps: Option<Deleted>,
}

/// What became of the value that the operator gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeChange {
    /// It is known already.
    None,
    /// A shorter time waits from now on.
    Announced,
    /// The shorter time that waited does not come.
    Dropped,
    /// Another time applies now.
    Applies,
}

struct Stored {
    days: Option<u32>,
    next: Option<(u32, u64)>,
    last_cutoff: Option<u64>,
}

fn read_stored(r: &Row<'_>) -> rusqlite::Result<Stored> {
    let next_days: Option<u32> = r.get(1)?;
    let announced_at = r.get::<_, Option<i64>>(2)?.map(from_i64);
    Ok(Stored {
        days: r.get(0)?,
        next: next_days.zip(announced_at),
        last_cutoff: r.get::<_, Option<i64>>(3)?.map(from_i64),
    })
}

impl WriteTransaction<'_> {
    fn stored_time(&self, data: KeptData) -> Result<Stored, DbError> {
        Ok(self.0.query_row(
            "SELECT days, next_days, announced_at, last_cutoff FROM kept_times WHERE data = ?1",
            [data.as_str()],
            read_stored,
        )?)
    }

    fn next_time(&self, (days, announced_at): (u32, u64), now: u64) -> Result<NextTime, DbError> {
        let due_at = announced_at.saturating_add(NOTICE_SECS);
        Ok(NextTime {
            days,
            from: self.due_after_outages(announced_at, due_at, now)?,
        })
    }

    /// The times that apply and those that wait.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn kept_times(&self, now: u64) -> Result<Vec<KeptTime>, DbError> {
        KeptData::ALL
            .into_iter()
            .map(|data| {
                let stored = self.stored_time(data)?;
                Ok(KeptTime {
                    data,
                    days: stored.days,
                    next: stored
                        .next
                        .map(|next| self.next_time(next, now))
                        .transpose()?,
                })
            })
            .collect()
    }

    /// Take over that the operator wants `data` to be kept for `wanted` days. A longer time applies at once and a shorter
    /// one after [`NOTICE_SECS`]. Every change is in the log, except the first value of a new database.
    ///
    /// It has to be known how long the server was off.
    pub(crate) fn take_over_kept_days(
        &self,
        data: KeptData,
        wanted: u32,
        now: u64,
    ) -> Result<TimeChange, DbError> {
        let stored = self.stored_time(data)?;
        let is_shorter = stored.days.is_none_or(|days| wanted < days);
        let waiting = stored.next.filter(|(days, _)| *days == wanted);
        if stored.days == Some(wanted) && stored.next.is_none() {
            return Ok(TimeChange::None);
        }
        let (change, action, details) = if !is_shorter {
            let change = if stored.next.is_some() {
                TimeChange::Dropped
            } else {
                TimeChange::Applies
            };
            let action = if stored.days == Some(wanted) {
                "END_DATE_CHANGE_DROPPED"
            } else {
                "END_DATE_CHANGED"
            };
            (
                change,
                action,
                serde_json::json!({ "data": data, "days": wanted }),
            )
        } else if let Some(next) = waiting {
            if self.next_time(next, now)?.from > now {
                return Ok(TimeChange::None);
            }
            (
                TimeChange::Applies,
                "END_DATE_CHANGED",
                serde_json::json!({ "data": data, "days": wanted }),
            )
        } else {
            (
                TimeChange::Announced,
                "END_DATE_CHANGE_ANNOUNCED",
                serde_json::json!({ "data": data, "days": wanted, "from_at": now.saturating_add(NOTICE_SECS) }),
            )
        };
        if change == TimeChange::Announced {
            self.0.execute(
                "UPDATE kept_times SET next_days = ?2, announced_at = ?3 WHERE data = ?1",
                params![data.as_str(), wanted, to_i64(now)],
            )?;
        } else {
            self.0.execute(
                "UPDATE kept_times SET days = ?2, next_days = NULL, announced_at = NULL WHERE data = ?1",
                params![data.as_str(), wanted],
            )?;
        }
        if stored.days != Some(0) {
            self.append_audit_log("system", "vigil-server", action, None, &details, now)?;
        }
        Ok(change)
    }

    /// Note that entries of `kind` from before `before` ended, for each of `people`. An earlier date never replaces a later
    /// one, because after a longer time was set the older entries are still gone.
    pub(super) fn note_deleted(
        &self,
        people: &BTreeSet<String>,
        kind: EntryKind,
        before: u64,
    ) -> Result<(), DbError> {
        let mut note = self.0.prepare(
            "INSERT INTO entry_deletions (user_id, kind, deleted_before) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id, kind) DO UPDATE SET
               deleted_before = MAX(COALESCE(deleted_before, 0), excluded.deleted_before)",
        )?;
        for user_id in people {
            note.execute(params![user_id, kind.as_str(), to_i64(before)])?;
        }
        Ok(())
    }

    /// Everybody of whom it is not known whether entries of `kind` ended.
    pub(super) fn people_without_date(&self, kind: EntryKind) -> Result<BTreeSet<String>, DbError> {
        Ok(self
            .0
            .prepare(
                "SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM entry_deletions WHERE kind = ?1)",
            )?
            .query_map([kind.as_str()], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
    }

    /// Up to when entries ended the last time.
    pub(super) fn last_cutoff(&self, data: KeptData) -> Result<Option<u64>, DbError> {
        Ok(self.stored_time(data)?.last_cutoff)
    }

    pub(super) fn set_last_cutoff(&self, data: KeptData, cutoff: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE kept_times SET last_cutoff = ?2 WHERE data = ?1",
            params![data.as_str(), to_i64(cutoff)],
        )?;
        Ok(())
    }

    fn entries_deleted_of(
        &self,
        user_id: &str,
        kind: EntryKind,
    ) -> Result<Option<Deleted>, DbError> {
        Ok(self
            .0
            .query_row(
                "SELECT deleted_before FROM entry_deletions WHERE user_id = ?1 AND kind = ?2",
                params![user_id, kind.as_str()],
                |r| {
                    Ok(Deleted {
                        before: r.get::<_, Option<i64>>(0)?.map(from_i64),
                    })
                },
            )
            .optional()?)
    }

    /// The IDs of all channels that are switched on, and the email addresses of all people.
    pub(crate) fn everybody_to_tell(
        &self,
    ) -> Result<(Vec<String>, Vec<super::PersonAddress>), DbError> {
        let channels = self
            .0
            .prepare("SELECT id FROM alert_channels WHERE enabled = 1 ORDER BY id")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let addresses = self
            .0
            .prepare("SELECT email FROM users WHERE email IS NOT NULL ORDER BY id")?
            .query_map([], |r| Ok(super::PersonAddress(r.get(0)?)))?
            .collect::<Result<_, _>>()?;
        Ok((channels, addresses))
    }
}

impl Database {
    /// The times that apply and those that wait.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn kept_times(&self, now: u64) -> Result<Vec<KeptTime>, DbError> {
        self.in_transaction(|tx| tx.kept_times(now))
    }

    /// The days that `data` is kept now, or `None` while it has no end. `wanted` is what the operator gives, which
    /// applies while the database is new.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing may be deleted then.
    pub fn kept_days(&self, data: KeptData, wanted: u32) -> Result<Option<u32>, DbError> {
        let days = self.in_transaction(|tx| Ok::<_, DbError>(tx.stored_time(data)?.days))?;
        Ok(if days == Some(0) { Some(wanted) } else { days })
    }

    /// What ended on schedule in the record of `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn entries_deleted(&self, user_id: &str) -> Result<EntriesDeleted, DbError> {
        self.in_transaction(|tx| {
            let of = |kind| tx.entries_deleted_of(user_id, kind);
            Ok(EntriesDeleted {
                user_id: user_id.to_owned(),
                events: of(EntryKind::Events)?,
                check_ins: of(EntryKind::CheckIns)?,
                access_requests: of(EntryKind::AccessRequests)?,
                suggestions: of(EntryKind::Suggestions)?,
                log_entries: of(EntryKind::LogEntries)?,
                time_in_apps: of(EntryKind::TimeInApps)?,
            })
        })
    }

    /// The first day of `user_id` whose time in apps can still be complete, as a number of days: `oldest_day`, or later if
    /// more ended before.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn oldest_usage_day(&self, user_id: &str, oldest_day: i64) -> Result<i64, DbError> {
        let deleted =
            self.in_transaction(|tx| tx.entries_deleted_of(user_id, EntryKind::TimeInApps))?;
        let before = deleted.and_then(|deleted| deleted.before).unwrap_or(0);
        Ok(oldest_day.max(to_i64(before / SECS_PER_DAY)))
    }
}
