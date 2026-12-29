//! Tables and queries for reported usage.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};
use serde::Serialize;
use vigil_core::content::RegistrableDomain;
use vigil_core::usage::{USAGE_BUCKET_SECS, local_day};
use vigil_core::{
    AppCategory, AppId, AppLimit, PolicyBundle, UNNAMED_BROWSER_APP_ID, UsageAttributes,
    UsageEvent, UsageEventName, UsageHour, UsageRecord, UsageReport,
};

use super::holds::EndedRows;
use super::kept_times::EntryKind;
use super::{Database, DbError, WriteTransaction, from_i64, to_i64};
use crate::cross_check::CrossCheckFinding;
use crate::end_dates::SECS_PER_DAY;
use crate::gaps::SilenceSummary;
use crate::pauses::PauseSummary;
use crate::time_use::{BASELINE_DAYS, last_full_week_end, outlier_lines, usual_seconds};

/// How long after a failed attempt a weekly digest is sent again.
pub const WEEKLY_DIGEST_RETRY_SECS: u64 = 3_600;

/// How long after its week a weekly digest is still sent. After that it is recorded as not sent.
pub const WEEKLY_DIGEST_GIVE_UP_SECS: u64 = 28 * 86_400;

/// Earlier weeks that are still scheduled when the server was not running at the end of a week.
const WEEKS_CAUGHT_UP: i64 = 3;

/// Most events of one device that are stored for one day.
const MAX_EVENTS_PER_DAY: i64 = 1_000;

/// Most apps, and most events, in one answer.
const MAX_LISTED: usize = 200;

/// Most apps without a category that the weekly time use names.
pub const MAX_UNCATEGORIZED_APPS: usize = 20;

/// Days in an answer when the request does not say.
const DEFAULT_DAYS: i64 = 7;

/// `day` counts from 1970-01-01 on the user's calendar. `domain` is empty if no website is known.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS usage_records (
        device_id          TEXT NOT NULL REFERENCES devices(id),
        bucket_start       INTEGER NOT NULL,
        app_id             TEXT NOT NULL,
        domain             TEXT NOT NULL,
        app_category       TEXT NOT NULL,
        utc_offset_min     INTEGER NOT NULL,
        day                INTEGER NOT NULL,
        foreground_seconds INTEGER NOT NULL,
        PRIMARY KEY (device_id, bucket_start, app_id, domain, app_category)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_usage_records_day ON usage_records (day);

    CREATE TABLE IF NOT EXISTS usage_hours (
        device_id      TEXT NOT NULL REFERENCES devices(id),
        bucket_start   INTEGER NOT NULL,
        utc_offset_min INTEGER NOT NULL,
        day            INTEGER NOT NULL,
        unread_seconds INTEGER NOT NULL,
        PRIMARY KEY (device_id, bucket_start)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_usage_hours_day ON usage_hours (day);

    CREATE TABLE IF NOT EXISTS usage_events (
        device_id      TEXT NOT NULL REFERENCES devices(id),
        event_id       TEXT NOT NULL,
        event_ts       INTEGER NOT NULL,
        utc_offset_min INTEGER NOT NULL,
        day            INTEGER NOT NULL,
        name           TEXT NOT NULL,
        app_id         TEXT,
        app_category   TEXT,
        domain         TEXT,
        PRIMARY KEY (device_id, event_id)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_usage_events_day ON usage_events (day);

    CREATE TABLE IF NOT EXISTS usage_status (
        device_id      TEXT PRIMARY KEY REFERENCES devices(id),
        last_report_at INTEGER NOT NULL,
        refused_items  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS weekly_digests (
        user_id         TEXT NOT NULL REFERENCES users(id),
        week_end_day    INTEGER NOT NULL,
        due_at          INTEGER NOT NULL,
        state           TEXT NOT NULL CHECK (state IN ('pending', 'sent', 'not_sent')),
        attempts        INTEGER NOT NULL DEFAULT 0,
        last_attempt_at INTEGER,
        delivered_to    TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY (user_id, week_end_day)
    ) WITHOUT ROWID;
";

/// Schema version 3: the key of `usage_records` has the category, because sensitive apps share one app ID.
pub(super) fn upgrade(tx: &rusqlite::Transaction<'_>) -> Result<(), DbError> {
    let has_category: bool = tx.query_row(
        "SELECT pk > 0 FROM pragma_table_info('usage_records') WHERE name = 'app_category'",
        [],
        |r| r.get(0),
    )?;
    if !has_category {
        tx.execute_batch(
            "DROP INDEX IF EXISTS idx_usage_records_day;
             ALTER TABLE usage_records RENAME TO usage_records_old;",
        )?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(
            "INSERT INTO usage_records (
                device_id, bucket_start, app_id, domain, app_category, utc_offset_min, day,
                foreground_seconds
             ) SELECT device_id, bucket_start, app_id, domain, app_category, utc_offset_min, day,
                foreground_seconds
             FROM usage_records_old;
             DROP TABLE usage_records_old;",
        )?;
    }
    Ok(())
}

/// Which usage of a user to read. Dates are `YYYY-MM-DD` on the user's calendar.
#[derive(Debug, Clone, Copy, Default)]
pub struct UsageQuery<'a> {
    /// First day. Without it, the answer covers seven days.
    pub from: Option<&'a str>,
    /// Last day. Without it, the user's current day.
    pub to: Option<&'a str>,
    /// Only this device.
    pub device_id: Option<&'a str>,
    /// Only this category.
    pub category: Option<AppCategory>,
}

/// What a device said about usage at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageDevice {
    /// The device.
    pub device_id: String,
    /// When a report last arrived, or null if the device never sent one.
    pub last_report_at: Option<u64>,
    /// Records, events and other parts of its reports that were refused, counted each time they arrived.
    pub refused_items: u64,
}

/// Time in one category on one device and day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageTotal {
    /// The day on the user's calendar.
    pub day: String,
    /// The device.
    pub device_id: String,
    /// The category.
    pub app_category: String,
    /// Seconds with the input focus.
    pub foreground_seconds: u64,
}

/// Time in one app, or on one website in it, over all days and devices of the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageOfApp {
    /// The app.
    pub app_id: String,
    /// Its category.
    pub app_category: String,
    /// The website, or null for time without a known one.
    pub domain: Option<String>,
    /// Seconds with the input focus.
    pub foreground_seconds: u64,
}

/// A stored event about a limit or a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredUsageEvent {
    /// The day on the user's calendar.
    pub day: String,
    /// The device.
    pub device_id: String,
    /// When it happened, by the device's clock.
    pub event_ts: u64,
    /// What happened.
    pub name: String,
    /// The app, if one was named.
    pub app_id: Option<String>,
    /// The category, if one was named.
    pub app_category: Option<String>,
    /// The website, if one was named.
    pub domain: Option<String>,
}

/// The usage of one user. A day without a total means that nothing was reported, not that no time was
/// spent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageSummary {
    /// The user.
    pub user_id: String,
    /// First day that the answer covers.
    pub from: String,
    /// Last day that the answer covers.
    pub to: String,
    /// The user's devices, or the one that was asked for.
    pub devices: Vec<UsageDevice>,
    /// By day, device and category.
    pub totals: Vec<UsageTotal>,
    /// The apps and websites with the most time.
    pub apps: Vec<UsageOfApp>,
    /// How many more there are.
    pub apps_not_shown: usize,
    /// The latest events.
    pub events: Vec<StoredUsageEvent>,
    /// How many more there are.
    pub events_not_shown: usize,
}

/// One day of a [`WeeklyTimeUse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimeUseDay {
    /// The day on the user's calendar.
    pub date: String,
    /// Its weekday, such as `Tuesday`.
    pub weekday: String,
    /// Seconds by category over all of the user's devices, or null if no device reported usage that day.
    /// A category missing from a day that has some is zero for the devices that reported.
    pub categories: Option<BTreeMap<String, u64>>,
    /// Seconds for which devices ran and could not tell which app was in front, over all of the user's devices,
    /// or null if no device said so for any hour of the day.
    pub unread_seconds: Option<u64>,
    /// Whether usage was reported for an hour of the day without saying how much of it could not be read, as
    /// older clients do. `unread_seconds` then leaves something out.
    pub unread_not_stated: bool,
    /// How many of the seconds in `categories` only a browser reported, because the device could not tell which app
    /// was in front, or null if no device reported usage that day.
    pub browser_reported_seconds: Option<u64>,
    /// Whether a gap in the ledger overlaps the day, so that a device may have used time it never reported.
    pub incomplete: bool,
}

/// The app limits in the latest policy that one device can verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceLimits {
    /// The device.
    pub device_id: String,
    /// Its name.
    pub device_name: String,
    /// The version of that policy, or null if there is none.
    pub policy_version: Option<u64>,
    /// The limits in it, or null if there is no such policy or the server cannot read it.
    pub limits: Option<Vec<AppLimit>>,
}

/// An app that no list and no policy sorts into a category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UncategorizedApp {
    /// The app.
    pub app_id: String,
    /// Seconds with the input focus in the week, over all devices.
    pub foreground_seconds: u64,
}

/// A user's week of time use: seven days on their calendar, with the gaps and pauses in them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WeeklyTimeUse {
    /// The user.
    pub user_id: String,
    /// First day of the week.
    pub from: String,
    /// Last day of the week.
    pub to: String,
    /// The UTC offset of the user's calendar, from their latest usage, or 0 if there is none.
    pub utc_offset_min: i32,
    /// When this was worked out.
    pub generated_at: u64,
    /// The seven days, oldest first.
    pub days: Vec<TimeUseDay>,
    /// Days with reported usage in the [`BASELINE_DAYS`] before the week.
    pub baseline_days: u64,
    /// The mean seconds per day by category over those days, or null if there are too few of them.
    pub usual: Option<BTreeMap<String, u64>>,
    /// Days on which a category took far more time than usual, in plain words.
    pub outliers: Vec<String>,
    /// The apps with the most time that week among those without a category, at most
    /// [`MAX_UNCATEGORIZED_APPS`]. No limit on a category covers them.
    pub uncategorized_apps: Vec<UncategorizedApp>,
    /// Apps without a category that are left out of `uncategorized_apps`.
    pub uncategorized_apps_not_shown: usize,
    /// The limits signed for each enrolled device, as they are now and not as they were in the week.
    pub signed_limits: Vec<DeviceLimits>,
    /// Limits that devices reported as reached, or null if none was reported. Null does not mean none:
    /// only the Linux daemon measures limits (#34).
    pub limits_reached: Option<u64>,
    /// Limits that devices reported as overridden, or null as for `limits_reached`.
    pub limits_overridden: Option<u64>,
    /// When each device last reported usage.
    pub devices: Vec<UsageDevice>,
    /// Silent periods in the week.
    pub silence: SilenceSummary,
    /// Time under a pause or a travel window in the week.
    pub pauses: PauseSummary,
    /// Cross-check findings about time that starts in the week, with their evidence.
    pub findings: Vec<CrossCheckFinding>,
}

/// A weekly digest that is due to be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueWeeklyDigest {
    /// The user.
    pub user_id: String,
    /// The last day of the week on the user's calendar.
    pub week_end_day: i64,
    /// The channels and notifiers that already have it.
    pub delivered_to: Vec<String>,
    /// Earlier attempts.
    pub attempts: u64,
}

impl WriteTransaction<'_> {
    /// Store the valid part of a usage report. `refused` is how much of it was not valid.
    ///
    /// Storing the same report again changes nothing except the number of refusals. An item that would
    /// exceed what is possible together with what is stored is refused as well.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn store_usage(
        &self,
        device_id: &str,
        report: &UsageReport,
        refused: u64,
        received_at: u64,
    ) -> Result<(), DbError> {
        let mut refused = refused;
        for record in &report.records {
            refused += u64::from(!store_record(&self.0, device_id, record)?);
        }
        for hour in &report.hours {
            store_hour(&self.0, device_id, hour)?;
        }
        for event in &report.events {
            refused += u64::from(!store_event(&self.0, device_id, event)?);
        }
        self.0.execute(
            "INSERT INTO usage_status (device_id, last_report_at, refused_items)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (device_id) DO UPDATE SET
                last_report_at = excluded.last_report_at,
                refused_items = refused_items + excluded.refused_items",
            params![device_id, to_i64(received_at), to_i64(refused)],
        )?;
        Ok(())
    }
}

/// Only one app has the input focus at a time, so all records of a bucket share its length. Returns whether
/// the record fits.
fn store_record(conn: &Connection, device_id: &str, record: &UsageRecord) -> Result<bool, DbError> {
    let UsageAttributes {
        app_id: Some(app_id),
        app_category,
        domain,
    } = &record.attributes
    else {
        return Ok(false);
    };
    let domain = domain.as_ref().map_or("", RegistrableDomain::as_str);
    let category = app_category.unwrap_or(AppCategory::Uncategorized);
    let bucket_start = to_i64(record.start_unix_ts);
    let others: i64 = conn.query_row(
        "SELECT COALESCE(SUM(foreground_seconds), 0) FROM usage_records
         WHERE device_id = ?1 AND bucket_start = ?2 AND NOT (app_id = ?3 AND domain = ?4 AND app_category = ?5)",
        params![
            device_id,
            bucket_start,
            app_id.as_str(),
            domain,
            category.as_str()
        ],
        |r| r.get(0),
    )?;
    if others + i64::from(record.foreground_seconds) > i64::from(USAGE_BUCKET_SECS) {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO usage_records (
            device_id, bucket_start, app_id, domain, app_category, utc_offset_min, day,
            foreground_seconds
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (device_id, bucket_start, app_id, domain, app_category) DO UPDATE SET
            foreground_seconds = excluded.foreground_seconds
         WHERE excluded.foreground_seconds > foreground_seconds",
        params![
            device_id,
            bucket_start,
            app_id.as_str(),
            domain,
            category.as_str(),
            record.utc_offset_min,
            local_day(record.start_unix_ts, record.utc_offset_min),
            record.foreground_seconds,
        ],
    )?;
    Ok(true)
}

fn store_hour(conn: &Connection, device_id: &str, hour: &UsageHour) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO usage_hours (device_id, bucket_start, utc_offset_min, day, unread_seconds)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (device_id, bucket_start) DO UPDATE SET unread_seconds = excluded.unread_seconds
         WHERE excluded.unread_seconds > unread_seconds",
        params![
            device_id,
            to_i64(hour.start_unix_ts),
            hour.utc_offset_min,
            local_day(hour.start_unix_ts, hour.utc_offset_min),
            hour.unread_seconds,
        ],
    )?;
    Ok(())
}

/// Returns whether the event is stored, now or already.
fn store_event(conn: &Connection, device_id: &str, event: &UsageEvent) -> Result<bool, DbError> {
    let day = local_day(event.ts, event.utc_offset_min);
    let (repeated, on_that_day): (bool, i64) = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM usage_events WHERE device_id = ?1 AND event_id = ?2),
                (SELECT COUNT(*) FROM usage_events WHERE device_id = ?1 AND day = ?3)",
        params![device_id, event.event_id.as_str(), day],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if repeated {
        return Ok(true);
    }
    if on_that_day >= MAX_EVENTS_PER_DAY {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO usage_events (
            device_id, event_id, event_ts, utc_offset_min, day, name, app_id, app_category, domain
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            device_id,
            event.event_id.as_str(),
            to_i64(event.ts),
            event.utc_offset_min,
            day,
            event.name.as_str(),
            event.attributes.app_id.as_ref().map(AppId::as_str),
            event.attributes.app_category.map(AppCategory::as_str),
            event
                .attributes
                .domain
                .as_ref()
                .map(RegistrableDomain::as_str),
        ],
    )?;
    Ok(true)
}

impl Database {
    /// Read the usage of `user_id`, or `None` if `query` asks for a device that is not theirs.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::InvalidUsagePeriod`] for a date that does not exist or a period that ends before
    /// it starts, and [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn read_usage(
        &self,
        user_id: &str,
        query: &UsageQuery<'_>,
        now: u64,
    ) -> Result<Option<UsageSummary>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let to = match query.to {
            Some(date) => parse_day(&conn, date)?,
            None => current_day(&conn, user_id, now)?,
        };
        let from = match query.from {
            Some(date) => parse_day(&conn, date)?,
            None => to - (DEFAULT_DAYS - 1),
        };
        if from > to {
            return Err(DbError::InvalidUsagePeriod);
        }
        let devices = read_devices(&conn, user_id, query.device_id)?;
        if devices.is_empty() && query.device_id.is_some() {
            return Ok(None);
        }

        let category = query.category.map(AppCategory::as_str);
        let filter = params![user_id, query.device_id, category, from, to];
        let mut apps = read_apps(&conn, filter)?;
        let mut events = read_events(&conn, filter)?;
        let apps_not_shown = apps.len().saturating_sub(MAX_LISTED);
        let events_not_shown = events.len().saturating_sub(MAX_LISTED);
        apps.truncate(MAX_LISTED);
        events.truncate(MAX_LISTED);
        Ok(Some(UsageSummary {
            user_id: user_id.to_owned(),
            from: format_day(&conn, from)?,
            to: format_day(&conn, to)?,
            devices,
            totals: read_totals(&conn, filter)?,
            apps,
            apps_not_shown,
            events,
            events_not_shown,
        }))
    }

    /// Work out the time use of `user_id` for the seven days that end on `end_day`, or today on their
    /// calendar. Returns `None` if the user does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn weekly_time_use(
        &self,
        user_id: &str,
        end_day: Option<i64>,
        now: u64,
    ) -> Result<Option<WeeklyTimeUse>, DbError> {
        if self.get_user(user_id)?.is_none() {
            return Ok(None);
        }
        let mut week = {
            let conn = self.conn.lock().expect("db lock");
            read_week(&conn, user_id, end_day, now)?
        };
        let start = day_start(week.0, week.1.utc_offset_min);
        let until = day_start(week.0 + 7, week.1.utc_offset_min).min(now);
        week.1.silence = self.summarize_gaps(user_id, start, until)?;
        week.1.pauses = self.summarize_pauses(user_id, start, until)?;
        week.1.findings = self.findings_between(user_id, start, until)?;
        week.1.signed_limits = self.signed_limits(user_id)?;
        Ok(Some(week.1))
    }

    fn signed_limits(&self, user_id: &str) -> Result<Vec<DeviceLimits>, DbError> {
        self.list_devices_for_user(user_id)?
            .into_iter()
            .filter(|device| device.unenrolled_at.is_none())
            .map(|device| {
                let policy = self.get_latest_policy(user_id, Some(&device.id))?;
                Ok(DeviceLimits {
                    policy_version: policy.as_ref().map(|policy| policy.version),
                    limits: policy
                        .and_then(|p| serde_json::from_str::<PolicyBundle>(&p.payload_jcs).ok())
                        .map(|bundle| bundle.apps.limits),
                    device_id: device.id,
                    device_name: device.name,
                })
            })
            .collect()
    }

    /// Schedule the latest full week of every user who had a device in it, and earlier weeks the server
    /// missed, then return the digests to send now: those never tried, and those whose last attempt
    /// failed [`WEEKLY_DIGEST_RETRY_SECS`] ago. A digest still not sent [`WEEKLY_DIGEST_GIVE_UP_SECS`]
    /// after its week is marked `not_sent`, with a `WEEKLY_DIGEST_NOT_SENT` audit entry.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn due_weekly_digests(&self, now: u64) -> Result<Vec<DueWeeklyDigest>, DbError> {
        self.in_transaction(|tx| {
            let conn = &tx.0;
            let users = read_rows(conn, "SELECT id FROM users ORDER BY id", &[], |r| {
                r.get::<_, String>(0)
            })?;
            for user_id in &users {
                schedule_weeks(conn, user_id, now)?;
            }
            let given_up = read_rows(
                conn,
                "SELECT user_id, week_end_day, attempts FROM weekly_digests
                 WHERE state = 'pending' AND due_at < ?1",
                params![to_i64(now.saturating_sub(WEEKLY_DIGEST_GIVE_UP_SECS))],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )?;
            for (user_id, week_end_day, attempts) in given_up {
                conn.execute(
                    "UPDATE weekly_digests SET state = 'not_sent'
                     WHERE user_id = ?1 AND week_end_day = ?2",
                    params![user_id, week_end_day],
                )?;
                tx.append_audit_log(
                    "system",
                    "weekly-digest",
                    "WEEKLY_DIGEST_NOT_SENT",
                    Some(&user_id),
                    &serde_json::json!({
                        "to": format_day(conn, week_end_day)?,
                        "attempts": attempts,
                    }),
                    now,
                )?;
            }
            read_rows(
                conn,
                "SELECT user_id, week_end_day, delivered_to, attempts FROM weekly_digests
                 WHERE state = 'pending' AND (last_attempt_at IS NULL OR last_attempt_at <= ?1)
                 ORDER BY due_at, user_id",
                params![to_i64(now.saturating_sub(WEEKLY_DIGEST_RETRY_SECS))],
                |r| {
                    Ok(DueWeeklyDigest {
                        user_id: r.get(0)?,
                        week_end_day: r.get(1)?,
                        delivered_to: serde_json::from_str(&r.get::<_, String>(2)?)
                            .unwrap_or_default(),
                        attempts: from_i64(r.get(3)?),
                    })
                },
            )
        })
    }

    /// Record an attempt to send a weekly digest: who has it now, and whether everyone does. Writes
    /// `WEEKLY_DIGEST_SENT`, or `WEEKLY_DIGEST_DELIVERY_FAILED` with the number of failures, to the audit
    /// log.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn record_weekly_digest_attempt(
        &self,
        digest: &DueWeeklyDigest,
        delivered_to: &[String],
        failed: usize,
        now: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            let conn = &tx.0;
            let state = if failed == 0 { "sent" } else { "pending" };
            conn.execute(
                "UPDATE weekly_digests
                 SET state = ?3, attempts = attempts + 1, last_attempt_at = ?4, delivered_to = ?5
                 WHERE user_id = ?1 AND week_end_day = ?2",
                params![
                    digest.user_id,
                    digest.week_end_day,
                    state,
                    to_i64(now),
                    serde_json::to_string(delivered_to)?,
                ],
            )?;
            let (action, details) = if failed == 0 {
                (
                    "WEEKLY_DIGEST_SENT",
                    serde_json::json!({
                        "to": format_day(conn, digest.week_end_day)?,
                        "delivered": delivered_to.len(),
                    }),
                )
            } else {
                (
                    "WEEKLY_DIGEST_DELIVERY_FAILED",
                    serde_json::json!({
                        "to": format_day(conn, digest.week_end_day)?,
                        "delivered": delivered_to.len(),
                        "failed": failed,
                        "attempt": digest.attempts + 1,
                    }),
                )
            };
            tx.append_audit_log(
                "system",
                "weekly-digest",
                action,
                Some(&digest.user_id),
                &details,
                now,
            )?;
            Ok(())
        })
    }

    /// End the usage of every day before `oldest_day`. It is deleted, or kept apart while a [hold](crate::holds) is on.
    /// Returns how many rows ended.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is deleted then.
    pub fn delete_usage_before(&self, oldest_day: i64, now: u64) -> Result<usize, DbError> {
        const ENDED: &str = "day < ?1";
        self.in_transaction(|tx| {
            // An earlier version did not note for whom it deleted time. Now nothing older is left of anybody.
            let mut people = tx.people_without_date(EntryKind::TimeInApps)?;
            let mut ended = 0;
            for (table, person) in [
                (
                    "usage_records",
                    "(SELECT d.user_id FROM devices d WHERE d.id = usage_records.device_id)",
                ),
                (
                    "usage_hours",
                    "(SELECT d.user_id FROM devices d WHERE d.id = usage_hours.device_id)",
                ),
                (
                    "usage_events",
                    "(SELECT d.user_id FROM devices d WHERE d.id = usage_events.device_id)",
                ),
            ] {
                people.extend(tx.keep_held_rows(
                    &EndedRows::of(table, person, ENDED),
                    oldest_day,
                    now,
                )?);
                ended += tx.0.execute(
                    &format!("DELETE FROM {table} WHERE {ENDED}"),
                    params![oldest_day],
                )?;
            }
            let before = u64::try_from(oldest_day).unwrap_or(0) * SECS_PER_DAY;
            tx.note_deleted(&people, EntryKind::TimeInApps, before)?;
            Ok(ended)
        })
    }
}

pub(super) fn read_rows<T>(
    conn: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, DbError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, map)?;
    rows.collect::<Result<_, _>>().map_err(DbError::from)
}

fn read_devices(
    conn: &Connection,
    user_id: &str,
    device_id: Option<&str>,
) -> Result<Vec<UsageDevice>, DbError> {
    read_rows(
        conn,
        "SELECT d.id, s.last_report_at, COALESCE(s.refused_items, 0)
         FROM devices d LEFT JOIN usage_status s ON s.device_id = d.id
         WHERE d.user_id = ?1 AND (?2 IS NULL OR d.id = ?2)
         ORDER BY d.enrolled_at DESC, d.id",
        params![user_id, device_id],
        |r| {
            Ok(UsageDevice {
                device_id: r.get(0)?,
                last_report_at: r.get::<_, Option<i64>>(1)?.map(from_i64),
                refused_items: from_i64(r.get(2)?),
            })
        },
    )
}

fn read_totals(conn: &Connection, filter: &[&dyn ToSql]) -> Result<Vec<UsageTotal>, DbError> {
    read_rows(
        conn,
        "SELECT date(u.day * 86400, 'unixepoch'), u.device_id, u.app_category,
                SUM(u.foreground_seconds)
         FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND (?2 IS NULL OR d.id = ?2)
           AND (?3 IS NULL OR u.app_category = ?3) AND u.day BETWEEN ?4 AND ?5
         GROUP BY u.day, u.device_id, u.app_category
         ORDER BY u.day, u.device_id, u.app_category",
        filter,
        |r| {
            Ok(UsageTotal {
                day: r.get(0)?,
                device_id: r.get(1)?,
                app_category: r.get(2)?,
                foreground_seconds: from_i64(r.get(3)?),
            })
        },
    )
}

fn read_apps(conn: &Connection, filter: &[&dyn ToSql]) -> Result<Vec<UsageOfApp>, DbError> {
    read_rows(
        conn,
        "SELECT u.app_id, u.app_category, NULLIF(u.domain, ''), SUM(u.foreground_seconds)
         FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND (?2 IS NULL OR d.id = ?2)
           AND (?3 IS NULL OR u.app_category = ?3) AND u.day BETWEEN ?4 AND ?5
         GROUP BY u.app_id, u.app_category, u.domain
         ORDER BY 4 DESC, u.app_id, u.app_category, u.domain",
        filter,
        |r| {
            Ok(UsageOfApp {
                app_id: r.get(0)?,
                app_category: r.get(1)?,
                domain: r.get(2)?,
                foreground_seconds: from_i64(r.get(3)?),
            })
        },
    )
}

fn read_events(conn: &Connection, filter: &[&dyn ToSql]) -> Result<Vec<StoredUsageEvent>, DbError> {
    read_rows(
        conn,
        "SELECT date(e.day * 86400, 'unixepoch'), e.device_id, e.event_ts, e.name,
                e.app_id, e.app_category, e.domain
         FROM usage_events e JOIN devices d ON d.id = e.device_id
         WHERE d.user_id = ?1 AND (?2 IS NULL OR d.id = ?2)
           AND (?3 IS NULL OR e.app_category = ?3) AND e.day BETWEEN ?4 AND ?5
         ORDER BY e.event_ts DESC, e.device_id, e.event_id",
        filter,
        |r| {
            Ok(StoredUsageEvent {
                day: r.get(0)?,
                device_id: r.get(1)?,
                event_ts: from_i64(r.get(2)?),
                name: r.get(3)?,
                app_id: r.get(4)?,
                app_category: r.get(5)?,
                domain: r.get(6)?,
            })
        },
    )
}

fn parse_day(conn: &Connection, date: &str) -> Result<i64, DbError> {
    conn.query_row(
        "SELECT unixepoch(?1) / 86400 WHERE date(?1) = ?1",
        params![date],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(DbError::InvalidUsagePeriod)
}

pub(super) fn format_day(conn: &Connection, day: i64) -> Result<String, DbError> {
    let date = conn.query_row("SELECT date(?1 * 86400, 'unixepoch')", params![day], |r| {
        r.get(0)
    })?;
    Ok(date)
}

/// Today where the user's latest usage was, or in UTC if there is none.
fn current_day(conn: &Connection, user_id: &str, now: u64) -> Result<i64, DbError> {
    Ok(local_day(now, utc_offset(conn, user_id)?))
}

/// The UTC offset of the user's latest usage, or 0 if there is none.
pub(super) fn utc_offset(conn: &Connection, user_id: &str) -> Result<i32, DbError> {
    let offset: Option<i32> = conn
        .query_row(
            "SELECT u.utc_offset_min FROM (
                SELECT device_id, bucket_start, utc_offset_min FROM usage_records
                UNION ALL SELECT device_id, bucket_start, utc_offset_min FROM usage_hours
             ) u JOIN devices d ON d.id = u.device_id
             WHERE d.user_id = ?1 ORDER BY u.bucket_start DESC LIMIT 1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(offset.unwrap_or(0))
}

/// When `day` begins on a calendar with the UTC offset `utc_offset_min`.
pub(super) fn day_start(day: i64, utc_offset_min: i32) -> u64 {
    u64::try_from(day * 86_400 - i64::from(utc_offset_min) * 60).unwrap_or(0)
}

/// The seconds that could not be read on each day, and the days with usage in an hour for which the device did
/// not say.
fn read_unread(
    conn: &Connection,
    user_id: &str,
    start: i64,
    end: i64,
) -> Result<(BTreeMap<i64, u64>, BTreeSet<i64>), DbError> {
    let filter = params![user_id, start, end];
    let unread = read_rows(
        conn,
        "SELECT h.day, SUM(h.unread_seconds) FROM usage_hours h JOIN devices d ON d.id = h.device_id
         WHERE d.user_id = ?1 AND h.day BETWEEN ?2 AND ?3 GROUP BY h.day",
        filter,
        |r| Ok((r.get(0)?, from_i64(r.get(1)?))),
    )?;
    let not_stated = read_rows(
        conn,
        "SELECT DISTINCT u.day FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND u.day BETWEEN ?2 AND ?3 AND NOT EXISTS (
            SELECT 1 FROM usage_hours h
            WHERE h.device_id = u.device_id AND h.bucket_start = u.bucket_start)",
        filter,
        |r| r.get(0),
    )?;
    Ok((
        unread.into_iter().collect(),
        not_stated.into_iter().collect(),
    ))
}

/// The seconds that only a browser reported, on each day that has any.
fn read_browser_reported(
    conn: &Connection,
    user_id: &str,
    start: i64,
    end: i64,
) -> Result<BTreeMap<i64, u64>, DbError> {
    let days = read_rows(
        conn,
        "SELECT u.day, SUM(u.foreground_seconds) FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND u.day BETWEEN ?2 AND ?3 AND u.app_id = ?4 GROUP BY u.day",
        params![user_id, start, end, UNNAMED_BROWSER_APP_ID],
        |r| Ok((r.get(0)?, from_i64(r.get(1)?))),
    )?;
    Ok(days.into_iter().collect())
}

/// The usage part of a [`WeeklyTimeUse`], and the first day of the week. Silence and pauses are left
/// empty for the caller, because they take the connection lock themselves.
fn read_week(
    conn: &Connection,
    user_id: &str,
    end_day: Option<i64>,
    now: u64,
) -> Result<(i64, WeeklyTimeUse), DbError> {
    let offset = utc_offset(conn, user_id)?;
    let end = end_day.unwrap_or_else(|| local_day(now, offset));
    let start = end - 6;
    let mut by_day = BTreeMap::<i64, BTreeMap<String, u64>>::new();
    for (day, category, secs) in read_rows(
        conn,
        "SELECT u.day, u.app_category, SUM(u.foreground_seconds)
         FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND u.day BETWEEN ?2 AND ?3
         GROUP BY u.day, u.app_category",
        params![user_id, start - BASELINE_DAYS, end],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                from_i64(r.get(2)?),
            ))
        },
    )? {
        by_day.entry(day).or_default().insert(category, secs);
    }
    let baseline: Vec<_> = (start - BASELINE_DAYS..start)
        .map(|day| by_day.get(&day).cloned())
        .collect();
    let usual = usual_seconds(&baseline);
    let week: Vec<_> = (start..=end)
        .map(|day| (day, by_day.remove(&day)))
        .collect();

    let until = day_start(end + 1, offset).min(now);
    let gaps = read_rows(
        conn,
        "SELECT g.started_at, g.ended_at FROM gaps g JOIN devices d ON d.id = g.device_id
         WHERE d.user_id = ?1 AND g.started_at < ?3 AND (g.ended_at IS NULL OR g.ended_at > ?2)",
        params![user_id, to_i64(day_start(start, offset)), to_i64(until)],
        |r| {
            Ok((
                from_i64(r.get(0)?),
                r.get::<_, Option<i64>>(1)?.map_or(u64::MAX, from_i64),
            ))
        },
    )?;
    let (unread, not_stated) = read_unread(conn, user_id, start, end)?;
    let from_browser = read_browser_reported(conn, user_id, start, end)?;
    let mut days = Vec::with_capacity(week.len());
    for (day, totals) in &week {
        let (from, to) = (
            day_start(*day, offset),
            day_start(day + 1, offset).min(until),
        );
        days.push(TimeUseDay {
            date: format_day(conn, *day)?,
            weekday: crate::time_use::weekday_name(*day).to_owned(),
            categories: totals.clone(),
            unread_seconds: unread.get(day).copied(),
            unread_not_stated: not_stated.contains(day),
            browser_reported_seconds: totals
                .as_ref()
                .map(|_| from_browser.get(day).copied().unwrap_or(0)),
            incomplete: gaps.iter().any(|&(s, e)| s < to && e > from),
        });
    }

    let limit_count = |name: UsageEventName| -> Result<Option<u64>, DbError> {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM usage_events e JOIN devices d ON d.id = e.device_id
             WHERE d.user_id = ?1 AND e.name = ?2 AND e.day BETWEEN ?3 AND ?4",
            params![user_id, name.as_str(), start, end],
            |r| r.get(0),
        )?;
        Ok(Some(from_i64(count)).filter(|&n| n > 0))
    };

    let mut uncategorized_apps = read_uncategorized_apps(conn, user_id, start, end)?;
    let uncategorized_apps_not_shown = uncategorized_apps
        .len()
        .saturating_sub(MAX_UNCATEGORIZED_APPS);
    uncategorized_apps.truncate(MAX_UNCATEGORIZED_APPS);

    Ok((
        start,
        WeeklyTimeUse {
            user_id: user_id.to_owned(),
            from: format_day(conn, start)?,
            to: format_day(conn, end)?,
            utc_offset_min: offset,
            generated_at: now,
            outliers: usual
                .as_ref()
                .map_or_else(Vec::new, |usual| outlier_lines(&week, usual)),
            days,
            baseline_days: baseline.iter().flatten().count() as u64,
            usual,
            uncategorized_apps,
            uncategorized_apps_not_shown,
            signed_limits: Vec::new(),
            limits_reached: limit_count(UsageEventName::LimitReached)?,
            limits_overridden: limit_count(UsageEventName::LimitOverridden)?,
            devices: read_devices(conn, user_id, None)?,
            silence: SilenceSummary::default(),
            pauses: PauseSummary::default(),
            findings: Vec::new(),
        },
    ))
}

/// The apps without a category that `user_id` used from day `start` to day `end`, most time first.
fn read_uncategorized_apps(
    conn: &Connection,
    user_id: &str,
    start: i64,
    end: i64,
) -> Result<Vec<UncategorizedApp>, DbError> {
    read_rows(
        conn,
        "SELECT u.app_id, SUM(u.foreground_seconds)
         FROM usage_records u JOIN devices d ON d.id = u.device_id
         WHERE d.user_id = ?1 AND u.app_category = ?2 AND u.day BETWEEN ?3 AND ?4
         GROUP BY u.app_id
         ORDER BY 2 DESC, u.app_id",
        params![user_id, AppCategory::Uncategorized.as_str(), start, end],
        |r| {
            Ok(UncategorizedApp {
                app_id: r.get(0)?,
                foreground_seconds: from_i64(r.get(1)?),
            })
        },
    )
}

/// Add a pending digest for each full week of `user_id` after their latest digest, up to the latest week
/// and at most [`WEEKS_CAUGHT_UP`] before it. A user without a digest yet
/// starts with the latest week. A week in which the user had no enrolled device is left out.
fn schedule_weeks(conn: &Connection, user_id: &str, now: u64) -> Result<(), DbError> {
    let offset = utc_offset(conn, user_id)?;
    let latest = last_full_week_end(local_day(now, offset));
    let previous: Option<i64> = conn.query_row(
        "SELECT MAX(week_end_day) FROM weekly_digests WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    let weeks = (0..=WEEKS_CAUGHT_UP)
        .map(|back| latest - 7 * back)
        .filter(|&end| previous.map_or(end == latest, |previous| end > previous));
    for end in weeks {
        let (from, due_at) = (day_start(end - 6, offset), day_start(end + 1, offset));
        conn.execute(
            "INSERT OR IGNORE INTO weekly_digests (user_id, week_end_day, due_at, state)
             SELECT ?1, ?2, ?4, 'pending'
             WHERE EXISTS (SELECT 1 FROM devices WHERE user_id = ?1 AND enrolled_at < ?4
                           AND (unenrolled_at IS NULL OR unenrolled_at > ?3))",
            params![user_id, end, to_i64(from), to_i64(due_at)],
        )?;
    }
    Ok(())
}
