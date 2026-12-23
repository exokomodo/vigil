//! Tables and queries for reported usage.

use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};
use serde::Serialize;
use vigil_core::registrable_domain::RegistrableDomain;
use vigil_core::usage::{USAGE_BUCKET_SECS, local_day};
use vigil_core::{AppCategory, AppId, UsageAttributes, UsageEvent, UsageRecord, UsageReport};

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

/// Most events of one device that are stored for one day.
const MAX_EVENTS_PER_DAY: i64 = 1_000;

/// Most apps, and most events, in one answer.
const MAX_LISTED: usize = 200;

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
        PRIMARY KEY (device_id, bucket_start, app_id, domain)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_usage_records_day ON usage_records (day);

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
";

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
         WHERE device_id = ?1 AND bucket_start = ?2 AND NOT (app_id = ?3 AND domain = ?4)",
        params![device_id, bucket_start, app_id.as_str(), domain],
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
         ON CONFLICT (device_id, bucket_start, app_id, domain) DO UPDATE SET
            app_category = excluded.app_category,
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

    /// Delete the usage of every day before `oldest_day`. Returns how many rows were deleted.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn delete_usage_before(&self, oldest_day: i64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let records = tx.0.execute(
                "DELETE FROM usage_records WHERE day < ?1",
                params![oldest_day],
            )?;
            let events = tx.0.execute(
                "DELETE FROM usage_events WHERE day < ?1",
                params![oldest_day],
            )?;
            Ok(records + events)
        })
    }
}

fn read_rows<T>(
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

fn format_day(conn: &Connection, day: i64) -> Result<String, DbError> {
    let date = conn.query_row("SELECT date(?1 * 86400, 'unixepoch')", params![day], |r| {
        r.get(0)
    })?;
    Ok(date)
}

/// Today where the user's latest usage was, or in UTC if there is none.
fn current_day(conn: &Connection, user_id: &str, now: u64) -> Result<i64, DbError> {
    let offset: Option<i32> = conn
        .query_row(
            "SELECT u.utc_offset_min
             FROM usage_records u JOIN devices d ON d.id = u.device_id
             WHERE d.user_id = ?1 ORDER BY u.bucket_start DESC LIMIT 1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(local_day(now, offset.unwrap_or(0)))
}
