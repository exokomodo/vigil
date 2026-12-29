//! The goals that a person set for themselves, and the time in apps that they and the trends are worked out from.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, params};
use vigil_core::AppCategory;
use vigil_core::usage::local_day;

use super::holds::EndedRows;
use super::usage::{day_start, format_day, read_rows, utc_offset};
use super::{Database, DbError, WriteTransaction, from_i64, to_i64};
use crate::trends::{
    DayFacts, Goal, MeasuredHour, TrendDay, TrendWeek, Trends, compare, hours_measured,
    measured_from_midnight_to_midnight, mondays, progress,
};

/// At most one goal for each category. The table has row IDs, because [`WriteTransaction::remove_goal`] needs them.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS habit_goals (
        id             TEXT PRIMARY KEY,
        user_id        TEXT NOT NULL REFERENCES users(id),
        app_category   TEXT NOT NULL,
        daily_minutes  INTEGER NOT NULL CHECK (daily_minutes BETWEEN 1 AND 1440),
        set_at         INTEGER NOT NULL,
        UNIQUE (user_id, app_category)
    );
";

/// The goal with the row ID `?1`, for a hold that keeps it when it is changed or removed.
const ONE_GOAL: EndedRows<'static> = EndedRows::of(
    "habit_goals",
    "habit_goals.user_id",
    "habit_goals.rowid = ?1",
);

/// A device, and when it was enrolled.
struct Enrolled {
    id: String,
    from: u64,
    until: u64,
    last_report_at: Option<u64>,
    is_closed: bool,
}

impl WriteTransaction<'_> {
    /// Store a goal of `user_id`, with `new_id` unless there is one for the category already. That one gets the new number
    /// of minutes, and keeps its ID and the time at which it was first set.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn set_goal(
        &self,
        new_id: &str,
        user_id: &str,
        category: AppCategory,
        daily_minutes: u32,
        now: u64,
    ) -> Result<Goal, DbError> {
        let earlier: Option<i64> = self
            .0
            .query_row(
                "SELECT rowid FROM habit_goals
                  WHERE user_id = ?1 AND app_category = ?2 AND daily_minutes <> ?3",
                params![user_id, category.as_str(), daily_minutes],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(earlier) = earlier {
            self.keep_held_rows(&ONE_GOAL, earlier, now)?;
        }
        Ok(self.0.query_row(
            "INSERT INTO habit_goals (id, user_id, app_category, daily_minutes, set_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (user_id, app_category) DO UPDATE SET daily_minutes = excluded.daily_minutes
             RETURNING id, app_category, daily_minutes, set_at",
            params![new_id, user_id, category.as_str(), daily_minutes, to_i64(now)],
            read_goal,
        )?)
    }

    /// Remove a goal of `user_id`. A [hold](crate::holds) keeps a copy of it that no route reads. Returns whether there
    /// was one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is removed then.
    pub fn remove_goal(&self, user_id: &str, goal_id: &str, now: u64) -> Result<bool, DbError> {
        let row: Option<i64> = self
            .0
            .query_row(
                "SELECT rowid FROM habit_goals WHERE id = ?1 AND user_id = ?2",
                params![goal_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(row) = row else {
            return Ok(false);
        };
        self.keep_held_rows(&ONE_GOAL, row, now)?;
        self.0
            .execute("DELETE FROM habit_goals WHERE rowid = ?1", [row])?;
        Ok(true)
    }
}

impl Database {
    /// The time in apps of `user_id` by day for this week and those before it, and how their goals went. Nothing from
    /// before `oldest_kept` is in it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn trends(&self, user_id: &str, oldest_kept: i64, now: u64) -> Result<Trends, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let conn = &*conn;
        let offset = utc_offset(conn, user_id)?;
        let today = local_day(now, offset);
        let devices = read_enrolled(conn, user_id)?;
        let first_report: Option<i64> = conn.query_row(
            "SELECT MIN(h.day) FROM usage_hours h JOIN devices d ON d.id = h.device_id
              WHERE d.user_id = ?1",
            [user_id],
            |r| r.get(0),
        )?;
        let first_day = devices
            .iter()
            .map(|device| local_day(device.from, offset))
            .chain(first_report)
            .min()
            .unwrap_or(today);
        let shown = mondays(today, first_day, oldest_kept);
        let start = shown.last().copied().unwrap_or(today).max(oldest_kept);
        let mut totals = read_totals(conn, user_id, start)?;
        let measured = read_measured(conn, user_id, start)?;
        let complete = complete_days(&measured, &devices, &read_gaps(conn, user_id, start)?);

        let nobody = BTreeSet::new();
        let mut weeks = Vec::with_capacity(shown.len());
        for monday in shown {
            let mut days = Vec::with_capacity(7);
            for day in monday..monday + 7 {
                let (from, until) = (day_start(day, offset), day_start(day + 1, offset));
                let reported = measured.range((day, String::new())..(day + 1, String::new()));
                let expected = devices
                    .iter()
                    .filter(|d| !d.is_closed && d.from < until && d.until > from)
                    .map(|d| d.id.as_str())
                    .chain(reported.clone().map(|((_, device), _)| device.as_str()))
                    .collect();
                let categories = totals.remove(&day);
                let facts = DayFacts {
                    day,
                    today,
                    oldest_kept,
                    expected: &expected,
                    complete: complete.get(&day).unwrap_or(&nobody),
                    has_time: categories.is_some(),
                };
                let state = facts.state();
                days.push(TrendDay {
                    date: format_day(conn, day)?,
                    state,
                    // Measured in full without any time in an app is no time, and not unknown.
                    categories: categories
                        .or_else(|| (state == crate::trends::DayState::Full).then(BTreeMap::new)),
                    hours_measured: hours_measured(reported.flat_map(|(_, hours)| hours)),
                });
            }
            weeks.push(TrendWeek {
                from: format_day(conn, monday)?,
                to: format_day(conn, monday + 6)?,
                days,
                change: None,
            });
        }
        for n in 1..weeks.len() {
            weeks[n - 1].change = compare(&weeks[n - 1].days, &weeks[n].days);
        }

        let goals = read_rows(
            conn,
            "SELECT id, app_category, daily_minutes, set_at FROM habit_goals
              WHERE user_id = ?1 ORDER BY set_at, id",
            params![user_id],
            read_goal,
        )?;
        let goals = goals
            .into_iter()
            .map(|goal| {
                let set_on = format_day(conn, local_day(goal.set_at, offset))?;
                Ok(progress(goal, &set_on, &weeks))
            })
            .collect::<Result<_, DbError>>()?;
        Ok(Trends {
            user_id: user_id.to_owned(),
            kept_from: format_day(conn, oldest_kept)?,
            weeks,
            devices_without_reports: devices
                .into_iter()
                .filter(|d| !d.is_closed && d.until == u64::MAX && d.last_report_at.is_none())
                .map(|d| d.id)
                .collect(),
            goals,
        })
    }
}

fn read_goal(r: &rusqlite::Row<'_>) -> rusqlite::Result<Goal> {
    Ok(Goal {
        id: r.get(0)?,
        app_category: r.get(1)?,
        daily_minutes: r.get(2)?,
        set_at: from_i64(r.get(3)?),
    })
}

fn read_enrolled(conn: &Connection, user_id: &str) -> Result<Vec<Enrolled>, DbError> {
    read_rows(
        conn,
        "SELECT d.id, d.enrolled_at, d.unenrolled_at, s.last_report_at,
                EXISTS (SELECT 1 FROM closed_setups c WHERE c.device_id = d.id AND c.reopened_at IS NULL)
           FROM devices d LEFT JOIN usage_status s ON s.device_id = d.id
          WHERE d.user_id = ?1 ORDER BY d.enrolled_at, d.id",
        params![user_id],
        |r| {
            Ok(Enrolled {
                id: r.get(0)?,
                from: from_i64(r.get(1)?),
                until: r.get::<_, Option<i64>>(2)?.map_or(u64::MAX, from_i64),
                last_report_at: r.get::<_, Option<i64>>(3)?.map(from_i64),
                is_closed: r.get(4)?,
            })
        },
    )
}

/// Seconds by category on each day from `start` that has any.
fn read_totals(
    conn: &Connection,
    user_id: &str,
    start: i64,
) -> Result<BTreeMap<i64, BTreeMap<String, u64>>, DbError> {
    let rows = read_rows(
        conn,
        "SELECT u.day, u.app_category, SUM(u.foreground_seconds)
           FROM usage_records u JOIN devices d ON d.id = u.device_id
          WHERE d.user_id = ?1 AND u.day >= ?2 GROUP BY u.day, u.app_category",
        params![user_id, start],
        |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, from_i64(r.get(2)?))),
    )?;
    let mut totals = BTreeMap::<i64, BTreeMap<String, u64>>::new();
    for (day, category, secs) in rows {
        totals.entry(day).or_default().insert(category, secs);
    }
    Ok(totals)
}

/// The hours of each day and device, oldest first. A device that reported time without saying what it could not measure,
/// as older clients do, has no hours, or none for that time.
fn read_measured(
    conn: &Connection,
    user_id: &str,
    start: i64,
) -> Result<BTreeMap<(i64, String), Vec<MeasuredHour>>, DbError> {
    let mut measured = BTreeMap::<_, Vec<_>>::new();
    let days = read_rows(
        conn,
        "SELECT DISTINCT u.day, u.device_id FROM usage_records u JOIN devices d ON d.id = u.device_id
          WHERE d.user_id = ?1 AND u.day >= ?2",
        params![user_id, start],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    for day in days {
        measured.insert(day, Vec::new());
    }
    let hours = read_rows(
        conn,
        "SELECT h.day, h.device_id, h.bucket_start, h.utc_offset_min, h.unread_seconds
           FROM usage_hours h JOIN devices d ON d.id = h.device_id
          WHERE d.user_id = ?1 AND h.day >= ?2 ORDER BY h.bucket_start",
        params![user_id, start],
        |r| {
            let hour = MeasuredHour {
                start: from_i64(r.get(2)?),
                utc_offset_min: r.get(3)?,
                unread_seconds: from_i64(r.get(4)?),
            };
            Ok(((r.get(0)?, r.get(1)?), hour))
        },
    )?;
    for (day, hour) in hours {
        measured.entry(day).or_default().push(hour);
    }
    Ok(measured)
}

/// Every entry of the gap ledger since shortly before `start`: the device, its beginning and its end.
fn read_gaps(
    conn: &Connection,
    user_id: &str,
    start: i64,
) -> Result<Vec<(String, u64, u64)>, DbError> {
    read_rows(
        conn,
        "SELECT g.device_id, g.started_at, g.ended_at FROM gaps g JOIN devices d ON d.id = g.device_id
          WHERE d.user_id = ?1 AND (g.ended_at IS NULL OR g.ended_at > ?2)",
        // A day before, because the day may have begun earlier in another time zone.
        params![user_id, to_i64(day_start(start - 1, 0))],
        |r| {
            Ok((
                r.get(0)?,
                from_i64(r.get(1)?),
                r.get::<_, Option<i64>>(2)?.map_or(u64::MAX, from_i64),
            ))
        },
    )
}

/// The devices that measured each day in full: every hour is there, a report arrived after the end of the day, so that
/// nothing of its last hour is missing, and no gap overlaps it.
fn complete_days<'a>(
    measured: &'a BTreeMap<(i64, String), Vec<MeasuredHour>>,
    devices: &[Enrolled],
    gaps: &[(String, u64, u64)],
) -> BTreeMap<i64, BTreeSet<&'a str>> {
    let mut complete = BTreeMap::<i64, BTreeSet<&str>>::new();
    for ((day, device), hours) in measured {
        let Some((from, until)) = measured_from_midnight_to_midnight(*day, hours) else {
            continue;
        };
        let reported_after = devices
            .iter()
            .any(|d| d.id == *device && d.last_report_at.is_some_and(|at| at >= until));
        let was_silent = gaps
            .iter()
            .any(|(silent, start, end)| silent == device && *start < until && *end > from);
        if reported_after && !was_silent {
            complete.entry(*day).or_default().insert(device);
        }
    }
    complete
}
