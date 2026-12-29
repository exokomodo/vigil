//! Time in apps by day and week, and the goals that a person sets for themselves.
//!
//! Both are for the person only. No route gives an ally a goal, no alert is sent about one, and nothing is blocked
//! because of it. The [weekly time use](crate::time_use) shows an ally the same time as before.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::AppCategory;
use vigil_core::usage::{USAGE_BUCKET_SECS, local_day};

use crate::AppState;
use crate::api::{ApiError, authenticate_this_user, enforce_user_rate_limit};
use crate::block_suggestions::{BODY_LIMIT, read};
use crate::db::KeptData;
use crate::rate_limit::RateLimit;
use crate::time_use::DayTotals;

const TRENDS_LIMIT: RateLimit = RateLimit {
    max_requests: 60,
    window_secs: 60,
};

/// How often a person can set, change or remove a goal.
pub const GOAL_CHANGE_LIMIT: RateLimit = RateLimit {
    max_requests: 60,
    window_secs: 3_600,
};

/// Most weeks before this one that are shown. Time that is older than the retention period is never shown.
pub const MAX_EARLIER_WEEKS: i64 = 12;

/// The most minutes that a goal can have, which is a whole day.
pub const MAX_GOAL_MINUTES: u32 = 1_440;

/// A day on which a device could not tell for this long which app was in front was not measured in full. The console
/// shows such time from one minute too.
const UNREAD_SECS: u64 = 60;

/// How much is known about a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DayState {
    /// Every device said for each hour of the day what was in front, and none was silent.
    Full,
    /// Some time was measured, and some may be missing.
    Partial,
    /// No device reported any time.
    Unknown,
    /// The day is not over.
    Today,
    /// The day has not begun.
    Future,
    /// The day is older than what the server keeps.
    NotKept,
}

/// One day of a [`TrendWeek`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrendDay {
    /// The day on the person's calendar.
    pub date: String,
    /// How much is known about it.
    pub state: DayState,
    /// Seconds by category over all devices, or null if none is known. A category that is missing from a day with others
    /// had no time that was measured.
    pub categories: DayTotals,
    /// In how many of the 24 hours of the clock at least one device could tell what was in front, or null if no device
    /// said. All 24 do not make the day full, because another device can be missing.
    pub hours_measured: Option<usize>,
}

/// How a week differs from the one before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// How many weekdays are compared: those that are over and have time from both weeks.
    pub days: usize,
    /// Whether a day that is over was left out or not measured in full, in either week.
    pub incomplete: bool,
    /// Seconds more than in the week before, by category. Fewer are negative.
    pub categories: BTreeMap<String, i64>,
}

/// Seven days from Monday to Sunday.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrendWeek {
    /// The Monday.
    pub from: String,
    /// The Sunday.
    pub to: String,
    /// The days, Monday first.
    pub days: Vec<TrendDay>,
    /// How it differs from the week before, or null if no weekday that is over has time from both.
    pub change: Option<Change>,
}

/// Whether a goal was met on one day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalOutcome {
    /// The day was measured in full, with no more time than the goal.
    Met,
    /// More time than the goal was measured. That is certain also on a day that was not measured in full.
    Over,
    /// Some time in apps was reported, and no more than the goal, but the day was not measured in full. This is not met.
    Within,
    /// No time in apps was reported.
    Unknown,
    /// The day is not over, and no more was measured so far.
    Today,
}

/// One day of a goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoalDay {
    /// The day on the person's calendar.
    pub date: String,
    /// Whether it was met.
    pub outcome: GoalOutcome,
}

/// A goal as it is stored: at most so many minutes a day in one category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Goal {
    /// Its ID.
    pub id: String,
    /// The category.
    pub app_category: String,
    /// The most minutes a day.
    pub daily_minutes: u32,
    /// When it was first set. Another number of minutes does not change this, so nobody starts over.
    pub set_at: u64,
}

/// A goal, and on which days it was met with the minutes that it has now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoalProgress {
    /// The goal.
    #[serde(flatten)]
    pub goal: Goal,
    /// Every shown day from the one on which it was set until today, oldest first.
    pub days: Vec<GoalDay>,
}

/// What a person sees of their own time and goals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Trends {
    /// The person.
    pub user_id: String,
    /// The oldest day that the server still keeps.
    pub kept_from: String,
    /// This week and those before it, newest first.
    pub weeks: Vec<TrendWeek>,
    /// Enrolled devices that never reported time in apps. While there is one, no day is measured in full.
    pub devices_without_reports: Vec<String>,
    /// The person's goals.
    pub goals: Vec<GoalProgress>,
}

/// An hour for which a device reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredHour {
    /// When it began.
    pub start: u64,
    /// The UTC offset of the device at that time.
    pub utc_offset_min: i32,
    /// For how many seconds the device could not tell which app was in front.
    pub unread_seconds: u64,
}

/// When the reports of a device for `day` begin and end, if it reported for every hour from midnight to midnight.
///
/// `hours` are those of that day on the calendar of the device, oldest first. The first and the last one say where the
/// day began and ended, so a day with a clock change or a journey has 23, 25 or any other number of hours.
#[must_use]
pub fn measured_from_midnight_to_midnight(day: i64, hours: &[MeasuredHour]) -> Option<(u64, u64)> {
    let bucket = u64::from(USAGE_BUCKET_SECS);
    let midnight = |day: i64, offset: i32| day * 86_400 - i64::from(offset) * 60;
    let (first, last) = (hours.first()?, hours.last()?);
    let end = last.start + bucket;
    let begins = i64::try_from(first.start).ok()? <= midnight(day, first.utc_offset_min);
    let ends = i64::try_from(end).ok()? >= midnight(day + 1, last.utc_offset_min);
    let has_no_hole = hours
        .windows(2)
        .all(|pair| pair[1].start <= pair[0].start + bucket);
    let unread: u64 = hours.iter().map(|hour| hour.unread_seconds).sum();
    (begins && ends && has_no_hole && unread < UNREAD_SECS).then_some((first.start, end))
}

/// In how many hours of the clock, from 0 to 23, a device could tell what was in front. `hours` are those of all devices on
/// one day, each on its own calendar, and `None` is returned if there are none.
#[must_use]
pub fn hours_measured<'a>(hours: impl IntoIterator<Item = &'a MeasuredHour>) -> Option<usize> {
    let mut hours = hours.into_iter().peekable();
    hours.peek()?;
    let of_the_clock: BTreeSet<u64> = hours
        .filter(|hour| hour.unread_seconds < UNREAD_SECS)
        .map(|hour| {
            let local = hour
                .start
                .saturating_add_signed(i64::from(hour.utc_offset_min) * 60);
            local % 86_400 / 3_600
        })
        .collect();
    Some(of_the_clock.len())
}

/// The Monday of the week that `day` is in.
#[must_use]
pub fn monday_of(day: i64) -> i64 {
    // 1970-01-05 was a Monday.
    day - (day - 4).rem_euclid(7)
}

/// The Mondays to show, newest first. `first_day` is the first day that a device could have reported for. A week that
/// begins before `oldest_kept` is left out, except for this one.
#[must_use]
pub fn mondays(today: i64, first_day: i64, oldest_kept: i64) -> Vec<i64> {
    let this_week = monday_of(today);
    (0..=MAX_EARLIER_WEEKS)
        .map(|back| this_week - 7 * back)
        .take_while(|&monday| {
            monday == this_week || (monday >= oldest_kept && monday >= monday_of(first_day))
        })
        .collect()
}

/// Compare a week with the one before it, weekday by weekday.
#[must_use]
pub fn compare(week: &[TrendDay], before: &[TrendDay]) -> Option<Change> {
    let is_over = |day: &TrendDay| {
        matches!(
            day.state,
            DayState::Full | DayState::Partial | DayState::Unknown
        )
    };
    let mut change = Change {
        days: 0,
        incomplete: false,
        categories: BTreeMap::new(),
    };
    for (day, earlier) in week.iter().zip(before) {
        if !is_over(day) {
            continue;
        }
        change.incomplete |= day.state != DayState::Full || earlier.state != DayState::Full;
        let (Some(now), Some(then)) = (&day.categories, &earlier.categories) else {
            continue;
        };
        change.days += 1;
        for (totals, sign) in [(now, 1), (then, -1)] {
            for (category, &secs) in totals {
                *change.categories.entry(category.clone()).or_default() +=
                    sign * i64::try_from(secs).unwrap_or(i64::MAX);
            }
        }
    }
    (change.days > 0).then_some(change)
}

/// Whether a goal was met on a day, or `None` for a day that says nothing about it.
#[must_use]
pub fn outcome(goal: &Goal, day: &TrendDay) -> Option<GoalOutcome> {
    let measured = day
        .categories
        .as_ref()
        .and_then(|totals| totals.get(&goal.app_category))
        .copied()
        .unwrap_or(0);
    match day.state {
        DayState::Future | DayState::NotKept => None,
        _ if measured > u64::from(goal.daily_minutes) * 60 => Some(GoalOutcome::Over),
        DayState::Full => Some(GoalOutcome::Met),
        DayState::Today => Some(GoalOutcome::Today),
        DayState::Partial => Some(GoalOutcome::Within),
        DayState::Unknown => Some(GoalOutcome::Unknown),
    }
}

/// `weeks` are newest first, and `set_on` is the date on which the goal was set.
pub(crate) fn progress(goal: Goal, set_on: &str, weeks: &[TrendWeek]) -> GoalProgress {
    let days = weeks
        .iter()
        .rev()
        .flat_map(|week| &week.days)
        .filter(|day| day.date.as_str() >= set_on)
        .filter_map(|day| {
            Some(GoalDay {
                date: day.date.clone(),
                outcome: outcome(&goal, day)?,
            })
        })
        .collect();
    GoalProgress { goal, days }
}

/// What the state of a day follows from.
pub(crate) struct DayFacts<'a> {
    pub(crate) day: i64,
    pub(crate) today: i64,
    pub(crate) oldest_kept: i64,
    /// Devices that were enrolled on the day or reported for it.
    pub(crate) expected: &'a BTreeSet<&'a str>,
    /// Those of them that measured all of it.
    pub(crate) complete: &'a BTreeSet<&'a str>,
    pub(crate) has_time: bool,
}

impl DayFacts<'_> {
    pub(crate) fn state(&self) -> DayState {
        // A device in a time zone further east can already report for tomorrow.
        if self.day == self.today || (self.day > self.today && self.has_time) {
            DayState::Today
        } else if self.day > self.today {
            DayState::Future
        } else if self.day < self.oldest_kept {
            DayState::NotKept
        } else if !self.expected.is_empty() && self.expected.is_subset(self.complete) {
            DayState::Full
        } else if self.has_time {
            DayState::Partial
        } else {
            DayState::Unknown
        }
    }
}

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/user/{user_id}/trends", get(user_trends))
        .route("/api/v1/user/{user_id}/goals", post(set_goal))
        .route(
            "/api/v1/user/{user_id}/goals/{goal_id}",
            delete(remove_goal),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

async fn user_trends(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Trends>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "trends", &user_id, TRENDS_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let days = state
        .days_kept(KeptData::TimeInApps)?
        .unwrap_or(state.usage_retention_days);
    let oldest_kept = state
        .db
        .oldest_usage_day(&user_id, local_day(now, 0) - i64::from(days))?;
    let trends = state.db.trends(&user_id, oldest_kept, now)?;
    let dates = serde_json::json!({
        "from": trends.weeks.last().map(|week| &week.from),
        "to": trends.weeks.first().map(|week| &week.to),
    });
    state.db.in_transaction(|tx| {
        tx.append_audit_log(
            "user",
            &user_id,
            "USER_TIME_USE_VIEWED",
            Some(&user_id),
            &dates,
            now,
        )?;
        // On every look, whether or not there is a goal. So a missing number in the log, which an ally can notice, does
        // not show that there is one.
        tx.append_audit_log(
            "user",
            &user_id,
            "HIDDEN_GOALS_CHECKED",
            Some(&user_id),
            &serde_json::json!({}),
            now,
        )
    })?;
    Ok(Json(trends))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetGoalReq {
    app_category: AppCategory,
    daily_minutes: u32,
}

/// Set a goal, or change the minutes of the one for the same category. The category is in the body and never in the
/// path, because a proxy may log paths.
async fn set_goal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<SetGoalReq>, JsonRejection>,
) -> Result<(StatusCode, Json<Goal>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    let asked = read(body)?;
    if !(1..=MAX_GOAL_MINUTES).contains(&asked.daily_minutes) {
        return Err(ApiError::BadRequest(format!(
            "daily_minutes must be from 1 to {MAX_GOAL_MINUTES}"
        )));
    }
    enforce_user_rate_limit(&state, "goal_change", &user_id, GOAL_CHANGE_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let goal = state.db.in_transaction(|tx| {
        let new_id = format!("goal_{}", Uuid::new_v4().simple());
        let goal = tx.set_goal(
            &new_id,
            &user_id,
            asked.app_category,
            asked.daily_minutes,
            now,
        )?;
        tx.append_audit_log(
            "user",
            &user_id,
            "HIDDEN_GOAL_SET",
            Some(&goal.id),
            &serde_json::json!({ "user_id": user_id }),
            now,
        )?;
        Ok::<_, ApiError>(goal)
    })?;
    Ok((StatusCode::CREATED, Json(goal)))
}

async fn remove_goal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, goal_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "goal_change", &user_id, GOAL_CHANGE_LIMIT)?;
    let now = state.clock.now_unix_ts();
    state.db.in_transaction(|tx| {
        if !tx.remove_goal(&user_id, &goal_id, now)? {
            return Err(ApiError::NotFound("you have no such goal".to_owned()));
        }
        tx.append_audit_log(
            "user",
            &user_id,
            "HIDDEN_GOAL_REMOVED",
            Some(&goal_id),
            &serde_json::json!({ "user_id": user_id }),
            now,
        )?;
        Ok(())
    })?;
    Ok(Json(serde_json::json!({ "removed": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600;
    /// 2026-12-21, a Monday.
    const MONDAY: i64 = 20_808;

    /// Hours of `day` from midnight on, with the UTC offset that `offset` gives for each.
    fn hours(day: i64, count: u64, offset: impl Fn(u64) -> i32) -> Vec<MeasuredHour> {
        let midnight = u64::try_from(day * 86_400 - i64::from(offset(0)) * 60).expect("time");
        (0..count)
            .map(|n| MeasuredHour {
                start: midnight + n * HOUR,
                utc_offset_min: offset(n),
                unread_seconds: 0,
            })
            .collect()
    }

    fn day(state: DayState, times: &[(&str, u64)]) -> TrendDay {
        let known = !matches!(state, DayState::Unknown | DayState::Future);
        TrendDay {
            date: "2026-12-21".to_owned(),
            state,
            categories: known.then(|| times.iter().map(|(c, s)| ((*c).to_owned(), *s)).collect()),
            hours_measured: None,
        }
    }

    #[test]
    fn a_day_is_measured_only_with_every_hour() {
        let all = hours(MONDAY, 24, |_| 60);
        assert!(measured_from_midnight_to_midnight(MONDAY, &all).is_some());
        for missing in [0, 12, 23] {
            let mut some = all.clone();
            some.remove(missing);
            assert_eq!(measured_from_midnight_to_midnight(MONDAY, &some), None);
        }
        assert_eq!(measured_from_midnight_to_midnight(MONDAY, &[]), None);
        assert_eq!(measured_from_midnight_to_midnight(MONDAY + 1, &all), None);
    }

    #[test]
    fn a_minute_in_which_no_app_was_known_leaves_a_day_incomplete() {
        let mut all = hours(MONDAY, 24, |_| 0);
        all[3].unread_seconds = 30;
        assert!(measured_from_midnight_to_midnight(MONDAY, &all).is_some());
        all[9].unread_seconds = 30;
        assert_eq!(measured_from_midnight_to_midnight(MONDAY, &all), None);
    }

    #[test]
    fn a_day_with_a_clock_change_or_a_journey_has_its_own_number_of_hours() {
        // Clocks go forward by an hour, back by an hour, and three hours further west.
        for (count, before, after) in [(23, 60, 120), (25, 120, 60), (27, 60, -120)] {
            let offset = |n| if n < 3 { before } else { after };
            let all = hours(MONDAY, count, offset);
            assert!(measured_from_midnight_to_midnight(MONDAY, &all).is_some());
            let short = &all[..all.len() - 1];
            assert_eq!(measured_from_midnight_to_midnight(MONDAY, short), None);
        }
    }

    #[test]
    fn an_hour_counts_once_for_all_devices_and_only_if_it_was_measured() {
        let laptop = hours(MONDAY, 10, |_| 0);
        let phone = hours(MONDAY, 14, |_| 540);
        assert_eq!(hours_measured(&laptop), Some(10));
        assert_eq!(hours_measured(laptop.iter().chain(&phone)), Some(14));
        let mut blind = laptop;
        blind[2].unread_seconds = 60;
        assert_eq!(hours_measured(&blind), Some(9));
        assert_eq!(hours_measured(&blind[2..3]), Some(0));
        assert_eq!(hours_measured(&[]), None);
        // An hour that the clock shows twice is one of the 24.
        let back = hours(MONDAY, 25, |n| if n < 3 { 120 } else { 60 });
        assert_eq!(hours_measured(&back), Some(24));
    }

    #[test]
    fn weeks_begin_on_monday_and_reach_back_as_far_as_time_is_kept() {
        assert_eq!(monday_of(MONDAY), MONDAY);
        assert_eq!(monday_of(MONDAY + 6), MONDAY);
        assert_eq!(monday_of(MONDAY - 1), MONDAY - 7);
        let today = MONDAY + 2;
        assert_eq!(mondays(today, 0, 0).len(), 13);
        // The first week is shown from its Monday, also if the device came later.
        assert_eq!(mondays(today, MONDAY - 3, 0), [MONDAY, MONDAY - 7]);
        // A week of which a part was deleted is not shown.
        assert_eq!(mondays(today, 0, MONDAY - 13), [MONDAY, MONDAY - 7]);
        // This week always is.
        assert_eq!(mondays(today, today, today), [MONDAY]);
    }

    #[test]
    fn the_state_of_a_day_is_full_only_if_every_expected_device_measured_it() {
        let both = BTreeSet::from(["laptop", "phone"]);
        let one = BTreeSet::from(["laptop"]);
        let none = BTreeSet::new();
        let state = |day, expected, complete, has_time| {
            DayFacts {
                day,
                today: MONDAY,
                oldest_kept: MONDAY - 10,
                expected,
                complete,
                has_time,
            }
            .state()
        };
        assert_eq!(state(MONDAY - 1, &both, &both, true), DayState::Full);
        // Measured, and nothing was used.
        assert_eq!(state(MONDAY - 1, &one, &one, false), DayState::Full);
        assert_eq!(state(MONDAY - 1, &both, &one, true), DayState::Partial);
        assert_eq!(state(MONDAY - 1, &both, &none, false), DayState::Unknown);
        assert_eq!(state(MONDAY - 1, &none, &none, false), DayState::Unknown);
        assert_eq!(state(MONDAY, &both, &both, true), DayState::Today);
        assert_eq!(state(MONDAY + 1, &both, &none, false), DayState::Future);
        assert_eq!(state(MONDAY + 1, &both, &none, true), DayState::Today);
        assert_eq!(state(MONDAY - 11, &both, &both, true), DayState::NotKept);
    }

    #[test]
    fn a_comparison_takes_the_same_weekdays_and_says_when_it_is_incomplete() {
        let video = |secs| day(DayState::Full, &[("video", secs)]);
        let before = [video(7_200), video(7_200), video(7_200)];
        let today = day(DayState::Today, &[("video", 60)]);
        let change = compare(&[video(3_600), video(1_800), today.clone()], &before);
        let change = change.expect("two days");
        assert_eq!((change.days, change.incomplete), (2, false));
        assert_eq!(change.categories["video"], -9_000);

        let partial = day(DayState::Partial, &[("social", 600)]);
        let change = compare(&[video(7_200), partial], &before).expect("two days");
        assert_eq!((change.days, change.incomplete), (2, true));
        assert_eq!(change.categories["social"], 600);

        // An unknown day is left out on both sides, and never counts as none.
        let unknown = day(DayState::Unknown, &[]);
        let change = compare(&[video(7_200), unknown.clone()], &before).expect("one day");
        assert_eq!((change.days, change.incomplete), (1, true));
        assert_eq!(change.categories["video"], 0);

        assert_eq!(compare(&[today], &before), None);
        assert_eq!(compare(&[unknown], &before), None);
    }

    #[test]
    fn a_goal_is_met_only_on_a_day_that_was_measured_in_full() {
        let goal = Goal {
            id: "goal_1".to_owned(),
            app_category: "social".to_owned(),
            daily_minutes: 60,
            set_at: 0,
        };
        let on = |state, secs| outcome(&goal, &day(state, &[("social", secs)]));
        assert_eq!(on(DayState::Full, 3_600), Some(GoalOutcome::Met));
        assert_eq!(on(DayState::Full, 3_601), Some(GoalOutcome::Over));
        assert_eq!(on(DayState::Partial, 0), Some(GoalOutcome::Within));
        assert_eq!(on(DayState::Partial, 3_600), Some(GoalOutcome::Within));
        assert_eq!(on(DayState::Partial, 3_601), Some(GoalOutcome::Over));
        assert_eq!(on(DayState::Unknown, 0), Some(GoalOutcome::Unknown));
        assert_eq!(on(DayState::Today, 3_600), Some(GoalOutcome::Today));
        assert_eq!(on(DayState::Today, 3_601), Some(GoalOutcome::Over));
        assert_eq!(on(DayState::Future, 0), None);
        assert_eq!(on(DayState::NotKept, 0), None);
        // Measured in full, without any time in the category.
        let other = day(DayState::Full, &[("video", 9_000)]);
        assert_eq!(outcome(&goal, &other), Some(GoalOutcome::Met));
    }
}
