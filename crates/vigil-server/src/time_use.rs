//! The weekly time-use digest: what it says about a user's week, the plain words for it, the routes
//! that show it and the weekly alert that sends it.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Uri};
use vigil_core::TelemetrySeverity;
pub use vigil_core::usage::format_duration;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, authenticate_user_access, enforce_user_rate_limit,
    ensure_moderator_assigned, record_view,
};
use crate::db::{DbError, DueWeeklyDigest, RecordKind, TimeUseDay, WeeklyTimeUse};
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};
use crate::rate_limit::RateLimit;

const USER_TIME_USE_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};

/// Device ID that the weekly alert carries, because it is about all of a user's devices.
pub const DIGEST_DEVICE_ID: &str = "all-devices";

/// Seconds by category on one day, summed over a user's devices, or `None` if no device reported usage
/// that day.
pub type DayTotals = Option<BTreeMap<String, u64>>;

/// Days with reported usage that the usual needs before anything is called an outlier.
pub const MIN_BASELINE_DAYS: usize = 7;

/// Days before the week that the usual is taken from.
pub const BASELINE_DAYS: i64 = 28;

/// Less time than this in a category on one day is never called an outlier. A category without a usual
/// needs [`OUTLIER_FACTOR`] times as much.
pub const MIN_OUTLIER_SECS: u64 = 3_600;

/// How many times the usual a day has to reach to be called an outlier.
pub const OUTLIER_FACTOR: u64 = 2;

/// The mean seconds per category over the days that had usage reported, or `None` with fewer than
/// [`MIN_BASELINE_DAYS`] of them. A category missing on a reported day counts as none that day.
#[must_use]
pub fn usual_seconds(baseline: &[DayTotals]) -> Option<BTreeMap<String, u64>> {
    let reported: Vec<&BTreeMap<String, u64>> = baseline.iter().flatten().collect();
    if reported.len() < MIN_BASELINE_DAYS {
        return None;
    }
    let mut sums = BTreeMap::<String, u64>::new();
    for (category, secs) in reported.iter().flat_map(|day| day.iter()) {
        *sums.entry(category.clone()).or_default() += secs;
    }
    let count = reported.len() as u64;
    Some(sums.into_iter().map(|(c, sum)| (c, sum / count)).collect())
}

/// Plain-language lines for the days on which a category took far more time than usual, such as
/// "Tuesday: 7h 12m social, about four times your usual". `days` holds each day's number and totals.
#[must_use]
pub fn outlier_lines(days: &[(i64, DayTotals)], usual: &BTreeMap<String, u64>) -> Vec<String> {
    let mut lines = Vec::new();
    for (day, totals) in days {
        for (category, &secs) in totals.iter().flatten() {
            if secs < MIN_OUTLIER_SECS {
                continue;
            }
            let usual = usual.get(category).copied().unwrap_or(0);
            let comparison = if usual == 0 {
                if secs < MIN_OUTLIER_SECS * OUTLIER_FACTOR {
                    continue;
                }
                "none in the weeks before".to_owned()
            } else if secs >= usual.saturating_mul(OUTLIER_FACTOR) {
                format!("{} your usual", about_times((secs + usual / 2) / usual))
            } else {
                continue;
            };
            lines.push(format!(
                "{}: {} {category}, {comparison}",
                weekday_name(*day),
                format_duration(secs)
            ));
        }
    }
    lines
}

fn about_times(factor: u64) -> String {
    const WORDS: [&str; 9] = [
        "twice", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    ];
    match factor {
        2 => "about twice".to_owned(),
        3..=10 => format!(
            "about {} times",
            WORDS[usize::try_from(factor - 2).unwrap_or(0)]
        ),
        _ => format!("about {factor} times"),
    }
}

/// The name of the weekday of a day counted from 1970-01-01.
#[must_use]
pub fn weekday_name(day: i64) -> &'static str {
    const NAMES: [&str; 7] = [
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
    ];
    NAMES[usize::try_from(day.rem_euclid(7)).unwrap_or(0)]
}

/// The last day of the latest full week, Monday to Sunday, that ended before `today`.
#[must_use]
pub fn last_full_week_end(today: i64) -> i64 {
    // 1970-01-04 was a Sunday.
    let yesterday = today - 1;
    yesterday - (yesterday - 3).rem_euclid(7)
}

/// The line of the weekly alert for one day.
fn day_line(day: &TimeUseDay) -> String {
    let totals = match &day.categories {
        None => "unknown, no usage reported".to_owned(),
        Some(categories) => {
            let mut sorted: Vec<_> = categories.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            sorted
                .iter()
                .map(|(category, secs)| format!("{category} {}", format_duration(**secs)))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let incomplete = if day.incomplete {
        " (incomplete: a device was silent)"
    } else {
        ""
    };
    let unread = match day.unread_seconds.filter(|secs| *secs >= 60) {
        None => String::new(),
        Some(secs) => format!(" ({} not measured)", format_duration(secs)),
    };
    let from_browser = match day.browser_reported_seconds.filter(|secs| *secs >= 60) {
        None => String::new(),
        Some(secs) => format!(
            " ({} reported by the browser, not measured by the device)",
            format_duration(secs)
        ),
    };
    format!(
        "{} {}: {totals}{from_browser}{unread}{incomplete}",
        day.weekday, day.date
    )
}

/// The weekly digest as plain text for an alert: categories, durations, weekdays and counts. It names
/// no app, website or device, and nothing a person wrote.
#[must_use]
pub fn digest_text(week: &WeeklyTimeUse) -> String {
    let mut text = format!(
        "Time use from {} to {}, all devices together:\n",
        week.from, week.to
    );
    for day in &week.days {
        text.push_str(&day_line(day));
        text.push('\n');
    }
    if week.days.iter().any(|day| day.unread_not_stated) {
        text.push_str("On some days a device did not say how much time it could not measure.\n");
    }
    text.push('\n');
    if week.usual.is_none() {
        let _ = writeln!(
            text,
            "Outliers: not enough earlier usage to compare with ({} of {MIN_BASELINE_DAYS} days).",
            week.baseline_days
        );
    } else if week.outliers.is_empty() {
        text.push_str("Outliers: none.\n");
    } else {
        text.push_str("Outliers:\n");
        for line in &week.outliers {
            let _ = writeln!(text, "- {line}");
        }
    }
    let count = |n: Option<u64>| n.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    let from_browser = |day: &TimeUseDay| day.browser_reported_seconds.is_some_and(|s| s >= 60);
    let not_counted = if week.days.iter().any(from_browser) {
        " A limit that names one browser does not count time that only the browser reported."
    } else {
        ""
    };
    let _ = writeln!(
        text,
        "Limits reached: {}. Overrides used: {}. Only Vigil on Linux measures app limits so far.{not_counted}",
        count(week.limits_reached),
        count(week.limits_overridden)
    );
    let _ = writeln!(
        text,
        "Gaps: {} silent periods, {} silent, {} while the server was down, {} skipped heartbeats.",
        week.silence.gap_count,
        format_duration(week.silence.silent_sec),
        format_duration(week.silence.server_down_sec),
        week.silence.sequence_gap_count
    );
    if week.findings.is_empty() {
        text.push_str("Findings: none.\n");
    } else {
        text.push_str("Findings:\n");
        for finding in &week.findings {
            let _ = writeln!(text, "- {} ({})", finding.summary, finding.confidence_label);
            match &finding.evidence {
                Some(evidence) => {
                    for line in evidence {
                        let _ = writeln!(text, "  {}: {}", line.signal, line.said);
                    }
                }
                None => text.push_str(
                    "  The evidence was not recorded: the finding is older than this server version.\n",
                ),
            }
            if let Some(unavailable) = finding.unavailable.as_ref().filter(|u| !u.is_empty()) {
                let _ = writeln!(text, "  Not reported: {}.", unavailable.join(", "));
            }
        }
    }
    let _ = writeln!(
        text,
        "Pauses: {} under a pause of filtering, {} in a travel window.",
        format_duration(week.pauses.paused_sec),
        format_duration(week.pauses.travel_sec)
    );
    if week.pauses.unreadable_count > 0 {
        let _ = writeln!(
            text,
            "There may be more: {} grants or offline codes could not be read.",
            week.pauses.unreadable_count
        );
    }
    text
}

pub(crate) async fn mod_user_time_use(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<WeeklyTimeUse>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let week = show_time_use(&state, "moderator", &moderator.id, &user_id)?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::TimeUse)?;
    Ok(week)
}

pub(crate) async fn user_time_use(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(user_id): Path<String>,
) -> Result<Json<WeeklyTimeUse>, ApiError> {
    let actor = authenticate_user_access(&state, &headers, "GET", uri.path(), &[], &user_id)?;
    enforce_user_rate_limit(&state, "time-use", &user_id, USER_TIME_USE_LIMIT)?;
    show_time_use(&state, actor.actor_type, &actor.actor_id, &user_id)
}

fn show_time_use(
    state: &AppState,
    actor_type: &str,
    actor_id: &str,
    user_id: &str,
) -> Result<Json<WeeklyTimeUse>, ApiError> {
    let now = state.clock.now_unix_ts();
    let week = state
        .db
        .weekly_time_use(user_id, None, now)?
        .ok_or_else(|| ApiError::NotFound("user not found".to_owned()))?;
    state.db.append_audit_log(
        actor_type,
        actor_id,
        "USER_TIME_USE_VIEWED",
        Some(user_id),
        &serde_json::json!({ "from": week.from, "to": week.to }),
        now,
    )?;
    Ok(Json(week))
}

/// Send each weekly digest that is due, at `INFO`, to the channels of the user's moderators that do not
/// have it yet, and record the attempt. One that did not reach every channel is tried again later.
/// Returns how many digests reached every channel.
///
/// # Errors
///
/// Returns [`DbError`] if the schedule cannot be read. A digest that cannot be worked out or recorded is
/// logged, and the others are still sent.
pub async fn send_weekly_digests(state: &AppState) -> Result<usize, DbError> {
    let now = state.clock.now_unix_ts();
    let mut sent = 0;
    for digest in state.db.due_weekly_digests(now)? {
        match send_one(state, &digest, now).await {
            Ok(true) => sent += 1,
            Ok(false) => {}
            Err(err) => tracing::error!(
                user_id = digest.user_id,
                error = %err,
                "weekly digest could not be sent; it is tried again later"
            ),
        }
    }
    Ok(sent)
}

async fn send_one(state: &AppState, digest: &DueWeeklyDigest, now: u64) -> Result<bool, DbError> {
    let Some(week) = state
        .db
        .weekly_time_use(&digest.user_id, Some(digest.week_end_day), now)?
    else {
        return Ok(false);
    };
    let alert = AlertMessage::new(
        TelemetrySeverity::Info,
        NoticeKind::WeeklyTimeUseDigest,
        DIGEST_DEVICE_ID,
        digest.user_id.clone(),
        now,
        &AlertDetails::WeeklyTimeUse {
            summary: digest_text(&week),
            from: week.from,
            to: week.to,
        },
    );
    let (newly, failed) = state
        .dispatcher
        .deliver_to_user_except(&state.db, &digest.user_id, &alert, &digest.delivered_to)
        .await;
    if failed > 0 {
        tracing::error!(
            user_id = digest.user_id,
            failed,
            "weekly digest did not reach every channel; it is tried again in an hour"
        );
    }
    let delivered: Vec<String> = digest.delivered_to.iter().cloned().chain(newly).collect();
    state
        .db
        .record_weekly_digest_attempt(digest, &delivered, failed, now)?;
    Ok(failed == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_check::{CrossCheckFinding, EvidenceLine};

    /// 2026-12-22, a Tuesday.
    const TUESDAY: i64 = 20_809;

    fn day(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs.iter().map(|(c, s)| ((*c).to_owned(), *s)).collect()
    }

    #[test]
    fn weekdays_follow_the_calendar() {
        assert_eq!(weekday_name(0), "Thursday");
        assert_eq!(weekday_name(TUESDAY), "Tuesday");
        assert_eq!(weekday_name(TUESDAY + 5), "Sunday");
        assert_eq!(weekday_name(-1), "Wednesday");
    }

    #[test]
    fn the_last_full_week_ends_on_the_sunday_before_today() {
        let sunday = TUESDAY - 2;
        assert_eq!(last_full_week_end(TUESDAY), sunday);
        assert_eq!(last_full_week_end(sunday + 1), sunday);
        assert_eq!(last_full_week_end(sunday), sunday - 7);
        assert_eq!(last_full_week_end(sunday + 7), sunday);
    }

    #[test]
    fn the_usual_needs_enough_reported_days_and_skips_unknown_ones() {
        let mut baseline = vec![None; 10];
        baseline.extend(vec![Some(day(&[("social", 3_600)])); MIN_BASELINE_DAYS - 1]);
        assert_eq!(usual_seconds(&baseline), None);

        baseline.push(Some(day(&[("video", 7 * 600)])));
        let usual = usual_seconds(&baseline).expect("enough days");
        assert_eq!(usual["social"], 3_600 * 6 / 7);
        assert_eq!(usual["video"], 600);
    }

    #[test]
    fn an_outlier_is_named_with_its_day_time_and_how_many_times_the_usual() {
        let usual = BTreeMap::from([("social".to_owned(), 6_480)]);
        let days = [(TUESDAY, Some(day(&[("social", 7 * 3_600 + 12 * 60)])))];
        assert_eq!(
            outlier_lines(&days, &usual),
            ["Tuesday: 7h 12m social, about four times your usual"]
        );
        let days = [(TUESDAY + 1, Some(day(&[("social", 2 * 6_480)])))];
        assert_eq!(
            outlier_lines(&days, &usual),
            ["Wednesday: 3h 36m social, about twice your usual"]
        );
        let days = [(TUESDAY, Some(day(&[("social", 12 * 6_480)])))];
        assert_eq!(
            outlier_lines(&days, &usual),
            ["Tuesday: 21h 36m social, about 12 times your usual"]
        );
    }

    #[test]
    fn small_amounts_ordinary_days_and_unknown_days_are_not_outliers() {
        let usual = BTreeMap::from([("social".to_owned(), 600), ("video".to_owned(), 3_600)]);
        let days = [
            (TUESDAY, Some(day(&[("social", MIN_OUTLIER_SECS - 60)]))),
            (TUESDAY + 1, Some(day(&[("video", 2 * 3_600 - 60)]))),
            (TUESDAY + 2, None),
        ];
        assert_eq!(outlier_lines(&days, &usual), Vec::<String>::new());
    }

    #[test]
    fn a_category_without_a_usual_is_called_out_when_it_is_long_enough() {
        let usual = BTreeMap::from([("social".to_owned(), 600)]);
        let short = [(TUESDAY + 4, Some(day(&[("gambling", 2 * 3_600 - 60)])))];
        assert_eq!(outlier_lines(&short, &usual), Vec::<String>::new());
        let days = [(TUESDAY + 4, Some(day(&[("gambling", 2 * 3_600 + 300)])))];
        assert_eq!(
            outlier_lines(&days, &usual),
            ["Saturday: 2h 5m gambling, none in the weeks before"]
        );
    }

    fn week() -> WeeklyTimeUse {
        let entry =
            |date: &str, weekday: &str, categories: DayTotals, incomplete: bool| TimeUseDay {
                date: date.to_owned(),
                weekday: weekday.to_owned(),
                categories,
                unread_seconds: incomplete.then_some(3_600),
                unread_not_stated: !incomplete,
                browser_reported_seconds: None,
                incomplete,
            };
        WeeklyTimeUse {
            user_id: "usr_sam".to_owned(),
            from: "2026-12-14".to_owned(),
            to: "2026-12-15".to_owned(),
            utc_offset_min: 0,
            generated_at: 0,
            days: vec![
                entry(
                    "2026-12-14",
                    "Monday",
                    Some(day(&[("video", 2_700), ("social", 7_200)])),
                    false,
                ),
                entry("2026-12-15", "Tuesday", None, true),
            ],
            baseline_days: 3,
            usual: None,
            outliers: Vec::new(),
            uncategorized_apps: Vec::new(),
            uncategorized_apps_not_shown: 0,
            signed_limits: Vec::new(),
            limits_reached: None,
            limits_overridden: Some(2),
            devices: Vec::new(),
            silence: crate::gaps::SilenceSummary {
                gap_count: 1,
                silent_sec: 5_400,
                ..Default::default()
            },
            pauses: crate::pauses::PauseSummary {
                paused_sec: 1_800,
                ..Default::default()
            },
            findings: Vec::new(),
        }
    }

    #[test]
    fn the_alert_text_shows_unknown_days_and_counts_and_never_zero_for_them() {
        let text = digest_text(&week());
        for expected in [
            "Time use from 2026-12-14 to 2026-12-15, all devices together:",
            "Monday 2026-12-14: social 2h 0m, video 45m",
            "Tuesday 2026-12-15: unknown, no usage reported (1h 0m not measured) (incomplete: a device was silent)",
            "On some days a device did not say how much time it could not measure.",
            "Outliers: not enough earlier usage to compare with (3 of 7 days).",
            "Limits reached: unknown. Overrides used: 2.",
            "Gaps: 1 silent periods, 1h 30m silent, 0m while the server was down",
            "Pauses: 30m under a pause of filtering, 0m in a travel window.",
            "Findings: none.",
        ] {
            assert!(
                text.contains(expected),
                "{expected:?} missing from:\n{text}"
            );
        }
    }

    #[test]
    fn the_alert_text_says_what_only_a_browser_reported() {
        let mut week = week();
        for too_little in [None, Some(0), Some(59)] {
            week.days[0].browser_reported_seconds = too_little;
            assert!(!digest_text(&week).contains("browser"));
        }
        week.days[0].browser_reported_seconds = Some(1_800);
        week.days[0].unread_seconds = Some(600);
        let expected = "Monday 2026-12-14: social 2h 0m, video 45m (30m reported by the browser, not measured by \
                        the device) (10m not measured)\n";
        let text = digest_text(&week);
        assert!(text.contains(expected));
        assert!(text.contains(
            "so far. A limit that names one browser does not count time that only the browser reported.\n"
        ));
    }

    #[test]
    fn the_alert_text_lists_outliers_when_there_is_a_usual() {
        let mut week = week();
        week.usual = Some(BTreeMap::new());
        assert!(digest_text(&week).contains("Outliers: none."));
        week.outliers = vec!["Monday: 2h 0m social, none in the weeks before".to_owned()];
        assert!(digest_text(&week).contains("Outliers:\n- Monday: 2h 0m social"));
    }

    #[test]
    fn the_alert_text_shows_each_finding_with_its_evidence_and_what_was_not_reported() {
        let mut week = week();
        let finding = |rule: &str, evidence, unavailable| CrossCheckFinding {
            id: 1,
            device_id: "dev_laptop".to_owned(),
            gap_id: None,
            rule: rule.to_owned(),
            rules_version: 1,
            confidence: "medium".to_owned(),
            started_at: 0,
            ended_at: 3_600,
            detected_at: 3_600,
            summary: crate::cross_check::rule_summary(rule),
            confidence_label: "medium confidence".to_owned(),
            evidence,
            unavailable,
        };
        week.findings = vec![
            finding(
                "use_without_lookups",
                Some(vec![EvidenceLine {
                    signal: "DNS lookups".to_owned(),
                    said: "2 heartbeats counted 0 lookups together. The rule allows at most 5."
                        .to_owned(),
                }]),
                Some(vec![
                    "Battery level".to_owned(),
                    "Screen lock and unlock".to_owned(),
                ]),
            ),
            finding("use_during_silence", None, None),
        ];
        let text = digest_text(&week);
        let expected = "Findings:\n\
            - The device was in use for most of an hour, but its filter saw almost no lookups. The filter may have been bypassed. (medium confidence)\n\
            \x20 DNS lookups: 2 heartbeats counted 0 lookups together. The rule allows at most 5.\n\
            \x20 Not reported: Battery level, Screen lock and unlock.\n\
            - The device reported use for time in which it sent no heartbeats. It was in use while Vigil was not reporting. (medium confidence)\n\
            \x20 The evidence was not recorded: the finding is older than this server version.\n";
        assert!(
            text.contains(expected),
            "{expected:?} missing from:\n{text}"
        );
        assert!(!text.contains("dev_laptop"), "{text}");
    }
}
