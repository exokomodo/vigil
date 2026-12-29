//! What a device may report about time spent in apps: identifiers and durations, never content.
//!
//! The shape borrows from OpenTelemetry. A [`UsageRecord`] is a data point of a cumulative counter of
//! foreground seconds, and a [`UsageEvent`] is a named event. The device, the platform and the user are the
//! resource, and the heartbeat that carries a report already says them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::content::RegistrableDomain;

/// Version of the report. It changes when a field, category or event name is added, because a server
/// refuses the ones that it does not know.
///
/// Version 2 added [`UsageReport::hours`].
pub const USAGE_SCHEMA_VERSION: u32 = 2;

/// Length of the time bucket that a record covers.
pub const USAGE_BUCKET_SECS: u32 = 3_600;

/// Most records that are read from one report.
pub const MAX_USAGE_RECORDS: usize = 500;

/// Most events that are read from one report.
pub const MAX_USAGE_EVENTS: usize = 100;

/// Most hours that are read from one report.
pub const MAX_USAGE_HOURS: usize = 500;

/// Oldest usage that is accepted, in days. A device that was offline for longer loses the rest.
pub const MAX_USAGE_AGE_DAYS: u32 = 31;

/// How far the clock of a device may be ahead.
const MAX_CLOCK_SKEW_SECS: u64 = 900;

const SECS_PER_DAY: i64 = 86_400;

const MAX_APP_ID_LEN: usize = 128;

/// Longest part of an app ID between two dots.
const MAX_APP_ID_PART_LEN: usize = 64;

/// Why usage was refused. The text never repeats what the device sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UsageError {
    /// The text cannot be the ID of an app.
    #[error("not an app ID")]
    AppId,
    /// The text is not `evt_` and 32 lowercase hex digits.
    #[error("not a random event ID")]
    EventId,
    /// No app is named.
    #[error("the app is missing")]
    MissingApp,
    /// Neither an app, a category nor a domain is named.
    #[error("the event names no app, category or domain")]
    MissingSubject,
    /// No time zone has this offset.
    #[error("not the UTC offset of a time zone")]
    UtcOffset,
    /// The bucket does not begin on a full hour of local time.
    #[error("the bucket does not start on a full local hour")]
    BucketStart,
    /// The time is longer than the bucket or the part of it that has passed, or a record has none.
    #[error("impossible number of seconds")]
    Seconds,
    /// It has not happened yet.
    #[error("the time is in the future")]
    Future,
    /// It is older than what is accepted.
    #[error("the time is too long ago")]
    TooOld,
}

/// What an app is mainly for. `data/app-categories.toml` describes each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppCategory {
    Browsers,
    Social,
    Messaging,
    Dating,
    Video,
    Audio,
    Games,
    Gambling,
    Shopping,
    News,
    Reading,
    Education,
    Productivity,
    Development,
    Creativity,
    Finance,
    Health,
    Travel,
    System,
    Uncategorized,
}

impl AppCategory {
    /// Every category.
    pub const ALL: [Self; 20] = [
        Self::Browsers,
        Self::Social,
        Self::Messaging,
        Self::Dating,
        Self::Video,
        Self::Audio,
        Self::Games,
        Self::Gambling,
        Self::Shopping,
        Self::News,
        Self::Reading,
        Self::Education,
        Self::Productivity,
        Self::Development,
        Self::Creativity,
        Self::Finance,
        Self::Health,
        Self::Travel,
        Self::System,
        Self::Uncategorized,
    ];

    /// The name used in reports and in the data file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browsers => "browsers",
            Self::Social => "social",
            Self::Messaging => "messaging",
            Self::Dating => "dating",
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Games => "games",
            Self::Gambling => "gambling",
            Self::Shopping => "shopping",
            Self::News => "news",
            Self::Reading => "reading",
            Self::Education => "education",
            Self::Productivity => "productivity",
            Self::Development => "development",
            Self::Creativity => "creativity",
            Self::Finance => "finance",
            Self::Health => "health",
            Self::Travel => "travel",
            Self::System => "system",
            Self::Uncategorized => "uncategorized",
        }
    }
}

/// The identifier that the operating system uses for an app, such as `org.mozilla.firefox` or
/// `firefox.exe`.
///
/// Spaces, slashes and colons are not allowed, so it cannot hold a window title, a path or a URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppId(String);

impl AppId {
    /// The ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AppId {
    type Error = UsageError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let valid = text.len() <= MAX_APP_ID_LEN
            && text.split('.').all(|part| {
                (1..=MAX_APP_ID_PART_LEN).contains(&part.len())
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_+!".contains(&b))
            })
            && text.bytes().any(|b| b.is_ascii_alphanumeric());
        valid.then_some(Self(text)).ok_or(UsageError::AppId)
    }
}

impl From<AppId> for String {
    fn from(id: AppId) -> Self {
        id.0
    }
}

/// A random ID that a device gave to an event, so that a repeat is recognized: `evt_` and 32 lowercase hex
/// digits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UsageEventId(String);

impl UsageEventId {
    /// The ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for UsageEventId {
    type Error = UsageError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let valid = text.strip_prefix("evt_").is_some_and(|digits| {
            digits.len() == 32
                && digits
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        valid.then_some(Self(text)).ok_or(UsageError::EventId)
    }
}

impl From<UsageEventId> for String {
    fn from(id: UsageEventId) -> Self {
        id.0
    }
}

/// What a record or event is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageAttributes {
    /// The app.
    #[serde(
        rename = "vigil.app.id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub app_id: Option<AppId>,
    /// What the app is for.
    #[serde(
        rename = "vigil.app.category",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub app_category: Option<AppCategory>,
    /// The website shown in the app, if it is known and can be named.
    #[serde(
        rename = "url.registered_domain",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub domain: Option<RegistrableDomain>,
}

/// Seconds that one app, or one website in it, had the input focus during one hour.
///
/// `foreground_seconds` is the total for the bucket so far and not the change since the last report. The
/// receiver keeps the highest value, so a repeated or late record changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageRecord {
    /// Unix timestamp (seconds) at which the bucket starts, on a full hour of local time.
    pub start_unix_ts: u64,
    /// Minutes that local time was ahead of UTC when the bucket started.
    pub utc_offset_min: i32,
    /// Seconds with the focus, rounded down.
    pub foreground_seconds: u32,
    /// The app, its category, and the website if one is known.
    pub attributes: UsageAttributes,
}

/// How much of one hour the device ran and could not tell which app had the input focus.
///
/// Zero says that it could tell all the time. An hour that a report leaves out says nothing. As in a
/// [`UsageRecord`], the number is the total for the hour so far, and the receiver keeps the highest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageHour {
    /// Unix timestamp (seconds) at which the hour starts, on a full hour of local time.
    pub start_unix_ts: u64,
    /// Minutes that local time was ahead of UTC when the hour started.
    pub utc_offset_min: i32,
    /// Seconds for which the foreground could not be read.
    pub unread_seconds: u32,
}

/// Something that happened to a limit or a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageEventName {
    /// The time allowed for an app, category or website was used up.
    #[serde(rename = "vigil.limit.reached")]
    LimitReached,
    /// The user went on after that.
    #[serde(rename = "vigil.limit.overridden")]
    LimitOverridden,
    /// The user opened something again after it was blocked.
    #[serde(rename = "vigil.session.started_after_block")]
    SessionStartedAfterBlock,
}

impl UsageEventName {
    /// The name used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LimitReached => "vigil.limit.reached",
            Self::LimitOverridden => "vigil.limit.overridden",
            Self::SessionStartedAfterBlock => "vigil.session.started_after_block",
        }
    }
}

/// One event about a limit or a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEvent {
    /// The same ID each time the event is sent.
    pub event_id: UsageEventId,
    /// Unix timestamp (seconds) of the event.
    pub ts: u64,
    /// Minutes that local time was ahead of UTC.
    pub utc_offset_min: i32,
    /// What happened.
    pub name: UsageEventName,
    /// What it happened to.
    pub attributes: UsageAttributes,
}

/// The usage in one heartbeat. An empty report says that the device measures usage and has nothing new. A
/// heartbeat without a report says nothing about usage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsageReport {
    /// Time spent.
    pub records: Vec<UsageRecord>,
    /// What happened to limits and blocks.
    pub events: Vec<UsageEvent>,
    /// What could not be measured. Only a server that reads version 2 knows this field.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hours: Vec<UsageHour>,
}

impl UsageReport {
    /// This report without what a server that reads `version` would refuse.
    #[must_use]
    pub fn readable_by(mut self, version: u32) -> Self {
        if version < 2 {
            self.hours.clear();
        }
        self
    }

    /// Add `other` to this report, as a receiver would that got both: the highest total of each bucket,
    /// and each event once. Records and events that only `other` has go after this report's own.
    pub fn merge(&mut self, other: Self) {
        for record in other.records {
            let same = self.records.iter_mut().find(|r| {
                r.start_unix_ts == record.start_unix_ts
                    && r.utc_offset_min == record.utc_offset_min
                    && r.attributes == record.attributes
            });
            match same {
                Some(kept) => {
                    kept.foreground_seconds =
                        kept.foreground_seconds.max(record.foreground_seconds);
                }
                None => self.records.push(record),
            }
        }
        for event in other.events {
            if !self.events.iter().any(|e| e.event_id == event.event_id) {
                self.events.push(event);
            }
        }
        for hour in other.hours {
            let same = self.hours.iter_mut().find(|h| {
                h.start_unix_ts == hour.start_unix_ts && h.utc_offset_min == hour.utc_offset_min
            });
            match same {
                Some(kept) => kept.unread_seconds = kept.unread_seconds.max(hour.unread_seconds),
                None => self.hours.push(hour),
            }
        }
    }
}

/// The time from which usage is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsagePeriod {
    now: u64,
    oldest_day: i64,
}

impl UsagePeriod {
    /// Accept usage that is not older than `max_age_days` or [`MAX_USAGE_AGE_DAYS`].
    #[must_use]
    pub fn until(now: u64, max_age_days: u32) -> Self {
        let max_age_days = max_age_days.min(MAX_USAGE_AGE_DAYS);
        Self {
            now,
            oldest_day: local_day(now, 0) - i64::from(max_age_days),
        }
    }

    fn check_time(self, ts: u64, utc_offset_min: i32) -> Result<(), UsageError> {
        if !(-720..=840).contains(&utc_offset_min) || utc_offset_min % 15 != 0 {
            return Err(UsageError::UtcOffset);
        }
        if ts > self.now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(UsageError::Future);
        }
        if local_day(ts, utc_offset_min) < self.oldest_day {
            return Err(UsageError::TooOld);
        }
        Ok(())
    }

    /// Check the start of a bucket, and that `seconds` of it can have passed.
    fn check_bucket(self, start: u64, utc_offset_min: i32, seconds: u32) -> Result<(), UsageError> {
        self.check_time(start, utc_offset_min)?;
        let bucket = i64::from(USAGE_BUCKET_SECS);
        if local_time(start, utc_offset_min).rem_euclid(bucket) != 0 {
            return Err(UsageError::BucketStart);
        }
        let passed = self.now.saturating_add(MAX_CLOCK_SKEW_SECS) - start;
        if u64::from(seconds) > passed.min(u64::from(USAGE_BUCKET_SECS)) {
            return Err(UsageError::Seconds);
        }
        Ok(())
    }
}

/// A duration as hours and minutes, such as "7h 12m" or "45m".
#[must_use]
pub fn format_duration(secs: u64) -> String {
    let minutes = secs / 60;
    if minutes < 60 {
        format!("{minutes}m")
    } else {
        format!("{}h {}m", minutes / 60, minutes % 60)
    }
}

/// The calendar day at `ts` where local time is `utc_offset_min` ahead of UTC, in days since 1970-01-01.
#[must_use]
pub fn local_day(ts: u64, utc_offset_min: i32) -> i64 {
    local_time(ts, utc_offset_min).div_euclid(SECS_PER_DAY)
}

fn local_time(ts: u64, utc_offset_min: i32) -> i64 {
    i64::try_from(ts)
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(utc_offset_min) * 60)
}

impl UsageRecord {
    /// Check that the record is possible and falls in `period`.
    ///
    /// # Errors
    ///
    /// Returns the first [`UsageError`] found.
    pub fn check(&self, period: UsagePeriod) -> Result<(), UsageError> {
        if self.attributes.app_id.is_none() {
            return Err(UsageError::MissingApp);
        }
        let seconds = self.foreground_seconds;
        period.check_bucket(self.start_unix_ts, self.utc_offset_min, seconds)?;
        if seconds == 0 {
            return Err(UsageError::Seconds);
        }
        Ok(())
    }
}

impl UsageHour {
    /// Check that the hour is possible and falls in `period`.
    ///
    /// # Errors
    ///
    /// Returns the first [`UsageError`] found.
    pub fn check(&self, period: UsagePeriod) -> Result<(), UsageError> {
        period.check_bucket(self.start_unix_ts, self.utc_offset_min, self.unread_seconds)
    }
}

impl UsageEvent {
    /// Check that the event names something and falls in `period`.
    ///
    /// # Errors
    ///
    /// Returns the first [`UsageError`] found.
    pub fn check(&self, period: UsagePeriod) -> Result<(), UsageError> {
        if self.attributes == UsageAttributes::default() {
            return Err(UsageError::MissingSubject);
        }
        period.check_time(self.ts, self.utc_offset_min)
    }
}

/// Read a report item by item. Returns what is valid, and how many parts were refused.
#[must_use]
pub fn read_usage_report(received: Value, period: UsagePeriod) -> (UsageReport, u64) {
    let mut report = UsageReport::default();
    let Value::Object(mut fields) = received else {
        return (report, 1);
    };
    let (records, refused_records) = read_items(
        fields.remove("records"),
        MAX_USAGE_RECORDS,
        |record: &UsageRecord| record.check(period).is_ok(),
    );
    let (events, refused_events) = read_items(
        fields.remove("events"),
        MAX_USAGE_EVENTS,
        |event: &UsageEvent| event.check(period).is_ok(),
    );
    let (hours, refused_hours) = read_items(
        fields.remove("hours"),
        MAX_USAGE_HOURS,
        |hour: &UsageHour| hour.check(period).is_ok(),
    );
    report.records = records;
    report.events = events;
    report.hours = hours;
    let refused = refused_records + refused_events + refused_hours;
    (report, refused + count(fields.len()))
}

fn read_items<T: serde::de::DeserializeOwned>(
    received: Option<Value>,
    limit: usize,
    is_valid: impl Fn(&T) -> bool,
) -> (Vec<T>, u64) {
    let items = match received {
        None => return (Vec::new(), 0),
        Some(Value::Array(items)) => items,
        Some(_) => return (Vec::new(), 1),
    };
    let total = items.len();
    let accepted: Vec<T> = items
        .into_iter()
        .take(limit)
        .filter_map(|item| serde_json::from_value(item).ok())
        .filter(is_valid)
        .collect();
    let refused = count(total - accepted.len());
    (accepted, refused)
}

fn count(items: usize) -> u64 {
    u64::try_from(items).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    const HOUR: u64 = 3_600;
    /// 2026-12-20 08:00 UTC.
    const T0: u64 = 1_797_753_600;

    #[test]
    fn durations_are_hours_and_minutes() {
        assert_eq!(format_duration(0), "0m");
        assert_eq!(format_duration(59), "0m");
        assert_eq!(format_duration(45 * 60), "45m");
        assert_eq!(format_duration(3_600), "1h 0m");
        assert_eq!(format_duration(7 * 3_600 + 12 * 60 + 30), "7h 12m");
    }

    fn period() -> UsagePeriod {
        UsagePeriod::until(T0, 90)
    }

    fn record() -> Value {
        json!({
            "start_unix_ts": T0 - HOUR,
            "utc_offset_min": 60,
            "foreground_seconds": 1200,
            "attributes": {
                "vigil.app.id": "org.mozilla.firefox",
                "vigil.app.category": "browsers",
                "url.registered_domain": "example.com",
            },
        })
    }

    fn event() -> Value {
        json!({
            "event_id": "evt_0123456789abcdef0123456789abcdef",
            "ts": T0 - 5,
            "utc_offset_min": -300,
            "name": "vigil.limit.reached",
            "attributes": { "vigil.app.category": "social" },
        })
    }

    fn with(mut item: Value, pointer: &str, value: Value) -> Value {
        let (parent, field) = pointer.rsplit_once('/').expect("pointer");
        item.pointer_mut(parent).expect("parent")[field] = value;
        item
    }

    fn hour(start: u64, unread: u64) -> Value {
        json!({ "start_unix_ts": start, "utc_offset_min": 60, "unread_seconds": unread })
    }

    #[test]
    fn an_hour_that_is_not_possible_is_refused_and_zero_is_possible() {
        let received = json!({ "records": [], "events": [], "hours": [
            hour(T0 - HOUR, 0),
            hour(T0 - 2 * HOUR, HOUR),
            hour(T0, 900),
            hour(T0, 901),
            hour(T0 - HOUR, HOUR + 1),
            hour(T0 - 1, 60),
            hour(T0 + HOUR, 0),
            with(hour(T0, 0), "/window_title", json!("My diary")),
        ] });
        let (report, refused) = read_usage_report(received, period());
        assert_eq!(refused, 5);
        let expected = [hour(T0 - HOUR, 0), hour(T0 - 2 * HOUR, HOUR), hour(T0, 900)];
        assert_eq!(json!(report.hours), json!(expected));

        // A server of version 1 knows no such field.
        assert_eq!(report.clone().readable_by(2), report);
        let older = json!(report.readable_by(1));
        assert_eq!(older, json!({ "records": [], "events": [] }));
    }

    #[test]
    fn merging_keeps_the_highest_total_of_each_hour() {
        let report = |hours: &[Value]| {
            let (report, refused) = read_usage_report(json!({ "hours": hours }), period());
            assert_eq!(refused, 0);
            report
        };
        let mut merged = report(&[hour(T0 - HOUR, 60)]);
        merged.merge(report(&[hour(T0 - HOUR, 30), hour(T0, 5)]));
        merged.merge(report(&[hour(T0, 9)]));
        assert_eq!(merged, report(&[hour(T0 - HOUR, 60), hour(T0, 9)]));
    }

    fn accepted(records: &[Value], events: &[Value]) -> (usize, usize, u64) {
        let received = json!({ "records": records, "events": events });
        let (report, refused) = read_usage_report(received, period());
        (report.records.len(), report.events.len(), refused)
    }

    #[test]
    fn a_report_is_read_back_as_it_was_written() {
        let received = json!({ "records": [record()], "events": [event()] });
        let (report, refused) = read_usage_report(received.clone(), period());
        assert_eq!(refused, 0);
        assert_eq!(json!(report), received);
    }

    #[test]
    fn a_record_that_is_not_possible_is_refused_and_the_rest_is_kept() {
        for (field, value) in [
            ("/window_title", json!("My diary")),
            ("/attributes/window.title", json!("My diary")),
            ("/attributes/url.full", json!("https://example.com/a")),
            ("/attributes/vigil.app.id", json!("My diary")),
            ("/attributes/vigil.app.id", Value::Null),
            ("/attributes/vigil.app.category", json!("secrets")),
            ("/attributes/url.registered_domain", json!("a.example.com")),
            ("/attributes/url.registered_domain", json!("example.com/a")),
            ("/foreground_seconds", json!(0)),
            ("/foreground_seconds", json!(3601)),
            ("/foreground_seconds", json!(-1)),
            ("/foreground_seconds", json!(1.5)),
            ("/foreground_seconds", json!(1e300)),
            ("/utc_offset_min", json!(61)),
            ("/utc_offset_min", json!(855)),
            ("/utc_offset_min", json!(-735)),
            ("/utc_offset_min", json!(30)),
            ("/start_unix_ts", json!(T0 - 1)),
            ("/start_unix_ts", json!(T0 + HOUR)),
            ("/start_unix_ts", json!(u64::MAX)),
            ("/start_unix_ts", json!(0)),
            ("/start_unix_ts", json!(T0 - 33 * 24 * HOUR)),
        ] {
            let bad = with(record(), field, value.clone());
            assert_eq!(
                accepted(&[bad, record()], &[event()]),
                (1, 1, 1),
                "{field}: {value}"
            );
        }
        for bad in [Value::Null, json!([]), json!({}), json!("text")] {
            assert_eq!(accepted(&[bad, record()], &[]), (1, 0, 1));
        }
    }

    #[test]
    fn a_bucket_in_progress_holds_no_more_than_has_passed() {
        let current = with(record(), "/start_unix_ts", json!(T0));
        let seconds = |n: u64| with(current.clone(), "/foreground_seconds", json!(n));
        assert_eq!(accepted(&[seconds(900)], &[]), (1, 0, 0));
        assert_eq!(accepted(&[seconds(901)], &[]), (0, 0, 1));
    }

    #[test]
    fn an_event_that_is_not_possible_is_refused_and_the_rest_is_kept() {
        for (field, value) in [
            ("/event_id", json!("what was typed")),
            ("/event_id", json!("evt_0123456789ABCDEF0123456789ABCDEF")),
            ("/name", json!("vigil.limit.unknown")),
            ("/ts", json!(T0 + 901)),
            ("/ts", json!(T0 - 33 * 24 * HOUR)),
            ("/utc_offset_min", json!(1)),
            ("/attributes", json!({})),
            ("/reason", json!("what was typed")),
        ] {
            let bad = with(event(), field, value.clone());
            assert_eq!(
                accepted(&[record()], &[bad, event()]),
                (1, 1, 1),
                "{field}: {value}"
            );
        }
    }

    #[test]
    fn a_report_of_another_form_is_counted_and_never_fails() {
        for (received, refused) in [
            (Value::Null, 1),
            (json!("text"), 1),
            (json!([record()]), 1),
            (json!({}), 0),
            (json!({ "records": 1, "events": {} }), 2),
            (json!({ "records": [], "titles": ["My diary"] }), 1),
        ] {
            assert_eq!(
                read_usage_report(received.clone(), period()),
                (UsageReport::default(), refused),
                "{received}"
            );
        }
    }

    #[test]
    fn a_report_is_read_up_to_a_limit() {
        let records = vec![record(); MAX_USAGE_RECORDS + 3];
        let events = vec![event(); MAX_USAGE_EVENTS + 2];
        assert_eq!(
            accepted(&records, &events),
            (MAX_USAGE_RECORDS, MAX_USAGE_EVENTS, 5)
        );
    }

    #[test]
    fn a_shorter_retention_shortens_the_period() {
        let day = |age: u64| {
            serde_json::from_value::<UsageRecord>(with(
                record(),
                "/start_unix_ts",
                json!(T0 - HOUR - age * 24 * HOUR),
            ))
            .expect("record")
        };
        let short = UsagePeriod::until(T0, 7);
        assert_eq!(day(7).check(short), Ok(()));
        assert_eq!(day(8).check(short), Err(UsageError::TooOld));
        assert_eq!(day(31).check(period()), Ok(()));
        assert_eq!(day(32).check(period()), Err(UsageError::TooOld));
    }

    #[test]
    fn the_day_is_the_one_on_the_users_calendar() {
        let midnight = T0 - 8 * HOUR;
        let today = i64::try_from(midnight / 86_400).expect("day");
        for (ts, offset, day) in [
            (midnight, 0, today),
            (midnight - 1, 0, today - 1),
            (midnight + HOUR, -120, today - 1),
            (midnight - HOUR, 60, today),
            (midnight - 5 * HOUR - 1_800, 330, today),
            (0, -60, -1),
        ] {
            assert_eq!(local_day(ts, offset), day, "{ts} {offset}");
        }
    }

    #[test]
    fn a_bucket_starts_on_a_full_hour_where_the_user_is() {
        for (start, offset, valid) in [
            (T0 - HOUR, 0, true),
            (T0 - HOUR, 330, false),
            (T0 - 1_800, 330, true),
            (T0 - 2_700, 345, true),
            (T0 - 900, 345, false),
            (T0 - 2_700, 45, true),
        ] {
            let record = with(record(), "/start_unix_ts", json!(start));
            let record = with(record, "/utc_offset_min", json!(offset));
            assert_eq!(accepted(&[record], &[]).0 == 1, valid, "{start} {offset}");
        }
    }

    #[test]
    fn an_app_id_holds_no_title_path_or_url() {
        let read = |text: &str| AppId::try_from(text.to_owned()).is_ok();
        for id in [
            "org.mozilla.firefox",
            "firefox",
            "notepad++.exe",
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App",
            "com.example.my-app",
        ] {
            assert!(read(id), "{id}");
        }
        for text in [
            "",
            ".",
            "..",
            "__",
            "a..b",
            "My diary",
            "/usr/bin/firefox",
            r"C:\firefox.exe",
            "https:example.com",
            "app?q=1",
            "bücher",
            "a\nb",
            &"a".repeat(65),
            &["a"; 65].join("."),
        ] {
            assert!(!read(text), "{text}");
        }
    }

    #[test]
    fn the_data_file_and_the_enum_list_the_same_categories() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Category {
            description: String,
        }
        #[derive(Deserialize)]
        struct Taxonomy {
            license: String,
            categories: BTreeMap<AppCategory, Category>,
        }
        let taxonomy: Taxonomy =
            toml::from_str(include_str!("../../../data/app-categories.toml")).expect("taxonomy");
        assert_eq!(taxonomy.license, "CC0-1.0");
        assert!(
            taxonomy
                .categories
                .values()
                .all(|c| !c.description.is_empty())
        );
        assert_eq!(
            taxonomy.categories.into_keys().collect::<Vec<_>>(),
            AppCategory::ALL
        );
        for category in AppCategory::ALL {
            assert_eq!(json!(category), category.as_str());
        }
    }

    #[test]
    fn every_website_with_a_category_is_named_once_and_says_nothing_private() {
        #[derive(Deserialize)]
        struct Sites {
            license: String,
            categories: BTreeMap<AppCategory, Vec<String>>,
        }
        let sites: Sites =
            toml::from_str(include_str!("../../../data/site-categories.toml")).expect("sites");
        assert_eq!(sites.license, "CC0-1.0");
        let mut seen = std::collections::BTreeSet::new();
        for (category, names) in sites.categories {
            assert!(
                !matches!(
                    category,
                    AppCategory::Finance
                        | AppCategory::Health
                        | AppCategory::Dating
                        | AppCategory::Gambling
                ),
                "{category:?}"
            );
            for name in names {
                let domain = RegistrableDomain::from_host(&name).expect("a website");
                assert_eq!(domain.as_str(), name);
                assert!(seen.insert(name.clone()), "{name} is there twice");
            }
        }
    }

    #[test]
    fn the_names_of_events_match_what_is_sent() {
        for name in [
            UsageEventName::LimitReached,
            UsageEventName::LimitOverridden,
            UsageEventName::SessionStartedAfterBlock,
        ] {
            assert_eq!(json!(name), name.as_str());
        }
    }

    #[test]
    fn a_merge_keeps_the_highest_total_of_each_bucket_and_each_event_once() {
        let parse =
            |value: Value| -> UsageReport { serde_json::from_value(value).expect("report") };
        let mut later = record();
        later["foreground_seconds"] = json!(1800);
        let mut other_app = record();
        other_app["attributes"] = json!({ "vigil.app.id": "org.gnu.emacs" });
        let mut merged =
            parse(json!({ "records": [later.clone(), other_app.clone()], "events": [event()] }));
        merged.merge(parse(json!({ "records": [record()], "events": [event()] })));
        assert_eq!(
            merged,
            parse(json!({ "records": [later.clone(), other_app.clone()], "events": [event()] }))
        );

        let mut merged = parse(json!({ "records": [record()] }));
        merged.merge(parse(
            json!({ "records": [later.clone(), other_app.clone()], "events": [event()] }),
        ));
        assert_eq!(
            merged,
            parse(json!({ "records": [later, other_app], "events": [event()] }))
        );
    }
}
