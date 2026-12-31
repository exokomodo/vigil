//! How a device turns samples of the foreground app into a [`UsageReport`]: which category an app is in,
//! which apps are reported by category only, and how browser time is shared out among websites.

use serde::{Deserialize, Serialize};

use crate::app_list::listed_category;
use crate::content::RegistrableDomain;
use crate::policy::AppsConfig;
use crate::process_names::kept_by_linux;
use crate::sensitive_apps::{
    BASELINE_BANKING_APPS, BASELINE_HEALTHCARE_APPS, BASELINE_LOCK_SCREEN_APPS,
    BASELINE_PASSWORD_MANAGERS, matches_any_pattern,
};
use crate::usage::{
    AppCategory, AppId, MAX_USAGE_AGE_DAYS, MAX_USAGE_HOURS, MAX_USAGE_RECORDS, USAGE_BUCKET_SECS,
    UsageAttributes, UsageHour, UsagePeriod, UsageRecord, UsageReport,
};

/// The app ID reported in place of a sensitive app, which is reported by its category only.
pub const SENSITIVE_APP_ID: &str = "vigil.sensitive";

/// The app ID for time that only the browser extension knows of, because the device could not read which app was in
/// front. It does not say which browser. `BROWSER_APP_ID` in `browser-ext/src/usage.ts` is the same.
pub const UNNAMED_BROWSER_APP_ID: &str = "web-browser";

/// The app ID for an app that is in front, but whose name leaves nothing that an app ID can hold, for example because all
/// of it is in another script. Several apps can have it.
pub const UNNAMED_APP_ID: &str = "unnamed-app";

/// Web browsers, matched as [`matches_any_pattern`] does.
const BROWSERS: &[&str] = &[
    UNNAMED_BROWSER_APP_ID,
    "firefox",
    "chrome",
    "chromium",
    "brave",
    "msedge",
    "opera",
    "vivaldi",
    "librewolf",
    "epiphany",
    "safari",
    "org.mozilla.",
    "com.google.chrome",
    "com.apple.safari",
    "com.microsoft.edgemac",
    "com.brave.browser",
    "com.microsoft.emmx",
    "com.sec.android.app.sbrowser",
    "com.duckduckgo.mobile.android",
    "org.torproject.torbrowser",
    // Bundle IDs on a Mac that hold none of the names above.
    "company.thebrowser.",
    "com.kagi.kagimacos",
    "app.zen-browser.",
    "com.duckduckgo.macos.browser",
    "net.waterfox.",
];

/// The category of an app, and whether it is sensitive and so reported by category only. The sensitive
/// lists come first, so nothing else can take an app out of them.
#[must_use]
pub fn categorize_app(app: &AppId) -> (AppCategory, bool) {
    let app = app.as_str().to_ascii_lowercase();
    if matches_any_pattern(&app, BASELINE_BANKING_APPS) {
        (AppCategory::Finance, true)
    } else if matches_any_pattern(&app, BASELINE_HEALTHCARE_APPS) {
        (AppCategory::Health, true)
    } else if matches_any_pattern(&app, BASELINE_PASSWORD_MANAGERS)
        || matches_any_pattern(&app, BASELINE_LOCK_SCREEN_APPS)
    {
        (AppCategory::System, true)
    } else if matches_any_pattern(&app, BROWSERS) {
        (AppCategory::Browsers, false)
    } else {
        let listed = listed_category(&app).unwrap_or(AppCategory::Uncategorized);
        (listed, false)
    }
}

/// Which app has the focus, from the name of its process, the ID of the Flatpak `package` that the process belongs to,
/// and the class that its window gives itself.
///
/// They often differ, and a policy may use any. One that the policy names comes first, spelled as it is there, then
/// the package or the process if its category is known. The class counts if it is a known browser, or if it is on the
/// list of common apps and nothing is known about the other two. Otherwise the app goes by its package, or by its
/// process if it has none.
///
/// A process whose long name Linux cut goes by what is left, also if the policy has the whole name, because several names
/// there can mean it. [`AppNames::LinuxProcesses`](crate::AppNames::LinuxProcesses) compares the two. The class of a window is never cut.
/// If what is left is the beginning of the package's own ID, that ID says which app it is, and nothing is guessed.
#[must_use]
pub fn identify_app(
    process: &AppId,
    package: Option<&AppId>,
    window_class: Option<&AppId>,
    apps: &AppsConfig,
) -> AppId {
    let named = |app: &AppId| {
        apps.targets()
            .find(|target| target.eq_ignore_ascii_case(app.as_str()))
            .and_then(|target| AppId::try_from(target.to_owned()).ok())
    };
    let named_and_cut = |process: &AppId| {
        let is_id = |id: &AppId| {
            kept_by_linux(id.as_str()).is_some_and(|id| id.eq_ignore_ascii_case(process.as_str()))
        };
        apps.targets()
            .filter(|_| !package.is_some_and(is_id))
            .filter_map(kept_by_linux)
            .find(|kept| kept.eq_ignore_ascii_case(process.as_str()))
            .and_then(|kept| AppId::try_from(kept).ok())
    };
    let is_known = |app: &AppId| categorize_app(app).0 != AppCategory::Uncategorized;
    let own = package
        .filter(|package| is_known(package) || !is_known(process))
        .unwrap_or(process);
    let own_category = categorize_app(own).0;
    let class_says_more = |class: &&AppId| match categorize_app(class).0 {
        AppCategory::Browsers => own_category != AppCategory::Browsers,
        AppCategory::Social | AppCategory::Video => own_category == AppCategory::Uncategorized,
        _ => false,
    };
    package
        .and_then(named)
        .or_else(|| named(process))
        .or_else(|| named_and_cut(process))
        .or_else(|| window_class.and_then(named))
        .or_else(|| window_class.filter(class_says_more).cloned())
        .unwrap_or_else(|| own.clone())
}

/// What may be reported about time in `app`: its ID and category, or for a sensitive app the category
/// alone under [`SENSITIVE_APP_ID`].
#[must_use]
pub fn reported_attributes(app: &AppId) -> UsageAttributes {
    let (category, sensitive) = categorize_app(app);
    let app_id = if sensitive {
        AppId::try_from(SENSITIVE_APP_ID.to_owned()).ok()
    } else {
        Some(app.clone())
    };
    UsageAttributes {
        app_id,
        app_category: Some(category),
        domain: None,
    }
}

/// The category of `app`, which is `fallback` if Vigil's own lists do not know it.
#[must_use]
pub fn reported_category(app: &AppId, fallback: AppCategory) -> AppCategory {
    match categorize_app(app).0 {
        AppCategory::Uncategorized => fallback,
        known => known,
    }
}

/// Seconds counted for one app, or one website in a browser, in one bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Tally {
    start_unix_ts: u64,
    utc_offset_min: i32,
    attributes: UsageAttributes,
    seconds: u32,
}

impl Tally {
    fn same_place(&self, other: &Self) -> bool {
        self.start_unix_ts == other.start_unix_ts
            && self.utc_offset_min == other.utc_offset_min
            && self.attributes.app_id == other.attributes.app_id
            && self.attributes.app_category == other.attributes.app_category
    }

    fn end(&self) -> u64 {
        end_of(self.start_unix_ts)
    }
}

/// Foreground time that the device has not yet seen acknowledged, in hourly buckets.
///
/// Totals are cumulative for each bucket, as [`UsageRecord`] asks, so a report may be sent again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageAggregator {
    // ponytail: linear search, a map keyed by bucket if a device ever holds thousands of entries.
    tallies: Vec<Tally>,
    /// Every hour with a sample, and how much of it could not be read.
    #[serde(default)]
    hours: Vec<UsageHour>,
}

fn end_of(start_unix_ts: u64) -> u64 {
    start_unix_ts + u64::from(USAGE_BUCKET_SECS)
}

impl UsageAggregator {
    /// Count the `elapsed_secs` before `now` for `app`. Idle time, and time with no known app, count for
    /// no app.
    pub fn record(
        &mut self,
        now: u64,
        utc_offset_min: i32,
        elapsed_secs: u32,
        app: Option<&AppId>,
        idle: bool,
    ) {
        self.note_hours(now, utc_offset_min, elapsed_secs, false);
        if let (Some(app), false) = (app, idle) {
            self.add(now, utc_offset_min, elapsed_secs, &reported_attributes(app));
        }
        self.forget_old(now);
    }

    /// Count the `elapsed_secs` before `now` for `app`, which is in the category `fallback` if Vigil's own lists do not
    /// know it.
    pub fn record_app(
        &mut self,
        now: u64,
        utc_offset_min: i32,
        elapsed_secs: u32,
        app: &AppId,
        fallback: AppCategory,
    ) {
        self.note_hours(now, utc_offset_min, elapsed_secs, false);
        let mut attributes = reported_attributes(app);
        attributes.app_category = Some(reported_category(app, fallback));
        self.add(now, utc_offset_min, elapsed_secs, &attributes);
        self.forget_old(now);
    }

    /// Count the `elapsed_secs` before `now` for `browser`, which showed a website that is for `category`. An app
    /// that is not a browser keeps its own category.
    pub fn record_browsing(
        &mut self,
        now: u64,
        utc_offset_min: i32,
        elapsed_secs: u32,
        browser: &AppId,
        category: AppCategory,
    ) {
        self.note_hours(now, utc_offset_min, elapsed_secs, false);
        let mut attributes = reported_attributes(browser);
        if attributes.app_category == Some(AppCategory::Browsers) {
            attributes.app_category = Some(category);
        }
        self.add(now, utc_offset_min, elapsed_secs, &attributes);
        self.forget_old(now);
    }

    /// Count the `elapsed_secs` before `now` as time for which the foreground could not be read. Without the
    /// UTC offset, the one of the latest hour is used, or zero.
    pub fn record_unread(&mut self, now: u64, utc_offset_min: Option<i32>, elapsed_secs: u32) {
        let latest = self.hours.iter().max_by_key(|hour| hour.start_unix_ts);
        let latest = latest.map_or(0, |hour| hour.utc_offset_min);
        self.note_hours(now, utc_offset_min.unwrap_or(latest), elapsed_secs, true);
        self.forget_old(now);
    }

    /// An hour that already has time in apps without an entry in `hours` was begun by an older version, which did
    /// not note what it could not read. It stays without one.
    fn note_hours(&mut self, now: u64, utc_offset_min: i32, elapsed_secs: u32, unread: bool) {
        for (start, utc_offset_min, seconds) in self.buckets(now, utc_offset_min, elapsed_secs) {
            let unread = if unread { seconds } else { 0 };
            match self.hours.iter_mut().find(|h| h.start_unix_ts == start) {
                Some(hour) => {
                    hour.unread_seconds = (hour.unread_seconds + unread).min(USAGE_BUCKET_SECS);
                }
                None if self
                    .tallies
                    .iter()
                    .any(|t| t.start_unix_ts == start && t.attributes.domain.is_none()) => {}
                None => self.hours.push(UsageHour {
                    start_unix_ts: start,
                    utc_offset_min,
                    unread_seconds: unread,
                }),
            }
        }
    }

    /// Count the `elapsed_secs` before `now` for a website shown in `browser`. Only browsers have sites;
    /// for any other app this does nothing.
    pub fn record_site(
        &mut self,
        now: u64,
        utc_offset_min: i32,
        elapsed_secs: u32,
        browser: &AppId,
        domain: RegistrableDomain,
    ) {
        let mut attributes = reported_attributes(browser);
        if attributes.app_category == Some(AppCategory::Browsers) {
            attributes.domain = Some(domain);
            self.add(now, utc_offset_min, elapsed_secs, &attributes);
        }
        self.forget_old(now);
    }

    fn add(
        &mut self,
        now: u64,
        utc_offset_min: i32,
        elapsed_secs: u32,
        attributes: &UsageAttributes,
    ) {
        for (start_unix_ts, utc_offset_min, seconds) in
            self.buckets(now, utc_offset_min, elapsed_secs)
        {
            let added = Tally {
                start_unix_ts,
                utc_offset_min,
                attributes: attributes.clone(),
                seconds,
            };
            match self
                .tallies
                .iter_mut()
                .find(|t| t.same_place(&added) && t.attributes == added.attributes)
            {
                Some(tally) => {
                    tally.seconds = tally.seconds.saturating_add(seconds).min(USAGE_BUCKET_SECS);
                }
                None => self.tallies.push(added),
            }
        }
    }

    /// The buckets that the `elapsed_secs` before `now` fall in: the start, the UTC offset and the seconds of
    /// each. A bucket keeps its start and offset until it ends, also when the offset changes.
    fn buckets(&self, now: u64, utc_offset_min: i32, elapsed_secs: u32) -> Vec<(u64, i32, u32)> {
        let offset_secs = i64::from(utc_offset_min) * 60;
        let mut from = now.saturating_sub(u64::from(elapsed_secs));
        let mut buckets = Vec::new();
        while from < now {
            let known = self
                .tallies
                .iter()
                .map(|t| (t.start_unix_ts, t.utc_offset_min))
                .chain(
                    self.hours
                        .iter()
                        .map(|h| (h.start_unix_ts, h.utc_offset_min)),
                )
                .find(|&(start, _)| start <= from && from < end_of(start));
            let (start, utc_offset_min) = known.unwrap_or_else(|| {
                let local = i64::try_from(from).unwrap_or(i64::MAX) + offset_secs;
                let start = local - local.rem_euclid(i64::from(USAGE_BUCKET_SECS));
                (
                    u64::try_from(start - offset_secs).unwrap_or(0),
                    utc_offset_min,
                )
            });
            let until = now.min(end_of(start));
            let seconds = u32::try_from(until - from).unwrap_or(USAGE_BUCKET_SECS);
            buckets.push((start, utc_offset_min, seconds));
            from = until;
        }
        buckets
    }

    fn forget_old(&mut self, now: u64) {
        let oldest = crate::usage::local_day(now, 0) - i64::from(MAX_USAGE_AGE_DAYS);
        let recent = |start, offset| crate::usage::local_day(start, offset) >= oldest;
        self.tallies
            .retain(|t| recent(t.start_unix_ts, t.utc_offset_min));
        self.hours
            .retain(|h| recent(h.start_unix_ts, h.utc_offset_min));
    }

    /// The report to send at `now`, oldest buckets first and at most [`MAX_USAGE_RECORDS`] records and
    /// [`MAX_USAGE_HOURS`] hours.
    ///
    /// Time in a browser that is known to belong to a website is reported for the website and taken off
    /// the browser's own record of that category, so it is never counted twice. A website never gets more time
    /// than that record had.
    #[must_use]
    pub fn report(&self, now: u64) -> UsageReport {
        let period = UsagePeriod::until(now, MAX_USAGE_AGE_DAYS);
        let mut records: Vec<UsageRecord> = Vec::new();
        for app in self
            .tallies
            .iter()
            .filter(|t| t.attributes.domain.is_none())
        {
            let mut sites: Vec<&Tally> = self
                .tallies
                .iter()
                .filter(|t| t.attributes.domain.is_some() && t.same_place(app))
                .collect();
            sites.sort_by(|a, b| {
                b.seconds
                    .cmp(&a.seconds)
                    .then_with(|| domain_name(a).cmp(domain_name(b)))
            });
            let mut remaining = app.seconds;
            for site in sites {
                let seconds = site.seconds.min(remaining);
                remaining -= seconds;
                records.push(as_record(site, seconds));
            }
            records.push(as_record(app, remaining));
        }
        records.retain(|r| r.foreground_seconds > 0 && r.check(period).is_ok());
        records.sort_by_key(|r| r.start_unix_ts);
        records.truncate(MAX_USAGE_RECORDS);
        let mut hours = self.hours.clone();
        hours.retain(|h| h.check(period).is_ok());
        hours.sort_by_key(|h| h.start_unix_ts);
        hours.truncate(MAX_USAGE_HOURS);
        UsageReport {
            records,
            events: Vec::new(),
            hours,
        }
    }

    /// Forget the buckets that were complete at `now`, when `sent` was made, and that `sent` carried.
    /// The bucket in progress is kept, because its totals go on growing.
    pub fn acknowledge(&mut self, sent: &UsageReport, now: u64) {
        let last_start = sent.records.iter().map(|r| r.start_unix_ts).max();
        self.tallies.retain(|t| {
            let carried = match last_start {
                // Records are sent oldest first, so an earlier bucket left out of them had nothing to report.
                Some(last) => {
                    t.start_unix_ts < last
                        || sent.records.iter().any(|r| {
                            r.start_unix_ts == t.start_unix_ts
                                && r.utc_offset_min == t.utc_offset_min
                                && r.attributes == t.attributes
                        })
                }
                None => false,
            };
            !(t.end() <= now && carried)
        });
        self.hours.retain(|h| {
            end_of(h.start_unix_ts) > now
                || !sent
                    .hours
                    .iter()
                    .any(|s| s.start_unix_ts == h.start_unix_ts)
        });
        self.forget_old(now);
    }
}

fn domain_name(tally: &Tally) -> &str {
    tally
        .attributes
        .domain
        .as_ref()
        .map_or("", RegistrableDomain::as_str)
}

fn as_record(tally: &Tally, seconds: u32) -> UsageRecord {
    UsageRecord {
        start_unix_ts: tally.start_unix_ts,
        utc_offset_min: tally.utc_offset_min,
        foreground_seconds: seconds,
        attributes: tally.attributes.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600;
    /// 2026-12-20 08:00 UTC.
    const T0: u64 = 1_797_753_600;

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn domain(name: &str) -> RegistrableDomain {
        RegistrableDomain::try_from(name.to_owned()).expect("domain")
    }

    #[test]
    fn an_app_goes_by_the_name_that_the_policy_or_vigil_knows() {
        let mut apps = AppsConfig {
            deny: vec!["Chat".to_owned(), "category:social".to_owned()],
            ..AppsConfig::default()
        };
        let found = |process, class: Option<&str>, apps: &AppsConfig| {
            let class = class.map(app);
            identify_app(&app(process), None, class.as_ref(), apps)
                .as_str()
                .to_owned()
        };
        for (process, class, expected) in [
            ("editor", None, "editor"),
            ("editor", Some("Editor-window"), "editor"),
            ("python3", Some("chat"), "Chat"),
            ("chat", Some("other"), "Chat"),
            ("firefox", Some("chat"), "Chat"),
            ("notes", Some("firefox"), "firefox"),
            ("keepassxc", Some("firefox"), "firefox"),
            ("keepassxc", Some("KeePassXC"), "keepassxc"),
            ("firefox-bin", Some("firefox"), "firefox-bin"),
        ] {
            assert_eq!(
                found(process, class, &apps),
                expected,
                "{process} {class:?}"
            );
        }
        apps.deny.push("Gnome-Calculator".to_owned());
        for (process, class, expected) in [
            (
                "gnome-calculato",
                Some("org.gnome.Calculator"),
                "Gnome-Calculato",
            ),
            ("gnome-calculat", None, "gnome-calculat"),
            // A class is never cut.
            ("other", Some("gnome-calculato"), "other"),
        ] {
            assert_eq!(
                found(process, class, &apps),
                expected,
                "{process} {class:?}"
            );
        }
        apps.deny.clear();
        assert_eq!(found("python3", Some("chat"), &apps), "python3");
        apps.schedules = vec![crate::policy::AppSchedule {
            id: "night".to_owned(),
            apps: vec!["chat".to_owned()],
            days: Vec::new(),
            block_start_local: "22:00".to_owned(),
            block_end_local: "07:00".to_owned(),
            timezone: "UTC".to_owned(),
        }];
        assert_eq!(found("python3", Some("chat"), &apps), "chat");
    }

    #[test]
    fn a_window_class_on_the_list_counts_only_if_nothing_else_is_known_about_the_app() {
        let nothing_named = AppsConfig::default();
        for (process, class, expected) in [
            ("electron", "FreeTube", (AppCategory::Video, false)),
            ("python3", "dev.geopjr.Tuba", (AppCategory::Social, false)),
            ("electron", "Notes", (AppCategory::Uncategorized, false)),
            ("firefox", "vlc", (AppCategory::Browsers, false)),
            ("vlc", "tuba", (AppCategory::Video, false)),
            ("keepassxc", "vlc", (AppCategory::System, true)),
        ] {
            let found = identify_app(&app(process), None, Some(&app(class)), &nothing_named);
            assert_eq!(categorize_app(&found), expected, "{process} {class}");
        }
    }

    #[test]
    fn a_flatpak_app_goes_by_its_id_unless_the_policy_or_vigil_knows_its_process() {
        let found = |process, package, named: &[&str]| {
            let apps = AppsConfig {
                deny: named.iter().map(|name| (*name).to_owned()).collect(),
                ..AppsConfig::default()
            };
            String::from(identify_app(
                &app(process),
                Some(&app(package)),
                None,
                &apps,
            ))
        };
        let vlc = "org.videolan.VLC";
        assert_eq!(found("vlc", vlc, &[]), vlc);
        assert_eq!(found("vlc", vlc, &["vlc"]), "vlc");
        assert_eq!(
            found("vlc", vlc, &["vlc", "org.videolan.vlc"]),
            "org.videolan.vlc"
        );
        assert_eq!(
            found("python3", "org.example.Feed", &[]),
            "org.example.Feed"
        );
        assert_eq!(found("keepassxc", "org.example.Vault", &[]), "keepassxc");

        // The ID tells apart two apps whose processes have the same name.
        let (calculator, calculus) = ("org.gnome.Calculator", "org.gnome.Calculus");
        let process = "org.gnome.Calcu";
        assert_eq!(found(process, calculator, &[calculator]), calculator);
        assert_eq!(found(process, calculus, &[calculator]), calculus);
        // A process with a name of its own can still be the one that a rule means.
        let own = "gnome-calculato";
        assert_eq!(found(own, calculator, &["gnome-calculator"]), own);
    }

    fn seconds_of(report: &UsageReport, app_id: &str, domain: Option<&str>) -> Vec<(u64, u32)> {
        report
            .records
            .iter()
            .filter(|r| {
                r.attributes.app_id.as_ref().map(AppId::as_str) == Some(app_id)
                    && r.attributes.domain.as_ref().map(RegistrableDomain::as_str) == domain
            })
            .map(|r| (r.start_unix_ts, r.foreground_seconds))
            .collect()
    }

    fn assert_valid(report: &UsageReport, now: u64) {
        let period = UsagePeriod::until(now, MAX_USAGE_AGE_DAYS);
        for record in &report.records {
            assert_eq!(record.check(period), Ok(()), "{record:?}");
        }
    }

    #[test]
    fn time_adds_up_per_app_and_is_split_at_the_hour() {
        let mut usage = UsageAggregator::default();
        let editor = app("org.gnome.TextEditor");
        usage.record(T0 + 60, 0, 120, Some(&editor), false);
        usage.record(T0 + 90, 0, 30, Some(&editor), false);
        usage.record(T0 + 100, 0, 10, Some(&app("firefox")), false);
        let report = usage.report(T0 + 100);
        assert_eq!(
            seconds_of(&report, "org.gnome.TextEditor", None),
            [(T0 - HOUR, 60), (T0, 90)]
        );
        assert_eq!(seconds_of(&report, "firefox", None), [(T0, 10)]);
        assert_eq!(
            report.records[0].attributes.app_category,
            Some(AppCategory::Uncategorized)
        );
        assert_valid(&report, T0 + 100);
    }

    #[test]
    fn a_report_says_how_much_of_each_hour_could_not_be_read() {
        let hours = |report: &UsageReport| -> Vec<_> {
            let hours = report.hours.iter();
            hours
                .map(|h| (h.start_unix_ts, h.utc_offset_min, h.unread_seconds))
                .collect()
        };
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        // At +05:30 the local hour turns at half past the UTC hour.
        usage.record(T0 + 1_700, 330, 60, Some(&firefox), true);
        let sent = usage.report(T0 + 1_700);
        assert_eq!(hours(&sent), [(T0 - 1_800, 330, 0)], "idle, but read");
        usage.record_unread(T0 + 1_860, Some(330), 120);
        usage.record(T0 + 1_880, 330, 20, Some(&firefox), false);
        usage.record_unread(T0 + 1_890, None, 10);
        let report = usage.report(T0 + 1_890);
        let expected = [(T0 - 1_800, 330, 60), (T0 + 1_800, 330, 70)];
        assert_eq!(hours(&report), expected);
        assert_eq!(
            seconds_of(&report, "firefox", None),
            [(T0 + 1_800, 20)],
            "unread time is no app's"
        );

        usage.acknowledge(&report.clone().readable_by(1), T0 + 1_890);
        assert_eq!(hours(&usage.report(T0 + 1_890)), expected, "not sent yet");
        usage.acknowledge(&report, T0 + 1_890);
        assert_eq!(hours(&usage.report(T0 + 1_890)), expected[1..]);
        // An older version saved time in apps and said nothing about the rest of the hour.
        let mut older = serde_json::to_value(&usage).expect("state");
        older.as_object_mut().expect("object").remove("hours");
        let mut older: UsageAggregator = serde_json::from_value(older).expect("older state");
        older.record(T0 + 1_900, 330, 10, Some(&firefox), false);
        assert_eq!(hours(&older.report(T0 + 1_900)), []);
        older.record(T0 + 5_460, 330, 60, Some(&firefox), false);
        assert_eq!(hours(&older.report(T0 + 5_460)), [(T0 + 5_400, 330, 0)]);
        // Without a known offset, the hour goes by the one before it.
        usage.record_unread(T0 + 5_460, None, 30);
        let last = usage.report(T0 + 5_460);
        assert_eq!(hours(&last).last(), Some(&(T0 + 5_400, 330, 30)));
    }

    #[test]
    fn buckets_follow_the_local_hour() {
        let mut usage = UsageAggregator::default();
        // At +05:30 the local hour turns at half past the UTC hour.
        usage.record(T0 + 1_860, 330, 120, Some(&app("firefox")), false);
        let report = usage.report(T0 + 1_860);
        assert_eq!(
            seconds_of(&report, "firefox", None),
            [(T0 - 1_800, 60), (T0 + 1_800, 60)]
        );
        assert_valid(&report, T0 + 1_860);
    }

    #[test]
    fn a_bucket_keeps_its_offset_until_it_ends() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record(T0 + 60, 60, 60, Some(&firefox), false);
        // The clocks change half an hour in.
        usage.record(T0 + 1_860, 0, 60, Some(&firefox), false);
        usage.record(T0 + HOUR + 60, 0, 120, Some(&firefox), false);
        let report = usage.report(T0 + HOUR + 60);
        let buckets: Vec<_> = report
            .records
            .iter()
            .map(|r| (r.start_unix_ts, r.utc_offset_min, r.foreground_seconds))
            .collect();
        assert_eq!(buckets, [(T0, 60, 180), (T0 + HOUR, 0, 60)]);
        assert_valid(&report, T0 + HOUR + 60);
    }

    #[test]
    fn idle_time_and_unknown_apps_count_for_nothing() {
        let mut usage = UsageAggregator::default();
        usage.record(T0 + 60, 0, 60, Some(&app("firefox")), true);
        usage.record(T0 + 120, 0, 60, None, false);
        usage.record(T0 + 120, 0, 0, Some(&app("firefox")), false);
        assert_eq!(usage.report(T0 + 120).records, []);
    }

    #[test]
    fn sensitive_apps_are_reported_by_category_only() {
        for (id, category) in [
            ("com.chase.mobile", AppCategory::Finance),
            ("mychart", AppCategory::Health),
            ("keepassxc", AppCategory::System),
            ("org.keepassxc.KeePassXC", AppCategory::System),
            ("1password", AppCategory::System),
        ] {
            let mut usage = UsageAggregator::default();
            usage.record(T0 + 60, 0, 60, Some(&app(id)), false);
            let report = usage.report(T0 + 60);
            assert_eq!(report.records.len(), 1, "{id}");
            let attributes = &report.records[0].attributes;
            assert_eq!(
                attributes.app_id.as_ref().map(AppId::as_str),
                Some(SENSITIVE_APP_ID),
                "{id}"
            );
            assert_eq!(attributes.app_category, Some(category), "{id}");
            assert_eq!(attributes.domain, None, "{id}");
            assert!(!serde_json::to_string(&report).expect("json").contains(id));
        }
    }

    /// The spelling is the one that macOS gives.
    #[test]
    fn the_usual_apps_of_a_mac_are_known_by_their_bundle_ids() {
        use AppCategory::{Browsers, Health, Messaging, System, Uncategorized, Video};
        for (id, expected) in [
            ("com.apple.Safari", (Browsers, false)),
            ("com.apple.SafariTechnologyPreview", (Browsers, false)),
            ("com.google.Chrome", (Browsers, false)),
            ("org.mozilla.firefox", (Browsers, false)),
            ("com.microsoft.edgemac", (Browsers, false)),
            ("com.brave.Browser", (Browsers, false)),
            ("company.thebrowser.Browser", (Browsers, false)),
            ("com.kagi.kagimacOS", (Browsers, false)),
            ("com.apple.mail", (Messaging, false)),
            ("com.apple.MobileSMS", (Messaging, false)),
            ("com.apple.FaceTime", (Messaging, false)),
            ("com.apple.TV", (Video, false)),
            ("com.apple.QuickTimePlayerX", (Video, false)),
            ("org.videolan.vlc", (Video, false)),
            ("com.apple.TextEdit", (Uncategorized, false)),
            ("com.apple.finder", (Uncategorized, false)),
            ("com.1password.1password", (System, true)),
            ("com.agilebits.onepassword7", (System, true)),
            ("com.bitwarden.desktop", (System, true)),
            ("org.keepassxc.keepassxc", (System, true)),
            ("com.apple.Passwords", (System, true)),
            ("com.apple.keychainaccess", (System, true)),
            ("me.proton.pass.electron", (System, true)),
            ("in.sinew.Enpass-Desktop", (System, true)),
            ("com.lastpass.LastPass", (System, true)),
            ("com.apple.loginwindow", (System, true)),
            ("com.apple.Health", (Health, true)),
            ("com.paypal.PPClient", (AppCategory::Finance, true)),
        ] {
            assert_eq!(categorize_app(&app(id)), expected, "{id}");
        }
    }

    #[test]
    fn browsers_are_recognized() {
        for id in [
            "firefox",
            "org.mozilla.firefox",
            "com.google.Chrome",
            "msedge.exe",
            "brave",
        ] {
            assert_eq!(
                categorize_app(&app(id)),
                (AppCategory::Browsers, false),
                "{id}"
            );
        }
        assert_eq!(
            categorize_app(&app("code")),
            (AppCategory::Uncategorized, false)
        );
    }

    #[test]
    fn browser_time_on_a_site_is_counted_for_the_site_and_not_twice() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record(T0 + 600, 0, 600, Some(&firefox), false);
        usage.record_site(T0 + 600, 0, 400, &firefox, domain("example.com"));
        let report = usage.report(T0 + 600);
        assert_eq!(
            seconds_of(&report, "firefox", Some("example.com")),
            [(T0, 400)]
        );
        assert_eq!(seconds_of(&report, "firefox", None), [(T0, 200)]);
        let total: u32 = report.records.iter().map(|r| r.foreground_seconds).sum();
        assert_eq!(total, 600);
        assert_valid(&report, T0 + 600);
    }

    #[test]
    fn a_site_never_gets_more_time_than_its_browser_had() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record(T0 + 300, 0, 300, Some(&firefox), false);
        usage.record_site(T0 + 300, 0, 250, &firefox, domain("example.com"));
        usage.record_site(T0 + 300, 0, 200, &firefox, domain("example.org"));
        // A site in a browser that was never in the foreground has no time at all.
        usage.record_site(T0 + 300, 0, 100, &app("chromium"), domain("example.net"));
        let report = usage.report(T0 + 300);
        assert_eq!(
            seconds_of(&report, "firefox", Some("example.com")),
            [(T0, 250)]
        );
        assert_eq!(
            seconds_of(&report, "firefox", Some("example.org")),
            [(T0, 50)]
        );
        assert_eq!(seconds_of(&report, "firefox", None), []);
        assert_eq!(seconds_of(&report, "chromium", Some("example.net")), []);
        assert_valid(&report, T0 + 300);
    }

    #[test]
    fn a_browser_without_a_name_is_a_browser() {
        let mut usage = UsageAggregator::default();
        let unnamed = app(UNNAMED_BROWSER_APP_ID);
        assert_eq!(categorize_app(&unnamed), (AppCategory::Browsers, false));
        usage.record_browsing(T0 + 100, 0, 100, &unnamed, AppCategory::Video);
        usage.record_unread(T0 + 130, Some(0), 30);
        let report = usage.report(T0 + 130);
        assert_eq!(
            seconds_of(&report, UNNAMED_BROWSER_APP_ID, None),
            [(T0, 100)]
        );
        assert_eq!(
            report.records[0].attributes.app_category,
            Some(AppCategory::Video)
        );
        assert_eq!(report.hours[0].unread_seconds, 30);
        assert_valid(&report, T0 + 130);
    }

    #[test]
    fn time_in_a_browser_can_count_for_what_the_website_is_for() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record_browsing(T0 + 100, 0, 100, &firefox, AppCategory::Video);
        usage.record(T0 + 160, 0, 60, Some(&firefox), false);
        usage.record_site(T0 + 160, 0, 80, &firefox, domain("example.com"));
        usage.record_browsing(T0 + 170, 0, 10, &app("code"), AppCategory::Video);
        let report = usage.report(T0 + 170);
        let mut times: Vec<_> = report
            .records
            .iter()
            .map(|r| {
                let app = r.attributes.app_id.as_ref().expect("app").as_str();
                let has_site = r.attributes.domain.is_some();
                let category = r.attributes.app_category.expect("category");
                (app, category, has_site, r.foreground_seconds)
            })
            .collect();
        times.sort_unstable();
        // The website has no more time than the browser had under the same category.
        assert_eq!(
            times,
            [
                ("code", AppCategory::Uncategorized, false, 10),
                ("firefox", AppCategory::Browsers, true, 60),
                ("firefox", AppCategory::Video, false, 100),
            ]
        );
        assert_valid(&report, T0 + 170);
    }

    #[test]
    fn only_a_browser_has_sites() {
        let mut usage = UsageAggregator::default();
        let editor = app("code");
        usage.record(T0 + 60, 0, 60, Some(&editor), false);
        usage.record_site(T0 + 60, 0, 60, &editor, domain("example.com"));
        assert_eq!(seconds_of(&usage.report(T0 + 60), "code", None), [(T0, 60)]);
        assert_eq!(usage.report(T0 + 60).records.len(), 1);
    }

    #[test]
    fn acknowledged_complete_buckets_are_forgotten_and_the_current_one_kept() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record(T0 + 60, 0, 120, Some(&firefox), false);
        let sent = usage.report(T0 + 60);
        usage.acknowledge(&sent, T0 + 60);
        assert_eq!(
            seconds_of(&usage.report(T0 + 60), "firefox", None),
            [(T0, 60)]
        );
        // The current bucket goes on adding up from where it was.
        usage.record(T0 + 120, 0, 60, Some(&firefox), false);
        assert_eq!(
            seconds_of(&usage.report(T0 + 120), "firefox", None),
            [(T0, 120)]
        );
    }

    #[test]
    fn what_was_not_sent_is_kept() {
        let mut usage = UsageAggregator::default();
        let firefox = app("firefox");
        usage.record(T0 - HOUR + 60, 0, 60, Some(&firefox), false);
        let sent = usage.report(T0 - HOUR + 60);
        usage.record(T0 - 60, 0, 60, Some(&app("code")), false);
        usage.acknowledge(&sent, T0);
        let report = usage.report(T0);
        assert_eq!(seconds_of(&report, "firefox", None), []);
        assert_eq!(seconds_of(&report, "code", None), [(T0 - HOUR, 60)]);
        usage.acknowledge(&UsageReport::default(), T0);
        assert_eq!(usage.report(T0).records.len(), 1);
    }

    #[test]
    fn old_usage_is_forgotten() {
        let mut usage = UsageAggregator::default();
        usage.record(T0 + 60, 0, 60, Some(&app("firefox")), false);
        let later = T0 + (u64::from(MAX_USAGE_AGE_DAYS) + 2) * 24 * HOUR;
        usage.record(later, 0, 0, None, false);
        assert_eq!(usage.report(later), UsageReport::default());
    }

    #[test]
    fn a_report_is_capped_oldest_first() {
        let mut usage = UsageAggregator::default();
        for n in 0..u32::try_from(MAX_USAGE_RECORDS).expect("count") + 5 {
            usage.record(T0 + 60, 0, 60, Some(&app(&format!("app{n}"))), false);
        }
        usage.record(T0 - HOUR + 60, 0, 60, Some(&app("oldest")), false);
        let report = usage.report(T0 + 60);
        assert_eq!(report.records.len(), MAX_USAGE_RECORDS);
        assert_eq!(seconds_of(&report, "oldest", None), [(T0 - HOUR, 60)]);
    }

    #[test]
    fn it_survives_a_restart() {
        let mut usage = UsageAggregator::default();
        usage.record(T0 + 60, 0, 60, Some(&app("firefox")), false);
        let saved = serde_json::to_string(&usage).expect("json");
        assert_eq!(
            serde_json::from_str::<UsageAggregator>(&saved).expect("read"),
            usage
        );
    }
}
