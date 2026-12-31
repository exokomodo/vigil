//! The bounds of a policy: its app limits (`apps.limits`), how long it lets a device be silent, the sites that
//! content analysis leaves out, what it says about [unlisted sites](crate::unlisted_sites), the
//! [prompts](crate::interrupts) on a blocked page, and the [wait](crate::solo_exit) before leaving alone.
//!
//! The server refuses a policy outside these bounds and `vigilctl sign-policy` will not sign one. A
//! device evaluates whatever verified limits it receives. A device checks the bounds of `unlisted_sites` too, except whether
//! the hosts in it are public, and those of `interrupts`, except whether it knows every prompt and their words.

use std::collections::BTreeSet;

use crate::close_denied::{CloseDeniedError, check_close_denied};
use crate::excluded_sites::{ExcludedSitesError, check_excluded_sites};
use crate::hidden_pictures::{HiddenPicturesError, check_hidden_pictures};
use crate::interrupts::{InterruptsError, check_interrupts, check_names_are_known};
use crate::jcs::to_canonical_string;
use crate::policy::{AppLimit, PolicyBundle, parse_hh_mm};
use crate::silence_limits::{SilenceLimitError, check_silence_limits};
use crate::solo_exit::{
    ExitWaitError, SoloExitConfigError, check_exit_wait_days, check_solo_exit_config,
};
use crate::unlisted_sites::{UnlistedSitesError, check_hosts_are_public, check_unlisted_sites};
use crate::usage::{AppCategory, AppId};

/// Most limits in one policy.
pub const MAX_APP_LIMITS: usize = 64;

/// Most apps and categories that one limit names.
pub const MAX_LIMIT_APPS: usize = 64;

/// Most blocked schedules in one limit.
pub const MAX_LIMIT_SCHEDULES: usize = 16;

/// Longest limit ID.
pub const MAX_LIMIT_ID_LEN: usize = 64;

/// Largest daily budget: a whole day.
pub const MAX_DAILY_BUDGET_MINUTES: u32 = 1_440;

/// Most sessions per day a limit may allow.
pub const MAX_OPENS_PER_DAY: u32 = 1_000;

/// Longest cool-down: a whole day.
pub const MAX_COOL_DOWN_MINUTES: u32 = 1_440;

/// What is wrong with one limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitProblem {
    /// The ID is empty, too long, or not made of letters, digits, `-` and `_`.
    #[error("the id must be 1 to {MAX_LIMIT_ID_LEN} letters, digits, '-' or '_'")]
    Id,
    /// Another limit has the same ID.
    #[error("another limit has the same id")]
    DuplicateId,
    /// No app or category is named, or too many are.
    #[error("apps must name 1 to {MAX_LIMIT_APPS} apps or categories")]
    AppCount,
    /// An entry is neither an app ID nor `category:` and a known app category.
    #[error("an entry in apps is neither an app ID nor category:<known category>")]
    App,
    /// Nothing is limited.
    #[error(
        "set at least one of daily_budget_minutes, blocked_schedules, max_opens_per_day or cool_down_minutes"
    )]
    NoRule,
    /// Websites are to count, but there is no daily budget or no category that they could count toward.
    #[error("include_websites needs daily_budget_minutes and a category in apps")]
    Websites,
    /// The daily budget is zero or longer than a day.
    #[error(
        "daily_budget_minutes must be 1 to {MAX_DAILY_BUDGET_MINUTES}; use apps.deny to block an app"
    )]
    DailyBudget,
    /// The number of opens is zero or too high.
    #[error("max_opens_per_day must be 1 to {MAX_OPENS_PER_DAY}; use apps.deny to block an app")]
    MaxOpens,
    /// The cool-down is zero or longer than a day.
    #[error("cool_down_minutes must be 1 to {MAX_COOL_DOWN_MINUTES}")]
    CoolDown,
    /// Too many blocked schedules.
    #[error("at most {MAX_LIMIT_SCHEDULES} blocked_schedules are allowed")]
    ScheduleCount,
    /// A blocked schedule names no day.
    #[error("each blocked schedule must name at least one day")]
    ScheduleDays,
    /// A blocked schedule time is not `HH:MM`.
    #[error("block_start_local and block_end_local must be HH:MM, from 00:00 to 23:59")]
    ScheduleTime,
}

/// Why a policy is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyLimitError {
    /// The policy has more than [`MAX_APP_LIMITS`] limits.
    #[error("apps.limits may hold at most {MAX_APP_LIMITS} limits")]
    TooMany,
    /// One limit is invalid.
    #[error("apps.limits[{index}]: {problem}")]
    Invalid {
        /// Position of the limit in `apps.limits`.
        index: usize,
        /// What is wrong with it.
        problem: LimitProblem,
    },
    /// The policy lets a device be silent for too long.
    #[error("enforcement: {0}")]
    Silence(#[from] SilenceLimitError),
    /// The section about unlisted sites is outside its bounds.
    #[error("unlisted_sites: {0}")]
    UnlistedSites(#[from] UnlistedSitesError),
    /// The sites that content analysis leaves out are outside their bounds.
    #[error("local_ai.excluded_sites: {0}")]
    ExcludedSites(#[from] ExcludedSitesError),
    /// The policy names a list for hiding pictures that no device would use.
    #[error("safesearch: {0}")]
    HiddenPictures(#[from] HiddenPicturesError),
    /// The policy closes denied apps, and denies a name for which nobody may do that.
    #[error("apps.close_denied: {0}")]
    CloseDenied(#[from] CloseDeniedError),
    /// The section about the prompts on a blocked page is outside its bounds.
    #[error("interrupts: {0}")]
    Interrupts(#[from] InterruptsError),
    /// The wait before leaving alone is outside its limits.
    #[error("exit_wait_days: {0}")]
    ExitWait(#[from] ExitWaitError),
    /// Solo exit settings contradict each other.
    #[error("solo_exit_without_server: {0}")]
    SoloExitConfig(#[from] SoloExitConfigError),
}

/// Check how long `policy` lets a device be silent, its `unlisted_sites`, its `interrupts`, its
/// `local_ai.excluded_sites`, the list that it names for hiding pictures, the denied apps that it closes, its
/// `exit_wait_days` and solo-exit settings, and every limit in `policy.apps.limits`.
///
/// # Errors
///
/// Returns [`PolicyLimitError`] for the first value outside the bounds.
pub fn check_policy_limits(policy: &PolicyBundle) -> Result<(), PolicyLimitError> {
    check_silence_limits(&policy.enforcement)?;
    check_excluded_sites(&policy.local_ai.excluded_sites)?;
    check_hidden_pictures(policy)?;
    check_close_denied(&policy.apps)?;
    check_exit_wait_days(policy.exit_wait_days)?;
    check_solo_exit_config(policy)?;
    if let Some(section) = &policy.unlisted_sites {
        // A policy that has no canonical form cannot be signed either.
        let payload_bytes = to_canonical_string(policy).map_or(usize::MAX, |text| text.len());
        check_unlisted_sites(policy, payload_bytes)?;
        check_hosts_are_public(section)?;
    }
    if let Some(section) = &policy.interrupts {
        check_interrupts(section)?;
        check_names_are_known(section)?;
    }
    let limits = &policy.apps.limits;
    if limits.len() > MAX_APP_LIMITS {
        return Err(PolicyLimitError::TooMany);
    }
    let mut ids = BTreeSet::new();
    for (index, limit) in limits.iter().enumerate() {
        check_limit(limit)
            .and_then(|()| {
                ids.insert(limit.id.as_str())
                    .then_some(())
                    .ok_or(LimitProblem::DuplicateId)
            })
            .map_err(|problem| PolicyLimitError::Invalid { index, problem })?;
    }
    Ok(())
}

fn check_limit(limit: &AppLimit) -> Result<(), LimitProblem> {
    let id_ok = (1..=MAX_LIMIT_ID_LEN).contains(&limit.id.len())
        && limit
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok {
        return Err(LimitProblem::Id);
    }
    if !(1..=MAX_LIMIT_APPS).contains(&limit.apps.len()) {
        return Err(LimitProblem::AppCount);
    }
    if !limit.apps.iter().all(|app| is_app_target(app)) {
        return Err(LimitProblem::App);
    }
    if !limit.needs_usage() && limit.blocked_schedules.is_empty() {
        return Err(LimitProblem::NoRule);
    }
    let names_category = limit.apps.iter().any(|app| app.starts_with("category:"));
    if limit.include_websites && (limit.daily_budget_minutes.is_none() || !names_category) {
        return Err(LimitProblem::Websites);
    }
    let in_range = |value: Option<u32>, max: u32| value.is_none_or(|v| (1..=max).contains(&v));
    if !in_range(limit.daily_budget_minutes, MAX_DAILY_BUDGET_MINUTES) {
        return Err(LimitProblem::DailyBudget);
    }
    if !in_range(limit.max_opens_per_day, MAX_OPENS_PER_DAY) {
        return Err(LimitProblem::MaxOpens);
    }
    if !in_range(limit.cool_down_minutes, MAX_COOL_DOWN_MINUTES) {
        return Err(LimitProblem::CoolDown);
    }
    if limit.blocked_schedules.len() > MAX_LIMIT_SCHEDULES {
        return Err(LimitProblem::ScheduleCount);
    }
    for schedule in &limit.blocked_schedules {
        if schedule.days.is_empty() {
            return Err(LimitProblem::ScheduleDays);
        }
        if !is_hh_mm(&schedule.block_start_local) || !is_hh_mm(&schedule.block_end_local) {
            return Err(LimitProblem::ScheduleTime);
        }
    }
    Ok(())
}

pub(crate) fn is_app_target(target: &str) -> bool {
    match target.strip_prefix("category:") {
        Some(name) => AppCategory::ALL.iter().any(|c| c.as_str() == name),
        None => AppId::try_from(target.to_owned()).is_ok(),
    }
}

fn is_hh_mm(text: &str) -> bool {
    matches!(text.as_bytes(), [h1, h2, b':', m1, m2] if [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()))
        && parse_hh_mm(text).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{LimitMode, LimitSchedule, Weekday};
    use crate::profiles::{StarterProfileKind, build_starter_policy};

    fn limit() -> AppLimit {
        AppLimit {
            id: "social-budget".to_owned(),
            apps: vec!["category:social".to_owned(), "com.example.chat".to_owned()],
            daily_budget_minutes: Some(60),
            blocked_schedules: vec![LimitSchedule {
                days: vec![Weekday::Mon],
                block_start_local: "09:00".to_owned(),
                block_end_local: "17:00".to_owned(),
            }],
            max_opens_per_day: Some(10),
            cool_down_minutes: Some(15),
            include_websites: true,
            mode: LimitMode::Strict,
        }
    }

    fn policy_with(limits: Vec<AppLimit>) -> PolicyBundle {
        let mut policy = build_starter_policy(
            StarterProfileKind::Standard,
            "pol_limits",
            "usr_limits",
            None,
            1_797_500_000,
            30,
        );
        policy.apps.limits = limits;
        policy
    }

    type Edit = dyn FnOnce(&mut AppLimit);

    fn problem_of(edit: impl FnOnce(&mut AppLimit)) -> Result<(), PolicyLimitError> {
        let mut bad = limit();
        edit(&mut bad);
        check_policy_limits(&policy_with(vec![limit_with_id("first"), bad]))
    }

    fn limit_with_id(id: &str) -> AppLimit {
        AppLimit {
            id: id.to_owned(),
            ..limit()
        }
    }

    #[test]
    fn a_policy_without_limits_and_one_at_the_bounds_are_accepted() {
        assert_eq!(check_policy_limits(&policy_with(Vec::new())), Ok(()));
        let at_bounds = AppLimit {
            daily_budget_minutes: Some(MAX_DAILY_BUDGET_MINUTES),
            max_opens_per_day: Some(MAX_OPENS_PER_DAY),
            cool_down_minutes: Some(MAX_COOL_DOWN_MINUTES),
            ..limit()
        };
        assert_eq!(check_policy_limits(&policy_with(vec![at_bounds])), Ok(()));
        let low = AppLimit {
            id: "low".to_owned(),
            daily_budget_minutes: Some(1),
            max_opens_per_day: Some(1),
            cool_down_minutes: Some(1),
            blocked_schedules: Vec::new(),
            ..limit()
        };
        assert_eq!(check_policy_limits(&policy_with(vec![low])), Ok(()));
        let schedule_only = AppLimit {
            daily_budget_minutes: None,
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            ..limit()
        };
        assert_eq!(
            check_policy_limits(&policy_with(vec![schedule_only])),
            Ok(())
        );
    }

    #[test]
    fn every_starter_profile_is_within_the_bounds() {
        for kind in StarterProfileKind::all() {
            let policy = build_starter_policy(kind, "pol", "usr", None, 1_797_500_000, 30);
            assert!(!policy.apps.limits.is_empty(), "{kind} has no limits");
            assert_eq!(check_policy_limits(&policy), Ok(()), "{kind}");
        }
    }

    #[test]
    fn a_wait_before_leaving_alone_is_14_to_365_days_or_left_out() {
        let check = |days| {
            let mut policy = policy_with(Vec::new());
            policy.exit_wait_days = days;
            check_policy_limits(&policy)
        };
        for days in [None, Some(14), Some(21), Some(30), Some(90), Some(365)] {
            assert_eq!(check(days), Ok(()), "{days:?}");
        }
        for days in [0, 1, 13, 366, u64::MAX] {
            assert_eq!(check(Some(days)), Err(ExitWaitError.into()), "{days}");
        }
        assert_eq!(
            check(Some(13)).expect_err("too short").to_string(),
            "exit_wait_days: must be 14 to 365 days. Without it, the wait is 14 days"
        );

        let mut policy = policy_with(Vec::new());
        policy.solo_exit_enabled = Some(false);
        assert_eq!(check_policy_limits(&policy), Ok(()));
        policy.solo_exit_without_server = Some(true);
        assert_eq!(
            check_policy_limits(&policy),
            Err(SoloExitConfigError.into())
        );
        policy.solo_exit_enabled = Some(true);
        assert_eq!(check_policy_limits(&policy), Ok(()));
    }

    #[test]
    fn limits_outside_the_bounds_are_refused() {
        let cases: Vec<(LimitProblem, Box<Edit>)> = vec![
            (LimitProblem::Id, Box::new(|l| l.id.clear())),
            (LimitProblem::Id, Box::new(|l| l.id = "a".repeat(65))),
            (
                LimitProblem::Id,
                Box::new(|l| l.id = "has space".to_owned()),
            ),
            (
                LimitProblem::DuplicateId,
                Box::new(|l| l.id = "first".to_owned()),
            ),
            (LimitProblem::AppCount, Box::new(|l| l.apps.clear())),
            (
                LimitProblem::AppCount,
                Box::new(|l| l.apps = vec!["com.example.a".to_owned(); 65]),
            ),
            (
                LimitProblem::App,
                Box::new(|l| l.apps = vec!["category:not-a-category".to_owned()]),
            ),
            (
                LimitProblem::App,
                Box::new(|l| l.apps = vec!["https://example.test/".to_owned()]),
            ),
            (
                LimitProblem::NoRule,
                Box::new(|l| {
                    l.daily_budget_minutes = None;
                    l.max_opens_per_day = None;
                    l.cool_down_minutes = None;
                    l.blocked_schedules.clear();
                }),
            ),
            (
                LimitProblem::Websites,
                Box::new(|l| l.daily_budget_minutes = None),
            ),
            (
                LimitProblem::Websites,
                Box::new(|l| l.apps = vec!["com.example.chat".to_owned()]),
            ),
            (
                LimitProblem::DailyBudget,
                Box::new(|l| l.daily_budget_minutes = Some(0)),
            ),
            (
                LimitProblem::DailyBudget,
                Box::new(|l| l.daily_budget_minutes = Some(MAX_DAILY_BUDGET_MINUTES + 1)),
            ),
            (
                LimitProblem::MaxOpens,
                Box::new(|l| l.max_opens_per_day = Some(0)),
            ),
            (
                LimitProblem::MaxOpens,
                Box::new(|l| l.max_opens_per_day = Some(MAX_OPENS_PER_DAY + 1)),
            ),
            (
                LimitProblem::CoolDown,
                Box::new(|l| l.cool_down_minutes = Some(0)),
            ),
            (
                LimitProblem::CoolDown,
                Box::new(|l| l.cool_down_minutes = Some(MAX_COOL_DOWN_MINUTES + 1)),
            ),
            (
                LimitProblem::ScheduleCount,
                Box::new(|l| {
                    l.blocked_schedules = vec![l.blocked_schedules[0].clone(); 17];
                }),
            ),
            (
                LimitProblem::ScheduleDays,
                Box::new(|l| l.blocked_schedules[0].days.clear()),
            ),
            (
                LimitProblem::ScheduleTime,
                Box::new(|l| l.blocked_schedules[0].block_start_local = "24:00".to_owned()),
            ),
            (
                LimitProblem::ScheduleTime,
                Box::new(|l| l.blocked_schedules[0].block_end_local = "9:00".to_owned()),
            ),
            (
                LimitProblem::ScheduleTime,
                Box::new(|l| l.blocked_schedules[0].block_end_local = "+9:00".to_owned()),
            ),
        ];
        for (want, edit) in cases {
            assert_eq!(
                problem_of(edit),
                Err(PolicyLimitError::Invalid {
                    index: 1,
                    problem: want
                })
            );
        }
    }

    #[test]
    fn a_policy_that_allows_too_long_a_silence_is_refused() {
        let mut policy = policy_with(Vec::new());
        policy.enforcement.heartbeat_grace_sec = crate::MAX_HEARTBEAT_GRACE_SECS + 1;
        assert_eq!(
            check_policy_limits(&policy),
            Err(PolicyLimitError::Silence(SilenceLimitError::GraceTooLong))
        );
    }

    #[test]
    fn too_many_limits_are_refused() {
        let limits = (0..=MAX_APP_LIMITS)
            .map(|i| limit_with_id(&format!("limit-{i}")))
            .collect();
        assert_eq!(
            check_policy_limits(&policy_with(limits)),
            Err(PolicyLimitError::TooMany)
        );
    }
}
