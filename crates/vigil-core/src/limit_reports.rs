//! What a device reports about whether it enforces the strict limits and curfews of its policy, or only measures them,
//! and about the denied apps that somebody opened.

use serde::{Deserialize, Serialize};

use crate::antibypass::TamperEventKind;
use crate::usage::AppId;

/// What an [`AppLimitReport`] has as `limit_id` for the apps in `apps.deny`. No limit or curfew can have this ID,
/// because theirs have no dot.
pub const DENIED_APPS_RULE: &str = "apps.deny";

/// Why a device could not enforce a strict limit or a curfew.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitProblemReason {
    /// The part of Vigil that closes apps is not installed or cannot be reached.
    HelperMissing,
    /// It did not answer in time.
    NoAnswer,
    /// It refused.
    Refused,
    /// The app still runs, because it could not be ended or nothing tried to.
    StillRunning,
    /// The device has not been able to tell for a while which app is in front.
    ForegroundUnknown,
}

/// The metadata of `APP_LIMIT_NOT_ENFORCED` and `APP_LIMITS_ENFORCED`. It has no field for an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLimitReport {
    /// Version of the policy that the report is about.
    pub policy_version: u64,
    /// The ID that the ally gave the limit or the curfew, or [`DENIED_APPS_RULE`]. Left out if the problem was found before one applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_id: Option<String>,
    /// Why it was not enforced. Left out if limits are enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<LimitProblemReason>,
}

impl AppLimitReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub const fn kind(&self) -> TamperEventKind {
        match self.problem {
            Some(_) => TamperEventKind::AppLimitNotEnforced,
            None => TamperEventKind::AppLimitsEnforced,
        }
    }

    /// Read the metadata of an event of `kind`. `None` if it cannot be read or does not fit the kind, because then
    /// nobody knows whether limits are enforced.
    #[must_use]
    pub fn from_metadata(kind: &str, metadata_json: &str) -> Option<Self> {
        serde_json::from_str(metadata_json)
            .ok()
            .filter(|report: &Self| report.kind().as_str() == kind)
    }
}

/// The metadata of `DENIED_APP_OPENED` and `DENIED_APP_NOT_CLOSED`: what became of one denied app on one local day.
///
/// The counts are totals of the day so far, so a later report replaces an earlier one, and a lost one costs nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedAppReport {
    /// Version of the policy that denies the app.
    pub policy_version: u64,
    /// The app, as the ally named it in `apps.deny`.
    pub app: AppId,
    /// How often the device closed it.
    pub times_closed: u32,
    /// How often the device could not close it.
    pub times_not_closed: u32,
    /// When the first of these was, as a Unix timestamp.
    pub first_ts: u64,
    /// When the last of these was, as a Unix timestamp.
    pub last_ts: u64,
    /// Why the device could not close it this time. Left out if the report is not about that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<LimitProblemReason>,
}

impl DeniedAppReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub const fn kind(&self) -> TamperEventKind {
        match self.problem {
            Some(_) => TamperEventKind::DeniedAppNotClosed,
            None => TamperEventKind::DeniedAppOpened,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOT_ENFORCED: &str = "APP_LIMIT_NOT_ENFORCED";
    const ENFORCED: &str = "APP_LIMITS_ENFORCED";

    #[test]
    fn a_report_goes_with_one_kind_and_is_read_back() {
        let problem = AppLimitReport {
            policy_version: 3,
            limit_id: Some("games".to_owned()),
            problem: Some(LimitProblemReason::StillRunning),
        };
        let json = r#"{"policy_version":3,"limit_id":"games","problem":"still_running"}"#;
        assert_eq!(serde_json::to_string(&problem).expect("json"), json);
        assert_eq!(
            AppLimitReport::from_metadata(NOT_ENFORCED, json),
            Some(problem)
        );

        let json = r#"{"policy_version":3}"#;
        let fine = AppLimitReport::from_metadata(ENFORCED, json).expect("report");
        assert_eq!(fine.kind(), TamperEventKind::AppLimitsEnforced);
        assert_eq!(serde_json::to_string(&fine).expect("json"), json);
    }

    #[test]
    fn a_report_about_a_denied_app_says_what_the_device_did() {
        let mut report = DeniedAppReport {
            policy_version: 3,
            app: AppId::try_from("steam".to_owned()).expect("app"),
            times_closed: 2,
            times_not_closed: 0,
            first_ts: 100,
            last_ts: 200,
            problem: None,
        };
        assert_eq!(report.kind().as_str(), "DENIED_APP_OPENED");
        assert_eq!(
            serde_json::to_string(&report).expect("json"),
            r#"{"policy_version":3,"app":"steam","times_closed":2,"times_not_closed":0,"first_ts":100,"last_ts":200}"#
        );

        report.times_not_closed = 1;
        report.problem = Some(LimitProblemReason::StillRunning);
        assert_eq!(report.kind().as_str(), "DENIED_APP_NOT_CLOSED");
        let json = serde_json::to_string(&report).expect("json");
        assert!(json.ends_with(r#""problem":"still_running"}"#), "{json}");
        assert_eq!(
            serde_json::from_str::<DeniedAppReport>(&json).expect("read"),
            report
        );
    }

    #[test]
    fn a_report_that_does_not_fit_its_kind_says_nothing() {
        for (kind, json) in [
            (NOT_ENFORCED, r#"{"policy_version":3}"#),
            (ENFORCED, r#"{"policy_version":3,"problem":"refused"}"#),
            (
                ENFORCED,
                r#"{"policy_version":3,"problem":"of the future"}"#,
            ),
            (ENFORCED, "{}"),
            (ENFORCED, ""),
            ("CATEGORIES_CHECKED", r#"{"policy_version":3}"#),
        ] {
            assert_eq!(AppLimitReport::from_metadata(kind, json), None, "{json}");
        }
    }
}
