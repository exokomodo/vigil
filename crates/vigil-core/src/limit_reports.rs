//! What a device reports about whether it enforces the strict limits and curfews of its policy, or only measures them.

use serde::{Deserialize, Serialize};

use crate::antibypass::TamperEventKind;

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
    /// The ID that the ally gave the limit or the curfew. Left out if the problem was found before one applied.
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
