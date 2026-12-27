//! Other users and profiles on a phone, which Vigil does not cover.
//!
//! The device counts them before each heartbeat. Only the number is kept and reported.

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};

/// From this many failed checks in a row on, the number counts as unknown. One can be a short failure.
const FAILED_CHECKS: u32 = 2;

/// What the last checks found. The device keeps it across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherProfiles {
    /// The number at the last check that got one.
    #[serde(default)]
    known: u32,
    /// How many checks failed since then, up to [`FAILED_CHECKS`].
    #[serde(default)]
    failed: u32,
}

/// The metadata of `OTHER_PROFILE_FOUND`. It has no field for what they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherProfilesReport {
    /// How many there are. Left out if the device could not find out, which is not the same as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_profiles: Option<u32>,
}

impl OtherProfilesReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub const fn kind(self) -> TamperEventKind {
        TamperEventKind::OtherProfileFound
    }

    /// How severe it is. The locks of the phone allow no other users, and a check that fails may hide one.
    #[must_use]
    pub const fn severity(self) -> TelemetrySeverity {
        TelemetrySeverity::HighTamper
    }
}

impl OtherProfiles {
    /// Take over a check, with `None` if it failed. Returns what to report now.
    ///
    /// More than at the last check is reported, and so are those that the first one finds. Fewer are not, but a later
    /// rise is. Failed checks are reported once, until one succeeds.
    pub fn check(&mut self, count: Option<u32>) -> Option<OtherProfilesReport> {
        let is_news = if let Some(count) = count {
            let rose = count > self.known;
            *self = Self {
                known: count,
                failed: 0,
            };
            rose
        } else {
            let already_reported = self.failed >= FAILED_CHECKS;
            self.failed = self.failed.saturating_add(1).min(FAILED_CHECKS);
            !already_reported && self.failed == FAILED_CHECKS
        };
        is_news.then_some(OtherProfilesReport {
            other_profiles: count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What each check reports: a number, "unknown", or "-" for nothing. Saves and loads the state after each one, as a
    /// restart does.
    fn reports(checks: &[Option<u32>]) -> String {
        let mut state = OtherProfiles::default();
        let each = checks.iter().map(|count| {
            let report = state.check(*count);
            let saved = serde_json::to_string(&state).expect("json");
            state = serde_json::from_str(&saved).expect("state");
            match report {
                None => "-".to_owned(),
                Some(report) => report
                    .other_profiles
                    .map_or("unknown".to_owned(), |count| count.to_string()),
            }
        });
        each.collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn those_at_the_first_check_and_each_rise_are_reported() {
        assert_eq!(reports(&[Some(0), Some(0)]), "- -");
        assert_eq!(reports(&[Some(1), Some(1), Some(3), Some(3)]), "1 - 3 -");
    }

    #[test]
    fn a_fall_is_not_reported_and_a_rise_after_it_is() {
        let checks = [Some(2), Some(1), Some(2), Some(0), Some(1)];
        assert_eq!(reports(&checks), "2 - 2 - 1");
    }

    #[test]
    fn one_failed_check_is_let_pass_and_more_are_reported_once() {
        assert_eq!(
            reports(&[Some(0), None, Some(0), None, Some(0)]),
            "- - - - -"
        );
        assert_eq!(reports(&[None, None, None, None]), "- unknown - -");
    }

    #[test]
    fn an_answer_ends_the_failure_and_hides_no_rise() {
        let checks = [Some(1), None, None, Some(1), None, None, Some(2)];
        assert_eq!(reports(&checks), "1 - unknown - - unknown 2");
    }

    #[test]
    fn an_unknown_number_is_left_out_and_never_zero() {
        let json = |other_profiles| {
            serde_json::to_value(OtherProfilesReport { other_profiles }).expect("json")
        };
        assert_eq!(json(None), json!({}));
        assert_eq!(json(Some(2)), json!({ "other_profiles": 2 }));
    }

    #[test]
    fn the_server_accepts_the_reports_at_their_severity() {
        let report = OtherProfiles::default().check(Some(1)).expect("report");
        let rule = report.kind().report_rule();
        assert!(rule.device_may_report);
        assert_eq!(report.severity(), rule.min_severity);
    }
}
