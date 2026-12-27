//! Which grants for one use the server still hears about, so that an ally can see whether they were used.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vigil_core::{GrantUses, MAX_ONE_USE_GRANTS, UnlockGrant, records_use};

/// The grants for one use that this device has applied, by ID, with the time at which each expires.
///
/// A grant stays until the server has heard about it after it expired. Only then is it certain that it was not used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UseReports(BTreeMap<String, u64>);

impl UseReports {
    /// Report on those of `grants` that are for one use, unless they expired before `now`. Returns whether any is new.
    pub fn add(&mut self, grants: &[UnlockGrant], now: u64) -> bool {
        let before = self.0.len();
        for grant in grants {
            if records_use(grant) && grant.expires_at >= now {
                self.0.insert(grant.grant_id.clone(), grant.expires_at);
            }
        }
        self.0.len() != before
    }

    /// When the use of each grant ends, or `None` if it has not begun. If there are more than the server reads, those
    /// that expire first are sent first.
    #[must_use]
    pub fn to_send(&self, uses: &GrantUses) -> Option<BTreeMap<String, Option<u64>>> {
        let mut grants: Vec<_> = self.0.iter().map(|(id, end)| (end, id)).collect();
        grants.sort_unstable();
        let report: BTreeMap<_, _> = grants
            .into_iter()
            .take(MAX_ONE_USE_GRANTS)
            .map(|(_, id)| (id.clone(), uses.ends_at(id)))
            .collect();
        (!report.is_empty()).then_some(report)
    }

    /// The server has stored `sent`. Forget the grants in it that had expired by then. `until` is the earlier of the
    /// device's time when it made the report and the server's time when it stored it.
    pub fn acknowledge(&mut self, sent: &BTreeMap<String, Option<u64>>, until: u64) {
        self.0
            .retain(|id, expires_at| *expires_at >= until || !sent.contains_key(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::GrantScope;

    const NOW: u64 = 1_797_532_800;

    fn grant(id: &str, expires_at: u64) -> UnlockGrant {
        UnlockGrant {
            grant_id: id.to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope: GrantScope::AllowDomain("docs.example.test".to_owned()),
            reason: String::new(),
            not_before: NOW,
            expires_at,
            single_use: true,
        }
    }

    #[test]
    fn only_grants_for_one_use_that_still_run_are_added() {
        let lasting = UnlockGrant {
            single_use: false,
            ..grant("lasting", NOW + 60)
        };
        let pause = UnlockGrant {
            scope: GrantScope::PauseFiltering,
            ..grant("pause", NOW + 60)
        };
        let mut reports = UseReports::default();
        assert!(!reports.add(&[lasting, pause, grant("expired", NOW - 1)], NOW));
        assert_eq!(reports.to_send(&GrantUses::default()), None);
        assert!(reports.add(&[grant("once", NOW)], NOW));
        assert!(!reports.add(&[grant("once", NOW)], NOW));
    }

    #[test]
    fn a_grant_stays_until_the_server_heard_of_it_after_its_end() {
        let begun = grant("used", NOW + 60);
        let mut uses = GrantUses::default();
        uses.begin(&begun, NOW);
        let mut reports = UseReports::default();
        reports.add(&[begun, grant("waiting", NOW + 60)], NOW);
        let sent = reports.to_send(&uses).expect("two");
        let expected = [("used", Some(NOW + 60)), ("waiting", None)];
        assert_eq!(sent, expected.map(|(id, end)| (id.to_owned(), end)).into());
        reports.acknowledge(&sent, NOW + 60);
        assert_eq!(reports.to_send(&uses), Some(sent.clone()));
        reports.acknowledge(&BTreeMap::new(), NOW + 61);
        assert_eq!(reports.to_send(&uses), Some(sent.clone()));
        reports.acknowledge(&sent, NOW + 61);
        assert_eq!(reports.to_send(&uses), None);
    }

    #[test]
    fn the_grants_that_expire_first_are_sent_first() {
        let count = u64::try_from(MAX_ONE_USE_GRANTS).expect("small");
        let grants: Vec<_> = (0..=count)
            .map(|n| grant(&format!("grt_{n:04}"), NOW + 1_000 - n))
            .collect();
        let mut reports = UseReports::default();
        reports.add(&grants, NOW);
        let sent = reports.to_send(&GrantUses::default()).expect("some");
        assert_eq!(sent.len(), MAX_ONE_USE_GRANTS);
        assert!(!sent.contains_key("grt_0000"));
    }
}
