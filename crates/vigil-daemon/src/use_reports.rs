//! Which grants for one use the server still hears about, so that an ally can see whether they were used.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vigil_core::{GrantUses, MAX_ONE_USE_GRANTS, UnlockGrant, records_use};

/// The grants for one use that this device has applied.
///
/// A grant stays until the server has heard about it after it expired. Only then is it certain that it was not used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseReports {
    /// By ID.
    grants: BTreeMap<String, ReportedGrant>,
    /// A grant that began before this may have been used without a record. 0 if there is none.
    unsure_until: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ReportedGrant {
    expires_at: u64,
    /// Whether it may have been used without a record. Then it is never reported as not used.
    unsure: bool,
}

impl UseReports {
    /// For a device whose saved state is from before it kept what is uncertain. `last_active` is the latest time that it
    /// knew. That daemon may have let a grant be used without a record.
    #[must_use]
    pub const fn after_upgrade(last_active: u64) -> Self {
        Self {
            grants: BTreeMap::new(),
            unsure_until: last_active,
        }
    }

    /// Report on those of `grants` that are for one use, unless they expired before `now`. Returns whether that changed
    /// anything.
    pub fn add(&mut self, grants: &[UnlockGrant], now: u64) -> bool {
        let before = self.grants.len();
        // The others stay until the server has heard of them, and it never hears that one of these was not used.
        self.grants
            .retain(|_, grant| !grant.unsure || grant.expires_at >= now);
        let mut changed = self.grants.len() != before;
        for grant in grants {
            if records_use(grant) && grant.expires_at >= now {
                self.grants
                    .entry(grant.grant_id.clone())
                    .or_insert_with(|| {
                        changed = true;
                        ReportedGrant {
                            expires_at: grant.expires_at,
                            unsure: grant.not_before <= self.unsure_until,
                        }
                    });
            }
        }
        changed
    }

    /// The uses of the grants with these IDs have begun and could not be saved.
    pub fn doubt(&mut self, ids: &BTreeSet<String>) {
        for id in ids {
            if let Some(grant) = self.grants.get_mut(id) {
                grant.unsure = true;
            }
        }
    }

    /// When the use of each grant ends, or `None` if it has not begun. A grant of which that is not certain is left out.
    /// If there are more than the server reads, those that expire first are sent first.
    #[must_use]
    pub fn to_send(&self, uses: &GrantUses) -> Option<BTreeMap<String, Option<u64>>> {
        let mut grants: Vec<_> = self
            .grants
            .iter()
            .map(|(id, grant)| (grant, id, uses.ends_at(id)))
            .filter(|(grant, _, ends_at)| ends_at.is_some() || !grant.unsure)
            .collect();
        grants.sort_unstable_by_key(|(grant, id, _)| (grant.expires_at, *id));
        let report: BTreeMap<_, _> = grants
            .into_iter()
            .take(MAX_ONE_USE_GRANTS)
            .map(|(_, id, ends_at)| (id.clone(), ends_at))
            .collect();
        (!report.is_empty()).then_some(report)
    }

    /// The server has stored `sent`. Forget the grants in it that had expired by then. `until` is the earlier of the
    /// device's time when it made the report and the server's time when it stored it.
    pub fn acknowledge(&mut self, sent: &BTreeMap<String, Option<u64>>, until: u64) {
        self.grants
            .retain(|id, grant| grant.expires_at >= until || !sent.contains_key(id));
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
    fn a_grant_that_may_have_been_used_is_never_reported_as_not_used() {
        let mut uses = GrantUses::default();
        let mut reports = UseReports::after_upgrade(NOW);
        let old = grant("old", NOW + 60);
        let later = UnlockGrant {
            not_before: NOW + 1,
            ..grant("later", NOW + 60)
        };
        reports.add(&[old.clone(), later], NOW);
        let only_later = BTreeMap::from([("later".to_owned(), None)]);
        assert_eq!(reports.to_send(&uses), Some(only_later));
        reports.doubt(&BTreeSet::from(["later".to_owned(), "unknown".to_owned()]));
        assert_eq!(reports.to_send(&uses), None);
        uses.begin(&old, NOW);
        let only_old = BTreeMap::from([("old".to_owned(), Some(NOW + 60))]);
        assert_eq!(reports.to_send(&uses), Some(only_old));
        assert!(reports.add(&[], NOW + 61));
        assert_eq!(reports, UseReports::after_upgrade(NOW));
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
