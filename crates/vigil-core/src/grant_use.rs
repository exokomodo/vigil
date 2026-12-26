//! What one use of a single-use grant is, and the record of the uses that a device has begun.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::{GrantScope, UnlockGrant};

/// How long one use of a single-use `allow_domain` or `allow_app` grant lasts, unless the grant expires
/// first.
pub const SINGLE_USE_SECS: u64 = 3_600;

/// Whether a use of `grant` has to be recorded, because it can end before the grant expires.
///
/// The other scopes take effect for the whole validity window, or once by their nature, so
/// `single_use` adds nothing to them.
#[must_use]
pub const fn records_use(grant: &UnlockGrant) -> bool {
    grant.single_use
        && matches!(
            grant.scope,
            GrantScope::AllowDomain(_) | GrantScope::AllowApp(_)
        )
}

/// How far a grant is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantUse {
    /// The use has not begun.
    Unused,
    /// The use has begun and lasts.
    Running,
    /// The use is over.
    Spent,
}

/// The end of each use that has begun, by grant ID.
///
/// Entries are never removed, so that no change of the clock makes a grant look unused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GrantUses(BTreeMap<String, u64>);

impl GrantUses {
    /// How far `grant` is used at `now`.
    #[must_use]
    pub fn of(&self, grant: &UnlockGrant, now: u64) -> GrantUse {
        match self.0.get(&grant.grant_id) {
            None => GrantUse::Unused,
            Some(&ends_at) if now <= ends_at => GrantUse::Running,
            Some(_) => GrantUse::Spent,
        }
    }

    /// Which of `grants` can apply at `now`, and which would only once their use begins. Those that are spent are in
    /// neither.
    #[must_use]
    pub fn split(
        &self,
        grants: Vec<UnlockGrant>,
        now: u64,
    ) -> (Vec<UnlockGrant>, Vec<UnlockGrant>) {
        let (recorded, mut open): (Vec<_>, Vec<_>) = grants.into_iter().partition(records_use);
        let mut unused = Vec::new();
        for grant in recorded {
            match self.of(&grant, now) {
                GrantUse::Running => open.push(grant),
                GrantUse::Unused => unused.push(grant),
                GrantUse::Spent => {}
            }
        }
        (open, unused)
    }

    /// The end of the use of the grant with this ID, if it has begun.
    #[must_use]
    pub fn ends_at(&self, grant_id: &str) -> Option<u64> {
        self.0.get(grant_id).copied()
    }

    /// Begin the use of `grant` at `now`. A use that has begun already keeps its end.
    pub fn begin(&mut self, grant: &UnlockGrant, now: u64) {
        let ends_at = now.saturating_add(SINGLE_USE_SECS).min(grant.expires_at);
        self.0.entry(grant.grant_id.clone()).or_insert(ends_at);
    }

    /// End every use `secs` sooner, because the server's time set trusted time back by as much. Otherwise a use that
    /// began while the clock was ahead would last longer.
    pub fn set_back(&mut self, secs: u64) {
        for ends_at in self.0.values_mut() {
            *ends_at = ends_at.saturating_sub(secs);
        }
    }

    /// Take over that the use of `grant` has begun elsewhere on the device and ends at `ends_at`. That can make
    /// it shorter than `begin` at `now` would, and never longer.
    pub fn begun_elsewhere(&mut self, grant: &UnlockGrant, ends_at: u64, now: u64) {
        self.begin(grant, now);
        if let Some(end) = self.0.get_mut(&grant.grant_id) {
            *end = ends_at.min(*end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_532_800;

    fn grant(scope: GrantScope, lifetime: u64) -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_use".to_owned(),
            device_id: "dev_use".to_owned(),
            issued_by_moderator_id: "mod_use".to_owned(),
            scope,
            reason: String::new(),
            not_before: NOW,
            expires_at: NOW + lifetime,
            single_use: true,
        }
    }

    fn site() -> GrantScope {
        GrantScope::AllowDomain("docs.example.test".to_owned())
    }

    #[test]
    fn a_use_begins_once_and_keeps_its_end() {
        let grant = grant(site(), 10 * SINGLE_USE_SECS);
        let mut uses = GrantUses::default();
        assert_eq!(uses.of(&grant, NOW), GrantUse::Unused);
        assert_eq!(uses.ends_at("grt_use"), None);
        uses.begin(&grant, NOW);
        let end = NOW + SINGLE_USE_SECS;
        assert_eq!(uses.ends_at("grt_use"), Some(end));
        assert_eq!(uses.of(&grant, end), GrantUse::Running);
        uses.begin(&grant, end);
        assert_eq!(uses.of(&grant, end + 1), GrantUse::Spent);
        uses.begin(&grant, end + 1);
        assert_eq!(uses.of(&grant, end + 1), GrantUse::Spent);
    }

    #[test]
    fn only_a_running_use_applies() {
        let named = |id: &str, scope, single_use| UnlockGrant {
            grant_id: id.to_owned(),
            single_use,
            ..grant(scope, 10 * SINGLE_USE_SECS)
        };
        let grants = vec![
            named("open", site(), false),
            named("pause", GrantScope::PauseFiltering, true),
            named("running", site(), true),
            named("spent", site(), true),
            named("unused", site(), true),
        ];
        let uses = GrantUses(BTreeMap::from([
            ("running".to_owned(), NOW + 60),
            ("spent".to_owned(), NOW - 1),
        ]));
        let ids = |grants: Vec<UnlockGrant>| -> Vec<String> {
            grants.into_iter().map(|grant| grant.grant_id).collect()
        };
        let (open, unused) = uses.split(grants, NOW);
        assert_eq!(ids(open), ["open", "pause", "running"]);
        assert_eq!(ids(unused), ["unused"]);
    }

    #[test]
    fn a_use_does_not_outlast_the_grant() {
        let grant = grant(site(), 60);
        let mut uses = GrantUses::default();
        uses.begin(&grant, NOW + 30);
        assert_eq!(uses.of(&grant, NOW + 60), GrantUse::Running);
        assert_eq!(uses.of(&grant, NOW + 61), GrantUse::Spent);
    }

    #[test]
    fn a_use_that_began_elsewhere_only_gets_shorter() {
        let grant = grant(site(), 10 * SINGLE_USE_SECS);
        let mut uses = GrantUses::default();
        uses.begun_elsewhere(&grant, u64::MAX, NOW);
        assert_eq!(uses.ends_at("grt_use"), Some(NOW + SINGLE_USE_SECS));
        uses.begun_elsewhere(&grant, NOW + 60, NOW);
        assert_eq!(uses.ends_at("grt_use"), Some(NOW + 60));
        uses.begun_elsewhere(&grant, NOW + 120, NOW);
        assert_eq!(uses.ends_at("grt_use"), Some(NOW + 60));

        let mut uses = GrantUses::default();
        uses.begun_elsewhere(&grant, NOW - 1, NOW);
        assert_eq!(uses.of(&grant, NOW), GrantUse::Spent, "told too late");
    }

    #[test]
    fn a_use_does_not_get_longer_when_time_is_set_back() {
        let grant = grant(site(), 100 * SINGLE_USE_SECS);
        let ahead = 20 * SINGLE_USE_SECS;
        let mut uses = GrantUses::default();
        uses.begin(&grant, NOW + ahead);
        // Ten minutes later, the server says what time it is.
        let now = NOW + 600;
        uses.set_back(ahead);
        assert_eq!(uses.ends_at("grt_use"), Some(NOW + SINGLE_USE_SECS));
        assert_eq!(uses.of(&grant, now), GrantUse::Running);
        assert_eq!(uses.of(&grant, NOW + SINGLE_USE_SECS + 1), GrantUse::Spent);
    }

    #[test]
    fn only_single_use_exceptions_for_a_domain_or_an_app_are_recorded() {
        for (scope, recorded) in [
            (site(), true),
            (GrantScope::AllowApp("org.example.app".to_owned()), true),
            (GrantScope::PauseFiltering, false),
            (GrantScope::CaptivePortalBypass, false),
            (GrantScope::TravelWindow, false),
            (GrantScope::Unenroll, false),
        ] {
            let mut grant = grant(scope, 60);
            assert_eq!(records_use(&grant), recorded);
            grant.single_use = false;
            assert!(!records_use(&grant));
        }
    }
}
