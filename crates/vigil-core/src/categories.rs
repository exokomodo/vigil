//! Which denied categories of a policy nothing blocks, because no compiled list has sites for them, and for which the
//! list lacks well-known sites.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::antibypass::TamperEventKind;
use crate::blocklist::BlocklistRef;
use crate::list_sources::lacks_well_known_site;
use crate::policy::PolicyBundle;

/// What a device has to look categories up in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoryListState {
    /// The policy names no list.
    NotNamed,
    /// The list that the policy names is in use.
    InUse,
    /// The policy names a list that the device cannot use. It then blocks every site that no other rule
    /// decides, except places to get help, so whether the list has a category is unknown.
    Unusable,
}

/// The metadata of `CATEGORY_NOT_BLOCKED` and `CATEGORIES_CHECKED`. It names categories from the signed
/// policy, and never a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryReport {
    /// Version of the policy that was checked.
    pub policy_version: u64,
    /// What the device has to look categories up in.
    pub list: CategoryListState,
    /// The denied categories that nothing blocks. Empty if the list is unusable.
    pub not_blocked: BTreeSet<String>,
    /// The other denied categories for which the list lacks at least one well-known site. `None` if that was not
    /// checked: the device is from before this field, or uses no list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<BTreeSet<String>>,
}

impl CategoryReport {
    /// Whether the list blocks nothing, or not all that it should, for a denied category.
    #[must_use]
    pub fn has_problem(&self) -> bool {
        let incomplete = self.incomplete.as_ref();
        !self.not_blocked.is_empty() || incomplete.is_some_and(|names| !names.is_empty())
    }

    /// The event that this is the metadata of.
    #[must_use]
    pub fn kind(&self) -> TamperEventKind {
        if self.has_problem() {
            TamperEventKind::CategoryNotBlocked
        } else {
            TamperEventKind::CategoriesChecked
        }
    }

    /// Whether a device has to send this now. `reported` is what it sent last, and `server_reads` is whether the server
    /// said that it reads these reports. An older server would take a journal with an event kind it does not know for a
    /// broken one, so the first report waits for that.
    #[must_use]
    pub fn is_due(&self, reported: Option<&Self>, server_reads: bool) -> bool {
        match reported {
            None => server_reads,
            Some(reported) => reported != self,
        }
    }

    /// Check the denied categories of `policy` against `list`, which is the list that the policy names, or
    /// `None` if it names none or that one cannot be used.
    #[must_use]
    pub fn new(policy: &PolicyBundle, list: Option<&BlocklistRef<'_>>) -> Self {
        let categories = &policy.categories;
        let state = match (categories.required_list(), list) {
            (None, _) => CategoryListState::NotNamed,
            (Some(_), Some(_)) => CategoryListState::InUse,
            (Some(_), None) => CategoryListState::Unusable,
        };
        let is_blocked = |category: &str| match state {
            CategoryListState::NotNamed => false,
            CategoryListState::InUse => {
                list.is_some_and(|list| list.category_bitmask(category) != 0)
            }
            CategoryListState::Unusable => true,
        };
        let denied = categories.deny.iter();
        let (blocked, not_blocked): (BTreeSet<_>, _) = denied
            .map(|category| category.trim().to_ascii_lowercase())
            .partition(|category| is_blocked(category));
        let in_use = list.filter(|_| state == CategoryListState::InUse);
        let incomplete = in_use.map(|list| {
            let mut incomplete = blocked;
            incomplete.retain(|category| lacks_well_known_site(list, category));
            incomplete
        });
        Self {
            policy_version: policy.policy_version,
            list: state,
            not_blocked,
            incomplete,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Blocklist, BlocklistBuilder, ListSources, StarterProfileKind, build_starter_policy,
    };

    fn check(deny: &[&str], names_a_list: bool, list: Option<&Blocklist>) -> CategoryReport {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 30);
        policy.policy_version = 4;
        policy.categories.deny = deny.iter().map(|&name| name.to_owned()).collect();
        policy.categories.list_bundle_sha256 = names_a_list.then(|| "ab".repeat(32));
        CategoryReport::new(&policy, list.map(Blocklist::view).as_ref())
    }

    #[test]
    fn a_denied_category_without_sites_in_the_list_is_not_blocked() {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("bets.test", "gambling").expect("rule");
        let list = Blocklist::parse(builder.build().expect("build")).expect("parse");
        let set = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
        let report = |list, not_blocked: &[&str]| CategoryReport {
            policy_version: 4,
            list,
            not_blocked: set(not_blocked),
            // This list has only a made-up site.
            incomplete: (list == CategoryListState::InUse).then(|| set(&["gambling"])),
        };
        let denied = [" Gambling ", "Adult", "adult"];

        assert_eq!(
            check(&denied, false, None),
            report(CategoryListState::NotNamed, &["adult", "gambling"])
        );
        assert_eq!(
            check(&denied, true, Some(&list)),
            report(CategoryListState::InUse, &["adult"])
        );
        assert_eq!(
            check(&["gambling"], true, Some(&list)),
            report(CategoryListState::InUse, &[])
        );
        assert_eq!(
            check(&denied, true, None),
            report(CategoryListState::Unusable, &[])
        );
        assert_eq!(
            check(&[], true, None),
            report(CategoryListState::NotNamed, &[])
        );
    }

    #[test]
    fn a_list_without_one_well_known_site_of_a_denied_category_is_incomplete() {
        let sources = ListSources::bundled().expect("valid");
        // `left_out` is only in another category.
        let list_without = |left_out: Option<&str>| {
            let mut builder = BlocklistBuilder::new();
            builder.add_rule("own.test", "my-own").expect("rule");
            for source in &sources.sources {
                for (site, category) in source
                    .must_have
                    .iter()
                    .flat_map(|site| source.categories.iter().map(move |name| (site, name)))
                {
                    let is_left_out = Some(site.as_str()) == left_out;
                    let category = if is_left_out { "my-own" } else { category };
                    builder.add_rule(site, category).expect("rule");
                }
            }
            Blocklist::parse(builder.build().expect("build")).expect("parse")
        };
        let mut denied: Vec<_> = sources
            .sources
            .iter()
            .flat_map(|source| source.categories.iter().map(String::as_str))
            .collect();
        denied.push("my-own");

        let complete = check(&denied, true, Some(&list_without(None)));
        assert_eq!(complete.incomplete, Some(BTreeSet::new()));
        assert!(!complete.has_problem());

        let lacking = check(&denied, true, Some(&list_without(Some("bet365.com"))));
        assert_eq!(lacking.incomplete, Some(["gambling".to_owned()].into()));
        assert!(lacking.not_blocked.is_empty() && lacking.has_problem());
        let not_denied = check(&["adult"], true, Some(&list_without(Some("bet365.com"))));
        assert!(!not_denied.has_problem());
    }

    #[test]
    fn a_report_is_due_once_for_each_policy_and_list_and_not_before_the_server_reads_it() {
        let without_list = check(&["adult"], false, None);
        let unusable = check(&["adult"], true, None);
        assert_eq!(without_list.kind(), TamperEventKind::CategoryNotBlocked);
        assert_eq!(unusable.kind(), TamperEventKind::CategoriesChecked);

        assert!(!without_list.is_due(None, false));
        assert!(without_list.is_due(None, true));
        for server_reads in [false, true] {
            assert!(!without_list.is_due(Some(&without_list), server_reads));
            assert!(unusable.is_due(Some(&without_list), server_reads));
            let next = CategoryReport {
                policy_version: without_list.policy_version + 1,
                ..without_list.clone()
            };
            assert!(next.is_due(Some(&without_list), server_reads));
        }
    }

    #[test]
    fn a_report_from_before_the_check_says_that_nobody_checked() {
        let old = r#"{"policy_version":4,"list":"in_use","not_blocked":[]}"#;
        let report: CategoryReport = serde_json::from_str(old).expect("report");
        assert_eq!(report.incomplete, None);
        assert_eq!(serde_json::to_string(&report).expect("json"), old);
    }
}
