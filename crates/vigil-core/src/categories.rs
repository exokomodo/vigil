//! Which denied categories of a policy nothing blocks, because no compiled list has sites for them.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::blocklist::BlocklistRef;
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
}

impl CategoryReport {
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
        Self {
            policy_version: policy.policy_version,
            list: state,
            not_blocked: categories
                .deny
                .iter()
                .map(|category| category.trim().to_ascii_lowercase())
                .filter(|category| !is_blocked(category))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Blocklist, BlocklistBuilder, StarterProfileKind, build_starter_policy};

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
        let report = |list, not_blocked: &[&str]| CategoryReport {
            policy_version: 4,
            list,
            not_blocked: not_blocked.iter().map(|&name| name.to_owned()).collect(),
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
}
