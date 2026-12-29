//! The apps that a user can ask their moderator for: those that the policy of a device blocks or limits.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::policy::{LimitMode, PolicyBundle, targets_app};
use crate::process_names::AppNames;
use crate::usage_collect::{SENSITIVE_APP_ID, UNNAMED_APP_ID, UNNAMED_BROWSER_APP_ID};

/// What a policy does about an app. This says nothing about whether a device carries it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRestriction {
    /// `apps.deny` names the app.
    Blocked,
    /// A curfew or a strict limit covers it.
    Limited,
    /// A limit that only warns covers it.
    Warned,
}

/// The apps that `policy` blocks or limits, each with what it does about them.
///
/// A policy can name a category, and a grant can only name an app. `used` therefore has the apps that the device
/// reported time in, each with its category, and those in such a category are found too. Entries that stand for no
/// single app are left out.
#[must_use]
pub fn apps_to_ask_for<'a>(
    policy: &PolicyBundle,
    used: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> BTreeMap<String, BTreeSet<AppRestriction>> {
    let apps = &policy.apps;
    let mut rules: Vec<(&[String], AppRestriction)> = Vec::new();
    rules.extend(
        apps.schedules
            .iter()
            .map(|curfew| (&curfew.apps[..], AppRestriction::Limited)),
    );
    rules.extend(apps.limits.iter().map(|limit| {
        let restriction = match limit.mode {
            LimitMode::Strict => AppRestriction::Limited,
            LimitMode::Soft => AppRestriction::Warned,
        };
        (&limit.apps[..], restriction)
    }));

    let named = rules.iter().flat_map(|(targets, _)| targets.iter());
    let mut candidates: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for name in named.chain(&apps.deny) {
        candidates.entry(name.trim()).or_default();
    }
    for (app, category) in used {
        candidates.entry(app.trim()).or_default().insert(category);
    }

    candidates
        .into_iter()
        .filter(|(app, _)| is_one_app(app))
        .filter_map(|(app, categories)| {
            let categories: Vec<&str> = categories.into_iter().collect();
            let mut found: BTreeSet<AppRestriction> = rules
                .iter()
                .filter(|(targets, _)| targets_app(targets, app, &categories, AppNames::Whole))
                .map(|(_, restriction)| *restriction)
                .collect();
            if apps.deny.iter().any(|denied| denied.trim() == app) {
                found.insert(AppRestriction::Blocked);
            }
            (!found.is_empty()).then(|| (app.to_owned(), found))
        })
        .collect()
}

/// Whether a grant for `app` could open one app.
fn is_one_app(app: &str) -> bool {
    !app.is_empty()
        && !app.starts_with("category:")
        && ![SENSITIVE_APP_ID, UNNAMED_APP_ID, UNNAMED_BROWSER_APP_ID].contains(&app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(apps: &serde_json::Value) -> PolicyBundle {
        let policy = json!({ "policy_id": "p", "policy_version": 1, "user_id": "usr", "issued_at": 1,
                             "not_before": 1, "expires_at": 2, "apps": apps });
        serde_json::from_value(policy).expect("policy")
    }

    fn curfew(app: &str) -> serde_json::Value {
        json!({ "id": "night", "apps": [app], "days": ["mon"], "block_start_local": "22:00",
                "block_end_local": "06:00", "timezone": "UTC" })
    }

    #[test]
    fn every_kind_of_rule_that_names_an_app_is_found() {
        let policy = policy(&json!({
            "deny": [" bets ", "steam"],
            "schedules": [curfew("chat")],
            "limits": [
                { "id": "games", "apps": ["steam"], "daily_budget_minutes": 30 },
                { "id": "calm", "apps": ["steam", "music"], "daily_budget_minutes": 20, "mode": "soft" },
            ],
        }));
        let found = apps_to_ask_for(&policy, [("editor", "development")]);
        let expected = [
            ("bets", vec![AppRestriction::Blocked]),
            ("chat", vec![AppRestriction::Limited]),
            ("music", vec![AppRestriction::Warned]),
            (
                "steam",
                vec![
                    AppRestriction::Blocked,
                    AppRestriction::Limited,
                    AppRestriction::Warned,
                ],
            ),
        ];
        let expected: BTreeMap<_, BTreeSet<_>> = expected
            .into_iter()
            .map(|(app, rules)| (app.to_owned(), rules.into_iter().collect()))
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn a_category_covers_the_apps_that_the_device_used_and_is_no_app_itself() {
        let policy = policy(&json!({
            "deny": ["category:games", ""],
            "schedules": [curfew("category:Browsers")],
        }));
        let used = [
            ("firefox", "browsers"),
            ("steam", "games"),
            (UNNAMED_BROWSER_APP_ID, "browsers"),
            (SENSITIVE_APP_ID, "browsers"),
            (UNNAMED_APP_ID, "browsers"),
        ];
        let found = apps_to_ask_for(&policy, used);
        assert_eq!(found.keys().collect::<Vec<_>>(), ["firefox"]);
        assert!(apps_to_ask_for(&policy, []).is_empty());
    }

    #[test]
    fn a_policy_without_rules_for_apps_has_nothing_to_ask_for() {
        assert!(apps_to_ask_for(&policy(&json!({})), [("steam", "games")]).is_empty());
    }
}
