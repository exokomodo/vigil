//! Which search engines a policy opens although Vigil cannot turn their `SafeSearch` on.

use crate::dns::SafeSearchMap;
use crate::policy::{PolicyBundle, domain_matches_pattern, normalize_domain};

const BUNDLED_SEARCH_ENGINES: &str = include_str!("../../../data/search-engines.txt");

/// The category of the engines in `data/search-engines.txt`.
const CATEGORY: &str = "search-engines";

/// The entries of `domains.allow` that open a search engine again which `search-engines` blocks, and whose
/// `SafeSearch` this policy does not force. Empty if the policy does not deny that category.
#[must_use]
pub fn allowed_engines_without_safesearch(policy: &PolicyBundle) -> Vec<String> {
    let denied = &policy.categories.deny;
    if !denied
        .iter()
        .any(|category| category.trim().eq_ignore_ascii_case(CATEGORY))
    {
        return Vec::new();
    }
    let safesearch = SafeSearchMap::bundled();
    let is_forced = |name: &str| {
        safesearch
            .lookup_rewrite(name, &policy.safesearch)
            .is_some()
    };
    let opens_one = |entry: &str| {
        let entry = normalize_domain(entry);
        let name = entry.strip_prefix("*.").unwrap_or(&entry);
        BUNDLED_SEARCH_ENGINES
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .any(|engine| {
                let engine_name = engine.strip_prefix("*.").unwrap_or(engine);
                (domain_matches_pattern(engine_name, &entry) && !is_forced(engine_name))
                    || (domain_matches_pattern(name, engine) && !is_forced(name))
            })
    };
    let allowed = &policy.domains.allow;
    allowed
        .iter()
        .filter(|entry| opens_one(entry))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SafeSearchLevel;
    use crate::profiles::{StarterProfileKind, build_starter_policy};

    fn policy(allow: &[&str]) -> PolicyBundle {
        let mut policy = build_starter_policy(StarterProfileKind::Strict, "pol", "usr", None, 0, 1);
        policy.domains.allow = allow.iter().map(|name| (*name).to_owned()).collect();
        policy
    }

    #[test]
    fn names_only_an_allowed_engine_whose_safesearch_is_not_forced() {
        let policy = policy(&[
            "docs.rs",
            "www.google.com",
            "duckduckgo.com",
            "www.bing.com",
            "mail.yandex.com",
            "search.brave.com",
            "*.Startpage.com",
            "de.search.yahoo.com",
            // Opens cn.bing.com too.
            "*.bing.com",
        ]);
        assert_eq!(
            allowed_engines_without_safesearch(&policy),
            [
                "search.brave.com",
                "*.Startpage.com",
                "de.search.yahoo.com",
                "*.bing.com"
            ]
        );
    }

    #[test]
    fn follows_the_safesearch_and_the_categories_of_the_policy() {
        let mut policy = policy(&["www.bing.com"]);
        assert_eq!(
            allowed_engines_without_safesearch(&policy),
            Vec::<String>::new()
        );
        policy.safesearch.bing = SafeSearchLevel::Off;
        assert_eq!(
            allowed_engines_without_safesearch(&policy),
            ["www.bing.com"]
        );
        policy.categories.deny.clear();
        assert_eq!(
            allowed_engines_without_safesearch(&policy),
            Vec::<String>::new()
        );
    }
}
