//! The names that stay open when a policy blocks every site that nobody listed, also while the list of known sites is
//! missing. While the category list is missing, only the places to get help among them do.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::list_sources::is_help_site;
use crate::policy::{domain_matches_pattern, normalize_domain};

const BUNDLED_STARTER_SITES_TOML: &str = include_str!("../../../data/starter-sites.toml");

#[derive(Deserialize)]
struct StarterSites {
    sites: Vec<String>,
}

static STARTER_SITES: LazyLock<Vec<String>> = LazyLock::new(|| {
    toml::from_str::<StarterSites>(BUNDLED_STARTER_SITES_TOML)
        .expect("bundled data/starter-sites.toml must be valid")
        .sites
});

/// Whether `domain` is in the built-in starter set: time, certificate checks, system updates
/// and [places to get help](is_help_site).
#[must_use]
pub fn is_starter_site(domain: &str) -> bool {
    let name = normalize_domain(domain);
    is_help_site(&name)
        || STARTER_SITES
            .iter()
            .any(|pattern| domain_matches_pattern(&name, pattern))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::site_request::{exact_site, is_shared_domain};
    use crate::{AntiBypassConfig, AntiBypassDetector};

    #[test]
    fn the_starter_set_covers_its_names_and_no_lookalike() {
        for name in [
            "2.arch.pool.ntp.org",
            "R10.c.lencr.org.",
            "archive.ubuntu.com",
            "chat.988lifeline.org",
        ] {
            assert!(is_starter_site(name), "{name}");
        }
        for name in [
            "",
            "ntp.org",
            "notpool.ntp.org",
            "deb.debian.org.lookalike.test",
            "www.deb.debian.org",
            "google.com",
            "youtube.com",
            "forcesafesearch.google.com",
            "se.archive.ubuntu.com",
            "undecided.test",
        ] {
            assert!(!is_starter_site(name), "{name}");
        }
    }

    #[test]
    fn the_bundled_names_are_public_named_once_and_no_way_around_the_filter() {
        let detector = AntiBypassDetector::new(AntiBypassConfig::default());
        let mut seen = BTreeSet::new();
        for pattern in STARTER_SITES.iter() {
            let name = pattern.strip_prefix("*.").unwrap_or(pattern);
            assert_eq!(exact_site(name).as_deref(), Ok(name), "{pattern}");
            assert!(!is_shared_domain(name), "{pattern}");
            assert!(detector.check_domain(name).is_none(), "{pattern}");
            assert!(!is_help_site(name), "{pattern}");
            assert!(seen.insert(name), "{pattern}");
        }
    }
}
