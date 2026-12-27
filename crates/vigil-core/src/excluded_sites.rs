//! Sites that an ally adds to what content analysis never looks at: `local_ai.excluded_sites` of a policy.
//!
//! The list only ever adds. What Vigil itself leaves out is not in the policy, so no policy can take it away.

use crate::site_request::{SiteRequestError, whole_site};

/// Most sites in `local_ai.excluded_sites`.
pub const MAX_EXCLUDED_SITES: usize = 500;

/// Why `local_ai.excluded_sites` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExcludedSitesError {
    /// Too many sites.
    #[error("at most {MAX_EXCLUDED_SITES} sites are allowed")]
    TooMany,
    /// An entry is not the plain name of a site that somebody has.
    #[error(
        "entry {number} must be the name of one public website in lowercase, such as example.com, without 'www.', \
         '*', a port or a path. It covers every name below it, so a domain where anybody can have a site is refused"
    )]
    Site {
        /// Position of the entry, counted from 1.
        number: usize,
    },
}

/// The entry of `local_ai.excluded_sites` that leaves out `host` and every name below it. A leading `www.` is dropped,
/// because people paste it and mean the whole site.
///
/// # Errors
///
/// Returns [`SiteRequestError`] if no entry can stand for `host`.
pub fn excluded_site(host: &str) -> Result<String, SiteRequestError> {
    whole_site(host).map(|whole| whole.trim_start_matches("*.").to_owned())
}

/// Check the sites that an ally wants to leave out of content analysis.
///
/// It is for signing and publishing. The lists behind it grow, so a device must never refuse a signed policy for it.
///
/// # Errors
///
/// Returns [`ExcludedSitesError`] for the first value outside the bounds.
pub fn check_excluded_sites(sites: &[String]) -> Result<(), ExcludedSitesError> {
    if sites.len() > MAX_EXCLUDED_SITES {
        return Err(ExcludedSitesError::TooMany);
    }
    let is_site = |site: &String| excluded_site(site).is_ok_and(|entry| entry == *site);
    match sites.iter().position(|site| !is_site(site)) {
        Some(index) => Err(ExcludedSitesError::Site { number: index + 1 }),
        None => Ok(()),
    }
}

/// Whether `name` is `site` or a name below it.
pub(crate) fn is_at_or_below(name: &str, site: &str) -> bool {
    name.strip_suffix(site)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sites_are_accepted_up_to_the_bound_and_refused_beyond_it() {
        let sites = |count: usize| Vec::from_iter((0..count).map(|i| format!("s{i}.example.com")));
        assert_eq!(check_excluded_sites(&[]), Ok(()));
        assert_eq!(check_excluded_sites(&sites(MAX_EXCLUDED_SITES)), Ok(()));
        assert_eq!(
            check_excluded_sites(&sites(MAX_EXCLUDED_SITES + 1)),
            Err(ExcludedSitesError::TooMany)
        );
    }

    #[test]
    fn only_plain_names_of_public_sites_are_accepted() {
        for good in [
            "example.com",
            "forum.example.com",
            "bbc.co.uk",
            "xn--p1ai.example",
        ] {
            assert_eq!(check_excluded_sites(&[good.to_owned()]), Ok(()), "{good}");
        }
        for bad in [
            "",
            "com",
            "co.uk",
            "github.io",
            "www.example.com",
            "*.example.com",
            "Example.com",
            "example.com.",
            " example.com",
            "example.com/a",
            "example.com:443",
            "https://example.com",
            "192.0.2.1",
            "printer.lan",
        ] {
            assert_eq!(
                check_excluded_sites(&["example.com".to_owned(), bad.to_owned()]),
                Err(ExcludedSitesError::Site { number: 2 }),
                "{bad}"
            );
        }
    }

    #[test]
    fn what_somebody_typed_becomes_an_entry_that_is_accepted() {
        for (typed, entry) in [
            (" WWW.Example.com. ", "example.com"),
            ("forum.example.com", "forum.example.com"),
        ] {
            assert_eq!(excluded_site(typed).as_deref(), Ok(entry));
            assert_eq!(check_excluded_sites(&[entry.to_owned()]), Ok(()));
        }
        assert_eq!(
            excluded_site("github.io"),
            Err(SiteRequestError::SharedDomain)
        );
        assert_eq!(
            excluded_site("*.example.com"),
            Err(SiteRequestError::NotAWebsite)
        );
    }

    #[test]
    fn a_site_covers_the_names_below_it_and_no_similar_ones() {
        assert!(is_at_or_below("example.com", "example.com"));
        assert!(is_at_or_below("a.b.example.com", "example.com"));
        assert!(!is_at_or_below("notexample.com", "example.com"));
        assert!(!is_at_or_below("example.com", "a.example.com"));
    }
}
