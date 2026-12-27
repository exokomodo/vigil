//! Sites that an ally adds to what content analysis never looks at: `local_ai.excluded_sites` of a policy.
//!
//! The list only ever adds. What Vigil itself leaves out is not in the policy, so no policy can take it away.

use crate::site_request::whole_site;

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
    let is_site = |site: &String| {
        whole_site(site).is_ok_and(|whole| whole.strip_prefix("*.") == Some(site.as_str()))
    };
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
    fn a_site_covers_the_names_below_it_and_no_similar_ones() {
        assert!(is_at_or_below("example.com", "example.com"));
        assert!(is_at_or_below("a.b.example.com", "example.com"));
        assert!(!is_at_or_below("notexample.com", "example.com"));
        assert!(!is_at_or_below("example.com", "a.example.com"));
    }
}
