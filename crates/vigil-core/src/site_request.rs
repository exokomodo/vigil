//! Which part of the web somebody asks for when they name a site: one name, or a site with everything
//! under it.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::content::{is_shared_country_suffix, public_host};

const BUNDLED_SHARED_DOMAINS_TOML: &str = include_str!("../../../data/shared-domains.toml");

#[derive(Deserialize)]
struct SharedDomains {
    domains: Vec<String>,
}

static SHARED_DOMAINS: LazyLock<Vec<String>> = LazyLock::new(|| {
    toml::from_str::<SharedDomains>(BUNDLED_SHARED_DOMAINS_TOML)
        .expect("the bundled list of shared domains is valid")
        .domains
});

/// Why a site cannot be asked for. The error does not repeat the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SiteRequestError {
    /// It is not the full host name of a website.
    #[error("the domain must be the domain name of a website")]
    NotAWebsite,
    /// Everything under the name would include the sites of strangers.
    #[error("anybody can have a site under this domain, so only an exact name can be asked for")]
    SharedDomain,
}

/// Whether anybody can have a site under `name`, as under `co.uk` or `github.io`. A name above such a
/// domain counts too. The list of hosting domains is not complete.
#[must_use]
pub fn is_shared_domain(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    !name.contains('.')
        || is_shared_country_suffix(&name)
        || SHARED_DOMAINS.iter().any(|shared| {
            shared
                .strip_suffix(name.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// Whether `name` is below a hosting domain, so that it may be the site of anybody.
pub(crate) fn is_below_shared_domain(name: &str) -> bool {
    SHARED_DOMAINS.iter().any(|shared| {
        name.strip_suffix(shared.as_str())
            .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// The domain pattern for exactly the host that was named.
///
/// # Errors
///
/// [`SiteRequestError::NotAWebsite`] if `host` is not the name of a public website.
pub fn exact_site(host: &str) -> Result<String, SiteRequestError> {
    public_host(host.trim())
        .filter(|host| !is_shared_country_suffix(host))
        .ok_or(SiteRequestError::NotAWebsite)
}

/// The domain pattern for a site and everything under it, such as `*.example.com`, which covers
/// `example.com` too. A leading `www.` is dropped, because people paste it and mean the whole site.
///
/// # Errors
///
/// [`SiteRequestError::NotAWebsite`] if `host` is not the name of a public website, and
/// [`SiteRequestError::SharedDomain`] if [`is_shared_domain`] says so of the site.
pub fn whole_site(host: &str) -> Result<String, SiteRequestError> {
    let host = exact_site(host)?;
    let site = host.strip_prefix("www.").unwrap_or(&host);
    if is_shared_domain(site) {
        return Err(SiteRequestError::SharedDomain);
    }
    Ok(format!("*.{site}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_whole_site_is_asked_for_without_www() {
        for (host, site) in [
            ("example.com", "*.example.com"),
            (" WWW.Example.com. ", "*.example.com"),
            ("forum.example.com", "*.forum.example.com"),
            ("www.bbc.co.uk", "*.bbc.co.uk"),
            ("sam.github.io", "*.sam.github.io"),
            ("notgithub.io", "*.notgithub.io"),
        ] {
            assert_eq!(whole_site(host).as_deref(), Ok(site), "{host}");
        }
    }

    #[test]
    fn everything_under_a_shared_name_is_refused_and_the_exact_name_is_not() {
        for host in [
            "github.io",
            "www.github.io",
            "GitHub.io.",
            "windows.net",
            "core.windows.net",
            "amazonaws.com",
            "eu.org",
        ] {
            assert_eq!(
                whole_site(host),
                Err(SiteRequestError::SharedDomain),
                "{host}"
            );
            assert!(exact_site(host).is_ok(), "{host}");
        }
        assert_eq!(whole_site("www.co.uk"), Err(SiteRequestError::SharedDomain));
        for name in ["uk", "co.uk", "com.au", "github.io"] {
            assert!(is_shared_domain(name), "{name}");
        }
    }

    #[test]
    fn a_site_below_a_country_suffix_can_be_named() {
        assert_eq!(exact_site("BBC.co.uk"), Ok("bbc.co.uk".to_owned()));
        for host in [
            "",
            "com",
            "co.uk",
            "*.example.com",
            "example.com/a",
            "192.0.2.1",
            "printer.lan",
            "a..com",
        ] {
            assert_eq!(
                exact_site(host),
                Err(SiteRequestError::NotAWebsite),
                "{host}"
            );
            assert_eq!(
                whole_site(host),
                Err(SiteRequestError::NotAWebsite),
                "{host}"
            );
        }
    }

    #[test]
    fn the_bundled_list_holds_public_names_once() {
        let mut names = SHARED_DOMAINS.clone();
        for name in &names {
            assert_eq!(public_host(name).as_ref(), Some(name));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SHARED_DOMAINS.len());
    }
}
