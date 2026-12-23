//! The only form in which a report may name a website.

use serde::{Deserialize, Serialize};

/// Second-level labels that many countries use as shared suffixes, such as `co.uk` and `com.au`.
const SHARED_SECOND_LEVELS: [&str; 18] = [
    "ac", "co", "com", "edu", "go", "gob", "gouv", "gov", "ltd", "me", "mil", "ne", "net", "nom",
    "or", "org", "plc", "sch",
];

/// Top-level names of home and company networks, where the next label often names a device or a person.
const PRIVATE_TOP_LEVELS: [&str; 6] = ["arpa", "home", "internal", "lan", "local", "localhost"];

/// The text is not a domain that [`RegistrableDomain`] can hold. The error does not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a registrable domain in lowercase ASCII")]
pub struct NotRegistrableDomain;

/// The part of a host name that someone registered, such as `example.com`.
///
/// There is no public suffix list here, so this always has exactly two labels. A registrable domain never
/// has fewer, so nothing below it can get in. Where a suffix is longer, less is said: `sam.github.io`
/// becomes `github.io`, and a host under a suffix like `co.uk` has no value at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RegistrableDomain(String);

impl RegistrableDomain {
    /// Reduce a host name. Returns `None` for an IP address, a name on a private network, anything that is
    /// not a host name in ASCII, and a host under a shared suffix like `co.uk`.
    #[must_use]
    pub fn from_host(host: &str) -> Option<Self> {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        if host.len() > 253 || !labels.iter().all(|label| is_host_label(label)) {
            return None;
        }
        let [.., name, top] = labels[..] else {
            return None;
        };
        let is_top_level = top.len() >= 2
            && (top.bytes().all(|b| b.is_ascii_alphabetic()) || top.starts_with("xn--"))
            && !PRIVATE_TOP_LEVELS.contains(&top);
        let is_shared_suffix = top.len() == 2 && SHARED_SECOND_LEVELS.contains(&name);
        (is_top_level && !is_shared_suffix).then(|| Self(format!("{name}.{top}")))
    }

    /// The domain as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RegistrableDomain {
    type Error = NotRegistrableDomain;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::from_host(&text)
            .filter(|domain| domain.0 == text)
            .ok_or(NotRegistrableDomain)
    }
}

impl From<RegistrableDomain> for String {
    fn from(domain: RegistrableDomain) -> Self {
        domain.0
    }
}

fn is_host_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_host_is_reduced_and_never_says_more_than_the_registrable_domain() {
        for (host, expected) in [
            ("example.com", Some("example.com")),
            ("WWW.Example.COM.", Some("example.com")),
            ("a.b.c.example.org", Some("example.org")),
            ("sam.github.io", Some("github.io")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            ("shop.xn--p1ai", Some("shop.xn--p1ai")),
            ("t.co", Some("t.co")),
            ("www.example.co.uk", None),
            ("co.uk", None),
            ("example.com.au", None),
            ("com", None),
            ("", None),
            (".", None),
            ("example..com", None),
            ("example.com..", None),
            ("192.0.2.7", None),
            ("2001:db8::1", None),
            ("sams-laptop.local", None),
            ("7.2.0.192.in-addr.arpa", None),
            ("https://example.com", None),
            ("example.com:443", None),
            ("example.com/path.example.org", None),
            ("name@example.com", None),
            ("what was typed.com", None),
            ("bücher.example", None),
            ("-a.example.com", None),
        ] {
            let domain = RegistrableDomain::from_host(host);
            assert_eq!(
                domain.as_ref().map(RegistrableDomain::as_str),
                expected,
                "{host}"
            );
        }
        assert!(RegistrableDomain::from_host(&format!("{}.com", "a".repeat(64))).is_none());
        assert!(RegistrableDomain::from_host(&"a.".repeat(200)).is_none());
    }

    #[test]
    fn a_domain_is_checked_when_it_is_read() {
        let read = |text: &str| serde_json::from_value::<RegistrableDomain>(json!(text));
        assert_eq!(read("example.com").expect("valid").as_str(), "example.com");
        for text in [
            "www.example.com",
            "Example.com",
            "example.com.",
            " example.com",
            "co.uk",
        ] {
            let error = read(text).expect_err(text).to_string();
            assert!(!error.contains(text), "{error}");
        }
    }
}
