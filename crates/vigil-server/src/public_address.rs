//! The address at which people reach this server, for links in alerts and invitations.

use std::str::FromStr;

use reqwest::Url;

/// Why an address cannot be used in links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PublicAddressError {
    /// The text is not a web address.
    #[error("this is not a web address. Write it as https://vigil.example.org")]
    Invalid,

    /// A link would send the sign-in over the network unencrypted.
    #[error("the address must start with https. Only an address of this computer may use http")]
    Unencrypted,

    /// The console works only at the top of a host.
    #[error("give only the start of the address, such as https://vigil.example.org")]
    NotAnOrigin,
}

/// The scheme, host and port of the console, as a browser reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicAddress {
    /// Without a slash at the end.
    origin: String,
}

impl PublicAddress {
    /// The start of every link, without a slash at the end.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The page for one access request. The link holds the ID and gives no access.
    #[must_use]
    pub fn request_page(&self, request_id: &str) -> String {
        format!("{}/request/{request_id}", self.origin)
    }
}

impl FromStr for PublicAddress {
    type Err = PublicAddressError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(text).map_err(|_| PublicAddressError::Invalid)?;
        let host = url.host_str().ok_or(PublicAddressError::Invalid)?;
        match url.scheme() {
            "https" => {}
            "http" if is_loopback(host) => {}
            "http" => return Err(PublicAddressError::Unencrypted),
            _ => return Err(PublicAddressError::Invalid),
        }
        let is_origin = url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none();
        if !is_origin {
            return Err(PublicAddressError::NotAnOrigin);
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
        })
    }
}

/// Whether `host`, as the URL parser writes it, is this computer.
fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_starts_with_the_address_and_ends_with_the_request() {
        for (address, link) in [
            (
                "https://vigil.example.org",
                "https://vigil.example.org/request/req_1",
            ),
            (
                "https://Vigil.Example.org:443/",
                "https://vigil.example.org/request/req_1",
            ),
            (
                "https://vigil.example.org:8443",
                "https://vigil.example.org:8443/request/req_1",
            ),
            (
                "http://localhost:8080",
                "http://localhost:8080/request/req_1",
            ),
            (
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/request/req_1",
            ),
            ("http://[::1]:8080", "http://[::1]:8080/request/req_1"),
        ] {
            let address: PublicAddress = address.parse().expect(address);
            assert_eq!(address.request_page("req_1"), link);
        }
    }

    #[test]
    fn an_address_that_makes_no_safe_link_is_refused() {
        use PublicAddressError::{Invalid, NotAnOrigin, Unencrypted};
        for (address, expected) in [
            ("", Invalid),
            ("vigil.example.org", Invalid),
            ("https://", Invalid),
            ("ftp://vigil.example.org", Invalid),
            ("javascript:alert(1)", Invalid),
            ("http://vigil.example.org", Unencrypted),
            ("http://192.168.1.2:8080", Unencrypted),
            ("http://0.0.0.0:8080", Unencrypted),
            ("http://localhost.example.org", Unencrypted),
            ("https://vigil.example.org/console", NotAnOrigin),
            ("https://vigil.example.org/?tab=mod", NotAnOrigin),
            ("https://vigil.example.org/#top", NotAnOrigin),
            ("https://ally@vigil.example.org", NotAnOrigin),
        ] {
            assert_eq!(
                address.parse::<PublicAddress>(),
                Err(expected),
                "{address:?}"
            );
        }
    }
}
