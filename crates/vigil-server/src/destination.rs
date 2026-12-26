//! Where the server may send alerts.
//!
//! A moderator chooses the address of an alert channel, and the server connects to it from inside the
//! operator's network. [`DestinationPolicy`] therefore permits only encrypted connections to public
//! addresses, apart from the origins the operator names with `--allow-alert-destination`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Url};

use crate::notify::NotifyError;

/// Longest time to look up a host, and to connect to one of its addresses.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Virtual address of the platform agent on Azure machines, which is outside every reserved range.
const AZURE_PLATFORM: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Why an alert may not be sent to a destination. Messages never contain the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DestinationError {
    /// The text is not an address of the expected form.
    #[error("the destination is not a valid address")]
    Invalid,

    /// The connection would not be encrypted.
    #[error("the destination must use https, or for email STARTTLS or TLS")]
    Unencrypted,

    /// The host has no address, or the lookup failed.
    #[error("the destination host could not be resolved")]
    Unresolved,

    /// The host, or one of the addresses it resolves to, is local, private or reserved.
    #[error("the destination host must resolve to public addresses only")]
    NotPublic,
}

/// How the server talks to a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
    /// SMTP with STARTTLS or implicit TLS.
    Smtps,
    /// SMTP without encryption.
    Smtp,
}

impl Scheme {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Smtps => "smtps",
            Self::Smtp => "smtp",
        }
    }

    const fn is_encrypted(self) -> bool {
        matches!(self, Self::Https | Self::Smtps)
    }

    const fn default_port(self) -> Option<u16> {
        match self {
            Self::Https => Some(443),
            Self::Http => Some(80),
            Self::Smtps | Self::Smtp => None,
        }
    }
}

/// A scheme, host and port that alerts are sent to.
///
/// Parses from `https://HOST[:PORT]`, `http://HOST[:PORT]`, `smtps://HOST:PORT` or
/// `smtp://HOST:PORT`. It is displayed without the port, which is all that logs may show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    scheme: Scheme,
    host: String,
    port: u16,
}

impl Destination {
    /// The destination of a web request to `url`.
    fn of_url(url: &Url) -> Result<Self, DestinationError> {
        let scheme = match url.scheme() {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            _ => return Err(DestinationError::Invalid),
        };
        Ok(Self {
            scheme,
            host: url.host_str().ok_or(DestinationError::Invalid)?.to_owned(),
            port: url
                .port_or_known_default()
                .ok_or(DestinationError::Invalid)?,
        })
    }

    /// The destination of a mail server.
    pub(crate) fn smtp(host: &str, port: u16, encrypted: bool) -> Result<Self, DestinationError> {
        Ok(Self {
            scheme: if encrypted {
                Scheme::Smtps
            } else {
                Scheme::Smtp
            },
            host: bare_host(host).ok_or(DestinationError::Invalid)?,
            port: Some(port)
                .filter(|port| *port != 0)
                .ok_or(DestinationError::Invalid)?,
        })
    }

    pub(crate) const fn is_encrypted(&self) -> bool {
        self.scheme.is_encrypted()
    }

    /// The host without the brackets that an IPv6 address has in a URL.
    pub(crate) fn host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&self.host)
    }
}

/// Normalize `HOST` or `HOST:PORT` to the host alone, and refuse anything more. The URL parser makes
/// every spelling of an IPv4 address the same.
fn bare_host(authority: &str) -> Option<String> {
    let url = Url::parse(&format!("http://{authority}")).ok()?;
    let is_bare = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    url.host_str().filter(|_| is_bare).map(ToOwned::to_owned)
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.host)
    }
}

impl FromStr for Destination {
    type Err = DestinationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (scheme, authority) = text.split_once("://").ok_or(DestinationError::Invalid)?;
        let scheme = match scheme {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            "smtps" => Scheme::Smtps,
            "smtp" => Scheme::Smtp,
            _ => return Err(DestinationError::Invalid),
        };
        let port = Url::parse(text)
            .map_err(|_| DestinationError::Invalid)?
            .port()
            .or(scheme.default_port());
        Ok(Self {
            scheme,
            host: bare_host(authority).ok_or(DestinationError::Invalid)?,
            port: port.ok_or(DestinationError::Invalid)?,
        })
    }
}

/// Looks up the addresses of a host.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Every address of `host`, each with `port`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the lookup fails.
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// The operating system's resolver.
struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// Decides where alerts may be sent. The default permits no exceptions.
#[derive(Clone)]
pub struct DestinationPolicy {
    allowed: Vec<Destination>,
    resolver: Arc<dyn HostResolver>,
}

impl Default for DestinationPolicy {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl DestinationPolicy {
    /// Permit public, encrypted destinations, and `allowed` whatever its address or encryption.
    #[must_use]
    pub fn new(allowed: Vec<Destination>) -> Self {
        Self {
            allowed,
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Look hosts up with `resolver` instead of the operating system.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Check `destination` and return its addresses. A caller that connects must use only these,
    /// because another lookup could give a different answer.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError`] if the server may not connect there.
    pub async fn check(
        &self,
        destination: &Destination,
    ) -> Result<Vec<SocketAddr>, DestinationError> {
        let allowed = self.allowed.contains(destination);
        if !allowed && !destination.scheme.is_encrypted() {
            return Err(DestinationError::Unencrypted);
        }
        let addresses = if let Ok(ip) = destination.host().parse::<IpAddr>() {
            vec![SocketAddr::new(ip, destination.port)]
        } else {
            let lookup = self.resolver.resolve(destination.host(), destination.port);
            tokio::time::timeout(CONNECT_TIMEOUT, lookup)
                .await
                .map_err(|_| DestinationError::Unresolved)?
                .map_err(|_| DestinationError::Unresolved)?
        };
        if addresses.is_empty() {
            return Err(DestinationError::Unresolved);
        }
        if !allowed
            && addresses
                .iter()
                .any(|address| !is_public(address.ip()) || is_own_address(address.ip()))
        {
            return Err(DestinationError::NotPublic);
        }
        Ok(addresses)
    }
}

/// A web address that alerts are sent to, with the policy that every request to it follows.
#[derive(Clone)]
pub(crate) struct HttpEndpoint {
    pub(crate) url: Url,
    pub(crate) destination: Destination,
    policy: Arc<DestinationPolicy>,
}

impl HttpEndpoint {
    /// The endpoint at `url`. A fragment is refused, because it is never sent.
    pub(crate) fn parse(
        url: &str,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        Self::of_url(
            Url::parse(url).map_err(|_| DestinationError::Invalid)?,
            policy,
        )
    }

    /// The endpoint at `base` with `segments` added to its path. Each segment is percent-encoded, so
    /// that no text in it can leave its segment or reach the query. A base with a query is refused.
    pub(crate) fn under(
        base: &str,
        segments: &[&str],
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        let mut url = Url::parse(base).map_err(|_| DestinationError::Invalid)?;
        if url.query().is_some() {
            return Err(DestinationError::Invalid);
        }
        url.path_segments_mut()
            .map_err(|()| DestinationError::Invalid)?
            .pop_if_empty()
            .extend(segments);
        Self::of_url(url, policy)
    }

    fn of_url(url: Url, policy: Arc<DestinationPolicy>) -> Result<Self, DestinationError> {
        if url.fragment().is_some() {
            return Err(DestinationError::Invalid);
        }
        let destination = Destination::of_url(&url)?;
        Ok(Self {
            url,
            destination,
            policy,
        })
    }

    /// Check the destination and return a client that connects only to the addresses checked. It
    /// follows no redirects, and ignores proxy settings because a proxy would look the host up again.
    pub(crate) async fn client(&self) -> Result<Client, NotifyError> {
        let addresses = self.policy.check(&self.destination).await?;
        Client::builder()
            .redirect(RedirectPolicy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .resolve_to_addrs(self.destination.host(), &addresses)
            .build()
            .map_err(NotifyError::from)
    }
}

/// Whether `ip` is an ordinary address on the public internet.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = matches!(
        (a, b, c),
        // "This network", loopback, multicast and everything above it, then carrier-grade NAT, IETF
        // protocols and benchmarking.
        (0 | 127 | 224.., _, _) | (100, 64..=127, _) | (192, 0, 0) | (198, 18 | 19, _)
    );
    !(reserved || ip.is_private() || ip.is_link_local() || ip == AZURE_PLATFORM)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if let [0x64, 0xff9b, 0, 0, 0, 0, high, low] = segments {
        // NAT64: a gateway forwards this to the IPv4 address in the last 32 bits.
        return is_public_v4(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    }
    // Only 2000::/3 is assigned to public hosts. Teredo and 6to4 addresses in it wrap an IPv4 address.
    matches!(segments[0], 0x2000..=0x3fff)
        && segments[0] != 0x2002
        && !(segments[0] == 0x2001 && segments[1] == 0)
}

/// Whether `ip` belongs to this machine. The system picks the source address for a destination when a
/// UDP socket is connected, and for one of its own addresses it picks that address. Nothing is sent.
fn is_own_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let any: IpAddr = if ip.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    UdpSocket::bind((any, 0))
        .and_then(|socket| {
            socket.connect((ip, 9))?;
            socket.local_addr()
        })
        .is_ok_and(|source| source.ip() == ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedResolver(Vec<IpAddr>);

    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn resolve(&self, _host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(self.0.iter().map(|ip| (*ip, port).into()).collect())
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    fn resolving_to(allowed: &[&str], addresses: &[&str]) -> DestinationPolicy {
        let allowed = allowed.iter().map(|text| destination(text)).collect();
        let addresses = addresses.iter().map(|text| ip(text)).collect();
        DestinationPolicy::new(allowed).with_resolver(Arc::new(FixedResolver(addresses)))
    }

    fn destination(text: &str) -> Destination {
        text.parse().expect("destination")
    }

    #[test]
    fn only_public_addresses_are_public() {
        for text in [
            "1.1.1.1",
            "9.9.9.9",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "192.167.0.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
            "::ffff:9.9.9.9",
            "64:ff9b::9.9.9.9",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public(ip(text)), "{text}");
        }
        for text in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.0.1",
            "168.63.129.16",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.192",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2001::1",
            "2002:7f00:1::",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip(text)), "{text}");
        }
    }

    #[test]
    fn an_address_of_this_machine_is_recognized() {
        assert!(is_own_address(ip("127.0.0.1")));
        assert!(is_own_address(ip("::ffff:127.0.0.1")));
        assert!(!is_own_address(ip("203.0.113.10")));
    }

    #[test]
    fn destination_is_normalized_and_shown_without_its_port() {
        assert_eq!(
            destination("https://NTFY.example.test"),
            destination("https://ntfy.example.test:443/")
        );
        assert_eq!(
            destination("http://2130706433:8080"),
            destination("http://127.0.0.1:8080")
        );
        assert_eq!(
            Destination::smtp("Mail.example.test", 587, true),
            Ok(destination("smtps://mail.example.test:587"))
        );
        assert_eq!(destination("https://[2606:4700::1]").host(), "2606:4700::1");
        assert_eq!(
            destination("smtp://mail.example.test:2525").to_string(),
            "smtp://mail.example.test"
        );
    }

    #[test]
    fn destination_is_a_scheme_host_and_port_and_nothing_else() {
        for text in [
            "",
            "ntfy.example.test",
            "ftp://ntfy.example.test",
            "https://",
            "https://name@ntfy.example.test",
            "https://ntfy.example.test/path",
            "https://ntfy.example.test?query",
            "https://ntfy.example.test#fragment",
            "smtp://mail.example.test",
            "smtps://mail.example.test",
        ] {
            assert_eq!(
                text.parse::<Destination>(),
                Err(DestinationError::Invalid),
                "{text}"
            );
        }
        for host in ["", "name@mail.example.test", "mail.example.test/path"] {
            assert_eq!(
                Destination::smtp(host, 587, true),
                Err(DestinationError::Invalid),
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn every_resolved_address_must_be_public() {
        let https = destination("https://ntfy.example.test");
        let public = ["203.0.113.10", "203.0.113.11"];
        let checked = resolving_to(&[], &public).check(&https).await;
        assert_eq!(
            checked,
            Ok(public.map(|text| SocketAddr::new(ip(text), 443)).to_vec())
        );

        for (addresses, refusal) in [
            (
                &["203.0.113.10", "10.0.0.1"][..],
                DestinationError::NotPublic,
            ),
            (&["::ffff:127.0.0.1"], DestinationError::NotPublic),
            (&[], DestinationError::Unresolved),
        ] {
            let checked = resolving_to(&[], addresses).check(&https).await;
            assert_eq!(checked, Err(refusal));
        }
    }

    #[tokio::test]
    async fn address_in_the_url_is_checked_without_a_lookup() {
        let policy = resolving_to(&[], &["203.0.113.10"]);
        for text in [
            "https://127.0.0.1",
            "https://127.1",
            "https://0x7f000001",
            "https://[::1]",
            "https://[::ffff:169.254.169.254]",
        ] {
            let checked = policy.check(&destination(text)).await;
            assert_eq!(checked, Err(DestinationError::NotPublic), "{text}");
        }
    }

    #[tokio::test]
    async fn unencrypted_destination_is_refused_unless_allowed() {
        for text in ["http://ntfy.example.test", "smtp://mail.example.test:25"] {
            let refused = resolving_to(&[], &["203.0.113.10"]);
            assert_eq!(
                refused.check(&destination(text)).await,
                Err(DestinationError::Unencrypted)
            );
            let allowed = resolving_to(&[text], &["203.0.113.10"]);
            assert!(allowed.check(&destination(text)).await.is_ok());
        }
    }

    #[tokio::test]
    async fn operator_allowance_covers_one_scheme_host_and_port() {
        let policy = resolving_to(&["https://ntfy.example.test:8443"], &["10.0.0.1"]);
        let allowed = destination("https://ntfy.example.test:8443");
        assert!(policy.check(&allowed).await.is_ok());
        for (text, refusal) in [
            ("https://ntfy.example.test", DestinationError::NotPublic),
            (
                "https://other.example.test:8443",
                DestinationError::NotPublic,
            ),
            (
                "smtps://ntfy.example.test:8443",
                DestinationError::NotPublic,
            ),
            (
                "http://ntfy.example.test:8443",
                DestinationError::Unencrypted,
            ),
        ] {
            assert_eq!(policy.check(&destination(text)).await, Err(refusal));
        }
    }
}
