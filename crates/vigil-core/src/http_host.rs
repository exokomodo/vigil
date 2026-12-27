//! The site name at the start of an HTTP/1 connection.

use std::net::IpAddr;

use crate::policy::normalize_domain;
use crate::tcp_relay::Greeting;

/// The longest name of a method. The longest registered one has 17 letters.
const MAX_METHOD_BYTES: usize = 32;

/// Read which site the first request on a connection is for.
///
/// It is unreadable if it gives more than one name, because servers differ in which one they take.
pub(crate) fn read_request_host(received: &[u8]) -> Greeting {
    // Servers skip empty lines before a request.
    let blank = |byte: &u8| matches!(byte, b'\r' | b'\n');
    let start = received.iter().position(|byte| !blank(byte));
    let Some(received) = start.map(|start| &received[start..]) else {
        return Greeting::Incomplete;
    };
    let method = received.iter().position(|&byte| byte == b' ');
    let so_far = &received[..method.unwrap_or(received.len())];
    if so_far.len() > MAX_METHOD_BYTES || !so_far.iter().all(u8::is_ascii_graphic) {
        // Not HTTP.
        return Greeting::Complete(None);
    }

    let mut names = Names::default();
    let mut lines = received
        .split_inclusive(|&byte| byte == b'\n')
        .map_while(|line| line.strip_suffix(b"\n"))
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let Some(request) = lines.next() else {
        return Greeting::Incomplete;
    };
    let mut words = request
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let (method, target) = (words.next(), words.next().unwrap_or_default());
    let version = words.next().unwrap_or_default();
    if version.len() < 5 || !version[..5].eq_ignore_ascii_case(b"HTTP/") {
        // From before there were versions. Such a request has no more lines.
        return Greeting::Complete(None);
    }
    if method.is_some_and(|method| method.eq_ignore_ascii_case(b"CONNECT")) {
        names.add(target);
    } else if let Some(at) = target.windows(3).position(|part| part == b"://")
        && !target[..at].contains(&b'/')
    {
        let rest = &target[at + 3..];
        let end = rest
            .iter()
            .position(|byte| matches!(byte, b'/' | b'?' | b'#'));
        names.add(&rest[..end.unwrap_or(rest.len())]);
    }

    let mut after_host = false;
    for line in lines {
        if line.is_empty() {
            return names.greeting();
        }
        // An old way to go on with the line before.
        if after_host && matches!(line[0], b' ' | b'\t') {
            return Greeting::Unreadable;
        }
        let colon = line.iter().position(|&byte| byte == b':');
        let (field, value) = line.split_at(colon.unwrap_or(line.len()));
        after_host = field.trim_ascii().eq_ignore_ascii_case(b"host");
        if after_host {
            names.add(value.strip_prefix(b":").unwrap_or(value));
        }
    }
    Greeting::Incomplete
}

/// What one request gives as its host.
#[derive(PartialEq, Eq)]
enum Host {
    Site(String),
    /// An address or nothing.
    NoSite,
}

/// The names in one request.
#[derive(Default)]
struct Names {
    found: Option<Host>,
    unclear: bool,
}

impl Names {
    /// Take the host of `[user@]host[:port]`.
    fn add(&mut self, authority: &[u8]) {
        let Some(host) = std::str::from_utf8(authority.trim_ascii())
            .ok()
            .and_then(host_of)
        else {
            self.unclear = true;
            return;
        };
        if self.found.as_ref().is_some_and(|found| *found != host) {
            self.unclear = true;
        }
        self.found = Some(host);
    }

    fn greeting(self) -> Greeting {
        if self.unclear {
            Greeting::Unreadable
        } else {
            Greeting::Complete(match self.found {
                Some(Host::Site(name)) => Some(name),
                Some(Host::NoSite) | None => None,
            })
        }
    }
}

/// `None` if it cannot be read.
fn host_of(authority: &str) -> Option<Host> {
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(bracketed) = host.strip_prefix('[') {
        let (address, _) = bracketed.split_once(']')?;
        return address.parse::<IpAddr>().ok().map(|_| Host::NoSite);
    }
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return Some(Host::NoSite);
    }
    let readable = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    host.bytes()
        .all(readable)
        .then(|| Host::Site(normalize_domain(host)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> Greeting {
        Greeting::Complete(Some(name.to_owned()))
    }

    #[test]
    fn the_host_line_names_the_site() {
        for request in [
            "GET / HTTP/1.1\r\nHost: Example.org\r\n\r\n",
            "GET / HTTP/1.1\r\nAccept: */*\r\nhOsT:example.org:80\r\n\r\nHost: other.test\r\n",
            "\r\n\r\nPOST /a?b=http://other.test/ HTTP/1.1\nHost : example.org.\nX: y\n\n",
            "GET http://example.org/path HTTP/1.1\r\nHost: example.org\r\n\r\n",
            "GET http://user@example.org:80?q HTTP/1.1\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n",
        ] {
            let request = request.as_bytes();
            assert_eq!(read_request_host(request), named("example.org"));
        }
    }

    #[test]
    fn it_waits_for_all_lines() {
        let request = b"GET / HTTP/1.1\r\nHost: example.org\r\nAccept: */*\r\n\r\n";
        for length in 0..request.len() {
            let read = read_request_host(&request[..length]);
            assert_eq!(read, Greeting::Incomplete, "{length}");
        }
    }

    #[test]
    fn a_request_that_is_unclear_about_the_site_is_unreadable() {
        for request in [
            "GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            "GET http://a.test/ HTTP/1.1\r\nHost: b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 192.0.2.1\r\nHost: b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.test\r\n b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost:\r\n b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.test, b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.test\0\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: \u{e9}.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [a.test]\r\n\r\n",
        ] {
            let read = read_request_host(request.as_bytes());
            assert_eq!(read, Greeting::Unreadable, "{request:?}");
        }
    }

    #[test]
    fn some_connections_name_no_site() {
        for start in [
            &b"GET / HTTP/1.0\r\n\r\n"[..],
            b"GET /\r\n",
            b"GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"\x13BitTorrent protocol",
            b"SSH-2.0-client\r\n",
            b"a-word-that-is-too-long-to-be-the-name-of-a-method",
        ] {
            assert_eq!(read_request_host(start), Greeting::Complete(None));
        }
    }
}
