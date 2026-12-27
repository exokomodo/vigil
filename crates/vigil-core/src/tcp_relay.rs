//! What a relay may do with a new TCP connection or UDP flow before the policy decides on it.

use std::net::{IpAddr, SocketAddr};

use crate::http_host::read_request_host;
use crate::quic::read_crypto_stream;
use crate::sni::{SniParseResult, extract_client_hello_sni, extract_handshake_sni};

/// The longest TLS greeting or HTTP head that a relay waits for: one full TLS record and its header.
pub const MAX_GREETING_BYTES: usize = 5 + 16_384;

/// What a relay does with a new TCP connection or UDP flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstStep {
    /// Refuse it, whatever the policy says.
    Refuse,
    /// Accept it from the app, read the TLS greeting and then have the policy decide. Connect only after that. Over UDP
    /// the greeting is that of QUIC, and anything else is refused.
    ReadGreeting,
    /// Have the policy decide on the address, its names and the port, and then connect. Before anything from the app is
    /// passed on, read it with [`read_first_bytes`] and have the policy decide on the name in it. The server may speak
    /// first.
    Decide,
}

/// What a relay does with a new TCP connection or UDP flow to `destination`.
///
/// Refused in any case are port 53, because nobody would check the DNS answers, and addresses that are not another
/// computer's: the relay would connect to the phone itself in the name of an app.
#[must_use]
pub fn first_step(destination: SocketAddr) -> FirstStep {
    if destination.port() == 0 || destination.port() == 53 || !is_other_computer(destination.ip()) {
        return FirstStep::Refuse;
    }
    if destination.port() == 443 {
        FirstStep::ReadGreeting
    } else {
        FirstStep::Decide
    }
}

/// Whether an address is on the internet, and not in a home network or another private one.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            // `100.64.0.0/10` is for the networks of providers, and for some private ones.
            is_other_computer(address)
                && !v4.is_private()
                && !(first == 100 && (64..128).contains(&second))
        }
        // `fec0::/10` is an old form of `fc00::/7`.
        IpAddr::V6(v6) => {
            is_other_computer(address)
                && !v6.is_unique_local()
                && v6.segments()[0] & 0xFFC0 != 0xFEC0
        }
    }
}

fn is_other_computer(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            !(v4.octets()[0] == 0
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.octets()[0] >= 240)
        }
        // `::/96` and `::ffff:0:0/96` hold IPv4 addresses, which would go around the check above.
        IpAddr::V6(v6) => {
            !(v6.segments()[..5] == [0; 5] || v6.is_multicast() || v6.is_unicast_link_local())
        }
    }
}

/// What the start of a connection says about the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Greeting {
    /// Wait for more bytes.
    Incomplete,
    /// All there is to read, with the site name if it has one.
    Complete(Option<String>),
    /// It cannot be read, is too long, or is unclear about the site. The connection has to end.
    Unreadable,
}

/// Read what an app sent first on a connection to any other port than 443.
///
/// What begins like a TLS greeting has to be one. On port 80 the `Host` line names the site. Anything else has no name.
#[must_use]
pub fn read_first_bytes(port: u16, received: &[u8]) -> Greeting {
    let read = match received.first() {
        None => Greeting::Incomplete,
        Some(0x16) => read_greeting(received),
        Some(_) if port == 80 => read_request_host(received),
        Some(_) => Greeting::Complete(None),
    };
    if read == Greeting::Incomplete && received.len() >= MAX_GREETING_BYTES {
        return Greeting::Unreadable;
    }
    read
}

/// Read what an app sent first on a connection to port 443, which has to be a TLS greeting.
#[must_use]
pub fn read_greeting(received: &[u8]) -> Greeting {
    match extract_client_hello_sni(received) {
        Ok(SniParseResult::Found(name)) => Greeting::Complete(Some(name)),
        Ok(SniParseResult::NoSni) => Greeting::Complete(None),
        Ok(SniParseResult::Incomplete) if received.len() < MAX_GREETING_BYTES => {
            Greeting::Incomplete
        }
        Ok(SniParseResult::Incomplete) | Err(_) => Greeting::Unreadable,
    }
}

/// Read what an app sent first in a UDP flow. `None` if it does not start as a QUIC connection does.
///
/// The greeting can need more than one datagram, so a relay passes all that it has so far. One that this cannot read,
/// such as of an unknown version of QUIC, is [`Greeting::Unreadable`].
#[must_use]
pub fn read_quic_greeting(datagrams: &[Vec<u8>]) -> Option<Greeting> {
    let Ok(stream) = read_crypto_stream(datagrams)? else {
        return Some(Greeting::Unreadable);
    };
    Some(match extract_handshake_sni(&stream) {
        Ok(SniParseResult::Found(name)) => Greeting::Complete(Some(name)),
        Ok(SniParseResult::NoSni) => Greeting::Complete(None),
        Ok(SniParseResult::Incomplete) if stream.len() < MAX_GREETING_BYTES => Greeting::Incomplete,
        Ok(SniParseResult::Incomplete) | Err(_) => Greeting::Unreadable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{build_test_quic_initial_packet, build_test_quic_initial_part};
    use crate::sni::{build_test_client_hello_handshake, wrap_tls_records};

    #[test]
    fn the_first_step_goes_by_address_and_port() {
        for (destination, step) in [
            ("192.0.2.1:443", FirstStep::ReadGreeting),
            ("[2001:db8::1]:443", FirstStep::ReadGreeting),
            ("192.0.2.1:80", FirstStep::Decide),
            ("192.0.2.1:8443", FirstStep::Decide),
            // A printer at home.
            ("192.168.1.9:631", FirstStep::Decide),
            ("[fd00::9]:631", FirstStep::Decide),
            ("192.0.2.1:53", FirstStep::Refuse),
            ("[2001:db8::1]:53", FirstStep::Refuse),
            ("192.0.2.1:0", FirstStep::Refuse),
            ("0.0.0.0:80", FirstStep::Refuse),
            ("0.1.2.3:80", FirstStep::Refuse),
            ("127.0.0.1:443", FirstStep::Refuse),
            ("127.9.9.9:80", FirstStep::Refuse),
            ("169.254.0.1:80", FirstStep::Refuse),
            ("224.0.0.1:80", FirstStep::Refuse),
            ("255.255.255.255:80", FirstStep::Refuse),
            ("[::]:80", FirstStep::Refuse),
            ("[::1]:443", FirstStep::Refuse),
            ("[::127.0.0.1]:80", FirstStep::Refuse),
            ("[::ffff:127.0.0.1]:80", FirstStep::Refuse),
            ("[::ffff:192.0.2.1]:443", FirstStep::Refuse),
            ("[fe80::1]:80", FirstStep::Refuse),
            ("[ff02::1]:80", FirstStep::Refuse),
        ] {
            let address = destination.parse().expect("address");
            assert_eq!(first_step(address), step, "{destination}");
        }
    }

    #[test]
    fn a_greeting_is_whole_incomplete_or_unreadable() {
        let greeting = |name| wrap_tls_records(&build_test_client_hello_handshake(name), 100);
        let named = greeting(Some("Example.org"));
        let name = Some("example.org".to_owned());
        assert_eq!(read_greeting(&named), Greeting::Complete(name));
        assert_eq!(read_greeting(&greeting(None)), Greeting::Complete(None));
        for length in 0..named.len() {
            assert_eq!(read_greeting(&named[..length]), Greeting::Incomplete);
        }

        assert_eq!(read_greeting(b"GET / HTTP/1.1"), Greeting::Unreadable);
        assert_eq!(read_greeting(&[0x15, 3, 1]), Greeting::Unreadable);
        // One that says it is longer than anyone may wait for.
        let mut long = vec![0x16, 3, 1, 0x48, 0, 1, 0, 0xFF, 0xFF];
        long.resize(MAX_GREETING_BYTES - 1, 0);
        assert_eq!(read_greeting(&long), Greeting::Incomplete);
        long.push(0);
        assert_eq!(read_greeting(&long), Greeting::Unreadable);
    }

    #[test]
    fn a_quic_greeting_is_read_from_all_its_datagrams() {
        const ID: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
        let hello = build_test_client_hello_handshake(Some("Example.org"));
        let (start, end) = hello.split_at(30);
        let first = build_test_quic_initial_part(start, 0, ID);
        let second = build_test_quic_initial_part(end, 30, ID);
        let named = Some(Greeting::Complete(Some("example.org".to_owned())));
        let read = |datagrams: &[&Vec<u8>]| {
            read_quic_greeting(&datagrams.iter().map(|&d| d.clone()).collect::<Vec<_>>())
        };

        assert_eq!(read(&[&first]), Some(Greeting::Incomplete));
        // In any order, sent twice, and with something else between.
        assert_eq!(read(&[&first, &second]), named);
        assert_eq!(read(&[&second]), Some(Greeting::Incomplete));
        assert_eq!(read(&[&second, &second, &first]), named);
        assert_eq!(read(&[&first, &vec![0x40; 60], &second]), named);
        // A part of another connection does not count.
        let other = build_test_quic_initial_part(end, 30, &[9; 8]);
        assert_eq!(read(&[&first, &other]), Some(Greeting::Incomplete));

        let unnamed = build_test_quic_initial_packet(None, ID);
        assert_eq!(read(&[&unnamed]), Some(Greeting::Complete(None)));
        let mut damaged = first.clone();
        *damaged.last_mut().expect("a byte") ^= 1;
        assert_eq!(read(&[&damaged]), Some(Greeting::Unreadable));
        let mut unknown_version = first.clone();
        unknown_version[1] = 0xFF;
        assert_eq!(read(&[&unknown_version]), Some(Greeting::Unreadable));
        let no_greeting = build_test_quic_initial_part(&[0xFF; 40], 0, ID);
        assert_eq!(read(&[&no_greeting]), Some(Greeting::Unreadable));

        assert_eq!(read(&[]), None);
        assert_eq!(read(&[&Vec::new()]), None);
        // The middle of a QUIC connection, and STUN.
        assert_eq!(read(&[&vec![0x40; 60]]), None);
        assert_eq!(read(&[&vec![0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]]), None);
        for length in 0..first.len() {
            let _ = read(&[&first[..length].to_vec(), &second]);
        }
    }

    #[test]
    fn a_name_is_read_on_every_port_and_the_host_line_on_80() {
        let named = Greeting::Complete(Some("example.org".to_owned()));
        let greeting =
            wrap_tls_records(&build_test_client_hello_handshake(Some("example.org")), 100);
        let request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        for port in [80, 8443, 5223] {
            assert_eq!(read_first_bytes(port, &greeting), named);
            assert_eq!(
                read_first_bytes(port, &greeting[..30]),
                Greeting::Incomplete
            );
            assert_eq!(read_first_bytes(port, &[]), Greeting::Incomplete);
            assert_eq!(
                read_first_bytes(port, &[0x16, 9, 9, 9, 9]),
                Greeting::Unreadable
            );
        }
        assert_eq!(read_first_bytes(80, request), named);
        assert_eq!(read_first_bytes(8080, request), Greeting::Complete(None));
        assert_eq!(read_first_bytes(25, b"EHLO"), Greeting::Complete(None));

        let mut endless = request[..20].to_vec();
        endless.resize(MAX_GREETING_BYTES, b'a');
        assert_eq!(read_first_bytes(80, &endless), Greeting::Unreadable);
    }

    #[test]
    fn home_and_private_networks_are_not_public() {
        for (address, public) in [
            ("192.0.2.1", true),
            ("100.63.0.1", true),
            ("100.128.0.1", true),
            ("172.32.0.1", true),
            ("2001:db8::1", true),
            ("10.0.0.1", false),
            ("172.16.0.1", false),
            ("192.168.1.1", false),
            ("100.64.0.1", false),
            ("100.127.255.255", false),
            ("127.0.0.1", false),
            ("169.254.1.1", false),
            ("fd00::1", false),
            ("fec0::1", false),
            ("fe80::1", false),
        ] {
            let parsed = address.parse().expect("address");
            assert_eq!(is_public(parsed), public, "{address}");
        }
    }
}
