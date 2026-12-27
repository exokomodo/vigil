//! UDP from an app to real sockets on this computer. The relay sends to no loopback address, so these need a network.

use std::net::{IpAddr, UdpSocket};

use super::*;
use crate::packet::{Ends, read_datagram, write_datagram};

pub fn ends(port: u16, destination: &str) -> Ends {
    let destination: SocketAddr = destination.parse().expect("address");
    let app = if destination.is_ipv4() {
        "198.18.0.2"
    } else {
        "fd00:7669:6769:6c::2"
    };
    Ends {
        app: SocketAddr::new(app.parse().expect("address"), port),
        destination,
    }
}

/// The packet in which an app sends `payload`.
pub fn from_app(ends: Ends, payload: &[u8]) -> Vec<u8> {
    let back = Ends {
        app: ends.destination,
        destination: ends.app,
    };
    write_datagram(back, payload, 65_535).expect("it fits")
}

fn outside() -> UdpSocket {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("socket");
    // This sends nothing.
    socket
        .connect("192.0.2.1:9")
        .expect("this test needs a network");
    let here = socket.local_addr().expect("address").ip();
    let socket = UdpSocket::bind((here, 0)).expect("socket");
    socket.set_read_timeout(Some(SOON)).expect("timeout");
    socket
}

fn to(server: &UdpSocket, port: u16) -> Ends {
    ends(port, &server.local_addr().expect("address").to_string())
}

fn take(server: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 2_000];
    let (length, from) = server.recv_from(&mut buffer).expect("a datagram");
    (buffer[..length].to_vec(), from)
}

/// Take two datagrams in any order. A firewall on this computer can change it.
fn take_both(server: &UdpSocket, one: &[u8], other: &[u8]) -> SocketAddr {
    let (first, from) = take(server);
    let received = HashSet::from([first, take(server).0]);
    assert_eq!(received, HashSet::from([one.to_vec(), other.to_vec()]));
    from
}

fn nothing_comes(server: &UdpSocket) {
    server.set_read_timeout(Some(NOT)).expect("timeout");
    assert!(server.recv_from(&mut [0; 100]).is_err());
    server.set_read_timeout(Some(SOON)).expect("timeout");
}

fn question(relay: &Relay) -> Question {
    relay.next_question(SOON).expect("a question")
}

fn until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + SOON;
    while !done() {
        assert!(Instant::now() < end, "did not happen: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The next packet for the apps, whose source and destination are those of an answer.
fn answer(relay: &Relay) -> (Ends, Vec<u8>) {
    let packet = relay.next_packet(SOON).expect("a packet");
    let datagram = read_datagram(&packet).expect("a datagram");
    let ends = Ends {
        app: datagram.ends.destination,
        destination: datagram.ends.app,
    };
    (ends, datagram.payload.to_vec())
}

fn start(limits: Limits) -> Arc<Relay> {
    relay_to(echo(), limits).0
}

#[test]
fn a_datagram_waits_for_the_decision_and_answers_come_back() {
    let relay = start(Limits::default());
    let server = outside();
    let ends = to(&server, 40_000);
    relay.packet_from_app(&from_app(ends, b"one"));
    relay.packet_from_app(&from_app(ends, b""));
    let asked = question(&relay);
    assert_eq!(asked.destination, ends.destination);
    assert_eq!(asked.transport, Transport::Udp);
    assert_eq!(asked.site_name, None);
    nothing_comes(&server);

    relay.answer(asked.connection, true);
    let from = take_both(&server, b"one", b"");
    relay.packet_from_app(&from_app(ends, b"two"));
    assert_eq!(take(&server), (b"two".to_vec(), from));
    for data in [&b"back"[..], b"", &[7; 1_372]] {
        server.send_to(data, from).expect("send");
        assert_eq!(answer(&relay), (ends, data.to_vec()));
    }
    // One byte more does not fit into the tunnel.
    server.send_to(&[7; 1_373], from).expect("send");
    server.send_to(b"last", from).expect("send");
    assert_eq!(answer(&relay).1, b"last");
    assert_eq!(relay.next_question(Duration::ZERO), None);
    assert_eq!((relay.status().open, relay.status().open_udp), (0, 1));
}

#[test]
fn packets_are_written_and_read_the_same_over_ipv4_and_ipv6() {
    for destination in ["192.0.2.1:3478", "[2001:db8::1]:3478"] {
        let ends = ends(40_000, destination);
        for payload in [&b""[..], b"odd", &[1; 500]] {
            let packet = from_app(ends, payload);
            let datagram = read_datagram(&packet).expect("a datagram");
            assert_eq!((datagram.ends, datagram.payload), (ends, payload));
            let mut damaged = packet.clone();
            damaged[20] ^= 1;
            assert_eq!(read_datagram(&damaged), None);
            assert_eq!(read_datagram(&packet[..packet.len() - 1]), None);
        }
    }
    // Part of a longer packet.
    let mut fragment = from_app(ends(40_000, "192.0.2.1:3478"), b"part");
    fragment[6] = 0x20;
    assert_eq!(read_datagram(&fragment), None);
}

#[test]
fn one_socket_serves_all_flows_of_an_app_and_takes_only_answers() {
    let relay = start(Limits::default());
    let questions = allow_all(&relay);
    let (first, second, stranger) = (outside(), outside(), outside());
    relay.packet_from_app(&from_app(to(&first, 40_000), b"a"));
    relay.packet_from_app(&from_app(to(&second, 40_000), b"b"));
    let from = take(&first).1;
    // So a server can tell an app where others reach it.
    assert_eq!(take(&second).1, from);
    relay.packet_from_app(&from_app(to(&first, 40_001), b"c"));
    assert_ne!(take(&first).1, from);
    assert_eq!(questions.try_iter().count(), 3);

    stranger.send_to(b"let me in", from).expect("send");
    second.send_to(b"answer", from).expect("send");
    assert_eq!(
        answer(&relay),
        (to(&second, 40_000), b"answer".to_vec()),
        "the first packet is not that of the stranger"
    );
}

#[test]
fn a_refused_flow_stays_refused_until_it_is_allowed() {
    let limits = Limits {
        udp_refused: Duration::from_millis(300),
        ..Limits::default()
    };
    let relay = start(limits);
    let server = outside();
    let ends = to(&server, 40_000);
    relay.packet_from_app(&from_app(ends, b"one"));
    let asked = question(&relay).connection;
    relay.answer(asked, false);
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(50));
        relay.packet_from_app(&from_app(ends, b"again"));
    }
    assert_eq!(relay.next_question(Duration::ZERO), None, "asked once");
    // A grant came.
    relay.recheck();
    assert_eq!(question(&relay).connection, asked);
    relay.answer(asked, true);
    until("an open flow", || {
        relay.packet_from_app(&from_app(ends, b"now"));
        server.set_read_timeout(Some(NOT)).expect("timeout");
        server.recv_from(&mut [0; 100]).is_ok()
    });

    // Refused once more, it is forgotten when the app gives up.
    relay.recheck();
    relay.answer(question(&relay).connection, false);
    until("no flow", || relay.status().open_udp == 0);
}

#[test]
fn an_open_flow_ends_when_it_is_no_longer_allowed_or_nobody_decides() {
    for answer_no in [true, false] {
        let limits = Limits {
            decision: Duration::from_millis(300),
            ..Limits::default()
        };
        let relay = start(limits);
        let server = outside();
        let ends = to(&server, 40_000);
        relay.packet_from_app(&from_app(ends, b"one"));
        relay.answer(question(&relay).connection, true);
        let from = take(&server).1;
        relay.recheck();
        let asked = question(&relay);
        // It goes on until the answer.
        relay.packet_from_app(&from_app(ends, b"two"));
        assert_eq!(take(&server).0, b"two");
        if answer_no {
            relay.answer(asked.connection, false);
        }
        until("the end of the question", || {
            relay.question(asked.connection).is_none()
        });
        thread::sleep(NOT);
        assert_eq!(relay.status().undecided, u64::from(!answer_no));
        relay.packet_from_app(&from_app(ends, b"three"));
        // The socket is closed, so this may fail.
        let _ = server.send_to(b"back", from);
        nothing_comes(&server);
        assert_eq!(relay.next_packet(Duration::ZERO), None);
    }
}

#[test]
fn quic_waits_for_its_whole_greeting() {
    let relay = start(Limits::default());
    let server = outside();
    let ends = to(&server, 40_000);
    let hello = build_test_client_hello_handshake(Some("example.org"));
    let (start, end) = hello.split_at(40);
    let first = build_test_quic_initial_part(start, 0, &[1; 8]);
    let second = build_test_quic_initial_part(end, 40, &[1; 8]);
    relay.packet_from_app(&from_app(ends, &first));
    assert_eq!(relay.next_question(NOT), None);
    relay.packet_from_app(&from_app(ends, &second));
    let asked = question(&relay);
    assert_eq!(asked.transport, Transport::Quic);
    assert_eq!(asked.site_name.as_deref(), Some("example.org"));
    nothing_comes(&server);
    relay.answer(asked.connection, true);
    take_both(&server, &first, &second);
    // The name stays when it is decided on again.
    relay.recheck();
    assert_eq!(question(&relay), asked);
}

#[test]
fn on_port_443_only_quic_with_a_readable_greeting_gets_out() {
    let limits = Limits {
        greeting: Duration::from_millis(300),
        ..Limits::default()
    };
    let relay = start(limits);
    let mut unknown_version = build_test_quic_initial_packet(Some("example.org"), &[1; 8]);
    unknown_version[1] = 0xFF;
    let middle = vec![0x40; 60];
    for (port, payload, transport) in [
        (40_000, unknown_version, Transport::Quic),
        (40_001, middle, Transport::Udp),
    ] {
        relay.packet_from_app(&from_app(ends(port, "192.0.2.1:443"), &payload));
        // The caller hears of it, but cannot allow it.
        let asked = question(&relay);
        assert_eq!((asked.transport, asked.site_name), (transport, None));
        relay.answer(asked.connection, true);
    }
    until("both", || relay.status().open_udp == 2);
    relay.recheck();
    for _ in 0..2 {
        relay.answer(question(&relay).connection, true);
    }
    thread::sleep(NOT);
    assert_eq!(relay.next_question(Duration::ZERO), None);

    let part = build_test_quic_initial_part(&[1, 0, 1, 0], 0, &[1; 8]);
    relay.packet_from_app(&from_app(ends(40_002, "192.0.2.1:443"), &part));
    until("the third", || relay.status().open_udp == 3);
    until("its end", || relay.status().open_udp == 2);
    assert_eq!(relay.next_question(Duration::ZERO), None);
}

#[test]
fn some_destinations_get_nothing_and_nobody_is_asked() {
    let relay = start(Limits::default());
    for destination in [
        "192.0.2.1:53",
        "[2001:db8::1]:53",
        "127.0.0.1:3478",
        "[::1]:3478",
        "224.0.0.251:5353",
        "255.255.255.255:67",
        "[ff02::fb]:5353",
        "198.18.0.1:853",
    ] {
        relay.packet_from_app(&from_app(ends(40_000, destination), b"x"));
    }
    assert_eq!(relay.next_question(NOT), None);
    assert_eq!(relay.status().open_udp, 0);

    // Allowed, but the way there leads back into the tunnel, or there is none.
    for destination in ["203.0.113.1:3478", "[2001:db8:dead::1]:3478"] {
        relay.packet_from_app(&from_app(ends(40_000, destination), b"x"));
        relay.answer(question(&relay).connection, true);
        until("no flow", || relay.status().open_udp == 0);
    }
}

#[test]
fn flows_over_the_limit_are_dropped_and_old_ones_make_room() {
    let limits = Limits {
        udp_flows: 10,
        udp_idle: Duration::from_secs(2),
        ..Limits::default()
    };
    let relay = start(limits);
    let questions = allow_all(&relay);
    let server = outside();
    for port in 0..15 {
        relay.packet_from_app(&from_app(to(&server, 40_000 + port), b"x"));
    }
    for _ in 0..10 {
        take(&server);
    }
    nothing_comes(&server);
    assert_eq!(questions.try_iter().count(), 10);
    assert_eq!(relay.status().over_limit, 5);
    until("room", || relay.status().open_udp == 0);
    relay.packet_from_app(&from_app(to(&server, 40_014), b"later"));
    assert_eq!(take(&server).0, b"later");
}

#[test]
fn what_waits_for_a_decision_is_bounded() {
    let relay = start(Limits::default());
    let server = outside();
    // By their number, and by their bytes. The system may not take all large ones at once.
    for (port, payload, least, most) in
        [(40_000, &[1; 1][..], 16, 16), (40_001, &[1; 1_372], 1, 11)]
    {
        for _ in 0..100 {
            relay.packet_from_app(&from_app(to(&server, port), payload));
        }
        let asked = question(&relay).connection;
        // The relay took all of them.
        thread::sleep(NOT);
        relay.answer(asked, true);
        for _ in 0..least {
            take(&server);
        }
        server.set_read_timeout(Some(NOT)).expect("timeout");
        let more = (0..100).take_while(|_| server.recv_from(&mut [0; 2_000]).is_ok());
        let received = least + more.count();
        assert!(received <= most, "{received}");
        server.set_read_timeout(Some(SOON)).expect("timeout");
    }
}

#[test]
fn after_an_error_inside_flows_are_decided_on_afresh() {
    let relay = start(Limits::default());
    let server = outside();
    let ends = to(&server, 40_000);
    relay.packet_from_app(&from_app(ends, b"one"));
    let asked = question(&relay).connection;
    relay.answer(asked, true);
    take(&server);
    relay.shared.panic_next.store(true, Ordering::Relaxed);
    relay.recheck();
    until("a new start", || relay.status().restarts == 1);
    relay.packet_from_app(&from_app(ends, b"two"));
    let again = question(&relay).connection;
    assert_ne!(again, asked);
    nothing_comes(&server);
    relay.answer(again, true);
    assert_eq!(take(&server).0, b"two");
}

#[test]
fn a_flow_has_the_names_of_its_address_and_public_ones_without_are_counted() {
    let relay = start(Limits::default());
    let server = outside();
    let IpAddr::V4(here) = server.local_addr().expect("address").ip() else {
        unreachable!("it is an IPv4 socket")
    };
    let open = |port| {
        relay.packet_from_app(&from_app(to(&server, port), b"x"));
        let asked = question(&relay);
        relay.answer(asked.connection, true);
        take(&server);
        until("the count", || relay.status().open_udp > 0);
        (asked.address_names, relay.status().unnamed_udp)
    };
    let counted = u64::from(vigil_core::is_public(here.into()));
    assert_eq!(open(40_000), (vec![], counted));

    let answer = dns_answer("a.test", here.octets());
    relay.remember_names(&answer).expect("readable");
    assert_eq!(open(40_001), (vec!["a.test".to_owned()], counted));
    assert_eq!(relay.status().unnamed, 0, "that is for TCP");

    relay.packet_from_app(&from_app(to(&server, 40_002), b"x"));
    relay.answer(question(&relay).connection, false);
    until("the refusal", || relay.status().open_udp == 3);
    assert_eq!(relay.status().unnamed_udp, counted);
}

#[test]
fn a_quic_greeting_that_cannot_be_read_is_refused_on_every_port() {
    let relay = start(Limits::default());
    let server = outside();
    let mut damaged = build_test_quic_initial_packet(Some("example.org"), &[1; 8]);
    *damaged.last_mut().expect("a byte") ^= 1;
    relay.packet_from_app(&from_app(to(&server, 40_000), &damaged));
    let asked = question(&relay);
    assert_eq!((asked.transport, asked.site_name), (Transport::Quic, None));
    relay.answer(asked.connection, true);
    nothing_comes(&server);
}
