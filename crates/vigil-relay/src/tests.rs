//! The relay between a phone, which is a second TCP stack behind a link that can go wrong, and real servers on this
//! computer.

use std::cell::Cell;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use vigil_core::{
    CLASS_IN, DnsMessage, DnsRecord, TYPE_A, build_query, build_test_client_hello_handshake,
    build_test_quic_initial_packet, build_test_quic_initial_part, wrap_tls_records,
};

use crate::engine::{Outside, leads_there};
use crate::{Limits, Question, Relay, Transport};

mod udp;

const SOON: Duration = Duration::from_secs(20);
const NOT: Duration = Duration::from_millis(150);

/// Pseudo-random numbers that are the same in each run.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.next().is_multiple_of(count)
    }
}

/// What goes wrong on the way, each for one packet in so many. 0 is never.
#[derive(Clone, Copy, Default)]
struct Trouble {
    lost: u64,
    twice: u64,
    late: u64,
}

struct Wire {
    trouble: Trouble,
    dice: Dice,
    /// Kept back, to come after a later one.
    late: Vec<Vec<u8>>,
    /// How many of the next segments with a FIN get lost.
    lose_fins: u32,
}

impl Wire {
    fn new(trouble: Trouble, seed: u64) -> Self {
        Self {
            trouble,
            dice: Dice(seed),
            late: Vec::new(),
            lose_fins: 0,
        }
    }

    fn carry(&mut self, packet: Vec<u8>, mut deliver: impl FnMut(Vec<u8>)) {
        // The flags of a segment without options in its IPv4 header.
        if self.lose_fins > 0 && packet[33] & 1 != 0 {
            self.lose_fins -= 1;
            return;
        }
        let mut hits = |rate| rate != 0 && self.dice.one_in(rate);
        if hits(self.trouble.lost) {
            return;
        }
        if hits(self.trouble.late) {
            self.late.push(packet);
            return;
        }
        if hits(self.trouble.twice) {
            deliver(packet.clone());
        }
        deliver(packet);
        self.late.drain(..).for_each(deliver);
    }
}

struct PhoneLink<'a> {
    relay: &'a Relay,
    out: &'a mut Wire,
    received: Vec<Vec<u8>>,
}

struct In(Vec<u8>);
struct Out<'a, 'b>(&'a mut PhoneLink<'b>);

impl RxToken for In {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Out<'_, '_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut packet = vec![0; length];
        let result = write(&mut packet);
        let relay = self.0.relay;
        self.0
            .out
            .carry(packet, |packet| relay.packet_from_app(&packet));
        result
    }
}

impl<'b> Device for PhoneLink<'b> {
    type RxToken<'t>
        = In
    where
        Self: 't;
    type TxToken<'t>
        = Out<'t, 'b>
    where
        Self: 't;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(In, Out<'_, 'b>)> {
        let packet = (!self.received.is_empty()).then(|| self.received.remove(0))?;
        Some((In(packet), Out(self)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Out<'_, 'b>> {
        Some(Out(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1_400;
        capabilities
    }
}

/// The apps of a phone.
struct Phone {
    relay: Arc<Relay>,
    interface: Interface,
    sockets: SocketSet<'static>,
    start: Instant,
    out: Wire,
    back: Wire,
    next_port: u16,
}

impl Phone {
    fn new(relay: &Arc<Relay>, trouble: Trouble) -> Self {
        let mut out = Wire::new(trouble, 0x1234_5678_9ABC);
        let mut link = PhoneLink {
            relay,
            out: &mut out,
            received: Vec::new(),
        };
        let mut interface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut link,
            smoltcp::time::Instant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            for address in [
                IpCidr::new(IpAddress::v4(198, 18, 0, 2), 32),
                IpCidr::new("fd00:7669:6769:6c::2".parse().expect("address"), 128),
            ] {
                addresses.push(address).expect("room");
            }
        });
        let routes = interface.routes_mut();
        routes
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1))
            .expect("room");
        routes
            .add_default_ipv6_route(
                "fd00:7669:6769:6c::1"
                    .parse::<Ipv6Address>()
                    .expect("address"),
            )
            .expect("room");
        Self {
            relay: Arc::clone(relay),
            interface,
            sockets: SocketSet::new(Vec::new()),
            start: Instant::now(),
            out,
            back: Wire::new(trouble, 0xCBA9_8765_4321),
            next_port: 40_000,
        }
    }

    fn connect(&mut self, destination: &str) -> SocketHandle {
        let destination: SocketAddr = destination.parse().expect("address");
        let buffer = || SocketBuffer::new(vec![0; 65_536]);
        let mut socket = Socket::new(buffer(), buffer());
        self.next_port += 1;
        socket
            .connect(self.interface.context(), destination, self.next_port)
            .expect("connect");
        self.sockets.add(socket)
    }

    fn socket(&mut self, handle: SocketHandle) -> &mut Socket<'static> {
        self.sockets.get_mut(handle)
    }

    fn step(&mut self) {
        let mut received = Vec::new();
        let mut timeout = Duration::from_millis(1);
        while let Some(packet) = self.relay.next_packet(timeout) {
            self.back.carry(packet, |packet| received.push(packet));
            timeout = Duration::ZERO;
        }
        let mut link = PhoneLink {
            relay: &self.relay,
            out: &mut self.out,
            received,
        };
        let now = i64::try_from(self.start.elapsed().as_micros()).expect("time");
        self.interface.poll(
            smoltcp::time::Instant::from_micros(now),
            &mut link,
            &mut self.sockets,
        );
    }

    /// Run until `done`, or fail.
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let end = Instant::now() + SOON;
        while !done(self) {
            assert!(Instant::now() < end, "did not happen: {what}");
            self.step();
        }
    }

    fn run_for(&mut self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            self.step();
        }
    }

    fn until_reset(&mut self, handle: SocketHandle) {
        self.until("a reset", |phone| {
            phone.socket(handle).state() == State::Closed
        });
    }

    fn until_state(&mut self, handle: SocketHandle, state: State) {
        self.until("a state", |phone| phone.socket(handle).state() == state);
    }

    /// Send `data`, close, and read what comes back until the server closes.
    fn exchange(&mut self, handle: SocketHandle, data: &[u8]) -> Vec<u8> {
        let mut sent = 0;
        let mut received = Vec::new();
        self.until("the whole exchange", |phone| {
            let socket = phone.socket(handle);
            if sent < data.len() && socket.can_send() {
                sent += socket.send_slice(&data[sent..]).expect("send");
                if sent == data.len() {
                    socket.close();
                }
            }
            read_all(socket, &mut received);
            sent == data.len() && !socket.may_recv() && socket.state() != State::SynSent
        });
        received
    }
}

fn read_all(socket: &mut Socket<'_>, into: &mut Vec<u8>) {
    while socket.can_recv() {
        socket
            .recv(|bytes| {
                into.extend_from_slice(bytes);
                (bytes.len(), ())
            })
            .expect("receive");
    }
}

/// A relay whose connections all go to `server`, and how many it opened.
fn relay_to(server: SocketAddr, limits: Limits) -> (Arc<Relay>, Arc<AtomicUsize>) {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let relay = Relay::start_with(
        limits,
        Outside {
            connect: Box::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                mio::net::TcpStream::connect(server)
            }),
            // `2001:db8:dead::/48` is where no way leads, and the ways to `203.0.113.0/24` and `2001:db8:cafe::/48` lead
            // back into the tunnel.
            way_to: |to| {
                let to = to.ip().to_string();
                let from = if to.starts_with("2001:db8:dead:") {
                    return None;
                } else if to.starts_with("203.0.113.") {
                    "198.18.0.2"
                } else if to.starts_with("2001:db8:cafe:") {
                    "fd00:7669:6769:6c::2"
                } else {
                    "192.0.2.200"
                };
                Some(from.parse().expect("address"))
            },
            tunnel: vec!["198.18.0.1".parse().expect("address")],
        },
    );
    (Arc::new(relay.expect("relay")), opened)
}

/// Answers every question with yes, and keeps them.
fn allow_all(relay: &Arc<Relay>) -> mpsc::Receiver<Question> {
    answer_with(relay, |_| Some(true))
}

fn answer_with(
    relay: &Arc<Relay>,
    decide: impl Fn(&Question) -> Option<bool> + Send + 'static,
) -> mpsc::Receiver<Question> {
    let relay = Arc::downgrade(relay);
    let (seen, questions) = mpsc::channel();
    thread::spawn(move || {
        while let Some(relay) = relay.upgrade() {
            if let Some(question) = relay.next_question(Duration::from_millis(20)) {
                let _ = seen.send(question.clone());
                if let Some(allowed) = decide(&question) {
                    relay.answer(question.connection, allowed);
                }
            }
        }
    });
    questions
}

/// Runs `serve` for each connection.
fn server(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let serve = Arc::clone(&serve);
            thread::spawn(move || serve(stream));
        }
    });
    address
}

fn echo() -> SocketAddr {
    server(|mut stream| {
        let mut copy = stream.try_clone().expect("clone");
        let _ = std::io::copy(&mut stream, &mut copy);
        let _ = stream.shutdown(Shutdown::Write);
    })
}

/// A TLS greeting for `name`, or without a name, in more than one record.
fn greeting(name: Option<&str>) -> Vec<u8> {
    wrap_tls_records(&build_test_client_hello_handshake(name), 40)
}

fn bytes(length: usize) -> Vec<u8> {
    let mut dice = Dice(99);
    (0..length).map(|_| dice.next().to_le_bytes()[0]).collect()
}

#[test]
fn a_connection_to_443_waits_for_its_greeting_and_the_decision() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:443");
    phone.until_state(app, State::Established);
    let hello = greeting(Some("Example.org"));
    phone.socket(app).send_slice(&hello[..60]).expect("send");
    phone.run_for(NOT);
    assert_eq!(relay.next_question(Duration::ZERO), None);

    phone.socket(app).send_slice(&hello[60..]).expect("send");
    let mut asked = None;
    phone.until("a question", |phone| {
        asked = phone.relay.next_question(Duration::ZERO);
        asked.is_some()
    });
    let asked = asked.expect("question");
    assert_eq!(asked.site_name.as_deref(), Some("example.org"));
    assert_eq!(asked.destination, "192.0.2.1:443".parse().expect("address"));
    phone.run_for(NOT);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert_eq!(relay.question(asked.connection), Some(asked.clone()));

    assert!(relay.answer(asked.connection, true));
    assert!(!relay.answer(asked.connection, true), "answered already");
    let received = phone.exchange(app, b"more");
    assert_eq!(received, [&hello[..], b"more"].concat());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[test]
fn without_a_yes_there_is_no_connection() {
    let limits = Limits {
        greeting: Duration::from_millis(300),
        decision: Duration::from_millis(300),
        ..Limits::default()
    };
    let (relay, opened) = relay_to(echo(), limits);
    let mut phone = Phone::new(&relay, Trouble::default());
    let questions = answer_with(&relay, |question| {
        (question.site_name.as_deref() != Some("nobody-answers.test")).then_some(false)
    });

    let blocked = greeting(Some("blocked.test"));
    let undecided = greeting(Some("nobody-answers.test"));
    // A length that no record may have, a greeting without an end, and one that never ends.
    let mut too_long = vec![0x16, 3, 1, 0x3F, 0xFF, 1, 0, 0xFF, 0xFF];
    too_long.resize(20_000, 0);
    let cases: [(&str, &[u8]); 6] = [
        ("blocked", &blocked),
        ("undecided", &undecided),
        ("silent", &[]),
        ("cut", &blocked[..60]),
        ("no TLS", b"GET / HTTP/1.1\r\n\r\n"),
        ("too long", &too_long),
    ];
    for (name, first) in cases {
        let app = phone.connect("192.0.2.1:443");
        phone.until_state(app, State::Established);
        if !first.is_empty() {
            phone.socket(app).send_slice(first).expect(name);
        }
        phone.until_reset(app);
    }
    // The app ends it before the greeting is whole.
    let app = phone.connect("192.0.2.1:443");
    phone.until_state(app, State::Established);
    phone.socket(app).send_slice(&blocked[..50]).expect("send");
    phone.socket(app).close();
    phone.until_reset(app);

    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert_eq!(questions.try_iter().count(), 2);
    assert_eq!(relay.status().undecided, 1);
    phone.until("no connection", |phone| phone.relay.status().open == 0);
}

#[test]
fn a_greeting_without_a_name_is_asked_about_too() {
    let (relay, _) = relay_to(echo(), Limits::default());
    let questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:443");
    let hello = greeting(None);
    assert_eq!(phone.exchange(app, &hello), hello);
    assert_eq!(questions.recv().expect("question").site_name, None);
}

#[test]
fn on_other_ports_the_app_waits_until_the_server_answers() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("[2001:db8::1]:8080");
    let mut asked = None;
    phone.until("a question", |phone| {
        asked = phone.relay.next_question(Duration::ZERO);
        asked.is_some()
    });
    phone.run_for(NOT);
    assert_eq!(phone.socket(app).state(), State::SynSent);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    let asked = asked.expect("question");
    assert_eq!(asked.site_name, None);
    assert_eq!(asked.destination.port(), 8080);
    relay.answer(asked.connection, true);
    assert_eq!(phone.exchange(app, b"GET /"), b"GET /");

    // Nobody listens there.
    let gone = TcpListener::bind("127.0.0.1:0").expect("bind").local_addr();
    let (relay, _) = relay_to(gone.expect("address"), Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    phone.until_reset(app);
}

/// Keeps what each connection sent, and says `first` before that.
fn listener(first: &'static [u8]) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let received = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&received);
    let address = server(move |mut stream| {
        stream.write_all(first).expect("write");
        let mut buffer = [0; 1_024];
        while let Ok(length @ 1..) = stream.read(&mut buffer) {
            let mut kept = kept.lock().expect("lock");
            kept.extend_from_slice(&buffer[..length]);
        }
    });
    (address, received)
}

fn next_question(phone: &mut Phone) -> Question {
    let mut asked = None;
    phone.until("a question", |phone| {
        asked = phone.relay.next_question(Duration::ZERO);
        asked.is_some()
    });
    asked.expect("question")
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: Example.org\r\n\r\n";

#[test]
fn the_name_is_decided_on_at_every_port_before_the_server_gets_a_byte() {
    let hello = greeting(Some("Example.org"));
    for (destination, first) in [
        ("192.0.2.1:80", REQUEST),
        ("192.0.2.1:80", &hello),
        ("[2001:db8::1]:8443", &hello),
    ] {
        for allowed in [true, false] {
            let (server, received) = listener(b"");
            let (relay, _) = relay_to(server, Limits::default());
            let mut phone = Phone::new(&relay, Trouble::default());
            let app = phone.connect(destination);
            let asked = next_question(&mut phone);
            assert_eq!(asked.site_name, None);
            relay.answer(asked.connection, true);
            phone.until_state(app, State::Established);
            let (start, rest) = first.split_at(20);
            phone.socket(app).send_slice(start).expect("send");
            phone.run_for(NOT);
            assert_eq!(relay.next_question(Duration::ZERO), None);
            phone.socket(app).send_slice(rest).expect("send");
            let asked = next_question(&mut phone);
            assert_eq!(asked.site_name.as_deref(), Some("example.org"));
            phone.run_for(NOT);
            assert_eq!(received.lock().expect("lock").len(), 0);
            relay.answer(asked.connection, allowed);
            if allowed {
                phone.until("all of it", |_| {
                    received.lock().expect("lock").len() == first.len()
                });
            } else {
                phone.until_reset(app);
                phone.run_for(NOT);
                assert_eq!(received.lock().expect("lock").len(), 0);
            }
        }
    }
}

#[test]
fn a_server_that_speaks_first_is_heard_at_once() {
    let (server, received) = listener(b"220 ready");
    let (relay, _) = relay_to(server, Limits::default());
    let questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:25");
    let mut heard = Vec::new();
    phone.until("the server", |phone| {
        read_all(phone.socket(app), &mut heard);
        heard == b"220 ready"
    });
    phone.socket(app).send_slice(b"EHLO me").expect("send");
    phone.until("the app", |_| *received.lock().expect("lock") == b"EHLO me");
    assert_eq!(questions.try_iter().count(), 1);
}

#[test]
fn an_unclear_start_ends_the_connection_and_the_server_gets_nothing() {
    let limits = Limits {
        greeting: Duration::from_millis(300),
        ..Limits::default()
    };
    let (server, received) = listener(b"");
    let (relay, _) = relay_to(server, limits);
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let hello = greeting(Some("example.org"));
    let two = b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n";
    let mut long = b"GET /".to_vec();
    long.resize(20_000, b'a');
    for (destination, first) in [
        ("192.0.2.1:80", &two[..]),
        ("192.0.2.1:80", &REQUEST[..30]),
        ("192.0.2.1:80", &long),
        ("192.0.2.1:993", &hello[..60]),
    ] {
        for ends in [false, true] {
            let app = phone.connect(destination);
            phone.until_state(app, State::Established);
            phone.socket(app).send_slice(first).expect("send");
            if ends {
                phone.socket(app).close();
            }
            phone.until_reset(app);
        }
    }
    assert_eq!(received.lock().expect("lock").len(), 0);
    // Each is counted once, whether it was unclear, came in part or came too late.
    assert_eq!(relay.status().unreadable, 8);
    // One that says nothing waits for the server, and may end.
    let app = phone.connect("192.0.2.1:80");
    phone.until_state(app, State::Established);
    phone.run_for(limits.greeting * 2);
    assert_eq!(phone.socket(app).state(), State::Established);
    phone.socket(app).close();
    phone.until("its end", |phone| phone.relay.status().open == 0);
}

#[test]
fn a_greeting_to_443_that_cannot_be_read_is_counted_once() {
    let limits = Limits {
        greeting: Duration::from_millis(300),
        ..Limits::default()
    };
    let (relay, _) = relay_to(echo(), limits);
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let hello = greeting(Some("example.org"));
    for (destination, sent, ends, counted) in [
        ("192.0.2.1:443", &b"SSH-2.0-x"[..], false, 1),
        ("192.0.2.1:443", &hello[..60], false, 2),
        ("192.0.2.1:443", &hello[..60], true, 3),
        // Opened ahead of time and not used, as browsers do.
        ("192.0.2.1:443", b"", false, 3),
        ("192.0.2.1:443", b"", true, 3),
        // At home.
        ("192.168.1.9:443", b"SSH-2.0-x", false, 3),
    ] {
        let app = phone.connect(destination);
        phone.until_state(app, State::Established);
        if !sent.is_empty() {
            phone.socket(app).send_slice(sent).expect("send");
        }
        if ends {
            phone.socket(app).close();
        }
        phone.until_reset(app);
        phone.run_for(NOT);
        assert_eq!(relay.status().unreadable, counted);
    }
    assert_eq!(relay.status().unnamed, 0);
}

#[test]
fn a_change_while_the_name_is_decided_on_asks_again_with_the_name() {
    let (server, received) = listener(b"");
    let (relay, _) = relay_to(server, Limits::default());
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    let asked = next_question(&mut phone);
    relay.answer(asked.connection, true);
    phone.until_state(app, State::Established);
    // This one is asked before the name is there, so its answer lets nothing through.
    relay.recheck();
    let without = next_question(&mut phone);
    assert_eq!(without.site_name, None);
    phone.socket(app).send_slice(REQUEST).expect("send");
    phone.run_for(NOT);
    relay.answer(without.connection, true);
    let with = next_question(&mut phone);
    assert_eq!(with.site_name.as_deref(), Some("example.org"));
    phone.run_for(NOT);
    assert_eq!(received.lock().expect("lock").len(), 0);
    relay.answer(with.connection, false);
    phone.until_reset(app);
}

/// An answer for `name` with one address.
fn dns_answer(name: &str, address: [u8; 4]) -> DnsMessage {
    let query = build_query(1, name, TYPE_A).expect("query");
    let mut answer = DnsMessage::parse(&query).expect("readable");
    answer.answers.push(DnsRecord {
        name: name.to_owned(),
        rtype: TYPE_A,
        rclass: CLASS_IN,
        ttl: 60,
        rdata: address.to_vec(),
    });
    answer
}

#[test]
fn a_question_has_the_names_of_the_address_and_public_ones_without_are_counted() {
    let (relay, _) = relay_to(echo(), Limits::default());
    let mut phone = Phone::new(&relay, Trouble::default());
    for name in ["a.test", "b.test"] {
        let answer = dns_answer(name, [192, 0, 2, 1]);
        relay.remember_names(&answer).expect("readable");
    }
    // The memory is not lost with the connections.
    relay.shared.panic_next.store(true, Ordering::Relaxed);
    relay.recheck();
    phone.until("a restart", |phone| phone.relay.status().restarts == 1);

    let mut open = |destination: &str, allowed| {
        let app = phone.connect(destination);
        if destination.ends_with(":443") {
            phone.until_state(app, State::Established);
            phone.socket(app).send_slice(&greeting(None)).expect("send");
        }
        let asked = next_question(&mut phone);
        relay.answer(asked.connection, allowed);
        if allowed {
            phone.until_state(app, State::Established);
            // The same connection counts once.
            relay.recheck();
            let again = next_question(&mut phone);
            assert_eq!(again.address_names, asked.address_names);
            relay.answer(again.connection, true);
            phone.run_for(NOT);
            phone.socket(app).abort();
            phone.until("its end", |phone| phone.relay.status().open == 0);
        } else {
            phone.until_reset(app);
        }
        (asked.address_names, relay.status().unnamed)
    };
    let both = vec!["a.test".to_owned(), "b.test".to_owned()];
    assert_eq!(open("192.0.2.1:25", true), (both.clone(), 0));
    assert_eq!(open("192.0.2.1:443", true), (both, 0));
    assert_eq!(open("192.0.2.2:25", false), (vec![], 0));
    assert_eq!(open("192.0.2.2:25", true), (vec![], 1));
    assert_eq!(open("192.0.2.2:443", true), (vec![], 2));
    assert_eq!(open("192.168.1.9:631", true), (vec![], 2));
}

#[test]
fn some_destinations_are_refused_without_a_question() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    for destination in [
        "192.0.2.1:53",
        // Android tries DNS over TLS there by itself.
        "198.18.0.1:853",
        "[2001:db8::1]:53",
        "127.0.0.1:80",
        // The app then tries its other addresses.
        "[2001:db8:dead::1]:443",
        "169.254.1.1:80",
        "[fe80::1]:80",
        "[::ffff:192.0.2.1]:80",
    ] {
        let app = phone.connect(destination);
        phone.until_reset(app);
    }
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert_eq!(questions.try_iter().count(), 0);
}

#[test]
fn the_relay_opens_nothing_that_would_go_back_into_the_tunnel() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    for destination in [
        "203.0.113.1:443",
        "203.0.113.1:80",
        "[2001:db8:cafe::1]:443",
        "[2001:db8:cafe::1]:80",
    ] {
        let app = phone.connect(destination);
        phone.until_reset(app);
    }
    assert_eq!(opened.load(Ordering::SeqCst), 0);
}

#[test]
fn a_local_ipv6_address_leads_to_no_public_one() {
    for (from, destination, leads) in [
        ("2001:db8::2", "2001:db8:1::1", true),
        ("2001:db8::2", "fd00::1", true),
        ("fd00::2", "fd00::1", true),
        ("fd00::2", "2001:db8:1::1", false),
        ("fec0::2", "2001:db8:1::1", false),
        ("fe80::2", "2001:db8:1::1", false),
        ("192.168.1.2", "192.0.2.1", true),
    ] {
        let parse = |address: &str| address.parse().expect("address");
        let result = leads_there(parse(from), parse(destination));
        assert_eq!(result, leads, "{from} to {destination}");
    }
}

#[test]
fn data_arrives_whole_over_a_bad_link_in_both_directions() {
    let trouble = Trouble {
        lost: 40,
        twice: 30,
        late: 30,
    };
    let (relay, _) = relay_to(echo(), Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, trouble);
    let app = phone.connect("192.0.2.1:443");
    let data = [greeting(Some("example.org")), bytes(120_000)].concat();
    // The app closes only after the last answer. The `smoltcp` 0.14 that plays the phone here does not send a lost FIN
    // again if it gets three equal acknowledgements while only the FIN is unanswered. A real phone does.
    let (mut sent, mut received) = (0, Vec::new());
    phone.until("all of the data", |phone| {
        let socket = phone.socket(app);
        if sent < data.len() && socket.can_send() {
            sent += socket.send_slice(&data[sent..]).expect("send");
        }
        read_all(socket, &mut received);
        received.len() >= data.len() && socket.send_queue() == 0
    });
    assert!(received == data, "{} bytes", received.len());
    phone.socket(app).close();
    phone.until("the end", |phone| phone.relay.status().open == 0);
}

#[test]
fn a_lost_end_is_sent_again() {
    let (relay, _) = relay_to(echo(), Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    phone.out.lose_fins = 2;
    phone.back.lose_fins = 2;
    let app = phone.connect("192.0.2.1:8080");
    let received = phone.exchange(app, b"all of it");
    assert_eq!(received, b"all of it");
    phone.until("the end", |phone| phone.relay.status().open == 0);
    assert_eq!((phone.out.lose_fins, phone.back.lose_fins), (0, 0));
}

#[test]
fn each_side_can_stop_sending_before_the_other() {
    // Says nothing until the app is done, and the other way round.
    let after_the_app = server(|mut stream| {
        let mut all = Vec::new();
        stream.read_to_end(&mut all).expect("read");
        stream.write_all(&bytes(200_000)).expect("write");
    });
    let (relay, _) = relay_to(after_the_app, Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    let received = phone.exchange(app, b"done");
    assert!(received == bytes(200_000), "{} bytes", received.len());

    let (tell, told) = mpsc::channel();
    let before_the_app = server(move |mut stream| {
        stream.write_all(b"all").expect("write");
        stream.shutdown(Shutdown::Write).expect("shutdown");
        let mut all = Vec::new();
        stream.read_to_end(&mut all).expect("read");
        tell.send(all).expect("tell");
    });
    let (relay, _) = relay_to(before_the_app, Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    phone.until_state(app, State::CloseWait);
    phone.socket(app).send_slice(b"still here").expect("send");
    phone.socket(app).close();
    phone.until("the end", |phone| phone.relay.status().open == 0);
    assert_eq!(told.recv_timeout(SOON).expect("told"), b"still here");
}

#[test]
fn a_slow_reader_holds_the_server_back_and_not_the_memory() {
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    let endless = server(move |mut stream| {
        while stream.write_all(&[1; 16_384]).is_ok() {
            count.fetch_add(16_384, Ordering::SeqCst);
        }
    });
    let (relay, _) = relay_to(endless, Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    phone.until("a full buffer", |phone| {
        phone.socket(app).recv_queue() == 65_536
    });
    phone.run_for(Duration::from_millis(500));
    let before = written.load(Ordering::SeqCst);
    phone.run_for(Duration::from_millis(500));
    assert_eq!(written.load(Ordering::SeqCst), before);
    // It goes on when the app reads.
    let mut received = Vec::new();
    phone.until("more data", |phone| {
        read_all(phone.socket(app), &mut received);
        received.len() > 8_000_000
    });
}

#[test]
fn a_reset_ends_the_other_side_too() {
    let (tell, told) = mpsc::channel();
    let waits = server(move |mut stream| {
        let mut one = [0; 1];
        stream.read_exact(&mut one).expect("read");
        tell.send(stream.read(&mut one).unwrap_or(0)).expect("tell");
    });
    let (relay, _) = relay_to(waits, Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    phone.until_state(app, State::Established);
    phone.socket(app).send_slice(b"x").expect("send");
    phone.run_for(NOT);
    phone.socket(app).abort();
    phone.until("the end", |phone| phone.relay.status().open == 0);
    assert_eq!(told.recv_timeout(SOON).expect("told"), 0);

    // Closing with data unread makes the system send a reset.
    let resets = server(|stream| {
        thread::sleep(Duration::from_millis(100));
        drop(stream);
    });
    let (relay, _) = relay_to(resets, Limits::default());
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    phone.until_state(app, State::Established);
    phone.socket(app).send_slice(b"unread").expect("send");
    phone.until_reset(app);
}

#[test]
fn an_open_connection_ends_when_it_is_no_longer_allowed() {
    let allowed = Arc::new(AtomicUsize::new(1));
    let now = Arc::clone(&allowed);
    let (relay, _) = relay_to(echo(), Limits::default());
    let questions = answer_with(&relay, move |question| {
        Some(question.destination.port() == 81 || now.load(Ordering::SeqCst) == 1)
    });
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:443");
    let other = phone.connect("192.0.2.1:81");
    phone.until_state(app, State::Established);
    phone.until_state(other, State::Established);
    let hello = greeting(Some("example.org"));
    phone.socket(app).send_slice(&hello).expect("send");
    phone.until("an answer", |phone| {
        phone.socket(app).recv_queue() == hello.len()
    });

    relay.recheck();
    phone.run_for(NOT);
    assert_eq!(phone.socket(app).state(), State::Established);
    allowed.store(0, Ordering::SeqCst);
    relay.recheck();
    phone.until_reset(app);
    phone.run_for(NOT);
    assert_eq!(phone.socket(other).state(), State::Established);
    // Each time it was asked about by the name in its greeting.
    let names = questions.try_iter().filter(|q| q.destination.port() == 443);
    let names: Vec<_> = names.map(|q| q.site_name).collect();
    assert_eq!(names, vec![Some("example.org".to_owned()); 3]);
}

#[test]
fn open_connections_are_decided_on_again_from_time_to_time() {
    let limits = Limits {
        recheck_every: Duration::from_millis(200),
        decision: Duration::from_millis(300),
        ..Limits::default()
    };
    let (relay, _) = relay_to(echo(), limits);
    let count = AtomicUsize::new(0);
    // After three times nobody answers any more.
    let _questions = answer_with(&relay, move |_| {
        (count.fetch_add(1, Ordering::SeqCst) < 3).then_some(true)
    });
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    phone.until_state(app, State::Established);
    phone.until_reset(app);
    assert_eq!(relay.status().undecided, 1);
}

#[test]
fn an_answer_from_before_a_change_does_not_count() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    let ask = |phone: &mut Phone| {
        let mut asked = None;
        phone.until("a question", |phone| {
            asked = phone.relay.next_question(Duration::ZERO);
            asked.is_some()
        });
        asked.expect("question").connection
    };
    let id = ask(&mut phone);
    relay.recheck();
    phone.run_for(NOT);
    relay.answer(id, true);
    assert_eq!(ask(&mut phone), id);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    relay.answer(id, false);
    phone.until_reset(app);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
}

#[test]
fn connections_over_the_limit_are_refused_and_there_is_room_again_later() {
    let limits = Limits {
        connections: 50,
        ..Limits::default()
    };
    let (relay, opened) = relay_to(echo(), limits);
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let apps: Vec<_> = (0..60).map(|_| phone.connect("192.0.2.1:8080")).collect();
    phone.until("every answer", |phone| {
        apps.iter()
            .all(|&app| phone.socket(app).state() != State::SynSent)
    });
    let made: Vec<_> = apps
        .into_iter()
        .filter(|&app| phone.socket(app).state() == State::Established)
        .collect();
    assert_eq!(made.len(), 50);
    assert_eq!(relay.status().over_limit, 10);
    assert_eq!(opened.load(Ordering::SeqCst), 50);
    for &app in &made {
        assert_eq!(phone.exchange(app, b"hello"), b"hello");
    }
    phone.until("no connection", |phone| phone.relay.status().open == 0);
    let app = phone.connect("192.0.2.1:8080");
    assert_eq!(phone.exchange(app, b"again"), b"again");
}

#[test]
fn a_connection_without_data_ends() {
    let limits = Limits {
        idle: Duration::from_millis(300),
        ..Limits::default()
    };
    let (relay, _) = relay_to(echo(), limits);
    let _questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    phone.until_state(app, State::Established);
    phone.until_reset(app);
}

#[test]
fn the_relay_rests_while_nobody_takes_its_packets() {
    let limits = Limits {
        greeting: Duration::from_millis(200),
        ..Limits::default()
    };
    let (relay, _) = relay_to(echo(), limits);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:443");
    phone.until_state(app, State::Established);
    // Each of these gets a reset, until there is no room for more.
    phone.out.trouble.late = 1;
    phone.connect("192.0.2.1:53");
    phone.step();
    let refused = std::mem::take(&mut phone.out.late);
    phone.out.trouble.late = 0;
    let end = Instant::now() + SOON;
    while relay.shared.has_room_to_apps() {
        assert!(Instant::now() < end, "the queue does not fill");
        relay.packet_from_app(refused.last().expect("a segment"));
    }
    thread::sleep(Duration::from_millis(600));
    let turns = || relay.shared.turns.load(Ordering::Relaxed);
    let before = turns();
    thread::sleep(Duration::from_millis(300));
    assert!(turns() - before < 20, "{} turns", turns() - before);

    // The connection without a greeting ended meanwhile.
    phone.until_reset(app);
    // The reset is on its way before the relay counts again.
    phone.until("no connection", |phone| phone.relay.status().open == 0);
}

#[test]
fn packets_that_nobody_would_send_do_no_harm() {
    let (relay, opened) = relay_to(echo(), Limits::default());
    let questions = answer_with(&relay, |_| Some(false));
    let mut dice = Dice(7);
    // A good first segment, taken from a phone, to change at random.
    let caught = {
        let (other, _) = relay_to(echo(), Limits::default());
        let mut phone = Phone::new(&other, Trouble::default());
        phone.connect("192.0.2.1:80");
        phone.connect("[2001:db8::1]:443");
        phone.out.trouble.late = 1;
        phone.step();
        std::mem::take(&mut phone.out.late)
    };
    assert_eq!(caught.len(), 2);
    let quic = build_test_quic_initial_packet(Some("example.org"), &[7; 8]);
    let ends = udp::ends(40_000, "192.0.2.1:443");
    let caught = [caught, vec![udp::from_app(ends, &quic)]].concat();
    let sent = Cell::new(0);
    let hand_over = |packet: &[u8]| {
        relay.packet_from_app(packet);
        sent.set(sent.get() + 1);
        if u32::is_multiple_of(sent.get(), 200) {
            thread::sleep(Duration::from_millis(1));
        }
        while relay.next_packet(Duration::ZERO).is_some() {}
    };
    for round in 0..60_000_u32 {
        let mut packet = if round % 3 == 0 {
            let length = usize::try_from(dice.next() % 120).expect("small");
            (0..length).map(|_| dice.next().to_le_bytes()[0]).collect()
        } else {
            caught[usize::try_from(dice.next() % 3).expect("small")].clone()
        };
        if round % 3 != 0 {
            for _ in 0..=dice.next() % 4 {
                let at = usize::try_from(dice.next()).expect("64 bits") % packet.len();
                packet[at] = dice.next().to_le_bytes()[0];
            }
            // With good checksums, so that it gets further than the first check.
            if round % 3 == 1 {
                mend(&mut packet);
            }
            if dice.one_in(10) {
                packet.truncate(usize::try_from(dice.next() % 70).expect("small"));
            }
        }
        hand_over(&packet);
    }
    hand_over(&[]);
    hand_over(&vec![0x45; 65_535]);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert_eq!(relay.status().restarts, 0);
    let refused = questions
        .try_iter()
        .filter(|q| q.destination.port() == 53 || q.destination.ip().is_loopback());
    assert_eq!(refused.count(), 0);

    // The relay still works.
    drop(questions);
    let mut phone = Phone::new(&relay, Trouble::default());
    phone.next_port = 50_000;
    let app = phone.connect("192.0.2.1:80");
    phone.until_reset(app);
}

fn mend(packet: &mut [u8]) {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
    if packet[0] >> 4 == 4 {
        let Ok(mut ip) = Ipv4Packet::new_checked(&mut *packet) else {
            return;
        };
        ip.fill_checksum();
        let (source, destination) = (ip.src_addr().into(), ip.dst_addr().into());
        if ip.next_header() == IpProtocol::Udp {
            if let Ok(mut udp) = UdpPacket::new_checked(ip.payload_mut()) {
                udp.fill_checksum(&source, &destination);
            }
        } else if ip.next_header() == IpProtocol::Tcp
            && let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut())
        {
            tcp.fill_checksum(&source, &destination);
        }
    } else if let Ok(mut ip) = Ipv6Packet::new_checked(&mut *packet) {
        let (source, destination) = (ip.src_addr().into(), ip.dst_addr().into());
        if ip.next_header() == IpProtocol::Tcp
            && let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut())
        {
            tcp.fill_checksum(&source, &destination);
        }
    }
}

#[test]
fn after_an_error_inside_all_connections_end_and_new_ones_work() {
    let (tell, told) = mpsc::channel();
    let waits = server(move |mut stream| {
        let mut all = Vec::new();
        let _ = stream.read_to_end(&mut all);
        let _ = stream.write_all(&all);
        let _ = tell.send(all.len());
    });
    let (relay, _) = relay_to(waits, Limits::default());
    let questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:8080");
    phone.until_state(app, State::Established);
    relay.shared.panic_next.store(true, Ordering::Relaxed);
    relay.recheck();
    // The connection to the server is closed at once, and the app learns it with its next packet.
    assert_eq!(told.recv_timeout(SOON).expect("told"), 0);
    assert_eq!(relay.status().restarts, 1);
    phone.socket(app).send_slice(b"hello?").expect("send");
    phone.until_reset(app);
    let app = phone.connect("192.0.2.1:8080");
    assert_eq!(phone.exchange(app, b"again"), b"again");
    let ids: HashSet<_> = questions.try_iter().map(|q| q.connection).collect();
    assert_eq!(ids.len(), 2, "numbers are not used twice");
}

#[test]
fn stopping_ends_the_connections_and_everyone_who_waits() {
    let (tell, told) = mpsc::channel();
    let waits = server(move |mut stream| {
        let _ = tell.send(());
        let mut one = [0; 1];
        let _ = stream.read(&mut one);
        let _ = tell.send(());
    });
    let (relay, _) = relay_to(waits, Limits::default());
    let questions = allow_all(&relay);
    let mut phone = Phone::new(&relay, Trouble::default());
    let app = phone.connect("192.0.2.1:80");
    phone.until_state(app, State::Established);
    told.recv_timeout(SOON).expect("connected");
    let waiting = Arc::clone(&relay);
    let reader = thread::spawn(move || while waiting.next_packet(SOON).is_some() {});
    let before = Instant::now();
    relay.stop();
    told.recv_timeout(SOON).expect("closed");
    reader.join().expect("reader");
    assert!(before.elapsed() < Duration::from_secs(5));
    assert_eq!(relay.next_question(SOON), None);
    drop(questions);
}
