//! An app that sends single TCP segments, and a server on this computer. `vigil-relay` tests the connections
//! themselves.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::thread;
use std::time::Instant;

use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde_json::{Value, json};
use vigil_core::{
    CLASS_IN, DnsRecord, GrantScope, GrantUses, TYPE_A, UnlockGrant, build_query,
    build_test_client_hello_handshake, build_test_quic_initial_packet, wrap_tls_records,
};

use super::*;
use crate::tests::{call_ffi, sample_policy};
use crate::vigil_ffi_evaluate_dns_packet;

const NOW: u64 = 2_000;
const SOON: Duration = Duration::from_secs(20);
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const APP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 40_000);

/// The address of this computer in its network. The relay connects to no loopback address.
fn this_computer() -> Ipv4Addr {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("socket");
    // This sends nothing.
    socket
        .connect("192.0.2.1:9")
        .expect("this test needs a network");
    let SocketAddr::V4(address) = socket.local_addr().expect("address") else {
        unreachable!("it is an IPv4 socket")
    };
    *address.ip()
}

/// A relay that is stopped at the end of a test.
struct TestRelay(u64);

impl Drop for TestRelay {
    fn drop(&mut self) {
        call_ffi(vigil_ffi_relay_stop, &json!({ "relay": self.0 }));
    }
}

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|pair| (u32::from(pair[0]) << 8) + pair.get(1).map_or(0, |&low| u32::from(low)))
        .sum()
}

fn checksum(mut sum: u32) -> [u8; 2] {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (!u16::try_from(sum).expect("folded")).to_be_bytes()
}

fn segment(to: SocketAddrV4, flags: u8, sequence: u32, acknowledged: u32, data: &[u8]) -> Vec<u8> {
    let mut tcp = [APP.port().to_be_bytes(), to.port().to_be_bytes()].concat();
    tcp.extend(sequence.to_be_bytes());
    tcp.extend(acknowledged.to_be_bytes());
    tcp.extend([5 << 4, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
    tcp.extend(data);
    in_ip(to, 6, 16, tcp)
}

fn datagram(to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + data.len()).expect("small");
    let mut udp = [APP.port(), to.port(), length, 0]
        .map(u16::to_be_bytes)
        .concat();
    udp.extend(data);
    in_ip(to, 17, 6, udp)
}

/// An IP packet with `message`, whose checksum belongs at `sum_at`.
fn in_ip(to: SocketAddrV4, protocol: u8, sum_at: usize, mut message: Vec<u8>) -> Vec<u8> {
    let ends = [APP.ip().octets(), to.ip().octets()].concat();
    let length = u32::try_from(message.len()).expect("small");
    let message_sum = checksum(sum(&ends) + u32::from(protocol) + length + sum(&message));
    message[sum_at..sum_at + 2].copy_from_slice(&message_sum);
    let length = u16::try_from(20 + message.len())
        .expect("small")
        .to_be_bytes();
    let mut packet = vec![
        0x45, 0, length[0], length[1], 0, 0, 0, 0, 64, protocol, 0, 0,
    ];
    packet.extend(ends);
    let ip_sum = checksum(sum(&packet));
    packet[10..12].copy_from_slice(&ip_sum);
    packet.extend(message);
    packet
}

impl TestRelay {
    fn start() -> Self {
        let request =
            json!({ "mtu": 1_400, "tunnel_addresses": ["198.18.0.1", "fd00:7669:6769:6c::1"] });
        let started = call_ffi(vigil_ffi_relay_start, &request);
        Self(started["data"]["relay"].as_u64().expect("a relay"))
    }

    #[allow(unsafe_code)]
    fn send(&self, packet: &[u8]) {
        let length = u32::try_from(packet.len()).expect("small");
        // SAFETY: The pointer and the length are those of a slice.
        let result = unsafe { vigil_ffi_relay_packet_from_app(self.0, packet.as_ptr(), length) };
        assert_eq!(result, 0);
    }

    /// The next packet for the app.
    #[allow(unsafe_code)]
    fn packet(&self) -> Vec<u8> {
        let mut buffer = vec![0; 1_400];
        // SAFETY: The pointer and the length are those of a buffer that only this test uses.
        let length =
            unsafe { vigil_ffi_relay_next_packet(self.0, buffer.as_mut_ptr(), 1_400, 20_000) };
        buffer.truncate(usize::try_from(length).expect("a packet"));
        assert!(!buffer.is_empty(), "no packet came");
        buffer
    }

    /// The flags, the sequence number and the data of the next segment for the app.
    fn receive(&self) -> (u8, u32, Vec<u8>) {
        let buffer = self.packet();
        let tcp = &buffer[20..];
        let sequence = u32::from_be_bytes(tcp[4..8].try_into().expect("four bytes"));
        let data = tcp[usize::from(tcp[12] >> 4) * 4..].to_vec();
        (tcp[13], sequence, data)
    }

    fn connection(&self) -> Value {
        let asked = call_ffi(
            vigil_ffi_relay_next_question,
            &json!({ "relay": self.0, "timeout_ms": 20_000 }),
        );
        assert!(asked["data"]["connection"].is_u64(), "{asked}");
        asked["data"]["connection"].clone()
    }

    fn decide(&self, connection: &Value, more: Value) -> Value {
        let mut request = json!({
            "relay": self.0,
            "connection": connection,
            "policy": sample_policy(),
            "trusted_now": NOW,
        });
        let Value::Object(more) = more else {
            unreachable!("the tests give objects")
        };
        request.as_object_mut().expect("an object").extend(more);
        call_ffi(vigil_ffi_relay_decide, &request)
    }

    /// Have an app ask for `name`, and get this computer's address as the answer.
    fn look_up(&self, name: &str, more: Value) -> Value {
        let query = build_query(7, name, TYPE_A).expect("query");
        let mut answer = DnsMessage::parse(&query).expect("readable");
        answer.header.flags |= 0x8000;
        answer.answers.push(DnsRecord {
            name: name.to_owned(),
            rtype: TYPE_A,
            rclass: CLASS_IN,
            ttl: 60,
            rdata: this_computer().octets().to_vec(),
        });
        let mut request = json!({
            "relay": self.0,
            "policy": sample_policy(),
            "query_b64": BASE64_STANDARD.encode(query),
            "packet_b64": BASE64_STANDARD.encode(answer.to_bytes().expect("answer")),
            "trusted_now": NOW,
        });
        let Value::Object(more) = more else {
            unreachable!("the tests give objects")
        };
        request.as_object_mut().expect("an object").extend(more);
        call_ffi(vigil_ffi_evaluate_dns_packet, &request)
    }

    /// Connect to port 443 and send a greeting with `name`.
    fn greet(&self, name: impl Into<Option<&'static str>>) {
        let to = SocketAddrV4::new(this_computer(), 443);
        self.send(&segment(to, SYN, 1_000, 0, &[]));
        let (flags, sequence, _) = self.receive();
        assert_eq!(flags, SYN | ACK);
        let greeting = wrap_tls_records(&build_test_client_hello_handshake(name.into()), 1_000);
        self.send(&segment(to, ACK, 1_001, sequence + 1, &greeting));
    }

    /// Wait for the reset that ends a refused connection. Acknowledgements may come before it.
    fn until_reset(&self) {
        while self.receive().0 & RST == 0 {}
    }
}

#[test]
fn an_allowed_connection_reaches_the_server_and_a_refused_one_does_not() {
    let relay = TestRelay::start();
    let listener = TcpListener::bind((this_computer(), 0)).expect("listener");
    let SocketAddr::V4(to) = listener.local_addr().expect("address") else {
        unreachable!("it is an IPv4 socket")
    };
    relay.send(&segment(to, SYN, 1_000, 0, &[]));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "allow", "{answer}");
    let (mut server, _) = listener.accept().expect("a connection");
    let (flags, sequence, _) = relay.receive();
    assert_eq!(flags, SYN | ACK);
    relay.send(&segment(to, ACK, 1_001, sequence + 1, b"hello"));
    let mut received = [0; 5];
    server.read_exact(&mut received).expect("data");
    assert_eq!(&received, b"hello");
    server.write_all(b"welcome").expect("answer");
    let data = loop {
        let (_, _, data) = relay.receive();
        if !data.is_empty() {
            break data;
        }
    };
    assert_eq!(data, b"welcome");
    let status = call_ffi(vigil_ffi_relay_status, &json!({ "relay": relay.0 }));
    let unnamed = u64::from(vigil_core::is_public((*to.ip()).into()));
    let numbers = json!({
        "open": 1, "open_udp": 0, "over_limit": 0, "undecided": 0, "unnamed": unnamed,
        "unnamed_udp": 0, "unreadable": 0, "restarts": 0,
    });
    assert_eq!(status["data"], numbers);

    // A policy that changed refuses it.
    call_ffi(vigil_ffi_relay_recheck, &json!({ "relay": relay.0 }));
    let connection = relay.connection();
    let refused = json!({ "relay": relay.0, "connection": connection });
    assert_eq!(call_ffi(vigil_ffi_relay_refuse, &refused)["ok"], true);
    relay.until_reset();
    assert_eq!(server.read(&mut received).unwrap_or(0), 0);
}

#[test]
fn the_name_in_the_greeting_counts_and_not_what_the_caller_says() {
    let relay = TestRelay::start();
    relay.greet("blocked.example.test");
    let lie = json!({
        "hostname": "docs.rs", "payload_b64": "AAAA", "dst_ip": "192.0.2.9", "dst_port": 80, "is_udp": true,
    });
    let answer = relay.decide(&relay.connection(), lie);
    assert_eq!(answer["data"]["action"], "block", "{answer}");
    assert_eq!(answer["data"]["sni"], "blocked.example.test");
    relay.until_reset();
}

/// The policy of the tests without its rule for `blocked.example.test`, as before a change.
fn policy_before() -> PolicyBundle {
    let mut policy = sample_policy();
    policy.domains.deny.clear();
    policy
}

#[test]
fn without_a_name_in_the_greeting_all_names_of_the_address_have_to_be_allowed() {
    let relay = TestRelay::start();
    let first = relay.look_up("docs.rs", json!({}));
    assert_eq!(first["data"]["action"], "allow", "{first}");
    relay.greet(None);
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "allow", "{answer}");
    assert_eq!(answer["data"]["sni"], "docs.rs");

    let relay = TestRelay::start();
    relay.look_up("docs.rs", json!({}));
    let allowed = relay.look_up("blocked.example.test", json!({ "policy": policy_before() }));
    assert_eq!(allowed["data"]["action"], "allow", "{allowed}");
    relay.look_up("example.org", json!({}));
    relay.greet(None);
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "block", "{answer}");
    assert_eq!(answer["data"]["sni"], "blocked.example.test");
    relay.until_reset();
}

#[test]
fn a_name_in_the_greeting_counts_and_not_those_of_the_address() {
    let relay = TestRelay::start();
    relay.look_up("blocked.example.test", json!({ "policy": policy_before() }));
    relay.greet("docs.rs");
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "allow", "{answer}");

    let relay = TestRelay::start();
    relay.look_up("docs.rs", json!({}));
    relay.greet("blocked.example.test");
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "block", "{answer}");
}

#[test]
fn only_allowed_answers_are_remembered() {
    let relay = TestRelay::start();
    let blocked = relay.look_up("blocked.example.test", json!({}));
    assert_eq!(blocked["data"]["action"], "block", "{blocked}");
    relay.greet(None);
    let connection = relay.connection();
    let running = find(relay.0).expect("relay");
    let question = running
        .relay
        .question(usize::try_from(connection.as_u64().expect("id")).expect("id"));
    assert_eq!(question.expect("question").address_names, [""; 0]);
}

#[test]
fn a_relay_that_is_gone_or_not_named_changes_no_answer() {
    let relay = TestRelay::start();
    let with = relay.look_up("docs.rs", json!({}));
    for other in [json!(null), json!(u64::MAX)] {
        assert_eq!(relay.look_up("docs.rs", json!({ "relay": other })), with);
    }
    let wrong = relay.look_up("docs.rs", json!({ "relay": "one" }));
    assert_eq!(wrong["ok"], false);
}

#[test]
fn the_name_in_the_first_bytes_is_decided_on_at_other_ports() {
    let relay = TestRelay::start();
    let listener = TcpListener::bind((this_computer(), 0)).expect("listener");
    let SocketAddr::V4(to) = listener.local_addr().expect("address") else {
        unreachable!("it is an IPv4 socket")
    };
    relay.send(&segment(to, SYN, 1_000, 0, &[]));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "allow", "{answer}");
    let (mut server, _) = listener.accept().expect("a connection");
    let (_, sequence, _) = relay.receive();
    let hello = build_test_client_hello_handshake(Some("blocked.example.test"));
    let hello = wrap_tls_records(&hello, 1_000);
    relay.send(&segment(to, ACK, 1_001, sequence + 1, &hello));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "block", "{answer}");
    assert_eq!(answer["data"]["sni"], "blocked.example.test");
    relay.until_reset();
    assert_eq!(server.read(&mut [0; 9]).unwrap_or(0), 0);
}

#[test]
fn an_encrypted_dns_port_is_blocked_and_flagged() {
    let relay = TestRelay::start();
    relay.send(&segment(
        SocketAddrV4::new(this_computer(), 853),
        SYN,
        1_000,
        0,
        &[],
    ));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "block", "{answer}");
    assert!(answer["data"]["tamper_kind"].is_string(), "{answer}");
    relay.until_reset();
}

#[test]
fn dns_over_tls_to_the_tunnel_itself_is_refused_without_a_question() {
    let relay = TestRelay::start();
    let own = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 853);
    relay.send(&segment(own, SYN, 1_000, 0, &[]));
    relay.until_reset();
    // The next question is about the server after it, and that one is flagged.
    let other = SocketAddrV4::new(this_computer(), 853);
    relay.send(&segment(other, SYN, 1_000, 0, &[]));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["tamper_kind"], "BYPASS_DNS_ATTEMPT");
    let asked = json!({ "relay": relay.0, "timeout_ms": 50 });
    let asked = call_ffi(vigil_ffi_relay_next_question, &asked);
    assert!(asked["data"]["connection"].is_null(), "{asked}");
}

#[test]
fn an_allowed_datagram_reaches_the_server_and_the_answer_the_app() {
    let relay = TestRelay::start();
    let server = UdpSocket::bind((this_computer(), 0)).expect("server");
    server.set_read_timeout(Some(SOON)).expect("timeout");
    let SocketAddr::V4(to) = server.local_addr().expect("address") else {
        unreachable!("it is an IPv4 socket")
    };
    relay.send(&datagram(to, b"hello"));
    let answer = relay.decide(&relay.connection(), json!({}));
    assert_eq!(answer["data"]["action"], "allow", "{answer}");
    let mut received = [0; 100];
    let (length, from) = server.recv_from(&mut received).expect("a datagram");
    assert_eq!(&received[..length], b"hello");
    server.send_to(b"welcome", from).expect("answer");
    assert_eq!(&relay.packet()[28..], b"welcome");
    let status = call_ffi(vigil_ffi_relay_status, &json!({ "relay": relay.0 }));
    assert_eq!(status["data"]["open_udp"], 1);
}

#[test]
fn udp_that_the_policy_blocks_is_refused_and_flagged() {
    let quic = |name| build_test_quic_initial_packet(name, &[1; 8]);
    for (block_quic, port, payload, action, tamper_kind) in [
        // The name in the greeting counts, on every port.
        (
            false,
            443,
            quic(Some("blocked.example.test")),
            "block",
            None,
        ),
        (
            false,
            8_443,
            quic(Some("blocked.example.test")),
            "block",
            None,
        ),
        (false, 443, quic(Some("docs.rs")), "allow", None),
        (
            true,
            443,
            quic(Some("docs.rs")),
            "block",
            Some("BYPASS_QUIC_ATTEMPT"),
        ),
        // Without a name, it still counts as QUIC.
        (
            true,
            8_443,
            quic(None),
            "block",
            Some("BYPASS_QUIC_ATTEMPT"),
        ),
        (
            false,
            853,
            b"doq".to_vec(),
            "block",
            Some("BYPASS_DNS_ATTEMPT"),
        ),
        (
            false,
            51_820,
            b"vpn".to_vec(),
            "block",
            Some("BYPASS_VPN_ATTEMPT"),
        ),
        (true, 3_478, b"call".to_vec(), "allow", None),
    ] {
        let relay = TestRelay::start();
        let mut policy = sample_policy();
        policy.enforcement.block_quic_for_monitored = block_quic;
        relay.send(&datagram(
            SocketAddrV4::new(this_computer(), port),
            &payload,
        ));
        let lie =
            json!({ "policy": policy, "is_udp": false, "is_quic": false, "hostname": "docs.rs" });
        let answer = relay.decide(&relay.connection(), lie);
        assert_eq!(answer["data"]["action"], action, "{port}: {answer}");
        assert_eq!(
            answer["data"]["tamper_kind"].as_str(),
            tamper_kind,
            "{port}: {answer}"
        );
    }
}

#[test]
fn an_error_refuses_the_connection() {
    let relay = TestRelay::start();
    relay.greet("example.org");
    let connection = relay.connection();
    let mut policy = sample_policy();
    policy.categories.list_bundle_sha256 = Some("0".repeat(64));
    let damaged = json!({ "policy": policy, "lists_blk_b64": "AAAA" });
    let answer = relay.decide(&connection, damaged);
    assert_eq!(answer["ok"], false, "{answer}");
    relay.until_reset();
    // It is answered, so nobody can say yes any more.
    let again = relay.decide(&connection, json!({}));
    assert_eq!(again["code"], "no_question", "{again}");
}

#[test]
fn a_connection_waits_until_the_use_of_a_grant_was_begun() {
    let grant = UnlockGrant {
        grant_id: "gr_once".to_owned(),
        device_id: "dev_ffi_1".to_owned(),
        scope: GrantScope::AllowDomain("blocked.example.test".to_owned()),
        reason: "test".to_owned(),
        not_before: 1_000,
        expires_at: 9_000,
        single_use: true,
        issued_by_moderator_id: "mod_1".to_owned(),
    };
    let with_grant = |last_try| json!({ "grants": [grant], "grant_uses": GrantUses::default(), "last_try": last_try });
    let relay = TestRelay::start();
    relay.greet("blocked.example.test");
    let connection = relay.connection();
    let first = relay.decide(&connection, with_grant(false));
    assert_eq!(first["data"]["action"], "block", "{first}");
    assert_eq!(first["data"]["grant_to_begin"], "gr_once");
    // The use could not be begun, so the answer stands.
    let last = relay.decide(&connection, with_grant(true));
    assert_eq!(last["data"]["action"], "block", "{last}");
    relay.until_reset();
    assert_eq!(relay.decide(&connection, json!({}))["code"], "no_question");
}

#[test]
#[allow(unsafe_code)]
fn without_a_relay_every_call_fails_and_stopping_ends_those_that_wait() {
    let relay = TestRelay::start();
    let id = relay.0;
    let waiting = thread::spawn(move || {
        let mut buffer = [0; 1_400];
        // SAFETY: The pointer and the length are those of a buffer that only this thread uses.
        unsafe { vigil_ffi_relay_next_packet(id, buffer.as_mut_ptr(), 1_400, 60_000) }
    });
    thread::sleep(Duration::from_millis(50));
    let before = Instant::now();
    drop(relay);
    assert!(waiting.join().expect("no panic") <= 0);
    assert!(before.elapsed() < Duration::from_secs(20));

    let named = json!({ "relay": id });
    for function in [
        vigil_ffi_relay_recheck,
        vigil_ffi_relay_status,
        vigil_ffi_relay_stop,
    ] {
        assert_eq!(call_ffi(function, &named)["code"], "no_relay");
    }
    let waiting = json!({ "relay": id, "timeout_ms": 1 });
    let asked = call_ffi(vigil_ffi_relay_next_question, &waiting);
    assert_eq!(asked["code"], "no_relay");
    let refused = json!({ "relay": id, "connection": 1 });
    let refused = call_ffi(vigil_ffi_relay_refuse, &refused);
    assert_eq!(refused["code"], "no_relay");
    let packet = [0x45; 40];
    let mut buffer = [0; 1_400];
    // SAFETY: Each pointer is null or that of a buffer with the given length.
    unsafe {
        assert_eq!(vigil_ffi_relay_packet_from_app(id, packet.as_ptr(), 40), -1);
        let next = vigil_ffi_relay_next_packet(id, buffer.as_mut_ptr(), 1_400, 1);
        assert_eq!(next, -1);
    }
}

#[test]
#[allow(unsafe_code)]
fn unusable_calls_are_refused() {
    for mtu in [0, 1_279, 65_536] {
        let started = call_ffi(vigil_ffi_relay_start, &json!({ "mtu": mtu }));
        assert_eq!(started["code"], "mtu");
    }
    assert_eq!(call_ffi(vigil_ffi_relay_start, &json!({}))["ok"], false);
    let no_address = json!({ "mtu": 1_400, "tunnel_addresses": ["dns"] });
    let started = call_ffi(vigil_ffi_relay_start, &no_address);
    assert_eq!(started["ok"], false);
    let relay = TestRelay::start();
    let nothing = relay.decide(&json!(1), json!({}));
    assert_eq!(nothing["code"], "no_question");
    let mut buffer = [0; 1_399];
    // SAFETY: Each pointer is null or that of a buffer with the given length.
    unsafe {
        let null = std::ptr::null_mut();
        assert_eq!(vigil_ffi_relay_packet_from_app(relay.0, null, 40), -1);
        assert_eq!(vigil_ffi_relay_next_packet(relay.0, null, 1_400, 1), -1);
        let short = vigil_ffi_relay_next_packet(relay.0, buffer.as_mut_ptr(), 1_399, 1);
        assert_eq!(short, -1);
    }
}

#[test]
fn udp_without_a_name_is_decided_by_the_names_of_its_address() {
    let quic = build_test_quic_initial_packet(None, &[1; 8]);
    for (name, payload, block_quic, action, sni) in [
        ("docs.rs", &b"call"[..], false, "allow", Some("docs.rs")),
        (
            "blocked.example.test",
            b"call",
            false,
            "block",
            Some("blocked.example.test"),
        ),
        (
            "blocked.example.test",
            &quic,
            false,
            "block",
            Some("blocked.example.test"),
        ),
        ("docs.rs", &quic, false, "allow", Some("docs.rs")),
        // The name of the address does not make up for the one that the greeting lacks.
        ("docs.rs", &quic, true, "block", None),
    ] {
        let relay = TestRelay::start();
        relay.look_up(name, json!({ "policy": policy_before() }));
        relay.send(&datagram(
            SocketAddrV4::new(this_computer(), 8_443),
            payload,
        ));
        let mut policy = sample_policy();
        policy.enforcement.block_quic_for_monitored = block_quic;
        let answer = relay.decide(&relay.connection(), json!({ "policy": policy }));
        assert_eq!(answer["data"]["action"], action, "{answer}");
        assert_eq!(answer["data"]["sni"].as_str(), sni, "{answer}");
    }
}
