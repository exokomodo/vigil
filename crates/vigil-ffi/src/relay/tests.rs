//! An app that sends single TCP segments, and a server on this computer. `vigil-relay` tests the connections
//! themselves.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};
use vigil_core::{
    GrantScope, GrantUses, UnlockGrant, build_test_client_hello_handshake, wrap_tls_records,
};

use super::*;
use crate::tests::{call_ffi, sample_policy};

const NOW: u64 = 2_000;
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
    let ends = [APP.ip().octets(), to.ip().octets()].concat();
    let tcp_length = u32::try_from(tcp.len()).expect("small");
    let tcp_sum = checksum(sum(&ends) + 6 + tcp_length + sum(&tcp));
    tcp[16..18].copy_from_slice(&tcp_sum);
    let length = u16::try_from(20 + tcp.len()).expect("small").to_be_bytes();
    let mut packet = vec![0x45, 0, length[0], length[1], 0, 0, 0, 0, 64, 6, 0, 0];
    packet.extend(ends);
    let ip_sum = checksum(sum(&packet));
    packet[10..12].copy_from_slice(&ip_sum);
    packet.extend(tcp);
    packet
}

impl TestRelay {
    fn start() -> Self {
        let started = call_ffi(vigil_ffi_relay_start, &json!({ "mtu": 1_400 }));
        Self(started["data"]["relay"].as_u64().expect("a relay"))
    }

    #[allow(unsafe_code)]
    fn send(&self, packet: &[u8]) {
        let length = u32::try_from(packet.len()).expect("small");
        // SAFETY: The pointer and the length are those of a slice.
        let result = unsafe { vigil_ffi_relay_packet_from_app(self.0, packet.as_ptr(), length) };
        assert_eq!(result, 0);
    }

    /// The flags, the sequence number and the data of the next segment for the app.
    #[allow(unsafe_code)]
    fn receive(&self) -> (u8, u32, Vec<u8>) {
        let mut buffer = vec![0; 1_400];
        // SAFETY: The pointer and the length are those of a buffer that only this test uses.
        let length =
            unsafe { vigil_ffi_relay_next_packet(self.0, buffer.as_mut_ptr(), 1_400, 20_000) };
        buffer.truncate(usize::try_from(length).expect("a packet"));
        assert!(!buffer.is_empty(), "no packet came");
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

    /// Connect to port 443 and send a greeting with `name`.
    fn greet(&self, name: &str) {
        let to = SocketAddrV4::new(this_computer(), 443);
        self.send(&segment(to, SYN, 1_000, 0, &[]));
        let (flags, sequence, _) = self.receive();
        assert_eq!(flags, SYN | ACK);
        let greeting = wrap_tls_records(&build_test_client_hello_handshake(Some(name)), 1_000);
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
    let numbers = json!({ "open": 1, "over_limit": 0, "undecided": 0, "restarts": 0 });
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
