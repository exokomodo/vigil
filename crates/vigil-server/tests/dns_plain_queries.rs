//! The DNS gateway sends its resolver only plain queries, and passes on only the answer to them.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use vigil_core::{
    CLASS_IN, DnsMessage, DnsRecord, StarterProfileKind, TYPE_A, TYPE_HTTPS, build_query,
    build_starter_policy,
};
use vigil_server::dns_gateway::{
    DnsGateway, DnsGatewayError, GatewayProfile, GatewayUpstreamResolver, UdpGatewayUpstream,
};

const NOW: u64 = 2_000;

/// A resolver that answers every question of whatever it gets, and then does what the test asks for.
struct AnswersEverything {
    received: Mutex<Vec<Vec<u8>>>,
    change: fn(&mut DnsMessage),
}

#[async_trait]
impl GatewayUpstreamResolver for AnswersEverything {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        self.received.lock().expect("lock").push(query.to_vec());
        let mut answer = DnsMessage::parse(query)?;
        answer.header.flags |= 0x8080;
        answer.answers = answer
            .questions
            .iter()
            .map(|question| record(&question.name, TYPE_A, vec![192, 0, 2, 1]))
            .collect();
        (self.change)(&mut answer);
        Ok(answer.to_bytes()?)
    }
}

fn record(name: &str, rtype: u16, rdata: Vec<u8>) -> DnsRecord {
    DnsRecord {
        name: name.to_owned(),
        rtype,
        rclass: CLASS_IN,
        ttl: 60,
        rdata,
    }
}

fn gateway(change: fn(&mut DnsMessage)) -> (DnsGateway, Arc<AnswersEverything>) {
    let mut policy =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, NOW, 30);
    policy.domains.deny = vec!["denied.test".to_owned()];
    let upstream = Arc::new(AnswersEverything {
        received: Mutex::default(),
        change,
    });
    let gateway = DnsGateway::new(GatewayProfile::new(policy), upstream.clone());
    (gateway, upstream)
}

fn query(name: &str, qtype: u16) -> DnsMessage {
    DnsMessage::parse(&build_query(7, name, qtype).expect("query")).expect("parse")
}

/// The answer to `packet`, and what the resolver got.
async fn ask(packet: &[u8]) -> (Option<DnsMessage>, Vec<Vec<u8>>) {
    let (gateway, upstream) = gateway(|_| {});
    let answer = gateway.handle_query(None, packet, NOW).await.ok();
    let received = upstream.received.lock().expect("lock").clone();
    (
        answer.map(|outcome| DnsMessage::parse(&outcome.response_packet).expect("answer")),
        received,
    )
}

#[tokio::test]
async fn a_plain_query_goes_out_as_it_came_with_edns_and_a_cookie() {
    let mut message = query("allowed.test", TYPE_A);
    let cookie = vec![0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut options = record("", 41, cookie);
    options.rclass = 1_232;
    message.additionals.push(options);
    let packet = message.to_bytes().expect("bytes");
    let (answer, received) = ask(&packet).await;
    let answer = answer.expect("answer");
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.additionals, message.additionals);
    assert_eq!(received, vec![packet]);
}

#[tokio::test]
async fn anything_else_is_refused_and_does_not_go_out() {
    const FORMERR: u16 = 1;
    const NOTIMP: u16 = 4;
    let plain = query("allowed.test", TYPE_A);
    let other = query("denied.test", TYPE_A).questions;
    let changed = |change: &dyn Fn(&mut DnsMessage)| {
        let mut message = plain.clone();
        change(&mut message);
        message.to_bytes().expect("bytes")
    };
    let address = || record("denied.test", TYPE_A, vec![192, 0, 2, 1]);
    let whole = plain.to_bytes().expect("bytes");
    for (packet, code) in [
        (changed(&|m| m.questions.extend(other.clone())), FORMERR),
        (changed(&|m| m.questions.clear()), FORMERR),
        (changed(&|m| m.answers.push(address())), FORMERR),
        (changed(&|m| m.authorities.push(address())), FORMERR),
        (whole[..whole.len() - 1].to_vec(), FORMERR),
        (changed(&|m| m.header.flags |= 1 << 11), NOTIMP),
        (changed(&|m| m.header.flags |= 5 << 11), NOTIMP),
    ] {
        let (answer, received) = ask(&packet).await;
        let answer = answer.expect("a refusal");
        assert_eq!(answer.header.rcode(), code);
        assert_eq!(answer.header.id, 7);
        assert!(answer.header.is_response());
        assert_eq!(answer.answers, Vec::new());
        assert_eq!(received, Vec::<Vec<u8>>::new());
    }

    // An answer to an answer could go on for ever.
    for packet in [changed(&|m| m.header.flags |= 0x8000), vec![0, 7, 1]] {
        let (answer, received) = ask(&packet).await;
        assert_eq!(answer, None);
        assert_eq!(received, Vec::<Vec<u8>>::new());
    }
}

#[tokio::test]
async fn a_refusal_names_no_domain_and_still_needs_a_known_profile() {
    let (gateway, _) = gateway(|_| {});
    let mut message = query("allowed.test", TYPE_A);
    message.questions.clear();
    let packet = message.to_bytes().expect("bytes");
    let outcome = gateway.handle_query(None, &packet, NOW).await;
    let outcome = outcome.expect("a refusal");
    assert!(outcome.blocked);
    assert_eq!(outcome.domain, "");
    let unknown = gateway.handle_query(Some("nobody"), &packet, NOW).await;
    assert!(matches!(unknown, Err(DnsGatewayError::UnknownProfile(_))));
}

#[tokio::test]
async fn only_the_answer_to_the_query_is_passed_on() {
    let packet = query("allowed.test", TYPE_A).to_bytes().expect("bytes");
    for change in [
        (|m| m.header.id = 8) as fn(&mut DnsMessage),
        |m| m.header.flags &= 0x7FFF,
        |m| m.questions[0].name = "other.test".to_owned(),
        |m| m.questions[0].qtype = TYPE_HTTPS,
        |m| m.questions.push(m.questions[0].clone()),
        |m| m.questions.clear(),
    ] {
        assert!(
            gateway(change)
                .0
                .handle_query(None, &packet, NOW)
                .await
                .is_err()
        );
    }
    // How an old resolver says that it does not know EDNS.
    let header_only = |m: &mut DnsMessage| {
        m.questions.clear();
        m.answers.clear();
        m.header.flags |= 1;
    };
    let answer = gateway(header_only)
        .0
        .handle_query(None, &packet, NOW)
        .await;
    let answer = DnsMessage::parse(&answer.expect("passed on").response_packet).expect("parse");
    assert_eq!(answer.header.rcode(), 1);
}

#[tokio::test]
async fn an_answer_that_leads_to_a_denied_name_is_blocked_in_every_section() {
    fn leads_to(target: &str) -> DnsRecord {
        let mut rdata = vec![0, 1];
        for label in target.split('.') {
            rdata.push(u8::try_from(label.len()).expect("label"));
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        record("allowed.test", TYPE_HTTPS, rdata)
    }
    let packet = query("allowed.test", TYPE_HTTPS).to_bytes().expect("bytes");
    for (change, code) in [
        (
            (|m| m.answers = vec![leads_to("denied.test")]) as fn(&mut DnsMessage),
            3,
        ),
        (|m| m.authorities = vec![leads_to("denied.test")], 3),
        (|m| m.additionals = vec![leads_to("denied.test")], 3),
        (|m| m.answers = vec![leads_to("other.test")], 0),
    ] {
        let answer = gateway(change).0.handle_query(None, &packet, NOW).await;
        let answer = DnsMessage::parse(&answer.expect("answer").response_packet).expect("parse");
        assert_eq!(answer.header.rcode(), code);
    }
}

/// A server that first sends packets that are no answer to the query, and then the answer.
async fn server_with_stray_packets() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let address = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        let (length, client) = socket.recv_from(&mut buffer).await.expect("query");
        let query = buffer[..length].to_vec();
        let mut answer = query.clone();
        answer[2] |= 0x80;
        let mut other_id = answer.clone();
        other_id[0] ^= 1;
        for packet in [&query[..5], &query, &other_id, &answer] {
            socket.send_to(packet, client).await.expect("send");
        }
    });
    address
}

#[tokio::test]
async fn the_resolver_waits_for_the_packet_that_answers() {
    let resolver =
        UdpGatewayUpstream::new(server_with_stray_packets().await, Duration::from_secs(5));
    let packet = query("allowed.test", TYPE_A).to_bytes().expect("bytes");
    let answer = resolver.forward(&packet).await.expect("answer");
    let answer = DnsMessage::parse(&answer).expect("parse");
    assert!(answer.is_response_to(&DnsMessage::parse(&packet).expect("query")));
}
