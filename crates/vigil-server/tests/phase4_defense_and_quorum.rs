//! Phase 4 Defense-in-Depth & Multi-Moderator Quorum integration tests:
//! - Live RFC 8484 `DoH` (`POST /dns-query`, `GET /dns-query?dns=...`, `/dns-query/{profile_id}`):
//!   `SafeSearch` CNAME rewrite, explicit deny, compiled `lists.blk`, CNAME cloaking, ECH stripping
//! - RFC 7858 `DoT` 2-byte length-prefixed framing round-trip (`handle_dot_stream`)
//! - Declarative `WireGuard` DNS-only split-tunnel config (`render_wireguard_dns_config`)
//! - `GatewayWitness`: home-enrolled device heartbeating while silent on DNS gateway fires
//!   `GATEWAY_WITNESS_MISSING` (`HIGH_TAMPER`) into `SQLite` + Moderator alerts
//! - Matrix (`PUT /_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}`) &
//!   Signal (`POST /v2/send`) mock HTTP delivery + multi-moderator fan-out (primary + backup)
//! - 2-of-2 Multi-Moderator Unenroll Quorum (including duplicate self-approval `409 Conflict`
//!   and unassigned moderator `403 Forbidden` rejection)

mod cosigned;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::extract::Path as AxumPath;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vigil_core::{
    AntiBypassConfig, AppsConfig, BlocklistBuilder, BlocklistRef, CLASS_IN, CategoriesConfig,
    CosignedEnvelope, CosignedKind, DeviceKeypair, DnsHeader, DnsMessage, DnsQuestion, DnsRecord,
    DomainsConfig, EnforcementConfig, HealthFlags, HeartbeatPayload, KeywordsConfig, LocalAiConfig,
    ModeratorKeypair, PolicyBundle, ProtectionTier, RCODE_NOERROR, RCODE_NXDOMAIN, SVCB_PARAM_ECH,
    SafeSearchConfig, SafeSearchLevel, ServerKeypair, TYPE_A, TYPE_CNAME, TYPE_HTTPS,
    TamperEventKind, TelemetryCounters, TelemetrySeverity, build_query, extract_alias_targets,
    parse_query, sign_device_request, sign_heartbeat, verify_release,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::destination::DestinationPolicy;
use vigil_server::dns_gateway::{
    DOH_CONTENT_TYPE, DnsGateway, DnsGatewayError, GatewayProfile, GatewayUpstreamResolver,
    GatewayWitness, WireGuardDnsConfig, handle_dot_stream, render_wireguard_dns_config,
};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

struct MockGatewayUpstream {
    responses: HashMap<String, Vec<u8>>,
}

#[async_trait]
impl GatewayUpstreamResolver for MockGatewayUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let q = parse_query(query)?;
        let parsed = DnsMessage::parse(query)?;
        if let Some(template) = self.responses.get(&q.name) {
            let mut msg = DnsMessage::parse(template)?;
            msg.header.id = parsed.header.id;
            msg.questions = parsed.questions;
            return Ok(msg.to_bytes()?);
        }
        let resp = DnsMessage {
            header: DnsHeader {
                id: parsed.header.id,
                flags: 0x8180,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![q.clone()],
            answers: vec![DnsRecord {
                name: q.name,
                rtype: TYPE_A,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: vec![93, 184, 216, 34],
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        Ok(resp.to_bytes()?)
    }
}

#[derive(Debug, Clone)]
struct CapturedMatrix {
    room_id: String,
    txn_id: String,
    auth: String,
    body: serde_json::Value,
}

#[derive(Debug, Clone)]
struct CapturedSignal {
    auth: String,
    body: serde_json::Value,
}

#[allow(clippy::too_many_lines)]
fn build_gateway_fixtures() -> (PolicyBundle, Vec<u8>, HashMap<String, Vec<u8>>) {
    let mut bl_builder = BlocklistBuilder::new();
    bl_builder
        .add_rule("*.explicit-mirror.test", "adult")
        .expect("add wildcard rule");
    bl_builder
        .add_rule("cloaked-target.test", "adult")
        .expect("add cloaked target");
    let lists_blk = bl_builder.build().expect("build lists.blk");
    let bl_sha256 = BlocklistRef::parse(&lists_blk)
        .expect("parse lists.blk")
        .payload_sha256_hex();

    let policy = PolicyBundle {
        schema_version: 1,
        policy_id: "pol_phase4_gw".to_owned(),
        policy_version: 1,
        user_id: "usr_gw".to_owned(),
        device_id: None,
        issued_at: 1_000,
        not_before: 1_000,
        expires_at: 9_999_999_999,
        enforcement: EnforcementConfig::default(),
        anti_bypass: AntiBypassConfig::default(),
        safesearch: SafeSearchConfig {
            google: SafeSearchLevel::Strict,
            youtube: SafeSearchLevel::Moderate,
            bing: SafeSearchLevel::Strict,
            duckduckgo: SafeSearchLevel::Strict,
            ..SafeSearchConfig::default()
        },
        categories: CategoriesConfig {
            deny: vec!["adult".to_owned()],
            list_bundle_sha256: Some(bl_sha256),
        },
        domains: DomainsConfig {
            allow: vec!["docs.rs".to_owned()],
            deny: vec!["explicit-blocked.test".to_owned()],
        },
        apps: AppsConfig::default(),
        keywords: KeywordsConfig::default(),
        local_ai: LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
    };

    let mut responses = HashMap::new();

    // CNAME cloaking fixture: innocent-alias.test -> CNAME cloaked-target.test (blocked by lists.blk!)
    let mut cname_rdata = Vec::new();
    for label in ["cloaked-target", "test"] {
        cname_rdata.push(u8::try_from(label.len()).expect("len"));
        cname_rdata.extend_from_slice(label.as_bytes());
    }
    cname_rdata.push(0);
    let cloaked = DnsMessage {
        header: DnsHeader {
            id: 1,
            flags: 0x8180,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![DnsQuestion {
            name: "innocent-alias.test".to_owned(),
            qtype: TYPE_A,
            qclass: CLASS_IN,
        }],
        answers: vec![DnsRecord {
            name: "innocent-alias.test".to_owned(),
            rtype: TYPE_CNAME,
            rclass: CLASS_IN,
            ttl: 60,
            rdata: cname_rdata,
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
    .to_bytes()
    .expect("encode cloaked");
    responses.insert("innocent-alias.test".to_owned(), cloaked);

    // HTTPS record with RFC 9460 ECH parameter (SvcParamKey = 5)
    let mut https_rdata = vec![0, 1, 0]; // priority=1, target="."
    https_rdata.extend_from_slice(&SVCB_PARAM_ECH.to_be_bytes());
    https_rdata.extend_from_slice(&4u16.to_be_bytes());
    https_rdata.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    let https_resp = DnsMessage {
        header: DnsHeader {
            id: 2,
            flags: 0x8180,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![DnsQuestion {
            name: "docs.rs".to_owned(),
            qtype: TYPE_HTTPS,
            qclass: CLASS_IN,
        }],
        answers: vec![DnsRecord {
            name: "docs.rs".to_owned(),
            rtype: TYPE_HTTPS,
            rclass: CLASS_IN,
            ttl: 300,
            rdata: https_rdata,
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
    .to_bytes()
    .expect("encode https");
    responses.insert("docs.rs".to_owned(), https_resp);

    (policy, lists_blk, responses)
}

struct FixedUpstream(Vec<u8>);

#[async_trait]
impl GatewayUpstreamResolver for FixedUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let Ok(mut answer) = DnsMessage::parse(&self.0) else {
            return Ok(self.0.clone());
        };
        let query = DnsMessage::parse(query)?;
        answer.header.id = query.header.id;
        answer.questions = query.questions;
        Ok(answer.to_bytes()?)
    }
}

/// An answer to `alias.test` with one record.
fn answer(rtype: u16, rdata: Vec<u8>) -> Vec<u8> {
    DnsMessage {
        header: DnsHeader {
            id: 1,
            flags: 0x8180,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![DnsQuestion {
            name: "alias.test".to_owned(),
            qtype: rtype,
            qclass: CLASS_IN,
        }],
        answers: vec![DnsRecord {
            name: "alias.test".to_owned(),
            rtype,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
    .to_bytes()
    .expect("encode answer")
}

#[tokio::test]
async fn the_gateway_checks_aliases_and_refuses_answers_it_cannot_read() {
    let (policy, lists_blk, _) = build_gateway_fixtures();
    let gateway = |upstream: Vec<u8>| {
        DnsGateway::new(
            GatewayProfile::new(policy.clone()).with_blocklist(lists_blk.clone()),
            Arc::new(FixedUpstream(upstream)),
        )
    };
    let query = build_query(1, "alias.test", TYPE_A).expect("query");

    let resolver_alias = answer(TYPE_CNAME, b"\x03dns\x06google\x00".to_vec());
    let outcome = gateway(resolver_alias)
        .handle_query(None, &query, 2_000)
        .await
        .expect("a blocked answer");
    assert!(outcome.blocked);
    let blocked = DnsMessage::parse(&outcome.response_packet).expect("parse");
    assert_eq!(blocked.header.rcode(), RCODE_NXDOMAIN);

    let truncated_https = answer(TYPE_HTTPS, vec![0]);
    for unreadable in [vec![0, 1, 2], truncated_https] {
        assert!(matches!(
            gateway(unreadable).handle_query(None, &query, 2_000).await,
            Err(DnsGatewayError::Wire(_))
        ));
    }
}

#[tokio::test]
async fn places_to_get_help_resolve_through_the_gateway_while_its_list_is_damaged() {
    let (mut policy, mut lists_blk, _) = build_gateway_fixtures();
    policy.domains.deny.push("aa.org".to_owned());
    *lists_blk.last_mut().expect("a byte") ^= 1;
    let gateway = DnsGateway::new(
        GatewayProfile::new(policy).with_blocklist(lists_blk),
        Arc::new(FixedUpstream(answer(
            TYPE_CNAME,
            b"\x04edge\x07hosting\x04test\x00".to_vec(),
        ))),
    );
    let ask = async |name: &str| {
        let query = build_query(1, name, TYPE_A).expect("query");
        gateway.handle_query(None, &query, 2_000).await
    };
    assert!(!ask("www.988lifeline.org").await.expect("answer").blocked);
    assert!(ask("aa.org").await.expect("answer").blocked);
    for other in ["undecided.test", "not988lifeline.org", "dns.gamban.com"] {
        assert!(
            matches!(ask(other).await, Err(DnsGatewayError::Blocklist(_))),
            "{other}"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_doh_dot_wireguard_and_gateway_witness_end_to_end() {
    let (policy, lists_blk, upstream_responses) = build_gateway_fixtures();
    let default_profile = GatewayProfile::new(policy.clone()).with_blocklist(lists_blk.clone());
    let gateway = Arc::new(DnsGateway::new(
        default_profile,
        Arc::new(MockGatewayUpstream {
            responses: upstream_responses,
        }),
    ));

    let db = Database::open_in_memory(generate_master_key()).expect("in-memory sqlite");
    let t0 = 1_798_200_000;
    let clock = Arc::new(ManualServerClock::new(t0));
    let mem_notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Warn, mem_notifier.clone());

    let (bootstrap, bootstrap_token) = BootstrapToken::generate();
    let state = Arc::new(
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
            .with_gateway(Arc::clone(&gateway))
            .with_bootstrap_token(bootstrap),
    );
    let (addr, server_handle) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    let base_url = format!("http://{addr}");
    let http = Client::new();

    // 1. Live RFC 8484 POST /dns-query: SafeSearch CNAME rewrite
    let q_google = build_query(101, "www.google.com", TYPE_A).expect("q_google");
    let resp_google = http
        .post(format!("{base_url}/dns-query"))
        .header("Content-Type", DOH_CONTENT_TYPE)
        .body(q_google)
        .send()
        .await
        .expect("post doh google");
    assert_eq!(resp_google.status(), StatusCode::OK);
    assert_eq!(
        resp_google
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(DOH_CONTENT_TYPE)
    );
    let parsed_google =
        DnsMessage::parse(&resp_google.bytes().await.expect("google bytes")).expect("parse");
    assert_eq!(parsed_google.header.rcode(), RCODE_NOERROR);
    assert_eq!(
        extract_alias_targets(&parsed_google).expect("targets"),
        vec!["forcesafesearch.google.com".to_owned()]
    );

    // 2. Live RFC 8484 GET /dns-query?dns=<base64url>: compiled lists.blk wildcard deny
    let q_blk = build_query(102, "cdn.explicit-mirror.test", TYPE_A).expect("q_blk");
    let q_blk_b64 = URL_SAFE_NO_PAD.encode(&q_blk);
    let resp_blk = http
        .get(format!("{base_url}/dns-query?dns={q_blk_b64}"))
        .send()
        .await
        .expect("get doh lists.blk");
    assert_eq!(resp_blk.status(), StatusCode::OK);
    let parsed_blk = DnsMessage::parse(&resp_blk.bytes().await.expect("blk bytes")).expect("parse");
    assert_eq!(parsed_blk.header.rcode(), RCODE_NXDOMAIN);

    // 3. Live RFC 8484 POST /dns-query: CNAME cloaking through lists.blk blocked -> NXDOMAIN
    let q_cloak = build_query(103, "innocent-alias.test", TYPE_A).expect("q_cloak");
    let resp_cloak = http
        .post(format!("{base_url}/dns-query"))
        .header("Content-Type", DOH_CONTENT_TYPE)
        .body(q_cloak)
        .send()
        .await
        .expect("post doh cloak");
    assert_eq!(resp_cloak.status(), StatusCode::OK);
    let parsed_cloak =
        DnsMessage::parse(&resp_cloak.bytes().await.expect("cloak bytes")).expect("parse");
    assert_eq!(parsed_cloak.header.rcode(), RCODE_NXDOMAIN);

    // 4. Live RFC 8484 GET /dns-query: RFC 9460 HTTPS ECH parameter stripped
    let q_https = build_query(104, "docs.rs", TYPE_HTTPS).expect("q_https");
    let resp_https = http
        .get(format!(
            "{base_url}/dns-query?dns={}",
            URL_SAFE_NO_PAD.encode(&q_https)
        ))
        .send()
        .await
        .expect("get doh https");
    assert_eq!(resp_https.status(), StatusCode::OK);
    let parsed_https =
        DnsMessage::parse(&resp_https.bytes().await.expect("https bytes")).expect("parse");
    assert_eq!(parsed_https.header.rcode(), RCODE_NOERROR);
    assert_eq!(
        parsed_https.answers[0].rdata,
        vec![0, 1, 0],
        "ECH param must be stripped from HTTPS rdata"
    );

    // 5. Reject wrong Content-Type with 415 Unsupported Media Type
    let wrong_ct = http
        .post(format!("{base_url}/dns-query"))
        .header("Content-Type", "text/plain")
        .body(vec![0u8; 16])
        .send()
        .await
        .expect("wrong ct");
    assert_eq!(wrong_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 6. RFC 7858 DoT 2-byte length-prefixed stream framing round-trip (2 pipelined queries)
    let (mut client_stream, server_stream) = tokio::io::duplex(4096);
    let gw_for_dot = Arc::clone(&gateway);
    let dot_task =
        tokio::spawn(async move { handle_dot_stream(server_stream, &gw_for_dot, None, t0).await });

    let dot_q1 = build_query(201, "explicit-blocked.test", TYPE_A).expect("dot q1");
    let dot_q2 = build_query(202, "www.google.com", TYPE_A).expect("dot q2");
    for q in [&dot_q1, &dot_q2] {
        let len_be = u16::try_from(q.len()).expect("len u16").to_be_bytes();
        client_stream.write_all(&len_be).await.expect("write len");
        client_stream.write_all(q).await.expect("write body");
    }
    client_stream.shutdown().await.expect("shutdown write");

    let mut resp_len_buf = [0u8; 2];
    client_stream
        .read_exact(&mut resp_len_buf)
        .await
        .expect("read r1 len");
    let mut r1 = vec![0u8; usize::from(u16::from_be_bytes(resp_len_buf))];
    client_stream.read_exact(&mut r1).await.expect("read r1");
    assert_eq!(
        DnsMessage::parse(&r1).expect("parse r1").header.rcode(),
        RCODE_NXDOMAIN
    );

    client_stream
        .read_exact(&mut resp_len_buf)
        .await
        .expect("read r2 len");
    let mut r2 = vec![0u8; usize::from(u16::from_be_bytes(resp_len_buf))];
    client_stream.read_exact(&mut r2).await.expect("read r2");
    let parsed_r2 = DnsMessage::parse(&r2).expect("parse r2");
    assert_eq!(
        extract_alias_targets(&parsed_r2).expect("targets"),
        vec!["forcesafesearch.google.com".to_owned()]
    );

    let handled_count = dot_task.await.expect("dot join").expect("dot ok");
    assert_eq!(handled_count, 2);

    // 7. Declarative WireGuard DNS-only split-tunnel config generator
    let wg_conf = render_wireguard_dns_config(&WireGuardDnsConfig {
        client_private_key: "CLIENT_PRIV_KEY_B64=".to_owned(),
        client_address_cidr: "10.77.0.2/32".to_owned(),
        gateway_dns_ip: "10.77.0.1".to_owned(),
        server_public_key: "SERVER_PUB_KEY_B64=".to_owned(),
        preshared_key: Some("PSK_B64=".to_owned()),
        server_endpoint: "dns.vigil.example:51820".to_owned(),
        persistent_keepalive_sec: 25,
        mtu: Some(1280),
    });
    assert!(wg_conf.contains("DNS = 10.77.0.1"));
    assert!(wg_conf.contains("AllowedIPs = 10.77.0.1/32"));
    assert!(wg_conf.contains("PresharedKey = PSK_B64="));
    assert!(wg_conf.contains("PersistentKeepalive = 25"));
    assert!(wg_conf.contains("MTU = 1280"));

    // 8. GatewayWitness: home-enrolled device queries /dns-query/{profile_id} at t0,
    //    then stops querying DNS while continuing signed heartbeats -> GATEWAY_WITNESS_MISSING!
    let mod_kp = ModeratorKeypair::generate();
    assert_eq!(
        http.post(format!("{base_url}/api/v1/mod/register"))
            .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
            .json(&serde_json::json!({
                "email": "gwmod@exokomodo.test",
                "display_name": "Gateway Mod",
                "password": "strong-gw-password",
                "signing_pk_b64": mod_kp.public_key().to_base64url(),
            }))
            .send()
            .await
            .expect("reg mod")
            .status(),
        StatusCode::CREATED
    );
    let mod_tok = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "gwmod@exokomodo.test",
            "password": "strong-gw-password",
        }))
        .send()
        .await
        .expect("login")
        .json::<serde_json::Value>()
        .await
        .expect("login json")["token"]
        .as_str()
        .expect("tok")
        .to_owned();

    let user_id = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod_tok)
        .json(&serde_json::json!({ "display_name": "Home User" }))
        .send()
        .await
        .expect("create user")
        .json::<serde_json::Value>()
        .await
        .expect("user json")["id"]
        .as_str()
        .expect("uid")
        .to_owned();

    let enr_tok = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod_tok)
        .json(&serde_json::json!({ "user_id": user_id }))
        .send()
        .await
        .expect("enroll start")
        .json::<serde_json::Value>()
        .await
        .expect("enr json")["enrollment_token"]
        .as_str()
        .expect("enr tok")
        .to_owned();

    let dev_kp = DeviceKeypair::generate();
    let device_id = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": enr_tok,
            "device_name": "LivingRoom-Laptop",
            "platform": "linux",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll dev")
        .json::<serde_json::Value>()
        .await
        .expect("dev json")["device_id"]
        .as_str()
        .expect("dev id")
        .to_owned();

    // Enroll home device with 1800s DNS gateway witness grace window and bind profile `home-laptop`.
    GatewayWitness::enroll_home_device(&state.db, &device_id, 1_800, None)
        .expect("enroll gateway witness");
    gateway.register_profile(
        "home-laptop",
        GatewayProfile::new(policy)
            .with_blocklist(lists_blk)
            .with_device_id(&device_id),
    );

    // Send live DoH query on /dns-query/home-laptop at t0 -> records last_dns_query_at = t0.
    let q_home = build_query(301, "docs.rs", TYPE_A).expect("q_home");
    let home_doh = http
        .post(format!("{base_url}/dns-query/home-laptop"))
        .header("Content-Type", DOH_CONTENT_TYPE)
        .body(q_home)
        .send()
        .await
        .expect("profile doh");
    assert_eq!(home_doh.status(), StatusCode::OK);
    assert_eq!(
        state
            .db
            .get_gateway_witness(&device_id)
            .expect("get witness")
            .expect("witness exists")
            .last_dns_query_at,
        Some(t0)
    );

    // Advance 2000s (> 1800s grace), send a valid signed device heartbeat while silent on DNS gateway!
    let t1 = clock.advance(2_000);
    let hb = sign_heartbeat(
        HeartbeatPayload {
            device_id: device_id.clone(),
            seq: 1,
            device_unix_ts: t1,
            monotonic_uptime_sec: 2_000,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.1.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        },
        &dev_kp,
    )
    .expect("sign hb");
    let hb_body = serde_json::to_vec(&hb).expect("ser hb");
    let hb_sig = sign_device_request(&dev_kp, "POST", "/api/v1/heartbeat", t1, &hb_body);
    assert_eq!(
        http.post(format!("{base_url}/api/v1/heartbeat"))
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &device_id)
            .header("X-Device-Timestamp", t1.to_string())
            .header("X-Device-Signature", hb_sig)
            .body(hb_body)
            .send()
            .await
            .expect("send hb")
            .status(),
        StatusCode::OK
    );

    let findings = GatewayWitness::sweep(&state)
        .await
        .expect("gateway witness sweep");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].device_id, device_id);
    assert_eq!(findings[0].silent_secs, 2_000);

    // Verify GATEWAY_WITNESS_MISSING persisted in SQLite tamper_events & dispatched to alerts!
    let events: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/events"))
        .bearer_auth(&mod_tok)
        .send()
        .await
        .expect("list events")
        .json()
        .await
        .expect("events json");
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "GATEWAY_WITNESS_MISSING" && e["severity"] == "HIGH_TAMPER"),
        "expected GATEWAY_WITNESS_MISSING in SQLite tamper_events: {events:?}"
    );
    assert!(
        mem_notifier
            .snapshot()
            .iter()
            .any(|a| a.kind == TamperEventKind::GatewayWitnessMissing),
        "expected GATEWAY_WITNESS_MISSING alert dispatched"
    );

    // Second sweep without new query does not spam duplicate alerts.
    let repeat_findings = GatewayWitness::sweep(&state).await.expect("repeat sweep");
    assert_eq!(repeat_findings, []);

    server_handle.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn matrix_signal_multimod_fanout_and_2of2_unenroll_quorum() {
    // 1. Spin up mock Matrix homeserver + Signal-cli-rest-api HTTP servers.
    let captured_matrix: Arc<Mutex<Vec<CapturedMatrix>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_signal: Arc<Mutex<Vec<CapturedSignal>>> = Arc::new(Mutex::new(Vec::new()));

    let mx_store = Arc::clone(&captured_matrix);
    let sig_store = Arc::clone(&captured_signal);
    let mock_router = Router::new()
        .route(
            "/_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}",
            put(
                move |AxumPath((room_id, txn_id)): AxumPath<(String, String)>,
                      headers: HeaderMap,
                      axum::Json(body): axum::Json<serde_json::Value>| {
                    let store = Arc::clone(&mx_store);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        store.lock().expect("mx lock").push(CapturedMatrix {
                            room_id,
                            txn_id,
                            auth,
                            body,
                        });
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "event_id": "$evt_ok" })),
                        )
                    }
                },
            ),
        )
        .route(
            "/v2/send",
            post(
                move |headers: HeaderMap, axum::Json(body): axum::Json<serde_json::Value>| {
                    let store = Arc::clone(&sig_store);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        store
                            .lock()
                            .expect("sig lock")
                            .push(CapturedSignal { auth, body });
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({ "timestamp": "1798300000" })),
                        )
                    }
                },
            ),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock notify server");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    // 2. Spin up ephemeral vigil-server.
    let db = Database::open_in_memory(generate_master_key()).expect("in-memory sqlite");
    let t0 = 1_798_300_000;
    let clock = Arc::new(ManualServerClock::new(t0));
    let (bootstrap, bootstrap_token) = BootstrapToken::generate();
    let state = Arc::new(
        AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new().with_destinations(DestinationPolicy::new(vec![
                format!("http://{mock_addr}").parse().expect("destination"),
            ])),
        )
        .with_bootstrap_token(bootstrap),
    );
    let (addr, server_handle) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn vigil-server");
    let base_url = format!("http://{addr}");
    let http = Client::new();

    // 3. Register 3 moderators: primary (mod1), quorum_cosigner/backup (mod2), and unassigned (mod3).
    let mod1_kp = ModeratorKeypair::generate();
    let mod2_kp = ModeratorKeypair::generate();
    let mod3_kp = ModeratorKeypair::generate();

    let mod1_password = uuid::Uuid::new_v4().to_string();
    let reg1: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
        .json(&serde_json::json!({
            "email": "primary@exokomodo.test",
            "display_name": "Primary Mod",
            "password": mod1_password,
            "signing_pk_b64": mod1_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reg1")
        .json()
        .await
        .expect("reg1 json");
    let mod1_id = reg1["moderator"]["id"]
        .as_str()
        .expect("mod1 id")
        .to_owned();
    let mod1_tok = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({ "email": "primary@exokomodo.test", "password": mod1_password }))
        .send()
        .await
        .expect("login1")
        .json::<serde_json::Value>()
        .await
        .expect("login1 json")["token"]
        .as_str()
        .expect("tok1")
        .to_owned();

    let reg2: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({
            "email": "cosigner@exokomodo.test",
            "display_name": "Backup Cosigner",
            "password": "pw-cosigner-456",
            "signing_pk_b64": mod2_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reg2")
        .json()
        .await
        .expect("reg2 json");
    let mod2_id = reg2["moderator"]["id"]
        .as_str()
        .expect("mod2 id")
        .to_owned();
    let mod2_tok = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({ "email": "cosigner@exokomodo.test", "password": "pw-cosigner-456" }))
        .send()
        .await
        .expect("login2")
        .json::<serde_json::Value>()
        .await
        .expect("login2 json")["token"]
        .as_str()
        .expect("tok2")
        .to_owned();

    let reg3: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({
            "email": "outsider@exokomodo.test",
            "display_name": "Unassigned Mod",
            "password": "pw-outsider-789",
            "signing_pk_b64": mod3_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("reg3")
        .json()
        .await
        .expect("reg3 json");
    let _mod3_id = reg3["moderator"]["id"]
        .as_str()
        .expect("mod3 id")
        .to_owned();
    let mod3_tok = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({ "email": "outsider@exokomodo.test", "password": "pw-outsider-789" }))
        .send()
        .await
        .expect("login3")
        .json::<serde_json::Value>()
        .await
        .expect("login3 json")["token"]
        .as_str()
        .expect("tok3")
        .to_owned();

    // 4. Create user (primary=mod1), assign mod2 as `quorum_cosigner`, enroll device.
    let user_id = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({ "display_name": "Quorum Protected User" }))
        .send()
        .await
        .expect("create user")
        .json::<serde_json::Value>()
        .await
        .expect("user json")["id"]
        .as_str()
        .expect("uid")
        .to_owned();

    assert_eq!(
        http.post(format!("{base_url}/api/v1/mod/assignments"))
            .bearer_auth(&mod1_tok)
            .json(&serde_json::json!({
                "moderator_id": mod2_id,
                "user_id": user_id,
                "role": "quorum_cosigner",
            }))
            .send()
            .await
            .expect("assign cosigner")
            .status(),
        StatusCode::CREATED
    );

    let enr_tok = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({ "user_id": user_id }))
        .send()
        .await
        .expect("enroll start")
        .json::<serde_json::Value>()
        .await
        .expect("enr json")["enrollment_token"]
        .as_str()
        .expect("enr tok")
        .to_owned();

    let dev_kp = DeviceKeypair::generate();
    let device_id = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": enr_tok,
            "device_name": "MacBook-Pro",
            "platform": "macos",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll")
        .json::<serde_json::Value>()
        .await
        .expect("dev json")["device_id"]
        .as_str()
        .expect("dev id")
        .to_owned();

    // 5. Configure Matrix alert channel for mod1 and Signal alert channel for mod2 via REST API!
    assert_eq!(
        http.put(format!("{base_url}/api/v1/mod/alerts/channels"))
            .bearer_auth(&mod1_tok)
            .json(&serde_json::json!({
                "kind": "matrix",
                "min_severity": "HIGH_TAMPER",
                "config": {
                    "homeserver_url": format!("http://{mock_addr}"),
                    "room_id": "!vigilmod:matrix.example.test",
                    "access_token": "syt_vigil_secret_token",
                }
            }))
            .send()
            .await
            .expect("put matrix channel")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.put(format!("{base_url}/api/v1/mod/alerts/channels"))
            .bearer_auth(&mod2_tok)
            .json(&serde_json::json!({
                "kind": "signal",
                "min_severity": "HIGH_TAMPER",
                "config": {
                    "api_url": format!("http://{mock_addr}"),
                    "sender_number": "+15550001111",
                    "recipients": ["+15550002222"],
                    "bearer_token": "signal-proxy-secret",
                }
            }))
            .send()
            .await
            .expect("put signal channel")
            .status(),
        StatusCode::OK
    );

    // 6. Advance clock past heartbeat_grace_sec (14400s) and run dead-man's-switch sweep ->
    //    must fan out CRITICAL_DEADMAN to BOTH mod1 (Matrix) AND mod2 (Signal)!
    clock.advance(15_000);
    let transitions = sweep_deadman_switch(&state).await.expect("deadman sweep");
    assert_eq!(transitions.len(), 1);
    assert_eq!(transitions[0].to_state, "missing");

    state.dispatcher.idle().await;
    let mx_deliveries = captured_matrix.lock().expect("mx lock").clone();
    assert_eq!(
        mx_deliveries.len(),
        1,
        "primary moderator must receive Matrix alert"
    );
    assert_eq!(mx_deliveries[0].room_id, "!vigilmod:matrix.example.test");
    assert!(mx_deliveries[0].txn_id.starts_with("vigil_"));
    assert_eq!(mx_deliveries[0].auth, "Bearer syt_vigil_secret_token");
    assert_eq!(mx_deliveries[0].body["msgtype"], "m.text");
    assert!(
        mx_deliveries[0].body["body"]
            .as_str()
            .expect("matrix body")
            .contains("CRITICAL_DEADMAN")
    );

    let sig_deliveries = captured_signal.lock().expect("sig lock").clone();
    assert_eq!(
        sig_deliveries.len(),
        1,
        "backup/cosigner moderator must receive Signal alert"
    );
    assert_eq!(sig_deliveries[0].auth, "Bearer signal-proxy-secret");
    assert_eq!(sig_deliveries[0].body["number"], "+15550001111");
    assert_eq!(
        sig_deliveries[0].body["recipients"],
        serde_json::json!(["+15550002222"])
    );
    assert!(
        sig_deliveries[0].body["message"]
            .as_str()
            .expect("signal message")
            .contains("CRITICAL_DEADMAN")
    );

    // 7. 2-of-2 Multi-Moderator Unenroll Quorum Workflow!
    //    The device reports whose signatures release it, and later gets the complete message.
    let now = state.clock.now_unix_ts();
    let holders = cosigned::holders(&[&mod1_kp, &mod2_kp], 2);
    let sync = || async {
        let path = "/api/v1/release/sync";
        let body = serde_json::to_vec(&holders).expect("body");
        let sig = sign_device_request(&dev_kp, "POST", path, now, &body);
        let response = http
            .post(format!("{base_url}{path}"))
            .header("X-Device-Id", &device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", sig)
            .body(body)
            .send()
            .await
            .expect("sync");
        assert_eq!(response.status(), StatusCode::OK);
        response.json::<serde_json::Value>().await.expect("json")["release"].take()
    };
    assert!(sync().await.is_null());
    let release = cosigned::release(&device_id, (now, now + 3_600));
    let approve = |id: String, token: String, envelope: CosignedEnvelope| {
        http.post(format!("{base_url}/api/v1/mod/quorum/{id}/approve"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "envelope": envelope }))
            .send()
    };

    let create_quorum_resp = http
        .post(format!(
            "{base_url}/api/v1/mod/devices/{device_id}/unenroll-quorum"
        ))
        .bearer_auth(&mod1_tok)
        .json(&serde_json::json!({ "envelope": release.sign(&mod1_kp).expect("sign") }))
        .send()
        .await
        .expect("create quorum");
    assert_eq!(create_quorum_resp.status(), StatusCode::CREATED);
    let created_json: serde_json::Value = create_quorum_resp.json().await.expect("quorum json");
    let quorum_id = created_json["quorum"]["id"]
        .as_str()
        .expect("quorum_id")
        .to_owned();
    assert_eq!(created_json["quorum"]["status"], "pending");
    assert_eq!(created_json["quorum"]["required_approvals"], 2);
    assert_eq!(created_json["approvals"].as_array().expect("arr").len(), 1);
    assert!(sync().await.is_null());

    // A second approval by mod1 MUST be rejected (409 Conflict)!
    let own = release.sign(&mod1_kp).expect("sign");
    let self_approve = approve(quorum_id.clone(), mod1_tok.clone(), own).await;
    assert_eq!(
        self_approve.expect("self approve").status(),
        StatusCode::CONFLICT
    );

    // Unassigned mod3 MUST be rejected (403 Forbidden)!
    let foreign = cosigned::sign_all(&release, &[&mod1_kp, &mod3_kp]);
    let unassigned = approve(quorum_id.clone(), mod3_tok.clone(), foreign).await;
    assert_eq!(
        unassigned.expect("unassigned approve").status(),
        StatusCode::FORBIDDEN
    );

    // Both assigned moderators can list the pending quorum via GET /api/v1/mod/quorum.
    let mod2_quorum_list: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/quorum"))
        .bearer_auth(&mod2_tok)
        .send()
        .await
        .expect("list quorum")
        .json()
        .await
        .expect("quorum list json");
    assert_eq!(mod2_quorum_list.len(), 1);
    assert_eq!(mod2_quorum_list[0]["request"]["id"], quorum_id);
    assert_eq!(mod2_quorum_list[0]["request"]["status"], "pending");

    // The second moderator adds a signature to the listed message, which completes it.
    let mut envelope: CosignedEnvelope =
        serde_json::from_value(mod2_quorum_list[0]["envelope"].clone()).expect("envelope");
    envelope
        .add_signature(CosignedKind::Release, &mod2_kp)
        .expect("sign");
    let approve_resp = approve(quorum_id, mod2_tok.clone(), envelope).await;
    let approve_resp = approve_resp.expect("cosign approve");
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approved_json: serde_json::Value = approve_resp.json().await.expect("approved json");
    assert_eq!(approved_json["quorum"]["status"], "approved");
    let approvers = approved_json["approvals"]
        .as_array()
        .expect("approvals array");
    assert_eq!(approvers.len(), 2);
    assert_ne!(approvers[0]["moderator_id"], approvers[1]["moderator_id"]);

    // The device fetches it and checks it against the keys it pinned.
    let relayed: CosignedEnvelope = serde_json::from_value(sync().await).expect("release");
    let accepted = verify_release(&relayed, &holders, &device_id, now).expect("accepted");
    assert_eq!(accepted, release);

    // Silence unused variable warning for mod1_id while verifying audit contains both approvers.
    let audit: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/audit"))
        .bearer_auth(&mod1_tok)
        .send()
        .await
        .expect("list audit")
        .json()
        .await
        .expect("audit json");
    assert!(audit.iter().any(|row| {
        row["action"] == "UNENROLL_QUORUM_APPROVED"
            && row["details_json"]
                .as_str()
                .is_some_and(|d| d.contains(&mod1_id) && d.contains(&mod2_id))
    }));

    server_handle.abort();
    mock_handle.abort();
}
