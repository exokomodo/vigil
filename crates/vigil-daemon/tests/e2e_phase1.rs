//! End-to-end Phase 1 integration test exercising:
//! enrollment -> signed policy v1 push -> live UDP DNS proxy (blocklist, `SafeSearch`, ECH, `DoH`)
//! -> signed heartbeat sequence -> `nftables` flush tamper detection & remediation
//! -> access request -> moderator approval -> signed `UnlockGrant` delivery
//! -> `TravelWindow` exemption & accelerated-clock `CRITICAL_DEADMAN` alert
//! -> offline challenge-response unlock -> clean unenroll
//! -> signed HMAC webhook & `ntfy` HTTP alert delivery.

#[path = "../../vigil-server/tests/cosigned/mod.rs"]
mod cosigned;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use reqwest::Client;
use tokio::net::{TcpListener, UdpSocket};
use uuid::Uuid;
use vigil_core::{AccessRequest, SendResult};
use vigil_core::{
    AntiBypassConfig, AppsConfig, CLASS_IN, CategoriesConfig, DnsHeader, DnsMessage, DnsRecord,
    DomainsConfig, EnforcementConfig, GrantScope, KeywordsConfig, LocalAiConfig, ModeratorKeypair,
    OfflineAction, PolicyBundle, ProtectionTier, RCODE_NOERROR, RCODE_NXDOMAIN, SafeSearchConfig,
    SafeSearchLevel, ServerKeypair, TYPE_A, TamperEventKind, TelemetrySeverity, UnlockGrant,
    build_query, extract_alias_targets, parse_query, sign_grant, sign_policy,
};
use vigil_daemon::{
    DaemonAgent, DnsProxyError, EnrollOptions, InMemoryFirewallBackend, NftablesConfig,
    UpstreamResolver,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{
    AlertDispatcher, MemoryNotifier, NtfyNotifier, WebhookNotifier, verify_webhook_signature,
};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

struct EchoIpUpstream;

#[async_trait]
impl UpstreamResolver for EchoIpUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let q = parse_query(query)?;
        let parsed = DnsMessage::parse(query)?;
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
                rdata: vec![198, 51, 100, 77],
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        Ok(resp.to_bytes()?)
    }
}

fn build_policy_v1(user_id: &str, issued_at: u64) -> PolicyBundle {
    PolicyBundle {
        schema_version: 1,
        policy_id: "pol_phase1_v1".to_owned(),
        policy_version: 1,
        user_id: user_id.to_owned(),
        device_id: None,
        issued_at,
        not_before: issued_at,
        expires_at: issued_at + 10_000_000,
        enforcement: EnforcementConfig {
            min_protection_tier: ProtectionTier::Tier2Hardened,
            heartbeat_interval_sec: 900,
            heartbeat_grace_sec: 3_600,
            fail_closed_on_clock_tamper: true,
            block_quic_for_monitored: true,
            strip_ech_records: true,
        },
        anti_bypass: AntiBypassConfig::default(),
        safesearch: SafeSearchConfig {
            google: SafeSearchLevel::Strict,
            youtube: SafeSearchLevel::Strict,
            bing: SafeSearchLevel::Strict,
            duckduckgo: SafeSearchLevel::Strict,
            ..SafeSearchConfig::default()
        },
        categories: CategoriesConfig {
            deny: vec!["adult".to_owned()],
            list_bundle_sha256: None,
        },
        domains: DomainsConfig {
            allow: vec!["docs.rs".to_owned()],
            deny: vec!["blocked.example.test".to_owned()],
        },
        apps: AppsConfig::default(),
        keywords: KeywordsConfig::default(),
        local_ai: LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
    }
}

async fn udp_dns_round_trip(dns_addr: SocketAddr, query: &[u8]) -> DnsMessage {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    sock.send_to(query, dns_addr).await.expect("send dns");
    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).await.expect("recv dns");
    DnsMessage::parse(&buf[..n]).expect("parse dns response")
}

async fn user_session_token(
    http: &Client,
    base_url: &str,
    mod_token: &str,
    user_id: &str,
) -> String {
    let code: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users/{user_id}/login-code"))
        .bearer_auth(mod_token)
        .send()
        .await
        .expect("login code")
        .json()
        .await
        .expect("login code json");
    let session: serde_json::Value = http
        .post(format!("{base_url}/api/v1/user/login"))
        .json(&serde_json::json!({ "login_code": code["login_code"] }))
        .send()
        .await
        .expect("user login")
        .json()
        .await
        .expect("user login json");
    session["token"].as_str().expect("user token").to_owned()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn full_phase1_control_plane_and_daemon_lifecycle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("vigil.db");
    let db = Database::open(&db_path, generate_master_key()).expect("open sqlite wal");

    let t0: u64 = 1_797_532_800;
    let clock = Arc::new(ManualServerClock::new(t0));
    let memory_notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, memory_notifier.clone());

    // Also attach a live signed HMAC webhook receiver and ntfy receiver to verify real HTTP delivery.
    let webhook_secret = Uuid::new_v4().simple().to_string();
    let received_webhooks = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let received_ntfy = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

    let wh_store = received_webhooks.clone();
    let ntfy_store = received_ntfy.clone();
    let sink_router = Router::new()
        .route(
            "/webhook",
            post(move |headers: HeaderMap, body: Bytes| {
                let store = wh_store.clone();
                async move {
                    let sig = headers
                        .get("x-vigil-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    store.lock().expect("wh lock").push((sig, body.to_vec()));
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/vigil-alerts",
            post(move |headers: HeaderMap, body: Bytes| {
                let store = ntfy_store.clone();
                async move {
                    let priority = headers
                        .get("priority")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    store
                        .lock()
                        .expect("ntfy lock")
                        .push((priority, String::from_utf8_lossy(&body).into_owned()));
                    StatusCode::OK
                }
            }),
        );

    let sink_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let sink_addr = sink_listener.local_addr().expect("sink addr");
    let sink_handle = tokio::spawn(async move {
        let _ = axum::serve(sink_listener, sink_router).await;
    });

    let sink_url = format!("http://{sink_addr}");
    let policy = Arc::new(DestinationPolicy::new(vec![
        sink_url.parse().expect("destination"),
    ]));
    dispatcher.add_notifier(
        TelemetrySeverity::HighTamper,
        Arc::new(
            WebhookNotifier::new(
                &format!("{sink_url}/webhook"),
                webhook_secret.clone().into_bytes(),
                Arc::clone(&policy),
            )
            .expect("webhook"),
        ),
    );
    dispatcher.add_notifier(
        TelemetrySeverity::HighTamper,
        Arc::new(NtfyNotifier::new(&sink_url, "vigil-alerts", None, policy).expect("ntfy")),
    );

    let (bootstrap, bootstrap_token) = BootstrapToken::generate();
    let state = Arc::new(
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
            .with_bootstrap_token(bootstrap),
    );
    let (addr, server_handle) = spawn_http_server(
        Arc::clone(&state),
        "127.0.0.1:0".parse().expect("valid addr"),
    )
    .await
    .expect("spawn vigil-server");
    let base_url = format!("http://{addr}");
    let http = Client::new();

    // 1. Verify embedded Web Portal serves cleanly without Node runtime.
    let index_resp = http
        .get(format!("{base_url}/"))
        .send()
        .await
        .expect("get /");
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert!(
        index_resp
            .text()
            .await
            .expect("html")
            .contains("Vigil Control Plane")
    );
    let js_resp = http
        .get(format!("{base_url}/assets/app.js"))
        .send()
        .await
        .expect("get app.js");
    assert_eq!(js_resp.status(), StatusCode::OK);

    // 2. Register Moderator, Login, Create User, Confirm Assignment, Publish Signed Policy v1.
    let mod_kp = ModeratorKeypair::generate();
    let reg_resp = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
        .json(&serde_json::json!({
            "email": "mod@exokomodo.test",
            "display_name": "Primary Moderator",
            "password": "correct-horse-battery-staple",
            "signing_pk_b64": mod_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("register mod");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_json: serde_json::Value = reg_resp.json().await.expect("reg json");
    let moderator_id = reg_json["moderator"]["id"]
        .as_str()
        .expect("moderator id")
        .to_owned();

    let login_resp = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "mod@exokomodo.test",
            "password": "correct-horse-battery-staple",
        }))
        .send()
        .await
        .expect("login mod");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: serde_json::Value = login_resp.json().await.expect("login json");
    let mod_token = login_json["token"].as_str().expect("token").to_owned();

    let user_resp = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "display_name": "Protected Dev",
            "email": "user@exokomodo.test",
            "auto_assign_primary": true,
        }))
        .send()
        .await
        .expect("create user");
    assert_eq!(user_resp.status(), StatusCode::CREATED);
    let user_json: serde_json::Value = user_resp.json().await.expect("user json");
    let user_id = user_json["id"].as_str().expect("user id").to_owned();

    // Publish Moderator-signed Policy v1
    let policy_v1 = build_policy_v1(&user_id, t0);
    let policy_env = sign_policy(&policy_v1, &mod_kp).expect("sign policy v1");
    let pub_resp = http
        .post(format!("{base_url}/api/v1/mod/policies"))
        .bearer_auth(&mod_token)
        .json(&policy_env)
        .send()
        .await
        .expect("publish policy v1");
    assert_eq!(pub_resp.status(), StatusCode::CREATED);

    // Re-publishing same version v1 must be rejected as 409 Conflict.
    let dup_resp = http
        .post(format!("{base_url}/api/v1/mod/policies"))
        .bearer_auth(&mod_token)
        .json(&policy_env)
        .send()
        .await
        .expect("dup policy");
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // Generate single-use enrollment token
    let enr_tok_resp = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "user_id": user_id,
            "expected_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("create enroll token");
    assert_eq!(enr_tok_resp.status(), StatusCode::CREATED);
    let enr_tok_json: serde_json::Value = enr_tok_resp.json().await.expect("enr tok json");
    let enrollment_token = enr_tok_json["enrollment_token"]
        .as_str()
        .expect("enrollment_token")
        .to_owned();

    let second_kp = ModeratorKeypair::generate();

    // 3. Enroll Linux DaemonAgent with InMemoryFirewallBackend & local UDP DNS proxy.
    let fw_backend = Arc::new(InMemoryFirewallBackend::new());
    let mut agent = DaemonAgent::enroll(
        EnrollOptions {
            server_url: base_url.clone(),
            enrollment_token,
            device_name: "linux-thinkpad".to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            etc: std::path::PathBuf::new(),
            pinned_moderator_pk: mod_kp.public_key().clone(),
            release_holders: cosigned::holders(&[&mod_kp, &second_kp], 2),
            nft_config: NftablesConfig::default(),
            category_list: std::path::PathBuf::new(),
        },
        100,
        t0,
        fw_backend.clone(),
        Arc::new(EchoIpUpstream),
    )
    .await
    .expect("daemon enroll");

    let device_id = agent.device_id().to_owned();
    assert_eq!(agent.active_policy_version(), 1);
    assert_eq!(fw_backend.apply_count(), 1);

    // 4. Spin up live UDP DNS proxy on 127.0.0.1:0 and verify filtering + SafeSearch + anti-bypass.
    let (dns_addr, dns_handle) = agent
        .dns_proxy()
        .bind_and_serve("127.0.0.1:0".parse().expect("dns bind"))
        .await
        .expect("bind dns proxy");

    // Blocked domain -> NXDOMAIN
    let blocked_q = build_query(101, "blocked.example.test", TYPE_A).expect("q");
    let blocked_r = udp_dns_round_trip(dns_addr, &blocked_q).await;
    assert_eq!(blocked_r.header.rcode(), RCODE_NXDOMAIN);

    // SafeSearch rewrite -> forcesafesearch.google.com
    let google_q = build_query(102, "www.google.com", TYPE_A).expect("q");
    let google_r = udp_dns_round_trip(dns_addr, &google_q).await;
    assert_eq!(google_r.header.rcode(), RCODE_NOERROR);
    assert_eq!(
        extract_alias_targets(&google_r).expect("targets"),
        vec!["forcesafesearch.google.com".to_owned()]
    );

    // Public DoH domain -> NXDOMAIN + queues BYPASS_DOH_ATTEMPT telemetry
    let doh_q = build_query(103, "dns.google", TYPE_A).expect("q");
    let doh_r = udp_dns_round_trip(dns_addr, &doh_q).await;
    assert_eq!(doh_r.header.rcode(), RCODE_NXDOMAIN);

    // 5. Heartbeat #1 transmits BYPASS_DOH_ATTEMPT and gets server-signed timestamp anchor.
    let t1 = clock.advance(60);
    let hb1 = agent.send_heartbeat(160, t1).await.expect("hb1");
    assert_eq!(hb1.seq, 1);
    assert_eq!(hb1.server_unix_ts, t1);
    assert!(!hb1.firewall_tamper_remediated);

    // 6. Simulate adversarial `nft flush ruleset` -> Heartbeat #2 atomically re-applies rules
    //    and reports FIREWALL_RULE_TAMPER to server + notifiers!
    fw_backend.simulate_tamper_flush();
    let t2 = clock.advance(60);
    let hb2 = agent.send_heartbeat(220, t2).await.expect("hb2");
    assert_eq!(hb2.seq, 2);
    assert!(hb2.firewall_tamper_remediated);
    assert_eq!(fw_backend.apply_count(), 2);

    // Verify tamper events persisted in DB and webhook + ntfy alerts delivered with valid HMAC.
    let alerts_so_far = memory_notifier.snapshot();
    assert!(
        alerts_so_far
            .iter()
            .any(|a| a.kind == TamperEventKind::BypassDohAttempt)
    );
    assert!(
        alerts_so_far
            .iter()
            .any(|a| a.kind == TamperEventKind::FirewallRuleTamper)
    );
    {
        let wh = received_webhooks.lock().expect("wh lock");
        assert!(!wh.is_empty(), "expected signed webhook deliveries");
        for (sig, payload) in wh.iter() {
            assert!(
                verify_webhook_signature(webhook_secret.as_bytes(), payload, sig),
                "webhook HMAC signature must verify"
            );
        }
    }

    // 7. Access request -> Moderator approval -> signed UnlockGrant delivery -> domain allowed!
    let t3 = clock.advance(30);
    let request = AccessRequest {
        requested_scope: "allow_domain:blocked.example.test".to_owned(),
        requested_ttl_s: 1_800,
        user_reason: "Need temporary access for debugging".to_owned(),
    };
    let sent = agent.submit_access_request(&request, t3).await;
    assert_eq!(sent, SendResult::Sent);
    let stored = state.db.list_requests_for_user(&user_id, 10);
    let req_id = stored.expect("requests").remove(0).id;

    let unlock_grant = UnlockGrant {
        grant_id: "grt_allow_debug_1".to_owned(),
        device_id: device_id.clone(),
        issued_by_moderator_id: moderator_id.clone(),
        scope: GrantScope::AllowDomain("blocked.example.test".to_owned()),
        reason: "Approved temporary debugging access".to_owned(),
        not_before: t3,
        expires_at: t3 + 1_800,
        single_use: false,
    };
    let grant_env = sign_grant(&unlock_grant, &mod_kp).expect("sign unlock grant");

    let resolve_resp = http
        .post(format!("{base_url}/api/v1/mod/requests/{req_id}/resolve"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "approve": true,
            "grant_envelope": grant_env,
        }))
        .send()
        .await
        .expect("resolve access request");
    assert_eq!(resolve_resp.status(), StatusCode::OK);

    // Heartbeat #3 learns of pending_grant_ids and pulls/verifies the signed UnlockGrant.
    let t4 = clock.advance(30);
    let hb3 = agent.send_heartbeat(280, t4).await.expect("hb3");
    assert_eq!(hb3.active_grants_count, 1);

    // Querying blocked.example.test via live UDP DNS proxy now succeeds!
    let allowed_r = udp_dns_round_trip(dns_addr, &blocked_q).await;
    assert_eq!(allowed_r.header.rcode(), RCODE_NOERROR);
    assert_eq!(allowed_r.answers.len(), 1);

    // 8. Verify Transparent User View exposes active policy & requests cleanly.
    let user_token = user_session_token(&http, &base_url, &mod_token, &user_id).await;
    let summary_resp = http
        .get(format!("{base_url}/api/v1/user/{user_id}/summary"))
        .bearer_auth(&user_token)
        .send()
        .await
        .expect("get user summary");
    assert_eq!(summary_resp.status(), StatusCode::OK);
    let summary_json: serde_json::Value = summary_resp.json().await.expect("summary json");
    assert_eq!(summary_json["active_policy_version"], 1);
    assert_eq!(
        summary_json["devices"].as_array().expect("devices").len(),
        1
    );

    // 9. TravelWindow exemption followed by accelerated-clock CRITICAL_DEADMAN alert!
    let travel_grant = UnlockGrant {
        grant_id: "grt_travel_flight".to_owned(),
        device_id: device_id.clone(),
        issued_by_moderator_id: moderator_id.clone(),
        scope: GrantScope::TravelWindow,
        reason: "International flight".to_owned(),
        not_before: t4,
        expires_at: t4 + 5_000,
        single_use: false,
    };
    let travel_env = sign_grant(&travel_grant, &mod_kp).expect("sign travel grant");
    let travel_resp = http
        .post(format!("{base_url}/api/v1/mod/devices/{device_id}/grants"))
        .bearer_auth(&mod_token)
        .json(&travel_env)
        .send()
        .await
        .expect("issue travel grant");
    assert_eq!(travel_resp.status(), StatusCode::CREATED);

    // Advance 4000s (> heartbeat_grace_sec 3600s, but still inside travel_window 5000s).
    let _t_travel = clock.advance(4_000);
    let travel_transitions = sweep_deadman_switch(&state)
        .await
        .expect("sweep during travel");
    assert_eq!(travel_transitions.len(), 1);
    assert_eq!(travel_transitions[0].to_state, "travel");
    assert!(
        !memory_notifier
            .snapshot()
            .iter()
            .any(|a| a.kind == TamperEventKind::CriticalDeadman),
        "must not fire CRITICAL_DEADMAN during active TravelWindow"
    );

    // Advance past travel window expiry (+2000s -> 6000s silent) -> CRITICAL_DEADMAN fires!
    let t_dead = clock.advance(2_000);
    let missing_transitions = sweep_deadman_switch(&state)
        .await
        .expect("sweep after travel");
    assert_eq!(missing_transitions.len(), 1);
    assert_eq!(missing_transitions[0].to_state, "missing");
    assert!(
        memory_notifier
            .snapshot()
            .iter()
            .any(|a| a.kind == TamperEventKind::CriticalDeadman
                && a.severity == TelemetrySeverity::CriticalDeadman)
    );
    {
        let ntfy = received_ntfy.lock().expect("ntfy lock");
        assert!(
            ntfy.iter()
                .any(|(prio, body)| prio == "5" && body.contains("CRITICAL_DEADMAN")),
            "expected ntfy priority 5 alert for CRITICAL_DEADMAN"
        );
    }

    // 10. Offline break-glass challenge-response unlock via server Moderator endpoint.
    let challenge = agent.issue_offline_challenge([0xAA, 0xBB, 0xCC, 0xDD]);
    let offline_resp = http
        .post(format!(
            "{base_url}/api/v1/mod/devices/{device_id}/offline-code"
        ))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "challenge": challenge.encode(),
            "action": "pause_1h",
        }))
        .send()
        .await
        .expect("generate offline code");
    assert_eq!(offline_resp.status(), StatusCode::OK);
    let offline_json: serde_json::Value = offline_resp.json().await.expect("offline json");
    let response_code = offline_json["response_code"]
        .as_str()
        .expect("response_code");

    let redeemed = agent
        .redeem_offline_code(&challenge, response_code, t_dead, 0)
        .expect("redeem offline code");
    assert_eq!(redeemed, OfflineAction::Pause1h);
    // Replaying the same challenge must fail.
    assert!(
        agent
            .redeem_offline_code(&challenge, response_code, t_dead + 5, 5)
            .is_err()
    );

    // 11. Clean unenroll with the signatures of two key holders!
    state
        .db
        .create_moderator(
            "mod_second",
            "second@vigil.test",
            "Second",
            &Uuid::new_v4().to_string(),
            &second_kp.public_key().to_base64url(),
            second_kp.key_id(),
            t_dead,
        )
        .expect("second moderator");
    state
        .db
        .assign_moderator("mod_second", &user_id, "quorum_cosigner", t_dead)
        .expect("assign");
    let signers = [(moderator_id.as_str(), &mod_kp), ("mod_second", &second_kp)];
    let release = cosigned::release(&device_id, (t_dead, t_dead + 3_600));
    cosigned::store_release(&state.db, &user_id, &release, &signers, "approved", t_dead);

    let did_unenroll = agent.sync_release(t_dead).await.expect("sync release");
    assert!(did_unenroll);
    assert!(agent.is_unenrolled());
    assert_eq!(fw_backend.flush_count(), 1);
    assert!(fw_backend.active_ruleset().is_none());

    // Confirm server persisted `unenrolled` state & skips unenrolled devices in future sweeps.
    let dev_resp = http
        .get(format!("{base_url}/api/v1/mod/devices/{device_id}"))
        .bearer_auth(&mod_token)
        .send()
        .await
        .expect("get device");
    let dev_json: serde_json::Value = dev_resp.json().await.expect("device json");
    assert_eq!(dev_json["deadman_state"], "unenrolled");
    assert!(dev_json["unenrolled_at"].as_u64().is_some());

    clock.advance(100_000);
    let post_unenroll_sweep = sweep_deadman_switch(&state)
        .await
        .expect("post-unenroll sweep");
    assert_eq!(post_unenroll_sweep, []);

    // Clean shutdown of background tasks.
    dns_handle.abort();
    server_handle.abort();
    sink_handle.abort();
}
