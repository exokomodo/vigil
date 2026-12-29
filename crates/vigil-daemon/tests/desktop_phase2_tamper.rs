//! Phase 2 Desktop Adversarial Tamper Integration Test Suite (Design 0001 Section 7.2).
//!
//! Exercises every desktop attack vector across macOS (`MacosWatchdog` + `.mobileconfig` +
//! `vigil-ffi`) and Windows (`WfpWatchdog` + `VIGIL_WFP_SUBLAYER` + Service DACL/GPO) against
//! a real ephemeral `vigil-server` instance, `vigil-core`, and the `vigil-ffi` C ABI bridge
//! without requiring root/Admin privileges.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::{Client, StatusCode};
use vigil_core::{
    AntiBypassConfig, AntiBypassDetector, AppsConfig, CLASS_IN, CategoriesConfig, Challenge,
    ClockGuard, DnsHeader, DnsMessage, DnsQuestion, DnsRecord, DomainsConfig, EnforcementConfig,
    GrantScope, KeywordsConfig, LocalAiConfig, ModeratorKeypair, OfflineAction, PolicyBundle,
    PolicyEvaluator, PolicyTarget, PolicyVersionGuard, ProtectionTier, RCODE_NOERROR,
    SVCB_PARAM_ECH, SafeSearchConfig, ServerKeypair, TYPE_A, TYPE_HTTPS, TamperEventKind,
    TelemetrySeverity, UnlockGrant, UrlFilterEvaluator, build_query,
    build_test_client_hello_handshake, build_test_quic_initial_packet, compute_response_code,
    derive_offline_secret, inspect_quic_initial, sign_policy, strip_ech_from_response,
    wrap_tls_records,
};
use vigil_daemon::{
    InMemoryMacosBackend, InMemoryWfpBackend, MacosWatchdog, WINDOWS_DEFAULT_SERVICE_SID,
    WINDOWS_SERVICE_NAME, WfpAction, WfpBackend, WfpConfig, WfpProtocol, WfpWatchdog,
    WindowsBrowserPolicyOptions, render_launchdaemon_plist, render_service_dacl_sddl,
    render_service_hardening_commands, render_windows_browser_policies_reg,
    render_windows_firefox_policies_json,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

fn build_policy(user_id: &str, device_id: &str, version: u64, now: u64) -> PolicyBundle {
    PolicyBundle {
        schema_version: 1,
        policy_id: format!("pol_phase2_v{version}"),
        policy_version: version,
        user_id: user_id.to_owned(),
        device_id: Some(device_id.to_owned()),
        issued_at: now,
        not_before: now.saturating_sub(60),
        expires_at: now + 86_400 * 30,
        enforcement: EnforcementConfig {
            min_protection_tier: ProtectionTier::Tier2Hardened,
            heartbeat_interval_sec: 900,
            heartbeat_grace_sec: 14_400,
            fail_closed_on_clock_tamper: true,
            block_quic_for_monitored: true,
            strip_ech_records: true,
        },
        anti_bypass: AntiBypassConfig {
            block_third_party_dns: true,
            block_doh_endpoints: true,
            block_icloud_private_relay: true,
            block_unauthorized_vpn: true,
            allowed_vpn_endpoints: vec![
                "198.51.100.42:51820".to_owned(),
                "vpn.company.example:51820".to_owned(),
            ],
        },
        safesearch: SafeSearchConfig::default(),
        categories: CategoriesConfig {
            deny: vec!["adult".to_owned(), "proxy-bypass".to_owned()],
            list_bundle_sha256: None,
        },
        domains: DomainsConfig {
            allow: vec!["docs.rs".to_owned(), "github.com".to_owned()],
            deny: vec!["blocked-adult.test".to_owned()],
        },
        apps: AppsConfig::default(),
        keywords: KeywordsConfig {
            url_path_deny: vec!["/r/nsfw".to_owned(), "/adult/".to_owned()],
            search_query_deny_lists: vec!["cc0-explicit-terms-v1".to_owned()],
        },
        local_ai: LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
    }
}

fn build_https_response_with_ech(domain: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&1u16.to_be_bytes()); // priority = 1
    rdata.push(0); // target = "."
    // Param 1: alpn = "h2"
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.extend_from_slice(&3u16.to_be_bytes());
    rdata.extend_from_slice(&[2, b'h', b'2']);
    // Param 5: ECH config
    rdata.extend_from_slice(&SVCB_PARAM_ECH.to_be_bytes());
    rdata.extend_from_slice(&4u16.to_be_bytes());
    rdata.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    DnsMessage {
        header: DnsHeader {
            id: 0x4242,
            flags: 0x8180 | RCODE_NOERROR,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![DnsQuestion {
            name: domain.to_owned(),
            qtype: TYPE_HTTPS,
            qclass: CLASS_IN,
        }],
        answers: vec![DnsRecord {
            name: domain.to_owned(),
            rtype: TYPE_HTTPS,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
    .to_bytes()
    .expect("encode HTTPS ECH response")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase2_desktop_adversarial_tamper_matrix_macos_windows_server_and_ffi() {
    let t0 = 1_797_532_800u64;
    let clock = Arc::new(ManualServerClock::new(t0));
    let db = Database::open_in_memory(generate_master_key()).expect("in-memory sqlite db");
    let sink = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Warn, sink.clone());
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
    let mod_kp = ModeratorKeypair::generate();
    let other_mod_kp = ModeratorKeypair::generate();

    // 1. Register primary Moderator + second unassigned Moderator + Protected User + macOS device.
    let reg_resp = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
        .json(&serde_json::json!({
            "email": "mod-phase2@exokomodo.test",
            "display_name": "Phase 2 Moderator",
            "password": "StrongPassword!2026",
            "signing_pk_b64": mod_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("register primary moderator");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    let login_resp: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "mod-phase2@exokomodo.test",
            "password": "StrongPassword!2026",
        }))
        .send()
        .await
        .expect("login primary moderator")
        .json()
        .await
        .expect("login json");
    let mod_token = login_resp["token"].as_str().expect("token").to_owned();

    // Register a second unassigned moderator to verify authorization on `/api/v1/mdm/profile/{device_id}`.
    let reg_other = http
        .post(format!("{base_url}/api/v1/mod/register"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "email": "other-mod@exokomodo.test",
            "display_name": "Unassigned Moderator",
            "password": "OtherPassword!2026",
            "signing_pk_b64": other_mod_kp.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("register unassigned moderator");
    assert_eq!(reg_other.status(), StatusCode::CREATED);
    let other_login: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "other-mod@exokomodo.test",
            "password": "OtherPassword!2026",
        }))
        .send()
        .await
        .expect("login other moderator")
        .json()
        .await
        .expect("other login json");
    let other_token = other_login["token"].as_str().expect("other token");

    let user_json: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "display_name": "Alice Desktop",
            "email": "alice@exokomodo.test",
        }))
        .send()
        .await
        .expect("create user")
        .json()
        .await
        .expect("user json");
    let user_id = user_json["id"].as_str().expect("user id").to_owned();

    let token_json: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod_token)
        .json(&serde_json::json!({
            "user_id": user_id,
            "expected_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll start")
        .json()
        .await
        .expect("enroll token json");
    let enroll_token = token_json["enrollment_token"]
        .as_str()
        .expect("enrollment_token");

    let mac_dev_kp = vigil_core::DeviceKeypair::generate();
    let enroll_resp: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll/complete"))
        .json(&serde_json::json!({
            "enrollment_token": enroll_token,
            "device_name": "Alice MacBook Pro",
            "platform": "macos",
            "device_pk_b64": mac_dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll complete")
        .json()
        .await
        .expect("enroll json");
    let device_id = enroll_resp["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();

    // -----------------------------------------------------------------------
    // Vector A: Server `GET /api/v1/mdm/profile/{device_id}` locked .mobileconfig
    // -----------------------------------------------------------------------
    let unauth_mdm = http
        .get(format!("{base_url}/api/v1/mdm/profile/{device_id}"))
        .send()
        .await
        .expect("unauth mdm");
    assert_eq!(unauth_mdm.status(), StatusCode::UNAUTHORIZED);

    let forbidden_mdm = http
        .get(format!("{base_url}/api/v1/mdm/profile/{device_id}"))
        .bearer_auth(other_token)
        .send()
        .await
        .expect("forbidden mdm");
    assert_eq!(forbidden_mdm.status(), StatusCode::FORBIDDEN);

    let mdm_resp = http
        .get(format!(
            "{base_url}/api/v1/mdm/profile/{device_id}?team_id=TEAM2026AB&server_url=https://vigil.exokomodo.test"
        ))
        .bearer_auth(&mod_token)
        .send()
        .await
        .expect("authorized mdm");
    assert_eq!(mdm_resp.status(), StatusCode::OK);
    let content_type = mdm_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .expect("content-type header");
    assert!(content_type.contains("application/x-apple-aspen-config"));
    let mobileconfig_xml = mdm_resp.text().await.expect("mobileconfig xml");
    assert!(mobileconfig_xml.contains("<string>com.apple.system-extension-policy</string>"));
    assert!(mobileconfig_xml.contains("<key>AllowUserOverrides</key>\n\t\t\t<false/>"));
    assert!(mobileconfig_xml.contains("<string>com.apple.webcontent-filter</string>"));
    assert!(mobileconfig_xml.contains("<string>com.apple.dnsProxy.managed</string>"));
    assert!(mobileconfig_xml.contains("<string>com.apple.applicationaccess</string>"));
    assert!(mobileconfig_xml.contains("<key>allowCloudPrivateRelay</key>\n\t\t\t<false/>"));
    assert!(mobileconfig_xml.contains("<key>forceAutomaticDateAndTime</key>\n\t\t\t<true/>"));
    assert!(mobileconfig_xml.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));
    assert!(mobileconfig_xml.contains("TEAM2026AB"));

    // -----------------------------------------------------------------------
    // Vector B: Direct DNS override & DoH / ECH / QUIC bypass + VPN allowlist
    // -----------------------------------------------------------------------
    let policy_v1 = build_policy(&user_id, &device_id, 1, t0);
    let policy_v2 = build_policy(&user_id, &device_id, 2, t0 + 10);

    // Windows WFP ruleset verification
    let wfp_backend = Arc::new(InMemoryWfpBackend::new());
    let wfp_watchdog = WfpWatchdog::new(wfp_backend.clone()).expect("wfp watchdog");
    let wfp_ruleset = wfp_watchdog
        .apply_policy(&policy_v2, &WfpConfig::default())
        .expect("apply wfp ruleset");
    assert_eq!(wfp_backend.apply_count(), 1);

    // Direct DNS override blocked for user, permitted for Vigil Service SID
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            None,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            WfpProtocol::Udp
        ),
        WfpAction::Block
    );
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            Some(WINDOWS_DEFAULT_SERVICE_SID),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            WfpProtocol::Udp
        ),
        WfpAction::Permit
    );
    // Known DoH IP blocked
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            None,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            443,
            WfpProtocol::Tcp
        ),
        WfpAction::Block
    );
    // QUIC UDP/443 blocked
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            None,
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
            WfpProtocol::Udp
        ),
        WfpAction::Block
    );
    // Unauthorized VPN blocked, Moderator-allowlisted VPN permitted
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            None,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            51_820,
            WfpProtocol::Udp
        ),
        WfpAction::Block
    );
    assert_eq!(
        wfp_ruleset.evaluate_connection(
            None,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            51_820,
            WfpProtocol::Udp
        ),
        WfpAction::Permit
    );

    // ECH stripping parity between vigil-core and vigil-ffi
    let ech_resp = build_https_response_with_ech("example.com");
    let (_, core_stripped) = strip_ech_from_response(&ech_resp).expect("core strip ech");
    assert!(core_stripped);
    let ffi_ech = vigil_ffi::c_abi_bridge::evaluate_dns_packet(
        &serde_json::json!({
            "policy": policy_v2,
            "packet_b64": BASE64_STANDARD.encode(&ech_resp),
            "trusted_now": t0 + 20,
        })
        .to_string(),
    );
    assert_eq!(ffi_ech["ok"], true);
    assert_eq!(ffi_ech["data"]["action"], "strip_ech");
    assert_eq!(ffi_ech["data"]["ech_stripped"], true);

    // QUIC Initial SNI extraction & block parity between vigil-core and vigil-ffi
    let quic_pkt = build_test_quic_initial_packet(
        Some("blocked-adult.test"),
        &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );
    let core_quic = inspect_quic_initial(&quic_pkt);
    assert_eq!(core_quic.sni(), Some("blocked-adult.test"));
    let ffi_quic = vigil_ffi::c_abi_bridge::evaluate_sni(
        &serde_json::json!({
            "policy": policy_v2,
            "payload_b64": BASE64_STANDARD.encode(&quic_pkt),
            "dst_ip": "93.184.216.34",
            "dst_port": 443,
            "is_udp": true,
            "trusted_now": t0 + 20,
        })
        .to_string(),
    );
    assert_eq!(ffi_quic["ok"], true);
    assert_eq!(ffi_quic["data"]["action"], "block");
    assert_eq!(ffi_quic["data"]["is_quic_initial"], true);
    assert_eq!(ffi_quic["data"]["sni"], "blocked-adult.test");
    assert_eq!(ffi_quic["data"]["tamper_kind"], "BYPASS_QUIC_ATTEMPT");

    // -----------------------------------------------------------------------
    // Vector C: WFP filter deletion/modification + macOS MDM/Extension/Restart tamper
    // -----------------------------------------------------------------------
    let expected_wfp_fp = wfp_ruleset.fingerprint();
    wfp_backend.simulate_filter_deleted("vigil-block-dns-udp53-v4", t0 + 30);
    wfp_backend.simulate_filter_modified("vigil-block-quic-udp443-v4", t0 + 35);
    assert_eq!(
        wfp_backend.apply_count(),
        3,
        "WFP callback must atomically re-apply immediately on both delete and modify"
    );
    assert_eq!(
        wfp_backend
            .read_active_fingerprint()
            .expect("wfp fp")
            .as_deref(),
        Some(expected_wfp_fp.as_str())
    );
    let wfp_events = wfp_watchdog
        .drain_and_reconcile(t0 + 40)
        .expect("wfp drain");
    assert_eq!(wfp_events.len(), 2);
    assert!(
        wfp_events
            .iter()
            .all(|e| e.kind == TamperEventKind::FirewallRuleTamper)
    );

    // macOS watchdog: simulate process kill/restart, MDM removal, NetExt disable, browser DoH tamper
    let mac_backend = Arc::new(InMemoryMacosBackend::new(1111));
    let mut mac_watchdog = MacosWatchdog::new(mac_backend.clone());
    mac_watchdog
        .apply_policy(&policy_v2, "[]")
        .expect("mac apply policy");

    mac_backend.simulate_daemon_restart(2222);
    mac_backend.simulate_mdm_profile_removed();
    mac_backend.simulate_extension_disabled(false, true);
    mac_backend.simulate_browser_policy_tamper();

    let mac_events = mac_watchdog
        .verify_and_reconcile(t0 + 50)
        .expect("mac reconcile");
    let mac_kinds: Vec<TamperEventKind> = mac_events.iter().map(|e| e.kind).collect();
    assert!(mac_kinds.contains(&TamperEventKind::DaemonKilledRestarted));
    assert!(mac_kinds.contains(&TamperEventKind::MdmProfileRemoved));
    assert!(mac_kinds.contains(&TamperEventKind::FirewallRuleTamper));
    assert!(mac_backend.posture().browser_doh_policies_intact);

    // -----------------------------------------------------------------------
    // Vector D: System clock manipulation (+7d and -1d) fails closed on UnlockGrant
    // -----------------------------------------------------------------------
    let grant = UnlockGrant {
        grant_id: "grt_temp_allow".to_owned(),
        device_id: device_id.clone(),
        issued_by_moderator_id: "mod_1".to_owned(),
        scope: GrantScope::AllowDomain("blocked-adult.test".to_owned()),
        reason: "Verification test".to_owned(),
        not_before: t0,
        expires_at: t0 + 3_600,
        single_use: false,
    };

    let mut clk = ClockGuard::new(t0, 100, t0);
    let healthy_clk = clk.sample(160, t0 + 60);
    assert!(!healthy_clk.is_tampered());

    let core_domain_eval = PolicyEvaluator::new(policy_v2.clone()).with_grants(vec![grant.clone()]);
    let core_url_eval = UrlFilterEvaluator::new(policy_v2.clone()).with_grants(vec![grant.clone()]);
    assert!(
        core_domain_eval
            .evaluate_domain("blocked-adult.test", &[], healthy_clk)
            .is_allowed()
    );

    // Forward +7 days clock jump -> tampered & fail-closed
    let plus_7d = clk.sample(170, t0 + 7 * 86_400);
    assert!(plus_7d.is_tampered());
    assert!(
        core_domain_eval
            .evaluate_domain("blocked-adult.test", &[], plus_7d)
            .is_denied()
    );
    assert!(
        core_url_eval
            .evaluate_url("https://blocked-adult.test/r/nsfw", plus_7d)
            .is_denied()
    );

    // Backward -1 day clock jump on a fresh ClockGuard -> tampered & fail-closed
    let mut clk_back = ClockGuard::new(t0, 100, t0);
    let minus_1d = clk_back.sample(160, t0 - 86_400);
    assert!(minus_1d.is_tampered());
    assert!(
        core_domain_eval
            .evaluate_domain("blocked-adult.test", &[], minus_1d)
            .is_denied()
    );

    // Confirm `vigil-ffi` matches fail-closed clock tamper behavior identically
    let ffi_url_tampered = vigil_ffi::c_abi_bridge::evaluate_url(
        &serde_json::json!({
            "policy": policy_v2,
            "grants": [grant],
            "url": "https://blocked-adult.test/r/nsfw",
            "trusted_now": t0 + 60,
            "clock_tampered": true,
        })
        .to_string(),
    );
    assert_eq!(ffi_url_tampered["ok"], true);
    assert_eq!(ffi_url_tampered["data"]["allowed"], false);

    // -----------------------------------------------------------------------
    // Vector E: Policy downgrade replay -> rejected + POLICY_ROLLBACK_ATTEMPT
    // -----------------------------------------------------------------------
    let env_v1 = sign_policy(&policy_v1, &mod_kp).expect("sign v1");
    let env_v2 = sign_policy(&policy_v2, &mod_kp).expect("sign v2");

    let mut version_guard = PolicyVersionGuard::default();
    let target = PolicyTarget {
        user_id: Some(&policy_v2.user_id),
        device_id: policy_v2.device_id.as_deref(),
    };
    version_guard
        .verify_and_apply(&env_v2, mod_kp.public_key(), target, Some(t0 + 20))
        .expect("apply v2");
    assert!(
        version_guard
            .verify_and_apply(&env_v1, mod_kp.public_key(), target, Some(t0 + 25))
            .is_err()
    );
    let rollback_finding = AntiBypassDetector::check_policy_rollback(&version_guard, 1)
        .expect("rollback finding emitted");
    assert_eq!(
        rollback_finding.kind,
        TamperEventKind::PolicyRollbackAttempt
    );

    // Same rollback rejection through `vigil-ffi` C ABI
    let ffi_rollback = vigil_ffi::c_abi_bridge::verify_policy(
        &serde_json::json!({
            "envelope": env_v1,
            "moderator_pk_b64": mod_kp.public_key().to_base64url(),
            "user_id": policy_v1.user_id,
            "device_id": policy_v1.device_id,
            "last_applied_version": 2,
            "trusted_now": t0 + 25,
        })
        .to_string(),
    );
    assert_eq!(ffi_rollback["ok"], false);
    assert!(
        ffi_rollback["error"]
            .as_str()
            .expect("rollback error")
            .contains("rollback")
    );

    // -----------------------------------------------------------------------
    // Vector F: Full `vigil-ffi` C ABI parity with `vigil-core`
    // -----------------------------------------------------------------------
    let core_ab = AntiBypassDetector::new(policy_v2.anti_bypass.clone());
    // DoH domain check
    let doh_query = build_query(0x5555, "dns.google", TYPE_A).expect("dns.google query");
    let ffi_doh = vigil_ffi::c_abi_bridge::evaluate_dns_packet(
        &serde_json::json!({
            "policy": policy_v2,
            "packet_b64": BASE64_STANDARD.encode(&doh_query),
            "trusted_now": t0 + 20,
        })
        .to_string(),
    );
    assert_eq!(ffi_doh["ok"], true);
    assert_eq!(ffi_doh["data"]["action"], "block");
    assert_eq!(ffi_doh["data"]["tamper_kind"], "BYPASS_DOH_ATTEMPT");
    assert_eq!(
        core_ab.check_domain("dns.google").expect("core doh").kind,
        TamperEventKind::BypassDohAttempt
    );

    // TLS SNI block check
    let tls_pkt = wrap_tls_records(
        &build_test_client_hello_handshake(Some("blocked-adult.test")),
        256,
    );
    let ffi_tls = vigil_ffi::c_abi_bridge::evaluate_sni(
        &serde_json::json!({
            "policy": policy_v2,
            "payload_b64": BASE64_STANDARD.encode(&tls_pkt),
            "dst_port": 443,
            "is_udp": false,
            "trusted_now": t0 + 20,
        })
        .to_string(),
    );
    assert_eq!(ffi_tls["ok"], true);
    assert_eq!(ffi_tls["data"]["action"], "block");
    assert_eq!(ffi_tls["data"]["sni"], "blocked-adult.test");

    // VPN allowlist vs unauthorized VPN check
    let ffi_vpn_ok = vigil_ffi::c_abi_bridge::check_antibypass(
        &serde_json::json!({
            "policy": policy_v2,
            "dst_host": "vpn.company.example",
            "dst_port": 51_820,
            "is_udp": true,
        })
        .to_string(),
    );
    assert_eq!(ffi_vpn_ok["data"]["blocked"], false);
    assert!(
        core_ab
            .check_connection(None, Some("vpn.company.example"), 51_820, true, false)
            .is_none()
    );

    let ffi_vpn_block = vigil_ffi::c_abi_bridge::check_antibypass(
        &serde_json::json!({
            "policy": policy_v2,
            "dst_host": "wg.unauthorized.test",
            "dst_port": 51_820,
            "is_udp": true,
        })
        .to_string(),
    );
    assert_eq!(ffi_vpn_block["data"]["blocked"], true);
    assert_eq!(
        ffi_vpn_block["data"]["finding"]["kind"],
        "BYPASS_VPN_ATTEMPT"
    );

    // Offline challenge-response check through C ABI
    let secret = derive_offline_secret(b"ikm-phase2", b"salt-phase2", &device_id).expect("secret");
    let chal = Challenge::new([0x12, 0x34, 0x56, 0x78], 1, [0x9A, 0xBC, 0xDE, 0xF0]);
    let code = compute_response_code(&secret, &device_id, &chal, OfflineAction::Captive15m);
    let ffi_offline = vigil_ffi::c_abi_bridge::verify_offline_response(
        &serde_json::json!({
            "device_id": device_id,
            "device_short_id_hex": "12345678",
            "offline_secret_encoded": secret.to_base64url(),
            "challenge": chal.encode(),
            "response_code": code,
            "last_consumed_counter": 0,
            "now_secs": t0 + 30,
        })
        .to_string(),
    );
    assert_eq!(ffi_offline["ok"], true);
    assert_eq!(ffi_offline["data"]["action_code"], 1);

    // -----------------------------------------------------------------------
    // Verify telemetry delivery to `vigil-server` and hardened desktop templates
    // -----------------------------------------------------------------------
    let mut batch = mac_events;
    batch.extend(wfp_events);
    let body = serde_json::to_vec(&serde_json::json!({ "events": batch })).expect("events body");
    let req_sig = vigil_core::sign_device_request(&mac_dev_kp, "POST", "/api/v1/events", t0, &body);
    let ev_resp = http
        .post(format!("{base_url}/api/v1/events"))
        .header("Content-Type", "application/json")
        .header("X-Device-Id", &device_id)
        .header("X-Device-Timestamp", t0.to_string())
        .header("X-Device-Signature", req_sig)
        .body(body)
        .send()
        .await
        .expect("upload desktop tamper events");
    assert_eq!(ev_resp.status(), StatusCode::OK);

    let mod_events: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/events"))
        .bearer_auth(&mod_token)
        .send()
        .await
        .expect("list mod events")
        .json()
        .await
        .expect("events json");
    let reported_kinds: Vec<&str> = mod_events
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(reported_kinds.contains(&"DAEMON_KILLED_RESTARTED"));
    assert!(reported_kinds.contains(&"MDM_PROFILE_REMOVED"));
    assert!(reported_kinds.contains(&"FIREWALL_RULE_TAMPER"));
    assert!(
        !sink.snapshot().is_empty(),
        "alert dispatcher must notify moderator on HIGH_TAMPER desktop events"
    );

    // Smoke-check macOS LaunchDaemon + Windows Service DACL/GPO templates
    assert!(
        render_launchdaemon_plist("/usr/local/bin/vigil-daemon", "/etc/vigil/daemon.toml")
            .contains("<key>KeepAlive</key>")
    );
    assert!(render_service_dacl_sddl().contains("(D;;WPDTSDWD;;;BU)"));
    assert!(
        render_service_hardening_commands(
            WINDOWS_SERVICE_NAME,
            r"C:\Program Files\Vigil\vigil-daemon.exe"
        )
        .contains("sc.exe failure VigilDaemon")
    );
    let win_opts = WindowsBrowserPolicyOptions::default();
    assert!(
        render_windows_browser_policies_reg(&win_opts).contains("\"DnsOverHttpsMode\"=\"off\"")
    );
    assert!(render_windows_firefox_policies_json(&win_opts).contains("DNSOverHTTPS"));

    server_handle.abort();
}
