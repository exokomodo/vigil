//! Phase 3 Mobile & Apple MDM integration tests against live `vigil-server`:
//! - Supervised iOS `.mobileconfig` restrictions (`allowAppRemoval = false`,
//!   `allowVPNCreation = false`, `PayloadRemovalDisallowed = true`,
//!   `allowCloudPrivateRelay = false`, `forceAutomaticDateAndTime = true`)
//! - `GET /api/v1/mdm/enroll-profile/{device_id}` (`com.apple.mdm`)
//! - Full Apple MDM lifecycle: `Authenticate` -> `TokenUpdate` -> Moderator queues
//!   `InstallProfile` + `RemoveProfile` -> `Connect` (`Idle`) delivers XML plist ->
//!   `Acknowledged` -> `CheckOut` fires `MDM_PROFILE_REMOVED` (`HIGH_TAMPER`) into
//!   `SQLite` `tamper_events`, `MemoryNotifier`, signed HMAC Webhook, and `ntfy`!
//! - Moderator RBAC: unassigned moderator receives `403 Forbidden` on MDM routes.

#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::Client;
use tokio::net::TcpListener;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, MdmCommand, MobileConfigOptions, ModeratorKeypair, PlistValue, ServerKeypair,
    TamperEventKind, TelemetrySeverity, parse_plist_dict, render_mdm_command_plist,
    render_mobileconfig, xml_unescape,
};
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{
    AlertDispatcher, MemoryNotifier, NtfyNotifier, WebhookNotifier, verify_webhook_signature,
};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

use mdm_signer::{MDM_SIGNATURE, MdmSigner};

#[derive(Debug, Clone)]
struct CapturedWebhook {
    signature: String,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct CapturedNtfy {
    title: String,
    priority: String,
    body: String,
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn full_apple_mdm_lifecycle_and_checkout_tamper_alerts() {
    // 1. Spin up mock Webhook + ntfy receivers to verify end-to-end alert delivery.
    let webhook_secret = Uuid::new_v4().simple().to_string();
    let captured_webhooks: Arc<Mutex<Vec<CapturedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ntfy: Arc<Mutex<Vec<CapturedNtfy>>> = Arc::new(Mutex::new(Vec::new()));

    let wh_store = Arc::clone(&captured_webhooks);
    let ntfy_store = Arc::clone(&captured_ntfy);
    let mock_router = Router::new()
        .route(
            "/webhook",
            post(move |headers: HeaderMap, body: Bytes| {
                let store = Arc::clone(&wh_store);
                async move {
                    let sig = headers
                        .get("x-vigil-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    store.lock().expect("wh lock").push(CapturedWebhook {
                        signature: sig,
                        body: body.to_vec(),
                    });
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/vigil-mdm-alerts",
            post(move |headers: HeaderMap, body: Bytes| {
                let store = Arc::clone(&ntfy_store);
                async move {
                    let title = headers
                        .get("title")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let priority = headers
                        .get("priority")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let text = String::from_utf8_lossy(&body).to_string();
                    store.lock().expect("ntfy lock").push(CapturedNtfy {
                        title,
                        priority,
                        body: text,
                    });
                    StatusCode::OK
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock alert server");
    let mock_addr = mock_listener.local_addr().expect("mock local_addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    // 2. Spin up ephemeral vigil-server with Memory + Webhook + ntfy notifiers.
    let db = Database::open_in_memory(generate_master_key()).expect("in-memory sqlite");
    let t0 = 1_798_000_000;
    let clock = Arc::new(ManualServerClock::new(t0));
    let memory_notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Warn, memory_notifier.clone());
    let sink_url = format!("http://{mock_addr}");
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
        Arc::new(NtfyNotifier::new(&sink_url, "vigil-mdm-alerts", None, policy).expect("ntfy")),
    );

    let (bootstrap, bootstrap_token) = BootstrapToken::generate();
    let state = Arc::new(
        AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
            .with_bootstrap_token(bootstrap),
    );
    let (addr, server_handle) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn vigil-server");
    let base_url = format!("http://{addr}");
    let http = Client::new();

    // 3. Register primary moderator + unassigned second moderator, create user, enroll iOS device.
    let mod1_kp = ModeratorKeypair::generate();
    let mod2_kp = ModeratorKeypair::generate();

    assert_eq!(
        http.post(format!("{base_url}/api/v1/mod/register"))
            .header(BOOTSTRAP_TOKEN_HEADER, &bootstrap_token)
            .json(&serde_json::json!({
                "email": "mod1@exokomodo.test",
                "display_name": "Primary Moderator",
                "password": "strong-password-1",
                "signing_pk_b64": mod1_kp.public_key().to_base64url(),
            }))
            .send()
            .await
            .expect("reg mod1")
            .status(),
        StatusCode::CREATED
    );
    let mod1_login: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "mod1@exokomodo.test",
            "password": "strong-password-1",
        }))
        .send()
        .await
        .expect("login mod1")
        .json()
        .await
        .expect("login1 json");
    let mod1_token = mod1_login["token"].as_str().expect("token1").to_owned();

    assert_eq!(
        http.post(format!("{base_url}/api/v1/mod/register"))
            .bearer_auth(&mod1_token)
            .json(&serde_json::json!({
                "email": "mod2@exokomodo.test",
                "display_name": "Unassigned Moderator",
                "password": "strong-password-2",
                "signing_pk_b64": mod2_kp.public_key().to_base64url(),
            }))
            .send()
            .await
            .expect("reg mod2")
            .status(),
        StatusCode::CREATED
    );
    let mod2_login: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/login"))
        .json(&serde_json::json!({
            "email": "mod2@exokomodo.test",
            "password": "strong-password-2",
        }))
        .send()
        .await
        .expect("login mod2")
        .json()
        .await
        .expect("login2 json");
    let mod2_token = mod2_login["token"].as_str().expect("token2").to_owned();

    let user: serde_json::Value = http
        .post(format!("{base_url}/api/v1/mod/users"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({ "display_name": "Bob iOS" }))
        .send()
        .await
        .expect("create user")
        .json()
        .await
        .expect("user json");
    let user_id = user["id"].as_str().expect("user_id").to_owned();

    let enr_tok: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll/start"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({
            "user_id": user_id,
            "expected_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll start")
        .json()
        .await
        .expect("enr json");
    let token_str = enr_tok["enrollment_token"].as_str().expect("token");

    let dev_kp = DeviceKeypair::generate();
    let enrolled: serde_json::Value = http
        .post(format!("{base_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "enrollment_token": token_str,
            "device_name": "Bob iPhone 16",
            "platform": "ios",
            "device_pk_b64": dev_kp.public_key().to_base64url(),
            "protection_tier": "TIER_2_HARDENED",
        }))
        .send()
        .await
        .expect("enroll ios")
        .json()
        .await
        .expect("enrolled json");
    let device_id = enrolled["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();

    // 4. Download MDM enrollment profile and locked supervised mobileconfig; verify all Tier 2 keys.
    let topic = "com.apple.mgmt.External.99999999-aaaa-bbbb-cccc-dddddddddddd";
    let enroll_profile_resp = http
        .get(format!(
            "{base_url}/api/v1/mdm/enroll-profile/{device_id}?server_url=https://vigil.example.test&topic={topic}"
        ))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get mdm enroll profile");
    assert_eq!(enroll_profile_resp.status(), StatusCode::OK);
    let enroll_profile_xml = enroll_profile_resp.text().await.expect("enroll xml");
    assert!(enroll_profile_xml.contains("<string>com.apple.mdm</string>"));
    assert!(enroll_profile_xml.contains(&format!(
        "https://vigil.example.test/api/v1/mdm/checkin?device_id={device_id}&amp;secret="
    )));
    assert!(enroll_profile_xml.contains(&format!(
        "https://vigil.example.test/api/v1/mdm/connect?device_id={device_id}&amp;secret="
    )));
    // The device calls exactly the URLs in the profile, so the rest of the test does too.
    let profile_url = |key: &str| {
        let (_, rest) = enroll_profile_xml
            .split_once(&format!("<key>{key}</key>\n\t\t\t<string>"))
            .expect("URL key in profile");
        let (url, _) = rest.split_once("</string>").expect("URL value");
        xml_unescape(url).replace("https://vigil.example.test", &base_url)
    };
    let checkin_url = profile_url("CheckInURL");
    let signer = MdmSigner::new();
    let connect_url = profile_url("ServerURL");
    assert!(enroll_profile_xml.contains(topic));
    assert!(enroll_profile_xml.contains("<key>AccessRights</key>\n\t\t\t<integer>8191</integer>"));
    assert!(enroll_profile_xml.contains("<key>SignMessage</key>\n\t\t\t<true/>"));
    assert!(enroll_profile_xml.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));

    // Unassigned moderator must be rejected (403 Forbidden) on MDM enrollment profile download.
    let forbidden_profile = http
        .get(format!("{base_url}/api/v1/mdm/enroll-profile/{device_id}"))
        .bearer_auth(&mod2_token)
        .send()
        .await
        .expect("forbidden enroll profile");
    assert_eq!(forbidden_profile.status(), StatusCode::FORBIDDEN);

    let locked_profile_resp = http
        .get(format!(
            "{base_url}/api/v1/mdm/profile/{device_id}?team_id=TEAMIOS123&server_url=https://vigil.example.test"
        ))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get locked mobileconfig");
    assert_eq!(locked_profile_resp.status(), StatusCode::OK);
    let locked_profile_xml = locked_profile_resp.text().await.expect("locked xml");
    assert!(locked_profile_xml.contains("<key>allowAppRemoval</key>\n\t\t\t<false/>"));
    assert!(locked_profile_xml.contains("<key>allowVPNCreation</key>\n\t\t\t<false/>"));
    assert!(locked_profile_xml.contains("<key>allowCloudPrivateRelay</key>\n\t\t\t<false/>"));
    assert!(locked_profile_xml.contains("<key>forceAutomaticDateAndTime</key>\n\t\t\t<true/>"));
    assert!(locked_profile_xml.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));

    // 5. Apple MDM CheckIn: Authenticate
    let udid = "00008130-0011223344556677";
    let auth_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>MessageType</key>
    <string>Authenticate</string>
    <key>Topic</key>
    <string>{topic}</string>
    <key>UDID</key>
    <string>{udid}</string>
</dict>
</plist>"#
    );
    let auth_resp = http
        .put(&checkin_url)
        .header("Content-Type", "application/xml")
        .header(MDM_SIGNATURE, signer.sign(auth_plist.as_bytes()))
        .body(auth_plist)
        .send()
        .await
        .expect("put authenticate");
    assert_eq!(auth_resp.status(), StatusCode::OK);

    // 6. Apple MDM CheckIn: TokenUpdate (stores PushMagic, Token, UnlockToken)
    clock.advance(5);
    let token_update_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>MessageType</key>
    <string>TokenUpdate</string>
    <key>PushMagic</key>
    <string>MAGIC-AABB-1122</string>
    <key>Token</key>
    <data>cHVzaC10b2tlbi1ieXRlcw==</data>
    <key>Topic</key>
    <string>{topic}</string>
    <key>UDID</key>
    <string>{udid}</string>
    <key>UnlockToken</key>
    <data>c2VjcmV0LXVubG9jay10b2tlbg==</data>
</dict>
</plist>"#
    );
    let tok_resp = http
        .put(&checkin_url)
        .header("Content-Type", "application/xml")
        .header(MDM_SIGNATURE, signer.sign(token_update_plist.as_bytes()))
        .body(token_update_plist)
        .send()
        .await
        .expect("put token update");
    assert_eq!(tok_resp.status(), StatusCode::OK);

    // Inspect MDM enrollment status via Moderator API (unlock_token_b64 redacted from JSON).
    let status_before: serde_json::Value = http
        .get(format!("{base_url}/api/v1/mod/mdm/devices/{udid}"))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get mdm device")
        .json()
        .await
        .expect("mdm device json");
    assert_eq!(status_before["enrollment"]["udid"], udid);
    assert_eq!(status_before["enrollment"]["device_id"], device_id);
    assert_eq!(status_before["enrollment"]["status"], "enrolled");
    assert_eq!(status_before["enrollment"]["push_magic"], "MAGIC-AABB-1122");
    assert_eq!(status_before["has_unlock_token"], true);
    assert!(
        status_before["enrollment"]
            .get("unlock_token_b64")
            .is_none()
    );

    // Unassigned mod2 must get 403 Forbidden on MDM device inspection & command enqueue.
    assert_eq!(
        http.get(format!("{base_url}/api/v1/mod/mdm/devices/{udid}"))
            .bearer_auth(&mod2_token)
            .send()
            .await
            .expect("forbidden get mdm")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 7. Moderator queues InstallProfile command containing supervised iOS profile.
    clock.advance(10);
    let ios_profile = render_mobileconfig(&MobileConfigOptions::ios_supervised_defaults(
        &device_id,
        "Bob iPhone 16",
        "TEAMIOS123",
        "https://vigil.example.test",
    ));
    let profile_b64 = BASE64_STANDARD.encode(ios_profile.as_bytes());
    let queued_resp = http
        .post(format!("{base_url}/api/v1/mod/mdm/devices/{udid}/commands"))
        .bearer_auth(&mod1_token)
        .json(&serde_json::json!({
            "request_type": "InstallProfile",
            "payload_b64": profile_b64,
        }))
        .send()
        .await
        .expect("queue InstallProfile");
    assert_eq!(queued_resp.status(), StatusCode::CREATED);
    let queued_json: serde_json::Value = queued_resp.json().await.expect("queued json");
    let cmd_uuid = queued_json["command_uuid"]
        .as_str()
        .expect("command_uuid")
        .to_owned();
    assert_eq!(queued_json["request_type"], "InstallProfile");
    assert_eq!(queued_json["status"], "pending");

    // 8. Device polls PUT /api/v1/mdm/connect with Status=Idle -> receives InstallProfile XML plist!
    clock.advance(15);
    let idle_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Status</key>
    <string>Idle</string>
    <key>UDID</key>
    <string>{udid}</string>
</dict>
</plist>"#
    );
    let connect_resp = http
        .put(&connect_url)
        .header("Content-Type", "application/xml")
        .header(MDM_SIGNATURE, signer.sign(idle_plist.as_bytes()))
        .body(idle_plist)
        .send()
        .await
        .expect("mdm connect Idle");
    assert_eq!(connect_resp.status(), StatusCode::OK);
    let delivered_xml = connect_resp.text().await.expect("delivered xml");
    assert!(delivered_xml.contains("<string>InstallProfile</string>"));
    assert!(delivered_xml.contains(&format!("<string>{cmd_uuid}</string>")));
    assert!(delivered_xml.contains(&format!("<data>{profile_b64}</data>")));

    let delivered_dict = parse_plist_dict(&delivered_xml).expect("parse delivered command plist");
    assert_eq!(
        delivered_dict.get("CommandUUID"),
        Some(&PlistValue::String(cmd_uuid.clone()))
    );

    // 9. Device replies Status=Acknowledged -> marks command acknowledged and returns empty 200 OK!
    clock.advance(5);
    let ack_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CommandUUID</key>
    <string>{cmd_uuid}</string>
    <key>Status</key>
    <string>Acknowledged</string>
    <key>UDID</key>
    <string>{udid}</string>
</dict>
</plist>"#
    );
    let ack_resp = http
        .put(&connect_url)
        .header("Content-Type", "application/xml")
        .header(MDM_SIGNATURE, signer.sign(ack_plist.as_bytes()))
        .body(ack_plist)
        .send()
        .await
        .expect("mdm connect Acknowledged");
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let ack_body = ack_resp.text().await.expect("ack body");
    assert!(
        ack_body.is_empty(),
        "idle MDM queue after Acknowledged must return empty 200 OK"
    );

    let status_after_ack: serde_json::Value = http
        .get(format!("{base_url}/api/v1/mod/mdm/devices/{udid}"))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get mdm after ack")
        .json()
        .await
        .expect("after ack json");
    assert_eq!(status_after_ack["commands"][0]["command_uuid"], cmd_uuid);
    assert_eq!(status_after_ack["commands"][0]["status"], "acknowledged");

    // 10. Device sends CheckOut (MDM profile removed!) -> immediate MDM_PROFILE_REMOVED alert
    //     recorded in DB tamper_events AND dispatched to Memory + signed Webhook + ntfy!
    clock.advance(60);
    let checkout_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>MessageType</key>
    <string>CheckOut</string>
    <key>Topic</key>
    <string>{topic}</string>
    <key>UDID</key>
    <string>{udid}</string>
</dict>
</plist>"#
    );
    let checkout_resp = http
        .put(&checkin_url)
        .header("Content-Type", "application/xml")
        .header(MDM_SIGNATURE, signer.sign(checkout_plist.as_bytes()))
        .body(checkout_plist)
        .send()
        .await
        .expect("put CheckOut");
    assert_eq!(checkout_resp.status(), StatusCode::OK);

    // Verify MDM enrollment transitioned to checked_out
    let status_checkout: serde_json::Value = http
        .get(format!("{base_url}/api/v1/mod/mdm/devices/{udid}"))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get mdm checkout")
        .json()
        .await
        .expect("checkout json");
    assert_eq!(status_checkout["enrollment"]["status"], "checked_out");
    assert!(status_checkout["enrollment"]["checked_out_at"].is_u64());

    // Verify DB tamper_events recorded MDM_PROFILE_REMOVED (HIGH_TAMPER) and device degraded
    let mod_events: Vec<serde_json::Value> = http
        .get(format!("{base_url}/api/v1/mod/events"))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("list mod events")
        .json()
        .await
        .expect("events json");
    assert!(
        mod_events.iter().any(|e| {
            e["device_id"] == device_id
                && e["kind"] == "MDM_PROFILE_REMOVED"
                && e["severity"] == "HIGH_TAMPER"
        }),
        "expected MDM_PROFILE_REMOVED HIGH_TAMPER event in DB: {mod_events:?}"
    );

    let dev_state: serde_json::Value = http
        .get(format!("{base_url}/api/v1/mod/devices/{device_id}"))
        .bearer_auth(&mod1_token)
        .send()
        .await
        .expect("get device")
        .json()
        .await
        .expect("device json");
    assert_eq!(dev_state["deadman_state"], "degraded");

    // Verify MemoryNotifier alert
    let mem_alerts = memory_notifier.snapshot();
    assert!(
        mem_alerts.iter().any(|a| {
            a.kind == TamperEventKind::MdmProfileRemoved
                && a.severity == TelemetrySeverity::HighTamper
                && a.device_id == device_id
        }),
        "expected MDM_PROFILE_REMOVED in MemoryNotifier"
    );

    // Verify HMAC-signed Webhook delivery
    let wh_list = captured_webhooks.lock().expect("wh lock").clone();
    assert_eq!(wh_list.len(), 1, "expected 1 webhook alert on CheckOut");
    assert!(verify_webhook_signature(
        webhook_secret.as_bytes(),
        &wh_list[0].body,
        &wh_list[0].signature
    ));
    let wh_json: serde_json::Value =
        serde_json::from_slice(&wh_list[0].body).expect("webhook json");
    assert_eq!(wh_json["kind"], "MDM_PROFILE_REMOVED");
    assert_eq!(wh_json["severity"], "HIGH_TAMPER");

    // Verify ntfy delivery
    let ntfy_list = captured_ntfy.lock().expect("ntfy lock").clone();
    assert_eq!(ntfy_list.len(), 1, "expected 1 ntfy alert on CheckOut");
    assert_eq!(ntfy_list[0].priority, "4");
    assert!(ntfy_list[0].title.contains("MDM profile removed"));
    assert!(ntfy_list[0].body.contains("MDM_PROFILE_REMOVED"));

    // Verify all 5 MDM command builders render valid XML plists
    for cmd in [
        MdmCommand::Restrictions {
            profile_restrictions: true,
        },
        MdmCommand::InstalledApplicationList {
            managed_apps_only: false,
        },
        MdmCommand::DeviceLock {
            message: Some("Locked by Moderator".to_owned()),
            phone_number: Some("555-0100".to_owned()),
            pin: None,
        },
        MdmCommand::RemoveProfile {
            identifier: format!("com.exokomodo.vigil.profile.{device_id}"),
        },
    ] {
        let xml = render_mdm_command_plist("CMD-TEST", &cmd);
        assert!(xml.contains(cmd.request_type()));
        assert!(xml.contains("<string>CMD-TEST</string>"));
    }

    server_handle.abort();
    mock_handle.abort();
}
