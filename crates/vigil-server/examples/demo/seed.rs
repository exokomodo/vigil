//! The demo's cast: two moderators, one protected user, and a device in every state.

use std::fmt;
use std::time::{Duration, Instant};

use serde_json::json;
use uuid::Uuid;
use vigil_core::{
    AppCategory, AppId, GrantScope, HealthFlags, OfflineAction, ProtectionTier, StarterProfileKind,
    TamperEventKind, TelemetrySeverity, UsageAttributes, UsageHour, UsageRecord, UsageReport,
    build_starter_policy,
};

use crate::client::{
    Api, COSIGNER_EMAIL, Device, MODERATOR_EMAIL, MODERATOR_PASSWORD, Moderator, OPERATOR_NAME,
    Result, event, key_holders, unix_now,
};

const USER_NAME: &str = "Sam (demo user)";
const SIMULATED_DEVICE: &str = "Simulated laptop";

// Longer than the server's default 60-second sweep interval.
const SWEEP_TIMEOUT: Duration = Duration::from_secs(90);

const DAY_SECS: u64 = 86_400;

/// What a person needs to look at the seeded server.
pub struct Seeded {
    pub base_url: String,
    pub user_id: String,
    pub login_code: String,
    pub operator_password: String,
}

impl fmt::Display for Seeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Vigil demo is ready.

  Console:        {url}/
  Email:          {MODERATOR_EMAIL}
  Password:       {MODERATOR_PASSWORD}
  Second key:     {COSIGNER_EMAIL}, same password

  User view:      {url}/?tab=user
  Sign-in code:   {code}
                  (single use, 15 minutes; create another in the console)
  User ID:        {user}

  Server status:  {url}/operator
  Name:           {OPERATOR_NAME}
  Password:       {operator_password}

For a device that sends heartbeats, run this in another terminal:
  make demo/device SERVER_PORT={port}",
            url = self.base_url,
            code = self.login_code,
            user = self.user_id,
            operator_password = self.operator_password,
            port = self.base_url.rsplit(':').next().unwrap_or_default(),
        )
    }
}

/// Publish a policy for one device that lets it be silent for only `grace_secs`.
async fn shorten_grace(
    moderator: &Moderator,
    user_id: &str,
    device: &Device,
    interval_secs: u64,
    grace_secs: u64,
) -> Result<()> {
    let mut policy = build_starter_policy(
        StarterProfileKind::Standard,
        format!("pol_demo_{}", device.id()),
        user_id,
        Some(device.id().to_owned()),
        unix_now(),
        30,
    );
    // A device policy only wins over the user's policy with a higher version.
    policy.policy_version = 2;
    policy.enforcement.heartbeat_interval_sec = interval_secs;
    policy.enforcement.heartbeat_grace_sec = grace_secs;
    moderator.publish_policy(&policy).await
}

/// Fill a fresh server through its HTTP API, from the account of whoever runs it on.
pub async fn seed(api: &Api, bootstrap_token: &str) -> Result<Seeded> {
    api.wait_until_ready().await?;
    let operator_password = Uuid::new_v4().simple().to_string();
    api.register_operator(bootstrap_token, &operator_password)
        .await?;
    let [first, second] = api.invite_moderators(&operator_password).await?;
    let moderator = api.accept_as_moderator(&first).await?;
    let user = moderator
        .create_user(USER_NAME, "sam@vigil.example")
        .await?;
    let cosigner = moderator.add_cosigner(&user.id, &second).await?;
    cosigner.prove_key().await?;
    moderator
        .publish_policy(&build_starter_policy(
            StarterProfileKind::Standard,
            "pol_demo_standard",
            &user.id,
            None,
            unix_now(),
            90,
        ))
        .await?;

    seed_healthy_device(&moderator, &user.id).await?;
    seed_degraded_device(&moderator, &user.id).await?;
    seed_tampered_device(&moderator, &user.id).await?;
    seed_unenrolled_device(&moderator, &cosigner, &user.id).await?;
    seed_unreported_device(&moderator, &user.id).await?;
    let travelling = seed_travelling_device(&moderator, &user.id).await?;
    let missing = seed_missing_device(&moderator, &user.id).await?;
    seed_check_ins(api, &moderator, &user.id).await?;

    wait_for_state(&moderator, &travelling, "travel").await?;
    wait_for_state(&moderator, &missing, "missing").await?;

    Ok(Seeded {
        base_url: api.base_url().to_owned(),
        login_code: moderator.create_login_code(&user.id).await?,
        user_id: user.id,
        operator_password,
    })
}

async fn enroll_and_beat(
    moderator: &Moderator,
    user_id: &str,
    name: &'static str,
    platform: &'static str,
    tier: ProtectionTier,
) -> Result<Device> {
    let mut device = moderator.enroll(user_id, name, platform, tier).await?;
    device.sync_policy().await?;
    device.heartbeat(HealthFlags::healthy(), Vec::new()).await?;
    Ok(device)
}

/// Nineteen days of time in apps, and today so far, in UTC. On one day the device was off for some hours, and of
/// another nothing is known.
fn time_in_apps(now: u64) -> Result<UsageReport> {
    const HOUR: u64 = 3_600;
    let app = |id: &str, app_category| -> Result<UsageAttributes> {
        Ok(UsageAttributes {
            app_id: Some(AppId::try_from(id.to_owned())?),
            app_category: Some(app_category),
            domain: None,
        })
    };
    let apps = [
        (20, app("org.example.chat", AppCategory::Social)?),
        (21, app("org.example.films", AppCategory::Video)?),
        (10, app("org.example.editor", AppCategory::Development)?),
    ];
    let today = now / DAY_SECS * DAY_SECS;
    let mut report = UsageReport::default();
    for back in (0..20).rev().filter(|back| *back != 9) {
        let midnight = today - back * DAY_SECS;
        let hours = (0..24).filter(|hour| back != 3 || !(2..6).contains(hour));
        for start in hours.map(|hour| midnight + hour * HOUR) {
            if start + HOUR <= now {
                report.hours.push(UsageHour {
                    start_unix_ts: start,
                    utc_offset_min: 0,
                    unread_seconds: 0,
                });
            }
        }
        for (n, (hour, attributes)) in (0..).zip(&apps) {
            let start = midnight + hour * HOUR;
            if start + HOUR <= now {
                report.records.push(UsageRecord {
                    start_unix_ts: start,
                    utc_offset_min: 0,
                    foreground_seconds: 600 + u32::try_from((back * 7 + n * 5) % 10)? * 300,
                    attributes: attributes.clone(),
                });
            }
        }
    }
    Ok(report)
}

async fn seed_healthy_device(moderator: &Moderator, user_id: &str) -> Result<()> {
    let tier = ProtectionTier::Tier2Hardened;
    let mut device = enroll_and_beat(moderator, user_id, "Work laptop", "linux", tier).await?;
    device.usage = Some(time_in_apps(unix_now())?);
    device.heartbeat(HealthFlags::healthy(), Vec::new()).await?;
    device.start_leaving().await?;
    device.sync_release(&key_holders(true)?).await?;
    device
        .report(&[
            event(
                TamperEventKind::BypassDohAttempt,
                TelemetrySeverity::Warn,
                json!({ "destination": "dns.google", "blocked": true }),
            ),
            event(
                TamperEventKind::OfflineUnlockUsed,
                TelemetrySeverity::Warn,
                json!({
                    "action": OfflineAction::Captive15m.name(),
                    "action_code": OfflineAction::Captive15m.code(),
                    "challenge_counter": 1,
                }),
            ),
            event(
                TamperEventKind::BrowserNotCovered,
                TelemetrySeverity::Warn,
                json!({
                    "not_covered": {
                        "Chromium": "extension_missing",
                        "Vivaldi": "settings_missing",
                        "Tor Browser": "not_supported",
                    },
                    "extension": { "Chromium": "missing", "Firefox": "connected" },
                }),
            ),
            event(
                TamperEventKind::CategoryNotBlocked,
                TelemetrySeverity::Warn,
                json!({
                    "policy_version": 1,
                    "list": "not_named",
                    "not_blocked": ["adult", "explicit-video", "proxy-bypass", "ai-companions"],
                }),
            ),
            event(
                TamperEventKind::AppLimitNotEnforced,
                TelemetrySeverity::Warn,
                json!({ "policy_version": 1, "problem": "helper_missing" }),
            ),
            event(
                TamperEventKind::UnnamedConnections,
                TelemetrySeverity::Info,
                json!({ "connections": 3, "udp": 41, "days": 1 }),
            ),
        ])
        .await?;

    device
        .request_access(
            "allow_domain:forum.example.com",
            3_600,
            "Need the parts list from a repair thread",
        )
        .await?;
    device
        .request_access(
            "pause_filtering",
            900,
            "Hotel Wi-Fi sign-in page will not load",
        )
        .await?;

    let approved = device
        .request_access(
            "allow_domain:video.example.com",
            7_200,
            "Recorded lecture for class",
        )
        .await?;
    let scope = GrantScope::AllowDomain("video.example.com".to_owned());
    moderator.approve(&approved, scope).await?;

    let denied = device
        .request_access("allow_app:com.example.chat", DAY_SECS, "Bored")
        .await?;
    moderator.deny(&denied).await
}

async fn seed_degraded_device(moderator: &Moderator, user_id: &str) -> Result<()> {
    let tier = ProtectionTier::Tier1Standard;
    let mut device = enroll_and_beat(moderator, user_id, "Family desktop", "windows", tier).await?;
    device.sync_release(&key_holders(false)?).await?;
    moderator.ask_for_second_holder(device.id()).await?;
    let health = HealthFlags {
        network_filter_active: Some(false),
        ..HealthFlags::healthy()
    };
    let events = vec![
        event(
            TamperEventKind::DaemonKilledRestarted,
            TelemetrySeverity::HighTamper,
            json!({ "restarts": 2 }),
        ),
        event(
            TamperEventKind::FirewallRuleTamper,
            TelemetrySeverity::HighTamper,
            json!({ "missing_rules": 3 }),
        ),
    ];
    device.heartbeat(health, events).await.map(drop)
}

async fn seed_tampered_device(moderator: &Moderator, user_id: &str) -> Result<()> {
    let tier = ProtectionTier::Tier2Hardened;
    enroll_and_beat(moderator, user_id, "Old MacBook", "macos", tier)
        .await?
        .replay_heartbeat()
        .await
}

async fn seed_unenrolled_device(
    moderator: &Moderator,
    cosigner: &Moderator,
    user_id: &str,
) -> Result<()> {
    let tier = ProtectionTier::Tier2Hardened;
    let device = enroll_and_beat(moderator, user_id, "Traded-in phone", "android", tier).await?;
    let holders = key_holders(true)?;
    device.sync_release(&holders).await?;
    moderator
        .release(cosigner, device.id(), "Phone was traded in")
        .await?;
    device.accept_release(&holders).await
}

async fn seed_unreported_device(moderator: &Moderator, user_id: &str) -> Result<()> {
    let tier = ProtectionTier::Tier2Hardened;
    moderator
        .enroll(user_id, "Spare laptop", "linux", tier)
        .await
        .map(drop)
}

async fn seed_travelling_device(moderator: &Moderator, user_id: &str) -> Result<String> {
    let tier = ProtectionTier::Tier2Hardened;
    let device = enroll_and_beat(moderator, user_id, "Travel tablet", "ios", tier).await?;
    moderator
        .grant_travel_window(device.id(), "Camping without signal", 3 * DAY_SECS)
        .await?;
    Ok(device.id().to_owned())
}

async fn seed_missing_device(moderator: &Moderator, user_id: &str) -> Result<String> {
    let tier = ProtectionTier::Tier2Hardened;
    let mut device = moderator
        .enroll(user_id, "Pocket phone", "android", tier)
        .await?;
    shorten_grace(moderator, user_id, &device, 1, 1).await?;
    device.sync_policy().await?;
    // The server applies a policy's grace window when it receives a heartbeat.
    let report = event(
        TamperEventKind::AppsBlocked,
        TelemetrySeverity::Info,
        json!({ "policy_version": 2, "blocked": ["gambling"], "not_blocked": [] }),
    );
    device
        .heartbeat(HealthFlags::healthy(), vec![report])
        .await?;
    Ok(device.id().to_owned())
}

async fn seed_check_ins(api: &Api, moderator: &Moderator, user_id: &str) -> Result<()> {
    let session = api
        .sign_in_user(&moderator.create_login_code(user_id).await?)
        .await?;
    let declined = api
        .suggest_block(&session, user_id, "search-engines", "")
        .await?;
    moderator
        .decline_suggestion(user_id, &declined, "You need one of them for work.")
        .await?;
    api.suggest_block(
        &session,
        user_id,
        "gambling",
        "The adverts during the match get to me.",
    )
    .await?;
    api.user_check_in(&session, user_id, "strong", "Good week, slept well.")
        .await?;
    moderator
        .check_in(
            user_id,
            "strong",
            "Proud of you. Keep the evening walks going.",
        )
        .await?;
    api.user_check_in(
        &session,
        user_id,
        "tempted",
        "Rough evening, went for a run instead.",
    )
    .await?;
    moderator
        .check_in(user_id, "note", "Thanks for telling me. Call tomorrow?")
        .await
}

async fn wait_for_state(moderator: &Moderator, device_id: &str, wanted: &str) -> Result<()> {
    let started = Instant::now();
    loop {
        let devices = moderator.devices().await?;
        let current = devices
            .iter()
            .find(|device| device["id"] == device_id)
            .map(|device| device["deadman_state"].clone());
        if current.as_ref().is_some_and(|state| state == wanted) {
            return Ok(());
        }
        if started.elapsed() > SWEEP_TIMEOUT {
            return Err(
                format!("device {device_id} never became {wanted}, it is {current:?}").into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Connect the simulated device, enrolling it on first use.
pub async fn simulated_device(api: &Api, interval_secs: u64, grace_secs: u64) -> Result<Device> {
    let platform = "linux";
    let tier = ProtectionTier::Tier2Hardened;
    let moderator = api
        .sign_in_moderator()
        .await
        .map_err(|err| format!("cannot sign in, is the server seeded? {err}"))?;

    let mut device =
        if let Some(device) = moderator.resume(SIMULATED_DEVICE, platform, tier).await? {
            device
        } else {
            let users = moderator.users().await?;
            let user = users
                .iter()
                .find(|user| user.display_name == USER_NAME)
                .ok_or("the demo user does not exist, is the server seeded?")?;
            let device = moderator
                .enroll(&user.id, SIMULATED_DEVICE, platform, tier)
                .await?;
            shorten_grace(&moderator, &user.id, &device, interval_secs, grace_secs).await?;
            device
        };
    device.sync_policy().await?;
    Ok(device)
}

/// Send one heartbeat, optionally one that reports a switched-off firewall.
pub async fn beat(device: &mut Device, tamper: bool) -> Result<u64> {
    if !tamper {
        return device.heartbeat(HealthFlags::healthy(), Vec::new()).await;
    }
    let health = HealthFlags {
        network_filter_active: Some(false),
        ..HealthFlags::healthy()
    };
    let events = vec![event(
        TamperEventKind::FirewallRuleTamper,
        TelemetrySeverity::HighTamper,
        json!({ "simulated": true }),
    )];
    device.heartbeat(health, events).await
}
