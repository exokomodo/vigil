//! HTTP client for the demo: real requests, signed with real moderator and device keys.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::{Client, Method, RequestBuilder, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, HeartbeatResponse, ModeratorKeypair,
    PolicyBundle, ProtectionTier, SignedEnvelope, TamperEventKind, TelemetryCounters,
    TelemetryEvent, TelemetrySeverity, UnlockGrant, sign_device_request, sign_grant,
    sign_heartbeat, sign_policy, verify_policy,
};
use vigil_server::bootstrap::BOOTSTRAP_TOKEN_HEADER;
use vigil_server::db::{AccessRequestRecord, UserRecord};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const MODERATOR_EMAIL: &str = "moderator@vigil.example";
pub const MODERATOR_PASSWORD: &str = "vigil-demo-password";

const HEARTBEAT_PATH: &str = "/api/v1/heartbeat";

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

// Derived from public labels so that a later process can sign for what an earlier one
// created. Anyone can compute these keys, hence the loopback check in `Api::new`.
fn demo_key(label: &str) -> [u8; 32] {
    Sha256::digest(format!("vigil-demo:{label}")).into()
}

fn moderator_keypair() -> ModeratorKeypair {
    ModeratorKeypair::from_secret_bytes(&demo_key("moderator"))
}

fn random_id(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
}

pub fn event(
    kind: TamperEventKind,
    severity: TelemetrySeverity,
    metadata: Value,
) -> TelemetryEvent {
    TelemetryEvent {
        event_id: random_id("evt"),
        ts: unix_now(),
        severity,
        kind,
        metadata,
    }
}

/// Unauthenticated access to a server on this machine.
#[derive(Clone)]
pub struct Api {
    http: Client,
    base_url: String,
}

impl Api {
    pub fn new(base_url: &str) -> Result<Self> {
        let url = Url::parse(base_url)?;
        let host = url.host_str().unwrap_or_default();
        let is_loopback = host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err(format!(
                "refusing {base_url}: the demo's password and keys are public, so it only talks to loopback"
            )
            .into());
        }
        Ok(Self {
            http: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base_url))
    }

    pub async fn wait_until_ready(&self) -> Result<()> {
        let mut attempts = 0;
        loop {
            match self.request(Method::GET, "/api/v1/health").send().await {
                Ok(response) if response.status().is_success() => return Ok(()),
                _ if attempts < 40 => attempts += 1,
                Ok(response) => return Err(format!("health check: {}", response.status()).into()),
                Err(err) => {
                    return Err(format!("no server at {} ({err})", self.base_url).into());
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub async fn register_moderator(&self, bootstrap_token: &str) -> Result<()> {
        let request = self
            .request(Method::POST, "/api/v1/mod/register")
            .header(BOOTSTRAP_TOKEN_HEADER, bootstrap_token)
            .json(&json!({
                "email": MODERATOR_EMAIL,
                "display_name": "Morgan (demo moderator)",
                "password": MODERATOR_PASSWORD,
                "signing_pk_b64": moderator_keypair().public_key().to_base64url(),
            }));
        let response = request.send().await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            let reason = if response.text().await?.contains("bootstrap token") {
                "this server expects another bootstrap token; restart it with `make serve/server`"
            } else {
                "this server already has a moderator; the demo needs a fresh one, so restart it"
            };
            return Err(reason.into());
        }
        decode::<Value>(response).await.map(drop)
    }

    pub async fn sign_in_moderator(&self) -> Result<Moderator> {
        let session: Value = send(
            self.request(Method::POST, "/api/v1/mod/login")
                .json(&json!({
                    "email": MODERATOR_EMAIL,
                    "password": MODERATOR_PASSWORD,
                })),
        )
        .await?;
        Ok(Moderator {
            api: self.clone(),
            token: text(&session, "token")?,
            id: text(&session, "moderator_id")?,
            keypair: moderator_keypair(),
        })
    }

    pub async fn sign_in_user(&self, login_code: &str) -> Result<String> {
        let session: Value = send(
            self.request(Method::POST, "/api/v1/user/login")
                .json(&json!({ "login_code": login_code })),
        )
        .await?;
        text(&session, "token")
    }

    pub async fn user_check_in(
        &self,
        session: &str,
        user_id: &str,
        mood: &str,
        note: &str,
    ) -> Result<()> {
        send::<Value>(
            self.request(Method::POST, &format!("/api/v1/user/{user_id}/check-ins"))
                .bearer_auth(session)
                .json(&json!({ "mood": mood, "note": note })),
        )
        .await
        .map(drop)
    }
}

async fn send<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    decode(request.send().await?).await
}

async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    let path = response.url().path().to_owned();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(format!("{path} answered {status}: {body}").into());
    }
    serde_json::from_str(&body).map_err(|err| format!("{path}: {err} in {body}").into())
}

fn text(value: &Value, field: &str) -> Result<String> {
    value[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("response has no '{field}'").into())
}

/// A signed-in moderator holding the demo signing key.
pub struct Moderator {
    api: Api,
    token: String,
    id: String,
    keypair: ModeratorKeypair,
}

impl Moderator {
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        send(self.api.request(Method::GET, path).bearer_auth(&self.token)).await
    }

    async fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        send(
            self.api
                .request(Method::POST, path)
                .bearer_auth(&self.token)
                .json(body),
        )
        .await
    }

    pub async fn users(&self) -> Result<Vec<UserRecord>> {
        self.get("/api/v1/mod/users").await
    }

    // Read as plain JSON because `DeviceRecord` omits its secret when serialized and so
    // cannot be deserialized again.
    pub async fn devices(&self) -> Result<Vec<Value>> {
        self.get("/api/v1/mod/devices").await
    }

    pub async fn create_user(&self, display_name: &str, email: &str) -> Result<UserRecord> {
        let body = json!({ "display_name": display_name, "email": email });
        self.post("/api/v1/mod/users", &body).await
    }

    pub async fn create_login_code(&self, user_id: &str) -> Result<String> {
        let path = format!("/api/v1/mod/users/{user_id}/login-code");
        text(&self.post(&path, &json!({})).await?, "login_code")
    }

    pub async fn check_in(&self, user_id: &str, mood: &str, note: &str) -> Result<()> {
        let path = format!("/api/v1/mod/users/{user_id}/check-ins");
        let body = json!({ "mood": mood, "note": note });
        self.post::<Value>(&path, &body).await.map(drop)
    }

    pub async fn publish_policy(&self, policy: &PolicyBundle) -> Result<()> {
        let envelope = serde_json::to_value(sign_policy(policy, &self.keypair)?)?;
        self.post::<Value>("/api/v1/mod/policies", &envelope)
            .await
            .map(drop)
    }

    fn sign_grant(
        &self,
        device_id: &str,
        scope: GrantScope,
        reason: &str,
        ttl_secs: u64,
    ) -> Result<(String, SignedEnvelope)> {
        let now = unix_now();
        let grant = UnlockGrant {
            grant_id: random_id("grt"),
            device_id: device_id.to_owned(),
            issued_by_moderator_id: self.id.clone(),
            scope,
            reason: reason.to_owned(),
            not_before: now,
            expires_at: now + ttl_secs,
            single_use: false,
        };
        let envelope = sign_grant(&grant, &self.keypair)?;
        Ok((grant.grant_id, envelope))
    }

    pub async fn grant_travel_window(
        &self,
        device_id: &str,
        reason: &str,
        ttl_secs: u64,
    ) -> Result<()> {
        let (_, envelope) =
            self.sign_grant(device_id, GrantScope::TravelWindow, reason, ttl_secs)?;
        let path = format!("/api/v1/mod/devices/{device_id}/grants");
        self.post::<Value>(&path, &serde_json::to_value(envelope)?)
            .await
            .map(drop)
    }

    pub async fn grant_unenroll(&self, device_id: &str, reason: &str) -> Result<String> {
        let (grant_id, envelope) =
            self.sign_grant(device_id, GrantScope::Unenroll, reason, 3_600)?;
        let path = format!("/api/v1/mod/devices/{device_id}/unenroll");
        self.post::<Value>(&path, &serde_json::to_value(envelope)?)
            .await?;
        Ok(grant_id)
    }

    pub async fn approve(&self, request: &AccessRequestRecord, scope: GrantScope) -> Result<()> {
        let (_, envelope) = self.sign_grant(
            &request.device_id,
            scope,
            &request.user_reason,
            request.requested_ttl_s,
        )?;
        let path = format!("/api/v1/mod/requests/{}/resolve", request.id);
        let body = json!({ "approve": true, "grant_envelope": envelope });
        self.post::<Value>(&path, &body).await.map(drop)
    }

    pub async fn deny(&self, request: &AccessRequestRecord) -> Result<()> {
        let path = format!("/api/v1/mod/requests/{}/resolve", request.id);
        self.post::<Value>(&path, &json!({ "approve": false }))
            .await
            .map(drop)
    }

    pub async fn enroll(
        &self,
        user_id: &str,
        name: &'static str,
        platform: &'static str,
        tier: ProtectionTier,
    ) -> Result<Device> {
        let body = json!({ "user_id": user_id, "expected_tier": tier });
        let token: Value = self.post("/api/v1/mod/enrollment-tokens", &body).await?;
        let keypair = device_keypair(name);
        let enrolled: Value = send(
            self.api
                .request(Method::POST, "/api/v1/enroll")
                .json(&json!({
                    "enrollment_token": text(&token, "enrollment_token")?,
                    "device_name": name,
                    "platform": platform,
                    "device_pk_b64": keypair.public_key().to_base64url(),
                    "protection_tier": tier,
                })),
        )
        .await?;
        Ok(Device {
            api: self.api.clone(),
            keypair,
            id: text(&enrolled, "device_id")?,
            platform,
            tier,
            seq: 0,
            policy_version: 0,
            policy_sha256: String::new(),
            started_at: unix_now(),
        })
    }

    /// Take over a device that an earlier demo process enrolled.
    pub async fn resume(
        &self,
        name: &'static str,
        platform: &'static str,
        tier: ProtectionTier,
    ) -> Result<Option<Device>> {
        let devices = self.devices().await?;
        let Some(record) = devices
            .iter()
            .find(|device| device["name"] == name && device["unenrolled_at"].is_null())
        else {
            return Ok(None);
        };
        Ok(Some(Device {
            api: self.api.clone(),
            keypair: device_keypair(name),
            id: text(record, "id")?,
            platform,
            tier,
            seq: record["last_heartbeat_seq"].as_u64().unwrap_or(0),
            policy_version: 0,
            policy_sha256: String::new(),
            started_at: unix_now(),
        }))
    }
}

fn device_keypair(name: &str) -> DeviceKeypair {
    DeviceKeypair::from_secret_bytes(&demo_key(&format!("device:{name}")))
}

/// An enrolled device holding its identity key.
pub struct Device {
    api: Api,
    keypair: DeviceKeypair,
    id: String,
    platform: &'static str,
    tier: ProtectionTier,
    seq: u64,
    policy_version: u64,
    policy_sha256: String,
    started_at: u64,
}

impl Device {
    pub fn id(&self) -> &str {
        &self.id
    }

    fn signed(&self, method: Method, path: &str, body: Vec<u8>) -> RequestBuilder {
        let now = unix_now();
        let signature = sign_device_request(&self.keypair, method.as_str(), path, now, &body);
        self.api
            .request(method, path)
            .header("X-Device-Id", &self.id)
            .header("X-Device-Timestamp", now)
            .header("X-Device-Signature", signature)
            .body(body)
    }

    /// Fetch the newest policy, so that later heartbeats report it as active.
    pub async fn sync_policy(&mut self) -> Result<()> {
        let request = self.signed(Method::GET, "/api/v1/policy/latest", Vec::new());
        let envelope: SignedEnvelope = send(request).await?;
        let verified = verify_policy(&envelope, moderator_keypair().public_key())?;
        self.policy_version = verified.policy.policy_version;
        self.policy_sha256 = verified.payload_sha256_hex;
        Ok(())
    }

    fn heartbeat_request(
        &self,
        health: HealthFlags,
        events: Vec<TelemetryEvent>,
    ) -> Result<RequestBuilder> {
        let now = unix_now();
        let payload = HeartbeatPayload {
            device_id: self.id.clone(),
            seq: self.seq,
            device_unix_ts: now,
            monotonic_uptime_sec: now.saturating_sub(self.started_at),
            active_policy_version: self.policy_version,
            active_policy_sha256: self.policy_sha256.clone(),
            platform: self.platform.to_owned(),
            os_version: "demo".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_tier: self.tier,
            health_flags: health,
            counters_since_last: TelemetryCounters {
                dns_queries_total: 420,
                dns_blocked: 7,
                ..TelemetryCounters::default()
            },
            events,
            usage: None,
        };
        let body = serde_json::to_vec(&sign_heartbeat(payload, &self.keypair)?)?;
        Ok(self.signed(Method::POST, HEARTBEAT_PATH, body))
    }

    /// Send the next heartbeat and return its sequence number.
    pub async fn heartbeat(
        &mut self,
        health: HealthFlags,
        events: Vec<TelemetryEvent>,
    ) -> Result<u64> {
        self.seq += 1;
        let _: HeartbeatResponse = send(self.heartbeat_request(health, events)?).await?;
        Ok(self.seq)
    }

    /// Send the previous sequence number again, which the server must reject as tampering.
    pub async fn replay_heartbeat(&self) -> Result<()> {
        let request = self.heartbeat_request(HealthFlags::default(), Vec::new())?;
        match request.send().await?.status() {
            StatusCode::CONFLICT => Ok(()),
            status => Err(format!("a replayed heartbeat answered {status}, expected 409").into()),
        }
    }

    pub async fn report(&self, events: &[TelemetryEvent]) -> Result<()> {
        let body = serde_json::to_vec(&json!({ "events": events }))?;
        send::<Value>(self.signed(Method::POST, "/api/v1/events", body))
            .await
            .map(drop)
    }

    pub async fn request_access(
        &self,
        scope: &str,
        ttl_secs: u64,
        reason: &str,
    ) -> Result<AccessRequestRecord> {
        let body = serde_json::to_vec(&json!({
            "requested_scope": scope,
            "requested_ttl_s": ttl_secs,
            "user_reason": reason,
        }))?;
        send(self.signed(Method::POST, "/api/v1/access-requests", body)).await
    }
}
