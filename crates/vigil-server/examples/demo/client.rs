//! HTTP client for the demo: real requests, signed with real moderator and device keys.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::{Client, Method, RequestBuilder, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, CosignedKind, DeviceKeypair, ExitNotice, ExitReport, ExitStep, GrantScope,
    HealthFlags, HeartbeatPayload, HeartbeatResponse, KeyCheckChallenge, KeyHolderChange,
    MIN_RELEASE_THRESHOLD, ModeratorKeypair, ModeratorPublicKey, PolicyBundle, ProtectionTier,
    ReleaseGrant, ReleaseKeyHolders, SignedEnvelope, TamperEventKind, TelemetryCounters,
    TelemetryEvent, TelemetrySeverity, UnlockGrant, UsageReport, exit_wait_secs,
    sign_device_request, sign_exit_notice, sign_grant, sign_heartbeat, sign_policy, verify_policy,
    verify_release,
};
use vigil_server::bootstrap::BOOTSTRAP_TOKEN_HEADER;
use vigil_server::db::{AccessRequestRecord, UserRecord};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const MODERATOR_EMAIL: &str = "moderator@vigil.example";
pub const MODERATOR_PASSWORD: &str = "vigil-demo-password";

/// The second moderator, who signs releases together with the first. The password is the same.
pub const COSIGNER_EMAIL: &str = "cosigner@vigil.example";

/// Who runs the server. The password is made with the account, on the server.
pub const OPERATOR_NAME: &str = "operator";

const HEARTBEAT_PATH: &str = "/api/v1/heartbeat";

const RELEASE_SYNC_PATH: &str = "/api/v1/release/sync";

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

fn cosigner_keypair() -> ModeratorKeypair {
    ModeratorKeypair::from_secret_bytes(&demo_key("cosigner"))
}

/// The moderator alone, or together with the second one.
pub fn key_holders(with_cosigner: bool) -> Result<ReleaseKeyHolders> {
    let mut keys = vec![moderator_keypair().public_key().clone()];
    if with_cosigner {
        keys.push(cosigner_keypair().public_key().clone());
    }
    Ok(ReleaseKeyHolders::at_enrollment(
        keys,
        MIN_RELEASE_THRESHOLD,
    )?)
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

    /// Set up the server as the person who runs it, with an account named [`OPERATOR_NAME`].
    pub async fn register_operator(&self, bootstrap_token: &str, password: &str) -> Result<()> {
        let request = self
            .request(Method::POST, "/api/v1/operator/register")
            .header(BOOTSTRAP_TOKEN_HEADER, bootstrap_token)
            .json(&json!({ "name": OPERATOR_NAME, "password": password }));
        let response = request.send().await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(
                "this server was set up already or expects another bootstrap token; the demo needs a new one, so \
                 restart it with `make serve/server`"
                    .into(),
            );
        }
        decode::<Value>(response).await.map(drop)
    }

    /// Sign in as the person who runs the server, and invite as many moderators as there are items in the answer: the
    /// secrets of the invitations.
    pub async fn invite_moderators<const N: usize>(
        &self,
        operator_password: &str,
    ) -> Result<[String; N]> {
        let session: Value = send(
            self.request(Method::POST, "/api/v1/operator/login")
                .json(&json!({ "name": OPERATOR_NAME, "password": operator_password })),
        )
        .await?;
        let session = text(&session, "token")?;
        let mut secrets = [const { String::new() }; N];
        for secret in &mut secrets {
            let made: Value = send(
                self.request(Method::POST, "/api/v1/operator/invitations")
                    .bearer_auth(&session)
                    .json(&json!({})),
            )
            .await?;
            *secret = text(&made, "secret")?;
        }
        Ok(secrets)
    }

    /// Create the first moderator with an invitation, and sign in.
    pub async fn accept_as_moderator(&self, invitation: &str) -> Result<Moderator> {
        let name = "Morgan (demo moderator)";
        self.accept(invitation, MODERATOR_EMAIL, name, moderator_keypair())
            .await
    }

    async fn accept(
        &self,
        invitation: &str,
        email: &str,
        name: &str,
        keypair: ModeratorKeypair,
    ) -> Result<Moderator> {
        let body = json!({
            "secret": invitation,
            "email": email,
            "display_name": name,
            "password": MODERATOR_PASSWORD,
            "signing_pk_b64": keypair.public_key().to_base64url(),
        });
        send::<Value>(
            self.request(Method::POST, "/api/v1/invitations/accept")
                .json(&body),
        )
        .await?;
        self.sign_in(email, keypair).await
    }

    pub async fn sign_in_moderator(&self) -> Result<Moderator> {
        self.sign_in(MODERATOR_EMAIL, moderator_keypair()).await
    }

    async fn sign_in(&self, email: &str, keypair: ModeratorKeypair) -> Result<Moderator> {
        let session: Value = send(
            self.request(Method::POST, "/api/v1/mod/login")
                .json(&json!({
                    "email": email,
                    "password": MODERATOR_PASSWORD,
                })),
        )
        .await?;
        Ok(Moderator {
            api: self.clone(),
            token: text(&session, "token")?,
            id: text(&session, "moderator_id")?,
            keypair,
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

    /// Suggest something to block, and return the ID of the suggestion.
    pub async fn suggest_block(
        &self,
        session: &str,
        user_id: &str,
        choice_id: &str,
        note: &str,
    ) -> Result<String> {
        let path = format!("/api/v1/user/{user_id}/block-suggestions");
        let created: Value = send(
            self.request(Method::POST, &path)
                .bearer_auth(session)
                .json(&json!({ "choice_id": choice_id, "note": note })),
        )
        .await?;
        text(&created, "id")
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

    pub async fn decline_suggestion(&self, user_id: &str, id: &str, reason: &str) -> Result<()> {
        let path = format!("/api/v1/mod/users/{user_id}/block-suggestions/{id}/answer");
        let body = json!({ "status": "declined", "reason": reason });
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

    /// Accept `invitation`, the secret of one, as a second moderator who may sign releases for the user.
    pub async fn add_cosigner(&self, user_id: &str, invitation: &str) -> Result<Moderator> {
        let name = "Riley (demo co-signer)";
        let cosigner = self
            .api
            .accept(invitation, COSIGNER_EMAIL, name, cosigner_keypair())
            .await?;
        let body = json!({
            "moderator_id": cosigner.id,
            "user_id": user_id,
            "role": "quorum_cosigner",
        });
        self.post::<Value>("/api/v1/mod/assignments", &body).await?;
        Ok(cosigner)
    }

    /// Prove that this moderator has their signing key.
    pub async fn prove_key(&self) -> Result<()> {
        let started: Value = self.post("/api/v1/mod/key-checks", &json!({})).await?;
        let challenge = KeyCheckChallenge::parse(&text(&started, "challenge")?)?;
        let body = json!({ "signature": challenge.sign(&self.keypair)? });
        self.post::<Value>("/api/v1/mod/key-checks/answer", &body)
            .await
            .map(drop)
    }

    /// Sign the release of a device together with `cosigner`.
    pub async fn release(&self, cosigner: &Moderator, device_id: &str, reason: &str) -> Result<()> {
        let now = unix_now();
        let release = ReleaseGrant {
            release_id: random_id("rel"),
            device_id: device_id.to_owned(),
            holders_version: 1,
            threshold: MIN_RELEASE_THRESHOLD,
            reason: reason.to_owned(),
            not_before: now,
            expires_at: now + 3_600,
        };
        let mut envelope = release.sign(&self.keypair)?;
        let path = format!("/api/v1/mod/devices/{device_id}/unenroll-quorum");
        let opened: Value = self.post(&path, &json!({ "envelope": envelope })).await?;
        envelope.add_signature(CosignedKind::Release, &cosigner.keypair)?;
        let path = format!(
            "/api/v1/mod/quorum/{}/approve",
            text(&opened["quorum"], "id")?
        );
        cosigner
            .post::<Value>(&path, &json!({ "envelope": envelope }))
            .await
            .map(drop)
    }

    /// Ask to add the second moderator to the key holders of a device that has only this one. Nobody else signs it.
    pub async fn ask_for_second_holder(&self, device_id: &str) -> Result<()> {
        let now = unix_now();
        let holders = key_holders(true)?;
        let change = KeyHolderChange {
            device_id: device_id.to_owned(),
            version: 2,
            threshold: MIN_RELEASE_THRESHOLD,
            holders: holders
                .keys()
                .iter()
                .map(ModeratorPublicKey::to_base64url)
                .collect(),
            reason: "Two people should be able to release it".to_owned(),
            not_before: now,
            expires_at: now + 86_400,
        };
        let path = format!("/api/v1/mod/devices/{device_id}/key-holders");
        let body = json!({ "envelope": change.sign(&self.keypair)? });
        self.post::<Value>(&path, &body).await.map(drop)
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
            usage: None,
            exit: None,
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
            usage: None,
            exit: None,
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
    /// Time in apps that goes with every heartbeat. The server stores it once.
    pub usage: Option<UsageReport>,
    /// The latest exit of a person who leaves alone. It goes with every heartbeat.
    exit: Option<ExitReport>,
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
            usage: self.usage.clone(),
            one_use_grants: None,
            solo_exit: self.exit.clone(),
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
        let request = self.heartbeat_request(HealthFlags::healthy(), Vec::new())?;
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

    /// Tell the server which key holders this device pinned. Returns a release if the server has one.
    pub async fn sync_release(
        &self,
        holders: &ReleaseKeyHolders,
    ) -> Result<Option<CosignedEnvelope>> {
        let body = serde_json::to_vec(holders)?;
        let answer: Value = send(self.signed(Method::POST, RELEASE_SYNC_PATH, body)).await?;
        Ok(serde_json::from_value(answer["release"].clone())?)
    }

    /// Fetch the release, check it as a real device does, and report it.
    pub async fn accept_release(&self, holders: &ReleaseKeyHolders) -> Result<()> {
        let envelope = self
            .sync_release(holders)
            .await?
            .ok_or("the server has no release for this device")?;
        let release = verify_release(&envelope, holders, &self.id, unix_now())?;
        self.report(&[event(
            TamperEventKind::CleanUnenroll,
            TelemetrySeverity::Info,
            json!({ "mechanism": "cosigned_release", "release_id": release.release_id }),
        )])
        .await
    }

    /// The person starts to leave alone, and the next heartbeats say so.
    pub async fn start_leaving(&mut self) -> Result<()> {
        let notice = ExitNotice {
            exit_id: format!("exit_{}", Uuid::new_v4().simple()),
            device_id: self.id.clone(),
            step: ExitStep::Declared,
            wait_secs: exit_wait_secs(None),
            device_unix_ts: unix_now(),
            previous_sha256: None,
        };
        let body = serde_json::to_vec(&sign_exit_notice(&notice, &self.keypair)?)?;
        let _: Value = send(self.signed(Method::POST, "/api/v1/solo-exit", body)).await?;
        self.exit = Some(ExitReport {
            exit_id: notice.exit_id,
            last_step: notice.step,
            receipt_missing: false,
        });
        self.heartbeat(HealthFlags::healthy(), Vec::new())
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
