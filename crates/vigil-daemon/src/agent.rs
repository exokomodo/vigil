//! Stateful Vigil Linux daemon agent orchestrating enrollment, signed policy sync,
//! monotonic heartbeats, clock-tamper checks, firewall drift reconciliation,
//! signed `UnlockGrant` verification, offline break-glass unlocks, and clean unenrollment.

use std::sync::Arc;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{
    Challenge, ClockGuard, ClockHealth, CryptoError, DeviceKeypair, GrantScope, HealthFlags,
    HeartbeatPayload, HeartbeatResponse, ModeratorPublicKey, OfflineAction, OfflineError,
    OfflineSecret, OfflineVerifier, PolicyBundle, PolicyVersionGuard, ProtectionTier,
    ServerPublicKey, SignedEnvelope, TamperEventKind, TelemetryEvent, TelemetrySeverity,
    UnlockGrant, device_short_id, sign_device_request, sign_heartbeat, verify_grant,
    verify_server_time,
};

use crate::dns_proxy::{DnsProxy, UpstreamResolver};
use crate::firewall::{FirewallBackend, FirewallError, FirewallWatchdog, NftablesConfig};

/// Errors produced by [`DaemonAgent`].
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Cryptographic signature, key, or anti-rollback verification error.
    #[error("crypto verification error: {0}")]
    Crypto(#[from] CryptoError),

    /// Offline break-glass verification error.
    #[error("offline unlock error: {0}")]
    Offline(#[from] OfflineError),

    /// Firewall enforcement error.
    #[error("firewall error: {0}")]
    Firewall(#[from] FirewallError),

    /// Control-plane HTTP communication error.
    #[error("control-plane HTTP error: {0}")]
    Http(String),

    /// JSON serialization/deserialization error.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Daemon is not yet enrolled or already unenrolled.
    #[error("invalid daemon state: {0}")]
    InvalidState(String),
}

/// Parameters for enrolling a Linux device with `vigil-server`.
#[derive(Debug, Clone)]
pub struct EnrollOptions {
    /// Control-plane base URL (e.g., `http://127.0.0.1:8080`).
    pub server_url: String,
    /// Single-use enrollment token issued by Moderator.
    pub enrollment_token: String,
    /// Human-readable device name.
    pub device_name: String,
    /// OS platform string (defaults to `"linux"`).
    pub platform: String,
    /// OS version string.
    pub os_version: String,
    /// Reported OS protection tier.
    pub protection_tier: ProtectionTier,
    /// Pinned Moderator Ed25519 public key (out-of-band from QR/token).
    pub pinned_moderator_pk: ModeratorPublicKey,
    /// `nftables` generator configuration.
    pub nft_config: NftablesConfig,
}

#[derive(Debug, Deserialize)]
struct EnrollApiResponse {
    device_id: String,
    #[allow(dead_code)]
    user_id: String,
    moderator_pk_b64: String,
    server_pk_b64: String,
    offline_secret_b64: String,
    initial_policy: Option<SignedEnvelope>,
    server_unix_ts: u64,
    server_time_sig_ed25519: String,
}

#[derive(Debug, Deserialize)]
struct ActiveGrantsApiResponse {
    grants: Vec<SignedEnvelope>,
    #[allow(dead_code)]
    server_unix_ts: u64,
}

#[derive(Debug, Deserialize)]
struct AccessRequestApiResponse {
    id: String,
}

/// Result summary returned after a [`DaemonAgent::send_heartbeat`] cycle.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct HeartbeatTickReport {
    /// Monotonic heartbeat sequence number transmitted.
    pub seq: u64,
    /// Verified authoritative server timestamp.
    pub server_unix_ts: u64,
    /// Latest policy version reported by server.
    pub latest_policy_version: u64,
    /// Whether a newer policy was pulled and applied.
    pub policy_updated: bool,
    /// Number of verified active grants synchronized.
    pub active_grants_count: usize,
    /// Whether a firewall tamper event was detected and remediated.
    pub firewall_tamper_remediated: bool,
    /// Whether clock tampering was detected during this cycle.
    pub clock_tamper_detected: bool,
    /// Whether a verified `Unenroll` grant triggered clean unenrollment.
    pub unenrolled: bool,
}

/// Core runtime daemon enforcing signed policies, firewall rules, DNS proxy, heartbeats,
/// clock tamper checks, and offline unlocks.
pub struct DaemonAgent {
    server_url: String,
    http: Client,
    device_id: String,
    platform: String,
    os_version: String,
    protection_tier: ProtectionTier,
    device_keypair: DeviceKeypair,
    pinned_moderator_pk: ModeratorPublicKey,
    server_pk: ServerPublicKey,
    offline_verifier: OfflineVerifier,
    policy_guard: PolicyVersionGuard,
    clock_guard: ClockGuard,
    nft_config: NftablesConfig,
    firewall: FirewallWatchdog,
    dns_proxy: Arc<DnsProxy>,
    active_policy: Option<PolicyBundle>,
    active_policy_sha256: String,
    active_grants: Vec<UnlockGrant>,
    heartbeat_seq: u64,
    pending_events: Vec<TelemetryEvent>,
    unenrolled: bool,
    firewall_unreadable: bool,
}

impl DaemonAgent {
    /// Enroll a fresh Linux device against `vigil-server`, verify the pinned Moderator public key,
    /// verify the initial signed policy (if already published) and server timestamp anchor,
    /// and activate `nftables` + local DNS enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if enrollment, cryptographic verification, or firewall setup fails.
    #[allow(clippy::too_many_lines)]
    pub async fn enroll(
        opts: EnrollOptions,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
        firewall_backend: Arc<dyn FirewallBackend>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
    ) -> Result<Self, DaemonError> {
        let device_keypair = DeviceKeypair::generate();
        let http = Client::new();
        let url = format!("{}/api/v1/enroll", opts.server_url.trim_end_matches('/'));

        let body = serde_json::json!({
            "enrollment_token": opts.enrollment_token,
            "device_name": opts.device_name,
            "platform": opts.platform,
            "device_pk_b64": device_keypair.public_key().to_base64url(),
            "protection_tier": opts.protection_tier,
        });

        let resp = http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "enrollment failed ({status}): {text}"
            )));
        }

        let enrolled: EnrollApiResponse = resp
            .json()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;

        // Verify the server's reported moderator key matches the out-of-band pinned key.
        let server_mod_pk = ModeratorPublicKey::from_base64url(&enrolled.moderator_pk_b64)?;
        if server_mod_pk != opts.pinned_moderator_pk {
            return Err(DaemonError::Crypto(CryptoError::KeyIdMismatch {
                envelope_key_id: server_mod_pk.key_id().to_owned(),
                expected_key_id: opts.pinned_moderator_pk.key_id().to_owned(),
            }));
        }

        let server_pk = ServerPublicKey::from_base64url(&enrolled.server_pk_b64)?;
        let initial_ver = enrolled
            .initial_policy
            .as_ref()
            .and_then(|env| {
                serde_json::from_str::<PolicyBundle>(&env.payload_jcs)
                    .ok()
                    .map(|p| p.policy_version)
            })
            .unwrap_or(0);

        verify_server_time(
            &server_pk,
            &enrolled.device_id,
            enrolled.server_unix_ts,
            initial_ver,
            &enrolled.server_time_sig_ed25519,
        )?;

        let mut clock_guard = ClockGuard::new(
            enrolled.server_unix_ts,
            monotonic_now_secs,
            enrolled.server_unix_ts,
        );
        let clock_health = clock_guard.resync_server_time(
            enrolled.server_unix_ts,
            monotonic_now_secs,
            wall_now_unix_ts,
        );

        let offline_secret = OfflineSecret::parse_encoded(&enrolled.offline_secret_b64)?;
        let short_id = device_short_id(&enrolled.device_id);
        let offline_verifier =
            OfflineVerifier::new(enrolled.device_id.clone(), short_id, offline_secret);

        let mut policy_guard = PolicyVersionGuard::default();
        let mut firewall = FirewallWatchdog::new(firewall_backend);
        let mut active_policy = None;
        let mut active_policy_sha256 = String::new();

        if let Some(env) = enrolled.initial_policy {
            let verified = policy_guard.verify_and_apply(
                &env,
                &opts.pinned_moderator_pk,
                Some(clock_health.trusted_now()),
            )?;
            firewall.apply_policy(&verified.policy, &opts.nft_config)?;
            active_policy_sha256 = verified.payload_sha256_hex;
            active_policy = Some(verified.policy);
        }

        let initial_dns_policy = active_policy
            .clone()
            .unwrap_or_else(|| default_placeholder_policy(&enrolled.device_id));
        let dns_proxy = Arc::new(DnsProxy::new(
            initial_dns_policy,
            clock_health,
            upstream_resolver,
        ));

        Ok(Self {
            server_url: opts.server_url.trim_end_matches('/').to_owned(),
            http,
            device_id: enrolled.device_id,
            platform: opts.platform,
            os_version: opts.os_version,
            protection_tier: opts.protection_tier,
            device_keypair,
            pinned_moderator_pk: opts.pinned_moderator_pk,
            server_pk,
            offline_verifier,
            policy_guard,
            clock_guard,
            nft_config: opts.nft_config,
            firewall,
            dns_proxy,
            active_policy,
            active_policy_sha256,
            active_grants: Vec::new(),
            heartbeat_seq: 0,
            pending_events: Vec::new(),
            unenrolled: false,
            firewall_unreadable: false,
        })
    }

    /// Enrolled device identifier (`dev_...`).
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Access the enforcing [`DnsProxy`] handle.
    #[must_use]
    pub fn dns_proxy(&self) -> Arc<DnsProxy> {
        Arc::clone(&self.dns_proxy)
    }

    /// Borrow the active verified [`PolicyBundle`], if loaded.
    #[must_use]
    pub const fn active_policy(&self) -> Option<&PolicyBundle> {
        self.active_policy.as_ref()
    }

    /// Borrow currently active Moderator-signed [`UnlockGrant`]s.
    #[must_use]
    pub fn active_grants(&self) -> &[UnlockGrant] {
        &self.active_grants
    }

    /// Returns `true` if clean unenrollment has completed.
    #[must_use]
    pub const fn is_unenrolled(&self) -> bool {
        self.unenrolled
    }

    /// Current persisted high-water policy version.
    #[must_use]
    pub const fn active_policy_version(&self) -> u64 {
        self.policy_guard.last_applied_version()
    }

    /// Sample [`ClockGuard`], update [`DnsProxy`], and enqueue `CLOCK_TAMPER` if tampered.
    pub fn check_clock(&mut self, monotonic_secs: u64, wall_unix_ts: u64) -> ClockHealth {
        let health = self.clock_guard.sample(monotonic_secs, wall_unix_ts);
        self.dns_proxy.set_clock_health(health);
        if let ClockHealth::Tampered {
            reason,
            trusted_now,
            detected_wall_ts,
        } = health
        {
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: trusted_now,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::ClockTamper,
                metadata: serde_json::json!({
                    "reason": reason,
                    "trusted_now": trusted_now,
                    "detected_wall_ts": detected_wall_ts,
                }),
            });
        }
        health
    }

    /// Inspect `nftables` for out-of-band flush/drift, atomically re-apply if tampered,
    /// and enqueue `FIREWALL_RULE_TAMPER`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Firewall`] if the rules cannot be checked.
    pub fn reconcile_firewall(&mut self, now_ts: u64) -> Result<bool, DaemonError> {
        if let Some(evt) = self.firewall.verify_and_reconcile(now_ts)? {
            self.pending_events.push(evt);
            return Ok(true);
        }
        Ok(false)
    }

    /// Record that nobody can tell whether the firewall rules are in force, once until they can be read
    /// again.
    fn report_unreadable_firewall(&mut self, err: &DaemonError, now_ts: u64) {
        tracing::error!(error = %err, "could not check the firewall rules");
        if std::mem::replace(&mut self.firewall_unreadable, true) {
            return;
        }
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::FirewallRuleTamper,
            metadata: serde_json::json!({
                "target": "inet vigil",
                "reason": "The firewall rules could not be checked",
                "error": err.to_string(),
            }),
        });
    }

    /// Fetch the latest Moderator-signed policy from `vigil-server`, verify Ed25519 signature and
    /// monotonic anti-rollback, and apply to both `DnsProxy` and `FirewallWatchdog`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] on network error, invalid signature, or rollback attempt.
    pub async fn poll_and_apply_latest_policy(
        &mut self,
        wall_unix_ts: u64,
    ) -> Result<bool, DaemonError> {
        let path = "/api/v1/policy/latest";
        let resp = self.signed_get(path, wall_unix_ts).await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "GET {path} failed ({status}): {text}"
            )));
        }

        let envelope: SignedEnvelope = resp
            .json()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;

        let trusted_now = self.clock_guard.high_water_unix_ts().max(wall_unix_ts);
        let verified = match self.policy_guard.verify_and_apply(
            &envelope,
            &self.pinned_moderator_pk,
            Some(trusted_now),
        ) {
            Ok(v) => v,
            Err(CryptoError::PolicyRollback(rb)) => {
                self.pending_events.push(TelemetryEvent {
                    event_id: format!("evt_{}", Uuid::new_v4().simple()),
                    ts: trusted_now,
                    severity: TelemetrySeverity::HighTamper,
                    kind: TamperEventKind::PolicyRollbackAttempt,
                    metadata: serde_json::json!({
                        "incoming_version": rb.incoming_version,
                        "last_applied_version": rb.last_applied_version,
                    }),
                });
                return Err(DaemonError::Crypto(CryptoError::PolicyRollback(rb)));
            }
            Err(err) => return Err(DaemonError::Crypto(err)),
        };

        // The guard already counts this version as applied, so it is not fetched again. If its firewall
        // rules cannot be loaded, the watchdog reports that and keeps trying.
        let firewall = self
            .firewall
            .apply_policy(&verified.policy, &self.nft_config);
        self.dns_proxy
            .update_policy(verified.policy.clone(), self.active_grants.clone());
        self.active_policy_sha256 = verified.payload_sha256_hex;
        self.active_policy = Some(verified.policy);
        firewall?;
        Ok(true)
    }

    /// Execute one full signed heartbeat cycle:
    /// 1. Check monotonic clock integrity & reconcile `nftables` drift.
    /// 2. Drain DNS telemetry counters & queued events.
    /// 3. Increment monotonic `seq`, sign heartbeat with device Ed25519 key, POST `/api/v1/heartbeat`.
    /// 4. Verify server-signed timestamp anchor & resync `ClockGuard`.
    /// 5. Pull newer signed policies and active signed `UnlockGrant`s (including `Unenroll`).
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] on HTTP, signature, or enforcement errors.
    pub async fn send_heartbeat(
        &mut self,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Result<HeartbeatTickReport, DaemonError> {
        if self.unenrolled {
            return Err(DaemonError::InvalidState(
                "device is already unenrolled".to_owned(),
            ));
        }

        let clock_health = self.check_clock(monotonic_secs, wall_unix_ts);
        let clock_tamper_detected = clock_health.is_tampered();
        let trusted_now = clock_health.trusted_now();
        let firewall_tamper_remediated = match self.reconcile_firewall(trusted_now) {
            Ok(remediated) => {
                self.firewall_unreadable = false;
                remediated
            }
            Err(err) => {
                self.report_unreadable_firewall(&err, trusted_now);
                false
            }
        };

        let (counters, dns_events) = self.dns_proxy.drain_telemetry();
        let mut events = std::mem::take(&mut self.pending_events);
        events.extend(dns_events);

        self.heartbeat_seq = self.heartbeat_seq.saturating_add(1);
        let seq = self.heartbeat_seq;

        let payload = HeartbeatPayload {
            device_id: self.device_id.clone(),
            seq,
            device_unix_ts: wall_unix_ts,
            monotonic_uptime_sec: monotonic_secs,
            active_policy_version: self.policy_guard.last_applied_version(),
            active_policy_sha256: self.active_policy_sha256.clone(),
            platform: self.platform.clone(),
            os_version: self.os_version.clone(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_tier: self.protection_tier,
            health_flags: HealthFlags {
                dns_proxy_active: true,
                network_filter_active: true,
                device_owner_or_mdm_active: self.protection_tier == ProtectionTier::Tier2Hardened,
                clock_verified: !clock_tamper_detected,
                local_ai_state: "disabled".to_owned(),
            },
            counters_since_last: counters,
            events,
        };

        let signed_hb = sign_heartbeat(payload, &self.device_keypair)?;
        let body_bytes = serde_json::to_vec(&signed_hb)?;
        let resp = self
            .signed_post("/api/v1/heartbeat", wall_unix_ts, body_bytes)
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "POST /api/v1/heartbeat failed ({status}): {text}"
            )));
        }

        let hb_resp: HeartbeatResponse = resp
            .json()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;

        verify_server_time(
            &self.server_pk,
            &self.device_id,
            hb_resp.server_unix_ts,
            hb_resp.latest_policy_version,
            &hb_resp.server_time_sig_ed25519,
        )?;

        let synced_health = self.clock_guard.resync_server_time(
            hb_resp.server_unix_ts,
            monotonic_secs,
            wall_unix_ts,
        );
        self.dns_proxy.set_clock_health(synced_health);

        let policy_updated =
            if hb_resp.latest_policy_version > self.policy_guard.last_applied_version() {
                self.poll_and_apply_latest_policy(hb_resp.server_unix_ts)
                    .await?
            } else {
                false
            };

        let mut unenrolled = false;
        if !hb_resp.pending_grant_ids.is_empty() {
            unenrolled = self.sync_active_grants(hb_resp.server_unix_ts).await?;
        }

        Ok(HeartbeatTickReport {
            seq,
            server_unix_ts: hb_resp.server_unix_ts,
            latest_policy_version: hb_resp.latest_policy_version,
            policy_updated,
            active_grants_count: self.active_grants.len(),
            firewall_tamper_remediated,
            clock_tamper_detected,
            unenrolled,
        })
    }

    /// Flush queued events immediately to `POST /api/v1/events`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Http`] on failure.
    pub async fn flush_events(&mut self, wall_unix_ts: u64) -> Result<usize, DaemonError> {
        let (_, dns_events) = self.dns_proxy.drain_telemetry();
        let mut events = std::mem::take(&mut self.pending_events);
        events.extend(dns_events);
        if events.is_empty() {
            return Ok(0);
        }
        let count = events.len();
        let body = serde_json::to_vec(&serde_json::json!({ "events": events }))?;
        let resp = self
            .signed_post("/api/v1/events", wall_unix_ts, body)
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "POST /api/v1/events failed ({status}): {text}"
            )));
        }
        Ok(count)
    }

    /// Submit a transparent user exception / access request to `POST /api/v1/access-requests`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Http`] if submission fails.
    pub async fn submit_access_request(
        &self,
        requested_scope: &str,
        requested_ttl_s: u64,
        user_reason: &str,
        wall_unix_ts: u64,
    ) -> Result<String, DaemonError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "requested_scope": requested_scope,
            "requested_ttl_s": requested_ttl_s,
            "user_reason": user_reason,
        }))?;
        let resp = self
            .signed_post("/api/v1/access-requests", wall_unix_ts, body)
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "POST /api/v1/access-requests failed ({status}): {text}"
            )));
        }
        let parsed: AccessRequestApiResponse = resp
            .json()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;
        Ok(parsed.id)
    }

    /// Pull active Moderator-signed [`UnlockGrant`] envelopes from `GET /api/v1/grants/active`,
    /// verify every signature against the pinned Moderator public key, install valid grants,
    /// and execute clean unenrollment if a valid [`GrantScope::Unenroll`] grant is present.
    ///
    /// Returns `true` if a verified `Unenroll` grant triggered clean unenrollment.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] on HTTP or signature verification failure.
    pub async fn sync_active_grants(&mut self, wall_unix_ts: u64) -> Result<bool, DaemonError> {
        let path = "/api/v1/grants/active";
        let resp = self.signed_get(path, wall_unix_ts).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "GET {path} failed ({status}): {text}"
            )));
        }

        let payload: ActiveGrantsApiResponse = resp
            .json()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;

        let mut verified_grants = Vec::new();
        let mut release_grant_id = None;

        for env in payload.grants {
            let verified = verify_grant(&env, &self.pinned_moderator_pk)?;
            if verified.grant.device_id != self.device_id {
                continue;
            }
            if verified.grant.scope == GrantScope::Unenroll
                && verified
                    .grant
                    .is_active_at(Some(&self.device_id), wall_unix_ts)
            {
                release_grant_id = Some(verified.grant.grant_id.clone());
            }
            verified_grants.push(verified.grant);
        }

        self.active_grants.clone_from(&verified_grants);
        self.dns_proxy.update_grants(verified_grants);

        if let Some(grant_id) = release_grant_id {
            self.execute_clean_unenroll(
                wall_unix_ts,
                serde_json::json!({
                    "mechanism": "online_unenroll_grant",
                    "grant_id": grant_id,
                }),
            )
            .await?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Issue a fresh monotonic offline break-glass challenge for Moderator entry.
    #[must_use]
    pub fn issue_offline_challenge(&mut self, nonce: [u8; 4]) -> Challenge {
        self.offline_verifier.issue_challenge(nonce)
    }

    /// Verify a Moderator-provided offline response code, apply the bounded local action,
    /// and queue a mandatory `OFFLINE_UNLOCK_USED` audit event.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Offline`] on replay, rate-limit, or bad MAC.
    pub async fn redeem_offline_code(
        &mut self,
        challenge: &Challenge,
        response_code: &str,
        now_secs: u64,
    ) -> Result<OfflineAction, DaemonError> {
        let action = self
            .offline_verifier
            .verify_response(challenge, response_code, now_secs)?;

        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_secs,
            severity: TelemetrySeverity::Warn,
            kind: TamperEventKind::OfflineUnlockUsed,
            metadata: serde_json::json!({
                "action": action.name(),
                "action_code": action.code(),
                "challenge_counter": challenge.counter,
            }),
        });

        let ttl_secs = match action {
            OfflineAction::Captive15m => Some((900u64, GrantScope::CaptivePortalBypass)),
            OfflineAction::Pause1h | OfflineAction::AllowTempNetwork => {
                Some((3_600u64, GrantScope::PauseFiltering))
            }
            OfflineAction::Pause24h => Some((86_400u64, GrantScope::PauseFiltering)),
            OfflineAction::CleanUnenroll => None,
        };

        if let Some((ttl, scope)) = ttl_secs {
            let local_grant = UnlockGrant {
                grant_id: format!("grt_offline_{}", challenge.counter),
                device_id: self.device_id.clone(),
                issued_by_moderator_id: "offline_moderator".to_owned(),
                scope,
                reason: format!("Offline break-glass action {}", action.name()),
                not_before: now_secs,
                expires_at: now_secs.saturating_add(ttl),
                single_use: true,
            };
            self.active_grants.push(local_grant);
            self.dns_proxy.update_grants(self.active_grants.clone());
        } else {
            self.execute_clean_unenroll(
                now_secs,
                serde_json::json!({ "mechanism": "offline_action_9" }),
            )
            .await?;
        }

        Ok(action)
    }

    async fn execute_clean_unenroll(
        &mut self,
        now_secs: u64,
        metadata: serde_json::Value,
    ) -> Result<(), DaemonError> {
        self.firewall.clean_teardown()?;
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_secs,
            severity: TelemetrySeverity::Info,
            kind: TamperEventKind::CleanUnenroll,
            metadata,
        });
        let _ = self.flush_events(now_secs).await;
        self.unenrolled = true;
        Ok(())
    }

    async fn signed_get(
        &self,
        path: &str,
        timestamp: u64,
    ) -> Result<reqwest::Response, DaemonError> {
        let sig = sign_device_request(&self.device_keypair, "GET", path, timestamp, &[]);
        let url = format!("{}{path}", self.server_url);
        self.http
            .get(url)
            .header("X-Device-Id", &self.device_id)
            .header("X-Device-Timestamp", timestamp.to_string())
            .header("X-Device-Signature", sig)
            .send()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))
    }

    async fn signed_post(
        &self,
        path: &str,
        timestamp: u64,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, DaemonError> {
        let sig = sign_device_request(&self.device_keypair, "POST", path, timestamp, &body);
        let url = format!("{}{path}", self.server_url);
        self.http
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &self.device_id)
            .header("X-Device-Timestamp", timestamp.to_string())
            .header("X-Device-Signature", sig)
            .body(body)
            .send()
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))
    }
}

fn default_placeholder_policy(device_id: &str) -> PolicyBundle {
    PolicyBundle {
        schema_version: 1,
        policy_id: "pol_bootstrap".to_owned(),
        policy_version: 0,
        user_id: "bootstrap".to_owned(),
        device_id: Some(device_id.to_owned()),
        issued_at: 0,
        not_before: 0,
        expires_at: u64::MAX,
        enforcement: vigil_core::EnforcementConfig::default(),
        anti_bypass: vigil_core::AntiBypassConfig::default(),
        safesearch: vigil_core::SafeSearchConfig::default(),
        categories: vigil_core::CategoriesConfig::default(),
        domains: vigil_core::DomainsConfig::default(),
        apps: vigil_core::AppsConfig::default(),
        keywords: vigil_core::KeywordsConfig::default(),
        local_ai: vigil_core::LocalAiConfig::default(),
    }
}
