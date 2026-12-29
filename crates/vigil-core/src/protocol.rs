//! Shared wire-protocol schemas, device Ed25519 request/heartbeat signing,
//! and server-signed timestamp anchor verification (Design 0001 Sections 4.3 & 4.5).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::content::{ContentAnalysisState, ReportedAnalysisState};
use crate::crypto::CryptoError;
use crate::jcs::to_canonical_string;
use crate::policy::ProtectionTier;
use crate::solo_exit::ExitReport;
use crate::usage::UsageReport;

/// Domain separation prefix for signed device heartbeats.
pub const HEARTBEAT_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:heartbeat:v1\n";

/// Domain separation prefix for authenticated device HTTP requests.
pub const DEVICE_REQUEST_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:device-req:v1\n";

/// Domain separation prefix for server-signed timestamp anchors.
pub const SERVER_TIME_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:server-time:v1\n";

/// Domain separation prefix for the server's answer to one heartbeat.
pub const HEARTBEAT_ANSWER_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:heartbeat-answer:v1\n";

/// The field of [`HeartbeatResponse`] that [`sign_heartbeat_answer`] fills in, and does not cover.
pub const ANSWER_SIGNATURE_FIELD: &str = "answer_sig_ed25519";

/// Device Ed25519 public identity key registered during enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKey {
    verifying_key: VerifyingKey,
}

impl DevicePublicKey {
    /// Construct from raw 32-byte Ed25519 public key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the point is invalid, or weak. No signature is accepted under a weak
    /// key, so a device must not enroll with one.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let verifying_key =
            VerifyingKey::from_bytes(bytes).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        if verifying_key.is_weak() {
            return Err(CryptoError::InvalidKey("weak public key".to_owned()));
        }
        Ok(Self { verifying_key })
    }

    /// Decode an unpadded base64url 32-byte Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] on base64 or curve decoding failure.
    pub fn from_base64url(encoded: &str) -> Result<Self, CryptoError> {
        let raw = URL_SAFE_NO_PAD.decode(encoded.trim())?;
        let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            CryptoError::InvalidKey(format!("expected 32 device pk bytes, got {}", v.len()))
        })?;
        Self::from_bytes(&arr)
    }

    /// Encode as unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.verifying_key.as_bytes())
    }

    /// Raw 32-byte public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// Take a raw Ed25519 signature that something else made with the private key, such as the platform's key
    /// store. Returns its unpadded base64url form.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSignature`] if this key did not sign `message`.
    pub fn accept_signature(
        &self,
        message: &[u8],
        signature: &[u8],
    ) -> Result<String, CryptoError> {
        let encoded = URL_SAFE_NO_PAD.encode(signature);
        self.verify_raw(message, &encoded)?;
        Ok(encoded)
    }

    /// Verify a base64url Ed25519 signature over `message`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSignature`] if verification fails.
    pub fn verify_raw(&self, message: &[u8], sig_b64: &str) -> Result<(), CryptoError> {
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64.trim())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_arr);
        self.verifying_key
            .verify_strict(message, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// Device Ed25519 identity keypair (`device_sign_sk` / `device_sign_pk`).
#[derive(Debug, Clone)]
pub struct DeviceKeypair {
    signing_key: SigningKey,
    public_key: DevicePublicKey,
}

impl DeviceKeypair {
    /// Generate a fresh device identity keypair using OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let public_key = DevicePublicKey {
            verifying_key: signing_key.verifying_key(),
        };
        Self {
            signing_key,
            public_key,
        }
    }

    /// Reconstruct from a 32-byte secret seed.
    #[must_use]
    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = DevicePublicKey {
            verifying_key: signing_key.verifying_key(),
        };
        Self {
            signing_key,
            public_key,
        }
    }

    /// Reconstruct from unpadded base64url secret seed.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if decoding fails.
    pub fn from_secret_base64url(encoded: &str) -> Result<Self, CryptoError> {
        let raw = URL_SAFE_NO_PAD.decode(encoded.trim())?;
        let seed: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            CryptoError::InvalidKey(format!("expected 32 device sk bytes, got {}", v.len()))
        })?;
        Ok(Self::from_secret_bytes(&seed))
    }

    /// Encode the secret seed as unpadded base64url.
    #[must_use]
    pub fn secret_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.to_bytes())
    }

    /// Borrow the corresponding [`DevicePublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &DevicePublicKey {
        &self.public_key
    }

    /// Sign an arbitrary message and return an unpadded base64url signature.
    #[must_use]
    pub fn sign_raw(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(message);
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }
}

/// Server Ed25519 public key used by devices to verify server-signed timestamp anchors.
pub type ServerPublicKey = DevicePublicKey;

/// Server Ed25519 signing keypair used to sign timestamp anchors in heartbeat responses.
pub type ServerKeypair = DeviceKeypair;

/// Enforcement health flags reported inside each device heartbeat.
///
/// `None` means that the device did not report the flag. It is left out when serialized, so the signature
/// of a heartbeat without the flag stays valid.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthFlags {
    /// Local DNS proxy is active and intercepting queries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_proxy_active: Option<bool>,
    /// OS firewall / network filter is active and matches expected fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_filter_active: Option<bool>,
    /// Device Owner / MDM / non-sudo root separation is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_owner_or_mdm_active: Option<bool>,
    /// Monotonic `ClockGuard` reports verified time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clock_verified: Option<bool>,
    /// State of on-device content analysis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_ai_state: Option<ReportedAnalysisState>,
}

/// What the core [`HealthFlags`] say about a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    /// Every core component was reported as working.
    Healthy,
    /// At least one core component was reported as not working.
    Degraded,
    /// Nothing was reported as not working, but at least one core component was not reported.
    Unknown,
}

impl HealthState {
    /// The name used for the state of a device.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unknown => "unknown",
        }
    }
}

impl HealthFlags {
    /// Flags that report every component as working.
    #[must_use]
    pub fn healthy() -> Self {
        Self {
            dns_proxy_active: Some(true),
            network_filter_active: Some(true),
            device_owner_or_mdm_active: Some(true),
            clock_verified: Some(true),
            local_ai_state: Some(ContentAnalysisState::Disabled.into()),
        }
    }

    /// Assess the core enforcement components: DNS proxy, network filter and clock.
    #[must_use]
    pub fn state(&self) -> HealthState {
        let core = [
            self.dns_proxy_active,
            self.network_filter_active,
            self.clock_verified,
        ];
        if core.contains(&Some(false)) {
            HealthState::Degraded
        } else if core.contains(&None) {
            HealthState::Unknown
        } else {
            HealthState::Healthy
        }
    }
}

/// Telemetry counters accumulated since the previous heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryCounters {
    /// Total DNS queries processed.
    pub dns_queries_total: u64,
    /// Total DNS queries blocked by policy or CNAME cloaking defense.
    pub dns_blocked: u64,
    /// Total TLS SNI connections blocked.
    pub sni_blocked: u64,
    /// Total Layer 4 anti-bypass attempts blocked.
    pub bypass_attempts_blocked: u64,
}

/// Single structured tamper or accountability event emitted by a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Unix timestamp (seconds) when the event occurred.
    pub ts: u64,
    /// Severity classification.
    pub severity: TelemetrySeverity,
    /// Event kind.
    pub kind: TamperEventKind,
    /// Structured metadata (never raw screenshots or media).
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Unsigned heartbeat payload (canonicalized via RFC 8785 JCS before signing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    /// Enrolled device identifier.
    pub device_id: String,
    /// Strictly monotonic heartbeat sequence counter.
    pub seq: u64,
    /// Device wall-clock Unix timestamp (seconds).
    pub device_unix_ts: u64,
    /// Monotonic uptime in seconds.
    pub monotonic_uptime_sec: u64,
    /// Currently enforced policy version.
    pub active_policy_version: u64,
    /// SHA-256 hex digest of currently enforced policy JCS payload.
    pub active_policy_sha256: String,
    /// Operating system platform (`linux`, `macos`, `windows`, `ios`, `android`).
    pub platform: String,
    /// Operating system version string.
    pub os_version: String,
    /// Vigil client/daemon semver version.
    pub client_version: String,
    /// Reported protection tier.
    pub protection_tier: ProtectionTier,
    /// Component health flags.
    pub health_flags: HealthFlags,
    /// What was counted since the last heartbeat, and what went out before without an answer that acknowledged it.
    /// While the clock of the device refuses the server's time, only the first, and the rest once more after that.
    pub counters_since_last: TelemetryCounters,
    /// Tamper/bypass/audit events queued since the last heartbeat.
    #[serde(default)]
    pub events: Vec<TelemetryEvent>,
    /// Time spent in apps. Left out unless the server's last answer had
    /// [`HeartbeatResponse::usage_schema_version`], because an older server refuses the whole heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageReport>,
    /// The grants for [one use](crate::records_use) that the device holds, by ID, each with the time at which its use
    /// ends, or `None` if that has not begun. At most [`MAX_ONE_USE_GRANTS`] are read. Left out unless the server's last
    /// answer had [`HeartbeatResponse::reads_grant_uses`], because an older server refuses the whole heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_use_grants: Option<BTreeMap<String, Option<u64>>>,
    /// The latest [exit](crate::solo_exit) of this device, running or ended, or `None` if there was none. Left out unless
    /// the server's last answer had [`HeartbeatResponse::reads_solo_exits`], because an older server refuses the whole
    /// heartbeat. A device that holds a receipt knows that the server reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo_exit: Option<ExitReport>,
}

/// Most grants that are read from [`HeartbeatPayload::one_use_grants`].
pub const MAX_ONE_USE_GRANTS: usize = 100;

/// Device-signed heartbeat wire payload (Design 0001 Section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHeartbeat {
    /// Flattened heartbeat fields.
    #[serde(flatten)]
    pub payload: HeartbeatPayload,
    /// Unpadded base64url Ed25519 signature over `"exokomodo-vigil:heartbeat:v1\n" || SHA256(JCS(payload))`.
    pub signature_ed25519: String,
}

/// Server response to a verified heartbeat, including a server-signed timestamp anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// Each `reads_` field is one word of the wire format, and older servers leave some of them out.
#[allow(clippy::struct_excessive_bools)]
pub struct HeartbeatResponse {
    /// Authoritative server Unix timestamp (seconds).
    pub server_unix_ts: u64,
    /// Latest policy version available for this device.
    pub latest_policy_version: u64,
    /// Active grant IDs pending delivery to this device.
    pub pending_grant_ids: Vec<String>,
    /// Server Ed25519 signature anchoring `server_unix_ts` for this device.
    pub server_time_sig_ed25519: String,
    /// The usage reports that the server reads. An answer with it also confirms that the usage in the
    /// heartbeat was handled, so the device may forget it. An older server leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_schema_version: Option<u32>,
    /// Whether the server knows `BROWSER_NOT_COVERED` and `BROWSERS_COVERED`. An older server leaves it
    /// out, and would take a journal with one of them for a broken one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_browser_reports: bool,
    /// Whether the server also knows what such a report says about the Vigil extension.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_extension_reports: bool,
    /// Whether the server also knows that a browser can be too old.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_browser_versions: bool,
    /// The same for `CATEGORY_NOT_BLOCKED` and `CATEGORIES_CHECKED`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_category_reports: bool,
    /// The same for `APP_LIMIT_NOT_ENFORCED` and `APP_LIMITS_ENFORCED`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_limit_reports: bool,
    /// Whether the server reads [`HeartbeatPayload::one_use_grants`]. An older one refuses a heartbeat that has it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_grant_uses: bool,
    /// Whether the server reads the `asked` of an [`AllyRequest`](crate::AllyRequest). An older one would take the same
    /// request for a new one each time it arrives.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_ally_requests: bool,
    /// Whether the server knows `DENIED_APP_OPENED` and `DENIED_APP_NOT_CLOSED`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_denied_app_reports: bool,
    /// The same for `UNNAMED_CONNECTIONS`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_unnamed_connections: bool,
    /// Whether the server takes exit notices and reads [`HeartbeatPayload::solo_exit`]. An older one refuses a heartbeat
    /// that has it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_solo_exits: bool,
    /// Seconds after which the server would like the next heartbeat, because somebody waits for an answer
    /// to a request. A device only uses it through [`next_heartbeat_wait`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_heartbeat_sec: Option<u64>,
    /// Server Ed25519 signature over the device ID, the request that this answers and all other fields, from
    /// [`sign_heartbeat_answer`]. An older server leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_sig_ed25519: Option<String>,
}

/// Shortest wait between heartbeats that a server can ask for.
pub const MIN_ASKED_HEARTBEAT_SECS: u64 = 60;

/// How long a device waits before its next heartbeat, if it would wait `usual` and the server asked for
/// `asked_secs`. Asking can only shorten the wait, and not below [`MIN_ASKED_HEARTBEAT_SECS`].
#[must_use]
pub fn next_heartbeat_wait(usual: Duration, asked_secs: Option<u64>) -> Duration {
    asked_secs.map_or(usual, |asked| {
        Duration::from_secs(asked.max(MIN_ASKED_HEARTBEAT_SECS)).min(usual)
    })
}

/// Sign a [`HeartbeatPayload`] using the device's Ed25519 identity keypair.
///
/// # Errors
///
/// Returns [`CryptoError::Jcs`] if canonicalization fails.
pub fn sign_heartbeat(
    payload: HeartbeatPayload,
    keypair: &DeviceKeypair,
) -> Result<SignedHeartbeat, CryptoError> {
    let msg = heartbeat_signing_message(&payload)?;
    let signature_ed25519 = keypair.sign_raw(&msg);
    Ok(SignedHeartbeat {
        payload,
        signature_ed25519,
    })
}

/// The bytes that the device key signs for `payload`, for a key that Vigil cannot read.
///
/// # Errors
///
/// Returns [`CryptoError::Jcs`] if canonicalization fails.
pub fn heartbeat_signing_message(payload: &HeartbeatPayload) -> Result<Vec<u8>, CryptoError> {
    build_heartbeat_signing_message(payload)
}

/// Complete a heartbeat with a raw signature over [`heartbeat_signing_message`].
///
/// # Errors
///
/// Returns [`CryptoError`] if `public_key` did not sign this payload.
pub fn attach_heartbeat_signature(
    payload: HeartbeatPayload,
    signature: &[u8],
    public_key: &DevicePublicKey,
) -> Result<SignedHeartbeat, CryptoError> {
    let msg = heartbeat_signing_message(&payload)?;
    let signature_ed25519 = public_key.accept_signature(&msg, signature)?;
    Ok(SignedHeartbeat {
        payload,
        signature_ed25519,
    })
}

/// Whether the server may have stored a heartbeat that it answered with the HTTP status `status`, and not with a
/// signed time. Its sequence number must then not be used again, because that would look like a replay.
///
/// The server stores nothing when it refuses a request. A conflict means that it already has the number, and an
/// error on its side may come after it stored the heartbeat.
#[must_use]
pub const fn heartbeat_may_be_recorded(status: u16) -> bool {
    !matches!(status, 400..=499) || matches!(status, 408 | 409)
}

/// Whether the HTTP status `status` can come from a server that cannot read the heartbeat, because it is older than a field
/// in it. To such a server the signature looks wrong, or the message malformed. A device then leaves out what not every
/// server reads. Any other failure says nothing about that.
#[must_use]
pub const fn heartbeat_may_be_unreadable(status: u16) -> bool {
    matches!(status, 400 | 401 | 422)
}

/// Verify a [`SignedHeartbeat`] against the device's pinned [`DevicePublicKey`].
///
/// # Errors
///
/// Returns [`CryptoError`] if canonicalization or signature verification fails.
pub fn verify_heartbeat(
    signed: &SignedHeartbeat,
    public_key: &DevicePublicKey,
) -> Result<(), CryptoError> {
    let msg = build_heartbeat_signing_message(&signed.payload)?;
    public_key.verify_raw(&msg, &signed.signature_ed25519)
}

/// Verify a signed heartbeat over the JSON that was received, for one that [`SignedHeartbeat`] cannot
/// hold because it carries an event of an unknown kind.
///
/// The message is the same as for [`verify_heartbeat`]: every field except the signature, whether this
/// version knows it or not.
///
/// # Errors
///
/// Returns [`CryptoError`] if `signed` has no signature, or if canonicalization or signature
/// verification fails.
pub fn verify_heartbeat_json(
    signed: &serde_json::Value,
    public_key: &DevicePublicKey,
) -> Result<(), CryptoError> {
    let mut payload = signed.clone();
    let signature = payload
        .as_object_mut()
        .and_then(|fields| fields.remove("signature_ed25519"));
    let signature = signature.as_ref().and_then(serde_json::Value::as_str);
    let msg = build_heartbeat_signing_message(&payload)?;
    public_key.verify_raw(&msg, signature.ok_or(CryptoError::InvalidSignature)?)
}

/// Sign an authenticated device HTTP request (`METHOD || PATH || TIMESTAMP || SHA256(BODY)`).
#[must_use]
pub fn sign_device_request(
    keypair: &DeviceKeypair,
    method: &str,
    path: &str,
    timestamp: u64,
    body: &[u8],
) -> String {
    keypair.sign_raw(&device_request_signing_message(
        method, path, timestamp, body,
    ))
}

/// Verify an authenticated device HTTP request signature.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSignature`] if verification fails.
pub fn verify_device_request(
    public_key: &DevicePublicKey,
    method: &str,
    path: &str,
    timestamp: u64,
    body: &[u8],
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let msg = device_request_signing_message(method, path, timestamp, body);
    public_key.verify_raw(&msg, sig_b64)
}

/// Sign a server timestamp anchor returned in [`HeartbeatResponse`].
#[must_use]
pub fn sign_server_time(
    server_keypair: &ServerKeypair,
    device_id: &str,
    server_unix_ts: u64,
    latest_policy_version: u64,
) -> String {
    let msg = build_server_time_message(device_id, server_unix_ts, latest_policy_version);
    server_keypair.sign_raw(&msg)
}

/// Verify a server-signed timestamp anchor before updating [`crate::ClockGuard`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSignature`] if the signature is invalid.
pub fn verify_server_time(
    server_public_key: &ServerPublicKey,
    device_id: &str,
    server_unix_ts: u64,
    latest_policy_version: u64,
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let msg = build_server_time_message(device_id, server_unix_ts, latest_policy_version);
    server_public_key.verify_raw(&msg, sig_b64)
}

/// Sign `answer` as the server's answer to the heartbeat request with the body `request_body`, as it was received.
/// Every field has to be set before, because the signature covers them all.
///
/// # Errors
///
/// Returns [`CryptoError::Jcs`] if canonicalization fails.
pub fn sign_heartbeat_answer(
    server_keypair: &ServerKeypair,
    device_id: &str,
    request_body: &[u8],
    answer: &mut HeartbeatResponse,
) -> Result<(), CryptoError> {
    let content = serde_json::to_value(&*answer)?;
    let msg = build_heartbeat_answer_message(device_id, request_body, content)?;
    answer.answer_sig_ed25519 = Some(server_keypair.sign_raw(&msg));
    Ok(())
}

/// A server's answer to a heartbeat, from [`verify_heartbeat_answer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeartbeatAnswer {
    /// What the server answered.
    pub answer: HeartbeatResponse,
    /// Whether the server signed all of it as the answer to this very request. If not, it has no such signature, as
    /// from an older server, and only the time and the policy version are signed.
    pub answers_request: bool,
}

/// Verify `answer_json`, as it was received, as the answer to the heartbeat request with the body `request_body`, as
/// it was sent. The content is checked as it arrived, so fields that this version does not know are covered too.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidPayloadJson`] if the answer cannot be read, and [`CryptoError::InvalidSignature`] if
/// the signature of the time is invalid, or that of the answer is there and invalid. Nothing in the answer may be
/// used then.
pub fn verify_heartbeat_answer(
    server_public_key: &ServerPublicKey,
    device_id: &str,
    request_body: &[u8],
    answer_json: &[u8],
) -> Result<VerifiedHeartbeatAnswer, CryptoError> {
    let content: serde_json::Value = serde_json::from_slice(answer_json)?;
    let answer = HeartbeatResponse::deserialize(&content)?;
    verify_server_time(
        server_public_key,
        device_id,
        answer.server_unix_ts,
        answer.latest_policy_version,
        &answer.server_time_sig_ed25519,
    )?;
    if let Some(signature) = &answer.answer_sig_ed25519 {
        let msg = build_heartbeat_answer_message(device_id, request_body, content)?;
        server_public_key.verify_raw(&msg, signature)?;
    }
    Ok(VerifiedHeartbeatAnswer {
        answers_request: answer.answer_sig_ed25519.is_some(),
        answer,
    })
}

fn build_heartbeat_answer_message(
    device_id: &str,
    request_body: &[u8],
    mut content: serde_json::Value,
) -> Result<Vec<u8>, CryptoError> {
    if let Some(fields) = content.as_object_mut() {
        fields.remove(ANSWER_SIGNATURE_FIELD);
    }
    let content = to_canonical_string(&content)?;
    let mut msg = HEARTBEAT_ANSWER_DOMAIN_PREFIX.to_vec();
    msg.extend_from_slice(device_id.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(hex_encode(&Sha256::digest(request_body)).as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(hex_encode(&Sha256::digest(content.as_bytes())).as_bytes());
    Ok(msg)
}

fn build_heartbeat_signing_message(payload: &impl Serialize) -> Result<Vec<u8>, CryptoError> {
    let jcs = to_canonical_string(payload)?;
    let digest = Sha256::digest(jcs.as_bytes());
    let mut msg = Vec::with_capacity(HEARTBEAT_DOMAIN_PREFIX.len() + digest.len());
    msg.extend_from_slice(HEARTBEAT_DOMAIN_PREFIX);
    msg.extend_from_slice(&digest);
    Ok(msg)
}

/// The bytes that the device key signs for a request, for a key that Vigil cannot read.
#[must_use]
pub fn device_request_signing_message(
    method: &str,
    path: &str,
    timestamp: u64,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = hex_encode(&Sha256::digest(body));
    let mut msg = Vec::new();
    msg.extend_from_slice(DEVICE_REQUEST_DOMAIN_PREFIX);
    msg.extend_from_slice(method.to_ascii_uppercase().as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(path.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(timestamp.to_string().as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(body_hash.as_bytes());
    msg
}

fn build_server_time_message(
    device_id: &str,
    server_unix_ts: u64,
    latest_policy_version: u64,
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(SERVER_TIME_DOMAIN_PREFIX);
    msg.extend_from_slice(device_id.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(server_unix_ts.to_string().as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(latest_policy_version.to_string().as_bytes());
    msg
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solo_exit::ExitStep;

    #[test]
    fn only_a_heartbeat_that_was_not_understood_says_that_the_server_is_older() {
        for status in [400, 401, 422] {
            assert!(heartbeat_may_be_unreadable(status));
        }
        for status in [200, 403, 404, 409, 429, 500, 502, 503] {
            assert!(!heartbeat_may_be_unreadable(status));
        }
    }

    #[test]
    fn only_a_refused_heartbeat_frees_its_number() {
        for (status, recorded) in [
            (200, true),
            (400, false),
            (401, false),
            (408, true),
            (409, true),
            (429, false),
            (500, true),
            (503, true),
        ] {
            assert_eq!(heartbeat_may_be_recorded(status), recorded, "{status}");
        }
    }

    #[test]
    fn device_heartbeat_and_request_and_server_time_signatures_round_trip() {
        let dev_kp = DeviceKeypair::generate();
        let srv_kp = ServerKeypair::generate();

        let payload = HeartbeatPayload {
            device_id: "dev_01TEST".to_owned(),
            seq: 1,
            device_unix_ts: 1_797_533_700,
            monotonic_uptime_sec: 120,
            active_policy_version: 1,
            active_policy_sha256: "abc".to_owned(),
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
        };

        let mut signed = sign_heartbeat(payload, &dev_kp).expect("sign heartbeat");
        verify_heartbeat(&signed, dev_kp.public_key()).expect("verify heartbeat");

        // Mutating seq breaks signature.
        signed.payload.seq = 2;
        assert!(verify_heartbeat(&signed, dev_kp.public_key()).is_err());

        // HTTP request signature round-trip.
        let sig = sign_device_request(&dev_kp, "POST", "/api/v1/heartbeat", 1_797_533_700, b"{}");
        verify_device_request(
            dev_kp.public_key(),
            "POST",
            "/api/v1/heartbeat",
            1_797_533_700,
            b"{}",
            &sig,
        )
        .expect("verify device request");
        assert!(
            verify_device_request(
                dev_kp.public_key(),
                "POST",
                "/api/v1/heartbeat",
                1_797_533_701,
                b"{}",
                &sig,
            )
            .is_err()
        );

        // Server time anchor round-trip.
        let time_sig = sign_server_time(&srv_kp, "dev_01TEST", 1_797_533_701, 42);
        verify_server_time(
            srv_kp.public_key(),
            "dev_01TEST",
            1_797_533_701,
            42,
            &time_sig,
        )
        .expect("verify server time");
        assert!(
            verify_server_time(
                srv_kp.public_key(),
                "dev_01TEST",
                1_797_533_702,
                42,
                &time_sig
            )
            .is_err()
        );
    }

    // Known-answer vectors. Enrolled devices and servers depend on these bytes: if a vector
    // changes, compatibility is broken. Do not update the expected value.

    const KAT_DEVICE_SEED: [u8; 32] = [0x22; 32];
    const KAT_SERVER_SEED: [u8; 32] = [0x33; 32];

    #[test]
    fn known_answer_device_and_server_keys_from_seed() {
        assert_eq!(
            DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED)
                .public_key()
                .to_base64url(),
            "oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA"
        );
        assert_eq!(
            ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED)
                .public_key()
                .to_base64url(),
            "F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4"
        );
    }

    #[test]
    fn known_answer_signed_heartbeat() {
        const STORED: &str = r#"{"active_policy_sha256":"abc","active_policy_version":7,"client_version":"0.2.0","counters_since_last":{"bypass_attempts_blocked":4,"dns_blocked":2,"dns_queries_total":100,"sni_blocked":3},"device_id":"dev_01KAT","device_unix_ts":1797533700,"events":[{"event_id":"evt_01KAT","kind":"POLICY_ROLLBACK_ATTEMPT","metadata":{"attempted_version":3},"severity":"HIGH_TAMPER","ts":1797533650}],"health_flags":{"clock_verified":true,"device_owner_or_mdm_active":false,"dns_proxy_active":true,"local_ai_state":"disabled","network_filter_active":true},"monotonic_uptime_sec":120,"os_version":"6.12","platform":"linux","protection_tier":"TIER_1_STANDARD","seq":9,"signature_ed25519":"g1QvGmUhxdPomN6xthLD_QVaOHR7E8i5IHh7qdibxI3s9S-8iwSOl7BAH9hif6l6yVSaqK9HfCAxKsLpBXJ5CQ"}"#;
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let stored: SignedHeartbeat = serde_json::from_str(STORED).expect("parse stored heartbeat");

        verify_heartbeat(&stored, keypair.public_key()).expect("verify stored heartbeat");
        assert_eq!(
            sign_heartbeat(stored.payload.clone(), &keypair).expect("sign heartbeat"),
            stored
        );

        // The same signature holds over the JSON as received, and for nothing else.
        let received: serde_json::Value = serde_json::from_str(STORED).expect("json");
        verify_heartbeat_json(&received, keypair.public_key()).expect("verify received JSON");
        let changed = |field: &str, value: serde_json::Value| {
            let mut changed = received.clone();
            changed[field] = value;
            verify_heartbeat_json(&changed, keypair.public_key())
        };
        assert!(changed("seq", 10.into()).is_err());
        assert!(changed("unknown_field", 1.into()).is_err());
        assert!(changed("signature_ed25519", serde_json::Value::Null).is_err());
        assert!(verify_heartbeat_json(&serde_json::json!([]), keypair.public_key()).is_err());
        let other = DeviceKeypair::generate();
        assert!(verify_heartbeat_json(&received, other.public_key()).is_err());
    }

    /// A heartbeat and an answer as versions up to 0.2.0 read them.
    #[derive(Serialize, Deserialize)]
    struct OldHeartbeatPayload {
        device_id: String,
        seq: u64,
        device_unix_ts: u64,
        monotonic_uptime_sec: u64,
        active_policy_version: u64,
        active_policy_sha256: String,
        platform: String,
        os_version: String,
        client_version: String,
        protection_tier: String,
        health_flags: serde_json::Value,
        counters_since_last: serde_json::Value,
        events: Vec<TelemetryEvent>,
    }

    #[derive(Deserialize)]
    struct OldSignedHeartbeat {
        #[serde(flatten)]
        payload: OldHeartbeatPayload,
        signature_ed25519: String,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct OldHeartbeatResponse {
        server_unix_ts: u64,
        latest_policy_version: u64,
        pending_grant_ids: Vec<String>,
        server_time_sig_ed25519: String,
    }

    #[test]
    fn an_older_server_accepts_a_heartbeat_unless_it_has_usage_or_grant_uses() {
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let accepted_by_old_server = |usage, one_use_grants| {
            let payload = HeartbeatPayload {
                device_id: "dev_1".to_owned(),
                seq: 1,
                device_unix_ts: 1_797_533_700,
                monotonic_uptime_sec: 1,
                active_policy_version: 0,
                active_policy_sha256: String::new(),
                platform: "linux".to_owned(),
                os_version: "6.12".to_owned(),
                client_version: "0.3.0".to_owned(),
                protection_tier: ProtectionTier::Tier1Standard,
                health_flags: HealthFlags::default(),
                counters_since_last: TelemetryCounters::default(),
                events: Vec::new(),
                usage,
                one_use_grants,
                solo_exit: None,
            };
            let sent = serde_json::to_string(&sign_heartbeat(payload, &keypair).expect("sign"));
            let old: OldSignedHeartbeat =
                serde_json::from_str(&sent.expect("json")).expect("an old server reads it");
            let message = build_heartbeat_signing_message(&old.payload).expect("message");
            keypair
                .public_key()
                .verify_raw(&message, &old.signature_ed25519)
                .is_ok()
        };
        assert!(accepted_by_old_server(None, None));
        assert!(!accepted_by_old_server(Some(UsageReport::default()), None));
        assert!(!accepted_by_old_server(None, Some(BTreeMap::new())));
    }

    #[test]
    fn a_running_exit_is_signed_with_the_heartbeat_and_adds_nothing_without_one() {
        const WITHOUT: &str = r#"{"active_policy_sha256":"","active_policy_version":0,"client_version":"0.3.0","counters_since_last":{"dns_blocked":0,"dns_total":0,"tls_sni_blocked":0,"tls_sni_total":0},"device_id":"dev_1","device_unix_ts":1,"events":[],"health_flags":{},"monotonic_uptime_sec":1,"os_version":"6.12","platform":"linux","protection_tier":"TIER_1_STANDARD","seq":1}"#;
        const FIELD: &str = r#""solo_exit":{"exit_id":"exit_00112233445566778899aabbccddeeff","last_step":"declared","receipt_missing":true}"#;
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let mut payload: HeartbeatPayload = serde_json::from_str(WITHOUT).expect("older heartbeat");
        assert_eq!(payload.solo_exit, None);
        let without = to_canonical_string(&payload).expect("canonical");
        assert!(!without.contains("solo_exit"));

        let report = ExitReport {
            exit_id: "exit_00112233445566778899aabbccddeeff".to_owned(),
            last_step: ExitStep::Declared,
            receipt_missing: true,
        };
        assert!(report.is_well_formed());
        payload.solo_exit = Some(report.clone());
        let signed = sign_heartbeat(payload, &keypair).expect("sign");
        let sent = to_canonical_string(&signed).expect("canonical");
        assert!(sent.contains(FIELD), "{sent}");
        let read: SignedHeartbeat = serde_json::from_str(&sent).expect("read");
        assert_eq!(read, signed);
        verify_heartbeat(&read, keypair.public_key()).expect("verify");
        let received = ExitReport {
            receipt_missing: false,
            ..report
        };
        for changed in [None, Some(received)] {
            let mut other = read.clone();
            other.payload.solo_exit = changed;
            assert!(verify_heartbeat(&other, keypair.public_key()).is_err());
        }

        let old: OldSignedHeartbeat = serde_json::from_str(&sent).expect("an old server reads it");
        let message = build_heartbeat_signing_message(&old.payload).expect("message");
        let by_old = keypair
            .public_key()
            .verify_raw(&message, &old.signature_ed25519);
        assert!(
            by_old.is_err(),
            "so it is sent only to a server that reads it"
        );
    }

    #[test]
    fn the_uses_of_grants_are_signed_with_the_heartbeat() {
        const FIELD: &str = r#""one_use_grants":{"grt_a":1797536400,"grt_b":null}"#;
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let mut payload = HeartbeatPayload {
            device_id: "dev_1".to_owned(),
            seq: 1,
            device_unix_ts: 1_797_533_700,
            monotonic_uptime_sec: 1,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.3.0".to_owned(),
            protection_tier: ProtectionTier::Tier1Standard,
            health_flags: HealthFlags::default(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let without = to_canonical_string(&payload).expect("canonical");
        assert!(!without.contains("one_use_grants"));
        payload.one_use_grants = Some(BTreeMap::from([
            ("grt_a".to_owned(), Some(1_797_536_400)),
            ("grt_b".to_owned(), None),
        ]));
        let signed = sign_heartbeat(payload, &keypair).expect("sign");
        let sent = to_canonical_string(&signed).expect("canonical");
        assert!(sent.contains(FIELD), "{sent}");
        let read: SignedHeartbeat = serde_json::from_str(&sent).expect("read");
        assert_eq!(read, signed);
        verify_heartbeat(&read, keypair.public_key()).expect("verify");

        for changed in [
            None,
            Some(BTreeMap::new()),
            Some(BTreeMap::from([("grt_a".to_owned(), None)])),
        ] {
            let mut other = read.clone();
            other.payload.one_use_grants = changed;
            assert!(verify_heartbeat(&other, keypair.public_key()).is_err());
        }
    }

    #[test]
    fn an_answer_says_what_the_server_reads_only_if_it_does() {
        const OLDER: &str = r#"{"server_unix_ts":1,"latest_policy_version":2,"pending_grant_ids":[],"server_time_sig_ed25519":"sig","reads_browser_reports":true}"#;
        let mut answer: HeartbeatResponse = serde_json::from_str(OLDER).expect("older answer");
        assert!(!answer.reads_grant_uses);
        let unset = serde_json::to_string(&answer).expect("json");
        assert!(!unset.contains("reads_grant_uses"));

        assert!(!answer.reads_ally_requests);
        assert!(!unset.contains("reads_ally_requests"));
        assert!(!answer.reads_denied_app_reports);
        assert!(!answer.reads_unnamed_connections);
        assert!(!unset.contains("reads_denied_app_reports"));
        assert!(!unset.contains("reads_unnamed_connections"));
        assert!(!answer.reads_solo_exits);
        assert!(!unset.contains("reads_solo_exits"));

        answer.reads_grant_uses = true;
        answer.reads_ally_requests = true;
        answer.reads_denied_app_reports = true;
        answer.reads_unnamed_connections = true;
        answer.reads_solo_exits = true;
        let sent = serde_json::to_string(&answer).expect("json");
        assert!(sent.contains(r#""reads_grant_uses":true"#));
        assert!(sent.contains(r#""reads_ally_requests":true"#));
        assert!(sent.contains(r#""reads_denied_app_reports":true"#));
        assert!(sent.contains(r#""reads_unnamed_connections":true"#));
        assert!(sent.contains(r#""reads_solo_exits":true"#));
        serde_json::from_str::<OldHeartbeatResponse>(&sent).expect("an old device reads it");
    }

    #[test]
    fn a_server_can_only_shorten_the_wait_and_not_below_the_floor() {
        let wait = |usual, asked| next_heartbeat_wait(Duration::from_secs(usual), asked).as_secs();
        assert_eq!(wait(900, None), 900);
        assert_eq!(wait(900, Some(60)), 60);
        assert_eq!(wait(900, Some(300)), 300);
        for asked in [901, 86_400, u64::MAX] {
            assert_eq!(wait(900, Some(asked)), 900);
        }
        for asked in [0, 1, 59] {
            assert_eq!(wait(900, Some(asked)), MIN_ASKED_HEARTBEAT_SECS);
            // Rules that ask for more frequent heartbeats than the floor still count.
            assert_eq!(wait(30, Some(asked)), 30);
        }
    }

    #[test]
    fn an_answer_says_that_usage_is_read_only_if_the_server_reads_it() {
        let old = OldHeartbeatResponse {
            server_unix_ts: 1,
            latest_policy_version: 2,
            pending_grant_ids: vec!["grn_1".to_owned()],
            server_time_sig_ed25519: "sig".to_owned(),
        };
        let mut answer: HeartbeatResponse =
            serde_json::from_str(&serde_json::to_string(&old).expect("json")).expect("old answer");
        assert_eq!(answer.usage_schema_version, None);
        assert_eq!(answer.next_heartbeat_sec, None);
        let unasked = serde_json::to_string(&answer).expect("json");
        assert!(!unasked.contains("next_heartbeat_sec"));

        answer.usage_schema_version = Some(crate::usage::USAGE_SCHEMA_VERSION);
        answer.next_heartbeat_sec = Some(60);
        let sent = serde_json::to_string(&answer).expect("json");
        assert!(sent.contains("usage_schema_version"));
        let read: OldHeartbeatResponse =
            serde_json::from_str(&sent).expect("an old device reads it");
        assert_eq!(read, old);
    }

    #[test]
    fn an_answer_says_that_limit_reports_are_read_only_if_the_server_reads_them() {
        const OLDER: &str = r#"{"server_unix_ts":1,"latest_policy_version":2,"pending_grant_ids":[],"server_time_sig_ed25519":"sig","reads_browser_reports":true,"reads_extension_reports":true,"reads_category_reports":true}"#;
        let mut answer: HeartbeatResponse = serde_json::from_str(OLDER).expect("older answer");
        assert!(!answer.reads_limit_reports);
        assert_eq!(serde_json::to_string(&answer).expect("json"), OLDER);

        answer.reads_limit_reports = true;
        let sent = serde_json::to_string(&answer).expect("json");
        assert!(sent.contains(r#""reads_limit_reports":true"#));
        serde_json::from_str::<OldHeartbeatResponse>(&sent).expect("an old device reads it");
    }

    #[test]
    fn an_answer_says_that_browser_versions_are_read_only_if_the_server_reads_them() {
        const OLDER: &str = r#"{"server_unix_ts":1,"latest_policy_version":2,"pending_grant_ids":[],"server_time_sig_ed25519":"sig","reads_browser_reports":true,"reads_extension_reports":true}"#;
        let mut answer: HeartbeatResponse = serde_json::from_str(OLDER).expect("older answer");
        assert!(!answer.reads_browser_versions);
        assert_eq!(serde_json::to_string(&answer).expect("json"), OLDER);

        answer.reads_browser_versions = true;
        let sent = serde_json::to_string(&answer).expect("json");
        assert!(sent.contains(r#""reads_browser_versions":true"#));
        serde_json::from_str::<OldHeartbeatResponse>(&sent).expect("an old device reads it");
    }

    #[test]
    fn known_answer_signed_heartbeat_without_every_health_flag() {
        const STORED: &str = r#"{"active_policy_sha256":"abc","active_policy_version":7,"client_version":"0.1.0","counters_since_last":{"bypass_attempts_blocked":0,"dns_blocked":0,"dns_queries_total":0,"sni_blocked":0},"device_id":"dev_01KAT","device_unix_ts":1797533700,"events":[],"health_flags":{"dns_proxy_active":true,"network_filter_active":true},"monotonic_uptime_sec":120,"os_version":"6.12","platform":"linux","protection_tier":"TIER_1_STANDARD","seq":9,"signature_ed25519":"k2QP1unC6VHPB-FQa-7VCMaHp-E0nOSjKd7lU8RA0STTK6y_ngAuzt1G4_zDNu2W2BgJ01qpJwHWmQucyJ2XBA"}"#;
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let stored: SignedHeartbeat = serde_json::from_str(STORED).expect("parse stored heartbeat");

        verify_heartbeat(&stored, keypair.public_key()).expect("verify stored heartbeat");
        assert_eq!(stored.payload.health_flags.clock_verified, None);
        assert_eq!(stored.payload.health_flags.state(), HealthState::Unknown);
        assert_eq!(to_canonical_string(&stored).expect("canonical"), STORED);

        let mut filled_in = stored;
        filled_in.payload.health_flags.clock_verified = Some(true);
        assert!(verify_heartbeat(&filled_in, keypair.public_key()).is_err());
    }

    #[test]
    fn only_flags_that_were_reported_as_true_are_healthy() {
        type Flag = fn(&mut HealthFlags) -> &mut Option<bool>;
        let core: [Flag; 3] = [
            |flags| &mut flags.dns_proxy_active,
            |flags| &mut flags.network_filter_active,
            |flags| &mut flags.clock_verified,
        ];
        assert_eq!(HealthFlags::default().state(), HealthState::Unknown);
        assert_eq!(HealthFlags::healthy().state(), HealthState::Healthy);
        for flag in core {
            let mut flags = HealthFlags::healthy();
            *flag(&mut flags) = None;
            assert_eq!(flags.state(), HealthState::Unknown);
            *flag(&mut flags) = Some(false);
            assert_eq!(flags.state(), HealthState::Degraded);

            let mut flags = HealthFlags::default();
            *flag(&mut flags) = Some(false);
            assert_eq!(flags.state(), HealthState::Degraded);
        }
    }

    #[test]
    fn known_answer_device_request_signature() {
        const SIGNATURE: &str = "uEtFmr90V6XY3LDtGU0II7_3tazr-CwuLy8nyI2gg26NcfGMuyMgYFKvDyCrHZCxIk8nU_cB1uo8Yq290eofDg";
        let keypair = DeviceKeypair::from_secret_bytes(&KAT_DEVICE_SEED);
        let (path, ts, body) = ("/api/v1/heartbeat", 1_797_533_700, br#"{"seq":9}"#);

        assert_eq!(
            sign_device_request(&keypair, "POST", path, ts, body),
            SIGNATURE
        );
        verify_device_request(keypair.public_key(), "POST", path, ts, body, SIGNATURE)
            .expect("verify stored device request signature");
    }

    #[test]
    fn known_answer_server_time_signature() {
        const SIGNATURE: &str = "IMxi76AWRRCUmBJzpAwrTywS2__IUXgeyZwIhwEu9j7as8bvMGM5FQ7X7iHL8Xol7VVkfQcnnCu1P_1lUaEDBQ";
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);

        assert_eq!(
            sign_server_time(&keypair, "dev_01KAT", 1_797_533_701, 42),
            SIGNATURE
        );
        verify_server_time(
            keypair.public_key(),
            "dev_01KAT",
            1_797_533_701,
            42,
            SIGNATURE,
        )
        .expect("verify stored server time signature");
    }

    const REQUEST: &[u8] = br#"{"device_id":"dev_01KAT","seq":7}"#;

    fn signed_answer(keypair: &ServerKeypair, device_id: &str) -> serde_json::Value {
        let mut answer: HeartbeatResponse = serde_json::from_value(serde_json::json!({
            "server_unix_ts": 1_797_533_701,
            "latest_policy_version": 42,
            "pending_grant_ids": ["grn_1"],
            "server_time_sig_ed25519": sign_server_time(keypair, device_id, 1_797_533_701, 42),
            "usage_schema_version": 1,
            "reads_limit_reports": true,
            "next_heartbeat_sec": 60,
        }))
        .expect("answer");
        sign_heartbeat_answer(keypair, device_id, REQUEST, &mut answer).expect("sign");
        serde_json::to_value(answer).expect("json")
    }

    fn check_answer(
        answer: &serde_json::Value,
        request: &[u8],
    ) -> Result<VerifiedHeartbeatAnswer, CryptoError> {
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);
        let answer = answer.to_string();
        verify_heartbeat_answer(
            keypair.public_key(),
            "dev_01KAT",
            request,
            answer.as_bytes(),
        )
    }

    #[test]
    fn known_answer_heartbeat_answer_signature() {
        const SIGNATURE: &str = "xWQs3xm2PwR_cNISB2bdW7c6G_jyK3FknRejq8IfdrBtziQFWAgttGpIZ1VAUAPyNdK9e5rHd7exGCYieIX_Dg";
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);
        let answer = signed_answer(&keypair, "dev_01KAT");
        assert_eq!(answer[ANSWER_SIGNATURE_FIELD], SIGNATURE);
        let verified = check_answer(&answer, REQUEST).expect("verify");
        assert!(verified.answers_request);
        assert_eq!(verified.answer.next_heartbeat_sec, Some(60));
    }

    #[test]
    fn an_answer_counts_only_for_its_request_its_device_and_its_content() {
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);
        let answer = signed_answer(&keypair, "dev_01KAT");
        let refused = |answer: &serde_json::Value, request: &[u8]| {
            matches!(
                check_answer(answer, request),
                Err(CryptoError::InvalidSignature)
            )
        };
        // The answer to an earlier heartbeat, sent again.
        assert!(refused(&answer, br#"{"device_id":"dev_01KAT","seq":8}"#));
        assert!(refused(&answer, b""));
        assert!(refused(&signed_answer(&keypair, "dev_other"), REQUEST));
        assert!(refused(
            &signed_answer(&ServerKeypair::generate(), "dev_01KAT"),
            REQUEST
        ));

        for (field, value) in [
            ("pending_grant_ids", serde_json::json!([])),
            ("usage_schema_version", serde_json::json!(2)),
            ("reads_limit_reports", serde_json::json!(false)),
            ("next_heartbeat_sec", serde_json::json!(3_600)),
            // Fields that this version does not know, or that were left out.
            ("from_a_later_version", serde_json::json!(true)),
            ("reads_browser_reports", serde_json::json!(false)),
            (ANSWER_SIGNATURE_FIELD, serde_json::json!("")),
            (
                ANSWER_SIGNATURE_FIELD,
                answer["server_time_sig_ed25519"].clone(),
            ),
        ] {
            let mut changed = answer.clone();
            changed[field] = value;
            assert!(check_answer(&changed, REQUEST).is_err(), "{field}");
        }
        for field in ["pending_grant_ids", "next_heartbeat_sec"] {
            let mut shortened = answer.clone();
            shortened.as_object_mut().expect("object").remove(field);
            assert!(check_answer(&shortened, REQUEST).is_err(), "{field}");
        }
        // Not text is not the same as missing.
        let mut number = answer.clone();
        number[ANSWER_SIGNATURE_FIELD] = serde_json::json!(1);
        assert!(check_answer(&number, REQUEST).is_err());
    }

    #[test]
    fn an_answer_with_the_signature_of_another_time_is_refused() {
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);
        let mut answer: HeartbeatResponse =
            serde_json::from_value(signed_answer(&keypair, "dev_01KAT")).expect("answer");
        answer.server_time_sig_ed25519 = sign_server_time(&keypair, "dev_01KAT", 1, 42);
        sign_heartbeat_answer(&keypair, "dev_01KAT", REQUEST, &mut answer).expect("sign");
        let answer = serde_json::to_value(answer).expect("json");
        assert!(matches!(
            check_answer(&answer, REQUEST),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn answers_of_older_and_newer_servers_are_read() {
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);
        let mut older = signed_answer(&keypair, "dev_01KAT");
        older
            .as_object_mut()
            .expect("object")
            .remove(ANSWER_SIGNATURE_FIELD);
        let read = check_answer(&older, REQUEST).expect("an older server's answer");
        assert!(!read.answers_request);
        assert_eq!(serde_json::to_value(read.answer).expect("json"), older);

        // A later server signs a field that this version does not know. Order and spacing do not matter.
        let mut newer = older;
        newer["from_a_later_version"] = serde_json::json!({ "b": 1, "a": [true] });
        let msg = build_heartbeat_answer_message("dev_01KAT", REQUEST, newer.clone());
        newer[ANSWER_SIGNATURE_FIELD] = serde_json::json!(keypair.sign_raw(&msg.expect("message")));
        let spaced = serde_json::to_vec_pretty(&newer).expect("json");
        let read = verify_heartbeat_answer(keypair.public_key(), "dev_01KAT", REQUEST, &spaced);
        assert!(read.expect("a newer server's answer").answers_request);

        // A device from before the signature reads an answer with it.
        serde_json::from_value::<OldHeartbeatResponse>(newer).expect("an old device reads it");
    }

    // Which signatures are refused is part of compatibility too.
    #[test]
    fn known_answer_strict_verification_refusals() {
        const SERVER_TIME_MESSAGE: &[u8] =
            b"exokomodo-vigil:server-time:v1\ndev_01KAT\n1797533701\n42";
        let keypair = ServerKeypair::from_secret_bytes(&KAT_SERVER_SEED);

        // The valid server time signature above with the group order added to its scalar half.
        let malleated = "IMxi76AWRRCUmBJzpAwrTywS2__IUXgeyZwIhwEu9j7Hh7xMS8ZLbeRz5sSp61k67VVkfQcnnCu1P_1lUaEDFQ";
        assert!(matches!(
            keypair
                .public_key()
                .verify_raw(SERVER_TIME_MESSAGE, malleated),
            Err(CryptoError::InvalidSignature)
        ));

        // The identity point decodes, and with R set to the identity and a zero scalar the non-strict equation
        // holds for every message. It is no device key, and strict verification would refuse it too.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(matches!(
            DevicePublicKey::from_bytes(&identity),
            Err(CryptoError::InvalidKey(_))
        ));
        let weak_key = DevicePublicKey {
            verifying_key: VerifyingKey::from_bytes(&identity).expect("identity point decodes"),
        };
        let mut forged = [0u8; 64];
        forged[0] = 1;
        assert!(matches!(
            weak_key.verify_raw(SERVER_TIME_MESSAGE, &URL_SAFE_NO_PAD.encode(forged)),
            Err(CryptoError::InvalidSignature)
        ));

        // y = 2 is not on the curve.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(matches!(
            DevicePublicKey::from_bytes(&off_curve),
            Err(CryptoError::InvalidKey(_))
        ));
    }
}
