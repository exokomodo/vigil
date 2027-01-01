//! Offline break-glass challenge-response protocol (Design 0001 Section 2.2).
//!
//! - Per-device 256-bit secret `K_offline` derived via HKDF-SHA256 with `"exokomodo-vigil-v1-offline"`.
//! - Challenge: `CHAL = CrockfordBase32(device_short_id[4B] || challenge_counter[4B] || random_nonce[4B])`.
//! - Response tag: `Truncate40(HMAC-SHA256(K_offline, "exokomodo-vigil-v1-offline" || device_id || CHAL || action_code))`
//!   formatted in Crockford Base32 as `<action>-XXXX-XXXX` (e.g., `1-K9M2-P7XQ`).
//! - Enforces monotonic `challenge_counter` replay protection and max 5 failed attempts per hour.

use std::collections::VecDeque;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use getrandom::SysRng;
use getrandom::rand_core::{Rng, UnwrapErr};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::policy::{GrantScope, UnlockGrant};

/// Domain separation label for offline key derivation and HMAC tags.
pub const OFFLINE_DOMAIN: &[u8] = b"exokomodo-vigil-v1-offline";

/// Issuer of the grants that a device makes itself for an offline code. No moderator signed them.
const OFFLINE_ISSUER: &str = "offline_moderator";

/// Default sliding rate-limit threshold: maximum failed attempts per hour.
pub const DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR: usize = 5;

/// Sliding rate-limit window duration in seconds (1 hour).
pub const RATE_LIMIT_WINDOW_SECS: u64 = 3_600;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

type HmacSha256 = Hmac<Sha256>;

/// Bounded offline action codes authorized by a Moderator.
///
/// None of them releases a device. Code `9` did in earlier versions and must not be used again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum OfflineAction {
    /// 15-minute captive portal bypass (`1`).
    Captive15m = 1,
    /// 1-hour filtering pause (`2`).
    Pause1h = 2,
    /// 24-hour filtering pause (`3`).
    Pause24h = 3,
    /// Temporary network allowlist exception (`4`).
    AllowTempNetwork = 4,
}

impl OfflineAction {
    /// Numeric wire code for this action.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Construct an [`OfflineAction`] from its numeric action code.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::InvalidActionCode`] for unrecognized codes.
    pub const fn from_code(code: u8) -> Result<Self, OfflineError> {
        match code {
            1 => Ok(Self::Captive15m),
            2 => Ok(Self::Pause1h),
            3 => Ok(Self::Pause24h),
            4 => Ok(Self::AllowTempNetwork),
            other => Err(OfflineError::InvalidActionCode(other)),
        }
    }

    /// Human-readable canonical name for this action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Captive15m => "captive_15m",
            Self::Pause1h => "pause_1h",
            Self::Pause24h => "pause_24h",
            Self::AllowTempNetwork => "allow_temp_network",
        }
    }

    /// For how many seconds this action pauses filtering, and as which scope.
    #[must_use]
    pub const fn pause(self) -> (u64, GrantScope) {
        match self {
            Self::Captive15m => (900, GrantScope::CaptivePortalBypass),
            Self::Pause1h | Self::AllowTempNetwork => (3_600, GrantScope::PauseFiltering),
            Self::Pause24h => (86_400, GrantScope::PauseFiltering),
        }
    }

    /// What the device opens for itself at `now_secs`, once it has accepted the code for the challenge with `counter`.
    #[must_use]
    pub fn opening(self, device_id: &str, counter: u32, now_secs: u64) -> UnlockGrant {
        let (secs, scope) = self.pause();
        UnlockGrant {
            grant_id: format!("grt_offline_{counter}"),
            device_id: device_id.to_owned(),
            issued_by_moderator_id: OFFLINE_ISSUER.to_owned(),
            scope,
            reason: format!("Offline break-glass action {}", self.name()),
            not_before: now_secs,
            expires_at: now_secs.saturating_add(secs),
            single_use: true,
        }
    }

    /// The metadata of the `OFFLINE_UNLOCK_USED` event that reports it.
    #[must_use]
    pub fn report_metadata(self, counter: u32) -> serde_json::Value {
        serde_json::json!({
            "action": self.name(),
            "action_code": self.code(),
            "challenge_counter": counter,
        })
    }
}

impl UnlockGrant {
    /// Whether this grant was created locally by a device for an offline code rather than signed by a moderator.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        self.issued_by_moderator_id == OFFLINE_ISSUER
    }

    /// End this grant `secs` sooner if the device made it for an offline code, because trusted time was set back by as
    /// much. The other grants have their times from the moderator and keep them.
    pub fn set_back_offline(&mut self, secs: u64) {
        if self.is_offline() {
            self.not_before = self.not_before.saturating_sub(secs);
            self.expires_at = self.expires_at.saturating_sub(secs);
        }
    }
}

impl fmt::Display for OfflineAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.name())
    }
}

impl FromStr for OfflineAction {
    type Err = OfflineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "1" | "captive_15m" | "captive-15m" => Ok(Self::Captive15m),
            "2" | "pause_1h" | "pause-1h" => Ok(Self::Pause1h),
            "3" | "pause_24h" | "pause-24h" => Ok(Self::Pause24h),
            "4" | "allow_temp_network" | "allow-temp-network" => Ok(Self::AllowTempNetwork),
            _ => Err(OfflineError::InvalidActionName(s.to_owned())),
        }
    }
}

/// Errors produced by offline secret derivation, challenge parsing, or code verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfflineError {
    /// HKDF-SHA256 output expansion failed.
    #[error("HKDF expansion failed")]
    HkdfExpandFailed,

    /// Encoded secret could not be parsed as 32-byte hex or base64. The text is fixed, because the cause can quote a part
    /// of the secret.
    #[error("invalid offline secret encoding: {0}")]
    InvalidSecret(&'static str),

    /// Challenge string could not be parsed as 12 bytes of Crockford Base32.
    #[error("invalid challenge format: {0}")]
    InvalidChallenge(String),

    /// Response code string did not match `<action>-XXXX-XXXX` Crockford Base32 format.
    #[error("invalid response code format: {0}")]
    InvalidResponseFormat(String),

    /// Numeric action code is not one of the supported values (`1, 2, 3, 4`).
    #[error("unsupported offline action code: {0}")]
    InvalidActionCode(u8),

    /// Action name could not be parsed.
    #[error("unsupported offline action: {0}")]
    InvalidActionName(String),

    /// The device has used every counter that a challenge can have.
    #[error("this device cannot make another challenge")]
    NoCounterLeft,

    /// Challenge `device_short_id` does not match this device.
    #[error("challenge device_short_id does not match this device")]
    DeviceMismatch,

    /// Challenge counter is not strictly greater than the last consumed counter.
    #[error(
        "offline challenge replay rejected: counter {counter} <= last consumed counter {last_consumed}"
    )]
    ReplayDetected {
        /// Incoming challenge counter.
        counter: u32,
        /// Highest previously consumed counter.
        last_consumed: u32,
    },

    /// Verification rejected because the sliding hourly rate limit was exceeded.
    #[error("offline unlock rate limit exceeded; retry in {retry_after_secs}s")]
    RateLimited {
        /// Seconds remaining until the oldest failed attempt expires from the 1-hour window.
        retry_after_secs: u64,
    },

    /// Computed 40-bit HMAC tag did not match the provided response code.
    #[error("offline response code verification failed")]
    InvalidResponseCode,
}

/// 256-bit per-device offline secret (`K_offline`).
#[derive(Clone, PartialEq, Eq)]
pub struct OfflineSecret([u8; 32]);

impl fmt::Debug for OfflineSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OfflineSecret([REDACTED])")
    }
}

impl OfflineSecret {
    /// Construct an [`OfflineSecret`] from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte secret key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse a 32-byte offline secret from 64-character hex or base64/base64url.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::InvalidSecret`] if decoding fails or the length is not 32 bytes.
    pub fn parse_encoded(input: &str) -> Result<Self, OfflineError> {
        let trimmed = input.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let bytes = decode_hex_32(trimmed)?;
            return Ok(Self(bytes));
        }

        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| STANDARD.decode(trimmed))
            .map_err(|_| OfflineError::InvalidSecret("neither hex nor base64"))?;

        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| OfflineError::InvalidSecret("not 32 bytes"))?;
        Ok(Self(arr))
    }

    /// Encode the secret as unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

/// Derive a per-device 256-bit [`OfflineSecret`] via HKDF-SHA256 with
/// `"exokomodo-vigil-v1-offline"` domain separation.
///
/// # Errors
///
/// Returns [`OfflineError::HkdfExpandFailed`] if HKDF expansion fails.
pub fn derive_offline_secret(
    shared_secret_ikm: &[u8],
    salt: &[u8],
    device_id: &str,
) -> Result<OfflineSecret, OfflineError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret_ikm);
    let mut info = Vec::with_capacity(OFFLINE_DOMAIN.len() + 1 + device_id.len());
    info.extend_from_slice(OFFLINE_DOMAIN);
    info.push(b':');
    info.extend_from_slice(device_id.as_bytes());

    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| OfflineError::HkdfExpandFailed)?;
    Ok(OfflineSecret(okm))
}

/// The 4-byte identifier that the challenges of the device with `device_id` carry.
#[must_use]
pub fn device_short_id(device_id: &str) -> [u8; 4] {
    let digest = Sha256::digest(device_id.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Compact 12-byte offline unlock challenge:
/// `device_short_id[4B] || challenge_counter[4B] || random_nonce[4B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// 4-byte short device identifier. See [`device_short_id`].
    pub device_short_id: [u8; 4],
    /// Strictly monotonic per-device challenge counter (big-endian on wire).
    pub counter: u32,
    /// 4-byte random nonce.
    pub nonce: [u8; 4],
}

impl Challenge {
    /// Create a new [`Challenge`].
    #[must_use]
    pub const fn new(device_short_id: [u8; 4], counter: u32, nonce: [u8; 4]) -> Self {
        Self {
            device_short_id,
            counter,
            nonce,
        }
    }

    /// Make the next challenge of the device with `device_id`, where `last_issued` is the counter of the last one, or 0.
    ///
    /// The device has to save the new counter before it shows the challenge. Otherwise the same counter comes twice.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::NoCounterLeft`] if there is no higher counter.
    pub fn next(device_id: &str, last_issued: u32) -> Result<Self, OfflineError> {
        let counter = last_issued
            .checked_add(1)
            .ok_or(OfflineError::NoCounterLeft)?;
        let nonce = UnwrapErr(SysRng).next_u32().to_be_bytes();
        Ok(Self::new(device_short_id(device_id), counter, nonce))
    }

    /// Serialize into raw 12-byte big-endian representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.device_short_id);
        out[4..8].copy_from_slice(&self.counter.to_be_bytes());
        out[8..12].copy_from_slice(&self.nonce);
        out
    }

    /// Encode as hyphen-grouped Crockford Base32 (`XXXX-XXXX-XXXX-XXXX-XXXX`).
    #[must_use]
    pub fn encode(&self) -> String {
        let raw = crockford_encode(&self.to_bytes());
        format_grouped(&raw, 4)
    }

    /// Encode as canonical unhyphenated uppercase Crockford Base32 (20 chars).
    #[must_use]
    pub fn encode_canonical(&self) -> String {
        crockford_encode(&self.to_bytes())
    }

    /// Parse a Crockford Base32 challenge string (case-insensitive, ignores hyphens/spaces,
    /// supports Crockford `I`/`L` -> `1` and `O` -> `0` aliases).
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::InvalidChallenge`] if the input does not decode to 12 bytes.
    pub fn parse(input: &str) -> Result<Self, OfflineError> {
        let cleaned = strip_separators(input);
        if cleaned.len() != 20 {
            return Err(OfflineError::InvalidChallenge(format!(
                "expected 20 Crockford Base32 characters, got {}",
                cleaned.len()
            )));
        }
        let decoded = crockford_decode(&cleaned, 12)
            .map_err(|msg| OfflineError::InvalidChallenge(msg.to_owned()))?;

        let mut device_short_id = [0u8; 4];
        let mut counter_bytes = [0u8; 4];
        let mut nonce = [0u8; 4];
        device_short_id.copy_from_slice(&decoded[0..4]);
        counter_bytes.copy_from_slice(&decoded[4..8]);
        nonce.copy_from_slice(&decoded[8..12]);

        Ok(Self {
            device_short_id,
            counter: u32::from_be_bytes(counter_bytes),
            nonce,
        })
    }
}

/// Compute the 40-bit truncated HMAC-SHA256 response tag for `(device_id, challenge, action)`.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn compute_response_tag(
    secret: &OfflineSecret,
    device_id: &str,
    challenge: &Challenge,
    action: OfflineAction,
) -> [u8; 5] {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key size");
    mac.update(OFFLINE_DOMAIN);
    mac.update(device_id.as_bytes());
    mac.update(challenge.encode_canonical().as_bytes());
    mac.update(&[action.code()]);
    let full = mac.finalize().into_bytes();

    let mut tag = [0u8; 5];
    tag.copy_from_slice(&full[..5]);
    tag
}

/// Compute the Crockford Base32 offline response code formatted as `<action>-XXXX-XXXX`
/// (e.g., `1-K9M2-P7XQ`).
#[must_use]
pub fn compute_response_code(
    secret: &OfflineSecret,
    device_id: &str,
    challenge: &Challenge,
    action: OfflineAction,
) -> String {
    let tag = compute_response_tag(secret, device_id, challenge, action);
    let encoded = crockford_encode(&tag);
    debug_assert_eq!(encoded.len(), 8);
    format!("{}-{}-{}", action.code(), &encoded[0..4], &encoded[4..8])
}

/// Parse a response code formatted as `<action>-XXXX-XXXX` (tolerant of case and hyphens/spaces).
///
/// # Errors
///
/// Returns [`OfflineError::InvalidResponseFormat`] or [`OfflineError::InvalidActionCode`] if malformed.
pub fn parse_response_code(input: &str) -> Result<(OfflineAction, [u8; 5]), OfflineError> {
    let cleaned = strip_separators(input);
    if cleaned.len() != 9 {
        return Err(OfflineError::InvalidResponseFormat(format!(
            "expected 1 action digit + 8 Crockford Base32 chars, got {} chars",
            cleaned.len()
        )));
    }
    let mut chars = cleaned.chars();
    let action_char = chars
        .next()
        .ok_or_else(|| OfflineError::InvalidResponseFormat("empty response code".to_owned()))?;
    let action_digit = action_char
        .to_digit(10)
        .and_then(|d| u8::try_from(d).ok())
        .ok_or_else(|| {
            OfflineError::InvalidResponseFormat(format!("invalid action digit '{action_char}'"))
        })?;
    let action = OfflineAction::from_code(action_digit)?;
    let tag_str = chars.as_str();
    let tag_bytes = crockford_decode(tag_str, 5)
        .map_err(|msg| OfflineError::InvalidResponseFormat(msg.to_owned()))?;
    let mut tag = [0u8; 5];
    tag.copy_from_slice(&tag_bytes);
    Ok((action, tag))
}

/// When codes were tried and not accepted, by a clock that nobody can set and that also runs during sleep.
///
/// The device keeps this with its other state. Such a clock begins again when the device restarts. A try from later than
/// now is therefore from before the restart, and counts as made now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OfflineTries(VecDeque<u64>);

impl OfflineTries {
    /// Whether there is nothing to keep.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Count a try that begins at `now_secs`, for a device that checks the code only after it saved this.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::RateLimited`] if there were [`DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR`] in the last hour.
    pub fn begin(&mut self, now_secs: u64) -> Result<(), OfflineError> {
        self.begin_within(now_secs, DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR)
    }

    fn begin_within(&mut self, now_secs: u64, max_tries: usize) -> Result<(), OfflineError> {
        self.forget_old(now_secs);
        if self.0.len() >= max_tries {
            let oldest = self.0.front().copied().unwrap_or(now_secs);
            return Err(OfflineError::RateLimited {
                retry_after_secs: RATE_LIMIT_WINDOW_SECS - (now_secs - oldest),
            });
        }
        self.0.push_back(now_secs);
        Ok(())
    }

    fn forget_old(&mut self, now_secs: u64) {
        for tried_at in &mut self.0 {
            *tried_at = now_secs.min(*tried_at);
        }
        self.0
            .retain(|tried_at| now_secs - tried_at < RATE_LIMIT_WINDOW_SECS);
    }
}

/// Device-side offline challenge issuer and verifier with monotonic counter replay
/// protection and sliding hourly rate limiting (default: 5 failed attempts / hour).
#[derive(Debug, Clone)]
pub struct OfflineVerifier {
    device_id: String,
    device_short_id: [u8; 4],
    secret: OfflineSecret,
    issued_counter: u32,
    last_consumed_counter: u32,
    max_failed_attempts_per_hour: usize,
    failed_attempts: OfflineTries,
}

impl OfflineVerifier {
    /// Create a new [`OfflineVerifier`] for a device.
    #[must_use]
    pub fn new(
        device_id: impl Into<String>,
        device_short_id: [u8; 4],
        secret: OfflineSecret,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            device_short_id,
            secret,
            issued_counter: 0,
            last_consumed_counter: 0,
            max_failed_attempts_per_hour: DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR,
            failed_attempts: OfflineTries::default(),
        }
    }

    /// Override the maximum failed attempts permitted within a rolling 1-hour window.
    #[must_use]
    pub const fn with_max_failed_attempts_per_hour(mut self, max_attempts: usize) -> Self {
        self.max_failed_attempts_per_hour = max_attempts;
        self
    }

    /// Continue after a restart, where `last_issued` is the counter of the last challenge issued before
    /// it. Neither that challenge nor an earlier one is accepted any more.
    #[must_use]
    pub const fn resuming_after(mut self, last_issued: u32) -> Self {
        self.issued_counter = last_issued;
        self.last_consumed_counter = last_issued;
        self
    }

    /// Continue with the tries that [`Self::tries`] gave before a restart.
    #[must_use]
    pub fn with_tries(mut self, tries: OfflineTries) -> Self {
        self.failed_attempts = tries;
        self
    }

    /// The tries that count, which the device has to save.
    #[must_use]
    pub const fn tries(&self) -> &OfflineTries {
        &self.failed_attempts
    }

    /// Issue a fresh challenge by incrementing the monotonic `challenge_counter`.
    #[must_use]
    pub fn issue_challenge(&mut self, nonce: [u8; 4]) -> Challenge {
        self.issued_counter = self.issued_counter.saturating_add(1);
        Challenge::new(self.device_short_id, self.issued_counter, nonce)
    }

    /// Highest consumed challenge counter (replay floor).
    #[must_use]
    pub const fn last_consumed_counter(&self) -> u32 {
        self.last_consumed_counter
    }

    /// Number of failed attempts currently active in the rolling 1-hour window at `now_secs`.
    pub fn recent_failed_attempts(&mut self, now_secs: u64) -> usize {
        self.failed_attempts.forget_old(now_secs);
        self.failed_attempts.0.len()
    }

    /// Begin to check a code at `now_secs`. It counts as a failed try until [`Self::finish_try`] says otherwise, so a
    /// device saves [`Self::tries`] in between.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::RateLimited`] after too many failed tries.
    pub fn begin_try(&mut self, now_secs: u64) -> Result<(), OfflineError> {
        self.failed_attempts
            .begin_within(now_secs, self.max_failed_attempts_per_hour)
    }

    /// Check a code after [`Self::begin_try`]. The try no longer counts if the code is right, or if the challenge can
    /// have no right code.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_response`], without the limit.
    pub fn finish_try(
        &mut self,
        challenge: &Challenge,
        response_code: &str,
    ) -> Result<OfflineAction, OfflineError> {
        let checked = self.check(challenge, response_code);
        if matches!(
            checked,
            Ok(_) | Err(OfflineError::DeviceMismatch | OfflineError::ReplayDetected { .. })
        ) {
            self.failed_attempts.0.pop_back();
        }
        if checked.is_ok() {
            self.last_consumed_counter = challenge.counter;
        }
        checked
    }

    /// Verify a response code against `challenge` at `now_secs`.
    ///
    /// - Enforces the 5-failures-per-hour sliding rate limit before checking the MAC.
    /// - Rejects wrong `device_short_id` or replayed `challenge_counter <= last_consumed_counter`.
    /// - Compares the 40-bit MAC tag in constant time.
    /// - Advances `last_consumed_counter` on success so the challenge can never be replayed.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError`] on rate limit lockout, device mismatch, replay, format error, or bad MAC.
    pub fn verify_response(
        &mut self,
        challenge: &Challenge,
        response_code: &str,
        now_secs: u64,
    ) -> Result<OfflineAction, OfflineError> {
        self.begin_try(now_secs)?;
        self.finish_try(challenge, response_code)
    }

    fn check(
        &self,
        challenge: &Challenge,
        response_code: &str,
    ) -> Result<OfflineAction, OfflineError> {
        if challenge.device_short_id != self.device_short_id {
            return Err(OfflineError::DeviceMismatch);
        }
        if challenge.counter <= self.last_consumed_counter {
            return Err(OfflineError::ReplayDetected {
                counter: challenge.counter,
                last_consumed: self.last_consumed_counter,
            });
        }
        let (action, provided_tag) = parse_response_code(response_code)?;
        let expected_tag = compute_response_tag(&self.secret, &self.device_id, challenge, action);
        if !constant_time_eq_5(expected_tag, provided_tag) {
            return Err(OfflineError::InvalidResponseCode);
        }
        Ok(action)
    }
}

fn constant_time_eq_5(a: [u8; 5], b: [u8; 5]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.into_iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_separators(input: &str) -> String {
    input
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\n' | '\r'))
        .collect()
}

fn format_grouped(s: &str, group_size: usize) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / group_size);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && idx % group_size == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Encode bytes into unpadded Crockford Base32 (MSB-first 5-bit groups, zero-padded on the right).
pub(crate) fn crockford_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(char::from(CROCKFORD_ALPHABET[idx]));
        }
    }

    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(char::from(CROCKFORD_ALPHABET[idx]));
    }

    out
}

/// Decode Crockford Base32 into exactly `expected_len` bytes.
pub(crate) fn crockford_decode(
    encoded: &str,
    expected_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Zeroizing::new(Vec::with_capacity(expected_len));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for ch in encoded.chars() {
        let val = crockford_char_value(ch).ok_or("invalid Crockford Base32 character")?;
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((buffer >> bits) & 0xFF).unwrap_or(0);
            out.push(byte);
        }
    }

    // Remaining trailing padding bits must be zero.
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err("non-zero trailing Crockford Base32 padding bits");
    }

    if out.len() != expected_len {
        return Err("decoded byte length mismatch");
    }

    Ok(std::mem::take(&mut *out))
}

const fn crockford_char_value(ch: char) -> Option<u8> {
    match ch.to_ascii_uppercase() {
        '0' | 'O' => Some(0),
        '1' | 'I' | 'L' => Some(1),
        '2' => Some(2),
        '3' => Some(3),
        '4' => Some(4),
        '5' => Some(5),
        '6' => Some(6),
        '7' => Some(7),
        '8' => Some(8),
        '9' => Some(9),
        'A' => Some(10),
        'B' => Some(11),
        'C' => Some(12),
        'D' => Some(13),
        'E' => Some(14),
        'F' => Some(15),
        'G' => Some(16),
        'H' => Some(17),
        'J' => Some(18),
        'K' => Some(19),
        'M' => Some(20),
        'N' => Some(21),
        'P' => Some(22),
        'Q' => Some(23),
        'R' => Some(24),
        'S' => Some(25),
        'T' => Some(26),
        'V' => Some(27),
        'W' => Some(28),
        'X' => Some(29),
        'Y' => Some(30),
        'Z' => Some(31),
        _ => None,
    }
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], OfflineError> {
    let mut out = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(pair[0]).ok_or(OfflineError::InvalidSecret("invalid hex digit"))?;
        let lo = hex_nibble(pair[1]).ok_or(OfflineError::InvalidSecret("invalid hex digit"))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_that_cannot_be_read_is_not_quoted() {
        let secret = OfflineSecret::from_bytes([7; 32]).to_base64url();
        for (damaged, text) in [
            (format!("{secret}~"), "neither hex nor base64"),
            (format!("~{secret}"), "neither hex nor base64"),
            (secret[..8].to_owned(), "not 32 bytes"),
            (String::new(), "not 32 bytes"),
        ] {
            assert_eq!(
                OfflineSecret::parse_encoded(&damaged),
                Err(OfflineError::InvalidSecret(text))
            );
        }
    }

    // Devices put this ID in their challenges, and the server checks it.
    #[test]
    fn known_answer_device_short_id() {
        assert_eq!(device_short_id("dev_01KAT"), [0xd2, 0x28, 0xe3, 0x7f]);
    }

    #[test]
    fn a_code_opens_what_its_action_says_and_no_longer() {
        for (action, secs, scope) in [
            (
                OfflineAction::Captive15m,
                900,
                GrantScope::CaptivePortalBypass,
            ),
            (OfflineAction::Pause1h, 3_600, GrantScope::PauseFiltering),
            (OfflineAction::Pause24h, 86_400, GrantScope::PauseFiltering),
            (
                OfflineAction::AllowTempNetwork,
                3_600,
                GrantScope::PauseFiltering,
            ),
        ] {
            let opening = action.opening("dev_1", 7, 1_000);
            assert_eq!(opening.scope, scope);
            assert_eq!(opening.grant_id, "grt_offline_7");
            assert!(opening.is_active_at(Some("dev_1"), 1_000 + secs));
            assert!(!opening.is_active_at(Some("dev_1"), 1_001 + secs));
            assert!(!opening.is_active_at(Some("dev_2"), 1_000));
            assert_eq!(action.report_metadata(7)["challenge_counter"], 7);
        }
    }

    #[test]
    fn only_what_the_device_opened_itself_follows_its_clock_back() {
        let mut own = OfflineAction::Pause1h.opening("dev_1", 1, 10_000);
        let mut signed = UnlockGrant {
            issued_by_moderator_id: "mod_1".to_owned(),
            ..own.clone()
        };
        assert!(own.is_offline());
        assert!(!signed.is_offline());
        own.set_back_offline(600);
        signed.set_back_offline(600);
        assert_eq!((own.not_before, own.expires_at), (9_400, 13_000));
        assert_eq!((signed.not_before, signed.expires_at), (10_000, 13_600));
    }

    #[test]
    fn each_challenge_has_the_next_counter_and_another_nonce() {
        let first = Challenge::next("dev_1", 41).expect("challenge");
        let again = Challenge::next("dev_1", 41).expect("challenge");
        assert_eq!((first.counter, again.counter), (42, 42));
        assert_eq!(first.device_short_id, device_short_id("dev_1"));
        assert_ne!(first.nonce, again.nonce);
        assert_eq!(
            Challenge::next("dev_1", u32::MAX),
            Err(OfflineError::NoCounterLeft)
        );
    }

    #[test]
    fn hkdf_secret_derivation_is_deterministic_and_device_scoped() {
        let ikm = b"ephemeral-x25519-shared-secret-32";
        let salt = b"enrollment-salt-01";

        let s1 = derive_offline_secret(ikm, salt, "dev_01A").expect("derive s1");
        let s1_repeat = derive_offline_secret(ikm, salt, "dev_01A").expect("derive s1 repeat");
        let s2 = derive_offline_secret(ikm, salt, "dev_01B").expect("derive s2");

        assert_eq!(s1, s1_repeat);
        assert_ne!(s1, s2);
    }

    #[test]
    fn challenge_crockford_round_trip_and_aliases() {
        let chal = Challenge::new([0xDE, 0xAD, 0xBE, 0xEF], 42, [0x12, 0x34, 0x56, 0x78]);
        let encoded = chal.encode();
        assert_eq!(encoded.len(), 24); // 20 chars + 4 hyphens

        let parsed = Challenge::parse(&encoded).expect("parse encoded challenge");
        assert_eq!(parsed, chal);

        // Lowercase + Crockford aliases (O -> 0, l/i -> 1) should parse identically.
        let noisy = encoded
            .to_ascii_lowercase()
            .replace('0', "o")
            .replace('1', "l")
            .replace('-', " ");
        let parsed_noisy = Challenge::parse(&noisy).expect("parse aliased challenge");
        assert_eq!(parsed_noisy, chal);
    }

    #[test]
    fn response_code_verify_and_replay_protection() {
        let secret = derive_offline_secret(b"shared-key", b"salt", "dev_01TEST").expect("derive");
        let mut verifier =
            OfflineVerifier::new("dev_01TEST", [0xAA, 0xBB, 0xCC, 0xDD], secret.clone());

        let chal = verifier.issue_challenge([0x01, 0x02, 0x03, 0x04]);
        assert_eq!(chal.counter, 1);

        let code = compute_response_code(&secret, "dev_01TEST", &chal, OfflineAction::Pause1h);
        assert!(code.starts_with("2-"));
        assert_eq!(code.len(), 11); // "2-XXXX-XXXX"

        let action = verifier
            .verify_response(&chal, &code, 1_797_532_800)
            .expect("valid code accepted");
        assert_eq!(action, OfflineAction::Pause1h);
        assert_eq!(verifier.last_consumed_counter(), 1);

        // Replaying the exact same challenge must fail with ReplayDetected.
        let replay = verifier.verify_response(&chal, &code, 1_797_532_805);
        assert_eq!(
            replay,
            Err(OfflineError::ReplayDetected {
                counter: 1,
                last_consumed: 1
            })
        );
    }

    #[test]
    fn rate_limit_blocks_after_five_failures_per_hour_and_recovers() {
        let secret = OfflineSecret::from_bytes([0x42; 32]);
        let mut verifier =
            OfflineVerifier::new("dev_01RATE", [0x11, 0x22, 0x33, 0x44], secret.clone());
        let chal = verifier.issue_challenge([0x99, 0x88, 0x77, 0x66]);
        let valid_code =
            compute_response_code(&secret, "dev_01RATE", &chal, OfflineAction::Captive15m);
        let bad_code = "1-0000-0000";
        assert_ne!(valid_code, bad_code);

        let t0 = 1_797_532_800;
        for i in 0..5 {
            let res = verifier.verify_response(&chal, bad_code, t0 + i * 60);
            assert_eq!(res, Err(OfflineError::InvalidResponseCode));
        }

        // 6th attempt (even with the correct code!) within the 1-hour window is rate-limited.
        let blocked = verifier.verify_response(&chal, &valid_code, t0 + 300);
        assert!(matches!(blocked, Err(OfflineError::RateLimited { .. })));

        // Once the oldest failure ages past 3600s, verification succeeds.
        let unlocked = verifier
            .verify_response(&chal, &valid_code, t0 + RATE_LIMIT_WINDOW_SECS + 1)
            .expect("rate limit window elapsed");
        assert_eq!(unlocked, OfflineAction::Captive15m);
    }

    fn any_secret() -> OfflineSecret {
        let bytes = std::array::from_fn(|_| UnwrapErr(SysRng).next_u32().to_be_bytes()[0]);
        OfflineSecret::from_bytes(bytes)
    }

    #[test]
    fn tries_count_on_after_a_restart() {
        let secret = any_secret();
        let new = || OfflineVerifier::new("dev_1", device_short_id("dev_1"), secret.clone());
        let mut verifier = new();
        let challenge = Challenge::next("dev_1", 0).expect("challenge");
        let right = compute_response_code(&secret, "dev_1", &challenge, OfflineAction::Pause1h);
        for _ in 0..4 {
            let refused = verifier.verify_response(&challenge, "1-0000-0000", 50_000);
            assert_eq!(refused, Err(OfflineError::InvalidResponseCode));
        }
        // The last one was begun, and the device ended before the answer.
        verifier.begin_try(50_000).expect("the fifth try");
        let saved = serde_json::to_string(verifier.tries()).expect("json");

        // The clock began again. The hour is counted from the first look after that.
        let mut verifier = new().with_tries(serde_json::from_str(&saved).expect("tries"));
        assert_eq!(
            verifier.verify_response(&challenge, &right, 10),
            Err(OfflineError::RateLimited {
                retry_after_secs: 3_600
            })
        );
        assert_eq!(
            verifier.verify_response(&challenge, &right, 3_609),
            Err(OfflineError::RateLimited {
                retry_after_secs: 1
            })
        );
        let accepted = verifier.verify_response(&challenge, &right, 3_610);
        assert_eq!(accepted, Ok(OfflineAction::Pause1h));
        assert!(verifier.tries().is_empty());
    }

    #[test]
    fn a_used_or_foreign_challenge_is_no_try() {
        let secret = any_secret();
        let mut verifier = OfflineVerifier::new("dev_1", device_short_id("dev_1"), secret.clone());
        let challenge = Challenge::next("dev_1", 0).expect("challenge");
        let other = Challenge::next("dev_2", 0).expect("challenge");
        let used = Challenge::next("dev_1", 0).expect("challenge");
        assert_eq!(
            verifier.verify_response(&other, "1-0000-0000", 0),
            Err(OfflineError::DeviceMismatch)
        );
        let right = compute_response_code(&secret, "dev_1", &challenge, OfflineAction::Pause1h);
        verifier
            .verify_response(&challenge, &right, 0)
            .expect("the right code");
        assert!(matches!(
            verifier.verify_response(&used, "1-0000-0000", 0),
            Err(OfflineError::ReplayDetected { .. })
        ));
        assert_eq!(verifier.recent_failed_attempts(0), 0);
        let next = Challenge::next("dev_1", 1).expect("challenge");
        assert!(verifier.verify_response(&next, "not a code", 0).is_err());
        assert_eq!(verifier.recent_failed_attempts(0), 1);
    }

    // Known-answer vectors. Enrolled devices hold secrets derived this way and moderators read
    // codes out to them: if a vector changes, compatibility is broken. Do not update the
    // expected value.

    // The inputs and expected values live in `testdata/offline_kat.json`, read at test time.

    fn offline_vectors() -> serde_json::Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/offline_kat.json");
        let raw = std::fs::read_to_string(path).expect("read offline vectors");
        serde_json::from_str(&raw).expect("parse offline vectors")
    }

    fn unhex(value: &serde_json::Value) -> Vec<u8> {
        let text = value.as_str().expect("hex string");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn text(value: &serde_json::Value) -> &str {
        value.as_str().expect("string")
    }

    #[test]
    fn known_answer_offline_secret_derivation() {
        let vectors = offline_vectors();
        let v = &vectors["derivation"];
        let secret = derive_offline_secret(
            &unhex(&v["ikm_hex"]),
            &unhex(&v["salt_hex"]),
            text(&v["device_id"]),
        )
        .expect("derive secret");
        assert_eq!(secret.to_base64url(), text(&v["secret_base64url"]));
    }

    #[test]
    fn known_answer_offline_response_codes() {
        let vectors = offline_vectors();
        let v = &vectors["response_codes"];
        let secret_bytes: [u8; 32] = unhex(&v["secret_hex"]).try_into().expect("32 bytes");
        let short_id: [u8; 4] = unhex(&v["device_short_id_hex"])
            .try_into()
            .expect("4 bytes");
        let nonce: [u8; 4] = unhex(&v["nonce_hex"]).try_into().expect("4 bytes");
        let counter = u32::try_from(v["counter"].as_u64().expect("counter")).expect("u32");
        let secret = OfflineSecret::from_bytes(secret_bytes);
        let challenge = Challenge::new(short_id, counter, nonce);
        assert_eq!(challenge.encode(), text(&v["challenge"]));

        let codes = v["codes"].as_object().expect("codes");
        assert_eq!(codes.len(), 4);
        for (action, code) in codes {
            let action: OfflineAction = action.parse().expect("action");
            assert_eq!(
                compute_response_code(&secret, text(&v["device_id"]), &challenge, action),
                text(code)
            );
        }
    }

    #[test]
    fn the_release_code_of_earlier_versions_is_refused() {
        let vectors = offline_vectors();
        let v = &vectors["response_codes"];
        let removed = v["removed"].as_object().expect("removed");
        assert_eq!(removed.len(), 1);
        for (name, code) in removed {
            let secret: [u8; 32] = unhex(&v["secret_hex"]).try_into().expect("32 bytes");
            let device_id = text(&v["device_id"]).to_owned();
            let challenge = Challenge::parse(text(&v["challenge"])).expect("challenge");
            let mut verifier = OfflineVerifier::new(
                device_id,
                challenge.device_short_id,
                OfflineSecret::from_bytes(secret),
            );
            let refused = verifier.verify_response(&challenge, text(code), 1);
            assert!(matches!(refused, Err(OfflineError::InvalidActionCode(9))));
            assert!(name.parse::<OfflineAction>().is_err());
        }
        for name in ["9", "clean-unenroll", "unenroll"] {
            assert!(name.parse::<OfflineAction>().is_err());
        }
    }
}
