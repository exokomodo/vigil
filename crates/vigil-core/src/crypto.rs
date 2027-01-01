//! Ed25519 signing, verification, domain separation, and monotonic policy anti-rollback.
//!
//! Per Design 0001 Sections 4.1–4.2:
//! - Policy signing message: `"exokomodo-vigil:policy:v1\n" || SHA256(payload_jcs)`, with `v2` for a policy that has
//!   `unlisted_sites`
//! - Grant signing message:  `"exokomodo-vigil:grant:v1\n" || SHA256(payload_jcs)`

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::interrupts::{InterruptsError, check_interrupts};
use crate::jcs::{JcsError, canonicalize_json_str, to_canonical_string};
use crate::policy::{PolicyBundle, UnlockGrant};
use crate::unlisted_sites::{UnlistedSitesError, check_unlisted_sites};

/// Domain separation prefix for signed policy bundles without `unlisted_sites`.
pub const POLICY_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:policy:v1\n";

/// Domain separation prefix for signed policy bundles with `unlisted_sites`. A client from before that section would
/// ignore it, and this prefix makes it refuse the policy.
pub const POLICY_V2_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:policy:v2\n";

/// Domain separation prefix for signed temporary unlock grants.
pub const GRANT_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:grant:v1\n";

/// Error returned when an incoming verified policy attempts to roll back `policy_version`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "policy rollback rejected: incoming version {incoming_version} is lower than last applied version {last_applied_version}"
)]
pub struct PolicyRollbackError {
    /// Policy version carried by the rejected incoming bundle.
    pub incoming_version: u64,
    /// Highest previously applied policy version persisted on the device.
    pub last_applied_version: u64,
}

/// Cryptographic signing, verification, and anti-rollback errors.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// RFC 8785 canonicalization failed.
    #[error("canonicalization failed: {0}")]
    Jcs(#[from] JcsError),

    /// JSON payload decoding failed.
    #[error("invalid JSON payload: {0}")]
    InvalidPayloadJson(#[from] serde_json::Error),

    /// Envelope payload was not in canonical RFC 8785 JCS form.
    #[error("payload_jcs is not canonical RFC 8785 JSON")]
    NonCanonicalPayload,

    /// Base64url decoding failed.
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    /// Key material had an unexpected length or invalid curve encoding.
    #[error("invalid Ed25519 key material: {0}")]
    InvalidKey(String),

    /// Signature bytes had invalid length or failed Ed25519 verification.
    #[error("Ed25519 signature verification failed")]
    InvalidSignature,

    /// Envelope `moderator_key_id` does not match the pinned verifier public key.
    #[error(
        "moderator key ID mismatch: envelope has {envelope_key_id}, expected {expected_key_id}"
    )]
    KeyIdMismatch {
        /// Key ID declared in the signed envelope.
        envelope_key_id: String,
        /// Key ID derived from the pinned moderator public key.
        expected_key_id: String,
    },

    /// Policy rollback attempt (`incoming_version < last_applied_version`).
    #[error(transparent)]
    PolicyRollback(#[from] PolicyRollbackError),

    /// Policy reused `last_applied_version` with a different canonical payload hash.
    #[error("conflicting payload hash for policy version {version}")]
    PolicyVersionConflict {
        /// Version number that had conflicting payload digests.
        version: u64,
    },

    /// Policy is not yet valid or has expired at the evaluated trusted timestamp.
    #[error("policy is outside its validity window [{not_before}, {expires_at}] at {trusted_now}")]
    PolicyExpiredOrNotYetValid {
        /// Policy `not_before` timestamp.
        not_before: u64,
        /// Policy `expires_at` timestamp.
        expires_at: u64,
        /// Evaluated trusted Unix timestamp.
        trusted_now: u64,
    },

    /// Policy is signed, and names a user or a device other than this one.
    #[error("policy is for user {user_id} and device {device_id:?}, not for this device")]
    PolicyForAnotherTarget {
        /// User that the policy names.
        user_id: String,
        /// Device that the policy names, if it is not for all of the user's devices.
        device_id: Option<String>,
        /// Which of the two is not this device's. The user, when both are not.
        mismatch: TargetMismatch,
    },

    /// Policy has `unlisted_sites` and is signed as one without it, or the other way round.
    #[error("policy is signed as another version of the format than its content")]
    PolicyFormatMismatch,

    /// Policy has `unlisted_sites`, and the caller cannot enforce that.
    #[error("policy has unlisted_sites, which this version of Vigil cannot enforce yet")]
    UnlistedSitesNotEnforced,

    /// The section `unlisted_sites` of a policy is outside its bounds.
    #[error("unlisted_sites: {0}")]
    UnlistedSites(#[from] UnlistedSitesError),

    /// The section `interrupts` of a policy is outside its bounds.
    #[error("interrupts: {0}")]
    Interrupts(#[from] InterruptsError),
}

/// Which part of a [`PolicyTarget`] a policy did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMismatch {
    /// The policy names another user.
    User,
    /// The policy is for the right user and names another device, or names one while this device does not know
    /// its own.
    Device,
}

/// The user and device that a policy has to be for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyTarget<'a> {
    /// The device's user, or `None` while the device does not know it.
    pub user_id: Option<&'a str>,
    /// This device. With `None`, a policy for a single device is refused.
    pub device_id: Option<&'a str>,
}

impl PolicyTarget<'_> {
    fn check(self, policy: &PolicyBundle) -> Result<(), CryptoError> {
        let same_user = self.user_id.is_none_or(|id| id == policy.user_id);
        let same_device =
            policy.device_id.is_none() || policy.device_id.as_deref() == self.device_id;
        let mismatch = match (same_user, same_device) {
            (true, true) => return Ok(()),
            (false, _) => TargetMismatch::User,
            (true, false) => TargetMismatch::Device,
        };
        Err(CryptoError::PolicyForAnotherTarget {
            user_id: policy.user_id.clone(),
            device_id: policy.device_id.clone(),
            mismatch,
        })
    }
}

/// Moderator Ed25519 public verification key pinned on enrolled devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorPublicKey {
    verifying_key: VerifyingKey,
    key_id: String,
}

impl ModeratorPublicKey {
    /// Construct a [`ModeratorPublicKey`] from raw 32-byte Ed25519 public key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the bytes do not encode a valid Ed25519 point, or encode
    /// a weak one. `verify_strict` accepts no signature under a weak key, so such a key must not be
    /// registered or pinned.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let verifying_key =
            VerifyingKey::from_bytes(bytes).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        if verifying_key.is_weak() {
            return Err(CryptoError::InvalidKey("weak public key".to_owned()));
        }
        let key_id = derive_key_id(verifying_key.as_bytes());
        Ok(Self {
            verifying_key,
            key_id,
        })
    }

    /// Decode a base64url (unpadded) Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidBase64`] or [`CryptoError::InvalidKey`] if invalid.
    pub fn from_base64url(encoded: &str) -> Result<Self, CryptoError> {
        let raw = URL_SAFE_NO_PAD.decode(encoded.trim())?;
        let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            CryptoError::InvalidKey(format!("expected 32 public key bytes, got {}", v.len()))
        })?;
        Self::from_bytes(&bytes)
    }

    /// Encode this public key as unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.verifying_key.as_bytes())
    }

    /// Deterministic identifier (`modkey_<16-char base64url hash prefix>`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Raw 32-byte Ed25519 public key bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }
}

/// Moderator Ed25519 signing keypair (`mod_sign_sk` / `mod_sign_pk`).
#[derive(Debug, Clone)]
pub struct ModeratorKeypair {
    signing_key: SigningKey,
    public_key: ModeratorPublicKey,
}

impl ModeratorKeypair {
    /// Generate a fresh Ed25519 moderator keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let verifying_key = signing_key.verifying_key();
        let key_id = derive_key_id(verifying_key.as_bytes());
        Self {
            signing_key,
            public_key: ModeratorPublicKey {
                verifying_key,
                key_id,
            },
        }
    }

    /// Reconstruct a [`ModeratorKeypair`] from a 32-byte Ed25519 secret seed.
    #[must_use]
    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        let key_id = derive_key_id(verifying_key.as_bytes());
        Self {
            signing_key,
            public_key: ModeratorPublicKey {
                verifying_key,
                key_id,
            },
        }
    }

    /// Decode a base64url (unpadded) 32-byte Ed25519 secret seed.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidBase64`] or [`CryptoError::InvalidKey`] if invalid.
    pub fn from_secret_base64url(encoded: &str) -> Result<Self, CryptoError> {
        let raw = URL_SAFE_NO_PAD.decode(encoded.trim())?;
        let seed: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            CryptoError::InvalidKey(format!("expected 32 secret key bytes, got {}", v.len()))
        })?;
        Ok(Self::from_secret_bytes(&seed))
    }

    pub(crate) fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Encode the 32-byte secret seed as unpadded base64url.
    #[must_use]
    pub fn secret_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.to_bytes())
    }

    /// Borrow the corresponding [`ModeratorPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &ModeratorPublicKey {
        &self.public_key
    }

    /// Deterministic key identifier matching [`ModeratorPublicKey::key_id`].
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.public_key.key_id()
    }
}

/// Signed envelope carrying a canonical JCS JSON payload and its Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    /// Deterministic RFC 8785 JCS JSON payload string.
    pub payload_jcs: String,
    /// Moderator signing key identifier.
    pub moderator_key_id: String,
    /// Unpadded base64url-encoded 64-byte Ed25519 signature.
    pub signature_ed25519: String,
}

/// Result of cryptographically verifying a signed policy envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedPolicy {
    /// Parsed policy bundle.
    pub policy: PolicyBundle,
    /// Lowercase hex SHA-256 digest of `payload_jcs`.
    pub payload_sha256_hex: String,
    /// Moderator key ID that signed this bundle.
    pub moderator_key_id: String,
}

/// Result of cryptographically verifying a signed [`UnlockGrant`] envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    /// Parsed unlock grant.
    pub grant: UnlockGrant,
    /// Lowercase hex SHA-256 digest of `payload_jcs`.
    pub payload_sha256_hex: String,
    /// Moderator key ID that signed this grant.
    pub moderator_key_id: String,
}

/// Canonicalize and sign a [`PolicyBundle`], under [`POLICY_V2_DOMAIN_PREFIX`] if it has `unlisted_sites` and under
/// [`POLICY_DOMAIN_PREFIX`] if not.
///
/// # Errors
///
/// Returns [`CryptoError::Jcs`] if canonicalization fails.
pub fn sign_policy(
    policy: &PolicyBundle,
    keypair: &ModeratorKeypair,
) -> Result<SignedEnvelope, CryptoError> {
    let payload_jcs = to_canonical_string(policy)?;
    let prefix = if policy.unlisted_sites.is_some() {
        POLICY_V2_DOMAIN_PREFIX
    } else {
        POLICY_DOMAIN_PREFIX
    };
    let sig_b64 = sign_domain_separated(prefix, &payload_jcs, keypair);
    Ok(SignedEnvelope {
        payload_jcs,
        moderator_key_id: keypair.key_id().to_owned(),
        signature_ed25519: sig_b64,
    })
}

/// Verify a signed policy envelope against a pinned [`ModeratorPublicKey`], for a caller that cannot enforce
/// `unlisted_sites`. Only the Linux daemon can.
///
/// Checks canonical JCS integrity, `moderator_key_id`, and strict Ed25519 signature over
/// `"exokomodo-vigil:policy:v1\n" || SHA256(payload_jcs)`.
///
/// # Errors
///
/// Returns [`CryptoError`] if the key ID mismatches, the payload is non-canonical or invalid JSON,
/// the Ed25519 signature fails verification, `interrupts` is outside its bounds, or the policy has `unlisted_sites`,
/// however it is signed.
pub fn verify_policy(
    envelope: &SignedEnvelope,
    public_key: &ModeratorPublicKey,
) -> Result<VerifiedPolicy, CryptoError> {
    let verified = verify_policy_with_unlisted_sites(envelope, public_key)?;
    refuse_unlisted_sites(&verified.policy)?;
    Ok(verified)
}

/// Refuse a policy that has `unlisted_sites`, for a caller that cannot enforce it and would allow every site instead.
///
/// # Errors
///
/// Returns [`CryptoError::UnlistedSitesNotEnforced`] if the policy has the section.
pub const fn refuse_unlisted_sites(policy: &PolicyBundle) -> Result<(), CryptoError> {
    if policy.unlisted_sites.is_some() {
        return Err(CryptoError::UnlistedSitesNotEnforced);
    }
    Ok(())
}

/// Refuse a policy that has ended at `trusted_now` or has not begun. A device checks this before it puts a policy in
/// force, and the server before it lets a device use up an enrollment token.
///
/// # Errors
///
/// Returns [`CryptoError::PolicyExpiredOrNotYetValid`] if `trusted_now` is outside `[not_before, expires_at]`.
pub const fn check_policy_validity(
    policy: &PolicyBundle,
    trusted_now: u64,
) -> Result<(), CryptoError> {
    if trusted_now < policy.not_before || trusted_now > policy.expires_at {
        return Err(CryptoError::PolicyExpiredOrNotYetValid {
            not_before: policy.not_before,
            expires_at: policy.expires_at,
            trusted_now,
        });
    }
    Ok(())
}

/// Verify a signed policy envelope like [`verify_policy`], for a caller that enforces `unlisted_sites`.
///
/// A policy with the section has to be signed under [`POLICY_V2_DOMAIN_PREFIX`] and one without it under
/// [`POLICY_DOMAIN_PREFIX`], so that nobody can pass one off as the other. The bounds of the section are checked too, and
/// those of `interrupts`.
///
/// # Errors
///
/// Returns [`CryptoError`] as [`verify_policy`] does, [`CryptoError::PolicyFormatMismatch`] if the prefix does not fit
/// the content, and [`CryptoError::UnlistedSites`] or [`CryptoError::Interrupts`] if that section is outside its bounds.
pub fn verify_policy_with_unlisted_sites(
    envelope: &SignedEnvelope,
    public_key: &ModeratorPublicKey,
) -> Result<VerifiedPolicy, CryptoError> {
    // The payload says which of the two it is, but it is not read before its signature is checked.
    let (digest, signed_as_v2) =
        match verify_envelope_signature(envelope, POLICY_DOMAIN_PREFIX, public_key) {
            Err(CryptoError::InvalidSignature) => (
                verify_envelope_signature(envelope, POLICY_V2_DOMAIN_PREFIX, public_key)?,
                true,
            ),
            checked => (checked?, false),
        };
    let policy: PolicyBundle = serde_json::from_str(&envelope.payload_jcs)?;
    if policy.unlisted_sites.is_some() != signed_as_v2 {
        return Err(CryptoError::PolicyFormatMismatch);
    }
    check_unlisted_sites(&policy, envelope.payload_jcs.len())?;
    policy
        .interrupts
        .as_ref()
        .map_or(Ok(()), check_interrupts)?;
    Ok(VerifiedPolicy {
        policy,
        payload_sha256_hex: hex_encode(&digest),
        moderator_key_id: envelope.moderator_key_id.clone(),
    })
}

/// Canonicalize and sign an [`UnlockGrant`] with `"exokomodo-vigil:grant:v1\n"` domain separation.
///
/// # Errors
///
/// Returns [`CryptoError::Jcs`] if canonicalization fails.
pub fn sign_grant(
    grant: &UnlockGrant,
    keypair: &ModeratorKeypair,
) -> Result<SignedEnvelope, CryptoError> {
    let payload_jcs = to_canonical_string(grant)?;
    let sig_b64 = sign_domain_separated(GRANT_DOMAIN_PREFIX, &payload_jcs, keypair);
    Ok(SignedEnvelope {
        payload_jcs,
        moderator_key_id: keypair.key_id().to_owned(),
        signature_ed25519: sig_b64,
    })
}

/// Verify a signed [`UnlockGrant`] envelope against a pinned [`ModeratorPublicKey`].
///
/// Checks canonical JCS integrity, `moderator_key_id`, and strict Ed25519 signature over
/// `"exokomodo-vigil:grant:v1\n" || SHA256(payload_jcs)`.
///
/// # Errors
///
/// Returns [`CryptoError`] if the key ID mismatches, the payload is non-canonical or invalid JSON,
/// or the Ed25519 signature fails verification.
pub fn verify_grant(
    envelope: &SignedEnvelope,
    public_key: &ModeratorPublicKey,
) -> Result<VerifiedGrant, CryptoError> {
    let digest = verify_envelope_signature(envelope, GRANT_DOMAIN_PREFIX, public_key)?;
    let grant: UnlockGrant = serde_json::from_str(&envelope.payload_jcs)?;
    Ok(VerifiedGrant {
        grant,
        payload_sha256_hex: hex_encode(&digest),
        moderator_key_id: envelope.moderator_key_id.clone(),
    })
}

/// Persisted monotonic anti-rollback state for applied policies on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyVersionGuard {
    last_applied_version: u64,
    last_applied_sha256: Option<String>,
}

impl PolicyVersionGuard {
    /// Create a guard initialized with persisted device state.
    #[must_use]
    pub const fn new(last_applied_version: u64, last_applied_sha256: Option<String>) -> Self {
        Self {
            last_applied_version,
            last_applied_sha256,
        }
    }

    /// Returns the highest applied `policy_version`.
    #[must_use]
    pub const fn last_applied_version(&self) -> u64 {
        self.last_applied_version
    }

    /// Returns the SHA-256 hex digest of the last applied policy, if any.
    #[must_use]
    pub fn last_applied_sha256(&self) -> Option<&str> {
        self.last_applied_sha256.as_deref()
    }

    /// Check monotonic `policy_version` against an already-verified policy without mutating state.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRollbackError`] if `incoming.policy.policy_version < last_applied_version`.
    pub const fn check_monotonic(&self, incoming_version: u64) -> Result<(), PolicyRollbackError> {
        if incoming_version < self.last_applied_version {
            return Err(PolicyRollbackError {
                incoming_version,
                last_applied_version: self.last_applied_version,
            });
        }
        Ok(())
    }

    /// Verify a signed policy envelope, check that it is for `target`, enforce monotonic anti-rollback
    /// and optional validity-window checks, and advance persisted state on success.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::PolicyForAnotherTarget`] if the policy names another user or device,
    /// [`CryptoError::PolicyRollback`] on version downgrade,
    /// [`CryptoError::PolicyVersionConflict`] if the same version carries a different digest,
    /// [`CryptoError::PolicyExpiredOrNotYetValid`] if `trusted_now` is outside `[not_before, expires_at]`,
    /// or signature/canonicalization errors.
    pub fn verify_and_apply(
        &mut self,
        envelope: &SignedEnvelope,
        public_key: &ModeratorPublicKey,
        target: PolicyTarget<'_>,
        trusted_now: Option<u64>,
    ) -> Result<VerifiedPolicy, CryptoError> {
        self.apply(verify_policy(envelope, public_key)?, target, trusted_now)
    }

    /// The same as [`Self::verify_and_apply`], for a caller that enforces `unlisted_sites`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] as [`Self::verify_and_apply`] and [`verify_policy_with_unlisted_sites`] do.
    pub fn verify_and_apply_with_unlisted_sites(
        &mut self,
        envelope: &SignedEnvelope,
        public_key: &ModeratorPublicKey,
        target: PolicyTarget<'_>,
        trusted_now: Option<u64>,
    ) -> Result<VerifiedPolicy, CryptoError> {
        let verified = verify_policy_with_unlisted_sites(envelope, public_key)?;
        self.apply(verified, target, trusted_now)
    }

    fn apply(
        &mut self,
        verified: VerifiedPolicy,
        target: PolicyTarget<'_>,
        trusted_now: Option<u64>,
    ) -> Result<VerifiedPolicy, CryptoError> {
        target.check(&verified.policy)?;
        let incoming_ver = verified.policy.policy_version;

        self.check_monotonic(incoming_ver)?;

        if incoming_ver == self.last_applied_version
            && let Some(ref existing_hash) = self.last_applied_sha256
            && existing_hash != &verified.payload_sha256_hex
        {
            return Err(CryptoError::PolicyVersionConflict {
                version: incoming_ver,
            });
        }

        if let Some(now) = trusted_now {
            check_policy_validity(&verified.policy, now)?;
        }

        self.last_applied_version = incoming_ver;
        self.last_applied_sha256 = Some(verified.payload_sha256_hex.clone());
        Ok(verified)
    }
}

fn derive_key_id(public_key_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    format!("modkey_{}", URL_SAFE_NO_PAD.encode(&digest[..12]))
}

pub(crate) fn sign_domain_separated(
    domain_prefix: &[u8],
    payload_jcs: &str,
    keypair: &ModeratorKeypair,
) -> String {
    let message = build_signing_message(domain_prefix, payload_jcs);
    let sig: Signature = keypair.signing_key.sign(&message);
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

fn verify_envelope_signature(
    envelope: &SignedEnvelope,
    domain_prefix: &[u8],
    public_key: &ModeratorPublicKey,
) -> Result<[u8; 32], CryptoError> {
    if envelope.moderator_key_id != public_key.key_id() {
        return Err(CryptoError::KeyIdMismatch {
            envelope_key_id: envelope.moderator_key_id.clone(),
            expected_key_id: public_key.key_id().to_owned(),
        });
    }

    verify_payload_signature(
        &envelope.payload_jcs,
        &envelope.signature_ed25519,
        domain_prefix,
        public_key,
    )
}

/// Check that `payload_jcs` is canonical and that `public_key` signed it under `domain_prefix`. Returns its
/// digest.
pub(crate) fn verify_payload_signature(
    payload_jcs: &str,
    signature_ed25519: &str,
    domain_prefix: &[u8],
    public_key: &ModeratorPublicKey,
) -> Result<[u8; 32], CryptoError> {
    // Ensure payload_jcs is canonical RFC 8785 JSON before trusting signature or deserializing.
    let canonical = canonicalize_json_str(payload_jcs)?;
    if canonical != payload_jcs {
        return Err(CryptoError::NonCanonicalPayload);
    }

    let sig_bytes = URL_SAFE_NO_PAD.decode(signature_ed25519.trim())?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_array);

    public_key
        .verifying_key
        .verify_strict(
            &build_signing_message(domain_prefix, payload_jcs),
            &signature,
        )
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok(Sha256::digest(payload_jcs.as_bytes()).into())
}

pub(crate) fn build_signing_message(domain_prefix: &[u8], payload_jcs: &str) -> Vec<u8> {
    let digest = Sha256::digest(payload_jcs.as_bytes());
    let mut message = Vec::with_capacity(domain_prefix.len() + digest.len());
    message.extend_from_slice(domain_prefix);
    message.extend_from_slice(&digest);
    message
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        AntiBypassConfig, AppsConfig, CategoriesConfig, DomainsConfig, EnforcementConfig,
        GrantScope, KeywordsConfig, LocalAiConfig, SafeSearchConfig,
    };

    const TARGET: PolicyTarget<'static> = PolicyTarget {
        user_id: Some("usr_01TEST"),
        device_id: Some("dev_01TEST"),
    };

    fn make_policy(version: u64) -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: format!("pol_v{version}"),
            policy_version: version,
            user_id: "usr_01TEST".to_owned(),
            device_id: Some("dev_01TEST".to_owned()),
            issued_at: 1_797_532_800,
            not_before: 1_797_532_800,
            expires_at: 1_800_124_800,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig::default(),
            domains: DomainsConfig {
                allow: vec!["docs.rs".to_owned()],
                deny: vec!["bad.example.test".to_owned()],
            },
            apps: AppsConfig::default(),
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
        }
    }

    fn make_grant() -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_01TEST".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowDomain("blocked-docs.example.com".to_owned()),
            reason: "Work debugging".to_owned(),
            not_before: 1_797_532_800,
            expires_at: 1_797_536_400,
            single_use: false,
        }
    }

    #[test]
    fn sign_and_verify_policy_round_trip() {
        let keypair = ModeratorKeypair::generate();
        let policy = make_policy(42);
        let envelope = sign_policy(&policy, &keypair).expect("sign policy");

        let verified = verify_policy(&envelope, keypair.public_key()).expect("verify policy");
        assert_eq!(verified.policy, policy);
        assert_eq!(verified.moderator_key_id, keypair.key_id());
        assert_eq!(verified.payload_sha256_hex.len(), 64);
    }

    #[test]
    fn tampered_payload_or_wrong_key_fails_verification() {
        let keypair = ModeratorKeypair::generate();
        let other_keypair = ModeratorKeypair::generate();
        let policy = make_policy(1);
        let envelope = sign_policy(&policy, &keypair).expect("sign policy");

        // Wrong keypair rejected with KeyIdMismatch.
        assert!(matches!(
            verify_policy(&envelope, other_keypair.public_key()),
            Err(CryptoError::KeyIdMismatch { .. })
        ));

        // Tampered payload rejected with InvalidSignature.
        let mut tampered = envelope.clone();
        tampered.payload_jcs = tampered
            .payload_jcs
            .replace("bad.example.test", "ok.example.test");
        assert!(matches!(
            verify_policy(&tampered, keypair.public_key()),
            Err(CryptoError::InvalidSignature)
        ));

        // Non-canonical whitespace rejected with NonCanonicalPayload.
        let mut non_canonical = envelope;
        non_canonical.payload_jcs = format!(" {}", non_canonical.payload_jcs);
        assert!(matches!(
            verify_policy(&non_canonical, keypair.public_key()),
            Err(CryptoError::NonCanonicalPayload)
        ));
    }

    #[test]
    fn domain_separation_prevents_cross_type_replay() {
        let keypair = ModeratorKeypair::generate();
        let grant = make_grant();
        let grant_env = sign_grant(&grant, &keypair).expect("sign grant");

        // Verifying as a grant succeeds.
        let verified = verify_grant(&grant_env, keypair.public_key()).expect("verify grant");
        assert_eq!(verified.grant, grant);

        // Even if the raw signature is checked under POLICY_DOMAIN_PREFIX, domain separation fails.
        assert!(matches!(
            verify_envelope_signature(&grant_env, POLICY_DOMAIN_PREFIX, keypair.public_key()),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn monotonic_anti_rollback_rejects_downgrade_and_conflicting_replays() {
        let keypair = ModeratorKeypair::generate();
        let mut guard = PolicyVersionGuard::default();

        let env_v1 = sign_policy(&make_policy(1), &keypair).expect("sign v1");
        let env_v5 = sign_policy(&make_policy(5), &keypair).expect("sign v5");

        let v5 = guard
            .verify_and_apply(&env_v5, keypair.public_key(), TARGET, Some(1_797_533_000))
            .expect("apply v5");
        assert_eq!(v5.policy.policy_version, 5);
        assert_eq!(guard.last_applied_version(), 5);

        // Downgrade to older signed v1 must fail with PolicyRollbackError.
        let err = guard
            .verify_and_apply(&env_v1, keypair.public_key(), TARGET, Some(1_797_533_000))
            .expect_err("rollback must be rejected");
        assert!(matches!(
            err,
            CryptoError::PolicyRollback(PolicyRollbackError {
                incoming_version: 1,
                last_applied_version: 5,
            })
        ));

        // Re-applying the exact same v5 envelope is idempotent.
        guard
            .verify_and_apply(&env_v5, keypair.public_key(), TARGET, Some(1_797_533_000))
            .expect("idempotent v5 reapply");

        // A modified policy reusing v5 must be rejected as a conflict.
        let mut modified_v5 = make_policy(5);
        modified_v5.domains.deny.clear();
        let env_v5_conflict = sign_policy(&modified_v5, &keypair).expect("sign conflicting v5");
        assert!(matches!(
            guard.verify_and_apply(
                &env_v5_conflict,
                keypair.public_key(),
                TARGET,
                Some(1_797_533_000)
            ),
            Err(CryptoError::PolicyVersionConflict { version: 5 })
        ));
    }

    #[test]
    fn a_policy_is_applied_only_by_the_device_it_names() {
        let keypair = ModeratorKeypair::generate();
        let mine = make_policy(7);
        let user = mine.user_id.clone();
        let for_device = |device: Option<&str>| PolicyBundle {
            device_id: device.map(str::to_owned),
            ..mine.clone()
        };
        let apply = |policy: &PolicyBundle, user_id, device_id| {
            let mut guard = PolicyVersionGuard::default();
            let envelope = sign_policy(policy, &keypair).expect("sign");
            let target = PolicyTarget { user_id, device_id };
            let result = guard.verify_and_apply(&envelope, keypair.public_key(), target, None);
            // A refused policy must not raise the version floor.
            let floor = guard.last_applied_version();
            match result {
                Ok(_) => {
                    assert_eq!(floor, 7);
                    None
                }
                Err(CryptoError::PolicyForAnotherTarget { mismatch, .. }) => {
                    assert_eq!(floor, 0);
                    Some(mismatch)
                }
                Err(err) => panic!("unexpected refusal: {err}"),
            }
        };
        let user = user.as_str();
        let (by_user, by_device) = (Some(TargetMismatch::User), Some(TargetMismatch::Device));
        for (policy_device, user_id, device_id, refused) in [
            (Some("dev_a"), Some(user), Some("dev_a"), None),
            (None, Some(user), Some("dev_a"), None),
            (None, None, Some("dev_a"), None),
            (None, Some(user), None, None),
            (Some("dev_b"), Some(user), Some("dev_a"), by_device),
            (Some("dev_b"), None, Some("dev_a"), by_device),
            (Some("dev_b"), Some(user), None, by_device),
            (Some("dev_a"), Some("usr_other"), Some("dev_a"), by_user),
            (None, Some("usr_other"), Some("dev_a"), by_user),
            (Some("dev_b"), Some("usr_other"), Some("dev_a"), by_user),
        ] {
            let policy = for_device(policy_device);
            assert_eq!(
                apply(&policy, user_id, device_id),
                refused,
                "{policy_device:?} {user_id:?} {device_id:?}"
            );
        }
    }

    #[test]
    fn keypair_base64url_round_trip() {
        let kp = ModeratorKeypair::generate();
        let sk_b64 = kp.secret_base64url();
        let pk_b64 = kp.public_key().to_base64url();

        let restored_kp = ModeratorKeypair::from_secret_base64url(&sk_b64).expect("restore kp");
        let restored_pk = ModeratorPublicKey::from_base64url(&pk_b64).expect("restore pk");

        assert_eq!(kp.key_id(), restored_kp.key_id());
        assert_eq!(kp.public_key(), &restored_pk);
    }

    #[test]
    fn weak_public_key_is_refused() {
        let valid = ModeratorKeypair::generate().public_key().to_bytes();
        // All zeros encodes a point of small order.
        let weak = valid.map(|_| u8::default());

        assert!(ModeratorPublicKey::from_bytes(&valid).is_ok());
        assert!(matches!(
            ModeratorPublicKey::from_bytes(&weak),
            Err(CryptoError::InvalidKey(_))
        ));
    }

    // Known-answer vectors. Keys, policies and grants made by released versions depend on these
    // bytes: if a vector changes, compatibility is broken. Do not update the expected value.

    const KAT_SEED: [u8; 32] = [0x11; 32];
    const KAT_POLICY_JCS: &str = r#"{"anti_bypass":{"allowed_vpn_endpoints":[],"block_doh_endpoints":true,"block_icloud_private_relay":true,"block_third_party_dns":true,"block_unauthorized_vpn":true},"apps":{"deny":[],"schedules":[]},"categories":{"deny":[]},"device_id":"dev_01TEST","domains":{"allow":["docs.rs"],"deny":["bad.example.test"]},"enforcement":{"block_quic_for_monitored":true,"fail_closed_on_clock_tamper":true,"heartbeat_grace_sec":14400,"heartbeat_interval_sec":900,"min_protection_tier":"TIER_2_HARDENED","strip_ech_records":true},"expires_at":1800124800,"issued_at":1797532800,"keywords":{"search_query_deny_lists":[],"url_path_deny":[]},"local_ai":{"confidence_threshold":0.88,"consecutive_frames":2,"enabled":false,"extra_excluded_apps":[],"mode":"metadata_only","monitored_app_categories":["browsers","social"],"sample_interval_ms":5000},"not_before":1797532800,"policy_id":"pol_v42","policy_version":42,"safesearch":{"bing":"strict","duckduckgo":"strict","google":"strict","youtube":"moderate"},"schema_version":1,"user_id":"usr_01TEST"}"#;
    const KAT_GRANT_JCS: &str = r#"{"device_id":"dev_01TEST","expires_at":1797536400,"grant_id":"grt_01TEST","issued_by_moderator_id":"mod_01TEST","not_before":1797532800,"reason":"Work debugging","scope":{"type":"allow_domain","value":"blocked-docs.example.com"},"single_use":false}"#;

    fn kat_envelope(payload_jcs: &str, signature: &str) -> SignedEnvelope {
        SignedEnvelope {
            payload_jcs: payload_jcs.to_owned(),
            moderator_key_id: "modkey_ELpoLIrRNROXHotW".to_owned(),
            signature_ed25519: signature.to_owned(),
        }
    }

    #[test]
    fn known_answer_moderator_key_from_seed() {
        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        assert_eq!(
            keypair.public_key().to_base64url(),
            "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"
        );
        assert_eq!(keypair.key_id(), "modkey_ELpoLIrRNROXHotW");
        assert_eq!(
            keypair.secret_base64url(),
            "ERERERERERERERERERERERERERERERERERERERERERE"
        );
    }

    #[test]
    fn known_answer_signed_policy() {
        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let stored = kat_envelope(
            KAT_POLICY_JCS,
            "PrPorDapL2re7S1mHyxkrEPrxvbpjwUuJ119lzDUcybuTnI-tyOrYLgKHsLfxq8gk1tgyVas4TaXFoXBimmuAA",
        );

        let verified = verify_policy(&stored, keypair.public_key()).expect("verify stored policy");
        assert_eq!(
            verified.payload_sha256_hex,
            "30560884efd39412db04033d78f07442c66ef906928fb8443a0b5c7da7a00861"
        );
        assert_eq!(
            sign_policy(&verified.policy, &keypair).expect("sign policy"),
            stored
        );
    }

    #[test]
    fn known_answer_signed_grant() {
        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let stored = kat_envelope(
            KAT_GRANT_JCS,
            "EEgDOPwYbtRi2Zh0hGY6SZ-QhZ3qMKt6GSEH1rQASCVGE99uNZyT0CEG8auT9jiudqeItYgEHbDLvvZ3vNv_AA",
        );

        let verified = verify_grant(&stored, keypair.public_key()).expect("verify stored grant");
        assert_eq!(
            verified.payload_sha256_hex,
            "1e97febaed68945d48f5271318497d61420670d82a3a0814be295ee129929ed6"
        );
        assert_eq!(
            sign_grant(&verified.grant, &keypair).expect("sign grant"),
            stored
        );
    }

    #[test]
    fn a_policy_signed_before_app_limits_existed_still_verifies() {
        // The payload as a build without `apps.limits` wrote it.
        let payload_jcs = crate::jcs::canonicalize_json_str(
            r#"{"apps":{"deny":["com.example.torbrowser"],"schedules":[]},"expires_at":1800124800,
               "issued_at":1797532800,"not_before":1797532800,"policy_id":"pol_old","policy_version":3,
               "schema_version":1,"user_id":"usr_old"}"#,
        )
        .expect("canonical");
        let keypair = ModeratorKeypair::generate();
        let envelope = SignedEnvelope {
            signature_ed25519: sign_domain_separated(POLICY_DOMAIN_PREFIX, &payload_jcs, &keypair),
            payload_jcs,
            moderator_key_id: keypair.key_id().to_owned(),
        };
        let verified = verify_policy(&envelope, keypair.public_key()).expect("verify old policy");
        assert_eq!(verified.policy.apps.limits, []);
        assert_eq!(verified.policy.apps.deny, ["com.example.torbrowser"]);

        // A policy without limits is written exactly as before, so its hash does not change.
        let rewritten = to_canonical_string(&verified.policy).expect("canonical");
        assert!(!rewritten.contains("limits"), "{rewritten}");
    }

    #[test]
    fn the_switches_for_media_search_are_signed_and_leave_a_policy_without_them_alone() {
        // The section as a build without the switches reads it.
        #[derive(serde::Deserialize)]
        struct OldSafeSearch {
            google: crate::policy::SafeSearchLevel,
        }
        #[derive(serde::Deserialize)]
        struct OldPolicy {
            safesearch: OldSafeSearch,
        }

        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let old: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("old policy");
        assert!(!old.safesearch.block_image_search && !old.safesearch.block_video_search);
        assert_eq!(
            to_canonical_string(&old).expect("canonical"),
            KAT_POLICY_JCS
        );

        let mut policy = old;
        policy.safesearch.block_image_search = true;
        let signed = sign_policy(&policy, &keypair).expect("sign");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);
        let as_before: OldPolicy = serde_json::from_str(&signed.payload_jcs).expect("old reader");
        assert_eq!(as_before.safesearch.google, policy.safesearch.google);

        let changed = signed.payload_jcs.replace(
            r#""block_image_search":true"#,
            r#""block_image_search":false"#,
        );
        assert_ne!(changed, signed.payload_jcs);
        let tampered = SignedEnvelope {
            payload_jcs: changed,
            ..signed
        };
        assert!(matches!(
            verify_policy(&tampered, keypair.public_key()),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn whether_a_limit_includes_websites_is_signed_and_an_old_reader_ignores_it() {
        // A limit as a build without the field reads it.
        #[derive(serde::Deserialize)]
        struct OldLimit {
            daily_budget_minutes: Option<u32>,
        }

        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let kind = crate::profiles::StarterProfileKind::Focus;
        let policy = crate::profiles::build_starter_policy(kind, "pol", "usr", None, 0, 1);
        let signed = sign_policy(&policy, &keypair).expect("sign");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);
        let payload: serde_json::Value = serde_json::from_str(&signed.payload_jcs).expect("json");
        let limit = &payload["apps"]["limits"][0];
        assert_eq!(limit["include_websites"], true);
        let old: OldLimit = serde_json::from_value(limit.clone()).expect("old reader");
        assert_eq!(old.daily_budget_minutes, Some(90));

        let field = r#""include_websites":true"#;
        assert!(signed.payload_jcs.contains(field));
        let tampered = SignedEnvelope {
            payload_jcs: signed
                .payload_jcs
                .replace(field, r#""include_websites":false"#),
            ..signed
        };
        assert!(matches!(
            verify_policy(&tampered, keypair.public_key()),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn sites_left_out_of_content_analysis_are_signed_and_leave_a_policy_without_them_alone() {
        // The section as a build without the field reads it.
        #[derive(serde::Deserialize)]
        struct OldLocalAi {
            enabled: bool,
            extra_excluded_apps: Vec<String>,
        }
        #[derive(serde::Deserialize)]
        struct OldPolicy {
            local_ai: OldLocalAi,
        }
        // `KAT_POLICY_JCS` with the field, as every later version has to write and sign it.
        const FIELD: &str = r#""excluded_sites":["forum.example.com","example.org"],"#;
        const SIGNATURE: &str = "31DiBaSeWn9agEyyZSxqaIgqf7LiOx6JE9_uJm7nQ8ijayasNSdRCG0kweiBHL0FdJuKpMShYEasKgScSkaRBg";

        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let old: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("old policy");
        assert_eq!(old.local_ai.excluded_sites, [""; 0]);
        assert_eq!(
            to_canonical_string(&old).expect("canonical"),
            KAT_POLICY_JCS
        );

        let mut policy = old;
        policy.local_ai.excluded_sites = ["forum.example.com", "example.org"]
            .map(str::to_owned)
            .into();
        let signed = sign_policy(&policy, &keypair).expect("sign");
        let after = r#""extra_excluded_apps""#;
        let expected = KAT_POLICY_JCS.replace(after, &format!("{FIELD}{after}"));
        assert_eq!(signed, kat_envelope(&expected, SIGNATURE));
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);

        // An old device checks the same bytes under the same prefix, and then reads only what it knows.
        verify_envelope_signature(&signed, POLICY_DOMAIN_PREFIX, keypair.public_key())
            .expect("an old device accepts the signature");
        let as_before: OldPolicy = serde_json::from_str(&signed.payload_jcs).expect("old reader");
        assert!(!as_before.local_ai.enabled);
        assert_eq!(as_before.local_ai.extra_excluded_apps, [""; 0]);

        for changed in [
            signed.payload_jcs.replace(FIELD, ""),
            signed
                .payload_jcs
                .replace("forum.example.com", "other.example.com"),
        ] {
            assert_ne!(changed, signed.payload_jcs);
            let tampered = SignedEnvelope {
                payload_jcs: changed,
                ..signed.clone()
            };
            assert!(matches!(
                verify_policy(&tampered, keypair.public_key()),
                Err(CryptoError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn a_device_does_not_refuse_a_signed_policy_for_the_names_of_excluded_sites() {
        // A later version may refuse to sign a name that this one signed, and the device has to keep its rules.
        let keypair = ModeratorKeypair::generate();
        let mut policy: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("policy");
        policy.local_ai.excluded_sites = vec!["not a site".to_owned()];
        assert!(crate::check_policy_limits(&policy).is_err());
        let signed = sign_policy(&policy, &keypair).expect("sign");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);
    }

    #[test]
    fn the_wait_before_leaving_alone_is_signed_and_never_shorter_than_14_days() {
        // `KAT_POLICY_JCS` with the field, as every later version has to write and sign it. A device does not refuse
        // the values that nobody may sign, because it would lose every other rule. It counts the nearest limit.
        const SIGNED: [(u64, u64, &str); 4] = [
            (
                21,
                21,
                "J5x8WQSKAp7qE-un_iKSS3TJAGugdNUy4mJrjHQ07gw-r9p6R9Yz9va_TT7oEJy6Hy3zYdu_nRRUluQoWRI1Ag",
            ),
            (
                0,
                14,
                "CBGpco9IRzgv7gNojgDhfC4Kj1PfPlIMBSW71ZrbZLuoSTfOkxyQdBFm5-HYNuqppz8-L8aRi7oMJtttvMhGAg",
            ),
            (
                13,
                14,
                "6d_oz-ctIQkPf3aU9Ww5s4q2Z1vYTCwb0bCBZuY1LTRqxuICoebJTPXqNsvPHJJasPXVhAEassjhROV9qPANCg",
            ),
            (
                31,
                31,
                "x0SSugqEcWN_8upp2o8JkoyNWWR_ezf36eB1Wby6s7LtHWS7UKcf3-wmKhNiZZxtubnCdzkqXccSkavodx6AAA",
            ),
        ];
        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        // `known_answer_signed_policy` holds the signature of the policy without the field.
        let old: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("old policy");
        assert_eq!(old.exit_wait_days, None);
        assert_eq!(old.solo_exit_enabled, None);
        assert_eq!(old.solo_exit_without_server, None);
        assert_eq!(crate::exit_wait_secs(old.exit_wait_days), 14 * 86_400);
        assert_eq!(
            to_canonical_string(&old).expect("canonical"),
            KAT_POLICY_JCS
        );

        for (days, counted, signature) in SIGNED {
            let field = format!(r#""exit_wait_days":{days},"#);
            let policy = PolicyBundle {
                exit_wait_days: Some(days),
                ..old.clone()
            };
            let signed = sign_policy(&policy, &keypair).expect("sign");
            let after = r#""expires_at""#;
            let expected = KAT_POLICY_JCS.replacen(after, &format!("{field}{after}"), 1);
            assert_eq!(signed, kat_envelope(&expected, signature));
            let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
            assert_eq!(verified.policy, policy);
            assert_eq!(
                crate::exit_wait_secs(verified.policy.exit_wait_days),
                counted * 86_400
            );
            assert_eq!(
                crate::check_policy_limits(&policy).is_ok(),
                days == counted,
                "{days}"
            );

            // An old device checks the same bytes under the same prefix, and then ignores the field.
            verify_envelope_signature(&signed, POLICY_DOMAIN_PREFIX, keypair.public_key())
                .expect("an old device accepts the signature");
            for changed in ["", r#""exit_wait_days":14,"#] {
                let tampered = SignedEnvelope {
                    payload_jcs: signed.payload_jcs.replace(&field, changed),
                    ..signed.clone()
                };
                assert!(matches!(
                    verify_policy(&tampered, keypair.public_key()),
                    Err(CryptoError::InvalidSignature)
                ));
            }
        }

        // `null` is no value. What is no number of days is no policy, so a device keeps the rules that it has.
        let with = |value: &str| {
            let after = r#""expires_at""#;
            let field = format!(r#""exit_wait_days":{value},{after}"#);
            serde_json::from_str::<PolicyBundle>(&KAT_POLICY_JCS.replacen(after, &field, 1))
        };
        assert_eq!(with("null").expect("policy"), old);
        for value in ["-1", "14.5", "\"never\"", "false"] {
            assert!(with(value).is_err(), "{value}");
        }
    }

    #[test]
    fn solo_exit_enabled_and_without_server_are_signed_under_v1() {
        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let old: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("old policy");

        // Values above 365 clamp to 365 and are refused by check_policy_limits, while signing and verifying still work.
        let too_long = PolicyBundle {
            exit_wait_days: Some(366),
            ..old.clone()
        };
        assert!(crate::check_policy_limits(&too_long).is_err());
        let signed = sign_policy(&too_long, &keypair).expect("sign");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(
            crate::exit_wait_secs(verified.policy.exit_wait_days),
            365 * 86_400
        );

        // `solo_exit_enabled` and `solo_exit_without_server` are optional, signed under v1, and omitted when None.
        for (enabled, without_server, valid) in [
            (Some(false), None, true),
            (Some(true), Some(true), true),
            (Some(false), Some(true), false),
        ] {
            let configured = PolicyBundle {
                solo_exit_enabled: enabled,
                solo_exit_without_server: without_server,
                ..old.clone()
            };
            assert_eq!(crate::check_policy_limits(&configured).is_ok(), valid);
            let signed = sign_policy(&configured, &keypair).expect("sign");
            verify_envelope_signature(&signed, POLICY_DOMAIN_PREFIX, keypair.public_key())
                .expect("an old device accepts the signature");
            let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
            assert_eq!(verified.policy, configured);
            let tampered = SignedEnvelope {
                payload_jcs: signed.payload_jcs.replace("false", "true"),
                ..signed
            };
            if tampered.payload_jcs != to_canonical_string(&configured).expect("jcs") {
                assert!(matches!(
                    verify_policy(&tampered, keypair.public_key()),
                    Err(CryptoError::InvalidSignature)
                ));
            }
        }
    }

    #[test]
    fn the_prompts_on_a_blocked_page_are_signed_and_a_device_from_before_them_keeps_every_other_rule()
     {
        // `KAT_POLICY_JCS` with the section, as every later version has to write and sign it.
        const SECTION: &str = r#""interrupts":{"delay_seconds":90,"steps":["pause","ally_prompt"],"window_minutes":60},"#;
        const SIGNATURE: &str = "bmBAJGs1wG6zn2U-iXn6wZn5Za_qeXkGYibwK_eBtjesDEyAV3RbyCiMHj6aWxHwzSLvr1F1sMMASdzGcMLDCw";
        // The same with a prompt that no version knows yet.
        const LATER: &str =
            r#""interrupts":{"delay_seconds":90,"steps":["pause","breathe"],"window_minutes":60},"#;
        const LATER_SIGNATURE: &str = "q9X_2oDpgk4M6D4SjpuhKGG3-HsVsiz8_Y5DCOKzpQ_bEC6Fnaev0BpnlOfxXb3gl50dH-_oswT7YpNrAz3zAw";

        let keypair = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let old: PolicyBundle = serde_json::from_str(KAT_POLICY_JCS).expect("old policy");
        assert_eq!(old.interrupts, None);
        assert_eq!(
            to_canonical_string(&old).expect("canonical"),
            KAT_POLICY_JCS
        );

        for (section, second, signature) in [
            (SECTION, "ally_prompt", SIGNATURE),
            (LATER, "breathe", LATER_SIGNATURE),
        ] {
            let mut policy = old.clone();
            policy.interrupts = Some(crate::Interrupts {
                steps: ["pause", second].map(|name| name.to_owned().into()).into(),
                window_minutes: 60,
                delay_seconds: 90,
                words: None,
                adult_pages: None,
            });
            let signed = sign_policy(&policy, &keypair).expect("sign");
            let after = r#""issued_at""#;
            let expected = KAT_POLICY_JCS.replacen(after, &format!("{section}{after}"), 1);
            assert_eq!(signed, kat_envelope(&expected, signature));
            // The section changes no other rule here, and a prompt from a later version is no reason to refuse it.
            let verified = verify_policy(&signed, keypair.public_key())
                .expect("verify")
                .policy;
            assert_eq!(verified, policy);
            let without = PolicyBundle {
                interrupts: None,
                ..verified
            };
            assert_eq!(without, old);

            // An old device checks the same bytes under the same prefix, and then ignores the section.
            verify_envelope_signature(&signed, POLICY_DOMAIN_PREFIX, keypair.public_key())
                .expect("an old device accepts the signature");
            let mut as_before: serde_json::Value =
                serde_json::from_str(&signed.payload_jcs).expect("json");
            as_before
                .as_object_mut()
                .expect("object")
                .remove("interrupts");
            assert_eq!(
                to_canonical_string(&as_before).expect("canonical"),
                KAT_POLICY_JCS
            );

            for changed in [
                signed.payload_jcs.replace(section, ""),
                signed.payload_jcs.replace(second, "pause"),
                signed
                    .payload_jcs
                    .replace(r#""window_minutes":60"#, r#""window_minutes":5"#),
            ] {
                assert_ne!(changed, signed.payload_jcs);
                let tampered = SignedEnvelope {
                    payload_jcs: changed,
                    ..signed.clone()
                };
                assert!(matches!(
                    verify_policy(&tampered, keypair.public_key()),
                    Err(CryptoError::InvalidSignature)
                ));
            }
        }
    }

    // `browser-ext/src/grants.ts` checks grants, policies and the server's time itself, and is tested with the same
    // file.
    // To write it again after adding a case, take what this test prints when it fails.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_examples_for_the_browser_extension_are_judged_the_same_here() {
        use crate::protocol::{DeviceKeypair, sign_server_time, verify_server_time};
        use serde_json::{Value, json};

        const NOW: u64 = 1_797_533_700;
        let ally = ModeratorKeypair::from_secret_bytes(&KAT_SEED);
        let stranger = ModeratorKeypair::from_secret_bytes(&[0x12; 32]);
        let server = DeviceKeypair::from_secret_bytes(&[0x33; 32]);
        let grant = |scope: Value| {
            json!({
                "device_id": "dev_01TEST", "expires_at": NOW + 3_600, "grant_id": "grt_01TEST",
                "issued_by_moderator_id": "mod_01TEST", "not_before": NOW - 60, "reason": "Work",
                "scope": scope, "single_use": false,
            })
        };
        let site = || grant(json!({ "type": "allow_domain", "value": "docs.example.com" }));
        let with = |field: &str, value: Value| {
            let mut changed = site();
            changed[field] = value;
            changed
        };
        let canonical = |value: &Value| to_canonical_string(value).expect("canonical");
        let envelope = |payload_jcs: &str, prefix: &[u8], key: &ModeratorKeypair| {
            json!({
                "payload_jcs": payload_jcs,
                "moderator_key_id": key.key_id(),
                "signature_ed25519": sign_domain_separated(prefix, payload_jcs, key),
            })
        };
        let signed = |value: &Value| envelope(&canonical(value), GRANT_DOMAIN_PREFIX, &ally);
        let replace = |mut value: Value, field: &str, new: Value| {
            value[field] = new;
            value
        };
        let signed_text = |text: &str| envelope(text, GRANT_DOMAIN_PREFIX, &ally);
        let text = canonical(&site());

        let accepted = json!({
            "a site": signed(&site()),
            "a pause": signed(&grant(json!({ "type": "pause_filtering" }))),
            "a reason with other letters and signs":
                signed(&with("reason", json!("Schüler \"Büro\" \\ \n\u{1} 学校 \u{1F600} \u{2028}"))),
            "a field that is not known": signed(&with("added_later", json!([1, { "b": null, "a": 0.5 }]))),
            "no word on single use": signed_text(&text.replace(",\"single_use\":false", "")),
        });
        let by_stranger = envelope(&text, GRANT_DOMAIN_PREFIX, &stranger);
        let refused = json!({
            "signed by a stranger": by_stranger.clone(),
            "signed by a stranger under the name of the ally":
                replace(by_stranger, "moderator_key_id", json!(ally.key_id())),
            "changed after signing":
                replace(signed(&site()), "payload_jcs", json!(text.replace("docs", "evil"))),
            "a signature that is cut short": replace(signed(&site()), "signature_ed25519", json!("AAAA")),
            "signed as a policy": envelope(&text, POLICY_DOMAIN_PREFIX, &ally),
            "signed with a space in it": signed_text(&text.replace(":false", ": false")),
            "signed with its fields in another order":
                signed_text(&format!("{{\"single_use\":false,{}", text[1..].replace(",\"single_use\":false", ""))),
            "signed with a field twice":
                signed_text(&text.replace("\"single_use\"", "\"scope\":{\"type\":\"pause_filtering\"},\"single_use\"")),
            "signed, but not JSON": signed_text("pause_filtering"),
            "signed, but not a grant": signed(&json!({})),
            "a kind that is not known": signed(&grant(json!({ "type": "allow_everything" }))),
            "a site without a name": signed(&grant(json!({ "type": "allow_domain" }))),
            "a time that is text": signed(&with("expires_at", json!("never"))),
            "a time before zero": signed(&with("not_before", json!(-1))),
        });
        let not_now = json!({
            "for another device": signed(&with("device_id", json!("dev_02TEST"))),
            "ended": signed(&with("expires_at", json!(NOW - 1))),
            "not begun": signed(&with("not_before", json!(NOW + 1))),
        });

        let policy = |safesearch: Value| {
            json!({
                "expires_at": NOW + 3_600, "issued_at": NOW, "not_before": NOW, "policy_id": "pol_01TEST",
                "policy_version": 7, "safesearch": safesearch, "user_id": "usr_01TEST",
            })
        };
        let switched_on = || policy(json!({ "block_image_search": true, "google": "strict" }));
        let signed_policy =
            |value: &Value| envelope(&canonical(value), POLICY_DOMAIN_PREFIX, &ally);
        let policy_text = canonical(&switched_on());
        let mut complete: Value = serde_json::from_str(KAT_POLICY_JCS).expect("policy");
        complete["safesearch"]["block_video_search"] = json!(true);
        let mut without_section = switched_on();
        without_section
            .as_object_mut()
            .expect("object")
            .remove("safesearch");
        let mut without_user = switched_on();
        without_user
            .as_object_mut()
            .expect("object")
            .remove("user_id");
        let excluding = |sites: Value| {
            replace(
                policy(json!({})),
                "local_ai",
                json!({ "enabled": true, "excluded_sites": sites }),
            )
        };
        let interrupting =
            |section: Value| signed_policy(&replace(policy(json!({})), "interrupts", section));
        let with_keywords =
            |section: Value| signed_policy(&replace(policy(json!({})), "keywords", section));
        let policy_accepted = json!({
            "search words and addresses": with_keywords(json!({
                "search_query_deny_lists": ["cc0-gambling-terms-v1", "a-list-from-later"],
                "url_path_deny": ["/casino"],
            })),
            "search words and no word on addresses":
                with_keywords(json!({ "search_query_deny_lists": ["cc0-gambling-terms-v1"] })),
            "neither search words nor addresses": with_keywords(json!({})),
            "prompts on a blocked page": interrupting(json!({
                "steps": ["pause", "ally_prompt"], "window_minutes": 1_440, "delay_seconds": 10,
            })),
            "prompts of which one is from a later version":
                interrupting(json!({ "steps": ["pause", "breathe", "delay"] })),
            "prompts with nothing set": interrupting(json!({})),
            "prompts that are null, which is the same as none": interrupting(json!(null)),
            "sites that content analysis leaves out":
                signed_policy(&excluding(json!(["forum.example.com", "example.org"]))),
            "no word on sites that content analysis leaves out":
                signed_policy(&replace(policy(json!({})), "local_ai", json!({ "enabled": true }))),
            "pictures hidden on unknown sites": signed_policy(&policy(json!({
                "hide_unknown_site_images": true, "known_sites_sha256": "a".repeat(64),
            }))),
            "pictures hidden on unknown sites, without a list":
                signed_policy(&policy(json!({ "hide_unknown_site_images": true, "known_sites_sha256": null }))),
            "pictures hidden on unknown sites, with a list that nobody can have": signed_policy(&policy(json!({
                "hide_unknown_site_images": true, "known_sites_sha256": "no digest",
            }))),
            "image search": signed_policy(&switched_on()),
            "video search, among everything else that a policy has": signed_policy(&complete),
            "neither": signed_policy(&policy(json!({ "block_image_search": false }))),
            "no word on searches": signed_policy(&without_section),
            "for another device":
                signed_policy(&replace(switched_on(), "device_id", json!("dev_02TEST"))),
        });
        let policy_refused = json!({
            "search words and addresses that are null": with_keywords(json!(null)),
            "search words that are one text":
                with_keywords(json!({ "search_query_deny_lists": "cc0-gambling-terms-v1" })),
            "search words that are null": with_keywords(json!({ "search_query_deny_lists": null })),
            "addresses that are not all text": with_keywords(json!({ "url_path_deny": ["/casino", 1] })),
            "prompts that are a list": interrupting(json!(["pause"])),
            "no prompt": interrupting(json!({ "steps": [] })),
            "too many prompts":
                interrupting(json!({ "steps": ["pause", "pause", "pause", "pause", "pause"] })),
            "a gentler prompt after a firmer one, with an unknown one between":
                interrupting(json!({ "steps": ["delay", "breathe", "pause"] })),
            "a prompt that is not text": interrupting(json!({ "steps": ["pause", 1] })),
            "prompts with too short a window": interrupting(json!({ "window_minutes": 4 })),
            "prompts with too long a window": interrupting(json!({ "window_minutes": 1_441 })),
            "prompts with too short a wait": interrupting(json!({ "delay_seconds": 9 })),
            "prompts with too long a wait": interrupting(json!({ "delay_seconds": 301 })),
            "prompts with a wait that is null": interrupting(json!({ "delay_seconds": null })),
            "signed by a stranger": envelope(&policy_text, POLICY_DOMAIN_PREFIX, &stranger),
            "signed as a grant": envelope(&policy_text, GRANT_DOMAIN_PREFIX, &ally),
            "changed after signing":
                replace(signed_policy(&switched_on()), "payload_jcs", json!(policy_text.replace("true", "false"))),
            "a switch that is text": signed_policy(&policy(json!({ "block_image_search": "yes" }))),
            "a switch that is null": signed_policy(&policy(json!({ "block_video_search": null }))),
            "a switch for pictures that is text":
                signed_policy(&policy(json!({ "hide_unknown_site_images": "yes" }))),
            "a list for pictures that is a number":
                signed_policy(&policy(json!({ "hide_unknown_site_images": true, "known_sites_sha256": 1 }))),
            "a section that is null": signed_policy(&policy(json!(null))),
            "a version that is text": signed_policy(&replace(switched_on(), "policy_version", json!("7"))),
            "for nobody": signed_policy(&without_user),
            "sites that are null": signed_policy(&excluding(json!(null))),
            "sites that are one text": signed_policy(&excluding(json!("example.org"))),
            "sites that are not all text": signed_policy(&excluding(json!(["example.org", 1]))),
            "content analysis that is null": signed_policy(&replace(policy(json!({})), "local_ai", json!(null))),
        });

        let time = |device: &str, at: u64, signed_at: u64, key: &DeviceKeypair| {
            json!({
                "server_unix_ts": at,
                "latest_policy_version": 42,
                "server_time_sig_ed25519": sign_server_time(key, device, signed_at, 42),
            })
        };
        let other_key = DeviceKeypair::from_secret_bytes(&[0x34; 32]);
        let examples = json!({
            "ally_public_key": ally.public_key().to_base64url(),
            "server_public_key": server.public_key().to_base64url(),
            "device_id": "dev_01TEST",
            "now": NOW,
            "accepted": accepted,
            "refused": refused,
            "not_now": not_now,
            "policy_accepted": policy_accepted,
            "policy_refused": policy_refused,
            "time_accepted": time("dev_01TEST", NOW, NOW, &server),
            "time_refused": {
                "for another device": time("dev_02TEST", NOW, NOW, &server),
                "changed after signing": time("dev_01TEST", NOW - 60, NOW, &server),
                "signed by a stranger": time("dev_01TEST", NOW, NOW, &other_key),
            },
        });

        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/browser_grants_kat.json"
        );
        let stored: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
                .unwrap_or_default();
        assert_eq!(stored["examples"], examples, "{examples}");

        let judge = |envelope: &Value| {
            let envelope = serde_json::from_value(envelope.clone()).expect("envelope");
            verify_grant(&envelope, ally.public_key())
        };
        let cases = |kind: &str| examples[kind].as_object().expect("cases").clone();
        let is_usable = |grant: &UnlockGrant| grant.is_active_at(Some("dev_01TEST"), NOW);
        for (name, envelope) in cases("accepted") {
            assert!(is_usable(&judge(&envelope).expect(&name).grant), "{name}");
        }
        for (name, envelope) in cases("not_now") {
            assert!(!is_usable(&judge(&envelope).expect(&name).grant), "{name}");
        }
        for (name, envelope) in cases("refused") {
            assert!(judge(&envelope).is_err(), "{name}");
        }
        let judge_policy = |envelope: &Value| {
            let envelope = serde_json::from_value(envelope.clone()).expect("envelope");
            verify_policy(&envelope, ally.public_key())
        };
        for (name, envelope) in cases("policy_accepted") {
            let policy = judge_policy(&envelope).expect(&name).policy;
            assert_eq!(
                policy.safesearch.block_image_search,
                name == "image search" || name == "for another device"
            );
            assert_eq!(
                policy.safesearch.block_video_search,
                name.starts_with("video search")
            );
            assert_eq!(
                policy.safesearch.hide_unknown_site_images,
                name.starts_with("pictures hidden")
            );
            let excluded: &[&str] = if name == "sites that content analysis leaves out" {
                &["forum.example.com", "example.org"]
            } else {
                &[]
            };
            assert_eq!(policy.local_ai.excluded_sites, excluded, "{name}");
            let lists: &[&str] = match name.as_str() {
                "search words and addresses" => &["cc0-gambling-terms-v1", "a-list-from-later"],
                "search words and no word on addresses" => &["cc0-gambling-terms-v1"],
                _ => &[],
            };
            let paths: &[&str] = if name == "search words and addresses" {
                &["/casino"]
            } else {
                &[]
            };
            assert_eq!(policy.keywords.search_query_deny_lists, lists, "{name}");
            assert_eq!(policy.keywords.url_path_deny, paths, "{name}");
        }
        for (name, envelope) in cases("policy_refused") {
            assert!(judge_policy(&envelope).is_err(), "{name}");
        }
        let judge_time = |time: &Value| {
            let signature = time["server_time_sig_ed25519"].as_str().expect("signature");
            let at = time["server_unix_ts"].as_u64().expect("time");
            verify_server_time(server.public_key(), "dev_01TEST", at, 42, signature)
        };
        assert!(judge_time(&examples["time_accepted"]).is_ok());
        for (name, time) in cases("time_refused") {
            assert!(judge_time(&time).is_err(), "{name}");
        }
        // Keys for which everybody can make a signature.
        for key in stored["weak_keys"].as_array().expect("weak keys") {
            let key = key.as_str().expect("text");
            assert!(ModeratorPublicKey::from_base64url(key).is_err(), "{key}");
        }
    }
}
