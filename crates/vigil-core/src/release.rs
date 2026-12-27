//! Releases and changes of the release keys, which need signatures from several key holders.
//!
//! A device pins a set of moderator keys and a threshold at enrollment ([`ReleaseKeyHolders`]). It ends
//! enforcement only for a [`ReleaseGrant`] that enough of those keys signed, and it checks that itself. The
//! set and the threshold change only through a [`KeyHolderChange`] signed the same way.
//!
//! A device cannot tell whether two keys belong to two people. Whoever enrolls it has to see to that.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    CryptoError, ModeratorKeypair, ModeratorPublicKey, sign_domain_separated,
    verify_payload_signature,
};
use crate::grant_check::payload_sha256_hex;
use crate::jcs::{canonicalize_json_str, to_canonical_string};

/// Domain separation prefix for releases.
pub const RELEASE_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:release:v1\n";

/// Domain separation prefix for changes of the pinned key holders.
pub const KEY_HOLDERS_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:key-holders:v1\n";

/// Fewest signatures that release any device.
pub const MIN_RELEASE_THRESHOLD: u32 = 2;

/// Most keys that a device pins.
pub const MAX_KEY_HOLDERS: usize = 16;

/// Longest validity of a release or a key holder change (14 days).
pub const MAX_COSIGNED_LIFETIME_SECS: u64 = 14 * 86_400;

/// How long a device refuses every release after a single key added others to the set (14 days). Without
/// it, the holder of the only pinned key could add a second key of their own and release at once.
pub const SOLE_HOLDER_DELAY_SECS: u64 = 14 * 86_400;

/// Whether a device could never be released again once one of its key holders lost their key.
#[must_use]
pub const fn one_lost_key_locks_device(holders: usize, threshold: u32) -> bool {
    holders <= threshold as usize
}

/// Why a release, a change of the key holders, or a set of key holders is refused.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    /// What arrived is not a signed envelope. The text does not say more, because the cause can quote what arrived.
    #[error("not a signed envelope")]
    NotAnEnvelope(serde_json::Error),

    /// A signature, a key or the payload is not valid.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// The same key signed twice.
    #[error("key {0} signed more than once")]
    DuplicateSigner(String),

    /// A signature comes from a key that may not sign this.
    #[error("key {0} is not one of the pinned key holders")]
    UnknownSigner(String),

    /// Too few key holders signed.
    #[error("{have} of {need} signatures from pinned key holders")]
    NotEnoughSignatures {
        /// Valid signatures from distinct key holders.
        have: usize,
        /// Signatures needed.
        need: usize,
    },

    /// A key that would be added has not signed the change.
    #[error("key {0} would be added and has to sign the change as well")]
    NewHolderDidNotSign(String),

    /// The message is for another device.
    #[error("signed for another device")]
    DeviceMismatch,

    /// A release names a version of the key holders that is not the pinned one, or a change does not name
    /// the next one.
    #[error("signed for version {signed} of the key holders, expected {expected}")]
    VersionMismatch {
        /// Version in the signed message.
        signed: u64,
        /// The only version accepted now.
        expected: u64,
    },

    /// The message asks for fewer signatures than the pinned threshold.
    #[error("asks for {signed} signatures, but this device needs {pinned}")]
    ThresholdTooLow {
        /// Threshold in the signed message.
        signed: u32,
        /// Pinned threshold.
        pinned: u32,
    },

    /// The message is not valid yet or not any more.
    #[error("valid from {not_before} to {expires_at}, and it is {now}")]
    OutsideValidity {
        /// Start of the validity window.
        not_before: u64,
        /// End of the validity window.
        expires_at: u64,
        /// Trusted time of the check.
        now: u64,
    },

    /// The validity window is too long.
    #[error("may be valid for at most {MAX_COSIGNED_LIFETIME_SECS} seconds")]
    ValidTooLong,

    /// Only one key is pinned, so no release can be signed.
    #[error("only one key holder is pinned; add a second one before the device can be released")]
    OnlyOneHolder,

    /// A single key set up the current key holders a short time ago.
    #[error("one key alone changed the key holders, so no release is accepted before {until}")]
    Waiting {
        /// When releases are accepted.
        until: u64,
    },

    /// The set of key holders cannot be used.
    #[error("invalid key holders: {0}")]
    InvalidHolders(&'static str),
}

impl ReleaseError {
    /// Whether the refusal is only a matter of time. The signatures were good, so it is no sign of tampering.
    #[must_use]
    pub const fn is_early_or_late(&self) -> bool {
        matches!(self, Self::OutsideValidity { .. } | Self::Waiting { .. })
    }

    /// The metadata of the event with which a device reports that it refused `entry`, or `None` if there is
    /// nothing to report.
    ///
    /// No event kind names this. `POLICY_ROLLBACK_ATTEMPT` is the closest: something arrived that the device
    /// refused.
    #[must_use]
    pub fn report(
        &self,
        kind: CosignedKind,
        entry: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        if self.is_early_or_late() {
            return None;
        }
        let reason = match kind {
            CosignedKind::Release => "release_not_applied",
            CosignedKind::KeyHolders => "key_holder_change_not_applied",
        };
        Some(serde_json::json!({
            "reason": reason,
            "payload_sha256": payload_sha256_hex(entry),
            "error": self.to_string(),
        }))
    }
}

impl From<serde_json::Error> for ReleaseError {
    fn from(err: serde_json::Error) -> Self {
        Self::Crypto(err.into())
    }
}

/// One signature over the payload of a [`CosignedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySignature {
    /// Identifier of the signing key.
    pub moderator_key_id: String,
    /// Unpadded base64url-encoded 64-byte Ed25519 signature.
    pub signature_ed25519: String,
}

/// A canonical payload with the signatures of several key holders over the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignedEnvelope {
    /// Deterministic RFC 8785 JCS JSON payload string.
    pub payload_jcs: String,
    /// Signatures over `payload_jcs`.
    pub signatures: Vec<KeySignature>,
}

/// Permission to end enforcement on one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseGrant {
    /// Unique release identifier (`rel_...`).
    pub release_id: String,
    /// The device to release.
    pub device_id: String,
    /// [`ReleaseKeyHolders::version`] that the signers had in mind. A change of the key holders therefore
    /// cancels every release signed before it.
    pub holders_version: u64,
    /// Signatures that the signers ask for. Never less than the pinned threshold.
    pub threshold: u32,
    /// Why the device is released.
    pub reason: String,
    /// Unix timestamp (seconds) when the release becomes valid.
    pub not_before: u64,
    /// Unix timestamp (seconds) when the release expires (inclusive).
    pub expires_at: u64,
}

/// A new set of key holders and a new threshold for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyHolderChange {
    /// The device that is to pin the new set.
    pub device_id: String,
    /// Exactly one more than the pinned version.
    pub version: u64,
    /// The new threshold.
    pub threshold: u32,
    /// The complete new set, as base64url public keys.
    pub holders: Vec<String>,
    /// Why the set changes.
    pub reason: String,
    /// Unix timestamp (seconds) when the change becomes valid.
    pub not_before: u64,
    /// Unix timestamp (seconds) when the change expires (inclusive).
    pub expires_at: u64,
}

/// The two messages that need several signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosignedKind {
    /// A [`ReleaseGrant`].
    Release,
    /// A [`KeyHolderChange`].
    KeyHolders,
}

impl CosignedKind {
    const fn domain_prefix(self) -> &'static [u8] {
        match self {
            Self::Release => RELEASE_DOMAIN_PREFIX,
            Self::KeyHolders => KEY_HOLDERS_DOMAIN_PREFIX,
        }
    }

    fn check_payload(self, payload_jcs: &str) -> Result<(), ReleaseError> {
        match self {
            Self::Release => read_payload::<ReleaseGrant>(payload_jcs).map(drop),
            Self::KeyHolders => read_payload::<KeyHolderChange>(payload_jcs).map(drop),
        }
    }
}

fn read_payload<T: DeserializeOwned>(payload_jcs: &str) -> Result<T, ReleaseError> {
    if canonicalize_json_str(payload_jcs).map_err(CryptoError::from)? != payload_jcs {
        return Err(CryptoError::NonCanonicalPayload.into());
    }
    Ok(serde_json::from_str(payload_jcs)?)
}

impl ReleaseGrant {
    /// Start an envelope with one signature. It releases nothing until enough others are added.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::Crypto`] if canonicalization fails.
    pub fn sign(&self, keypair: &ModeratorKeypair) -> Result<CosignedEnvelope, ReleaseError> {
        start_envelope(CosignedKind::Release, self, keypair)
    }

    /// Read the payload of `envelope` without checking a signature, to show it to a person or to find out
    /// what it is about. [`verify_release`] decides whether it counts.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::Crypto`] if the payload is not a canonical release.
    pub fn read_unverified(envelope: &CosignedEnvelope) -> Result<Self, ReleaseError> {
        read_payload(&envelope.payload_jcs)
    }

    /// Check everything but the signatures against what the device pinned.
    ///
    /// # Errors
    ///
    /// Returns the reason why the device refuses this release whoever signs it.
    pub fn check_terms(
        &self,
        holders: &ReleaseKeyHolders,
        device_id: &str,
        now: u64,
    ) -> Result<(), ReleaseError> {
        if self.device_id != device_id {
            return Err(ReleaseError::DeviceMismatch);
        }
        if self.holders_version != holders.version {
            return Err(ReleaseError::VersionMismatch {
                signed: self.holders_version,
                expected: holders.version,
            });
        }
        if self.threshold < holders.threshold {
            return Err(ReleaseError::ThresholdTooLow {
                signed: self.threshold,
                pinned: holders.threshold,
            });
        }
        if holders.has_only_one_holder() {
            return Err(ReleaseError::OnlyOneHolder);
        }
        check_validity(self.not_before, self.expires_at, now)?;
        if now < holders.release_not_before {
            return Err(ReleaseError::Waiting {
                until: holders.release_not_before,
            });
        }
        Ok(())
    }
}

impl KeyHolderChange {
    /// Start an envelope with one signature.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::Crypto`] if canonicalization fails.
    pub fn sign(&self, keypair: &ModeratorKeypair) -> Result<CosignedEnvelope, ReleaseError> {
        start_envelope(CosignedKind::KeyHolders, self, keypair)
    }

    /// Read the payload of `envelope` without checking a signature. [`verify_key_holder_change`] decides
    /// whether it counts.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::Crypto`] if the payload is not a canonical change.
    pub fn read_unverified(envelope: &CosignedEnvelope) -> Result<Self, ReleaseError> {
        read_payload(&envelope.payload_jcs)
    }

    /// Check everything but the signatures against what the device pinned, and return the new keys.
    ///
    /// # Errors
    ///
    /// Returns the reason why the device refuses this change whoever signs it.
    pub fn check_terms(
        &self,
        current: &ReleaseKeyHolders,
        device_id: &str,
        now: u64,
    ) -> Result<Vec<ModeratorPublicKey>, ReleaseError> {
        if self.device_id != device_id {
            return Err(ReleaseError::DeviceMismatch);
        }
        let expected = current.version.saturating_add(1);
        if self.version != expected {
            return Err(ReleaseError::VersionMismatch {
                signed: self.version,
                expected,
            });
        }
        check_validity(self.not_before, self.expires_at, now)?;
        let keys = read_keys(&self.holders)?;
        if keys.len() < 2 {
            return Err(ReleaseError::InvalidHolders(
                "a change has to name at least two key holders",
            ));
        }
        check_holders(self.threshold, &keys)?;
        Ok(keys)
    }
}

fn check_validity(not_before: u64, expires_at: u64, now: u64) -> Result<(), ReleaseError> {
    if now < not_before || now > expires_at {
        return Err(ReleaseError::OutsideValidity {
            not_before,
            expires_at,
            now,
        });
    }
    if expires_at - not_before > MAX_COSIGNED_LIFETIME_SECS {
        return Err(ReleaseError::ValidTooLong);
    }
    Ok(())
}

fn read_keys(encoded: &[String]) -> Result<Vec<ModeratorPublicKey>, ReleaseError> {
    encoded
        .iter()
        .map(|key| ModeratorPublicKey::from_base64url(key).map_err(ReleaseError::from))
        .collect()
}

fn check_holders(threshold: u32, keys: &[ModeratorPublicKey]) -> Result<(), ReleaseError> {
    if threshold < MIN_RELEASE_THRESHOLD {
        return Err(ReleaseError::InvalidHolders(
            "the threshold must be at least 2",
        ));
    }
    if keys.is_empty() || keys.len() > MAX_KEY_HOLDERS {
        return Err(ReleaseError::InvalidHolders(
            "there must be 1 to 16 key holders",
        ));
    }
    if (1..keys.len()).any(|i| keys[..i].contains(&keys[i])) {
        return Err(ReleaseError::InvalidHolders("a key is listed twice"));
    }
    let reachable = usize::try_from(threshold).is_ok_and(|needed| needed <= keys.len());
    let only_one = keys.len() == 1 && threshold == MIN_RELEASE_THRESHOLD;
    if !reachable && !only_one {
        return Err(ReleaseError::InvalidHolders(
            "the threshold is higher than the number of key holders",
        ));
    }
    Ok(())
}

/// The keys that may release a device, and how many of them it takes. A device keeps this from
/// enrollment on.
///
/// A set with a single key is allowed, so that somebody with one moderator can still be protected, and
/// because every device enrolled before there were sets has one. Such a device cannot be released. The
/// single key can only add other holders, and [`SOLE_HOLDER_DELAY_SECS`] has to pass after that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HoldersRecord", into = "HoldersRecord")]
pub struct ReleaseKeyHolders {
    version: u64,
    threshold: u32,
    keys: Vec<ModeratorPublicKey>,
    release_not_before: u64,
}

#[derive(Serialize, Deserialize)]
struct HoldersRecord {
    version: u64,
    threshold: u32,
    holders: Vec<String>,
    release_not_before: u64,
}

impl TryFrom<HoldersRecord> for ReleaseKeyHolders {
    type Error = ReleaseError;

    fn try_from(record: HoldersRecord) -> Result<Self, ReleaseError> {
        let keys = read_keys(&record.holders)?;
        check_holders(record.threshold, &keys)?;
        Ok(Self {
            version: record.version,
            threshold: record.threshold,
            keys,
            release_not_before: record.release_not_before,
        })
    }
}

impl From<ReleaseKeyHolders> for HoldersRecord {
    fn from(holders: ReleaseKeyHolders) -> Self {
        Self {
            version: holders.version,
            threshold: holders.threshold,
            holders: holders
                .keys
                .iter()
                .map(ModeratorPublicKey::to_base64url)
                .collect(),
            release_not_before: holders.release_not_before,
        }
    }
}

impl ReleaseKeyHolders {
    /// The set that a device pins at enrollment, as version 1.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::InvalidHolders`] if a key is repeated, the threshold is below
    /// [`MIN_RELEASE_THRESHOLD`], or it is higher than the number of keys. A single key with the
    /// threshold [`MIN_RELEASE_THRESHOLD`] is accepted.
    pub fn at_enrollment(
        keys: Vec<ModeratorPublicKey>,
        threshold: u32,
    ) -> Result<Self, ReleaseError> {
        check_holders(threshold, &keys)?;
        Ok(Self {
            version: 1,
            threshold,
            keys,
            release_not_before: 0,
        })
    }

    /// The set of a device that is about to enroll: its `moderator` and the `others`, whose keys are separated by
    /// commas.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] if a key cannot be read, or for the reasons of [`Self::at_enrollment`].
    pub fn with_moderator(
        moderator: &ModeratorPublicKey,
        others: &str,
        threshold: u32,
    ) -> Result<Self, ReleaseError> {
        let others = others
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(ModeratorPublicKey::from_base64url)
            .collect::<Result<Vec<_>, _>>()?;
        let keys = std::iter::once(moderator.clone()).chain(others).collect();
        Self::at_enrollment(keys, threshold)
    }

    /// The set of a device that pinned one moderator key before there were sets.
    #[must_use]
    pub fn from_single_key(key: ModeratorPublicKey) -> Self {
        Self {
            version: 1,
            threshold: MIN_RELEASE_THRESHOLD,
            keys: vec![key],
            release_not_before: 0,
        }
    }

    /// The keys that a server asks for itself, where nothing on the device can check a release. It is
    /// version 0, which no device accepts.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::InvalidHolders`] if there is no key, or a key is repeated.
    pub fn without_device(keys: Vec<ModeratorPublicKey>) -> Result<Self, ReleaseError> {
        check_holders(MIN_RELEASE_THRESHOLD, &keys)?;
        Ok(Self {
            version: 0,
            threshold: MIN_RELEASE_THRESHOLD,
            keys,
            release_not_before: 0,
        })
    }

    /// Version of the set. Each change raises it by one.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Signatures that a release needs.
    #[must_use]
    pub const fn threshold(&self) -> u32 {
        self.threshold
    }

    /// The pinned keys.
    #[must_use]
    pub fn keys(&self) -> &[ModeratorPublicKey] {
        &self.keys
    }

    /// The device accepts no release before this time (Unix seconds).
    #[must_use]
    pub const fn release_not_before(&self) -> u64 {
        self.release_not_before
    }

    /// Whether the device cannot be released until a second holder is added.
    #[must_use]
    pub const fn has_only_one_holder(&self) -> bool {
        self.keys.len() < 2
    }

    fn key(&self, key_id: &str) -> Option<&ModeratorPublicKey> {
        find_key(&self.keys, key_id)
    }

    fn change_threshold(&self) -> usize {
        usize::try_from(self.threshold)
            .unwrap_or(usize::MAX)
            .min(self.keys.len())
    }
}

fn find_key<'a>(keys: &'a [ModeratorPublicKey], key_id: &str) -> Option<&'a ModeratorPublicKey> {
    keys.iter().find(|key| key.key_id() == key_id)
}

fn start_envelope<T: Serialize>(
    kind: CosignedKind,
    payload: &T,
    keypair: &ModeratorKeypair,
) -> Result<CosignedEnvelope, ReleaseError> {
    let mut envelope = CosignedEnvelope {
        payload_jcs: to_canonical_string(payload).map_err(CryptoError::from)?,
        signatures: Vec::new(),
    };
    envelope.add_signature(kind, keypair)?;
    Ok(envelope)
}

impl CosignedEnvelope {
    /// Read an `entry` that a server handed over. No signature is checked.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::NotAnEnvelope`] if it has another form.
    pub fn read(entry: &serde_json::Value) -> Result<Self, ReleaseError> {
        serde_json::from_value(entry.clone()).map_err(ReleaseError::NotAnEnvelope)
    }

    /// Sign the payload as one more key holder. The caller has shown the payload to that person.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::DuplicateSigner`] if the key signed already, or [`ReleaseError::Crypto`] if
    /// the payload is not a canonical message of this kind.
    pub fn add_signature(
        &mut self,
        kind: CosignedKind,
        keypair: &ModeratorKeypair,
    ) -> Result<(), ReleaseError> {
        kind.check_payload(&self.payload_jcs)?;
        if self.signature_of(keypair.key_id()).is_some() {
            return Err(ReleaseError::DuplicateSigner(keypair.key_id().to_owned()));
        }
        self.signatures.push(KeySignature {
            moderator_key_id: keypair.key_id().to_owned(),
            signature_ed25519: sign_domain_separated(
                kind.domain_prefix(),
                &self.payload_jcs,
                keypair,
            ),
        });
        Ok(())
    }

    /// The signature of `key` over this payload, if it is there and valid.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::UnknownSigner`] if `key` did not sign, or [`ReleaseError::Crypto`] if its
    /// signature is not valid for a message of this kind.
    pub fn verified_signature_of(
        &self,
        kind: CosignedKind,
        key: &ModeratorPublicKey,
    ) -> Result<&KeySignature, ReleaseError> {
        let signature = self
            .signature_of(key.key_id())
            .ok_or_else(|| ReleaseError::UnknownSigner(key.key_id().to_owned()))?;
        self.verify(kind, signature, key)?;
        Ok(signature)
    }

    fn signature_of(&self, key_id: &str) -> Option<&KeySignature> {
        self.signatures
            .iter()
            .find(|signature| signature.moderator_key_id == key_id)
    }

    fn verify(
        &self,
        kind: CosignedKind,
        signature: &KeySignature,
        key: &ModeratorPublicKey,
    ) -> Result<(), ReleaseError> {
        verify_payload_signature(
            &self.payload_jcs,
            &signature.signature_ed25519,
            kind.domain_prefix(),
            key,
        )?;
        Ok(())
    }

    fn refuse_repeated_signers(&self) -> Result<(), ReleaseError> {
        for (i, signature) in self.signatures.iter().enumerate() {
            let id = &signature.moderator_key_id;
            if self.signatures[..i]
                .iter()
                .any(|s| &s.moderator_key_id == id)
            {
                return Err(ReleaseError::DuplicateSigner(id.clone()));
            }
        }
        Ok(())
    }
}

fn require(have: usize, need: usize) -> Result<(), ReleaseError> {
    if have < need {
        return Err(ReleaseError::NotEnoughSignatures { have, need });
    }
    Ok(())
}

/// Check that `envelope` releases the device with `device_id`, which pinned `holders`, at the trusted
/// time `now`.
///
/// Every signature has to be valid and from a different pinned key. One that is not refuses the whole
/// envelope, even if the others would be enough.
///
/// # Errors
///
/// Returns [`ReleaseError`] with the first reason to refuse. The payload is read only after the signatures
/// are checked.
pub fn verify_release(
    envelope: &CosignedEnvelope,
    holders: &ReleaseKeyHolders,
    device_id: &str,
    now: u64,
) -> Result<ReleaseGrant, ReleaseError> {
    envelope.refuse_repeated_signers()?;
    for signature in &envelope.signatures {
        let id = &signature.moderator_key_id;
        let key = holders
            .key(id)
            .ok_or_else(|| ReleaseError::UnknownSigner(id.clone()))?;
        envelope.verify(CosignedKind::Release, signature, key)?;
    }
    if holders.has_only_one_holder() {
        return Err(ReleaseError::OnlyOneHolder);
    }
    let have = envelope.signatures.len();
    let needed = |threshold| usize::try_from(threshold).unwrap_or(usize::MAX);
    require(have, needed(holders.threshold))?;

    let release: ReleaseGrant = read_payload(&envelope.payload_jcs)?;
    release.check_terms(holders, device_id, now)?;
    require(have, needed(release.threshold))?;
    Ok(release)
}

/// Check that `envelope` changes the key holders of the device with `device_id`, and return the set that
/// the device has to pin instead of `current`.
///
/// It needs as many signatures from the current holders as a release does, and one from every key that is
/// added, which proves that somebody holds that key. A device with a single holder needs that holder's
/// signature and those of the added keys, and then accepts no release for [`SOLE_HOLDER_DELAY_SECS`].
///
/// # Errors
///
/// Returns [`ReleaseError`] with the first reason to refuse. The payload is read only after the current
/// holders' signatures are checked.
pub fn verify_key_holder_change(
    envelope: &CosignedEnvelope,
    current: &ReleaseKeyHolders,
    device_id: &str,
    now: u64,
) -> Result<ReleaseKeyHolders, ReleaseError> {
    const KIND: CosignedKind = CosignedKind::KeyHolders;
    envelope.refuse_repeated_signers()?;
    let mut have = 0;
    for signature in &envelope.signatures {
        if let Some(key) = current.key(&signature.moderator_key_id) {
            envelope.verify(KIND, signature, key)?;
            have += 1;
        }
    }
    require(have, current.change_threshold())?;

    let change: KeyHolderChange = read_payload(&envelope.payload_jcs)?;
    let keys = change.check_terms(current, device_id, now)?;
    for signature in &envelope.signatures {
        let id = &signature.moderator_key_id;
        if current.key(id).is_none() {
            let key = find_key(&keys, id).ok_or_else(|| ReleaseError::UnknownSigner(id.clone()))?;
            envelope.verify(KIND, signature, key)?;
        }
    }
    for key in &keys {
        let id = key.key_id();
        if current.key(id).is_none() && envelope.signature_of(id).is_none() {
            return Err(ReleaseError::NewHolderDidNotSign(id.to_owned()));
        }
    }

    let signed_by_one = have < usize::try_from(MIN_RELEASE_THRESHOLD).unwrap_or(usize::MAX);
    let wait_until = if signed_by_one {
        now.saturating_add(SOLE_HOLDER_DELAY_SECS)
    } else {
        0
    };
    Ok(ReleaseKeyHolders {
        version: change.version,
        threshold: change.threshold,
        keys,
        release_not_before: current.release_not_before.max(wait_until),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{GRANT_DOMAIN_PREFIX, sign_grant};
    use crate::policy::{GrantScope, UnlockGrant};

    const NOW: u64 = 1_797_532_800;
    const DEVICE: &str = "dev_release";

    fn holder(seed: u8) -> ModeratorKeypair {
        ModeratorKeypair::from_secret_bytes(&[seed; 32])
    }

    fn public(keys: &[&ModeratorKeypair]) -> Vec<ModeratorPublicKey> {
        keys.iter().map(|k| k.public_key().clone()).collect()
    }

    fn pinned(keys: &[&ModeratorKeypair], threshold: u32) -> ReleaseKeyHolders {
        ReleaseKeyHolders::at_enrollment(public(keys), threshold).expect("holders")
    }

    #[test]
    fn a_set_without_a_key_to_spare_is_named() {
        for (holders, threshold, locks) in [
            (1, 2, true),
            (2, 2, true),
            (3, 3, true),
            (3, 2, false),
            (16, 15, false),
        ] {
            assert_eq!(
                one_lost_key_locks_device(holders, threshold),
                locks,
                "{threshold} of {holders}"
            );
        }
    }

    fn release() -> ReleaseGrant {
        ReleaseGrant {
            release_id: "rel_1".to_owned(),
            device_id: DEVICE.to_owned(),
            holders_version: 1,
            threshold: 2,
            reason: "laptop sold".to_owned(),
            not_before: NOW,
            expires_at: NOW + 3_600,
        }
    }

    fn signed(release: &ReleaseGrant, keys: &[&ModeratorKeypair]) -> CosignedEnvelope {
        let mut envelope = release.sign(keys[0]).expect("sign");
        for key in &keys[1..] {
            envelope
                .add_signature(CosignedKind::Release, key)
                .expect("cosign");
        }
        envelope
    }

    fn change(version: u64, threshold: u32, keys: &[&ModeratorKeypair]) -> KeyHolderChange {
        KeyHolderChange {
            device_id: DEVICE.to_owned(),
            version,
            threshold,
            holders: public(keys)
                .iter()
                .map(ModeratorPublicKey::to_base64url)
                .collect(),
            reason: "new ally".to_owned(),
            not_before: NOW,
            expires_at: NOW + 3_600,
        }
    }

    fn signed_change(change: &KeyHolderChange, keys: &[&ModeratorKeypair]) -> CosignedEnvelope {
        let mut envelope = change.sign(keys[0]).expect("sign");
        for key in &keys[1..] {
            envelope
                .add_signature(CosignedKind::KeyHolders, key)
                .expect("cosign");
        }
        envelope
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T, ReleaseError>) -> String {
        format!("{:?}", result.expect_err("must be refused"))
            .split([' ', '('])
            .next()
            .expect("variant")
            .to_owned()
    }

    #[test]
    fn two_distinct_pinned_holders_release_the_device() {
        let (a, b, c) = (holder(1), holder(2), holder(3));
        let holders = pinned(&[&a, &b, &c], 2);
        for signers in [[&a, &b], [&c, &a], [&b, &c]] {
            let envelope = signed(&release(), &signers);
            let verified = verify_release(&envelope, &holders, DEVICE, NOW).expect("released");
            assert_eq!(verified, release());
        }
        verify_release(&signed(&release(), &[&a, &b, &c]), &holders, DEVICE, NOW).expect("three");
    }

    #[test]
    fn one_key_never_releases_a_device() {
        let (a, b) = (holder(1), holder(2));
        let once = signed(&release(), &[&a]);
        let mut twice = once.clone();
        twice.signatures.push(once.signatures[0].clone());
        let mut renamed = once.clone();
        renamed.signatures.push(KeySignature {
            moderator_key_id: b.key_id().to_owned(),
            ..once.signatures[0].clone()
        });
        let none = CosignedEnvelope {
            signatures: Vec::new(),
            ..once.clone()
        };
        let holders = pinned(&[&a, &b], 2);
        for (envelope, expected) in [
            (&none, "NotEnoughSignatures"),
            (&once, "NotEnoughSignatures"),
            (&twice, "DuplicateSigner"),
            (&renamed, "Crypto"),
        ] {
            assert_eq!(
                refusal(verify_release(envelope, &holders, DEVICE, NOW)),
                expected
            );
        }

        let single = ReleaseKeyHolders::from_single_key(a.public_key().clone());
        assert_eq!(
            refusal(verify_release(&once, &single, DEVICE, NOW)),
            "OnlyOneHolder"
        );
        assert_eq!(
            refusal(verify_release(&twice, &single, DEVICE, NOW)),
            "DuplicateSigner"
        );
    }

    #[test]
    fn a_signature_from_an_unpinned_key_refuses_the_envelope() {
        let (a, b, stranger) = (holder(1), holder(2), holder(9));
        let holders = pinned(&[&a, &b], 2);
        for signers in [vec![&a, &stranger], vec![&a, &b, &stranger]] {
            let envelope = signed(&release(), &signers);
            assert_eq!(
                refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
                "UnknownSigner"
            );
        }
    }

    #[test]
    fn both_signatures_have_to_cover_the_same_bytes() {
        let (a, b) = (holder(1), holder(2));
        let holders = pinned(&[&a, &b], 2);
        let other = ReleaseGrant {
            reason: "something else".to_owned(),
            ..release()
        };
        let mut envelope = signed(&release(), &[&a]);
        envelope
            .signatures
            .extend(signed(&other, &[&b]).signatures.clone());
        assert_eq!(
            refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
            "Crypto"
        );

        let mut reformatted = signed(&release(), &[&a, &b]);
        reformatted.payload_jcs.push(' ');
        assert_eq!(
            refusal(verify_release(&reformatted, &holders, DEVICE, NOW)),
            "Crypto"
        );
    }

    #[test]
    fn signatures_for_other_messages_do_not_count() {
        let (a, b) = (holder(1), holder(2));
        let holders = pinned(&[&a, &b], 2);
        let payload_jcs = signed(&release(), &[&a]).payload_jcs;
        for prefix in [GRANT_DOMAIN_PREFIX, KEY_HOLDERS_DOMAIN_PREFIX] {
            let signatures = [&a, &b].map(|key| KeySignature {
                moderator_key_id: key.key_id().to_owned(),
                signature_ed25519: sign_domain_separated(prefix, &payload_jcs, key),
            });
            let envelope = CosignedEnvelope {
                payload_jcs: payload_jcs.clone(),
                signatures: signatures.to_vec(),
            };
            assert_eq!(
                refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
                "Crypto"
            );
        }
        let release_as_change = signed(&release(), &[&a, &b]);
        assert_eq!(
            refusal(verify_key_holder_change(
                &release_as_change,
                &holders,
                DEVICE,
                NOW
            )),
            "Crypto"
        );

        let grant = UnlockGrant {
            grant_id: "grt_1".to_owned(),
            device_id: DEVICE.to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope: GrantScope::Unenroll,
            reason: "old release".to_owned(),
            not_before: NOW,
            expires_at: NOW + 3_600,
            single_use: true,
        };
        let old = [&a, &b].map(|key| sign_grant(&grant, key).expect("sign"));
        let envelope = CosignedEnvelope {
            payload_jcs: old[0].payload_jcs.clone(),
            signatures: old
                .map(|e| KeySignature {
                    moderator_key_id: e.moderator_key_id,
                    signature_ed25519: e.signature_ed25519,
                })
                .to_vec(),
        };
        assert_eq!(
            refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
            "Crypto"
        );
    }

    #[test]
    fn a_release_is_bound_to_device_time_version_and_threshold() {
        let (a, b) = (holder(1), holder(2));
        let holders = pinned(&[&a, &b], 2);
        let refused = [
            (
                ReleaseGrant {
                    device_id: "dev_other".to_owned(),
                    ..release()
                },
                "DeviceMismatch",
            ),
            (
                ReleaseGrant {
                    holders_version: 0,
                    ..release()
                },
                "VersionMismatch",
            ),
            (
                ReleaseGrant {
                    holders_version: 2,
                    ..release()
                },
                "VersionMismatch",
            ),
            (
                ReleaseGrant {
                    threshold: 1,
                    ..release()
                },
                "ThresholdTooLow",
            ),
            (
                ReleaseGrant {
                    threshold: 3,
                    ..release()
                },
                "NotEnoughSignatures",
            ),
            (
                ReleaseGrant {
                    not_before: NOW - 10,
                    expires_at: NOW - 1,
                    ..release()
                },
                "OutsideValidity",
            ),
            (
                ReleaseGrant {
                    not_before: NOW + 1,
                    ..release()
                },
                "OutsideValidity",
            ),
            (
                ReleaseGrant {
                    not_before: NOW + 1,
                    expires_at: NOW - 1,
                    ..release()
                },
                "OutsideValidity",
            ),
            (
                ReleaseGrant {
                    expires_at: NOW + MAX_COSIGNED_LIFETIME_SECS + 1,
                    ..release()
                },
                "ValidTooLong",
            ),
        ];
        for (release, expected) in refused {
            let envelope = signed(&release, &[&a, &b]);
            assert_eq!(
                refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
                expected
            );
        }

        let envelope = signed(&release(), &[&a, &b]);
        verify_release(&envelope, &holders, DEVICE, NOW + 3_600).expect("last second");
        assert_eq!(
            refusal(verify_release(&envelope, &holders, DEVICE, NOW + 3_601)),
            "OutsideValidity"
        );
    }

    #[test]
    fn a_pinned_threshold_of_three_needs_three() {
        let (a, b, c) = (holder(1), holder(2), holder(3));
        let holders = pinned(&[&a, &b, &c], 3);
        let release = ReleaseGrant {
            threshold: 3,
            ..release()
        };
        assert_eq!(
            refusal(verify_release(
                &signed(&release, &[&a, &b]),
                &holders,
                DEVICE,
                NOW
            )),
            "NotEnoughSignatures"
        );
        verify_release(&signed(&release, &[&a, &b, &c]), &holders, DEVICE, NOW).expect("three");
    }

    #[test]
    fn unknown_fields_are_refused_and_not_ignored() {
        let (a, b) = (holder(1), holder(2));
        let holders = pinned(&[&a, &b], 2);
        let mut payload = serde_json::to_value(release()).expect("json");
        payload["only_if"] = "something this version cannot check".into();
        let payload_jcs = canonicalize_json_str(&payload.to_string()).expect("canonical");
        let signatures = [&a, &b].map(|key| KeySignature {
            moderator_key_id: key.key_id().to_owned(),
            signature_ed25519: sign_domain_separated(RELEASE_DOMAIN_PREFIX, &payload_jcs, key),
        });
        let envelope = CosignedEnvelope {
            payload_jcs,
            signatures: signatures.to_vec(),
        };
        assert_eq!(
            refusal(verify_release(&envelope, &holders, DEVICE, NOW)),
            "Crypto"
        );
    }

    #[test]
    fn the_pinned_threshold_changes_the_holders() {
        let (a, b, c) = (holder(1), holder(2), holder(3));
        let holders = pinned(&[&a, &b], 2);
        let envelope = signed_change(&change(2, 2, &[&a, &c]), &[&a, &b, &c]);
        let next = verify_key_holder_change(&envelope, &holders, DEVICE, NOW).expect("changed");
        assert_eq!(next.version(), 2);
        assert_eq!(next.keys(), public(&[&a, &c]));
        assert_eq!(next.release_not_before(), 0);

        let old_set = signed(&release(), &[&a, &b]);
        assert_eq!(
            refusal(verify_release(&old_set, &next, DEVICE, NOW)),
            "UnknownSigner"
        );
        let old_version = signed(&release(), &[&a, &c]);
        assert_eq!(
            refusal(verify_release(&old_version, &next, DEVICE, NOW)),
            "VersionMismatch"
        );
        let current = ReleaseGrant {
            holders_version: 2,
            ..release()
        };
        verify_release(&signed(&current, &[&a, &c]), &next, DEVICE, NOW).expect("released");

        assert_eq!(
            refusal(verify_key_holder_change(&envelope, &next, DEVICE, NOW)),
            "VersionMismatch"
        );
        let back = signed_change(&change(1, 2, &[&a, &b]), &[&a, &c, &b]);
        assert_eq!(
            refusal(verify_key_holder_change(&back, &next, DEVICE, NOW)),
            "VersionMismatch"
        );
    }

    #[test]
    fn a_change_is_refused_without_enough_signatures_or_with_a_bad_set() {
        let (a, b, c, stranger) = (holder(1), holder(2), holder(3), holder(9));
        let holders = pinned(&[&a, &b], 2);
        let wide = change(2, 2, &[&a, &b, &c]);
        let other_device = KeyHolderChange {
            device_id: "dev_other".to_owned(),
            ..wide.clone()
        };
        let expired = KeyHolderChange {
            not_before: NOW - 10,
            expires_at: NOW - 1,
            ..wide.clone()
        };
        let too_long = KeyHolderChange {
            expires_at: NOW + MAX_COSIGNED_LIFETIME_SECS + 1,
            ..wide.clone()
        };
        let cases = [
            (&wide, vec![&a], "NotEnoughSignatures"),
            (&wide, vec![&a, &c], "NotEnoughSignatures"),
            (&wide, vec![&c, &stranger], "NotEnoughSignatures"),
            (&wide, vec![&a, &b], "NewHolderDidNotSign"),
            (&wide, vec![&a, &b, &c, &stranger], "UnknownSigner"),
            (&other_device, vec![&a, &b, &c], "DeviceMismatch"),
            (&expired, vec![&a, &b, &c], "OutsideValidity"),
            (&too_long, vec![&a, &b, &c], "ValidTooLong"),
        ];
        for (change, signers, expected) in cases {
            let envelope = signed_change(change, &signers);
            assert_eq!(
                refusal(verify_key_holder_change(&envelope, &holders, DEVICE, NOW)),
                expected
            );
        }
        for bad in [
            change(1, 2, &[&a, &b]),
            change(3, 2, &[&a, &b]),
            change(u64::MAX, 2, &[&a, &b]),
        ] {
            let envelope = signed_change(&bad, &[&a, &b]);
            assert_eq!(
                refusal(verify_key_holder_change(&envelope, &holders, DEVICE, NOW)),
                "VersionMismatch"
            );
        }
        for bad in [
            change(2, 1, &[&a, &b]),
            change(2, 0, &[&a, &b]),
            change(2, 3, &[&a, &b]),
            change(2, 2, &[&a]),
            change(2, 2, &[&a, &a]),
            change(2, 2, &[]),
        ] {
            let envelope = signed_change(&bad, &[&a, &b]);
            assert_eq!(
                refusal(verify_key_holder_change(&envelope, &holders, DEVICE, NOW)),
                "InvalidHolders"
            );
        }
        let mut repeated = signed_change(&wide, &[&a, &c]);
        repeated.signatures.push(repeated.signatures[0].clone());
        assert_eq!(
            refusal(verify_key_holder_change(&repeated, &holders, DEVICE, NOW)),
            "DuplicateSigner"
        );
    }

    #[test]
    fn lowering_the_threshold_needs_the_higher_one() {
        let (a, b, c) = (holder(1), holder(2), holder(3));
        let holders = pinned(&[&a, &b, &c], 3);
        let lower = change(2, 2, &[&a, &b, &c]);
        assert_eq!(
            refusal(verify_key_holder_change(
                &signed_change(&lower, &[&a, &b]),
                &holders,
                DEVICE,
                NOW
            )),
            "NotEnoughSignatures"
        );
        let envelope = signed_change(&lower, &[&a, &b, &c]);
        let next = verify_key_holder_change(&envelope, &holders, DEVICE, NOW).expect("changed");
        assert_eq!(next.threshold(), 2);
    }

    #[test]
    fn a_single_holder_can_add_others_and_then_has_to_wait() {
        let (a, b, c) = (holder(1), holder(2), holder(3));
        let single = ReleaseKeyHolders::from_single_key(a.public_key().clone());
        assert!(single.has_only_one_holder());
        let add = change(2, 2, &[&a, &b]);
        assert_eq!(
            refusal(verify_key_holder_change(
                &signed_change(&add, &[&a]),
                &single,
                DEVICE,
                NOW
            )),
            "NewHolderDidNotSign"
        );
        assert_eq!(
            refusal(verify_key_holder_change(
                &signed_change(&add, &[&b]),
                &single,
                DEVICE,
                NOW
            )),
            "NotEnoughSignatures"
        );
        let two = verify_key_holder_change(&signed_change(&add, &[&a, &b]), &single, DEVICE, NOW)
            .expect("second holder");
        let until = NOW + SOLE_HOLDER_DELAY_SECS;
        assert_eq!(two.release_not_before(), until);

        let release_at = |now, version| ReleaseGrant {
            holders_version: version,
            not_before: now,
            expires_at: now + 3_600,
            ..release()
        };
        let early = signed(&release_at(until - 1, 2), &[&a, &b]);
        assert_eq!(
            refusal(verify_release(&early, &two, DEVICE, until - 1)),
            "Waiting"
        );
        verify_release(&early, &two, DEVICE, until).expect("after the wait");

        let again = change(3, 2, &[&a, &b, &c]);
        let three =
            verify_key_holder_change(&signed_change(&again, &[&a, &b, &c]), &two, DEVICE, NOW)
                .expect("third holder");
        assert_eq!(three.release_not_before(), until);
    }

    #[test]
    fn unusable_sets_are_refused_at_enrollment_and_when_loaded() {
        let (a, b) = (holder(1), holder(2));
        for (keys, threshold) in [
            (vec![], 2),
            (vec![&a], 1),
            (vec![&a], 3),
            (vec![&a, &b], 1),
            (vec![&a, &b], 3),
            (vec![&a, &a], 2),
        ] {
            let result = ReleaseKeyHolders::at_enrollment(public(&keys), threshold);
            assert_eq!(refusal(result), "InvalidHolders");
        }
        let many: Vec<_> = (1..=17).map(holder).collect();
        let too_many =
            ReleaseKeyHolders::at_enrollment(public(&many.iter().collect::<Vec<_>>()), 2);
        assert_eq!(refusal(too_many), "InvalidHolders");

        let good = pinned(&[&a, &b], 2);
        let mut saved = serde_json::to_value(&good).expect("json");
        assert_eq!(
            serde_json::from_value::<ReleaseKeyHolders>(saved.clone()).expect("load"),
            good
        );
        saved["threshold"] = 1.into();
        assert!(serde_json::from_value::<ReleaseKeyHolders>(saved).is_err());
    }

    #[test]
    fn a_release_for_a_device_that_checks_nothing_is_no_use_elsewhere() {
        let (a, b) = (holder(1), holder(2));
        let server_side = ReleaseKeyHolders::without_device(public(&[&a, &b])).expect("holders");
        let release = ReleaseGrant {
            holders_version: 0,
            ..release()
        };
        let envelope = signed(&release, &[&a, &b]);
        verify_release(&envelope, &server_side, DEVICE, NOW).expect("server side");
        assert_eq!(
            refusal(verify_release(
                &envelope,
                &pinned(&[&a, &b], 2),
                DEVICE,
                NOW
            )),
            "VersionMismatch"
        );
    }

    #[test]
    fn only_a_refusal_that_is_not_about_time_is_reported() {
        let entry = serde_json::json!({ "payload_jcs": "{}", "signatures": [] });
        let late = ReleaseError::OutsideValidity {
            not_before: 1,
            expires_at: 2,
            now: 3,
        };
        for quiet in [late, ReleaseError::Waiting { until: 4 }] {
            assert_eq!(quiet.report(CosignedKind::Release, &entry), None);
        }
        let report = ReleaseError::DeviceMismatch
            .report(CosignedKind::Release, &entry)
            .expect("report");
        assert_eq!(report["reason"], "release_not_applied");
        assert_eq!(report["payload_sha256"].as_str().map(str::len), Some(64));

        // What the server sent is not quoted.
        let odd = serde_json::json!({ "from": "the future" });
        let err = CosignedEnvelope::read(&odd).expect_err("no envelope");
        let report = err.report(CosignedKind::KeyHolders, &odd).expect("report");
        assert_eq!(report["reason"], "key_holder_change_not_applied");
        assert_eq!(report["error"], "not a signed envelope");
        assert!(report["payload_sha256"].is_null());
    }

    #[test]
    fn a_set_at_enrollment_has_the_moderator_first_and_each_key_once() {
        let [a, b] = [1, 2].map(|seed| ModeratorKeypair::from_secret_bytes(&[seed; 32]));
        let (moderator, other) = (a.public_key(), b.public_key().to_base64url());
        let set = ReleaseKeyHolders::with_moderator(moderator, &format!(" {other}, "), 2);
        assert_eq!(
            set.expect("holders").keys(),
            [a.public_key().clone(), b.public_key().clone()]
        );
        let alone = ReleaseKeyHolders::with_moderator(moderator, "", 2).expect("one holder");
        assert!(alone.has_only_one_holder());
        for (others, threshold) in [
            (moderator.to_base64url(), 2),
            (format!("{other},{other}"), 2),
            ("no key".to_owned(), 2),
            (other.clone(), 1),
            (other.clone(), 3),
        ] {
            assert!(ReleaseKeyHolders::with_moderator(moderator, &others, threshold).is_err());
        }
    }

    #[test]
    fn known_answer_release_envelope() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/release_kat.json");
        let raw = std::fs::read_to_string(path).expect("read release vector");
        let vector: serde_json::Value = serde_json::from_str(&raw).expect("parse");
        let holders: ReleaseKeyHolders =
            serde_json::from_value(vector["holders"].clone()).expect("holders");
        let envelope = serde_json::from_value(vector["release"].clone()).expect("release");
        let change = serde_json::from_value(vector["change"].clone()).expect("change");
        verify_release(&envelope, &holders, DEVICE, NOW).expect("release");
        let next = verify_key_holder_change(&change, &holders, DEVICE, NOW).expect("change");
        assert_eq!(next.version(), 2);
        assert_eq!(next.keys().len(), 3);
    }
}
