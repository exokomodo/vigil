//! The signed messages with which a person leaves Vigil alone, after a wait that their allies are told about.
//!
//! The device signs a notice of each step, and the server signs a receipt that it has the notice and has put it out to
//! the allies. Neither message ends anything. [`crate::solo_exit_count`] decides that on the device, from what the
//! person did there.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{CryptoError, build_signing_message, hex_encode};
use crate::input_check::validate_device_id;
use crate::jcs::{canonicalize_json_str, to_canonical_string};
use crate::policy::PolicyBundle;
use crate::protocol::{DeviceKeypair, DevicePublicKey, ServerKeypair, ServerPublicKey};

/// Domain separation prefix for the notices of a device.
pub const EXIT_NOTICE_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:solo-exit:v1\n";

/// Domain separation prefix for the receipts of the server.
pub const EXIT_RECEIPT_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:solo-exit-receipt:v1\n";

/// Shortest wait in days, which is also the usual one.
pub const MIN_EXIT_WAIT_DAYS: u64 = 14;

/// Longest wait in days.
pub const MAX_EXIT_WAIT_DAYS: u64 = 365;

pub(crate) const DAY_SECS: u64 = 86_400;
const EXIT_ID_PREFIX: &str = "exit_";

/// The wait in seconds for the days that a policy asks for when solo exit is enabled. A value outside the limits counts
/// as the nearest limit, and no value as [`MIN_EXIT_WAIT_DAYS`].
#[must_use]
pub fn exit_wait_secs(days: Option<u64>) -> u64 {
    days.unwrap_or(MIN_EXIT_WAIT_DAYS)
        .clamp(MIN_EXIT_WAIT_DAYS, MAX_EXIT_WAIT_DAYS)
        * DAY_SECS
}

/// Effective solo-exit settings read from a signed policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoloExitPolicy {
    /// Whether solo exit is enabled. When `false`, only a co-signed release can end protection.
    pub enabled: bool,
    /// The wait in days (clamped to [`MIN_EXIT_WAIT_DAYS`]..=[`MAX_EXIT_WAIT_DAYS`] via [`exit_wait_secs`]).
    pub wait_days: Option<u64>,
    /// Whether the device may finish an exit without server receipts after
    /// [`WITHOUT_SERVER_SECS`](crate::WITHOUT_SERVER_SECS) of running time. Always `false` when `enabled` is `false`.
    pub without_server: bool,
}

impl Default for SoloExitPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            wait_days: None,
            without_server: false,
        }
    }
}

impl SoloExitPolicy {
    /// Read the effective solo-exit settings of `policy`.
    ///
    /// A policy signed without `solo_exit_enabled` allows solo exit (backward compatible with older policies).
    /// `solo_exit_without_server` is opt-in (off when omitted) and is always off when solo exit is disabled.
    #[must_use]
    pub fn from_policy(policy: &PolicyBundle) -> Self {
        let enabled = policy.solo_exit_enabled.unwrap_or(true);
        Self {
            enabled,
            wait_days: policy.exit_wait_days,
            without_server: enabled && policy.solo_exit_without_server.unwrap_or(false),
        }
    }

    /// Wait in seconds when solo exit is enabled.
    #[must_use]
    pub fn wait_secs(self) -> u64 {
        exit_wait_secs(self.wait_days)
    }

    /// Whether offline [`ExitWay::WithoutServer`](crate::ExitWay::WithoutServer) exit is allowed by this policy.
    #[must_use]
    pub const fn allows_without_server(self) -> bool {
        self.enabled && self.without_server
    }
}

/// The wait that a policy asks for is outside the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "must be {MIN_EXIT_WAIT_DAYS} to {MAX_EXIT_WAIT_DAYS} days. Without it, the wait is {MIN_EXIT_WAIT_DAYS} days"
)]
pub struct ExitWaitError;

/// The solo-exit settings in a policy contradict each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cannot be enabled when solo_exit_enabled is false")]
pub struct SoloExitConfigError;

/// Refuse days outside the limits, for whoever signs or stores a policy. A device does not refuse a signed policy for
/// them, because that would throw away its other rules. It uses [`exit_wait_secs`].
///
/// # Errors
///
/// Returns [`ExitWaitError`] for a value below [`MIN_EXIT_WAIT_DAYS`] or above [`MAX_EXIT_WAIT_DAYS`].
pub fn check_exit_wait_days(days: Option<u64>) -> Result<(), ExitWaitError> {
    if days.is_none_or(|days| (MIN_EXIT_WAIT_DAYS..=MAX_EXIT_WAIT_DAYS).contains(&days)) {
        Ok(())
    } else {
        Err(ExitWaitError)
    }
}

/// Refuse contradictory solo-exit settings, for whoever signs or stores a policy. A device does not refuse a signed
/// policy for them; it treats `solo_exit_enabled = false` as disabling offline exit as well.
///
/// # Errors
///
/// Returns [`SoloExitConfigError`] if `solo_exit_enabled` is `Some(false)` and `solo_exit_without_server` is
/// `Some(true)`.
pub const fn check_solo_exit_config(policy: &PolicyBundle) -> Result<(), SoloExitConfigError> {
    if matches!(policy.solo_exit_enabled, Some(false))
        && matches!(policy.solo_exit_without_server, Some(true))
    {
        Err(SoloExitConfigError)
    } else {
        Ok(())
    }
}

/// Why a message, or something a person asked for, is refused.
#[derive(Debug, thiserror::Error)]
pub enum SoloExitError {
    /// The message is not canonical, not signed by the expected key, or not readable.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// The content of a message is not allowed, whoever signed it.
    #[error("invalid exit message: {0}")]
    InvalidMessage(&'static str),

    /// The message is for another device.
    #[error("signed for another device")]
    AnotherDevice,

    /// The receipt is for another exit, such as one that was cancelled.
    #[error("the receipt is for another exit")]
    AnotherExit,

    /// The receipt is for a step that this exit has not taken.
    #[error("the receipt is for a step that this exit has not taken")]
    AnotherStep,

    /// The receipt is for another notice of the same step.
    #[error("the receipt is for another notice")]
    AnotherNotice,

    /// The running clock could not be read, or went backwards.
    #[error("the running clock of the device cannot be used")]
    ClockUnknown,

    /// An exit of this device is running, or has been finished.
    #[error("an exit was already started on this device")]
    AlreadyStarted,

    /// The last declaration was less than 24 hours ago.
    #[error("an exit can be started once in 24 hours")]
    DeclaredRecently,

    /// The exit was cancelled, has lapsed or is finished.
    #[error("no exit is running")]
    NotRunning,

    /// The parts of a saved exit contradict each other.
    #[error("the saved exit does not fit together")]
    Damaged,

    /// The proof of a finished exit names another server key than the one that is known for the device.
    #[error("the receipts are from another server than the one of this device")]
    AnotherServer,

    /// The notices are not those of an exit that was finished.
    #[error("the exit was not finished")]
    NotFinished,

    /// The receipts do not show what the proof says about how the person left.
    #[error("the receipts do not fit how the person left")]
    WayNotProven,

    /// The exit cannot be confirmed yet.
    #[error("the exit cannot be confirmed yet")]
    TooEarly,

    /// The system gave no random numbers for the ID of an exit.
    #[error("the system gave no random numbers")]
    NoRandomNumbers,

    /// The signed policy in force disables leaving alone; only a co-signed release can end protection.
    #[error("leaving alone is disabled by the signed policy")]
    DisabledByPolicy,
}

/// A step of an exit, of which the device gives notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitStep {
    /// The person started the wait on the device.
    Declared,
    /// 24 hours or less are left.
    LastDay,
    /// The person confirmed, and protection ends.
    Finished,
    /// The person cancelled on the device.
    Cancelled,
    /// Nobody confirmed in time. Protection goes on.
    Lapsed,
}

/// What a device says about one step of an exit. There is no field for a reason, because an ally would read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitNotice {
    /// Random identifier: `exit_` and 32 lowercase hexadecimal digits.
    pub exit_id: String,
    /// The device that is to leave.
    pub device_id: String,
    /// What happened.
    pub step: ExitStep,
    /// The wait, fixed when the exit was declared.
    pub wait_secs: u64,
    /// Wall-clock time of the device (Unix seconds). It is only information. Nothing is counted by it.
    pub device_unix_ts: u64,
    /// [`ExitNotice::sha256`] of the notice before it in this exit. Left out for [`ExitStep::Declared`] alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
}

/// What the server says about a notice that it has and has put out to the allies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitReceipt {
    /// [`ExitNotice::exit_id`] of the notice.
    pub exit_id: String,
    /// The device that sent the notice.
    pub device_id: String,
    /// The step in the notice.
    pub step: ExitStep,
    /// [`ExitNotice::sha256`] of the notice.
    pub notice_sha256: String,
    /// Time by the server at which the notice arrived (Unix seconds).
    pub received_at: u64,
    /// Number of allies that the notice was put out to. The wait runs even if it is 0.
    pub allies_told: u32,
}

/// An [`ExitNotice`] or an [`ExitReceipt`] as it travels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedExitMessage {
    /// Canonical RFC 8785 JSON of the message.
    pub payload_jcs: String,
    /// Unpadded base64url Ed25519 signature.
    pub signature_ed25519: String,
}

/// What every heartbeat says about the latest exit of the device, so that the server can compare it with the notices that
/// it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitReport {
    /// [`ExitNotice::exit_id`]. Read it only if [`Self::is_well_formed`].
    pub exit_id: String,
    /// The step in the latest notice, sent or not.
    pub last_step: ExitStep,
    /// Whether the device has no receipt for that notice.
    pub receipt_missing: bool,
}

impl ExitReport {
    /// Whether the ID has the form of an exit ID, and so holds no text that somebody wrote.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        is_exit_id(&self.exit_id)
    }
}

impl ExitStep {
    /// The name in messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::LastDay => "last_day",
            Self::Finished => "finished",
            Self::Cancelled => "cancelled",
            Self::Lapsed => "lapsed",
        }
    }

    /// The step with this name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Declared,
            Self::LastDay,
            Self::Finished,
            Self::Cancelled,
            Self::Lapsed,
        ]
        .into_iter()
        .find(|step| step.as_str() == text)
    }

    /// Whether the exit goes on after this step.
    #[must_use]
    pub const fn is_running(self) -> bool {
        matches!(self, Self::Declared | Self::LastDay)
    }
}

impl ExitNotice {
    /// Lowercase hexadecimal SHA-256 of the canonical notice, without its signature.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::Crypto`] if canonicalization fails.
    pub fn sha256(&self) -> Result<String, SoloExitError> {
        let payload = to_canonical_string(self).map_err(CryptoError::from)?;
        Ok(hex_encode(&Sha256::digest(payload.as_bytes())))
    }

    pub(crate) fn check(&self) -> Result<(), SoloExitError> {
        check_ids(&self.exit_id, &self.device_id)?;
        if self.wait_secs != exit_wait_secs(Some(self.wait_secs / DAY_SECS)) {
            return Err(SoloExitError::InvalidMessage(
                "the wait must be 14 to 365 whole days",
            ));
        }
        match &self.previous_sha256 {
            None if self.step == ExitStep::Declared => Ok(()),
            Some(hash) if self.step != ExitStep::Declared && is_lower_hex(hash, 64) => Ok(()),
            _ => Err(SoloExitError::InvalidMessage(
                "every notice but the first must name the one before it",
            )),
        }
    }
}

impl ExitReceipt {
    fn check(&self) -> Result<(), SoloExitError> {
        check_ids(&self.exit_id, &self.device_id)?;
        if is_lower_hex(&self.notice_sha256, 64) {
            Ok(())
        } else {
            Err(SoloExitError::InvalidMessage(
                "the digest of the notice is malformed",
            ))
        }
    }
}

/// Sign `notice` with the key of the device.
///
/// # Errors
///
/// Returns [`SoloExitError`] if the content is not allowed or canonicalization fails.
pub fn sign_exit_notice(
    notice: &ExitNotice,
    keypair: &DeviceKeypair,
) -> Result<SignedExitMessage, SoloExitError> {
    notice.check()?;
    sign(notice, EXIT_NOTICE_DOMAIN_PREFIX, keypair)
}

/// Read a notice that the device `device_id` signed with `public_key`.
///
/// This checks one message. Whether the step may follow the ones before it, and whether it comes too early, is for the
/// server to decide, which has the others.
///
/// # Errors
///
/// Returns [`SoloExitError`] if the signature is not good, the content is not allowed, or it names another device.
pub fn verify_exit_notice(
    message: &SignedExitMessage,
    device_id: &str,
    public_key: &DevicePublicKey,
) -> Result<ExitNotice, SoloExitError> {
    let notice: ExitNotice = verify(message, EXIT_NOTICE_DOMAIN_PREFIX, public_key)?;
    notice.check()?;
    if notice.device_id != device_id {
        return Err(SoloExitError::AnotherDevice);
    }
    Ok(notice)
}

/// Sign `receipt` with the key of the server.
///
/// # Errors
///
/// Returns [`SoloExitError`] if the content is not allowed or canonicalization fails.
pub fn sign_exit_receipt(
    receipt: &ExitReceipt,
    keypair: &ServerKeypair,
) -> Result<SignedExitMessage, SoloExitError> {
    receipt.check()?;
    sign(receipt, EXIT_RECEIPT_DOMAIN_PREFIX, keypair)
}

/// Read a receipt that the server signed with `public_key`, and check that it covers exactly `notice`.
///
/// # Errors
///
/// Returns [`SoloExitError`] if the signature is not good, the content is not allowed, or the receipt is for another
/// device, exit, step or notice.
pub fn verify_exit_receipt(
    message: &SignedExitMessage,
    notice: &ExitNotice,
    public_key: &ServerPublicKey,
) -> Result<ExitReceipt, SoloExitError> {
    let receipt = read_exit_receipt(message, public_key)?;
    check_receipt_covers(&receipt, notice)?;
    Ok(receipt)
}

pub(crate) fn read_exit_receipt(
    message: &SignedExitMessage,
    public_key: &ServerPublicKey,
) -> Result<ExitReceipt, SoloExitError> {
    let receipt: ExitReceipt = verify(message, EXIT_RECEIPT_DOMAIN_PREFIX, public_key)?;
    receipt.check()?;
    Ok(receipt)
}

pub(crate) fn check_receipt_covers(
    receipt: &ExitReceipt,
    notice: &ExitNotice,
) -> Result<(), SoloExitError> {
    if receipt.device_id != notice.device_id {
        return Err(SoloExitError::AnotherDevice);
    }
    if receipt.exit_id != notice.exit_id {
        return Err(SoloExitError::AnotherExit);
    }
    if receipt.step != notice.step {
        return Err(SoloExitError::AnotherStep);
    }
    if receipt.notice_sha256 != notice.sha256()? {
        return Err(SoloExitError::AnotherNotice);
    }
    Ok(())
}

/// Check that `notices`, oldest first, are the steps of one exit of one device, each naming the one before it. Returns the
/// last one.
///
/// # Errors
///
/// Returns [`SoloExitError::InvalidMessage`] if the content of a notice is not allowed, and [`SoloExitError::Damaged`] if
/// the notices do not follow each other or there is none.
pub(crate) fn check_chain<'a>(
    notices: impl IntoIterator<Item = &'a ExitNotice>,
) -> Result<&'a ExitNotice, SoloExitError> {
    let mut notices = notices.into_iter();
    let mut previous = notices.next().ok_or(SoloExitError::Damaged)?;
    previous.check()?;
    if previous.step != ExitStep::Declared {
        return Err(SoloExitError::Damaged);
    }
    for notice in notices {
        notice.check()?;
        let expected = ExitNotice {
            step: notice.step,
            device_unix_ts: notice.device_unix_ts,
            previous_sha256: Some(previous.sha256()?),
            ..previous.clone()
        };
        let may_follow = previous.step.is_running()
            && (notice.step != ExitStep::LastDay || previous.step == ExitStep::Declared);
        if *notice != expected || !may_follow {
            return Err(SoloExitError::Damaged);
        }
        previous = notice;
    }
    Ok(previous)
}

/// A new random [`ExitNotice::exit_id`].
///
/// # Errors
///
/// Returns [`SoloExitError::NoRandomNumbers`] if the system gives none.
pub(crate) fn new_exit_id() -> Result<String, SoloExitError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| SoloExitError::NoRandomNumbers)?;
    Ok(format!("{EXIT_ID_PREFIX}{}", hex_encode(&random)))
}

fn sign<T: Serialize>(
    content: &T,
    domain_prefix: &[u8],
    keypair: &DeviceKeypair,
) -> Result<SignedExitMessage, SoloExitError> {
    let payload_jcs = to_canonical_string(content).map_err(CryptoError::from)?;
    let signature_ed25519 = keypair.sign_raw(&build_signing_message(domain_prefix, &payload_jcs));
    Ok(SignedExitMessage {
        payload_jcs,
        signature_ed25519,
    })
}

fn verify<T: DeserializeOwned + Serialize>(
    message: &SignedExitMessage,
    domain_prefix: &[u8],
    public_key: &DevicePublicKey,
) -> Result<T, SoloExitError> {
    let payload = &message.payload_jcs;
    if canonicalize_json_str(payload).map_err(CryptoError::from)? != *payload {
        return Err(CryptoError::NonCanonicalPayload.into());
    }
    public_key.verify_raw(
        &build_signing_message(domain_prefix, payload),
        &message.signature_ed25519,
    )?;
    let content: T = serde_json::from_str(payload).map_err(CryptoError::from)?;
    // One content has one text, and so one digest. A field that is null and not left out would be a second one.
    if to_canonical_string(&content).map_err(CryptoError::from)? != *payload {
        return Err(CryptoError::NonCanonicalPayload.into());
    }
    Ok(content)
}

fn check_ids(exit_id: &str, device_id: &str) -> Result<(), SoloExitError> {
    if !is_exit_id(exit_id) {
        return Err(SoloExitError::InvalidMessage("the exit ID is malformed"));
    }
    validate_device_id(device_id)
        .map_err(|_| SoloExitError::InvalidMessage("the device ID is malformed"))
}

fn is_exit_id(text: &str) -> bool {
    text.strip_prefix(EXIT_ID_PREFIX)
        .is_some_and(|random| is_lower_hex(random, 32))
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::HEARTBEAT_DOMAIN_PREFIX;

    const DEVICE: &str = "dev_solo_exit";

    fn declared() -> ExitNotice {
        ExitNotice {
            exit_id: format!("exit_{}", "0a".repeat(16)),
            device_id: DEVICE.to_owned(),
            step: ExitStep::Declared,
            wait_secs: 14 * DAY_SECS,
            device_unix_ts: 1_797_532_800,
            previous_sha256: None,
        }
    }

    fn receipt_for(notice: &ExitNotice) -> ExitReceipt {
        ExitReceipt {
            exit_id: notice.exit_id.clone(),
            device_id: notice.device_id.clone(),
            step: notice.step,
            notice_sha256: notice.sha256().expect("digest"),
            received_at: 1_797_532_805,
            allies_told: 2,
        }
    }

    #[test]
    fn the_name_of_a_step_is_the_one_in_messages() {
        for step in [
            ExitStep::Declared,
            ExitStep::LastDay,
            ExitStep::Finished,
            ExitStep::Cancelled,
            ExitStep::Lapsed,
        ] {
            assert_eq!(serde_json::json!(step), step.as_str());
            assert_eq!(ExitStep::parse(step.as_str()), Some(step));
        }
        assert_eq!(ExitStep::parse("started"), None);
    }

    #[test]
    fn the_nearest_limit_applies() {
        for (days, used) in [
            (None, 14),
            (Some(0), 14),
            (Some(13), 14),
            (Some(14), 14),
            (Some(21), 21),
            (Some(30), 30),
            (Some(90), 90),
            (Some(365), 365),
            (Some(366), 365),
            (Some(u64::MAX), 365),
        ] {
            assert_eq!(exit_wait_secs(days), used * 86_400);
        }
    }

    #[test]
    fn solo_exit_policy_defaults_and_disabling_overrides_offline_exit() {
        let mut policy = crate::build_starter_policy(
            crate::StarterProfileKind::Standard,
            "pol_1",
            "usr_1",
            None,
            1_797_532_800,
            30,
        );
        let default = SoloExitPolicy::from_policy(&policy);
        assert!(default.enabled);
        assert_eq!(default.wait_secs(), 14 * DAY_SECS);
        assert!(!default.allows_without_server());
        assert_eq!(check_solo_exit_config(&policy), Ok(()));

        policy.exit_wait_days = Some(90);
        policy.solo_exit_without_server = Some(true);
        let configured = SoloExitPolicy::from_policy(&policy);
        assert!(configured.enabled);
        assert_eq!(configured.wait_secs(), 90 * DAY_SECS);
        assert!(configured.allows_without_server());
        assert_eq!(check_solo_exit_config(&policy), Ok(()));

        // Contradictory settings are refused by check_solo_exit_config, and a device treats disabled as overriding
        // without_server.
        policy.solo_exit_enabled = Some(false);
        assert_eq!(check_solo_exit_config(&policy), Err(SoloExitConfigError));
        let disabled = SoloExitPolicy::from_policy(&policy);
        assert!(!disabled.enabled);
        assert!(!disabled.allows_without_server());

        policy.solo_exit_without_server = Some(false);
        assert_eq!(check_solo_exit_config(&policy), Ok(()));
    }

    #[test]
    fn a_notice_is_read_only_with_the_key_and_for_the_device_that_signed_it() {
        let key = DeviceKeypair::generate();
        let signed = sign_exit_notice(&declared(), &key).expect("sign");
        let read = verify_exit_notice(&signed, DEVICE, key.public_key()).expect("verify");
        assert_eq!(read, declared());
        assert!(matches!(
            verify_exit_notice(&signed, DEVICE, DeviceKeypair::generate().public_key()),
            Err(SoloExitError::Crypto(CryptoError::InvalidSignature))
        ));
        assert!(matches!(
            verify_exit_notice(&signed, "dev_other", key.public_key()),
            Err(SoloExitError::AnotherDevice)
        ));
    }

    #[test]
    fn every_changed_field_breaks_the_signature() {
        let key = DeviceKeypair::generate();
        let notice = declared();
        let signed_notice = sign_exit_notice(&notice, &key).expect("sign");
        let signed_receipt = sign_exit_receipt(&receipt_for(&notice), &key).expect("sign");
        for (message, field, value) in [
            (&signed_notice, "exit_id", serde_json::json!("exit_0")),
            (&signed_notice, "device_id", serde_json::json!("dev_other")),
            (&signed_notice, "step", serde_json::json!("finished")),
            (&signed_notice, "wait_secs", serde_json::json!(1)),
            (&signed_notice, "device_unix_ts", serde_json::json!(1)),
            (&signed_receipt, "notice_sha256", serde_json::json!("0")),
            (&signed_receipt, "received_at", serde_json::json!(1)),
            (&signed_receipt, "allies_told", serde_json::json!(9)),
        ] {
            let mut payload: serde_json::Value =
                serde_json::from_str(&message.payload_jcs).expect("json");
            payload[field] = value;
            let changed = SignedExitMessage {
                payload_jcs: to_canonical_string(&payload).expect("canonical"),
                signature_ed25519: message.signature_ed25519.clone(),
            };
            assert!(verify_exit_notice(&changed, DEVICE, key.public_key()).is_err());
            assert!(matches!(
                verify_exit_receipt(&changed, &notice, key.public_key()),
                Err(SoloExitError::Crypto(CryptoError::InvalidSignature))
            ));
        }
    }

    #[test]
    fn a_signature_for_another_kind_of_message_does_not_count() {
        let key = DeviceKeypair::generate();
        let notice = declared();
        let receipt = receipt_for(&notice);
        let as_receipt = sign(&receipt, EXIT_NOTICE_DOMAIN_PREFIX, &key).expect("sign");
        assert!(matches!(
            verify_exit_receipt(&as_receipt, &notice, key.public_key()),
            Err(SoloExitError::Crypto(CryptoError::InvalidSignature))
        ));
        for prefix in [EXIT_RECEIPT_DOMAIN_PREFIX, HEARTBEAT_DOMAIN_PREFIX] {
            let as_notice = sign(&notice, prefix, &key).expect("sign");
            assert!(matches!(
                verify_exit_notice(&as_notice, DEVICE, key.public_key()),
                Err(SoloExitError::Crypto(CryptoError::InvalidSignature))
            ));
        }
    }

    #[test]
    fn signed_content_that_is_not_allowed_is_refused() {
        let key = DeviceKeypair::generate();
        let hash = declared().sha256().expect("digest");
        let mut bad = Vec::new();
        for wait_secs in [0, 13 * DAY_SECS, 14 * DAY_SECS + 1, 366 * DAY_SECS] {
            bad.push(ExitNotice {
                wait_secs,
                ..declared()
            });
        }
        for exit_id in ["", "exit_", "exit_because I am afraid"] {
            bad.push(ExitNotice {
                exit_id: exit_id.to_owned(),
                ..declared()
            });
        }
        bad.push(ExitNotice {
            exit_id: format!("exit_{}", "0A".repeat(16)),
            ..declared()
        });
        bad.push(ExitNotice {
            device_id: "laptop".to_owned(),
            ..declared()
        });
        bad.push(ExitNotice {
            previous_sha256: Some(hash.clone()),
            ..declared()
        });
        for previous_sha256 in [None, Some("abc".to_owned()), Some(hash.to_uppercase())] {
            bad.push(ExitNotice {
                step: ExitStep::LastDay,
                previous_sha256,
                ..declared()
            });
        }
        for notice in bad {
            assert!(sign_exit_notice(&notice, &key).is_err());
            let signed = sign(&notice, EXIT_NOTICE_DOMAIN_PREFIX, &key).expect("sign");
            assert!(matches!(
                verify_exit_notice(&signed, &notice.device_id, key.public_key()),
                Err(SoloExitError::InvalidMessage(_))
            ));
        }
    }

    #[test]
    fn an_unknown_field_or_step_and_a_second_spelling_are_refused() {
        let key = DeviceKeypair::generate();
        let good: serde_json::Value = serde_json::to_value(declared()).expect("json");
        for (field, value) in [
            ("reason", serde_json::json!("text")),
            ("step", serde_json::json!("paused")),
            ("previous_sha256", serde_json::Value::Null),
        ] {
            let mut payload = good.clone();
            payload[field] = value;
            let signed = sign(&payload, EXIT_NOTICE_DOMAIN_PREFIX, &key).expect("sign");
            assert!(verify_exit_notice(&signed, DEVICE, key.public_key()).is_err());
        }
        let payload_jcs = serde_json::to_string_pretty(&good).expect("json");
        let signature_ed25519 = key.sign_raw(&build_signing_message(
            EXIT_NOTICE_DOMAIN_PREFIX,
            &payload_jcs,
        ));
        let spaced = SignedExitMessage {
            payload_jcs,
            signature_ed25519,
        };
        assert!(matches!(
            verify_exit_notice(&spaced, DEVICE, key.public_key()),
            Err(SoloExitError::Crypto(CryptoError::NonCanonicalPayload))
        ));
    }

    #[test]
    fn a_receipt_covers_one_notice_only() {
        let key = ServerKeypair::generate();
        let notice = declared();
        let read = |receipt: &ExitReceipt| {
            let signed = sign_exit_receipt(receipt, &key).expect("sign");
            verify_exit_receipt(&signed, &notice, key.public_key())
        };
        let good = receipt_for(&notice);
        assert_eq!(read(&good).expect("receipt"), good);
        assert!(matches!(
            read(&ExitReceipt {
                device_id: "dev_other".to_owned(),
                ..good.clone()
            }),
            Err(SoloExitError::AnotherDevice)
        ));
        assert!(matches!(
            read(&ExitReceipt {
                exit_id: format!("exit_{}", "0b".repeat(16)),
                ..good.clone()
            }),
            Err(SoloExitError::AnotherExit)
        ));
        assert!(matches!(
            read(&ExitReceipt {
                step: ExitStep::LastDay,
                ..good.clone()
            }),
            Err(SoloExitError::AnotherStep)
        ));
        assert!(matches!(
            read(&ExitReceipt {
                notice_sha256: "0".repeat(64),
                ..good.clone()
            }),
            Err(SoloExitError::AnotherNotice)
        ));
        let signed = sign_exit_receipt(&good, &key).expect("sign");
        assert!(matches!(
            verify_exit_receipt(&signed, &notice, ServerKeypair::generate().public_key()),
            Err(SoloExitError::Crypto(CryptoError::InvalidSignature))
        ));
    }

    // The vectors were signed with Python's `cryptography` (OpenSSL), which also wrote the canonical text.
    #[test]
    fn known_answer_messages() {
        #[derive(Deserialize)]
        struct Vectors {
            device_id: String,
            device_public_key: String,
            server_public_key: String,
            notices: Vec<NoticeVector>,
            receipts: Vec<ReceiptVector>,
        }
        #[derive(Deserialize)]
        struct NoticeVector {
            content: ExitNotice,
            sha256: String,
            signed: SignedExitMessage,
        }
        #[derive(Deserialize)]
        struct ReceiptVector {
            content: ExitReceipt,
            signed: SignedExitMessage,
        }

        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/solo_exit_kat.json");
        let raw = std::fs::read_to_string(path).expect("read vectors");
        let vectors: Vectors = serde_json::from_str(&raw).expect("parse");
        let device = DeviceKeypair::from_secret_bytes(&[0x29; 32]);
        let server = ServerKeypair::from_secret_bytes(&[0x2a; 32]);
        assert_eq!(
            device.public_key().to_base64url(),
            vectors.device_public_key
        );
        assert_eq!(
            server.public_key().to_base64url(),
            vectors.server_public_key
        );

        assert_eq!(vectors.notices.len(), 5);
        for vector in &vectors.notices {
            assert_eq!(vector.content.sha256().expect("digest"), vector.sha256);
            let signed = sign_exit_notice(&vector.content, &device).expect("sign");
            assert_eq!(signed, vector.signed);
            let read = verify_exit_notice(&vector.signed, &vectors.device_id, device.public_key());
            assert_eq!(read.expect("verify"), vector.content);
        }
        assert_eq!(vectors.receipts.len(), 2);
        for (vector, notice) in vectors.receipts.iter().zip(&vectors.notices) {
            let signed = sign_exit_receipt(&vector.content, &server).expect("sign");
            assert_eq!(signed, vector.signed);
            let read = verify_exit_receipt(&vector.signed, &notice.content, server.public_key());
            assert_eq!(read.expect("verify"), vector.content);
        }
    }
}
