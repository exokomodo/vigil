//! What a device client needs besides decisions on traffic: enrollment, signed requests and heartbeats, trusted
//! time, and grants.
//!
//! No function here takes the device's private key. Where something has to be signed, one function returns the
//! bytes, the caller signs them, and a second one checks the signature against the public key before it is used.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_char;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vigil_core::{
    ANSWER_SIGNATURE_FIELD, AnswerRecord, ClockHealth, CryptoError, DeviceClock, DevicePublicKey,
    EnrollmentAnswer, EnrollmentError, EnrollmentRequest, GrantNotUsable, GrantRefusal, GrantUses,
    HeartbeatPayload, ModeratorPublicKey, ProtectionTier, ReleaseKeyHolders, SendOrder,
    ServerPublicKey, SignedEnvelope, SignedHeartbeat, TamperEventKind, TargetMismatch,
    TelemetrySeverity, UnlockGrant, UseReports, attach_heartbeat_signature, check_device_grant,
    check_grant_usable, check_release_holders, device_request_signing_message, device_short_id,
    heartbeat_may_be_recorded, heartbeat_signing_message, next_heartbeat_wait, records_use,
    verify_heartbeat_answer,
};

use crate::{BASE64_STANDARD, FfiError, requests, run_ffi_json};
use base64::Engine as _;

const ENROLL_PATH: &str = "/api/v1/enroll";
const HEARTBEAT_PATH: &str = "/api/v1/heartbeat";

/// The fields of `TelemetryCounters`.
const COUNTERS: [&str; 4] = [
    "dns_queries_total",
    "dns_blocked",
    "sni_blocked",
    "bypass_attempts_blocked",
];

impl From<CryptoError> for FfiError {
    fn from(err: CryptoError) -> Self {
        let code = match &err {
            CryptoError::KeyIdMismatch { .. } => "wrong_key",
            CryptoError::InvalidSignature => "invalid_signature",
            CryptoError::InvalidKey(_) => "invalid_key",
            CryptoError::PolicyRollback(_) | CryptoError::PolicyVersionConflict { .. } => {
                "rollback"
            }
            CryptoError::PolicyExpiredOrNotYetValid { .. } => "not_in_force",
            CryptoError::PolicyForAnotherTarget {
                mismatch: TargetMismatch::User,
                ..
            } => "another_user",
            CryptoError::PolicyForAnotherTarget {
                mismatch: TargetMismatch::Device,
                ..
            } => "another_device",
            _ => "unreadable",
        };
        Self::new(code, &err)
    }
}

impl From<EnrollmentError> for FfiError {
    fn from(err: EnrollmentError) -> Self {
        match err {
            EnrollmentError::Crypto(err) => err.into(),
            EnrollmentError::Offline(err) => Self::new("unreadable", &err),
            EnrollmentError::ModeratorNotAHolder => Self::new("moderator_not_a_holder", &err),
        }
    }
}

impl FfiError {
    /// The error for a refused `envelope`, with what has to be reported about it.
    fn refused_grant(err: &GrantRefusal, envelope: &serde_json::Value) -> Self {
        let code = match err {
            GrantRefusal::NotAnEnvelope(_) | GrantRefusal::Unreadable { .. } => "unreadable",
            GrantRefusal::NotSigned(CryptoError::KeyIdMismatch { .. }) => "wrong_key",
            GrantRefusal::NotSigned(_) => "invalid_signature",
            GrantRefusal::SingleSignatureRelease { .. } => "needs_cosigned_release",
            GrantRefusal::AnotherDevice => "another_device",
        };
        let mut error = Self::new(code, err);
        if let Some(metadata) = err.report(envelope) {
            error.tamper_kind = Some(TamperEventKind::PolicyRollbackAttempt);
            error.tamper_severity = Some(TelemetrySeverity::HighTamper);
            error.tamper_metadata = Some(metadata);
        }
        error
    }
}

impl From<GrantNotUsable> for FfiError {
    fn from(err: GrantNotUsable) -> Self {
        let code = match err {
            GrantNotUsable::NotYetValid { .. } => "not_yet_valid",
            GrantNotUsable::Expired { .. } => "expired",
            GrantNotUsable::AlreadyUsed { .. } => "already_used",
        };
        Self::new(code, &err)
    }
}

pub(crate) fn decode_b64(name: &str, value: &str) -> Result<Vec<u8>, FfiError> {
    BASE64_STANDARD
        .decode(value.trim())
        .map_err(|e| format!("invalid base64 in {name}: {e}").into())
}

/// The clock to store, and what it says.
#[derive(Debug, Serialize)]
struct ClockReading {
    clock: DeviceClock,
    /// Also when `clock_tampered`: the best time known, which never goes back.
    trusted_now: u64,
    clock_tampered: bool,
    /// Whether the server confirmed the time since the clock was started, and nothing is wrong with it.
    clock_verified: bool,
    /// Whether the server confirmed the time since the clock was started, also when `clock_tampered`.
    clock_confirmed: bool,
    /// Latest trusted time, to keep for the next start.
    high_water_unix_ts: u64,
    /// Latest trusted time that goes back to an answer of the server, to keep as well.
    confirmed_unix_ts: u64,
    tamper_kind: Option<TamperEventKind>,
    tamper_severity: Option<TelemetrySeverity>,
    tamper_metadata: Option<serde_json::Value>,
}

impl ClockReading {
    fn new(clock: DeviceClock, health: ClockHealth) -> Self {
        let tampered = health.is_tampered();
        Self {
            trusted_now: health.trusted_now(),
            clock_tampered: tampered,
            clock_verified: clock.is_verified(),
            clock_confirmed: clock.is_confirmed(),
            high_water_unix_ts: clock.high_water_unix_ts(),
            confirmed_unix_ts: clock.confirmed_unix_ts(),
            tamper_kind: tampered.then_some(TamperEventKind::ClockTamper),
            tamper_severity: tampered.then_some(TelemetrySeverity::HighTamper),
            tamper_metadata: health.tamper_metadata(),
            clock,
        }
    }
}

/// JSON request payload for `vigil_ffi_resume_clock`. Every field is required.
#[derive(Debug, Deserialize)]
struct ResumeClockRequest {
    /// The `high_water_unix_ts` that was saved last.
    high_water_unix_ts: u64,
    /// The `confirmed_unix_ts` that was saved with it.
    confirmed_unix_ts: u64,
    monotonic_secs: u64,
    wall_unix_ts: u64,
}

/// JSON request payload for `vigil_ffi_check_clock` and `vigil_ffi_peek_clock`. Every field is required.
#[derive(Debug, Deserialize)]
struct CheckClockRequest {
    clock: DeviceClock,
    monotonic_secs: u64,
    wall_unix_ts: u64,
}

/// JSON request payload for `vigil_ffi_prepare_enrollment`. Every field is required. It carries the token, so it is
/// not `Debug`.
#[derive(Deserialize)]
struct PrepareEnrollmentRequest {
    enrollment_token: String,
    device_name: String,
    platform: String,
    /// Unpadded base64url.
    device_pk_b64: String,
    protection_tier: ProtectionTier,
    moderator_pk_b64: String,
    /// The moderator public keys that can release the device together.
    release_holder_pks_b64: Vec<String>,
    release_threshold: u32,
}

/// JSON response data for `vigil_ffi_prepare_enrollment`.
#[derive(Serialize)]
struct PrepareEnrollmentResponse {
    path: &'static str,
    body_b64: String,
    /// The key holders to pin, for `vigil_ffi_verify_release`.
    holders: ReleaseKeyHolders,
    /// Whether nobody can release the device until a second holder is added.
    only_one_holder: bool,
}

/// JSON request payload for `vigil_ffi_verify_enrollment`. Every field is required. It carries the offline secret, so
/// it is not `Debug`.
#[derive(Deserialize)]
struct VerifyEnrollmentRequest {
    answer: EnrollmentAnswer,
    moderator_pk_b64: String,
    /// The monotonic clock when the request was sent.
    asked_at_monotonic_secs: u64,
    answered_after_secs: u64,
    wall_unix_ts: u64,
}

/// JSON response data for `vigil_ffi_verify_enrollment`.
#[derive(Serialize)]
struct VerifyEnrollmentResponse {
    device_id: String,
    user_id: String,
    server_pk_b64: String,
    offline_secret_b64: String,
    device_short_id_hex: String,
    /// Not verified yet. It goes through `vigil_ffi_verify_policy`.
    initial_policy: Option<SignedEnvelope>,
    /// To save, for `vigil_ffi_report_grant_uses`. No grant was used on a device that has just enrolled.
    use_reports: UseReports,
    #[serde(flatten)]
    reading: ClockReading,
}

/// JSON request payload for `vigil_ffi_prepare_device_request`, and part of the one for
/// `vigil_ffi_finish_device_request`.
#[derive(Debug, Deserialize)]
struct DeviceRequest {
    method: String,
    path: String,
    /// The device's wall clock, sent along with the request.
    timestamp: u64,
    /// The exact bytes of the body. Left out if there is none.
    #[serde(default)]
    body_b64: String,
}

impl DeviceRequest {
    fn signing_message(&self) -> Result<Vec<u8>, FfiError> {
        let body = decode_b64("body_b64", &self.body_b64)?;
        Ok(device_request_signing_message(
            &self.method,
            &self.path,
            self.timestamp,
            &body,
        ))
    }
}

/// JSON response data of the functions that return something to sign.
#[derive(Debug, Serialize)]
struct MessageToSign {
    message_b64: String,
}

/// JSON request payload for `vigil_ffi_finish_device_request`.
#[derive(Debug, Deserialize)]
struct FinishDeviceRequest {
    #[serde(flatten)]
    request: DeviceRequest,
    device_id: String,
    device_pk_b64: String,
    /// The 64 bytes of the Ed25519 signature.
    signature_b64: String,
}

/// JSON response data for `vigil_ffi_finish_device_request`.
#[derive(Debug, Serialize)]
struct SignedDeviceRequest {
    headers: DeviceHeaders,
}

#[derive(Debug, Serialize)]
struct DeviceHeaders {
    #[serde(rename = "X-Device-Id")]
    device_id: String,
    #[serde(rename = "X-Device-Timestamp")]
    timestamp: String,
    #[serde(rename = "X-Device-Signature")]
    signature: String,
}

/// JSON request payload for `vigil_ffi_prepare_heartbeat`. Every field is required.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareHeartbeatRequest {
    /// The highest number the server may have seen, or 0.
    last_seq: u64,
    /// As `vigil_ffi_check_clock` returned it just before.
    clock: DeviceClock,
    /// A [`HeartbeatPayload`] without `seq`. `health_flags.clock_verified` is filled in from `clock`.
    heartbeat: serde_json::Map<String, serde_json::Value>,
}

/// JSON response data for `vigil_ffi_prepare_heartbeat`.
#[derive(Debug, Serialize)]
struct PrepareHeartbeatResponse {
    /// To save as `last_seq` before the heartbeat is sent.
    seq: u64,
    /// To hand back unchanged.
    payload_json: String,
    message_b64: String,
}

/// JSON request payload for `vigil_ffi_finish_heartbeat`. Every field is required.
#[derive(Debug, Deserialize)]
struct FinishHeartbeatRequest {
    payload_json: String,
    device_pk_b64: String,
    signature_b64: String,
}

/// JSON response data for `vigil_ffi_finish_heartbeat`.
#[derive(Debug, Serialize)]
struct FinishHeartbeatResponse {
    path: &'static str,
    body_b64: String,
}

/// JSON request payload for `vigil_ffi_settle_failed_heartbeat`.
#[derive(Debug, Deserialize)]
struct SettleFailedHeartbeatRequest {
    /// The number of the heartbeat that failed.
    seq: u64,
    /// Whether there was a connection to the server.
    connected: bool,
    /// The HTTP status, if an answer arrived.
    #[serde(default)]
    status: Option<u16>,
}

/// JSON response data for `vigil_ffi_settle_failed_heartbeat`.
#[derive(Debug, Serialize)]
struct SettleFailedHeartbeatResponse {
    last_seq: u64,
}

/// JSON request payload for `vigil_ffi_verify_heartbeat_answer`. Every field is required but the last three. The first
/// two of these go together, and the third needs them.
#[derive(Debug, Deserialize)]
struct VerifyHeartbeatAnswerRequest {
    /// As it arrived, with the fields that this version does not know.
    answer: serde_json::Value,
    device_id: String,
    server_pk_b64: String,
    clock: DeviceClock,
    /// The monotonic clock when the heartbeat was sent.
    asked_at_monotonic_secs: u64,
    answered_after_secs: u64,
    wall_unix_ts: u64,
    active_policy_version: u64,
    /// The wait between heartbeats that the device's verified policy sets.
    heartbeat_interval_sec: u64,
    /// The uses that the device has saved.
    grant_uses: GrantUses,
    /// The body that `vigil_ffi_finish_heartbeat` returned and that was sent. Without it, nobody can tell whether the
    /// answer belongs to it.
    #[serde(default)]
    request_body_b64: Option<String>,
    /// What the device has saved, or `{}` if there is nothing yet.
    #[serde(default)]
    answer_record: Option<AnswerRecord>,
    /// For a heartbeat with `one_use_grants`.
    #[serde(default)]
    use_report: Option<SentUseReport>,
}

/// What `vigil_ffi_verify_heartbeat_answer` needs to know which grants need no further report.
#[derive(Debug, Deserialize)]
struct SentUseReport {
    /// What the device has saved.
    use_reports: UseReports,
    /// The trusted time at which the report was made.
    trusted_now: u64,
}

/// Something that the device has to report.
#[derive(Debug, Serialize)]
struct Finding {
    #[serde(rename = "tamper_kind")]
    kind: TamperEventKind,
    #[serde(rename = "tamper_severity")]
    severity: TelemetrySeverity,
    #[serde(rename = "tamper_metadata")]
    metadata: serde_json::Value,
}

/// JSON response data for `vigil_ffi_verify_heartbeat_answer`.
#[derive(Debug, Serialize)]
// Each is one word of the C ABI, which cannot be changed any more.
#[allow(clippy::struct_excessive_bools)]
struct VerifyHeartbeatAnswerResponse {
    /// Whether the events and counters that were sent may be forgotten.
    acknowledged: bool,
    /// Whether the server has a newer policy than the active one.
    fetch_policy: bool,
    /// Whether the server has grants for the device.
    fetch_grants: bool,
    usage_schema_version: Option<u32>,
    /// Whether the next heartbeat may have `one_use_grants`. After a failed heartbeat, it may not.
    reads_grant_uses: bool,
    /// Whether the server reads reports about denied categories, for `vigil_ffi_check_categories`.
    reads_category_reports: bool,
    /// Whether the server reads reports about limits. For `vigil_ffi_check_apps`.
    reads_limit_reports: bool,
    /// To save. `None` if the request had no `use_report`.
    use_reports: Option<UseReports>,
    /// How long to wait before the next heartbeat. The server can only shorten the interval of the policy.
    next_heartbeat_sec: u64,
    /// To save together with the time. Uses end sooner if time was set back.
    grant_uses: GrantUses,
    /// By how much the server's time set trusted time back, or makes it wait.
    set_back_secs: u64,
    /// To save together with the time. `None` if the request had none.
    answer_record: Option<AnswerRecord>,
    /// To report, besides what the reading says.
    findings: Vec<Finding>,
    #[serde(flatten)]
    reading: ClockReading,
}

/// JSON request payload for `vigil_ffi_verify_grant`, and part of the one for `vigil_ffi_begin_grant_use`. Every field
/// is required.
#[derive(Debug, Deserialize)]
struct GrantRequest {
    /// The signed envelope, as the server sent it.
    envelope: serde_json::Value,
    moderator_pk_b64: String,
    device_id: String,
    /// The uses that the device has saved.
    grant_uses: GrantUses,
    trusted_now: u64,
}

/// JSON request payload for `vigil_ffi_begin_grant_use`. Every field is required.
#[derive(Debug, Deserialize)]
struct BeginGrantUseRequest {
    #[serde(flatten)]
    request: GrantRequest,
    /// As `vigil_ffi_peek_clock` returned it for this decision.
    clock_tampered: bool,
}

/// JSON response data for `vigil_ffi_verify_grant`.
#[derive(Debug, Serialize)]
struct VerifyGrantResponse {
    grant: UnlockGrant,
    payload_sha256_hex: String,
    moderator_key_id: String,
    /// `false` if the grant starts later.
    active: bool,
    /// Whether the grant needs `vigil_ffi_begin_grant_use` before it opens anything.
    records_use: bool,
}

/// JSON response data for `vigil_ffi_begin_grant_use`.
#[derive(Debug, Serialize)]
struct BeginGrantUseResponse {
    /// To save before the grant takes effect.
    grant_uses: GrantUses,
    ends_at: u64,
}

/// JSON request payload for `vigil_ffi_report_grant_uses`. Every field is required but `use_reports`.
#[derive(Debug, Deserialize)]
struct ReportGrantUsesRequest {
    /// What the device has saved. Left out if there is none or it cannot be read. The grants that began until now are
    /// then unknown until their use is saved, and never count as not used.
    #[serde(default)]
    use_reports: Option<UseReports>,
    /// The uses that the device has saved.
    grant_uses: GrantUses,
    /// The verified grants that the device has now.
    grants: Vec<UnlockGrant>,
    /// The IDs of the grants whose use could not be saved.
    not_saved: BTreeSet<String>,
    trusted_now: u64,
}

/// JSON response data for `vigil_ffi_report_grant_uses`.
#[derive(Debug, Serialize)]
struct ReportGrantUsesResponse {
    /// To save.
    use_reports: UseReports,
    /// For the heartbeat, if the server reads it. `None` if there is nothing to report.
    one_use_grants: Option<BTreeMap<String, Option<u64>>>,
}

requests!(
    // The policy in an enrollment answer is handed on, still signed, to `vigil_ffi_verify_policy`.
    without_policy: ResumeClockRequest, CheckClockRequest, PrepareEnrollmentRequest, VerifyEnrollmentRequest,
        DeviceRequest, FinishDeviceRequest, PrepareHeartbeatRequest, FinishHeartbeatRequest,
        SettleFailedHeartbeatRequest, VerifyHeartbeatAnswerRequest, GrantRequest, BeginGrantUseRequest,
        ChooseReportsRequest, ReportGrantUsesRequest,
);

fn handle_resume_clock(req: &ResumeClockRequest) -> ClockReading {
    let mut clock = DeviceClock::resume(
        req.wall_unix_ts,
        req.monotonic_secs,
        req.high_water_unix_ts,
        req.confirmed_unix_ts,
    );
    let health = clock.check(req.monotonic_secs, req.wall_unix_ts);
    ClockReading::new(clock, health)
}

fn handle_check_clock(mut req: CheckClockRequest) -> ClockReading {
    let health = req.clock.check(req.monotonic_secs, req.wall_unix_ts);
    ClockReading::new(req.clock, health)
}

fn handle_peek_clock(mut req: CheckClockRequest) -> ClockReading {
    let health = req.clock.peek(req.monotonic_secs, req.wall_unix_ts);
    ClockReading::new(req.clock, health)
}

fn handle_prepare_enrollment(
    req: PrepareEnrollmentRequest,
) -> Result<PrepareEnrollmentResponse, FfiError> {
    let moderator = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)?;
    let keys = req
        .release_holder_pks_b64
        .iter()
        .map(|key| ModeratorPublicKey::from_base64url(key))
        .collect::<Result<Vec<_>, _>>()?;
    let holders = ReleaseKeyHolders::at_enrollment(keys, req.release_threshold)
        .map_err(|e| FfiError::new("invalid_holders", &e))?;
    check_release_holders(&holders, &moderator)?;
    let device_key = DevicePublicKey::from_base64url(&req.device_pk_b64)?;
    let body = EnrollmentRequest::new(
        req.enrollment_token,
        req.device_name,
        req.platform,
        &device_key,
        req.protection_tier,
    );
    Ok(PrepareEnrollmentResponse {
        path: ENROLL_PATH,
        body_b64: json_b64(&body)?,
        only_one_holder: holders.has_only_one_holder(),
        holders,
    })
}

pub(crate) fn json_b64(body: &impl Serialize) -> Result<String, FfiError> {
    serde_json::to_vec(body)
        .map(|bytes| BASE64_STANDARD.encode(bytes))
        .map_err(|e| e.to_string().into())
}

fn handle_verify_enrollment(
    req: VerifyEnrollmentRequest,
) -> Result<VerifyEnrollmentResponse, FfiError> {
    let moderator = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)?;
    let enrolled = req.answer.verify(&moderator)?;
    let mut clock =
        DeviceClock::at_enrollment(enrolled.server_unix_ts, req.asked_at_monotonic_secs);
    let anchored = clock.anchor(
        enrolled.server_unix_ts,
        req.asked_at_monotonic_secs,
        req.answered_after_secs,
        req.wall_unix_ts,
    );
    let short_id = u32::from_be_bytes(device_short_id(&enrolled.device_id));
    Ok(VerifyEnrollmentResponse {
        device_short_id_hex: format!("{short_id:08X}"),
        device_id: enrolled.device_id,
        user_id: enrolled.user_id,
        server_pk_b64: enrolled.server_key.to_base64url(),
        offline_secret_b64: enrolled.offline_secret.to_base64url(),
        initial_policy: enrolled.initial_policy,
        use_reports: UseReports::default(),
        reading: ClockReading::new(clock, anchored.health),
    })
}

fn handle_prepare_device_request(req: &DeviceRequest) -> Result<MessageToSign, FfiError> {
    Ok(MessageToSign {
        message_b64: BASE64_STANDARD.encode(req.signing_message()?),
    })
}

fn handle_finish_device_request(req: FinishDeviceRequest) -> Result<SignedDeviceRequest, FfiError> {
    let device_key = DevicePublicKey::from_base64url(&req.device_pk_b64)?;
    let signature = decode_b64("signature_b64", &req.signature_b64)?;
    Ok(SignedDeviceRequest {
        headers: DeviceHeaders {
            signature: device_key.accept_signature(&req.request.signing_message()?, &signature)?,
            device_id: req.device_id,
            timestamp: req.request.timestamp.to_string(),
        },
    })
}

fn handle_prepare_heartbeat(
    req: PrepareHeartbeatRequest,
) -> Result<PrepareHeartbeatResponse, FfiError> {
    let mut fields = req.heartbeat;
    // The payload type fills these in, because an older device may leave them out. Here, what was not counted must
    // not be signed as 0, or as no events.
    if !fields.contains_key("events") {
        return Err("the heartbeat has no events field".to_owned().into());
    }
    for counter in COUNTERS {
        if fields
            .get("counters_since_last")
            .and_then(|counters| counters.get(counter))
            .is_none()
        {
            return Err(format!("the heartbeat has no {counter} in counters_since_last").into());
        }
    }
    let seq = req
        .last_seq
        .checked_add(1)
        .ok_or_else(|| "no sequence number is left".to_owned())?;
    fields.insert("seq".to_owned(), seq.into());
    let given = serde_json::Value::from(fields);
    // The cause can quote the heartbeat, so it is left out.
    let mut payload = HeartbeatPayload::deserialize(&given)
        .map_err(|_| "a field of the heartbeat is missing or has a wrong value".to_owned())?;
    let taken = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
    if !keeps_every_field(&given, &taken) {
        return Err("the heartbeat has a field that is not known"
            .to_owned()
            .into());
    }
    payload.health_flags.clock_verified = Some(req.clock.is_verified());
    Ok(PrepareHeartbeatResponse {
        seq,
        message_b64: BASE64_STANDARD.encode(heartbeat_signing_message(&payload)?),
        payload_json: serde_json::to_string(&payload).map_err(|e| e.to_string())?,
    })
}

/// Whether `taken` has every field of `given`. A field without a value may be missing, because it says nothing.
fn keeps_every_field(given: &serde_json::Value, taken: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (given, taken) {
        (Value::Object(given), Value::Object(taken)) => given.iter().all(|(name, value)| {
            taken
                .get(name)
                .map_or(value.is_null() || *value == serde_json::json!([]), |kept| {
                    keeps_every_field(value, kept)
                })
        }),
        (Value::Array(given), Value::Array(taken)) => {
            given.len() == taken.len()
                && std::iter::zip(given, taken)
                    .all(|(given, taken)| keeps_every_field(given, taken))
        }
        _ => true,
    }
}

fn handle_finish_heartbeat(
    req: &FinishHeartbeatRequest,
) -> Result<FinishHeartbeatResponse, FfiError> {
    let payload: HeartbeatPayload =
        serde_json::from_str(&req.payload_json).map_err(|e| crate::unreadable_json(&e))?;
    let device_key = DevicePublicKey::from_base64url(&req.device_pk_b64)?;
    let signature = decode_b64("signature_b64", &req.signature_b64)?;
    let signed = attach_heartbeat_signature(payload, &signature, &device_key)?;
    Ok(FinishHeartbeatResponse {
        path: HEARTBEAT_PATH,
        body_b64: json_b64(&signed)?,
    })
}

fn handle_settle_failed_heartbeat(
    req: &SettleFailedHeartbeatRequest,
) -> Result<SettleFailedHeartbeatResponse, FfiError> {
    if !req.connected && req.status.is_some() {
        return Err("a status needs a connection".to_owned().into());
    }
    let maybe_recorded = req.connected && req.status.is_none_or(heartbeat_may_be_recorded);
    Ok(SettleFailedHeartbeatResponse {
        last_seq: if maybe_recorded {
            req.seq
        } else {
            req.seq.saturating_sub(1)
        },
    })
}

fn handle_verify_heartbeat_answer(
    mut req: VerifyHeartbeatAnswerRequest,
) -> Result<VerifyHeartbeatAnswerResponse, FfiError> {
    let server_key = ServerPublicKey::from_base64url(&req.server_pk_b64)?;
    let request_body = match (&req.request_body_b64, &req.answer_record) {
        (Some(body), Some(_)) => decode_b64("request_body_b64", body)?,
        (None, None) => {
            // A caller from before the signature of the answer. Only that of the time is checked for it.
            if let Some(fields) = req.answer.as_object_mut() {
                fields.remove(ANSWER_SIGNATURE_FIELD);
            }
            Vec::new()
        }
        _ => {
            return Err("request_body_b64 and answer_record go together"
                .to_owned()
                .into());
        }
    };
    let verified = verify_heartbeat_answer(
        &server_key,
        &req.device_id,
        &request_body,
        req.answer.to_string().as_bytes(),
    )
    .map_err(|e| match e {
        CryptoError::InvalidPayloadJson(e) => FfiError::from(crate::unreadable_json(&e)),
        e => e.into(),
    })?;
    // Read before the answer is taken over, so that a request that makes no sense changes nothing.
    let mut sent_uses = match req.use_report {
        Some(_) if request_body.is_empty() => {
            return Err("use_report needs request_body_b64".to_owned().into());
        }
        Some(report) => {
            let sent: SignedHeartbeat =
                serde_json::from_slice(&request_body).map_err(|e| crate::unreadable_json(&e))?;
            Some((report, sent.payload.one_use_grants.unwrap_or_default()))
        }
        None => None,
    };
    let mut record = req.answer_record.clone().unwrap_or_default();
    let taken = req.clock.take_answer(
        &verified,
        &mut record,
        req.asked_at_monotonic_secs,
        req.answered_after_secs,
        req.wall_unix_ts,
    );
    req.grant_uses.set_back(taken.anchored.set_back_secs);
    let answer = verified.answer;
    if let (Some((report, sent)), true) = (
        &mut sent_uses,
        taken.acknowledged && answer.reads_grant_uses,
    ) {
        let until = report.trusted_now.min(answer.server_unix_ts);
        report.use_reports.acknowledge(sent, until);
    }
    Ok(VerifyHeartbeatAnswerResponse {
        acknowledged: taken.acknowledged,
        fetch_policy: answer.latest_policy_version > req.active_policy_version,
        fetch_grants: !answer.pending_grant_ids.is_empty(),
        usage_schema_version: answer.usage_schema_version,
        reads_grant_uses: answer.reads_grant_uses,
        reads_category_reports: answer.reads_category_reports,
        reads_limit_reports: answer.reads_limit_reports,
        use_reports: sent_uses.map(|(report, _)| report.use_reports),
        next_heartbeat_sec: next_heartbeat_wait(
            Duration::from_secs(req.heartbeat_interval_sec),
            // An answer from before the request says nothing about now.
            answer.next_heartbeat_sec.filter(|_| taken.acknowledged),
        )
        .as_secs(),
        grant_uses: req.grant_uses,
        set_back_secs: taken.anchored.set_back_secs,
        answer_record: req.answer_record.map(|_| record),
        findings: taken
            .findings
            .iter()
            .map(|finding| {
                let (kind, severity, metadata) = finding.event();
                Finding {
                    kind,
                    severity,
                    metadata,
                }
            })
            .collect(),
        reading: ClockReading::new(req.clock, taken.anchored.health),
    })
}

/// JSON request payload for `vigil_ffi_choose_reports`.
#[derive(Debug, Deserialize)]
struct ChooseReportsRequest {
    /// As an earlier call returned it. Left out after a start.
    #[serde(default)]
    order: SendOrder,
    /// The places of the reports that left the list since then, each as it was when that report left.
    #[serde(default)]
    removed: Vec<usize>,
    /// How many reports wait, the oldest first.
    len: usize,
    /// How many fit in one heartbeat.
    room: usize,
}

/// JSON response data for `vigil_ffi_choose_reports`.
#[derive(Debug, Serialize)]
struct ChooseReportsResponse {
    /// The places of the reports to send now, which rise.
    places: Vec<usize>,
    /// To hand back next time, unless the time of the answer is refused.
    order: SendOrder,
    /// To hand back next time if it is refused, so that the others go first.
    order_after_refusal: SendOrder,
    /// Whether some report has then never gone out.
    more_after_refusal: bool,
}

fn handle_choose_reports(req: &ChooseReportsRequest) -> ChooseReportsResponse {
    let mut order = req.order.clone();
    for &place in &req.removed {
        order.remove(place);
    }
    let mut kept = order.clone();
    kept.keep(req.len, req.room);
    ChooseReportsResponse {
        places: order.next(req.len, req.room),
        more_after_refusal: kept.has_never_sent(req.len),
        order_after_refusal: kept,
        order,
    }
}

fn handle_verify_grant(req: &GrantRequest) -> Result<VerifyGrantResponse, FfiError> {
    let moderator = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)?;
    let (verified, _) = check_device_grant(&req.envelope, &moderator, &req.device_id)
        .map_err(|err| FfiError::refused_grant(&err, &req.envelope))?;
    let active = match check_grant_usable(&verified.grant, &req.grant_uses, req.trusted_now) {
        Ok(()) => true,
        Err(GrantNotUsable::NotYetValid { .. }) => false,
        Err(err) => return Err(err.into()),
    };
    Ok(VerifyGrantResponse {
        active,
        records_use: records_use(&verified.grant),
        grant: verified.grant,
        payload_sha256_hex: verified.payload_sha256_hex,
        moderator_key_id: verified.moderator_key_id,
    })
}

fn handle_begin_grant_use(req: BeginGrantUseRequest) -> Result<BeginGrantUseResponse, FfiError> {
    if req.clock_tampered {
        return Err(FfiError::new(
            "clock_tampered",
            &"no grant is used while the clock counts as tampered with",
        ));
    }
    let mut req = req.request;
    let moderator = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)?;
    let (verified, _) = check_device_grant(&req.envelope, &moderator, &req.device_id)
        .map_err(|err| FfiError::refused_grant(&err, &req.envelope))?;
    let grant = verified.grant;
    check_grant_usable(&grant, &req.grant_uses, req.trusted_now)?;
    if records_use(&grant) {
        req.grant_uses.begin(&grant, req.trusted_now);
    }
    Ok(BeginGrantUseResponse {
        ends_at: req
            .grant_uses
            .ends_at(&grant.grant_id)
            .unwrap_or(grant.expires_at),
        grant_uses: req.grant_uses,
    })
}

fn handle_report_grant_uses(req: ReportGrantUsesRequest) -> ReportGrantUsesResponse {
    let mut use_reports = req
        .use_reports
        .unwrap_or_else(|| UseReports::after_upgrade(req.trusted_now));
    use_reports.add(&req.grants, req.trusted_now);
    use_reports.doubt(&req.not_saved);
    ReportGrantUsesResponse {
        one_use_grants: use_reports.to_send(&req.grant_uses),
        use_reports,
    }
}

/// Start trusted time again after a restart, from the wall clock and the latest trusted time that was saved.
///
/// The time counts as verified only once the server has answered.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ResumeClockRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_resume_clock(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_resume_clock(&req))
    })
}

/// Look at both clocks just before a heartbeat, and return the clock to store with what it says.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckClockRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_check_clock(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_check_clock(req))
    })
}

/// Look at both clocks for a decision between two heartbeats, and return the clock to store with what it says.
///
/// Unlike `vigil_ffi_check_clock`, this does not move the time that the server's next answer has to reach, so it can
/// run while a heartbeat is under way.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckClockRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_peek_clock(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_peek_clock(req))
    })
}

/// Check the keys to pin, and return the body of the enrollment request. It comes before the token is used up.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `PrepareEnrollmentRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_prepare_enrollment(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_prepare_enrollment)
}

/// Check the server's answer to an enrollment against the pinned moderator key, and return what to save.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyEnrollmentRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_enrollment(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_verify_enrollment)
}

/// Return the bytes that the device key has to sign for a request.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `DeviceRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_prepare_device_request(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_prepare_device_request(&req))
}

/// Check the signature of a request, and return the headers to send.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `FinishDeviceRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_finish_device_request(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_finish_device_request)
}

/// Number a heartbeat, and return the bytes that the device key has to sign for it.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `PrepareHeartbeatRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_prepare_heartbeat(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_prepare_heartbeat)
}

/// Check the signature of a heartbeat, and return the body to send as a device request.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `FinishHeartbeatRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_finish_heartbeat(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_finish_heartbeat(&req))
}

/// Work out which sequence number counts as used after a heartbeat without a verified answer.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `SettleFailedHeartbeatRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_settle_failed_heartbeat(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_settle_failed_heartbeat(&req))
}

/// Check that the pinned server signed the answer to a heartbeat for this device, and take over its time.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyHeartbeatAnswerRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_heartbeat_answer(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_verify_heartbeat_answer)
}

/// Say which of the events that wait go into the next heartbeat, when there are more than fit in one.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ChooseReportsRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_choose_reports(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_choose_reports(&req))
    })
}

/// Check that the pinned moderator signed a grant for this device, and that it is not over or used up.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `GrantRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_grant(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_verify_grant(&req))
}

/// Check a grant again and begin its use, just before it opens something.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `BeginGrantUseRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_begin_grant_use(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_begin_grant_use)
}

/// Say what a heartbeat reports about the grants for one use: whether each was used, and when its use ends.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ReportGrantUsesRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_report_grant_uses(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_report_grant_uses(req))
    })
}

#[cfg(test)]
mod tests;
