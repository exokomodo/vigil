//! Wakes a managed Apple device with a push from Apple's push service (APNs) when an MDM command waits for it.
//!
//! Without a push, a device fetches a queued command only when it checks in for another reason. The push carries
//! nothing but the device's `PushMagic`, and the device then connects to `PUT /api/v1/mdm/connect`.
//!
//! The push certificate and its key are read from files that the operator names, never from the database. A
//! server without them starts, and says in its log and to the operator that managed Apple devices are not woken.
//!
//! A push that fails is recorded and tried again with a growing delay, by [`sweep`]. A device that does not connect
//! after [`UNANSWERED_AFTER_PUSHES`] pushes that Apple took, or whose token Apple rejects, is reported to the user's
//! moderators, with an audit entry, instead of waiting in silence.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use vigil_core::TelemetrySeverity;

use crate::AppState;
use crate::db::{DbError, DueMdmPush, MdmPushResult};
use crate::mdm_signature::{Der, TAG_CONTEXT_0, TAG_INTEGER, TAG_OID, TAG_SEQUENCE, TAG_SET, Tlv};
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};

/// Apple's push service for devices in use. The server connects to it, so self-hosters have to allow it.
pub const APPLE_PUSH_ENDPOINT: &str = "https://api.push.apple.com";

/// How long before the certificate ends the operator is warned: 30 days.
pub const EXPIRY_WARNING_SECS: u64 = 30 * 86_400;

/// The wait after the first attempt. Each further attempt doubles it, up to [`LONGEST_PUSH_WAIT_SECS`].
pub const FIRST_PUSH_WAIT_SECS: u64 = 60;

/// The longest wait between two attempts.
pub const LONGEST_PUSH_WAIT_SECS: u64 = 3_600;

/// Pushes that Apple took without the device connecting, after which its moderators are told.
pub const UNANSWERED_AFTER_PUSHES: u32 = 4;

/// The longest time for one push.
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// The audit action when a device does not answer pushes.
pub const MDM_PUSH_UNANSWERED: &str = "MDM_PUSH_UNANSWERED";

/// The audit action when Apple rejects the token of a device.
pub const MDM_PUSH_TOKEN_REJECTED: &str = "MDM_PUSH_TOKEN_REJECTED";

/// `0.9.2342.19200300.100.1.1`, the `UID` attribute of the subject, which holds the topic of an MDM push certificate.
const OID_USER_ID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01];

const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;

/// Why the push certificate cannot be used. The server does not start with one that it cannot use. No variant
/// quotes the files.
#[derive(Debug, thiserror::Error)]
pub enum PushCertificateError {
    /// A file could not be read.
    #[error("{} cannot be read: {source}", path.display())]
    Read {
        /// The file that was named.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },
    /// Only one of the certificate and its key was named.
    #[error("the push certificate needs both --apns-cert and --apns-key")]
    Incomplete,
    /// The certificate file has no PEM `CERTIFICATE` block.
    #[error("the certificate file has no PEM certificate")]
    NoCertificate,
    /// The certificate is not an X.509 certificate that this server reads.
    #[error("the push certificate is not a readable X.509 certificate")]
    Malformed,
    /// The certificate has no topic in the `UID` of its subject, as Apple's MDM push certificates have.
    #[error(
        "the push certificate names no topic in the UID of its subject; is it an MDM push certificate?"
    )]
    NoTopic,
    /// The address of the push service is not https, or http to a loopback address.
    #[error("the push service address must be https, or http for a loopback address")]
    Endpoint,
    /// The certificate and key could not be made into a client identity.
    #[error(
        "the push certificate and its key cannot be used together; check that the key is the certificate's"
    )]
    Identity,
}

/// What the server reads from the push certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCertificate {
    /// The APNs topic, such as `com.apple.mgmt.External.<uuid>`.
    pub topic: String,
    /// When the certificate ends, as a Unix timestamp.
    pub not_after: u64,
}

/// Read the first certificate of a PEM file.
///
/// # Errors
///
/// Returns [`PushCertificateError`] if there is no certificate, it cannot be read, or it names no topic.
pub fn read_push_certificate(pem: &[u8]) -> Result<PushCertificate, PushCertificateError> {
    let der = first_pem_block(pem, "CERTIFICATE").ok_or(PushCertificateError::NoCertificate)?;
    parse_push_certificate(&der)
}

fn first_pem_block(pem: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let (_, rest) = text.split_once(&begin)?;
    let (body, _) = rest.split_once(&end)?;
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(compact).ok()
}

fn parse_push_certificate(der: &[u8]) -> Result<PushCertificate, PushCertificateError> {
    let malformed = |_| PushCertificateError::Malformed;
    let mut outer = Der::new(der, 0);
    let mut certificate = outer
        .expect(TAG_SEQUENCE)
        .map_err(malformed)?
        .children()
        .map_err(malformed)?;
    let mut tbs = certificate
        .expect(TAG_SEQUENCE)
        .map_err(malformed)?
        .children()
        .map_err(malformed)?;
    tbs.optional(TAG_CONTEXT_0).map_err(malformed)?;
    tbs.expect(TAG_INTEGER).map_err(malformed)?;
    tbs.expect(TAG_SEQUENCE).map_err(malformed)?;
    tbs.expect(TAG_SEQUENCE).map_err(malformed)?;
    let mut validity = tbs
        .expect(TAG_SEQUENCE)
        .map_err(malformed)?
        .children()
        .map_err(malformed)?;
    validity.any().map_err(malformed)?;
    let not_after = parse_time(validity.any().map_err(malformed)?)?;
    let subject = tbs.expect(TAG_SEQUENCE).map_err(malformed)?;
    let topic = subject_user_id(subject)?.ok_or(PushCertificateError::NoTopic)?;
    Ok(PushCertificate { topic, not_after })
}

fn subject_user_id(subject: Tlv<'_>) -> Result<Option<String>, PushCertificateError> {
    let malformed = |_| PushCertificateError::Malformed;
    let mut names = subject.children().map_err(malformed)?;
    while !names.is_empty() {
        let mut set = names
            .expect(TAG_SET)
            .map_err(malformed)?
            .children()
            .map_err(malformed)?;
        while !set.is_empty() {
            let mut attribute = set
                .expect(TAG_SEQUENCE)
                .map_err(malformed)?
                .children()
                .map_err(malformed)?;
            let oid = attribute.expect(TAG_OID).map_err(malformed)?.value;
            let value = attribute.any().map_err(malformed)?;
            if oid != OID_USER_ID {
                continue;
            }
            if !matches!(
                value.tag,
                TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING
            ) {
                return Err(PushCertificateError::Malformed);
            }
            let topic =
                std::str::from_utf8(value.value).map_err(|_| PushCertificateError::Malformed)?;
            let is_usable = !topic.is_empty()
                && topic.len() <= 255
                && topic.chars().all(|c| c.is_ascii_graphic());
            if !is_usable {
                return Err(PushCertificateError::Malformed);
            }
            return Ok(Some(topic.to_owned()));
        }
    }
    Ok(None)
}

/// A `UTCTime` or `GeneralizedTime` in UTC, as a Unix timestamp.
fn parse_time(time: Tlv<'_>) -> Result<u64, PushCertificateError> {
    let text = std::str::from_utf8(time.value).map_err(|_| PushCertificateError::Malformed)?;
    let digits = text
        .strip_suffix('Z')
        .ok_or(PushCertificateError::Malformed)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PushCertificateError::Malformed);
    }
    let (year, rest) = match (time.tag, digits.len()) {
        (TAG_UTC_TIME, 12) => {
            let short = number(&digits[..2])?;
            (
                if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                },
                &digits[2..],
            )
        }
        (TAG_GENERALIZED_TIME, 14) => (number(&digits[..4])?, &digits[4..]),
        _ => return Err(PushCertificateError::Malformed),
    };
    let field = |i: usize| number(&rest[i..i + 2]);
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    let valid = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 61
        && year >= 1970;
    if !valid {
        return Err(PushCertificateError::Malformed);
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(secs).map_err(|_| PushCertificateError::Malformed)
}

fn number(digits: &str) -> Result<i64, PushCertificateError> {
    digits.parse().map_err(|_| PushCertificateError::Malformed)
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Why Apple will never deliver to a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRejection {
    /// `410`: the token is no longer active for the topic, as after the MDM profile was removed or the device erased.
    Unregistered,
    /// `400 BadDeviceToken`: the token is not valid, or is for the other environment.
    BadDeviceToken,
    /// `400 DeviceTokenNotForTopic`: the token belongs to another push certificate.
    DeviceTokenNotForTopic,
}

impl TokenRejection {
    /// The word for it in the audit log and the alert.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::BadDeviceToken => "bad_device_token",
            Self::DeviceTokenNotForTopic => "device_token_not_for_topic",
        }
    }
}

/// What became of one push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// Apple's push service took it.
    Accepted,
    /// Apple will never deliver to this token.
    Rejected {
        /// The HTTP status of Apple's answer.
        status: u16,
        /// Why.
        reason: TokenRejection,
    },
    /// It did not arrive this time: no answer, a refused certificate, too many requests, or Apple's trouble.
    Failed {
        /// The HTTP status of Apple's answer, if there was one.
        status: Option<u16>,
    },
}

impl PushOutcome {
    /// Classify Apple's answer: its status and the `reason` in its body.
    #[must_use]
    pub fn from_answer(status: u16, body: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Answer {
            reason: Option<String>,
        }
        let reason = serde_json::from_slice::<Answer>(body)
            .ok()
            .and_then(|answer| answer.reason);
        match (status, reason.as_deref()) {
            (200, _) => Self::Accepted,
            (410, _) => Self::Rejected {
                status,
                reason: TokenRejection::Unregistered,
            },
            (400, Some("BadDeviceToken")) => Self::Rejected {
                status,
                reason: TokenRejection::BadDeviceToken,
            },
            (400, Some("DeviceTokenNotForTopic")) => Self::Rejected {
                status,
                reason: TokenRejection::DeviceTokenNotForTopic,
            },
            _ => Self::Failed {
                status: Some(status),
            },
        }
    }
}

/// Sends one MDM push. [`ApnsClient`] is the real one. Tests use their own.
#[async_trait]
pub trait PushSender: Send + Sync {
    /// Push to the device with `token`, with `{"mdm": push_magic}` as the payload.
    async fn push(&self, token: &[u8], push_magic: &str) -> PushOutcome;
}

/// Sends pushes to Apple's push service over HTTP/2, with the push certificate as the TLS client identity.
pub struct ApnsClient {
    client: reqwest::Client,
    endpoint: String,
    topic: String,
}

impl ApnsClient {
    /// A client for `endpoint` that authenticates with the certificate and key in `identity_pem` and pushes to
    /// `topic`. `endpoint` must be https, or http for a loopback address, which tests use.
    ///
    /// # Errors
    ///
    /// Returns [`PushCertificateError::Endpoint`] for another address, and [`PushCertificateError::Identity`] if
    /// the PEM cannot be a client identity.
    pub fn new(
        identity_pem: &[u8],
        topic: &str,
        endpoint: &str,
    ) -> Result<Self, PushCertificateError> {
        let endpoint = endpoint.trim_end_matches('/');
        let url = reqwest::Url::parse(endpoint).map_err(|_| PushCertificateError::Endpoint)?;
        let host = url.host_str().unwrap_or_default();
        let is_loopback = host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        let allowed = url.scheme() == "https" || (url.scheme() == "http" && is_loopback);
        if !allowed || url.path() != "/" || url.query().is_some() {
            return Err(PushCertificateError::Endpoint);
        }
        // Whatever the parser says about the PEM could quote it.
        let identity = reqwest::Identity::from_pem(identity_pem)
            .map_err(|_| PushCertificateError::Identity)?;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .identity(identity)
            .http2_prior_knowledge()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PUSH_TIMEOUT)
            .build()
            .map_err(|_| PushCertificateError::Identity)?;
        Ok(Self {
            client,
            endpoint: endpoint.to_owned(),
            topic: topic.to_owned(),
        })
    }
}

#[async_trait]
impl PushSender for ApnsClient {
    async fn push(&self, token: &[u8], push_magic: &str) -> PushOutcome {
        let mut token_hex = String::with_capacity(token.len() * 2);
        for byte in token {
            let _ = write!(token_hex, "{byte:02x}");
        }
        let sent = self
            .client
            .post(format!("{}/3/device/{token_hex}", self.endpoint))
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "mdm")
            .json(&serde_json::json!({ "mdm": push_magic }))
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(err) => {
                // The error names the address, which is Apple's, and no token.
                tracing::warn!(error = %err.without_url(), "an MDM push did not reach Apple's push service");
                return PushOutcome::Failed { status: None };
            }
        };
        let status = response.status().as_u16();
        let body = response.bytes().await.unwrap_or_default();
        PushOutcome::from_answer(status, &body)
    }
}

/// Pushes since the server started, over all devices. Never says whose.
#[derive(Debug, Default)]
struct PushCounts {
    accepted: AtomicU64,
    failed: AtomicU64,
    rejected: AtomicU64,
}

/// What wakes managed Apple devices: a sender, and what its certificate says.
pub struct ApplePush {
    sender: Arc<dyn PushSender>,
    certificate: PushCertificate,
    counts: PushCounts,
}

impl ApplePush {
    /// Push with `sender`, whose certificate says `certificate`.
    #[must_use]
    pub fn new(sender: Arc<dyn PushSender>, certificate: PushCertificate) -> Self {
        Self {
            sender,
            certificate,
            counts: PushCounts::default(),
        }
    }

    /// Push to `endpoint` with the certificate in `cert_file` and its key in `key_file`. The files are read once, now.
    ///
    /// # Errors
    ///
    /// Returns [`PushCertificateError`] if a file cannot be read or the certificate cannot be used.
    pub fn from_files(
        cert_file: &Path,
        key_file: &Path,
        endpoint: &str,
    ) -> Result<Self, PushCertificateError> {
        let read = |path: &Path| {
            std::fs::read(path).map_err(|source| PushCertificateError::Read {
                path: path.to_owned(),
                source,
            })
        };
        let mut identity = read(cert_file)?;
        let certificate = read_push_certificate(&identity)?;
        identity.push(b'\n');
        identity.extend_from_slice(&read(key_file)?);
        let client = ApnsClient::new(&identity, &certificate.topic, endpoint);
        // The key is not needed again, so it does not stay in memory for longer than this.
        identity.fill(0);
        let client = client?;
        Ok(Self::new(Arc::new(client), certificate))
    }

    /// What the certificate says.
    #[must_use]
    pub const fn certificate(&self) -> &PushCertificate {
        &self.certificate
    }

    /// What sends the pushes.
    #[must_use]
    pub fn sender(&self) -> &dyn PushSender {
        self.sender.as_ref()
    }
}

/// Whether the push certificate still works, for the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateState {
    /// No certificate was named, so no managed Apple device is woken.
    NotConfigured,
    /// It works for longer than [`EXPIRY_WARNING_SECS`].
    Valid,
    /// It ends within [`EXPIRY_WARNING_SECS`]. It has to be renewed with Apple.
    ExpiresSoon,
    /// It ended. Apple refuses pushes with it.
    Expired,
}

impl CertificateState {
    /// The state of a certificate that ends at `not_after`, at `now`.
    #[must_use]
    pub const fn at(not_after: u64, now: u64) -> Self {
        if now >= not_after {
            Self::Expired
        } else if not_after - now <= EXPIRY_WARNING_SECS {
            Self::ExpiresSoon
        } else {
            Self::Valid
        }
    }
}

/// How waking managed Apple devices works, for the operator. About the server only.
#[derive(Debug, Clone, Serialize)]
pub struct ApplePushStatus {
    /// Whether a push certificate was named.
    pub configured: bool,
    /// Whether the certificate still works.
    pub certificate: CertificateState,
    /// When it ends. Null without one.
    pub certificate_expires_at: Option<u64>,
    /// Its topic. Null without one.
    pub topic: Option<String>,
    /// Pushes that Apple took since the server started.
    pub pushes_accepted: u64,
    /// Pushes that did not arrive since then, and are tried again.
    pub pushes_failed: u64,
    /// Pushes to tokens that Apple rejected since then.
    pub pushes_rejected: u64,
}

/// How waking managed Apple devices works on this server, at the server clock's current time.
#[must_use]
pub fn status(state: &AppState) -> ApplePushStatus {
    let Some(push) = &state.apple_push else {
        return ApplePushStatus {
            configured: false,
            certificate: CertificateState::NotConfigured,
            certificate_expires_at: None,
            topic: None,
            pushes_accepted: 0,
            pushes_failed: 0,
            pushes_rejected: 0,
        };
    };
    let now = state.clock.now_unix_ts();
    ApplePushStatus {
        configured: true,
        certificate: CertificateState::at(push.certificate.not_after, now),
        certificate_expires_at: Some(push.certificate.not_after),
        topic: Some(push.certificate.topic.clone()),
        pushes_accepted: push.counts.accepted.load(Ordering::Relaxed),
        pushes_failed: push.counts.failed.load(Ordering::Relaxed),
        pushes_rejected: push.counts.rejected.load(Ordering::Relaxed),
    }
}

/// The wait after `attempts` attempts.
#[must_use]
pub fn wait_after(attempts: u32) -> u64 {
    let doublings = attempts.saturating_sub(1).min(16);
    FIRST_PUSH_WAIT_SECS
        .saturating_mul(1 << doublings)
        .min(LONGEST_PUSH_WAIT_SECS)
}

/// Wake the device of `udid`, because a command was queued for it. The push is stored first, so that [`sweep`]
/// tries again if this attempt fails or the server has no certificate yet.
///
/// # Errors
///
/// Returns [`DbError`] if the database fails. What Apple does is recorded and no error.
pub async fn wake(state: &AppState, udid: &str) -> Result<(), DbError> {
    state.db.want_mdm_push(udid, state.clock.now_unix_ts())?;
    push_due(state, Some(udid)).await.map(drop)
}

/// Push to every device that is due, report those that do not answer, and return how many pushes were made. Does
/// nothing without a push certificate.
///
/// # Errors
///
/// Returns [`DbError`] if the database fails.
pub async fn sweep(state: &AppState) -> Result<usize, DbError> {
    push_due(state, None).await
}

async fn push_due(state: &AppState, udid: Option<&str>) -> Result<usize, DbError> {
    let Some(push) = &state.apple_push else {
        return Ok(0);
    };
    let now = state.clock.now_unix_ts();
    let due = state.db.due_mdm_pushes(now, LONGEST_PUSH_WAIT_SECS, udid)?;
    let mut pushed = 0;
    for device in due {
        if device.pushes_sent >= UNANSWERED_AFTER_PUSHES && device.reported_at.is_none() {
            report_unanswered(state, &device, now).await?;
        }
        let outcome = match STANDARD.decode(device.push_token_b64.as_bytes()) {
            Ok(token) if !token.is_empty() => push.sender.push(&token, &device.push_magic).await,
            // Apple would say the same.
            _ => PushOutcome::Rejected {
                status: 400,
                reason: TokenRejection::BadDeviceToken,
            },
        };
        pushed += 1;
        let attempts = device.attempts.saturating_add(1);
        let next = Some(now.saturating_add(wait_after(attempts)));
        match outcome {
            PushOutcome::Accepted => {
                push.counts.accepted.fetch_add(1, Ordering::Relaxed);
                let result = MdmPushResult::Accepted;
                state
                    .db
                    .record_mdm_push(&device.udid, result, Some(200), now, next)?;
            }
            PushOutcome::Failed { status } => {
                push.counts.failed.fetch_add(1, Ordering::Relaxed);
                let result = MdmPushResult::Failed;
                state
                    .db
                    .record_mdm_push(&device.udid, result, status, now, next)?;
            }
            PushOutcome::Rejected { status, reason } => {
                push.counts.rejected.fetch_add(1, Ordering::Relaxed);
                report_rejected(state, &device, status, reason, now).await?;
            }
        }
    }
    Ok(pushed)
}

/// Tell the moderators once that the device does not connect although Apple took the pushes.
async fn report_unanswered(state: &AppState, device: &DueMdmPush, now: u64) -> Result<(), DbError> {
    let details = serde_json::json!({
        "pushes_sent": device.pushes_sent,
        "waiting_since": device.waiting_since,
        "last_checkin_at": device.last_checkin_at,
    });
    let is_new = state.db.in_transaction(|tx| {
        if !tx.mark_mdm_push_reported(&device.udid, now)? {
            return Ok::<_, DbError>(false);
        }
        tx.append_audit_log(
            "system",
            "apple-push",
            MDM_PUSH_UNANSWERED,
            Some(&device.device_id),
            &details,
            now,
        )?;
        Ok(true)
    })?;
    if is_new {
        let alert = AlertMessage::new(
            TelemetrySeverity::Warn,
            NoticeKind::MdmPushUnanswered,
            device.device_id.clone(),
            device.user_id.clone(),
            now,
            &AlertDetails::MdmPushUnanswered {
                pushes_sent: device.pushes_sent,
                waiting_since: device.waiting_since,
                last_checkin_at: device.last_checkin_at,
            },
        );
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, &device.user_id, &alert)
            .await;
    }
    Ok(())
}

/// Stop pushing to a token that Apple rejected, and tell the moderators. Nothing is pushed again until the device
/// sends another token, so this happens once for each token.
async fn report_rejected(
    state: &AppState,
    device: &DueMdmPush,
    status: u16,
    reason: TokenRejection,
    now: u64,
) -> Result<(), DbError> {
    let details = serde_json::json!({
        "apns_status": status,
        "reason": reason.as_str(),
        "waiting_since": device.waiting_since,
        "last_checkin_at": device.last_checkin_at,
    });
    state.db.in_transaction(|tx| {
        tx.record_mdm_push(
            &device.udid,
            MdmPushResult::Rejected,
            Some(status),
            now,
            None,
        )?;
        tx.append_audit_log(
            "system",
            "apple-push",
            MDM_PUSH_TOKEN_REJECTED,
            Some(&device.device_id),
            &details,
            now,
        )?;
        Ok::<_, DbError>(())
    })?;
    let alert = AlertMessage::new(
        TelemetrySeverity::HighTamper,
        NoticeKind::MdmPushTokenRejected,
        device.device_id.clone(),
        device.user_id.clone(),
        now,
        &AlertDetails::MdmPushTokenRejected {
            apns_status: status,
            reason,
            last_checkin_at: device.last_checkin_at,
        },
    );
    let _ = state
        .dispatcher
        .dispatch_for_user(&state.db, &device.user_id, &alert)
        .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(content.len()).expect("short")];
        out.extend_from_slice(content);
        out
    }

    fn time(tag: u8, text: &str) -> Tlv<'static> {
        let bytes: &'static [u8] = Box::leak(text.as_bytes().to_vec().into_boxed_slice());
        let encoded: &'static [u8] = Box::leak(tlv(tag, bytes).into_boxed_slice());
        Der::new(encoded, 0).any().expect("tlv")
    }

    #[test]
    fn times_of_both_kinds_are_read_in_utc() {
        assert_eq!(
            parse_time(time(TAG_UTC_TIME, "700101000000Z")).expect("epoch"),
            0
        );
        assert_eq!(
            parse_time(time(TAG_UTC_TIME, "270101000000Z")).expect("2027"),
            1_798_761_600
        );
        assert_eq!(
            parse_time(time(TAG_GENERALIZED_TIME, "20280229235959Z")).expect("leap day"),
            1_835_481_599
        );
        assert_eq!(
            parse_time(time(TAG_UTC_TIME, "491231235959Z")).expect("2049"),
            2_524_607_999
        );
    }

    #[test]
    fn malformed_times_are_refused() {
        for (tag, text) in [
            (TAG_UTC_TIME, "2701010000Z"),
            (TAG_UTC_TIME, "270101000000"),
            (TAG_UTC_TIME, "271301000000Z"),
            (TAG_UTC_TIME, "27010100000aZ"),
            (TAG_GENERALIZED_TIME, "270101000000Z"),
            (TAG_GENERALIZED_TIME, "19690101000000Z"),
            (TAG_OID, "270101000000Z"),
        ] {
            assert!(parse_time(time(tag, text)).is_err(), "{text}");
        }
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        assert!(matches!(
            read_push_certificate(b"no pem here"),
            Err(PushCertificateError::NoCertificate)
        ));
        let truncated = "-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            read_push_certificate(truncated.as_bytes()),
            Err(PushCertificateError::Malformed)
        ));
        assert!(matches!(
            parse_push_certificate(&[0x30, 0x80, 0x30]),
            Err(PushCertificateError::Malformed)
        ));
    }

    #[test]
    fn apple_answers_are_classified() {
        assert_eq!(PushOutcome::from_answer(200, b""), PushOutcome::Accepted);
        assert_eq!(
            PushOutcome::from_answer(410, br#"{"reason":"Unregistered","timestamp":1}"#),
            PushOutcome::Rejected {
                status: 410,
                reason: TokenRejection::Unregistered
            }
        );
        assert_eq!(
            PushOutcome::from_answer(400, br#"{"reason":"BadDeviceToken"}"#),
            PushOutcome::Rejected {
                status: 400,
                reason: TokenRejection::BadDeviceToken
            }
        );
        assert_eq!(
            PushOutcome::from_answer(400, br#"{"reason":"DeviceTokenNotForTopic"}"#),
            PushOutcome::Rejected {
                status: 400,
                reason: TokenRejection::DeviceTokenNotForTopic
            }
        );
        for (status, body) in [
            (400, &br#"{"reason":"BadTopic"}"#[..]),
            (403, br#"{"reason":"BadCertificate"}"#),
            (429, br#"{"reason":"TooManyRequests"}"#),
            (500, b"not json"),
            (503, b""),
        ] {
            assert_eq!(
                PushOutcome::from_answer(status, body),
                PushOutcome::Failed {
                    status: Some(status)
                }
            );
        }
    }

    #[test]
    fn the_wait_doubles_up_to_an_hour() {
        let waits: Vec<u64> = (1..=9).map(wait_after).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1_920, 3_600, 3_600, 3_600]);
        assert_eq!(wait_after(0), 60);
        assert_eq!(wait_after(u32::MAX), LONGEST_PUSH_WAIT_SECS);
    }

    #[test]
    fn the_operator_is_warned_a_month_ahead() {
        let ends = 10 * EXPIRY_WARNING_SECS;
        assert_eq!(CertificateState::at(ends, 0), CertificateState::Valid);
        assert_eq!(
            CertificateState::at(ends, ends - EXPIRY_WARNING_SECS - 1),
            CertificateState::Valid
        );
        assert_eq!(
            CertificateState::at(ends, ends - EXPIRY_WARNING_SECS),
            CertificateState::ExpiresSoon
        );
        assert_eq!(CertificateState::at(ends, ends), CertificateState::Expired);
    }

    #[test]
    fn only_https_or_loopback_http_is_an_endpoint() {
        for endpoint in [
            "http://push.example.test",
            "ftp://127.0.0.1",
            "https://api.push.apple.com/3/device",
            "https://api.push.apple.com?x=1",
            "not a url",
        ] {
            assert!(
                matches!(
                    ApnsClient::new(b"", "topic", endpoint),
                    Err(PushCertificateError::Endpoint)
                ),
                "{endpoint}"
            );
        }
        assert!(matches!(
            ApnsClient::new(b"not a pem", "topic", APPLE_PUSH_ENDPOINT),
            Err(PushCertificateError::Identity)
        ));
    }
}
