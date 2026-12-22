//! Pluggable accountability & tamper alert dispatchers:
//! - Signed HMAC-SHA256 Webhook (`X-Vigil-Signature: sha256=<hex>`)
//! - `ntfy` HTTP push notifier with severity-to-priority mapping
//! - SMTP email adapter (`lettre` with rustls TLS)
//! - Matrix Client-Server API adapter (`PUT /_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}`)
//! - Signal adapter (`POST /v2/send` targeting `signal-cli-rest-api`)
//! - In-memory notifier for deterministic integration tests

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use vigil_core::{TamperEventKind, TelemetrySeverity};

use crate::db::{AlertChannelRecord, Database};

type HmacSha256 = Hmac<Sha256>;

/// What an alert is about: an event the server recorded, or a notice the server raises itself.
///
/// This type belongs to the server. Notices are not tamper events, so they are not part of the
/// [`TamperEventKind`] wire format that devices exchange. Both serialize as a plain string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlertKind {
    /// A tamper or accountability event.
    Event(TamperEventKind),
    /// Something waiting in the console that is not a tamper event.
    Notice(NoticeKind),
}

/// Notices the server raises without a tamper event behind them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NoticeKind {
    /// A device asked a moderator for an exception.
    AccessRequestSubmitted,
    /// A user posted a check-in that asks for attention.
    UserCheckInCreated,
}

impl AlertKind {
    /// Canonical uppercase identifier, the same as the serialized form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event(kind) => kind.as_str(),
            Self::Notice(NoticeKind::AccessRequestSubmitted) => "ACCESS_REQUEST_SUBMITTED",
            Self::Notice(NoticeKind::UserCheckInCreated) => "USER_CHECK_IN_CREATED",
        }
    }

    const fn headline(self) -> &'static str {
        match self {
            Self::Event(TamperEventKind::CriticalDeadman) => "Device missed its heartbeat deadline",
            Self::Event(TamperEventKind::GatewayWitnessMissing) => {
                "Home device silent on the DNS gateway"
            }
            Self::Event(TamperEventKind::MdmProfileRemoved) => "MDM profile removed",
            Self::Event(kind) => kind.as_str(),
            Self::Notice(NoticeKind::AccessRequestSubmitted) => "Access request waiting",
            Self::Notice(NoticeKind::UserCheckInCreated) => "Check-in needs attention",
        }
    }
}

impl From<TamperEventKind> for AlertKind {
    fn from(kind: TamperEventKind) -> Self {
        Self::Event(kind)
    }
}

impl From<NoticeKind> for AlertKind {
    fn from(kind: NoticeKind) -> Self {
        Self::Notice(kind)
    }
}

impl PartialEq<TamperEventKind> for AlertKind {
    fn eq(&self, other: &TamperEventKind) -> bool {
        *self == Self::Event(*other)
    }
}

/// Everything an alert may say beyond its kind, severity, time, device and user.
///
/// Alerts pass through third-party services. Only numbers the server holds and identifiers the
/// server generated belong here: never text a person typed, and never metadata a device sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDetails {
    /// Nothing more. The detail is read in the console.
    None,
    /// The dead-man's switch found a device overdue.
    MissedHeartbeat {
        /// Seconds since the last heartbeat, or since enrollment.
        elapsed_sec: u64,
        /// The grace window that was exceeded.
        heartbeat_grace_sec: u64,
        /// When the last heartbeat arrived, if one ever did.
        last_heartbeat_at: Option<u64>,
        /// Sequence number of the last heartbeat.
        last_heartbeat_seq: u64,
    },
    /// A heartbeat sequence number did not increase.
    StaleSequence {
        /// Sequence number that was refused.
        incoming_seq: u64,
        /// Last accepted sequence number.
        last_heartbeat_seq: u64,
    },
    /// A home device heartbeats but sends no DNS queries to the gateway.
    GatewaySilent {
        /// When the last heartbeat arrived.
        last_heartbeat_at: u64,
        /// When the gateway last saw a query, if it ever did.
        last_dns_query_at: Option<u64>,
        /// Seconds without a query.
        silent_secs: u64,
        /// The gateway grace window that was exceeded.
        gateway_grace_sec: u64,
    },
    /// An access request is waiting.
    AccessRequest {
        /// Server-generated request ID.
        request_id: String,
    },
    /// A check-in was posted.
    CheckIn {
        /// Server-generated check-in ID.
        check_in_id: String,
    },
}

impl AlertDetails {
    fn metadata(&self) -> serde_json::Value {
        match self {
            Self::None => serde_json::json!({}),
            Self::MissedHeartbeat {
                elapsed_sec,
                heartbeat_grace_sec,
                last_heartbeat_at,
                last_heartbeat_seq,
            } => serde_json::json!({
                "elapsed_sec": elapsed_sec,
                "heartbeat_grace_sec": heartbeat_grace_sec,
                "last_heartbeat_at": last_heartbeat_at,
                "last_heartbeat_seq": last_heartbeat_seq,
            }),
            Self::StaleSequence {
                incoming_seq,
                last_heartbeat_seq,
            } => serde_json::json!({
                "incoming_seq": incoming_seq,
                "last_heartbeat_seq": last_heartbeat_seq,
            }),
            Self::GatewaySilent {
                last_heartbeat_at,
                last_dns_query_at,
                silent_secs,
                gateway_grace_sec,
            } => serde_json::json!({
                "last_heartbeat_at": last_heartbeat_at,
                "last_dns_query_at": last_dns_query_at,
                "silent_secs": silent_secs,
                "gateway_grace_sec": gateway_grace_sec,
            }),
            Self::AccessRequest { request_id } => serde_json::json!({ "request_id": request_id }),
            Self::CheckIn { check_in_id } => serde_json::json!({ "check_in_id": check_in_id }),
        }
    }
}

/// Structured alert message dispatched to Moderator notification channels.
///
/// Build it with [`AlertMessage::new`], which writes the text itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertMessage {
    /// Alert severity (`INFO`, `WARN`, `HIGH_TAMPER`, `CRITICAL_DEADMAN`).
    pub severity: TelemetrySeverity,
    /// What happened (e.g., `CRITICAL_DEADMAN`, `ACCESS_REQUEST_SUBMITTED`).
    pub kind: AlertKind,
    /// Target device identifier.
    pub device_id: String,
    /// Protected user identifier.
    pub user_id: String,
    /// Short notification headline.
    pub title: String,
    /// Where to read the detail.
    pub body: String,
    /// Authoritative Unix timestamp (seconds) when alert was emitted.
    pub timestamp: u64,
    /// The fields of [`AlertDetails`] as JSON.
    pub metadata: serde_json::Value,
}

impl AlertMessage {
    /// Build an alert whose title, body and metadata hold nothing a person or device wrote.
    #[must_use]
    pub fn new(
        severity: TelemetrySeverity,
        kind: impl Into<AlertKind>,
        device_id: impl Into<String>,
        user_id: impl Into<String>,
        timestamp: u64,
        details: &AlertDetails,
    ) -> Self {
        let kind = kind.into();
        Self {
            severity,
            kind,
            device_id: device_id.into(),
            user_id: user_id.into(),
            title: kind.headline().to_owned(),
            body: "Sign in to the Vigil console to read the details.".to_owned(),
            timestamp,
            metadata: details.metadata(),
        }
    }

    fn summary_line(&self) -> String {
        format!(
            "Device: {} | User: {} | Kind: {} | Time: {}",
            self.device_id,
            self.user_id,
            self.kind.as_str(),
            self.timestamp
        )
    }
}

/// The text of an `ntfy` push.
#[must_use]
pub fn ntfy_body(alert: &AlertMessage) -> String {
    format!("{}\n{}", alert.body, alert.summary_line())
}

/// The subject of an alert email.
#[must_use]
pub fn smtp_subject(alert: &AlertMessage) -> String {
    format!("[Vigil {}] {}", alert.severity.as_str(), alert.title)
}

/// The plain-text body of an alert email.
#[must_use]
pub fn smtp_body(alert: &AlertMessage) -> String {
    format!(
        "Vigil Alert\nSeverity: {}\nKind: {}\nDevice: {}\nUser: {}\nTimestamp: {}\n\n{}\n\nMetadata: {}\n",
        alert.severity.as_str(),
        alert.kind.as_str(),
        alert.device_id,
        alert.user_id,
        alert.timestamp,
        alert.body,
        alert.metadata
    )
}

/// The text of a Signal message.
#[must_use]
pub fn signal_message(alert: &AlertMessage) -> String {
    format!(
        "{}\n{}\n{}",
        smtp_subject(alert),
        alert.body,
        alert.summary_line()
    )
}

/// The content of a Matrix `m.room.message` event.
#[must_use]
pub fn matrix_payload(alert: &AlertMessage) -> serde_json::Value {
    let html_body = format!(
        "<b>[Vigil {}]</b> {}<br/>{}<br/><code>device={} user={} kind={} time={}</code>",
        html_escape(alert.severity.as_str()),
        html_escape(&alert.title),
        html_escape(&alert.body),
        html_escape(&alert.device_id),
        html_escape(&alert.user_id),
        html_escape(alert.kind.as_str()),
        alert.timestamp,
    );
    serde_json::json!({
        "msgtype": "m.text",
        "body": signal_message(alert),
        "format": "org.matrix.custom.html",
        "formatted_body": html_body,
    })
}

/// Errors emitted while delivering alerts.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// Failed to serialize alert payload.
    #[error("alert serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    /// HTTP delivery error (`Webhook` or `ntfy`).
    #[error("HTTP notification failed: {0}")]
    Http(String),

    /// SMTP email delivery error.
    #[error("SMTP notification failed: {0}")]
    Smtp(String),
}

/// Async notification adapter interface.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Human-readable adapter name.
    fn name(&self) -> &'static str;

    /// Deliver a single [`AlertMessage`].
    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError>;
}

/// Compute `X-Vigil-Signature` header value (`sha256=<lowercase-hex-hmac>`).
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn compute_webhook_signature(secret: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256=");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Verify an incoming `X-Vigil-Signature: sha256=<hex>` header in constant time.
#[must_use]
pub fn verify_webhook_signature(secret: &[u8], payload: &[u8], header_value: &str) -> bool {
    let expected = compute_webhook_signature(secret, payload);
    constant_time_str_eq(&expected, header_value.trim())
}

/// Map Vigil [`TelemetrySeverity`] to `ntfy` priority (`1..=5`, with `CRITICAL_DEADMAN -> 5`).
#[must_use]
pub const fn ntfy_priority(severity: TelemetrySeverity) -> &'static str {
    match severity {
        TelemetrySeverity::Info => "2",
        TelemetrySeverity::Warn => "3",
        TelemetrySeverity::HighTamper => "4",
        TelemetrySeverity::CriticalDeadman => "5",
    }
}

/// Signed HMAC-SHA256 HTTP webhook notifier (`X-Vigil-Signature: sha256=<hmac>`).
#[derive(Debug, Clone)]
pub struct WebhookNotifier {
    url: String,
    secret: Vec<u8>,
    client: Client,
}

impl WebhookNotifier {
    /// Create a new signed webhook notifier.
    #[must_use]
    pub fn new(url: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            url: url.into(),
            secret: secret.into(),
            client: Client::new(),
        }
    }
}

#[async_trait]
impl Notifier for WebhookNotifier {
    fn name(&self) -> &'static str {
        "webhook"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let body = serde_json::to_vec(alert)?;
        let sig = compute_webhook_signature(&self.secret, &body);
        let resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("X-Vigil-Signature", sig)
            .body(body)
            .send()
            .await
            .map_err(|e| NotifyError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(NotifyError::Http(format!(
                "webhook endpoint {} returned HTTP {}",
                self.url,
                resp.status()
            )));
        }
        Ok(())
    }
}

/// `ntfy` HTTP push notifier supporting self-hosted servers and `ntfy.sh`.
#[derive(Debug, Clone)]
pub struct NtfyNotifier {
    base_url: String,
    topic: String,
    bearer_token: Option<String>,
    client: Client,
}

impl NtfyNotifier {
    /// Create a new `ntfy` notifier targeting `{base_url}/{topic}`.
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        topic: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            topic: topic.into(),
            bearer_token,
            client: Client::new(),
        }
    }
}

#[async_trait]
impl Notifier for NtfyNotifier {
    fn name(&self) -> &'static str {
        "ntfy"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let endpoint = format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            self.topic.trim_start_matches('/')
        );
        let tags = match alert.severity {
            TelemetrySeverity::CriticalDeadman => "rotating_light,vigil",
            TelemetrySeverity::HighTamper => "warning,shield,vigil",
            TelemetrySeverity::Warn => "bell,vigil",
            TelemetrySeverity::Info => "information_source,vigil",
        };

        let mut req = self
            .client
            .post(&endpoint)
            .header("Title", &alert.title)
            .header("Priority", ntfy_priority(alert.severity))
            .header("Tags", tags)
            .body(ntfy_body(alert));

        if let Some(ref token) = self.bearer_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }

        let resp = req
            .send()
            .await
            .map_err(|e| NotifyError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(NotifyError::Http(format!(
                "ntfy endpoint {endpoint} returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

/// Configuration for [`SmtpNotifier`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    /// SMTP server hostname (e.g., `smtp.example.org`).
    pub host: String,
    /// SMTP port (e.g., `587` for STARTTLS or `465` for implicit TLS).
    pub port: u16,
    /// Optional SMTP authentication username.
    pub username: Option<String>,
    /// Optional SMTP authentication password.
    pub password: Option<String>,
    /// Sender email address (`From`).
    pub from: String,
    /// Recipient Moderator email address (`To`).
    pub to: String,
    /// Use STARTTLS when `true`; otherwise plain/relay transport.
    #[serde(default = "default_true")]
    pub starttls: bool,
}

const fn default_true() -> bool {
    true
}

/// SMTP email notifier using `lettre` (`tokio1-rustls-tls`, zero OpenSSL dependency).
#[derive(Debug, Clone)]
pub struct SmtpNotifier {
    config: SmtpConfig,
}

impl SmtpNotifier {
    /// Create a new SMTP email notifier.
    #[must_use]
    pub const fn new(config: SmtpConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Notifier for SmtpNotifier {
    fn name(&self) -> &'static str {
        "smtp"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let email = Message::builder()
            .from(
                self.config
                    .from
                    .parse()
                    .map_err(|e| NotifyError::Smtp(format!("invalid from address: {e}")))?,
            )
            .to(self
                .config
                .to
                .parse()
                .map_err(|e| NotifyError::Smtp(format!("invalid to address: {e}")))?)
            .subject(smtp_subject(alert))
            .header(ContentType::TEXT_PLAIN)
            .body(smtp_body(alert))
            .map_err(|e| NotifyError::Smtp(format!("failed to build email: {e}")))?;

        let mut builder = if self.config.starttls {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.config.host)
                .map_err(|e| NotifyError::Smtp(e.to_string()))?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&self.config.host)
        };
        builder = builder.port(self.config.port);

        if let (Some(user), Some(pass)) = (&self.config.username, &self.config.password) {
            builder = builder.credentials(Credentials::new(user.clone(), pass.clone()));
        }

        let mailer = builder.build();
        mailer
            .send(email)
            .await
            .map_err(|e| NotifyError::Smtp(e.to_string()))?;
        Ok(())
    }
}

/// Configuration for [`MatrixNotifier`] targeting the Matrix Client-Server API v3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixConfig {
    /// Matrix homeserver base URL (e.g., `https://matrix.example.org`).
    pub homeserver_url: String,
    /// Target private Moderator room ID (e.g., `!abc123:matrix.example.org`).
    pub room_id: String,
    /// Matrix bot/moderator access token sent as `Authorization: Bearer <token>`.
    pub access_token: String,
}

/// Matrix Client-Server API notifier (`PUT /_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}`).
#[derive(Debug, Clone)]
pub struct MatrixNotifier {
    config: MatrixConfig,
    client: Client,
}

impl MatrixNotifier {
    /// Create a new Matrix room notifier.
    #[must_use]
    pub fn new(config: MatrixConfig) -> Self {
        Self {
            config,
            client: Client::new(),
        }
    }
}

#[async_trait]
impl Notifier for MatrixNotifier {
    fn name(&self) -> &'static str {
        "matrix"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let txn_id = format!("vigil_{}", Uuid::new_v4().simple());
        let encoded_room = percent_encode_path_segment(&self.config.room_id);
        let endpoint = format!(
            "{}/_matrix/client/v3/rooms/{encoded_room}/send/m.room.message/{txn_id}",
            self.config.homeserver_url.trim_end_matches('/')
        );

        let payload = matrix_payload(alert);

        let resp = self
            .client
            .put(&endpoint)
            .bearer_auth(&self.config.access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| NotifyError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(NotifyError::Http(format!(
                "matrix endpoint {endpoint} returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

/// Configuration for [`SignalNotifier`] targeting self-hosted `signal-cli-rest-api`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalConfig {
    /// Base URL of `signal-cli-rest-api` (e.g., `http://127.0.0.1:8080`).
    pub api_url: String,
    /// Registered sender phone number in E.164 format (e.g., `+15550001111`).
    pub sender_number: String,
    /// Recipient Moderator phone numbers or group IDs.
    pub recipients: Vec<String>,
    /// Optional Bearer authentication token if fronted by a reverse proxy.
    #[serde(default)]
    pub bearer_token: Option<String>,
}

/// Signal notifier dispatching via `POST /v2/send` on self-hosted `signal-cli-rest-api`.
#[derive(Debug, Clone)]
pub struct SignalNotifier {
    config: SignalConfig,
    client: Client,
}

impl SignalNotifier {
    /// Create a new Signal notifier.
    #[must_use]
    pub fn new(config: SignalConfig) -> Self {
        Self {
            config,
            client: Client::new(),
        }
    }
}

#[async_trait]
impl Notifier for SignalNotifier {
    fn name(&self) -> &'static str {
        "signal"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let endpoint = format!("{}/v2/send", self.config.api_url.trim_end_matches('/'));
        let payload = serde_json::json!({
            "message": signal_message(alert),
            "number": self.config.sender_number,
            "recipients": self.config.recipients,
        });

        let mut req = self.client.post(&endpoint).json(&payload);
        if let Some(ref token) = self.config.bearer_token {
            req = req.bearer_auth(token);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| NotifyError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(NotifyError::Http(format!(
                "signal endpoint {endpoint} returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

/// Build a concrete [`Notifier`] from a persisted [`AlertChannelRecord`].
///
/// Supports `"webhook"`, `"ntfy"`, `"email"`/`"smtp"`, `"matrix"`, and `"signal"`.
///
/// # Errors
///
/// Returns an explanatory error string if the channel kind is unsupported or its JSON
/// configuration is missing required fields.
pub fn build_notifier_from_channel(
    record: &AlertChannelRecord,
) -> Result<Arc<dyn Notifier>, String> {
    let cfg: serde_json::Value =
        serde_json::from_str(&record.config_json).map_err(|e| e.to_string())?;
    match record.kind.as_str() {
        "webhook" => {
            let url = cfg
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "webhook channel requires 'url'".to_owned())?;
            let secret = cfg
                .get("secret")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "webhook channel requires 'secret'".to_owned())?;
            Ok(Arc::new(WebhookNotifier::new(url, secret.as_bytes())))
        }
        "ntfy" => {
            let base_url = cfg
                .get("base_url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("https://ntfy.sh");
            let topic = cfg
                .get("topic")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "ntfy channel requires 'topic'".to_owned())?;
            let token = cfg
                .get("bearer_token")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            Ok(Arc::new(NtfyNotifier::new(base_url, topic, token)))
        }
        "email" | "smtp" => {
            let smtp_cfg: SmtpConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid SMTP config: {e}"))?;
            Ok(Arc::new(SmtpNotifier::new(smtp_cfg)))
        }
        "matrix" => {
            let matrix_cfg: MatrixConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid Matrix config: {e}"))?;
            if matrix_cfg.homeserver_url.trim().is_empty()
                || matrix_cfg.room_id.trim().is_empty()
                || matrix_cfg.access_token.trim().is_empty()
            {
                return Err(
                    "matrix channel requires non-empty homeserver_url, room_id, and access_token"
                        .to_owned(),
                );
            }
            Ok(Arc::new(MatrixNotifier::new(matrix_cfg)))
        }
        "signal" => {
            let signal_cfg: SignalConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid Signal config: {e}"))?;
            if signal_cfg.api_url.trim().is_empty()
                || signal_cfg.sender_number.trim().is_empty()
                || signal_cfg.recipients.is_empty()
            {
                return Err(
                    "signal channel requires non-empty api_url, sender_number, and recipients"
                        .to_owned(),
                );
            }
            Ok(Arc::new(SignalNotifier::new(signal_cfg)))
        }
        other => Err(format!("unsupported alert channel kind '{other}'")),
    }
}

/// Thread-safe in-memory notifier recording every dispatched [`AlertMessage`] for tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryNotifier {
    alerts: Arc<Mutex<Vec<AlertMessage>>>,
}

impl MemoryNotifier {
    /// Create a fresh empty [`MemoryNotifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded alerts.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn snapshot(&self) -> Vec<AlertMessage> {
        self.alerts.lock().expect("memory notifier lock").clone()
    }

    /// Clear all recorded alerts.
    #[allow(clippy::missing_panics_doc)]
    pub fn clear(&self) {
        self.alerts.lock().expect("memory notifier lock").clear();
    }
}

#[async_trait]
impl Notifier for MemoryNotifier {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        self.alerts
            .lock()
            .expect("memory notifier lock")
            .push(alert.clone());
        Ok(())
    }
}

type NotifierSink = (TelemetrySeverity, Arc<dyn Notifier>);

/// Fan-out alert dispatcher honoring per-channel minimum severity filters.
#[derive(Default, Clone)]
pub struct AlertDispatcher {
    sinks: Arc<Mutex<Vec<NotifierSink>>>,
}

impl AlertDispatcher {
    /// Create an empty dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a notifier with a minimum [`TelemetrySeverity`] threshold.
    #[allow(clippy::missing_panics_doc)]
    pub fn add_notifier(&self, min_severity: TelemetrySeverity, notifier: Arc<dyn Notifier>) {
        self.sinks
            .lock()
            .expect("dispatcher lock")
            .push((min_severity, notifier));
    }

    /// Dispatch `alert` to every registered notifier whose `min_severity <= alert.severity`.
    /// Delivery errors are logged and returned without short-circuiting other sinks.
    #[allow(clippy::missing_panics_doc)]
    pub async fn dispatch(&self, alert: &AlertMessage) -> Vec<(String, String)> {
        let targets: Vec<Arc<dyn Notifier>> = {
            let guard = self.sinks.lock().expect("dispatcher lock");
            guard
                .iter()
                .filter(|(min_sev, _)| alert.severity >= *min_sev)
                .map(|(_, n)| Arc::clone(n))
                .collect()
        };

        let mut errors = Vec::new();
        for notifier in targets {
            if let Err(err) = notifier.send(alert).await {
                tracing::warn!(
                    notifier = notifier.name(),
                    error = %err,
                    "alert delivery failed"
                );
                errors.push((notifier.name().to_owned(), err.to_string()));
            }
        }
        errors
    }

    /// Dispatch `alert` both to globally registered sinks AND to every enabled alert channel
    /// belonging to any moderator assigned to `user_id` (`primary`, `backup`, `quorum_cosigner`,
    /// `viewer`). Delivery errors are logged and collected without short-circuiting other sinks.
    pub async fn dispatch_for_user(
        &self,
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
    ) -> Vec<(String, String)> {
        let mut errors = self.dispatch(alert).await;

        let assignments = match db.list_assigned_moderators(user_id) {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(user_id, error = %err, "failed to load assigned moderators for alert fanout");
                return errors;
            }
        };

        for assignment in assignments {
            let channels = match db.list_alert_channels(&assignment.moderator_id) {
                Ok(chs) => chs,
                Err(err) => {
                    tracing::warn!(
                        moderator_id = assignment.moderator_id,
                        error = %err,
                        "failed to load moderator alert channels"
                    );
                    continue;
                }
            };

            for ch in channels {
                if !ch.enabled {
                    continue;
                }
                let min_sev =
                    TelemetrySeverity::parse(&ch.min_severity).unwrap_or(TelemetrySeverity::Warn);
                if alert.severity < min_sev {
                    continue;
                }
                match build_notifier_from_channel(&ch) {
                    Ok(notifier) => {
                        if let Err(err) = notifier.send(alert).await {
                            tracing::warn!(
                                moderator_id = assignment.moderator_id,
                                channel_id = ch.id,
                                notifier = notifier.name(),
                                error = %err,
                                "per-moderator alert delivery failed"
                            );
                            errors.push((
                                format!("{}:{}", assignment.moderator_id, notifier.name()),
                                err.to_string(),
                            ));
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            moderator_id = assignment.moderator_id,
                            channel_id = ch.id,
                            error = %err,
                            "invalid persisted alert channel config"
                        );
                        errors.push((format!("{}:{}", assignment.moderator_id, ch.kind), err));
                    }
                }
            }
        }

        errors
    }
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_signature_signs_and_verifies() {
        let secret = b"super-secret-webhook-key";
        let payload = br#"{"kind":"CRITICAL_DEADMAN"}"#;
        let sig = compute_webhook_signature(secret, payload);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert!(verify_webhook_signature(secret, payload, &sig));
        assert!(!verify_webhook_signature(b"wrong-key", payload, &sig));
        assert!(!verify_webhook_signature(secret, b"{}", &sig));
    }

    #[test]
    fn ntfy_priority_maps_critical_deadman_to_5() {
        assert_eq!(ntfy_priority(TelemetrySeverity::CriticalDeadman), "5");
        assert_eq!(ntfy_priority(TelemetrySeverity::HighTamper), "4");
        assert_eq!(ntfy_priority(TelemetrySeverity::Warn), "3");
        assert_eq!(ntfy_priority(TelemetrySeverity::Info), "2");
    }

    #[tokio::test]
    async fn dispatcher_respects_min_severity_and_delivers_to_memory_sink() {
        let dispatcher = AlertDispatcher::new();
        let high_only = Arc::new(MemoryNotifier::new());
        let all_events = Arc::new(MemoryNotifier::new());

        dispatcher.add_notifier(TelemetrySeverity::HighTamper, high_only.clone());
        dispatcher.add_notifier(TelemetrySeverity::Info, all_events.clone());

        let info_alert = AlertMessage::new(
            TelemetrySeverity::Info,
            TamperEventKind::CleanUnenroll,
            "dev_1",
            "usr_1",
            100,
            &AlertDetails::None,
        );
        dispatcher.dispatch(&info_alert).await;
        assert_eq!(high_only.snapshot(), []);
        assert_eq!(all_events.snapshot().len(), 1);

        let crit_alert = AlertMessage {
            severity: TelemetrySeverity::CriticalDeadman,
            kind: TamperEventKind::CriticalDeadman.into(),
            ..info_alert
        };
        dispatcher.dispatch(&crit_alert).await;
        assert_eq!(high_only.snapshot().len(), 1);
        assert_eq!(all_events.snapshot().len(), 2);
    }

    #[test]
    fn alert_kind_serializes_as_its_name() {
        for kind in [
            AlertKind::Event(TamperEventKind::OfflineUnlockUsed),
            AlertKind::Notice(NoticeKind::AccessRequestSubmitted),
            AlertKind::Notice(NoticeKind::UserCheckInCreated),
        ] {
            let json = serde_json::to_value(kind).expect("serialize");
            assert_eq!(json, kind.as_str());
            let back: AlertKind = serde_json::from_value(json).expect("parse");
            assert_eq!(back, kind);
        }
    }

    // Webhook receivers check this header with their own code.
    #[test]
    fn known_answer_webhook_signature() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/webhook_kat.json");
        let raw = std::fs::read_to_string(path).expect("read webhook vector");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse webhook vector");
        let field = |name: &str| v[name].as_str().expect("string").to_owned();
        assert_eq!(
            compute_webhook_signature(field("secret").as_bytes(), field("payload").as_bytes()),
            field("signature")
        );
    }
}
