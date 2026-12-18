//! Pluggable accountability & tamper alert dispatchers:
//! - Signed HMAC-SHA256 Webhook (`X-Vigil-Signature: sha256=<hex>`)
//! - `ntfy` HTTP push notifier with severity-to-priority mapping
//! - SMTP email adapter (`lettre` with rustls TLS)
//! - In-memory notifier for deterministic integration tests

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use vigil_core::{TamperEventKind, TelemetrySeverity};

type HmacSha256 = Hmac<Sha256>;

/// Structured alert message dispatched to Moderator notification channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertMessage {
    /// Alert severity (`INFO`, `WARN`, `HIGH_TAMPER`, `CRITICAL_DEADMAN`).
    pub severity: TelemetrySeverity,
    /// Specific event kind (e.g., `CRITICAL_DEADMAN`, `FIREWALL_RULE_TAMPER`).
    pub kind: TamperEventKind,
    /// Target device identifier.
    pub device_id: String,
    /// Protected user identifier.
    pub user_id: String,
    /// Short notification headline.
    pub title: String,
    /// Detailed human-readable summary.
    pub body: String,
    /// Authoritative Unix timestamp (seconds) when alert was emitted.
    pub timestamp: u64,
    /// Structured JSON metadata (strictly metadata-only, zero media).
    pub metadata: serde_json::Value,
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
            .body(format!(
                "{}\nDevice: {} | User: {} | Kind: {}",
                alert.body,
                alert.device_id,
                alert.user_id,
                alert.kind.as_str()
            ));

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
            .subject(format!("[Vigil {}] {}", alert.severity.as_str(), alert.title))
            .header(ContentType::TEXT_PLAIN)
            .body(format!(
                "Vigil Alert\nSeverity: {}\nKind: {}\nDevice: {}\nUser: {}\nTimestamp: {}\n\n{}\n\nMetadata: {}\n",
                alert.severity.as_str(),
                alert.kind.as_str(),
                alert.device_id,
                alert.user_id,
                alert.timestamp,
                alert.body,
                alert.metadata
            ))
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
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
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

        let info_alert = AlertMessage {
            severity: TelemetrySeverity::Info,
            kind: TamperEventKind::CleanUnenroll,
            device_id: "dev_1".to_owned(),
            user_id: "usr_1".to_owned(),
            title: "Unenrolled".to_owned(),
            body: "Clean unenroll".to_owned(),
            timestamp: 100,
            metadata: serde_json::json!({}),
        };
        dispatcher.dispatch(&info_alert).await;
        assert_eq!(high_only.snapshot().len(), 0);
        assert_eq!(all_events.snapshot().len(), 1);

        let crit_alert = AlertMessage {
            severity: TelemetrySeverity::CriticalDeadman,
            kind: TamperEventKind::CriticalDeadman,
            ..info_alert
        };
        dispatcher.dispatch(&crit_alert).await;
        assert_eq!(high_only.snapshot().len(), 1);
        assert_eq!(all_events.snapshot().len(), 2);
    }
}
