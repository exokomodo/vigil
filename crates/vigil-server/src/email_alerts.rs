//! Alerts by email from the mail account that the operator gave the server.
//!
//! A moderator types only their address. The server sends a code there, and alerts start once the moderator has
//! entered it, so nobody can point alerts at a stranger's inbox.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use lettre::Address;
use lettre::message::Mailbox;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use vigil_core::TelemetrySeverity;

use crate::AppState;
use crate::api::{AlertChannelEntry, ApiError, audit_alert_channel, authenticate_moderator};
use crate::db::{AlertChannelRecord, sha256_hex};
use crate::destination::{DestinationError, DestinationPolicy};
use crate::notify::{
    DELIVERY_TIMEOUT, NotifyError, SmtpConfig, SmtpNotifier, constant_time_str_eq,
};
use crate::rate_limit::RateLimit;

/// Environment variable that can hold the mail account.
pub const MAIL_ACCOUNT_ENV: &str = "VIGIL_MAIL_ACCOUNT";

/// Kind of a channel that sends from the operator's mail account. Only [`confirm_address`] creates one.
pub const SERVER_EMAIL: &str = "server_email";

/// How long a code works.
pub const CODE_TTL_SECS: u64 = 15 * 60;

/// Wrong codes after which the right one no longer works.
pub const MAX_WRONG_CODES: u32 = 5;

/// Codes that one moderator may ask for.
pub const CODES_PER_MODERATOR: RateLimit = RateLimit {
    max_requests: 5,
    window_secs: 3_600,
};

/// Codes that one address gets, whoever asks.
pub const CODES_PER_ADDRESS: RateLimit = RateLimit {
    max_requests: 5,
    window_secs: 86_400,
};

/// Longest email address that a mail server has to accept.
const MAX_ADDRESS_LEN: usize = 254;

/// Why the operator's mail account was not accepted. Messages never quote it, because it holds a password.
#[derive(Debug, thiserror::Error)]
pub enum MailAccountError {
    /// Both the environment variable and the file were given.
    #[error("set {MAIL_ACCOUNT_ENV} or --mail-account-file, not both")]
    TwoSources,

    /// The file could not be read as text.
    #[error("cannot read the mail account file {path}: {source}")]
    File {
        /// File that was given.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },

    /// It is not JSON with the right fields.
    #[error(
        "the mail account cannot be read, see line {line}: it is JSON with \"host\", \"port\" as a number, \"from\", and if needed \"username\", \"password\" and \"starttls\""
    )]
    Format {
        /// Line of the first mistake.
        line: usize,
    },

    /// The environment variable is not text.
    #[error("{MAIL_ACCOUNT_ENV} is not text")]
    NotText,

    /// The host is not a host name or address.
    #[error("the \"host\" of the mail account is not a host name or address")]
    Host,

    /// The sender does not parse.
    #[error("\"from\" of the mail account is not an email address")]
    From,

    /// Only one of user name and password is there.
    #[error("the mail account needs both \"username\" and \"password\", or neither")]
    HalfLogin,

    /// The password would be sent in the clear.
    #[error("the mail account has a password, so \"starttls\" cannot be false, except on port 465")]
    PasswordInClear,
}

/// The mail account as the operator writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailAccountFile {
    host: String,
    port: u16,
    from: String,
    username: Option<String>,
    password: Option<String>,
    #[serde(default = "encrypted")]
    starttls: bool,
}

const fn encrypted() -> bool {
    true
}

/// The mail account that the operator gave the server.
pub struct MailAccount {
    account: MailAccountFile,
    /// Allows the operator's mail server and nothing else beyond the usual, wherever it is. The channels that
    /// moderators set up have a policy of their own.
    policy: Arc<DestinationPolicy>,
}

impl MailAccount {
    /// Read the account from its JSON.
    ///
    /// # Errors
    ///
    /// Returns [`MailAccountError`] if it cannot be read or used.
    pub fn parse(json: &str) -> Result<Self, MailAccountError> {
        let account: MailAccountFile = serde_json::from_str(json)
            .map_err(|err| MailAccountError::Format { line: err.line() })?;
        if account.from.parse::<Mailbox>().is_err() {
            return Err(MailAccountError::From);
        }
        if account.username.is_some() != account.password.is_some() {
            return Err(MailAccountError::HalfLogin);
        }
        let mut mail = Self {
            account,
            policy: Arc::default(),
        };
        let notifier = mail
            .notifier(String::new())
            .map_err(|_| MailAccountError::Host)?;
        let destination = notifier.mail_server().clone();
        if mail.account.password.is_some() && !destination.is_encrypted() {
            return Err(MailAccountError::PasswordInClear);
        }
        mail.policy = Arc::new(DestinationPolicy::new(vec![destination]));
        Ok(mail)
    }

    /// Read the operator's account from the value of [`MAIL_ACCOUNT_ENV`] or from a file. Returns `None` if
    /// neither was given.
    ///
    /// # Errors
    ///
    /// Returns [`MailAccountError`] if both were given, or the account cannot be read or used.
    pub fn from_operator(
        env: Option<OsString>,
        file: Option<&Path>,
    ) -> Result<Option<Self>, MailAccountError> {
        let json = match (env, file) {
            (None, None) => return Ok(None),
            (Some(_), Some(_)) => return Err(MailAccountError::TwoSources),
            (Some(value), None) => value.into_string().map_err(|_| MailAccountError::NotText)?,
            (None, Some(path)) => {
                std::fs::read_to_string(path).map_err(|source| MailAccountError::File {
                    path: path.to_owned(),
                    source,
                })?
            }
        };
        Self::parse(&json).map(Some)
    }

    /// Sends from this account to `to`.
    pub(crate) fn notifier(&self, to: String) -> Result<SmtpNotifier, DestinationError> {
        let account = &self.account;
        let config = SmtpConfig {
            host: account.host.clone(),
            port: account.port,
            username: account.username.clone(),
            password: account.password.clone(),
            from: account.from.clone(),
            to,
            starttls: account.starttls,
        };
        SmtpNotifier::new(config, Arc::clone(&self.policy))
    }
}

/// The settings of a [`SERVER_EMAIL`] channel.
#[derive(Serialize, Deserialize)]
pub(crate) struct ServerEmailConfig {
    pub(crate) to: String,
}

/// An address that waits for its code.
struct Unconfirmed {
    address: String,
    min_severity: TelemetrySeverity,
    code_hash: String,
    expires_at: u64,
    wrong_codes: u32,
}

/// The latest address that each moderator asked a code for. A restart forgets them, and the moderator asks again.
#[derive(Default)]
pub struct EmailCodes(Mutex<HashMap<String, Unconfirmed>>);

impl EmailCodes {
    /// Replace what waits for `moderator_id`, and return the new code.
    fn issue(
        &self,
        moderator_id: &str,
        address: String,
        min_severity: TelemetrySeverity,
        now: u64,
    ) -> String {
        let code = format!("{:08}", OsRng.next_u64() % 100_000_000);
        let unconfirmed = Unconfirmed {
            address,
            min_severity,
            code_hash: sha256_hex(code.as_bytes()),
            expires_at: now + CODE_TTL_SECS,
            wrong_codes: 0,
        };
        let mut waiting = self.0.lock().expect("email codes lock");
        waiting.retain(|_, other| now < other.expires_at);
        waiting.insert(moderator_id.to_owned(), unconfirmed);
        code
    }

    /// Use up the code of `moderator_id`. Returns the address and the setting it was asked for, or `None` if
    /// `code` is wrong, too late or not the latest.
    fn confirm(
        &self,
        moderator_id: &str,
        code: &str,
        now: u64,
    ) -> Option<(String, TelemetrySeverity)> {
        let mut waiting = self.0.lock().expect("email codes lock");
        let unconfirmed = waiting.get_mut(moderator_id)?;
        let right = constant_time_str_eq(&unconfirmed.code_hash, &sha256_hex(code.as_bytes()));
        let in_time = now < unconfirmed.expires_at;
        if !right && in_time {
            unconfirmed.wrong_codes += 1;
            if unconfirmed.wrong_codes < MAX_WRONG_CODES {
                return None;
            }
        }
        let used_up = waiting.remove(moderator_id)?;
        (right && in_time).then_some((used_up.address, used_up.min_severity))
    }
}

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/alerts/email",
            get(email_offered).post(send_code),
        )
        .route("/api/v1/mod/alerts/email/confirm", post(confirm_address))
}

#[derive(Serialize)]
struct EmailOfferedResp {
    /// Whether the operator gave the server a mail account.
    available: bool,
}

async fn email_offered(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<EmailOfferedResp>, ApiError> {
    authenticate_moderator(&state, &headers)?;
    let available = state.dispatcher.mail_account().is_some();
    Ok(Json(EmailOfferedResp { available }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendCodeReq {
    address: String,
    min_severity: TelemetrySeverity,
}

#[derive(Serialize)]
struct SendCodeResp {
    /// Whether the mail server took the email. It cannot say that it arrived.
    sent: bool,
    expires_at: u64,
}

/// The address in `text`, without a display name.
fn read_address(text: &str) -> Result<Address, ApiError> {
    let text = text.trim();
    let address = (text.len() <= MAX_ADDRESS_LEN && text.is_ascii())
        .then(|| text.parse::<Address>().ok())
        .flatten();
    address.ok_or_else(|| ApiError::BadRequest("address is not an email address".to_owned()))
}

async fn send_code(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SendCodeReq>,
) -> Result<Json<SendCodeResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let mail = state.dispatcher.mail_account().ok_or_else(|| {
        ApiError::Conflict("this server has no mail account to send from".to_owned())
    })?;
    let address = read_address(&req.address)?.to_string();
    let notifier = mail
        .notifier(address.clone())
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    let now = state.clock.now_unix_ts();
    // The limit for each moderator comes first, so only few addresses are ever counted.
    let too_many = |who: &str| ApiError::TooManyRequests(format!("too many codes for this {who}"));
    let limiter = &state.rate_limiter;
    if !limiter.allow("email_code", &moderator.id, CODES_PER_MODERATOR, now) {
        return Err(too_many("moderator"));
    }
    let same_inbox = address.to_ascii_lowercase();
    if !limiter.allow("email_code_address", &same_inbox, CODES_PER_ADDRESS, now) {
        return Err(too_many("address"));
    }
    let code = state
        .email_codes
        .issue(&moderator.id, address, req.min_severity, now);
    // Recorded first, because whoever asked may not wait for the answer. The address is a setting of the
    // channel, which no entry holds.
    state.db.append_audit_log(
        "moderator",
        &moderator.id,
        "ALERT_EMAIL_CODE_REQUESTED",
        None,
        &json!({}),
        now,
    )?;
    let email = notifier.send_text(
        "Vigil: confirm your email address".to_owned(),
        code_email(&code),
    );
    let sent = tokio::time::timeout(DELIVERY_TIMEOUT, email)
        .await
        .unwrap_or(Err(NotifyError::TimedOut));
    if let Err(err) = &sent {
        tracing::warn!(moderator_id = moderator.id, error = %err, "code for an email address not sent");
    }
    Ok(Json(SendCodeResp {
        sent: sent.is_ok(),
        expires_at: now + CODE_TTL_SECS,
    }))
}

fn code_email(code: &str) -> String {
    let (first, last) = code.split_at(code.len() / 2);
    format!(
        "Your code is {first} {last}\n\n\
         Somebody entered this address in Vigil to get alerts by email. If that was you, enter the code on the \
         page where you asked for it. It works for {} minutes.\n\n\
         If it was not you, do nothing. Without the code, no alerts come here.\n",
        CODE_TTL_SECS / 60
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmAddressReq {
    code: String,
}

/// Create the channel for the address that got the code. If the moderator already has one for it, that one is
/// turned on with the new setting, so that no alert comes twice.
async fn confirm_address(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfirmAddressReq>,
) -> Result<Json<AlertChannelEntry>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    let now = state.clock.now_unix_ts();
    let code: String = req.code.chars().filter(|c| !c.is_whitespace()).collect();
    let confirmed = state.email_codes.confirm(&moderator.id, &code, now);
    let (to, min_severity) = confirmed.ok_or_else(|| {
        ApiError::BadRequest("the code is wrong, has expired or was replaced".to_owned())
    })?;
    let channels = state.db.list_alert_channels(&moderator.id)?;
    let existing = channels.into_iter().find(|channel| {
        channel.kind == SERVER_EMAIL
            && read_config(channel).is_some_and(|config| config.to.eq_ignore_ascii_case(&to))
    });
    let is_new = existing.is_none();
    let id = existing.map_or_else(
        || format!("chn_{}", Uuid::new_v4().simple()),
        |channel| channel.id,
    );
    let config = serde_json::to_string(&ServerEmailConfig { to });
    let channel = AlertChannelRecord {
        id,
        moderator_id: moderator.id,
        kind: SERVER_EMAIL.to_owned(),
        config_json: Some(config.map_err(|err| ApiError::Internal(err.to_string()))?),
        min_severity: min_severity.as_str().to_owned(),
        enabled: true,
    };
    let action = if is_new {
        state.db.create_alert_channel(&channel)?;
        "ALERT_CHANNEL_CREATED"
    } else {
        state.db.update_alert_channel(&channel)?;
        "ALERT_CHANNEL_UPDATED"
    };
    audit_alert_channel(&state, action, &channel)?;
    Ok(Json(AlertChannelEntry::new(channel, &state.dispatcher)))
}

/// The settings of a [`SERVER_EMAIL`] channel, if they can be read.
pub(crate) fn read_config(channel: &AlertChannelRecord) -> Option<ServerEmailConfig> {
    serde_json::from_str(channel.config_json.as_deref()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = r#"{"host": "mail.example.test", "port": 587, "from": "Vigil <vigil@example.test>",
        "username": "vigil", "password": "correct horse"}"#;

    fn refusal(json: &str) -> String {
        let err = MailAccount::parse(json).err().expect("refused").to_string();
        assert!(!err.contains("horse"), "{err}");
        err
    }

    #[test]
    fn a_mail_account_is_checked_and_its_password_never_quoted() {
        assert!(MailAccount::parse(ACCOUNT).is_ok());
        let relay =
            r#"{"host": "127.0.0.1", "port": 25, "from": "vigil@example.test", "starttls": false}"#;
        assert!(MailAccount::parse(relay).is_ok());
        for (from, to, says) in [
            ("587", "\"horse\"", "line 1"),
            ("\"correct horse\"", "{\"horse\": 1}", "line 2"),
            ("\"password\"", "\"horse\"", "line 2"),
            ("mail.example.test", "mail/horse", "\"host\""),
            ("vigil@example.test", "horse", "\"from\""),
            (r#""username": "vigil", "#, "", "or neither"),
            (
                r#""username""#,
                r#""starttls": false, "username""#,
                "\"starttls\"",
            ),
        ] {
            let json = ACCOUNT.replace(from, to);
            assert_ne!(json, ACCOUNT);
            let err = refusal(&json);
            assert!(err.contains(says), "{err}");
        }
    }

    #[test]
    fn the_account_comes_from_the_variable_or_the_file() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("mail.json");
        std::fs::write(&path, ACCOUNT).expect("write");
        let env = || Some(OsString::from(ACCOUNT));
        let read = MailAccount::from_operator;
        assert!(read(None, None).expect("none").is_none());
        assert!(read(env(), None).expect("variable").is_some());
        assert!(read(None, Some(&path)).expect("file").is_some());
        let both = read(env(), Some(&path)).err().expect("refused");
        assert!(matches!(both, MailAccountError::TwoSources));
        let missing = read(None, Some(&dir.path().join("none"))).err();
        assert!(matches!(missing, Some(MailAccountError::File { .. })));
    }

    #[test]
    fn a_code_works_once_in_time_and_not_after_many_wrong_ones() {
        let codes = EmailCodes::default();
        let issue = |now| {
            codes.issue(
                "mod_a",
                "a@example.test".to_owned(),
                TelemetrySeverity::Warn,
                now,
            )
        };
        let confirm = |who, code: &str, now| codes.confirm(who, code, now).is_some();

        let code = issue(0);
        assert_eq!(code.len(), 8);
        assert!(!confirm("mod_b", &code, 0), "it is for another moderator");
        assert!(confirm("mod_a", &code, CODE_TTL_SECS - 1));
        assert!(!confirm("mod_a", &code, 0), "it was used");

        let code = issue(0);
        assert!(!confirm("mod_a", &code, CODE_TTL_SECS));

        let first = issue(0);
        let code = issue(0);
        assert!(
            first == code || !confirm("mod_a", &first, 0),
            "it was replaced"
        );

        let code = issue(0);
        for _ in 1..MAX_WRONG_CODES {
            assert!(!confirm("mod_a", "wrong", 0));
        }
        assert!(confirm("mod_a", &code, 0));
        let code = issue(0);
        for _ in 0..MAX_WRONG_CODES {
            assert!(!confirm("mod_a", "wrong", 0));
        }
        assert!(!confirm("mod_a", &code, 0));
    }
}
