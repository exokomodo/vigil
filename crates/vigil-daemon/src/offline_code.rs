//! Local IPC and formatting for `vigil-daemon offline-code`.
//!
//! The daemon holds the device's offline secret, monotonic counter, rate-limit tries, and trusted clock.
//! A local user runs `vigil-daemon offline-code` to display the current challenge for their ally, or to
//! enter the response code the ally generated. No secret or response code ever enters logs.

use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::state::PauseState;
use crate::usage_today::{duration, end_in_words};

/// Default Unix socket path for `vigil-daemon offline-code`.
#[cfg(target_os = "macos")]
pub const DEFAULT_OFFLINE_SOCKET: &str = "/var/run/vigil-offline.sock";
/// Default Unix socket path for `vigil-daemon offline-code`.
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_OFFLINE_SOCKET: &str = "/run/vigil/offline.sock";

/// Environment variable overriding the offline-code socket path.
pub const OFFLINE_SOCKET_ENV: &str = "VIGIL_OFFLINE_SOCKET";

/// Maximum concurrent offline-code requests waiting for the daemon loop.
const MAX_QUESTIONS: usize = 16;

/// Request sent by `vigil-daemon offline-code` to the running daemon.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OfflineQuestion {
    /// Display the current pending challenge (issuing one if none is active).
    Challenge {
        /// Issue a fresh challenge instead of reusing an active pending one.
        #[serde(default)]
        new: bool,
    },
    /// Verify a moderator-issued response code and activate its temporary pause if valid.
    Redeem {
        /// Response code formatted as `<action>-XXXX-XXXX`.
        code: String,
        /// Optional explicit challenge string. When omitted, uses the current pending challenge.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge: Option<String>,
    },
}

impl fmt::Debug for OfflineQuestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Challenge { new } => f.debug_struct("Challenge").field("new", new).finish(),
            Self::Redeem { challenge, .. } => f
                .debug_struct("Redeem")
                .field("code", &"[REDACTED]")
                .field("has_challenge", &challenge.is_some())
                .finish(),
        }
    }
}

/// Answer returned by the running daemon to `vigil-daemon offline-code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OfflineAnswer {
    /// The current offline challenge to share with the ally.
    Challenge {
        /// Device ID needed by `vigilctl offline-code` or the console.
        device_id: String,
        /// Crockford Base32 challenge (`XXXX-XXXX-XXXX-XXXX-XXXX`).
        challenge: String,
        /// Monotonic challenge counter.
        counter: u32,
        /// Whether filtering is already paused on this device.
        pause: PauseState,
    },
    /// The offline code was accepted and filtering is now paused.
    Accepted {
        /// Canonical action name (`captive_15m`, `pause_1h`, `pause_24h`, `allow_temp_network`).
        action: String,
        /// Numeric action code (`1..=4`).
        action_code: u8,
        /// Duration granted by this code, in seconds.
        duration_secs: u64,
        /// Trusted Unix timestamp when the active pause ends.
        paused_until: u64,
    },
    /// Too many failed attempts within the last hour.
    RateLimited {
        /// Seconds remaining before another attempt is permitted.
        retry_after_secs: u64,
    },
    /// The request was refused.
    Refused {
        /// Stable machine-readable refusal reason.
        code: String,
        /// Plain-English explanation (never contains secrets or typed codes).
        message: String,
    },
}

impl OfflineAnswer {
    /// Answer used when the daemon is unavailable or busy.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::Refused {
            code: "unavailable".to_owned(),
            message: "the daemon is not available to handle offline codes right now".to_owned(),
        }
    }

    /// Answer for an explicit refusal.
    #[must_use]
    pub fn refused(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Refused {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Whether this answer indicates success (`Challenge` or `Accepted`).
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Challenge { .. } | Self::Accepted { .. })
    }
}

/// An offline-code question routed from the local socket to [`crate::DaemonAgent`].
#[derive(Debug)]
pub struct OfflineCall {
    pub(crate) question: OfflineQuestion,
    pub(crate) answer: oneshot::Sender<OfflineAnswer>,
}

/// Create the bounded channel connecting the offline-code socket to the daemon loop.
#[must_use]
pub fn offline_calls() -> (mpsc::Sender<OfflineCall>, mpsc::Receiver<OfflineCall>) {
    mpsc::channel(MAX_QUESTIONS)
}

#[cfg(any(unix, test))]
/// Send `question` to the daemon loop and await its [`OfflineAnswer`].
pub(crate) fn call(
    calls: &mpsc::Sender<OfflineCall>,
    question: OfflineQuestion,
) -> impl Future<Output = OfflineAnswer> + Send + use<> {
    let (answer, answered) = oneshot::channel();
    let _ = calls.try_send(OfflineCall { question, answer });
    async {
        answered
            .await
            .unwrap_or_else(|_| OfflineAnswer::unavailable())
    }
}

/// Render human-readable lines for [`OfflineAnswer::Challenge`].
#[must_use]
pub fn render_challenge_lines(
    device_id: &str,
    challenge: &str,
    counter: u32,
    pause: PauseState,
    now: u64,
    utc_offset_min: Option<i32>,
) -> Vec<String> {
    let mut lines = vec![
        format!("Device ID: {device_id}"),
        format!("Offline challenge: {challenge}"),
        format!("Challenge counter: {counter}"),
    ];
    if let PauseState::Until(until) = pause
        && until > now
    {
        let end = end_in_words(until, now, utc_offset_min);
        lines.push(format!("Filtering is currently paused {end}."));
    }
    lines.push(String::new());
    lines.push(
        "Read this challenge and device ID to your ally so they can generate a code in the \
         console or with `vigilctl offline-code`."
            .to_owned(),
    );
    lines.push(
        "Then enter it with: vigil-daemon offline-code --code <CODE> (or --code - to read from \
         stdin)"
            .to_owned(),
    );
    lines
}

/// Render human-readable lines for [`OfflineAnswer::Accepted`].
#[must_use]
pub fn render_accepted_lines(
    action: &str,
    duration_secs: u64,
    paused_until: u64,
    now: u64,
    utc_offset_min: Option<i32>,
) -> Vec<String> {
    let end = end_in_words(paused_until, now, utc_offset_min);
    vec![
        format!(
            "Offline code accepted ({action}): filtering paused for {} ({end}).",
            duration(duration_secs)
        ),
        "Heartbeats, tamper checks, and event reporting continue while filtering is paused. \
         Your ally will be notified as soon as the server is reachable."
            .to_owned(),
    ]
}

/// Render human-readable refusal or rate-limit message for stderr.
#[must_use]
pub fn render_error_message(answer: &OfflineAnswer) -> Option<String> {
    match answer {
        OfflineAnswer::Challenge { .. } | OfflineAnswer::Accepted { .. } => None,
        OfflineAnswer::RateLimited { retry_after_secs } => Some(format!(
            "too many failed offline code attempts; try again in {}",
            duration(*retry_after_secs)
        )),
        OfflineAnswer::Refused { message, .. } => Some(message.clone()),
    }
}

#[cfg(unix)]
mod socket {
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    use super::{OfflineAnswer, OfflineCall, OfflineQuestion, call};
    use crate::browser_link::serve_each;

    /// Longest wait for reading or writing on the local socket.
    const PATIENCE: Duration = Duration::from_secs(2);
    /// Longest wait for the daemon loop to verify and save.
    const ANSWER_PATIENCE: Duration = Duration::from_secs(5);
    /// Maximum serialized request size accepted on the offline socket.
    const MAX_QUESTION_BYTES: u64 = 1024;
    /// Maximum serialized answer size read by the CLI.
    const MAX_ANSWER_BYTES: u64 = 16 * 1024;

    /// Serve `vigil-daemon offline-code` requests on `listener` until aborted.
    pub async fn serve_offline(listener: UnixListener, calls: mpsc::Sender<OfflineCall>) {
        serve_each(listener, |mut stream, _peer| {
            let calls = calls.clone();
            async move {
                let answer = match read_question(&mut stream).await {
                    Ok(question) => timeout(ANSWER_PATIENCE, call(&calls, question))
                        .await
                        .unwrap_or_else(|_| OfflineAnswer::unavailable()),
                    Err(_) => OfflineAnswer::refused(
                        "invalid_request",
                        "the offline-code request could not be read",
                    ),
                };
                let json = serde_json::to_vec(&answer)?;
                timeout(PATIENCE, stream.write_all(&json)).await??;
                stream.shutdown().await
            }
        })
        .await;
    }

    async fn read_question(stream: &mut UnixStream) -> io::Result<OfflineQuestion> {
        let mut json = Vec::new();
        let mut limited = stream.take(MAX_QUESTION_BYTES);
        timeout(PATIENCE, limited.read_to_end(&mut json)).await??;
        serde_json::from_slice(&json)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid request"))
    }

    /// Send `question` to the running daemon listening at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the daemon cannot be reached or does not reply in time.
    pub async fn ask_offline(path: &Path, question: &OfflineQuestion) -> io::Result<OfflineAnswer> {
        let ask = async {
            let mut stream = UnixStream::connect(path).await?;
            let payload = serde_json::to_vec(question)?;
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            let mut json = Vec::new();
            stream.take(MAX_ANSWER_BYTES).read_to_end(&mut json).await?;
            Ok(serde_json::from_slice(&json)?)
        };
        timeout(ANSWER_PATIENCE, ask).await?
    }
}

#[cfg(unix)]
pub use socket::{ask_offline, serve_offline};

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_200_000;

    #[test]
    fn debug_output_redacts_response_code() {
        let question = OfflineQuestion::Redeem {
            code: "2-ABCD-EFGH".to_owned(),
            challenge: Some("AAAA-BBBB-CCCC-DDDD-EEEE".to_owned()),
        };
        let rendered = format!("{question:?}");
        assert!(!rendered.contains("ABCD"), "{rendered}");
        assert!(!rendered.contains("EFGH"), "{rendered}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
    }

    #[test]
    fn renders_challenge_and_accepted_lines() {
        let lines = render_challenge_lines(
            "dev_1",
            "AAAA-BBBB-CCCC-DDDD-EEEE",
            3,
            PauseState::Until(NOW + 1_800),
            NOW,
            Some(0),
        );
        let text = lines.join("\n");
        assert!(text.contains("Device ID: dev_1"), "{text}");
        assert!(text.contains("AAAA-BBBB-CCCC-DDDD-EEEE"), "{text}");
        assert!(text.contains("Challenge counter: 3"), "{text}");
        assert!(text.contains("Filtering is currently paused"), "{text}");

        let accepted = render_accepted_lines("pause_1h", 3_600, NOW + 3_600, NOW, Some(0));
        let text = accepted.join("\n");
        assert!(text.contains("pause_1h"), "{text}");
        assert!(
            text.contains("Heartbeats, tamper checks, and event reporting continue"),
            "{text}"
        );
    }

    #[test]
    fn renders_rate_limit_and_refusal_messages() {
        assert_eq!(
            render_error_message(&OfflineAnswer::Challenge {
                device_id: "dev_1".to_owned(),
                challenge: "AAAA-BBBB-CCCC-DDDD-EEEE".to_owned(),
                counter: 1,
                pause: PauseState::None,
            }),
            None
        );
        let limited = render_error_message(&OfflineAnswer::RateLimited {
            retry_after_secs: 600,
        })
        .expect("message");
        assert!(limited.contains("10 min"), "{limited}");
        let refused =
            render_error_message(&OfflineAnswer::refused("wrong_code", "wrong")).expect("message");
        assert_eq!(refused, "wrong");
    }

    #[tokio::test]
    async fn closed_channel_returns_unavailable() {
        let (tx, rx) = offline_calls();
        drop(rx);
        let answer = call(&tx, OfflineQuestion::Challenge { new: false }).await;
        assert_eq!(answer, OfflineAnswer::unavailable());
    }
}
