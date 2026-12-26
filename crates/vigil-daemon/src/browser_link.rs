//! Hands signed grants and the signed time to the browser extension, over a local socket.
//!
//! Browsers start `vigil-browser-helper` for the extension, as the user. It connects here and copies bytes both
//! ways, so the daemon speaks the browsers' own format for this: each message is JSON after its length, in four
//! bytes of the machine's byte order. The extension checks every signature itself, because
//! somebody can take the place of the daemon or of the helper. A signature does not say that a time is recent.
//! Nothing here is secret from the people who use the computer: any local account can connect.

use std::time::Instant;

use serde::Serialize;
use vigil_core::{GrantScope, HeartbeatResponse, SignedEnvelope, UnlockGrant};

/// How much of a message the grants may fill. Browsers end the connection over a message above 1 MiB.
const MAX_GRANT_BYTES: usize = 1_000_000;

/// A time that the server signed for this device, as the heartbeat answer has it.
#[derive(Debug, Clone)]
struct SignedTime {
    server_unix_ts: u64,
    latest_policy_version: u64,
    signature: String,
    received: Instant,
}

/// What the extension gets, again whenever it changes.
#[derive(Debug, Clone, Default)]
pub struct BrowserState {
    /// `None` until the server has answered a heartbeat of this process.
    time: Option<SignedTime>,
    grants: Vec<SignedEnvelope>,
}

impl BrowserState {
    /// Take over the time in `answer`, whose signature was checked.
    pub(crate) fn set_time(&mut self, answer: &HeartbeatResponse) {
        self.time = Some(SignedTime {
            server_unix_ts: answer.server_unix_ts,
            latest_policy_version: answer.latest_policy_version,
            // Verifying ignores space around it, of which a server could send any amount.
            signature: answer.server_time_sig_ed25519.trim().to_owned(),
            received: Instant::now(),
        });
    }

    /// Take over `grants`, oldest first. If they are too many for one message, the oldest are left out, and the
    /// pages that they open stay blocked.
    pub(crate) fn set_grants(&mut self, mut grants: Vec<SignedEnvelope>) {
        let mut room = MAX_GRANT_BYTES;
        let fitting = grants.iter().rev().take_while(|grant| {
            let length = serde_json::to_vec(grant).map_or(usize::MAX, |json| json.len() + 1);
            let fits = length <= room;
            room = room.saturating_sub(length);
            fits
        });
        let left_out = grants.len() - fitting.count();
        if left_out > 0 {
            tracing::warn!(left_out, "too many grants for the browser extension");
        }
        self.grants = grants.split_off(left_out);
    }

    /// The message with its length before it.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if a grant cannot be written as JSON.
    pub fn to_message(&self) -> serde_json::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct BrowserTime<'a> {
            server_unix_ts: u64,
            latest_policy_version: u64,
            server_time_sig_ed25519: &'a str,
            /// How long ago the daemon got it. This is not signed.
            age_secs: u64,
        }
        #[derive(Serialize)]
        struct BrowserMessage<'a> {
            time: Option<BrowserTime<'a>>,
            grants: &'a [SignedEnvelope],
        }
        let time = self.time.as_ref().map(|time| BrowserTime {
            server_unix_ts: time.server_unix_ts,
            latest_policy_version: time.latest_policy_version,
            server_time_sig_ed25519: &time.signature,
            age_secs: time.received.elapsed().as_secs(),
        });
        let grants = &self.grants;
        let mut message = vec![0; 4];
        serde_json::to_writer(&mut message, &BrowserMessage { time, grants })?;
        let length = u32::try_from(message.len() - 4).unwrap_or(u32::MAX);
        message[..4].copy_from_slice(&length.to_ne_bytes());
        Ok(message)
    }
}

/// Whether the extension can do something with `grant`. It cannot tell yet when a single use is over.
pub(crate) const fn is_for_browsers(grant: &UnlockGrant) -> bool {
    !grant.single_use
        && matches!(
            grant.scope,
            GrantScope::AllowDomain(_) | GrantScope::PauseFiltering
        )
}

#[cfg(unix)]
mod socket {
    use std::collections::HashMap;
    use std::fs::{self, Permissions};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::watch;
    use tokio::task::JoinSet;

    use super::BrowserState;

    /// Every profile of a browser that runs has one connection.
    const MAX_CONNECTIONS: usize = 64;
    /// One account cannot take the connections of the others.
    const MAX_CONNECTIONS_PER_ACCOUNT: usize = 16;
    /// How long the other side may take to read a message.
    const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

    /// Listen at `path`, for every account of this computer. A socket there that nobody listens on any more is
    /// replaced.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the directory is missing or not writable, or if something else is at `path`.
    pub fn listen(path: &Path) -> io::Result<UnixListener> {
        let is_socket = fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket());
        if is_socket && std::os::unix::net::UnixStream::connect(path).is_err() {
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o666))?;
        Ok(listener)
    }

    /// Send `state` to everybody who connects, now and whenever it changes. Runs until its task is aborted, which
    /// ends the connections too.
    pub async fn serve(listener: UnixListener, state: watch::Receiver<BrowserState>) {
        // Each task returns the account that it was for.
        let mut connections = JoinSet::new();
        let mut per_account: HashMap<u32, usize> = HashMap::new();
        loop {
            let accepted = listener.accept().await;
            while let Some(ended) = connections.try_join_next() {
                if let Ok(account) = ended {
                    per_account.entry(account).and_modify(|open| *open -= 1);
                }
            }
            per_account.retain(|_, open| *open > 0);
            let accepted = accepted.and_then(|(stream, _)| Ok((stream.peer_cred()?.uid(), stream)));
            let (account, stream) = match accepted {
                Ok(accepted) => accepted,
                Err(err) => {
                    // Often too many open files, which passes.
                    tracing::warn!(error = %err, "could not accept a connection from a browser");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let of_account = per_account.get(&account).copied().unwrap_or(0);
            if connections.len() >= MAX_CONNECTIONS || of_account >= MAX_CONNECTIONS_PER_ACCOUNT {
                tracing::debug!("too many connections from browsers; refused one");
                continue;
            }
            per_account.insert(account, of_account + 1);
            let state = state.clone();
            connections.spawn(async move {
                if let Err(err) = attend(stream, state).await {
                    tracing::debug!(error = %err, "a connection from a browser ended");
                }
                account
            });
        }
    }

    async fn attend(
        mut stream: UnixStream,
        mut state: watch::Receiver<BrowserState>,
    ) -> io::Result<()> {
        loop {
            // Copied, because the agent waits while it is borrowed.
            let latest = state.borrow_and_update().clone();
            let message = latest.to_message()?;
            tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(&message)).await??;
            tokio::select! {
                changed = state.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                // The extension has nothing to say yet, so this is a browser that hangs up, or something else.
                read = stream.read_u8() => return read.map(drop),
            }
        }
    }
}

#[cfg(unix)]
pub use socket::{listen, serve};

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(length: usize) -> SignedEnvelope {
        SignedEnvelope {
            payload_jcs: "x".repeat(length),
            moderator_key_id: String::new(),
            signature_ed25519: String::new(),
        }
    }

    #[test]
    fn grants_that_do_not_fit_in_a_message_are_left_out_from_the_oldest_on() {
        let mut state = BrowserState::default();
        state.set_grants(vec![
            envelope(1),
            envelope(500_000),
            envelope(500_000),
            envelope(2),
        ]);
        let lengths: Vec<_> = state.grants.iter().map(|g| g.payload_jcs.len()).collect();
        assert_eq!(lengths, [500_000, 2]);
        state.set_grants(vec![envelope(3), envelope(4)]);
        assert_eq!(state.grants.len(), 2);
        state.set_grants(vec![envelope(MAX_GRANT_BYTES)]);
        assert_eq!(state.grants.len(), 0);
    }

    #[test]
    fn a_message_has_its_length_before_it_and_stays_below_what_browsers_take() {
        let mut state = BrowserState::default();
        state.set_grants(vec![envelope(MAX_GRANT_BYTES - 1_000)]);
        assert_eq!(state.grants.len(), 1);
        let message = state.to_message().expect("message");
        let (length, json) = message.split_at(4);
        let length = u32::from_ne_bytes(length.try_into().expect("four bytes"));
        assert_eq!(length as usize, json.len());
        assert!(json.len() < 1024 * 1024);
        let json: serde_json::Value = serde_json::from_slice(json).expect("json");
        assert_eq!(json["time"], serde_json::Value::Null);
    }
}
