//! The socket of `vigil-daemon leave`. The kernel says which account asks. The one that an administrator named and root
//! may do everything, and every other account gets a refusal and nothing else.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::browser_link::{listen, serve_each};
use crate::leave::{LeaveAnswer, LeaveCall, LeaveRequest};
use crate::usage_today::account_id;

const ROOT: u32 = 0;
/// Far above what a request or an answer needs.
const MAX_BYTES: u64 = 16 * 1024;
/// How long the daemon waits for a request, and for somebody to take the answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long to wait before the next try to open the socket or to find the account.
const RETRY: Duration = Duration::from_mins(1);
/// How long the person waits. The daemon may be busy with a server that does not answer, and tries several times to
/// report an end.
const ANSWER_PATIENCE: Duration = Duration::from_mins(3);

/// Who may use the commands besides root.
#[derive(Debug, Clone, Default)]
pub struct NamedAccount {
    is_named: bool,
    /// Its number, once this computer knows it.
    id: Arc<OnceLock<u32>>,
}

impl NamedAccount {
    /// The account with the number `id`.
    #[must_use]
    pub fn known(id: u32) -> Self {
        Self {
            is_named: true,
            id: Arc::new(OnceLock::from(id)),
        }
    }

    /// An account whose number this computer does not know yet.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            is_named: true,
            id: Arc::default(),
        }
    }

    fn may_ask(&self, asking: u32) -> bool {
        asking == ROOT || self.id.get() == Some(&asking)
    }
}

/// Offer the commands at `path` to root and to the account `name`. Root can use them also while that account is unknown.
/// Runs until its task is aborted.
pub async fn offer_leave(path: PathBuf, name: Option<String>, calls: mpsc::Sender<LeaveCall>) {
    let account = name
        .as_ref()
        .map_or_else(NamedAccount::default, |_| NamedAccount::unknown());
    let find = async {
        let Some(name) = name else {
            return;
        };
        loop {
            match account_id(&name).await {
                Ok(id) => {
                    let _ = account.id.set(id);
                    return;
                }
                Err(err) => tracing::warn!(
                    error = %err,
                    "the account for vigil-daemon leave is not known yet; only root can use it"
                ),
            }
            tokio::time::sleep(RETRY).await;
        }
    };
    let serve = async {
        loop {
            match listen(&path) {
                Ok(listener) => serve_leave(listener, account.clone(), calls.clone()).await,
                Err(err) => tracing::warn!(
                    error = %err,
                    "no socket for vigil-daemon leave yet; it does not work"
                ),
            }
            tokio::time::sleep(RETRY).await;
        }
    };
    tokio::join!(find, serve);
}

/// Answer everybody who connects. Runs until its task is aborted, which ends the connections too.
pub async fn serve_leave(
    listener: UnixListener,
    account: NamedAccount,
    calls: mpsc::Sender<LeaveCall>,
) {
    serve_each(listener, |stream, peer| {
        let refusal = (!account.may_ask(peer.uid())).then_some(LeaveAnswer::Refused {
            account_is_named: account.is_named,
        });
        attend(stream, refusal, calls.clone())
    })
    .await;
}

async fn attend(
    mut stream: UnixStream,
    refusal: Option<LeaveAnswer>,
    calls: mpsc::Sender<LeaveCall>,
) -> io::Result<()> {
    let mut json = Vec::new();
    let mut limited = (&mut stream).take(MAX_BYTES);
    timeout(PATIENCE, limited.read_to_end(&mut json)).await??;
    if let Some(refusal) = refusal {
        // Read first, or the other side would see a broken connection. What it wants does not matter.
        return send(&mut stream, &refusal).await;
    }
    let request: LeaveRequest = serde_json::from_slice(&json)?;
    let (answer, answered) = oneshot::channel();
    let (is_delivered, delivered) = oneshot::channel();
    let call = LeaveCall {
        request,
        answer,
        delivered,
    };
    calls
        .try_send(call)
        .map_err(|_| io::Error::other("the daemon is busy or ending"))?;
    let answered = answered.await.map_err(io::Error::other)?;
    let sent = send(&mut stream, &answered).await;
    let _ = is_delivered.send(());
    sent
}

async fn send(stream: &mut UnixStream, answer: &LeaveAnswer) -> io::Result<()> {
    let json = serde_json::to_vec(answer)?;
    timeout(PATIENCE, async {
        stream.write_all(&json).await?;
        stream.shutdown().await
    })
    .await?
}

/// Put `request` to the daemon that listens at `path`.
///
/// # Errors
///
/// Returns [`io::Error`] if no daemon answers there in time, or not as expected. What was asked for may still happen,
/// unless nobody listens at all.
pub async fn ask_leave(path: &Path, request: LeaveRequest) -> io::Result<LeaveAnswer> {
    let ask = async {
        let mut stream = UnixStream::connect(path).await?;
        let json = serde_json::to_vec(&request)?;
        stream.write_all(&json).await?;
        stream.shutdown().await?;
        let mut answer = Vec::new();
        stream.take(MAX_BYTES).read_to_end(&mut answer).await?;
        Ok(serde_json::from_slice(&answer)?)
    };
    timeout(ANSWER_PATIENCE, ask).await?
}
