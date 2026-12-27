//! Fetches the lists that a policy names, and holds a new policy back until they are all here.
//!
//! The policy in force stays in force with its own lists meanwhile. Without that, every new list would
//! block the whole web until it has arrived.

use std::time::Duration;

use reqwest::{Client, StatusCode};
use tokio::sync::oneshot;
use tokio::time::Instant;
use vigil_core::{PolicyBundle, PolicyVersionGuard, SignedEnvelope, sign_device_request};

use super::{DaemonAgent, DaemonError};
use crate::category_list::ListKind;

/// Largest list that is accepted from the server.
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Longest time for one download, which may be slow on a poor connection.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(10);

/// Longest time without any data during a download.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest time that a new device waits for its first lists before it applies the policy without them.
const FIRST_LISTS_TIMEOUT: Duration = Duration::from_mins(1);

/// Wait between attempts.
const RETRY_AFTER: Duration = Duration::from_mins(1);

/// Failed attempts after which the server is told. The first can come before the moderator has uploaded
/// the list, or be a bad moment of the network.
const REPORT_AFTER: u32 = 2;

/// How often the server is told again while the policy still waits.
const REPORT_AGAIN_AFTER: Duration = Duration::from_hours(24);

type Download = Result<Vec<u8>, String>;

/// A verified policy that waits for its lists.
#[derive(Debug)]
struct WaitingPolicy {
    envelope: SignedEnvelope,
    policy: PolicyBundle,
    /// The guard as it would be with this policy applied. The server may not offer an older one meanwhile.
    guard: PolicyVersionGuard,
    /// The digest of the list that the server was last told is missing, and when.
    reported: Option<(String, Instant)>,
}

/// The policy that waits for its lists, and the download.
#[derive(Debug, Default)]
pub(super) struct ListDelivery {
    waiting: Option<Box<WaitingPolicy>>,
    /// The list that is being fetched, or was last, with its digest.
    list: Option<(ListKind, String)>,
    running: Option<oneshot::Receiver<Download>>,
    failures: u32,
    ended_at: Option<Instant>,
    /// What the server's clock said, and when.
    server_time: Option<(u64, Instant)>,
}

impl DaemonAgent {
    /// Remember the server's time, which signs the requests for a list.
    pub(super) fn note_server_time(&mut self, server_unix_ts: u64) {
        self.list_delivery.server_time = Some((server_unix_ts, Instant::now()));
    }

    /// The guard that a policy from the server has to pass: the one of the policy that waits, if any.
    pub(super) fn guard_for_new_policy(&self) -> PolicyVersionGuard {
        let waiting = self.list_delivery.waiting.as_ref();
        waiting
            .map_or(&self.policy_guard, |waiting| &waiting.guard)
            .clone()
    }

    /// Hold `policy` back, which was just verified, if it names a list that is not here and the policy in
    /// force has all it needs. Returns whether it waits.
    pub(super) fn wait_for_lists(
        &mut self,
        envelope: &SignedEnvelope,
        policy: &PolicyBundle,
    ) -> bool {
        let store = self.store.as_deref();
        let is_ready = |policy| self.lists.is_ready_for(policy, store);
        // What names no real digest can never arrive. It is applied, and reported as a missing list.
        let waits = self.active_policy.as_ref().is_some_and(is_ready)
            && self.lists.can_wait_for(policy, store);
        let before = self.list_delivery.waiting.take();
        self.list_delivery.waiting = waits.then(|| {
            Box::new(WaitingPolicy {
                envelope: envelope.clone(),
                policy: policy.clone(),
                guard: self.policy_guard.clone(),
                reported: before
                    .filter(|before| before.policy == *policy)
                    .and_then(|before| before.reported),
            })
        });
        if waits {
            tracing::info!(
                version = policy.policy_version,
                "a new policy waits for its lists; the old one stays in force"
            );
            self.start_list_download();
        }
        waits
    }

    /// Fetch the lists of the first policy of a new device, which has nothing else to go by.
    pub(super) async fn fetch_first_lists(&mut self, policy: &PolicyBundle) {
        let deadline = Instant::now() + FIRST_LISTS_TIMEOUT;
        while let Some(list) = self.lists.next_to_fetch(policy, self.store.as_deref()) {
            let Some(download) = self.list_download(&list.1) else {
                return;
            };
            self.list_delivery.list = Some(list);
            let result = tokio::time::timeout_at(deadline, download)
                .await
                .unwrap_or_else(|_| Err("it takes too long".to_owned()));
            self.take_download(result);
            if self.list_delivery.failures > 0 {
                return;
            }
        }
    }

    /// Take a list that has arrived, apply the policy that waited for it, and fetch one that is missing.
    pub(super) fn continue_list_delivery(&mut self) -> Result<(), DaemonError> {
        if let Some(running) = &mut self.list_delivery.running {
            let ended = match running.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => {
                    Some(Err("the download ended".to_owned()))
                }
                Ok(result) => Some(result),
            };
            if let Some(result) = ended {
                self.list_delivery.running = None;
                self.take_download(result);
            }
        }
        let applied = self.apply_waiting_policy();
        self.start_list_download();
        applied
    }

    fn apply_waiting_policy(&mut self) -> Result<(), DaemonError> {
        let store = self.store.as_deref();
        let is_ready = self
            .list_delivery
            .waiting
            .as_ref()
            .is_some_and(|waiting| self.lists.is_ready_for(&waiting.policy, store));
        if !is_ready {
            return Ok(());
        }
        let Some(waiting) = self.list_delivery.waiting.take() else {
            return Ok(());
        };
        let envelope = waiting.envelope;
        // Checked again, because time has passed and the guard counts it only now.
        let now = self.clock.high_water_unix_ts();
        match self.check_policy(&envelope, Some(now)) {
            Ok(verified) => self.adopt_policy(envelope, verified),
            Err(err) => {
                self.report_refused_policy(&envelope, &err, now);
                Err(DaemonError::Crypto(err))
            }
        }
    }

    fn start_list_download(&mut self) {
        if self.released || self.unenrolled {
            return;
        }
        let waiting = self
            .list_delivery
            .waiting
            .as_ref()
            .map(|waiting| &waiting.policy);
        let policy = waiting.or(self.active_policy.as_ref());
        let store = self.store.as_deref();
        let Some(list) = policy.and_then(|policy| self.lists.next_to_fetch(policy, store)) else {
            // Everything is here, or no policy needs a list any more.
            self.list_delivery.running = None;
            return;
        };
        let delivery = &mut self.list_delivery;
        if delivery.running.is_some() {
            if delivery.list.as_ref() == Some(&list) {
                return;
            }
            delivery.running = None;
        }
        if delivery.list.as_ref() != Some(&list) {
            delivery.list = Some(list.clone());
            delivery.failures = 0;
            delivery.ended_at = None;
        }
        if delivery
            .ended_at
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            return;
        }
        let Some(download) = self.list_download(&list.1) else {
            return;
        };
        let (sender, receiver) = oneshot::channel();
        tokio::spawn(async move {
            // The receiver is gone if the daemon stops.
            let _ = sender.send(download.await);
        });
        self.list_delivery.running = Some(receiver);
    }

    fn take_download(&mut self, result: Download) {
        let Some((kind, digest)) = self.list_delivery.list.clone() else {
            return;
        };
        let mut problem = "not_delivered";
        let taken = result.and_then(|bytes| {
            let copy = self.store.as_ref().map(|store| (store, bytes.clone()));
            self.lists.deliver(bytes, &digest).map_err(|e| {
                problem = e.problem();
                e.to_string()
            })?;
            if let Some((store, bytes)) = copy
                && let Err(err) = store.save_category_list(&digest, &bytes)
            {
                // It works from memory, and is fetched again after a restart.
                tracing::error!(error = %err, "could not save a list of the policy");
            }
            Ok(())
        });
        let delivery = &mut self.list_delivery;
        delivery.ended_at = Some(Instant::now());
        let Err(err) = taken else {
            delivery.failures = 0;
            tracing::info!(?kind, "the server delivered a list of the policy");
            return;
        };
        delivery.failures = delivery.failures.saturating_add(1);
        tracing::warn!(?kind, error = %err, failures = delivery.failures, "could not fetch a list of the policy");
        if delivery.failures >= REPORT_AFTER
            && let Some(waiting) = &mut delivery.waiting
            && waiting
                .reported
                .as_ref()
                .is_none_or(|(list, at)| *list != digest || at.elapsed() >= REPORT_AGAIN_AFTER)
        {
            waiting.reported = Some((digest, Instant::now()));
            let now = self.clock.high_water_unix_ts();
            let event = kind.missing_event(&waiting.policy, problem, now);
            self.pending_events.extend(event);
            self.save(false);
        }
    }

    /// The download of the list with this digest, or `None` before the server's time is known.
    fn list_download(
        &self,
        digest: &str,
    ) -> Option<impl Future<Output = Download> + Send + 'static> {
        let (server_unix_ts, at) = self.list_delivery.server_time?;
        let timestamp = server_unix_ts.saturating_add(at.elapsed().as_secs());
        let path = format!("/api/v1/device/category-lists/{digest}");
        let signature = sign_device_request(&self.device_keypair, "GET", &path, timestamp, &[]);
        let request = self
            .http
            .get(format!("{}{path}", self.server_url))
            .timeout(DOWNLOAD_TIMEOUT)
            .header("X-Device-Id", &self.device_id)
            .header("X-Device-Timestamp", timestamp.to_string())
            .header("X-Device-Signature", signature);
        Some(download(self.http.clone(), request.build()))
    }
}

async fn download(http: Client, request: reqwest::Result<reqwest::Request>) -> Download {
    let explain = |e: reqwest::Error| e.to_string();
    let mut response = http
        .execute(request.map_err(explain)?)
        .await
        .map_err(explain)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Err("nobody has uploaded it to the server".to_owned()),
        status => return Err(format!("the server answered {status}")),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(STALL_TIMEOUT, response.chunk())
        .await
        .map_err(|_| "the server stopped sending it".to_owned())?
        .map_err(explain)?
    {
        if bytes.len() + chunk.len() > MAX_LIST_BYTES {
            return Err("it is too large".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
