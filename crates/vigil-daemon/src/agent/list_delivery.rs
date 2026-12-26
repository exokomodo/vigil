//! Fetches the category list that a policy names, and holds a new policy back until its list is here.
//!
//! The policy in force stays in force with its own list meanwhile. Without that, every new list would
//! block the whole web until it has arrived.

use std::time::Duration;

use reqwest::{Client, StatusCode};
use tokio::sync::oneshot;
use tokio::time::Instant;
use vigil_core::{
    PolicyBundle, PolicyVersionGuard, SignedEnvelope, sign_device_request, validate_sha256_hex,
};

use super::{DaemonAgent, DaemonError};
use crate::category_list::missing_list_event;

/// Largest list that is accepted from the server.
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Longest time for one download, which may be slow on a poor connection.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(10);

/// Longest time without any data during a download.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest time that a new device waits for its first list before it applies the policy without it.
const FIRST_LIST_TIMEOUT: Duration = Duration::from_mins(1);

/// Wait between attempts.
const RETRY_AFTER: Duration = Duration::from_mins(1);

/// Failed attempts after which the server is told. The first can come before the moderator has uploaded
/// the list, or be a bad moment of the network.
const REPORT_AFTER: u32 = 2;

/// How often the server is told again while the policy still waits.
const REPORT_AGAIN_AFTER: Duration = Duration::from_hours(24);

type Download = Result<Vec<u8>, String>;

/// A verified policy that waits for its list.
#[derive(Debug)]
struct WaitingPolicy {
    envelope: SignedEnvelope,
    policy: PolicyBundle,
    /// The guard as it would be with this policy applied. The server may not offer an older one meanwhile.
    guard: PolicyVersionGuard,
    /// When the server was last told that the list is missing.
    reported_at: Option<Instant>,
}

/// The policy that waits for its list, and the download.
#[derive(Debug, Default)]
pub(super) struct ListDelivery {
    waiting: Option<Box<WaitingPolicy>>,
    /// The digest that is being fetched, or was last.
    digest: String,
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
    pub(super) fn wait_for_list(
        &mut self,
        envelope: &SignedEnvelope,
        policy: &PolicyBundle,
    ) -> bool {
        let is_ready = |policy| {
            self.category_list
                .is_ready_for(policy, self.store.as_deref())
        };
        // What names no real digest can never arrive. It is applied, and reported as a missing list.
        let waits = self.active_policy.as_ref().is_some_and(is_ready)
            && !is_ready(policy)
            && wanted_digest(policy).is_some();
        let before = self.list_delivery.waiting.take();
        self.list_delivery.waiting = waits.then(|| {
            Box::new(WaitingPolicy {
                envelope: envelope.clone(),
                policy: policy.clone(),
                guard: self.policy_guard.clone(),
                reported_at: before
                    .filter(|before| before.policy == *policy)
                    .and_then(|before| before.reported_at),
            })
        });
        if waits {
            tracing::info!(
                version = policy.policy_version,
                "a new policy waits for its category list; the old one stays in force"
            );
            self.start_list_download();
        }
        waits
    }

    /// Fetch the list of the first policy of a new device, which has nothing else to go by.
    pub(super) async fn fetch_first_list(&mut self, policy: &PolicyBundle) {
        if self
            .category_list
            .is_ready_for(policy, self.store.as_deref())
        {
            return;
        }
        let Some(digest) = wanted_digest(policy) else {
            return;
        };
        let Some(download) = self.list_download(&digest) else {
            return;
        };
        self.list_delivery.digest = digest;
        let result = tokio::time::timeout(FIRST_LIST_TIMEOUT, download)
            .await
            .unwrap_or_else(|_| Err("it takes too long".to_owned()));
        self.take_download(result);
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
            .is_some_and(|waiting| self.category_list.is_ready_for(&waiting.policy, store));
        if !is_ready {
            return Ok(());
        }
        let Some(waiting) = self.list_delivery.waiting.take() else {
            return Ok(());
        };
        let envelope = waiting.envelope;
        // Checked again, because time has passed and the guard counts it only now.
        let now = self.clock_guard.high_water_unix_ts();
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
        let lacks_list = |policy: &&PolicyBundle| {
            !self
                .category_list
                .is_ready_for(policy, self.store.as_deref())
        };
        let policy = waiting.or(self.active_policy.as_ref()).filter(lacks_list);
        let Some(digest) = policy.and_then(wanted_digest) else {
            // Somebody installed the list, or no policy needs one any more.
            self.list_delivery.running = None;
            return;
        };
        let delivery = &mut self.list_delivery;
        if delivery.running.is_some() {
            if delivery.digest == digest {
                return;
            }
            delivery.running = None;
        }
        if delivery.digest != digest {
            delivery.digest.clone_from(&digest);
            delivery.failures = 0;
            delivery.ended_at = None;
        }
        if delivery
            .ended_at
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            return;
        }
        let Some(download) = self.list_download(&digest) else {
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
        let digest = self.list_delivery.digest.clone();
        let mut problem = "not_delivered";
        let taken = result.and_then(|bytes| {
            let copy = self.store.as_ref().map(|store| (store, bytes.clone()));
            self.category_list.deliver(bytes, &digest).map_err(|e| {
                problem = e.problem();
                e.to_string()
            })?;
            if let Some((store, bytes)) = copy
                && let Err(err) = store.save_category_list(&digest, &bytes)
            {
                // It works from memory, and is fetched again after a restart.
                tracing::error!(error = %err, "could not save the category list");
            }
            Ok(())
        });
        let delivery = &mut self.list_delivery;
        delivery.ended_at = Some(Instant::now());
        let Err(err) = taken else {
            delivery.failures = 0;
            tracing::info!("the server delivered the category list");
            return;
        };
        delivery.failures = delivery.failures.saturating_add(1);
        tracing::warn!(error = %err, failures = delivery.failures, "could not fetch the category list");
        if delivery.failures >= REPORT_AFTER
            && let Some(waiting) = &mut delivery.waiting
            && waiting
                .reported_at
                .is_none_or(|at| at.elapsed() >= REPORT_AGAIN_AFTER)
        {
            waiting.reported_at = Some(Instant::now());
            let now = self.clock_guard.high_water_unix_ts();
            let event = missing_list_event(&waiting.policy, problem, now);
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

/// The digest of the list that `policy` needs, if it is one. It becomes part of a URL and a file name.
fn wanted_digest(policy: &PolicyBundle) -> Option<String> {
    let digest = policy.categories.required_list()?.trim();
    validate_sha256_hex(digest).ok()?;
    Some(digest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use vigil_core::{StarterProfileKind, build_starter_policy};

    use super::*;

    #[test]
    fn only_a_digest_becomes_part_of_an_address() {
        let mut policy = build_starter_policy(StarterProfileKind::Standard, "p", "u", None, 0, 1);
        let mut wanted = |digest: &str| {
            policy.categories.list_bundle_sha256 = Some(digest.to_owned());
            wanted_digest(&policy)
        };
        assert_eq!(wanted(&"AB".repeat(32)), Some("ab".repeat(32)));
        assert_eq!(wanted("../../state"), None);
        assert_eq!(wanted(&"ab".repeat(31)), None);
    }
}
