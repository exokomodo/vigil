//! Ends enforcement when enough of the pinned key holders signed a release, and takes over changes of the
//! key holders. Nothing here relies on the server: it only carries the signed messages.

use std::collections::BTreeSet;

use reqwest::StatusCode;
use serde::Deserialize;
use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, ReleaseError, ReleaseGrant, ReleaseKeyHolders, TamperEventKind,
    TelemetryEvent, TelemetrySeverity, verify_key_holder_change, verify_release,
};

use super::{DaemonAgent, DaemonError, sha256_hex};
use crate::state::ReleaseProof;

const SYNC_PATH: &str = "/api/v1/release/sync";

/// Most changes of the key holders taken over in one go. The rest follow with the next heartbeat.
const MAX_CHANGES_PER_SYNC: u32 = 4;

/// The entries are read one by one, so that one this version does not understand does not spoil the other.
#[derive(Debug, Deserialize)]
struct ReleaseSyncResponse {
    key_holder_change: Option<serde_json::Value>,
    release: Option<serde_json::Value>,
}

/// Whether a refusal is only a matter of time. The signatures were good, so it is no sign of tampering.
const fn is_early_or_late(err: &ReleaseError) -> bool {
    matches!(
        err,
        ReleaseError::OutsideValidity { .. } | ReleaseError::Waiting { .. }
    )
}

fn read_envelope(entry: &serde_json::Value) -> Result<CosignedEnvelope, ReleaseError> {
    Ok(serde_json::from_value(entry.clone())?)
}

impl DaemonAgent {
    /// The keys that can release this device.
    #[must_use]
    pub const fn release_holders(&self) -> &ReleaseKeyHolders {
        &self.release_holders
    }

    /// Tell the server which key holders this device pinned, and ask for a change of them or a release.
    /// Both are verified against the pinned set. What is refused is reported once.
    ///
    /// Returns `true` if a verified release ended enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the server cannot be reached or a release cannot be completed. A server
    /// that does not know this request is no error: it has no release that this device could accept.
    pub async fn sync_release(&mut self, wall_unix_ts: u64) -> Result<bool, DaemonError> {
        let mut refused = BTreeSet::new();
        let mut released = None;
        for _ in 0..MAX_CHANGES_PER_SYNC {
            let Some(answer) = self.ask_for_release(wall_unix_ts).await? else {
                return Ok(false);
            };
            let changed = answer.key_holder_change.is_some_and(|entry| {
                let result = read_envelope(&entry)
                    .and_then(|envelope| self.adopt_key_holders(&envelope, wall_unix_ts));
                self.note_refusal(
                    "key_holder_change_not_applied",
                    &entry,
                    result,
                    &mut refused,
                    wall_unix_ts,
                )
                .is_some()
            });
            if changed {
                continue;
            }
            if let Some(entry) = answer.release {
                let result = read_envelope(&entry).and_then(|envelope| {
                    verify_release(
                        &envelope,
                        &self.release_holders,
                        &self.device_id,
                        wall_unix_ts,
                    )
                    .map(|grant| (grant, envelope))
                });
                released = self.note_refusal(
                    "release_not_applied",
                    &entry,
                    result,
                    &mut refused,
                    wall_unix_ts,
                );
            }
            break;
        }
        if self.refused_releases != refused {
            self.refused_releases = refused;
            self.save(false);
        }

        let Some((ReleaseGrant { release_id, .. }, envelope)) = released else {
            return Ok(false);
        };
        self.keep_release_proof(envelope, wall_unix_ts);
        self.execute_clean_unenroll(
            wall_unix_ts,
            serde_json::json!({
                "mechanism": "cosigned_release",
                "release_id": release_id,
            }),
        )
        .await?;
        Ok(true)
    }

    /// Leave the release where [`crate::system_restore`] can check it again. A full disk does not hold back a
    /// release.
    fn keep_release_proof(&self, release: CosignedEnvelope, accepted_at: u64) {
        let Some(store) = &self.store else {
            return;
        };
        let proof = ReleaseProof {
            device_id: self.device_id.clone(),
            holders: self.release_holders.clone(),
            release,
            accepted_at,
        };
        if let Err(err) = store.save_release_proof(&proof) {
            tracing::error!(
                error = %err,
                "could not keep the release; the settings of the system have to be restored by hand"
            );
        }
    }

    async fn ask_for_release(
        &self,
        wall_unix_ts: u64,
    ) -> Result<Option<ReleaseSyncResponse>, DaemonError> {
        let body = serde_json::to_vec(&self.release_holders)?;
        let resp = self
            .signed_post(SYNC_PATH, wall_unix_ts, body)
            .await
            .map_err(|e| DaemonError::Http(e.to_string()))?;
        let status = resp.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            tracing::warn!("this server is too old to release the device; it has to be updated");
            return Ok(None);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "POST {SYNC_PATH} failed ({status}): {text}"
            )));
        }
        resp.json()
            .await
            .map(Some)
            .map_err(|e| DaemonError::Http(e.to_string()))
    }

    fn adopt_key_holders(
        &mut self,
        envelope: &CosignedEnvelope,
        now: u64,
    ) -> Result<(), ReleaseError> {
        let next = verify_key_holder_change(envelope, &self.release_holders, &self.device_id, now)?;
        tracing::warn!(
            version = next.version(),
            threshold = next.threshold(),
            holders = next.keys().len(),
            "the keys that can release this device changed"
        );
        self.release_holders = next;
        self.save(false);
        Ok(())
    }

    /// Pass on what was accepted. A refusal is added to `refused` and reported if it is new.
    fn note_refusal<T>(
        &mut self,
        reason: &str,
        entry: &serde_json::Value,
        result: Result<T, ReleaseError>,
        refused: &mut BTreeSet<String>,
        now: u64,
    ) -> Option<T> {
        let err = match result {
            Ok(accepted) => return Some(accepted),
            Err(err) => err,
        };
        tracing::warn!(error = %err, reason, "refused what the server sent");
        let fingerprint = sha256_hex(entry.to_string().as_bytes());
        if !is_early_or_late(&err) && !self.refused_releases.contains(&fingerprint) {
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: now,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::PolicyRollbackAttempt,
                metadata: serde_json::json!({ "reason": reason, "error": err.to_string() }),
            });
        }
        refused.insert(fingerprint);
        None
    }
}
