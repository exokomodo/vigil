//! Backfill of the journal a device kept while it could not reach this server.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use vigil_core::{
    DevicePublicKey, JournalChain, JournalError, TamperEventKind, TelemetrySeverity,
    verify_journal_entry,
};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_device_request, new_event_id, refuse_released_device, send_alerts,
};
use crate::db::{DeviceRecord, TamperEventRecord, WriteTransaction};
use crate::notify::{AlertDetails, AlertMessage};

/// Most entries in one request. A device with more sends them in several.
pub const MAX_JOURNAL_ENTRIES: usize = 5_000;

/// What the server did with a journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillResp {
    /// Entries stored by this request.
    pub accepted: u64,
    /// Entries that were already stored with the same hash.
    pub already_stored: u64,
    /// Sequence number of the last stored entry, or 0.
    pub last_seq: u64,
    /// Gaps that this request showed the device spent offline with its journal intact.
    pub intact_gap_ids: Vec<u64>,
    /// Authoritative server Unix timestamp (seconds).
    pub server_unix_ts: u64,
}

/// Where and why a journal did not verify. Only fixed words, never text the device sent.
struct Break {
    seq: u64,
    reason: &'static str,
}

enum Outcome {
    Released,
    Broken(Break),
    Accepted(BackfillResp),
}

const fn reason(error: &JournalError) -> &'static str {
    match error {
        JournalError::Jcs(_) | JournalError::Malformed => "malformed",
        JournalError::Signature(_) => "signature",
        JournalError::Changed { .. } => "changed",
        JournalError::WrongDevice { .. } => "wrong_device",
        JournalError::Missing { .. } => "missing",
        JournalError::Broken { .. } => "broken",
    }
}

/// Verify every entry and its link to the stored chain, then store the new ones and mark the gaps they
/// cover. Nothing is stored unless every entry verifies.
fn backfill(
    tx: &WriteTransaction<'_>,
    device: &DeviceRecord,
    public_key: &DevicePublicKey,
    entries: &[serde_json::Value],
    now: u64,
) -> Result<Outcome, ApiError> {
    if tx.is_device_released(&device.id)? {
        return Ok(Outcome::Released);
    }
    let mut chain = match tx.journal_head(&device.id)? {
        Some((seq, hash)) => JournalChain::resume(&device.id, seq, &hash),
        None => JournalChain::genesis(&device.id),
    };
    let stored_up_to = chain.last_seq();
    let mut fresh = Vec::new();
    let mut already_stored = 0;
    for value in entries {
        let position = chain.last_seq().saturating_add(1);
        let entry = match verify_journal_entry(value, public_key) {
            Ok(entry) => entry,
            Err(error) => {
                let seq = value.get("seq").and_then(serde_json::Value::as_u64);
                return Ok(Outcome::Broken(Break {
                    seq: seq.unwrap_or(position),
                    reason: reason(&error),
                }));
            }
        };
        let seq = entry.body.seq;
        if fresh.is_empty() && seq <= stored_up_to && entry.body.device_id == device.id {
            if tx.journal_entry_hash(&device.id, seq)?.as_deref() == Some(&entry.entry_hash) {
                already_stored += 1;
                continue;
            }
            return Ok(Outcome::Broken(Break {
                seq,
                reason: "forked",
            }));
        }
        if let Err(error) = chain.push(&entry) {
            let seq = match error {
                JournalError::Missing { expected, .. } => expected,
                _ => seq,
            };
            return Ok(Outcome::Broken(Break {
                seq,
                reason: reason(&error),
            }));
        }
        fresh.push(entry);
    }
    for entry in &fresh {
        tx.insert_journal_entry(entry, now)?;
    }
    let intact_gap_ids = if fresh.is_empty() {
        Vec::new()
    } else {
        tx.mark_gaps_with_intact_journal(&device.id, now)?
    };
    let accepted = fresh.len() as u64;
    if accepted > 0 {
        tx.append_audit_log(
            "device",
            &device.id,
            "JOURNAL_BACKFILL_ACCEPTED",
            Some(&device.id),
            &serde_json::json!({
                "accepted": accepted,
                "last_seq": chain.last_seq(),
                "intact_gap_ids": intact_gap_ids,
            }),
            now,
        )?;
    }
    Ok(Outcome::Accepted(BackfillResp {
        accepted,
        already_stored,
        last_seq: chain.last_seq(),
        intact_gap_ids,
        server_unix_ts: now,
    }))
}

pub(crate) async fn device_backfill_journal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Result<Json<BackfillResp>, ApiError> {
    let device = authenticate_device_request(&state, &headers, "POST", uri.path(), &body)?;
    let Json(mut received) = Json::<serde_json::Value>::from_bytes(&body)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let Some(serde_json::Value::Array(entries)) = received.get_mut("entries").map(std::mem::take)
    else {
        return Err(ApiError::BadRequest(
            "the body must be an object with an `entries` array".to_owned(),
        ));
    };
    if entries.len() > MAX_JOURNAL_ENTRIES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_JOURNAL_ENTRIES} journal entries per request"
        )));
    }
    let public_key = DevicePublicKey::from_base64url(&device.device_pk_b64)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let now = state.clock.now_unix_ts();
    let outcome = state.db.in_transaction(|tx| {
        let outcome = backfill(tx, &device, &public_key, &entries, now)?;
        if let Outcome::Broken(ref at) = outcome {
            tx.insert_tamper_event(&TamperEventRecord {
                id: new_event_id(),
                device_id: device.id.clone(),
                seq: device.last_heartbeat_seq,
                event_ts: now,
                received_at: now,
                severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
                kind: TamperEventKind::JournalChainBroken.as_str().to_owned(),
                metadata_json: serde_json::json!({
                    "journal_seq": at.seq,
                    "reason": at.reason,
                })
                .to_string(),
            })?;
        }
        Ok::<_, ApiError>(outcome)
    })?;
    match outcome {
        Outcome::Accepted(resp) => Ok(Json(resp)),
        Outcome::Released => Err(refuse_released_device(&state, &device.id, now)?),
        Outcome::Broken(at) => {
            let alert = AlertMessage::new(
                TelemetrySeverity::HighTamper,
                TamperEventKind::JournalChainBroken,
                device.id.clone(),
                device.user_id.clone(),
                now,
                &AlertDetails::None,
            );
            send_alerts(&state, &device.user_id, &[alert]).await;
            Err(ApiError::Conflict(format!(
                "journal entry {} did not verify ({}); the gaps it would cover stay unexplained",
                at.seq, at.reason
            )))
        }
    }
}
