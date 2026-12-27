//! Tells the allies when a device reports a lower protection tier than before.
//!
//! The server compares, so a device cannot fall quietly by leaving something out.

use vigil_core::{ProtectionTier, TamperEventKind};

use crate::api::new_event_id;
use crate::db::{DbError, NewHeartbeat, TamperEventRecord, WriteTransaction};
use crate::notify::{AlertDetails, AlertMessage};

/// Record an event if the tier in `heartbeat`, which was just accepted, is lower than `before`. Returns the alert to
/// send for it.
pub(crate) fn note_fall(
    tx: &WriteTransaction<'_>,
    heartbeat: &NewHeartbeat<'_>,
    user_id: &str,
    before: &str,
) -> Result<Option<AlertMessage>, DbError> {
    let (Some(old), Some(new)) = (parse(before), parse(heartbeat.protection_tier)) else {
        return Ok(None);
    };
    if new >= old {
        return Ok(None);
    }
    let kind = TamperEventKind::ProtectionTierLowered;
    let severity = kind.report_rule().min_severity;
    let now = heartbeat.received_at;
    tx.insert_tamper_event(&TamperEventRecord {
        id: new_event_id(),
        device_id: heartbeat.device_id.to_owned(),
        seq: heartbeat.seq,
        event_ts: now,
        received_at: now,
        severity: severity.as_str().to_owned(),
        kind: kind.as_str().to_owned(),
        metadata_json: serde_json::json!({ "from": old, "to": new }).to_string(),
    })?;
    Ok(Some(AlertMessage::new(
        severity,
        kind,
        heartbeat.device_id,
        user_id.to_owned(),
        now,
        &AlertDetails::None,
    )))
}

fn parse(tier: &str) -> Option<ProtectionTier> {
    serde_json::from_value(tier.into()).ok()
}
