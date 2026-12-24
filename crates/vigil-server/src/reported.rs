//! Reading what a device reports when it runs a newer version than this server.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use vigil_core::{
    CryptoError, DevicePublicKey, HeartbeatPayload, RemovedMedia, SignedHeartbeat, TamperEventKind,
    TelemetryEvent, TelemetrySeverity, contains_binary_data, remove_media, verify_heartbeat,
    verify_heartbeat_json,
};

/// Longest name of an unknown event kind that is accepted.
const MAX_KIND_LEN: usize = 64;

/// An event as a device reported it.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ReportedEvent {
    /// An event of a kind this server knows.
    Known(TelemetryEvent),
    /// An event of any other kind.
    Unknown(UnknownEvent),
}

impl ReportedEvent {
    /// Take image data out of what the device chose freely, which is the metadata and the event ID. An
    /// ID that holds image data becomes `new_id`.
    pub fn remove_media(&mut self, new_id: impl FnOnce() -> String) -> RemovedMedia {
        let (event_id, metadata) = match self {
            Self::Known(event) => (&mut event.event_id, &mut event.metadata),
            Self::Unknown(event) => (&mut event.event_id, &mut event.metadata),
        };
        let mut removed = remove_media(metadata);
        if contains_binary_data(event_id) {
            removed.add(RemovedMedia {
                values: 1,
                bytes: event_id.len(),
            });
            *event_id = new_id();
        }
        removed
    }
}

/// An event whose kind this server does not know.
#[derive(Debug, Clone, Deserialize)]
pub struct UnknownEvent {
    /// ID that the device chose.
    pub event_id: String,
    /// When it happened, by the device's clock.
    pub ts: u64,
    /// Severity that the device chose.
    pub severity: TelemetrySeverity,
    /// The kind as received: up to 64 uppercase letters, digits and underscores.
    #[serde(deserialize_with = "unknown_kind")]
    pub kind: String,
    /// Metadata as received.
    #[serde(default)]
    pub metadata: Value,
}

/// Accept the name of a kind only if it could be one and is not one this server knows. An event of a
/// known kind that is malformed in another way must not pass as unknown.
fn unknown_kind<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let kind = String::deserialize(deserializer)?;
    let plausible = (1..=MAX_KIND_LEN).contains(&kind.len())
        && kind
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let known = TamperEventKind::deserialize(Value::from(kind.as_str())).is_ok();
    if plausible && !known {
        Ok(kind)
    } else {
        Err(D::Error::custom("not the name of an unknown event kind"))
    }
}

/// Why a heartbeat was refused.
#[derive(Debug, thiserror::Error)]
pub enum HeartbeatError {
    /// The body is not a heartbeat.
    #[error("{0}")]
    Malformed(#[from] serde_json::Error),
    /// The device did not sign it.
    #[error("invalid heartbeat Ed25519 signature: {0}")]
    Signature(#[from] CryptoError),
}

/// Read a heartbeat from the JSON that was received and verify that the owner of `device_pk` signed it.
///
/// Returns the events and the usage report apart from the payload, which has neither then. The usage is as
/// received and has not been checked.
///
/// # Errors
///
/// Returns [`HeartbeatError`] if `received` is not a heartbeat or the signature is wrong. Neither an unknown event kind nor
/// a malformed usage report is an error, because refusing the heartbeat would make the device look as if it
/// went silent.
pub fn read_heartbeat(
    mut received: Value,
    device_pk: &DevicePublicKey,
) -> Result<(HeartbeatPayload, Vec<ReportedEvent>, Option<Value>), HeartbeatError> {
    let malformed = match serde_json::from_value::<SignedHeartbeat>(received.clone()) {
        Ok(mut signed) if received.get("usage").is_none() => {
            verify_heartbeat(&signed, device_pk)?;
            let events = std::mem::take(&mut signed.payload.events);
            let events = events.into_iter().map(ReportedEvent::Known).collect();
            return Ok((signed.payload, events, None));
        }
        Ok(_) => None,
        Err(err) => Some(err),
    };

    // The typed form cannot hold an unknown kind or a malformed usage report, so the signature has to be
    // checked over the JSON that was received.
    let events = received.get("events").cloned().unwrap_or(json!([]));
    let events = match (
        serde_json::from_value::<Vec<ReportedEvent>>(events),
        malformed,
    ) {
        (Ok(events), Some(malformed))
            if received.get("usage").is_none()
                && !events
                    .iter()
                    .any(|e| matches!(e, ReportedEvent::Unknown(_))) =>
        {
            return Err(malformed.into());
        }
        (Ok(events), _) => events,
        (Err(err), malformed) => return Err(malformed.unwrap_or(err).into()),
    };
    verify_heartbeat_json(&received, device_pk)?;
    let usage = received
        .as_object_mut()
        .and_then(|fields| fields.remove("usage"));
    received["events"] = json!([]);
    let signed: SignedHeartbeat = serde_json::from_value(received)?;
    Ok((signed.payload, events, usage))
}
