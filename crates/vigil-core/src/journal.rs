//! The device journal: a signed, hash-chained record that a device keeps while it cannot reach the
//! server, and sends later so the server can tell an offline device from one that was switched off.
//!
//! Each entry names the hash of the entry before it. The device signs the hash of each entry with its
//! identity key, so the server can check every entry alone and the chain as a whole.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{CryptoError, hex_encode};
use crate::jcs::{JcsError, canonicalize_value, to_canonical_string};
use crate::protocol::{DeviceKeypair, DevicePublicKey, TelemetryEvent};
use crate::usage::UsageReport;

/// Domain separation prefix for signed device journal entries.
pub const JOURNAL_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:journal:v1\n";

/// The `prev_hash` of a device's first journal entry.
pub const JOURNAL_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Why a journal entry or chain failed verification.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// An entry could not be canonicalized.
    #[error("canonicalization failed: {0}")]
    Jcs(#[from] JcsError),

    /// The signature does not hold.
    #[error("the entry signature is not valid: {0}")]
    Signature(#[from] CryptoError),

    /// The entry is not a JSON object with `entry_hash` and `signature_ed25519`, or its fields do not
    /// parse.
    #[error("the entry is malformed")]
    Malformed,

    /// The content of the entry does not match its `entry_hash`.
    #[error("entry {seq} does not match its hash")]
    Changed {
        /// Sequence number the entry claims.
        seq: u64,
    },

    /// The entry belongs to another device.
    #[error("entry {seq} names another device")]
    WrongDevice {
        /// Sequence number of the entry.
        seq: u64,
    },

    /// Entries are absent before this one.
    #[error("entry {expected} is missing: the next one is entry {found}")]
    Missing {
        /// Sequence number the next entry should have.
        expected: u64,
        /// Sequence number it has.
        found: u64,
    },

    /// The entry does not name the hash of the entry before it.
    #[error("entry {seq} does not follow the entry before it")]
    Broken {
        /// Sequence number of the entry.
        seq: u64,
    },
}

/// What a journal entry records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JournalRecord {
    /// The client was running at this time.
    HeartbeatTick {
        /// Monotonic uptime in seconds.
        monotonic_uptime_sec: u64,
    },
    /// Time spent in apps.
    UsageSample {
        /// The usage.
        usage: UsageReport,
    },
    /// A tamper or accountability event.
    TamperEvent {
        /// The event.
        event: TelemetryEvent,
    },
}

impl JournalRecord {
    /// The name of the record's type, as serialized.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::HeartbeatTick { .. } => "heartbeat_tick",
            Self::UsageSample { .. } => "usage_sample",
            Self::TamperEvent { .. } => "tamper_event",
        }
    }
}

/// The signed fields of a journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntryBody {
    /// Enrolled device identifier.
    pub device_id: String,
    /// Position in the device's journal, starting at 1.
    pub seq: u64,
    /// Device wall-clock Unix timestamp (seconds).
    pub ts: u64,
    /// `entry_hash` of the entry before, or [`JOURNAL_GENESIS_HASH`] for the first.
    pub prev_hash: String,
    /// What the entry records.
    pub record: JournalRecord,
}

/// A journal entry as a device sends it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// The signed fields.
    #[serde(flatten)]
    pub body: JournalEntryBody,
    /// Lowercase hex SHA-256 of the RFC 8785 form of every other field.
    pub entry_hash: String,
    /// Unpadded base64url Ed25519 signature over `"exokomodo-vigil:journal:v1\n" || SHA256(JCS(body))`.
    pub signature_ed25519: String,
}

impl JournalEntryBody {
    fn digest(&self) -> Result<[u8; 32], JournalError> {
        Ok(Sha256::digest(to_canonical_string(self)?.as_bytes()).into())
    }

    /// The `entry_hash` of an entry with these fields.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Jcs`] if canonicalization fails.
    pub fn entry_hash(&self) -> Result<String, JournalError> {
        Ok(hex_encode(&self.digest()?))
    }
}

/// The bytes that a device has to sign for an entry, where its key is kept outside this library.
///
/// # Errors
///
/// Returns [`JournalError::Jcs`] if canonicalization fails.
pub fn journal_signing_message(body: &JournalEntryBody) -> Result<Vec<u8>, JournalError> {
    Ok(signing_message(&body.digest()?))
}

/// Make an entry of `body` and its signature in unpadded base64url, which is checked first.
///
/// # Errors
///
/// Returns [`JournalError`] if canonicalization fails or the signature does not hold.
pub fn attach_journal_signature(
    body: JournalEntryBody,
    signature: &str,
    public_key: &DevicePublicKey,
) -> Result<JournalEntry, JournalError> {
    let digest = body.digest()?;
    public_key.verify_raw(&signing_message(&digest), signature)?;
    Ok(JournalEntry {
        body,
        entry_hash: hex_encode(&digest),
        signature_ed25519: signature.to_owned(),
    })
}

fn signing_message(digest: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(JOURNAL_DOMAIN_PREFIX.len() + digest.len());
    msg.extend_from_slice(JOURNAL_DOMAIN_PREFIX);
    msg.extend_from_slice(digest);
    msg
}

/// Hash and sign a journal entry with the device's identity keypair.
///
/// # Errors
///
/// Returns [`JournalError::Jcs`] if canonicalization fails.
pub fn sign_journal_entry(
    body: JournalEntryBody,
    keypair: &DeviceKeypair,
) -> Result<JournalEntry, JournalError> {
    let digest = body.digest()?;
    Ok(JournalEntry {
        body,
        entry_hash: hex_encode(&digest),
        signature_ed25519: keypair.sign_raw(&signing_message(&digest)),
    })
}

/// Check one entry as it was received: its hash over every field but the hash and the signature, then
/// the signature. Only then are the fields parsed.
///
/// # Errors
///
/// Returns [`JournalError`] if the entry is malformed, does not match its hash or its signature does not
/// hold.
pub fn verify_journal_entry(
    entry: &serde_json::Value,
    public_key: &DevicePublicKey,
) -> Result<JournalEntry, JournalError> {
    let mut body = entry.as_object().ok_or(JournalError::Malformed)?.clone();
    let text = |value: Option<serde_json::Value>| match value {
        Some(serde_json::Value::String(text)) => Ok(text),
        _ => Err(JournalError::Malformed),
    };
    let entry_hash = text(body.remove("entry_hash"))?;
    let signature_ed25519 = text(body.remove("signature_ed25519"))?;
    let claimed_seq = body
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let digest = Sha256::digest(canonicalize_value(&serde_json::Value::Object(
        body.clone(),
    ))?);
    if hex_encode(&digest) != entry_hash {
        return Err(JournalError::Changed { seq: claimed_seq });
    }
    public_key.verify_raw(&signing_message(&digest), &signature_ed25519)?;
    let body = serde_json::from_value(serde_json::Value::Object(body))
        .map_err(|_| JournalError::Malformed)?;
    Ok(JournalEntry {
        body,
        entry_hash,
        signature_ed25519,
    })
}

/// The end of a device's journal as far as it has been verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalChain {
    device_id: String,
    last_seq: u64,
    last_hash: String,
}

impl JournalChain {
    /// A journal with no entries yet.
    #[must_use]
    pub fn genesis(device_id: &str) -> Self {
        Self::resume(device_id, 0, JOURNAL_GENESIS_HASH)
    }

    /// A journal whose last verified entry is `last_seq`, with hash `last_hash`.
    #[must_use]
    pub fn resume(device_id: &str, last_seq: u64, last_hash: &str) -> Self {
        Self {
            device_id: device_id.to_owned(),
            last_seq,
            last_hash: last_hash.to_owned(),
        }
    }

    /// Sequence number of the last verified entry, or 0.
    #[must_use]
    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Append a verified entry. The chain does not change unless the entry follows the last one.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::WrongDevice`], [`JournalError::Missing`] or [`JournalError::Broken`].
    pub fn push(&mut self, entry: &JournalEntry) -> Result<(), JournalError> {
        let body = &entry.body;
        if body.device_id != self.device_id {
            return Err(JournalError::WrongDevice { seq: body.seq });
        }
        let expected = self.last_seq.saturating_add(1);
        if body.seq != expected {
            return Err(JournalError::Missing {
                expected,
                found: body.seq,
            });
        }
        if body.prev_hash != self.last_hash {
            return Err(JournalError::Broken { seq: body.seq });
        }
        self.last_seq = body.seq;
        self.last_hash.clone_from(&entry.entry_hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::HEARTBEAT_DOMAIN_PREFIX;

    fn tick(device_id: &str, seq: u64, prev_hash: &str) -> JournalEntryBody {
        JournalEntryBody {
            device_id: device_id.to_owned(),
            seq,
            ts: 1_797_600_000 + seq * 60,
            prev_hash: prev_hash.to_owned(),
            record: JournalRecord::HeartbeatTick {
                monotonic_uptime_sec: seq * 60,
            },
        }
    }

    fn journal(keypair: &DeviceKeypair, count: u64) -> Vec<serde_json::Value> {
        let mut prev = JOURNAL_GENESIS_HASH.to_owned();
        (1..=count)
            .map(|seq| {
                let entry = sign_journal_entry(tick("dev", seq, &prev), keypair).expect("sign");
                prev.clone_from(&entry.entry_hash);
                serde_json::to_value(entry).expect("json")
            })
            .collect()
    }

    fn verify_all(
        entries: &[serde_json::Value],
        keypair: &DeviceKeypair,
    ) -> Result<JournalChain, JournalError> {
        let mut chain = JournalChain::genesis("dev");
        for entry in entries {
            chain.push(&verify_journal_entry(entry, keypair.public_key())?)?;
        }
        Ok(chain)
    }

    #[test]
    fn a_signed_chain_verifies_in_order() {
        let keypair = DeviceKeypair::generate();
        let chain = verify_all(&journal(&keypair, 3), &keypair).expect("chain");
        assert_eq!(chain.last_seq(), 3);
    }

    #[test]
    fn every_record_kind_round_trips() {
        let keypair = DeviceKeypair::generate();
        let event = TelemetryEvent {
            event_id: "evt".to_owned(),
            ts: 1,
            severity: crate::TelemetrySeverity::HighTamper,
            kind: crate::TamperEventKind::ClockTamper,
            metadata: serde_json::Value::Null,
        };
        for record in [
            JournalRecord::HeartbeatTick {
                monotonic_uptime_sec: 5,
            },
            JournalRecord::UsageSample {
                usage: UsageReport::default(),
            },
            JournalRecord::TamperEvent { event },
        ] {
            let kind = record.kind();
            let body = JournalEntryBody {
                record,
                ..tick("dev", 1, JOURNAL_GENESIS_HASH)
            };
            let entry = sign_journal_entry(body, &keypair).expect("sign");
            let value = serde_json::to_value(&entry).expect("json");
            assert_eq!(value["record"]["type"], kind);
            let verified = verify_journal_entry(&value, keypair.public_key()).expect("verify");
            assert_eq!(verified, entry);
        }
    }

    #[test]
    fn a_changed_entry_or_another_key_is_refused() {
        let keypair = DeviceKeypair::generate();
        let entry = journal(&keypair, 1).remove(0);

        let mut changed = entry.clone();
        changed["ts"] = serde_json::json!(1);
        assert!(matches!(
            verify_journal_entry(&changed, keypair.public_key()),
            Err(JournalError::Changed { seq: 1 })
        ));

        let other = DeviceKeypair::generate();
        assert!(matches!(
            verify_journal_entry(&entry, other.public_key()),
            Err(JournalError::Signature(CryptoError::InvalidSignature))
        ));

        let mut rehashed = changed;
        let mut body = rehashed.as_object().expect("object").clone();
        body.remove("entry_hash");
        body.remove("signature_ed25519");
        let digest =
            Sha256::digest(canonicalize_value(&serde_json::Value::Object(body)).expect("jcs"));
        rehashed["entry_hash"] = serde_json::json!(hex_encode(&digest));
        assert!(matches!(
            verify_journal_entry(&rehashed, keypair.public_key()),
            Err(JournalError::Signature(CryptoError::InvalidSignature))
        ));
    }

    #[test]
    fn malformed_entries_are_refused() {
        let keypair = DeviceKeypair::generate();
        let entry = journal(&keypair, 1).remove(0);
        for field in ["entry_hash", "signature_ed25519"] {
            let mut missing = entry.clone();
            missing.as_object_mut().expect("object").remove(field);
            assert!(matches!(
                verify_journal_entry(&missing, keypair.public_key()),
                Err(JournalError::Malformed)
            ));
        }
        for value in [serde_json::json!([]), serde_json::json!("entry")] {
            assert!(matches!(
                verify_journal_entry(&value, keypair.public_key()),
                Err(JournalError::Malformed)
            ));
        }
    }

    #[test]
    fn a_signature_of_another_message_kind_is_refused() {
        let keypair = DeviceKeypair::generate();
        let mut entry = journal(&keypair, 1).remove(0);
        let mut body = entry.as_object().expect("object").clone();
        body.remove("entry_hash");
        body.remove("signature_ed25519");
        let digest =
            Sha256::digest(canonicalize_value(&serde_json::Value::Object(body)).expect("jcs"));
        let mut msg = HEARTBEAT_DOMAIN_PREFIX.to_vec();
        msg.extend_from_slice(&digest);
        entry["signature_ed25519"] = serde_json::json!(keypair.sign_raw(&msg));
        assert!(matches!(
            verify_journal_entry(&entry, keypair.public_key()),
            Err(JournalError::Signature(CryptoError::InvalidSignature))
        ));
    }

    #[test]
    fn a_missing_reordered_or_unlinked_entry_breaks_the_chain() {
        let keypair = DeviceKeypair::generate();
        let entries = journal(&keypair, 3);

        let skipped = [entries[0].clone(), entries[2].clone()];
        assert!(matches!(
            verify_all(&skipped, &keypair),
            Err(JournalError::Missing {
                expected: 2,
                found: 3
            })
        ));

        let reordered = [entries[1].clone(), entries[0].clone()];
        assert!(matches!(
            verify_all(&reordered, &keypair),
            Err(JournalError::Missing {
                expected: 1,
                found: 2
            })
        ));

        let forked =
            sign_journal_entry(tick("dev", 2, JOURNAL_GENESIS_HASH), &keypair).expect("sign");
        let forked = [
            entries[0].clone(),
            serde_json::to_value(forked).expect("json"),
        ];
        assert!(matches!(
            verify_all(&forked, &keypair),
            Err(JournalError::Broken { seq: 2 })
        ));

        let other =
            sign_journal_entry(tick("other", 1, JOURNAL_GENESIS_HASH), &keypair).expect("sign");
        assert!(matches!(
            verify_all(&[serde_json::to_value(other).expect("json")], &keypair),
            Err(JournalError::WrongDevice { seq: 1 })
        ));
    }

    #[test]
    fn a_chain_resumes_from_the_last_stored_entry() {
        let keypair = DeviceKeypair::generate();
        let entries = journal(&keypair, 2);
        let first = verify_journal_entry(&entries[0], keypair.public_key()).expect("first");
        let mut chain = JournalChain::resume("dev", 1, &first.entry_hash);
        let second = verify_journal_entry(&entries[1], keypair.public_key()).expect("second");
        chain.push(&second).expect("push");
        assert_eq!(chain.last_seq(), 2);
    }

    #[test]
    fn an_entry_written_by_this_version_verifies_from_its_text() {
        let keypair = DeviceKeypair::from_secret_bytes(&[7; 32]);
        let entry =
            sign_journal_entry(tick("dev", 1, JOURNAL_GENESIS_HASH), &keypair).expect("sign");
        let text = serde_json::to_string(&entry).expect("text");
        let value: serde_json::Value = serde_json::from_str(&text).expect("value");
        let verified = verify_journal_entry(&value, keypair.public_key()).expect("verify");
        assert_eq!(verified.entry_hash, entry.entry_hash);
    }
}
