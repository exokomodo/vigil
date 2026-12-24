//! Hash chain over the server's audit and event rows, and signed checkpoints of its head.
//!
//! Both tables share one chain, in the order the rows were written. The server appends to it, and
//! `vigilctl verify-log` checks it against a checkpoint that someone kept away from the server.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{CryptoError, build_signing_message, hex_encode};
use crate::jcs::{JcsError, canonicalize_json_str, to_canonical_string};
use crate::protocol::{ServerKeypair, ServerPublicKey};

/// Domain separation prefix for the hash that a chain starts from.
pub const LOG_START_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:log-start:v1\n";

/// Domain separation prefix for the hash of a chained row.
pub const LOG_ENTRY_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:log-entry:v1\n";

/// Domain separation prefix for server-signed checkpoints of the chain.
pub const LOG_CHECKPOINT_DOMAIN_PREFIX: &[u8] = b"exokomodo-vigil:log-checkpoint:v1\n";

/// Why a log or a checkpoint failed verification.
#[derive(Debug, thiserror::Error)]
pub enum LogChainError {
    /// A row could not be canonicalized.
    #[error("canonicalization failed: {0}")]
    Jcs(#[from] JcsError),

    /// The checkpoint is malformed, or its signature does not hold.
    #[error("the checkpoint is not valid: {0}")]
    Checkpoint(#[from] CryptoError),

    /// The checkpoint names another server key than the one it is checked with.
    #[error("the checkpoint was signed with another server key: {found}")]
    WrongServerKey {
        /// Key named in the checkpoint.
        found: String,
    },

    /// The checkpoint was made for another chain.
    #[error("the checkpoint is for log {expected}, but this database holds log {found}")]
    OtherChain {
        /// Chain ID in the checkpoint.
        expected: String,
        /// Chain ID in the database.
        found: String,
    },

    /// Entries are absent from the middle of the chain.
    #[error("entry {expected} is missing: the next one is entry {found}")]
    Missing {
        /// Number the next entry should have.
        expected: u64,
        /// Number it has.
        found: u64,
    },

    /// An entry number appears more than once.
    #[error("entry {number} appears more than once")]
    Repeated {
        /// The repeated number.
        number: u64,
    },

    /// An entry does not follow the one before it.
    #[error("entry {number} does not follow the entry before it")]
    Broken {
        /// Number of the entry.
        number: u64,
    },

    /// The content of an entry does not match its hash.
    #[error("entry {number} was changed after it was written")]
    Changed {
        /// Number of the entry.
        number: u64,
    },

    /// The chain differs from what the server signed.
    #[error("the log up to entry {entries} is not the one the checkpoint was signed for")]
    CheckpointMismatch {
        /// Number of entries the checkpoint covers.
        entries: u64,
    },

    /// The log ends before the checkpoint does.
    #[error("the log ends at entry {found}, but the checkpoint covers {expected} entries")]
    Truncated {
        /// Number of entries the checkpoint covers.
        expected: u64,
        /// Number of entries found.
        found: u64,
    },

    /// The log does not end where the database says it does.
    #[error("the log ends at entry {found}, but the database recorded {expected} entries")]
    HeadMismatch {
        /// Number of entries the database recorded.
        expected: u64,
        /// Number of entries found.
        found: u64,
    },
}

/// The content of a chained row, as stored.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "table", rename_all = "snake_case")]
pub enum LogRow<'a> {
    /// A row of `audit_log`.
    AuditLog {
        /// Row ID.
        id: i64,
        /// Kind of actor.
        actor_type: &'a str,
        /// Actor ID.
        actor_id: &'a str,
        /// Action name.
        action: &'a str,
        /// ID of what was acted on.
        target_id: Option<&'a str>,
        /// Details, as the stored JSON text.
        details_json: &'a str,
        /// When it was recorded.
        created_at: i64,
    },
    /// A row of `tamper_events`.
    TamperEvents {
        /// Event ID.
        id: &'a str,
        /// Device the event is about.
        device_id: &'a str,
        /// Heartbeat sequence number.
        seq: i64,
        /// When the device says it happened.
        event_ts: i64,
        /// When the server received it.
        received_at: i64,
        /// Severity name.
        severity: &'a str,
        /// Event kind name.
        kind: &'a str,
        /// Metadata, as the stored JSON text.
        metadata_json: &'a str,
    },
}

/// Where a chain starts. The rows it counts were written before that and are not covered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainStart {
    /// Random ID of the chain.
    pub chain_id: String,
    /// Rows of `audit_log` that the chain does not cover.
    pub older_audit_rows: u64,
    /// Rows of `tamper_events` that the chain does not cover.
    pub older_event_rows: u64,
}

impl ChainStart {
    /// The hash that the first entry follows.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError::Jcs`] if canonicalization fails.
    pub fn hash(&self) -> Result<String, LogChainError> {
        hash_canonical(LOG_START_DOMAIN_PREFIX, self)
    }
}

/// The position of a row in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    /// Number of the entry, from 1.
    pub number: u64,
    /// Hash of the entry before it, or of the [`ChainStart`].
    pub prev_hash: String,
    /// Hash of this entry.
    pub entry_hash: String,
}

impl ChainLink {
    /// Link `row` to the chain as entry `number`, after the entry with `prev_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError::Jcs`] if canonicalization fails.
    pub fn new(number: u64, prev_hash: &str, row: &LogRow<'_>) -> Result<Self, LogChainError> {
        let entry = serde_json::json!({
            "number": number,
            "prev_hash": prev_hash,
            "row": row,
        });
        Ok(Self {
            number,
            prev_hash: prev_hash.to_owned(),
            entry_hash: hash_canonical(LOG_ENTRY_DOMAIN_PREFIX, &entry)?,
        })
    }
}

/// The state of a chain at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCheckpoint {
    /// Random ID of the chain.
    pub chain_id: String,
    /// Number of entries in the chain.
    pub entries: u64,
    /// Hash of the last entry.
    pub head_hash: String,
    /// When the server signed this.
    pub signed_at: u64,
}

/// A [`LogCheckpoint`] with the server's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLogCheckpoint {
    /// Canonical JSON of the [`LogCheckpoint`].
    pub payload_jcs: String,
    /// Public key of the server that signed it.
    pub server_pk_b64: String,
    /// Unpadded base64url Ed25519 signature.
    pub signature_ed25519: String,
}

/// Sign `checkpoint` with the server's key.
///
/// # Errors
///
/// Returns [`LogChainError::Jcs`] if canonicalization fails.
pub fn sign_log_checkpoint(
    checkpoint: &LogCheckpoint,
    keypair: &ServerKeypair,
) -> Result<SignedLogCheckpoint, LogChainError> {
    let payload_jcs = to_canonical_string(checkpoint)?;
    let message = build_signing_message(LOG_CHECKPOINT_DOMAIN_PREFIX, &payload_jcs);
    Ok(SignedLogCheckpoint {
        payload_jcs,
        server_pk_b64: keypair.public_key().to_base64url(),
        signature_ed25519: keypair.sign_raw(&message),
    })
}

/// Check the signature of `signed` with `server_key`, and return the checkpoint.
///
/// # Errors
///
/// Returns [`LogChainError::WrongServerKey`] if it names another key, or
/// [`LogChainError::Checkpoint`] if it is malformed or the signature does not hold.
pub fn verify_log_checkpoint(
    signed: &SignedLogCheckpoint,
    server_key: &ServerPublicKey,
) -> Result<LogCheckpoint, LogChainError> {
    if signed.server_pk_b64 != server_key.to_base64url() {
        return Err(LogChainError::WrongServerKey {
            found: signed.server_pk_b64.clone(),
        });
    }
    if canonicalize_json_str(&signed.payload_jcs)? != signed.payload_jcs {
        return Err(CryptoError::NonCanonicalPayload.into());
    }
    let message = build_signing_message(LOG_CHECKPOINT_DOMAIN_PREFIX, &signed.payload_jcs);
    server_key.verify_raw(&message, &signed.signature_ed25519)?;
    serde_json::from_str(&signed.payload_jcs)
        .map_err(|err| CryptoError::InvalidPayloadJson(err).into())
}

/// What a successful verification covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainReport {
    /// Entries that are the ones the server signed.
    pub entries_covered: u64,
    /// Later entries. They follow from the covered ones, but no checkpoint vouches for them.
    pub entries_after_checkpoint: u64,
}

/// Checks the entries of a chain, in order, against a checkpoint whose signature was verified.
#[derive(Debug)]
pub struct ChainVerifier {
    checkpoint: LogCheckpoint,
    entries: u64,
    head_hash: String,
}

impl ChainVerifier {
    /// Start at the beginning of the chain.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError`] if `checkpoint` is for another chain or for another start of it.
    pub fn new(start: &ChainStart, checkpoint: LogCheckpoint) -> Result<Self, LogChainError> {
        if checkpoint.chain_id != start.chain_id {
            return Err(LogChainError::OtherChain {
                expected: checkpoint.chain_id,
                found: start.chain_id.clone(),
            });
        }
        let verifier = Self {
            checkpoint,
            entries: 0,
            head_hash: start.hash()?,
        };
        verifier.compare_with_checkpoint()?;
        Ok(verifier)
    }

    /// Check the next entry.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError`] if `row` is not what was written at this place in the chain.
    pub fn push(&mut self, link: &ChainLink, row: &LogRow<'_>) -> Result<(), LogChainError> {
        let expected = self.entries + 1;
        if link.number > expected {
            return Err(LogChainError::Missing {
                expected,
                found: link.number,
            });
        }
        if link.number < expected {
            return Err(LogChainError::Repeated {
                number: link.number,
            });
        }
        if link.prev_hash != self.head_hash {
            return Err(LogChainError::Broken {
                number: link.number,
            });
        }
        if *link != ChainLink::new(link.number, &link.prev_hash, row)? {
            return Err(LogChainError::Changed {
                number: link.number,
            });
        }
        self.entries = expected;
        self.head_hash.clone_from(&link.entry_hash);
        self.compare_with_checkpoint()
    }

    /// Check that the chain reaches the checkpoint, and ends where the database recorded.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError::Truncated`] or [`LogChainError::HeadMismatch`] if it does not.
    pub fn finish(
        self,
        recorded_entries: u64,
        recorded_head: &str,
    ) -> Result<ChainReport, LogChainError> {
        if self.entries < self.checkpoint.entries {
            return Err(LogChainError::Truncated {
                expected: self.checkpoint.entries,
                found: self.entries,
            });
        }
        if self.entries != recorded_entries || self.head_hash != recorded_head {
            return Err(LogChainError::HeadMismatch {
                expected: recorded_entries,
                found: self.entries,
            });
        }
        Ok(ChainReport {
            entries_covered: self.checkpoint.entries,
            entries_after_checkpoint: self.entries - self.checkpoint.entries,
        })
    }

    fn compare_with_checkpoint(&self) -> Result<(), LogChainError> {
        if self.entries == self.checkpoint.entries && self.head_hash != self.checkpoint.head_hash {
            return Err(LogChainError::CheckpointMismatch {
                entries: self.entries,
            });
        }
        Ok(())
    }
}

fn hash_canonical(prefix: &[u8], value: &impl Serialize) -> Result<String, LogChainError> {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(to_canonical_string(value)?.as_bytes());
    Ok(hex_encode(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sign_server_time;

    const SIGNED_AT: u64 = 1_797_600_000;

    fn start() -> ChainStart {
        ChainStart {
            chain_id: "log_test".to_owned(),
            older_audit_rows: 2,
            older_event_rows: 1,
        }
    }

    fn audit(id: i64) -> LogRow<'static> {
        LogRow::AuditLog {
            id,
            actor_type: "system",
            actor_id: "test",
            action: "TESTED",
            target_id: None,
            details_json: "{}",
            created_at: 1_797_600_000,
        }
    }

    fn event(seq: i64) -> LogRow<'static> {
        LogRow::TamperEvents {
            id: "evt_1",
            device_id: "dev_1",
            seq,
            event_ts: 1_797_600_000,
            received_at: 1_797_600_001,
            severity: "WARN",
            kind: "CLOCK_TAMPER",
            metadata_json: "{}",
        }
    }

    fn chain(rows: &[LogRow<'static>]) -> Vec<(ChainLink, LogRow<'static>)> {
        let mut head = start().hash().expect("start");
        (1..)
            .zip(rows)
            .map(|(number, row)| {
                let link = ChainLink::new(number, &head, row).expect("link");
                head.clone_from(&link.entry_hash);
                (link, *row)
            })
            .collect()
    }

    fn head(entries: &[(ChainLink, LogRow<'_>)]) -> (u64, String) {
        entries.last().map_or_else(
            || (0, start().hash().expect("start")),
            |(link, _)| (link.number, link.entry_hash.clone()),
        )
    }

    fn checkpoint(entries: &[(ChainLink, LogRow<'_>)]) -> LogCheckpoint {
        let (count, head_hash) = head(entries);
        LogCheckpoint {
            chain_id: start().chain_id,
            entries: count,
            head_hash,
            signed_at: SIGNED_AT,
        }
    }

    fn verify(
        entries: &[(ChainLink, LogRow<'_>)],
        held: LogCheckpoint,
        recorded: &(u64, String),
    ) -> Result<ChainReport, LogChainError> {
        let mut verifier = ChainVerifier::new(&start(), held)?;
        for (link, row) in entries {
            verifier.push(link, row)?;
        }
        verifier.finish(recorded.0, &recorded.1)
    }

    #[test]
    fn a_valid_chain_reports_what_the_checkpoint_covers() {
        let log = chain(&[audit(3), event(1), audit(4)]);
        let report = verify(&log, checkpoint(&log[..2]), &head(&log)).expect("valid");
        assert_eq!(
            report,
            ChainReport {
                entries_covered: 2,
                entries_after_checkpoint: 1,
            }
        );
        assert!(verify(&log, checkpoint(&[]), &head(&log)).is_ok());
    }

    #[test]
    fn every_field_of_a_row_is_covered() {
        let mut hashes = std::collections::BTreeSet::new();
        for row in [audit(1), audit(2), event(1), event(2)] {
            let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(row) else {
                panic!("a row is not an object");
            };
            assert_eq!(
                fields.len(),
                if fields["table"] == "audit_log" { 8 } else { 9 }
            );
            hashes.insert(ChainLink::new(1, "", &row).expect("link").entry_hash);
        }
        assert_eq!(hashes.len(), 4);
        let absent = ChainLink::new(1, "", &audit(1)).expect("link");
        let empty = LogRow::AuditLog {
            id: 1,
            actor_type: "system",
            actor_id: "test",
            action: "TESTED",
            target_id: Some(""),
            details_json: "{}",
            created_at: 1_797_600_000,
        };
        assert_ne!(absent, ChainLink::new(1, "", &empty).expect("link"));
    }

    #[test]
    fn entry_format_is_stable() {
        let log = chain(&[audit(3), event(1)]);
        assert_eq!(
            start().hash().expect("start"),
            "6256471f26dcaf1ebf0ea631e01a68fb5c050829b649ce1678dae7dda1619688"
        );
        assert_eq!(
            log[0].0.entry_hash,
            "60315e7ce6054bb620252fd0610b0ac1e02c8a23c77a309361ff4ed279bbd738"
        );
        assert_eq!(
            log[1].0.entry_hash,
            "5fcb89b7cbbb1c2dce569f6f11d0c5b9e9a21dd58126796adcebfc1a44cb9c47"
        );
    }

    #[test]
    fn a_changed_missing_repeated_or_moved_entry_is_refused() {
        let log = chain(&[audit(3), event(1), audit(4)]);
        let held = checkpoint(&log);
        let recorded = head(&log);

        let mut changed = log.clone();
        changed[1].1 = event(2);
        assert!(matches!(
            verify(&changed, held.clone(), &recorded),
            Err(LogChainError::Changed { number: 2 })
        ));

        let missing = [log[0].clone(), log[2].clone()];
        assert!(matches!(
            verify(&missing, held.clone(), &recorded),
            Err(LogChainError::Missing {
                expected: 2,
                found: 3
            })
        ));

        let repeated = [log[0].clone(), log[0].clone()];
        assert!(matches!(
            verify(&repeated, held.clone(), &recorded),
            Err(LogChainError::Repeated { number: 1 })
        ));

        let mut renumbered = log.clone();
        renumbered.swap(1, 2);
        renumbered[1].0.number = 2;
        renumbered[2].0.number = 3;
        assert!(matches!(
            verify(&renumbered, held, &recorded),
            Err(LogChainError::Broken { number: 2 })
        ));
    }

    #[test]
    fn a_rewritten_chain_is_refused_by_a_held_checkpoint() {
        let held = checkpoint(&chain(&[audit(3), event(1)]));
        let rewritten = chain(&[audit(3), event(2), audit(4)]);
        assert!(matches!(
            verify(&rewritten, held, &head(&rewritten)),
            Err(LogChainError::CheckpointMismatch { entries: 2 })
        ));
    }

    #[test]
    fn a_truncated_tail_is_refused() {
        let log = chain(&[audit(3), event(1), audit(4)]);
        assert!(matches!(
            verify(&log[..2], checkpoint(&log), &head(&log[..2])),
            Err(LogChainError::Truncated {
                expected: 3,
                found: 2
            })
        ));
        assert!(matches!(
            verify(&log[..2], checkpoint(&log[..1]), &head(&log)),
            Err(LogChainError::HeadMismatch {
                expected: 3,
                found: 2
            })
        ));
    }

    #[test]
    fn a_checkpoint_of_another_chain_or_start_is_refused() {
        let mut other = checkpoint(&[]);
        other.chain_id = "log_other".to_owned();
        assert!(matches!(
            ChainVerifier::new(&start(), other),
            Err(LogChainError::OtherChain { .. })
        ));

        let mut fewer = start();
        fewer.older_audit_rows -= 1;
        assert!(matches!(
            ChainVerifier::new(&fewer, checkpoint(&[])),
            Err(LogChainError::CheckpointMismatch { entries: 0 })
        ));
    }

    #[test]
    fn a_checkpoint_needs_the_right_key_and_an_intact_payload() {
        let server = ServerKeypair::generate();
        let other = ServerKeypair::generate();
        let held = checkpoint(&chain(&[audit(1)]));
        let signed = sign_log_checkpoint(&held, &server).expect("sign");
        assert_eq!(
            verify_log_checkpoint(&signed, server.public_key()).expect("valid"),
            held
        );
        assert!(matches!(
            verify_log_checkpoint(&signed, other.public_key()),
            Err(LogChainError::WrongServerKey { .. })
        ));

        let mut renamed = signed.clone();
        renamed.server_pk_b64 = other.public_key().to_base64url();
        assert!(matches!(
            verify_log_checkpoint(&renamed, other.public_key()),
            Err(LogChainError::Checkpoint(CryptoError::InvalidSignature))
        ));

        let mut edited = signed.clone();
        edited.payload_jcs = edited.payload_jcs.replace("\"entries\":1", "\"entries\":0");
        assert_ne!(edited.payload_jcs, signed.payload_jcs);
        assert!(matches!(
            verify_log_checkpoint(&edited, server.public_key()),
            Err(LogChainError::Checkpoint(CryptoError::InvalidSignature))
        ));

        let mut spaced = signed;
        spaced.payload_jcs.push(' ');
        assert!(matches!(
            verify_log_checkpoint(&spaced, server.public_key()),
            Err(LogChainError::Checkpoint(CryptoError::NonCanonicalPayload))
        ));
    }

    #[test]
    fn signatures_of_other_messages_are_refused() {
        let server = ServerKeypair::generate();
        let mut signed = sign_log_checkpoint(&checkpoint(&[]), &server).expect("sign");
        let unprefixed = Sha256::digest(signed.payload_jcs.as_bytes());
        for signature in [
            sign_server_time(&server, &signed.payload_jcs, SIGNED_AT, 1),
            server.sign_raw(&unprefixed),
            server.sign_raw(&build_signing_message(
                LOG_ENTRY_DOMAIN_PREFIX,
                &signed.payload_jcs,
            )),
        ] {
            signed.signature_ed25519 = signature;
            assert!(matches!(
                verify_log_checkpoint(&signed, server.public_key()),
                Err(LogChainError::Checkpoint(CryptoError::InvalidSignature))
            ));
        }
    }
}
