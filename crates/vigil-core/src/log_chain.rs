//! Hash chain over the server's audit and event rows, and signed checkpoints of its head.
//!
//! Both tables share one chain, in the order the rows were written. The server appends to it, and
//! `vigilctl verify-log` checks it against a checkpoint that someone kept away from the server.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{CryptoError, build_signing_message, hex_encode};
use crate::jcs::{JcsError, canonicalize_json_str, to_canonical_string};
use crate::log_removals::{
    LogRemoval, RemovalListError, Runs, first_difference, push_run, read_list,
};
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

    /// An entry about a deletion holds no valid list.
    #[error("entry {number} is about a deletion, but its list is not valid: {source}")]
    RemovalList {
        /// Number of the entry.
        number: u64,
        /// What is wrong with it.
        source: RemovalListError,
    },

    /// The entry with a list has no signature of the server over it.
    #[error(
        "entry {number} lists removed entries, but no signed checkpoint covers it: \
         neither yours nor the latest one in the database, checked with the same server key"
    )]
    RemovalNotSigned {
        /// Number of the entry with the list.
        number: u64,
    },

    /// An entry was removed and no deletion lists it.
    #[error("entry {number} was removed, and no deletion lists it")]
    RemovedUnlisted {
        /// Number of the entry.
        number: u64,
    },

    /// A deletion lists an entry that is still there.
    #[error("entry {number} is still there, but a deletion lists it as removed")]
    NotRemoved {
        /// Number of the entry.
        number: u64,
    },

    /// Two deletions list the same entry.
    #[error("entry {number} is listed as removed by two deletions")]
    RemovedTwice {
        /// Number of the entry.
        number: u64,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Entries that are the ones the server signed. Of a removed one, only its hash is.
    pub entries_covered: u64,
    /// Later entries. They follow from the covered ones, but the checkpoint does not vouch for them.
    pub entries_after_checkpoint: u64,
    /// How many of the covered entries were removed.
    pub removed_covered: u64,
    /// The deletions that the log lists, in order. Nobody can say any more what the entries were.
    pub removals: Vec<LogRemoval>,
}

/// Checks the entries of a chain, in order, against a checkpoint whose signature was verified.
#[derive(Debug)]
pub struct ChainVerifier {
    checkpoint: LogCheckpoint,
    latest: Option<LogCheckpoint>,
    latest_matches: bool,
    entries: u64,
    head_hash: String,
    removed: Runs,
    listed: Runs,
    removals: Vec<LogRemoval>,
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
            latest: None,
            latest_matches: false,
            entries: 0,
            head_hash: start.hash()?,
            removed: Vec::new(),
            listed: Vec::new(),
            removals: Vec::new(),
        };
        verifier.compare_with_checkpoint()?;
        Ok(verifier)
    }

    /// Also use the latest checkpoint that the database holds, whose signature was verified with the
    /// same key. It vouches for the lists of deletions that are newer than the checkpoint that somebody
    /// kept, and for nothing else. Call this before the first entry.
    #[must_use]
    pub fn with_latest_checkpoint(mut self, latest: LogCheckpoint) -> Self {
        self.latest = (latest.chain_id == self.checkpoint.chain_id).then_some(latest);
        self
    }

    /// Check the next entry.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError`] if `row` is not what was written at this place in the chain, or is about
    /// a deletion and holds no valid list.
    pub fn push(&mut self, link: &ChainLink, row: &LogRow<'_>) -> Result<(), LogChainError> {
        self.check_place(link)?;
        if *link != ChainLink::new(link.number, &link.prev_hash, row)? {
            return Err(LogChainError::Changed {
                number: link.number,
            });
        }
        let list = read_list(link.number, row).map_err(|source| LogChainError::RemovalList {
            number: link.number,
            source,
        })?;
        if let Some((mut removal, runs)) = list {
            removal.covered_by_checkpoint = link.number <= self.checkpoint.entries;
            self.removals.push(removal);
            self.listed.extend(runs);
        }
        self.advance(link)
    }

    /// Check the place of the next entry, whose row was removed. [`Self::finish`] refuses it unless a
    /// later entry lists it.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError`] if the entry does not belong at this place in the chain.
    pub fn push_removed(&mut self, link: &ChainLink) -> Result<(), LogChainError> {
        self.check_place(link)?;
        push_run(&mut self.removed, (link.number, link.number));
        self.advance(link)
    }

    fn check_place(&self, link: &ChainLink) -> Result<(), LogChainError> {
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
        Ok(())
    }

    fn advance(&mut self, link: &ChainLink) -> Result<(), LogChainError> {
        self.entries = link.number;
        self.head_hash.clone_from(&link.entry_hash);
        self.latest_matches |= self.latest.as_ref().is_some_and(|latest| {
            latest.entries == self.entries && latest.head_hash == self.head_hash
        });
        self.compare_with_checkpoint()
    }

    /// Check that the chain reaches the checkpoint and ends where the database recorded, and that the
    /// removed entries are the ones that signed lists have.
    ///
    /// # Errors
    ///
    /// Returns [`LogChainError::Truncated`] or [`LogChainError::HeadMismatch`] if the end is wrong, or
    /// another [`LogChainError`] if a list is not signed or does not fit.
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
        self.check_removals()?;
        let covered = self.checkpoint.entries;
        Ok(ChainReport {
            entries_covered: covered,
            entries_after_checkpoint: self.entries - covered,
            removed_covered: self
                .removed
                .iter()
                .take_while(|(first, _)| *first <= covered)
                .map(|(first, last)| last.min(&covered) - first + 1)
                .sum(),
            removals: self.removals,
        })
    }

    fn check_removals(&self) -> Result<(), LogChainError> {
        let latest = self.latest.as_ref().filter(|_| self.latest_matches);
        let signed = latest.map_or(0, |latest| latest.entries);
        let unsigned = self
            .removals
            .iter()
            .find(|removal| !removal.covered_by_checkpoint && removal.listed_in_entry > signed);
        if let Some(removal) = unsigned {
            return Err(LogChainError::RemovalNotSigned {
                number: removal.listed_in_entry,
            });
        }

        let mut listed = self.listed.clone();
        listed.sort_unstable();
        if let Some(pair) = listed.windows(2).find(|pair| pair[1].0 <= pair[0].1) {
            return Err(LogChainError::RemovedTwice { number: pair[1].0 });
        }
        let mut runs = Vec::with_capacity(listed.len());
        for run in listed {
            push_run(&mut runs, run);
        }
        match first_difference(&self.removed, &runs) {
            None => Ok(()),
            Some((number, true)) => Err(LogChainError::NotRemoved { number }),
            Some((number, false)) => Err(LogChainError::RemovedUnlisted { number }),
        }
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
                removed_covered: 0,
                removals: Vec::new(),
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

    /// Entries 1 to 4, then a deletion that removed 2 and 3, then one more.
    fn chain_with_list(details_json: &'static str) -> Vec<(ChainLink, LogRow<'static>)> {
        let list = LogRow::AuditLog {
            id: 6,
            actor_type: "system",
            actor_id: "test",
            action: "RECORD_DELETED",
            target_id: Some("del_0123456789abcdef0123456789abcdef"),
            details_json,
            created_at: 1_797_600_000,
        };
        chain(&[audit(3), event(1), audit(4), event(2), list, audit(7)])
    }

    const TWO_AND_THREE: &str = r#"{"entries":2,"older_audit_rows":0,"older_event_rows":0,"removed":[[2,3]],"started_by":"person"}"#;

    fn verify_without(
        log: &[(ChainLink, LogRow<'_>)],
        removed: &[u64],
        held: LogCheckpoint,
        latest: Option<LogCheckpoint>,
    ) -> Result<ChainReport, LogChainError> {
        let mut verifier = ChainVerifier::new(&start(), held)?;
        if let Some(latest) = latest {
            verifier = verifier.with_latest_checkpoint(latest);
        }
        for (link, row) in log {
            if removed.contains(&link.number) {
                verifier.push_removed(link)?;
            } else {
                verifier.push(link, row)?;
            }
        }
        let (entries, hash) = head(log);
        verifier.finish(entries, &hash)
    }

    #[test]
    fn listed_removals_are_accepted_and_reported() {
        let log = chain_with_list(TWO_AND_THREE);
        let report =
            verify_without(&log, &[2, 3], checkpoint(&log), None).expect("covered by the held one");
        assert_eq!((report.entries_covered, report.removed_covered), (6, 2));
        assert_eq!(report.removals.len(), 1);
        assert_eq!(report.removals[0].entries, 2);
        assert_eq!(report.removals[0].listed_in_entry, 5);
        assert!(report.removals[0].covered_by_checkpoint);

        // A checkpoint from before the deletion, which ends between the removed entries.
        let old = checkpoint(&log[..2]);
        let report = verify_without(&log, &[2, 3], old, Some(checkpoint(&log[..5])))
            .expect("covered by the latest one");
        assert_eq!((report.entries_covered, report.removed_covered), (2, 1));
        assert!(!report.removals[0].covered_by_checkpoint);
    }

    #[test]
    fn a_removal_has_to_be_exactly_what_the_list_says() {
        let log = chain_with_list(TWO_AND_THREE);
        let refused = |removed: &[u64]| {
            verify_without(&log, removed, checkpoint(&log), None).expect_err("refused")
        };
        assert!(matches!(
            refused(&[1, 2, 3]),
            LogChainError::RemovedUnlisted { number: 1 }
        ));
        assert!(matches!(
            refused(&[2, 3, 4]),
            LogChainError::RemovedUnlisted { number: 4 }
        ));
        // The end of the log has no later entry that could list it.
        assert!(matches!(
            refused(&[2, 3, 6]),
            LogChainError::RemovedUnlisted { number: 6 }
        ));
        // Neither has the list itself, and without it nothing is listed.
        assert!(matches!(
            refused(&[2, 3, 5]),
            LogChainError::RemovedUnlisted { number: 2 }
        ));
        assert!(matches!(
            refused(&[2]),
            LogChainError::NotRemoved { number: 3 }
        ));
        assert!(matches!(
            refused(&[]),
            LogChainError::NotRemoved { number: 2 }
        ));
    }

    #[test]
    fn a_list_without_a_signed_checkpoint_over_it_is_refused() {
        let log = chain_with_list(TWO_AND_THREE);
        let mut other_chain = checkpoint(&log);
        other_chain.chain_id = "log_other".to_owned();
        let mut other_head = checkpoint(&log);
        other_head.head_hash.clone_from(&log[0].0.entry_hash);
        let mut beyond = checkpoint(&log);
        beyond.entries += 1;
        for latest in [
            None,
            Some(checkpoint(&log[..4])),
            Some(other_chain),
            Some(other_head),
            Some(beyond),
        ] {
            assert!(matches!(
                verify_without(&log, &[2, 3], checkpoint(&log[..4]), latest),
                Err(LogChainError::RemovalNotSigned { number: 5 })
            ));
        }
    }

    #[test]
    fn a_changed_list_or_a_moved_removed_entry_is_refused() {
        let log = chain_with_list(TWO_AND_THREE);
        let mut changed = log.clone();
        changed[4].1 = chain_with_list("{}")[4].1;
        assert!(matches!(
            verify_without(&changed, &[2, 3], checkpoint(&log), None),
            Err(LogChainError::Changed { number: 5 })
        ));
        let invalid = chain_with_list("{}");
        assert!(matches!(
            verify_without(&invalid, &[2, 3], checkpoint(&invalid), None),
            Err(LogChainError::RemovalList { number: 5, .. })
        ));

        let mut swapped = log.clone();
        swapped.swap(1, 2);
        swapped[1].0.number = 2;
        swapped[2].0.number = 3;
        assert!(matches!(
            verify_without(&swapped, &[2, 3], checkpoint(&log), None),
            Err(LogChainError::Broken { number: 2 })
        ));
        let mut rehashed = log.clone();
        rehashed[2].0.entry_hash.clone_from(&log[0].0.entry_hash);
        assert!(matches!(
            verify_without(&rehashed, &[2, 3], checkpoint(&log), None),
            Err(LogChainError::Broken { number: 4 })
        ));
    }

    #[test]
    fn an_entry_that_two_deletions_list_is_refused() {
        let mut rows: Vec<_> = chain_with_list(TWO_AND_THREE)
            .iter()
            .map(|(_, row)| *row)
            .collect();
        rows.push(rows[4]);
        let log = chain(&rows);
        assert!(matches!(
            verify_without(&log, &[2, 3], checkpoint(&log), None),
            Err(LogChainError::RemovedTwice { number: 2 })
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
