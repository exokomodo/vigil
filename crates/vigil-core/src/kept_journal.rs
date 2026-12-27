//! The part of a [device journal](crate::journal) that a device keeps until the server acknowledges it.
//!
//! The text is JSON lines. The first line says where the chain stands with the server, and each line after
//! it is one entry, in order. This module does no input or output: the Linux daemon and the Android app
//! store the text, and the app has its key store sign what [`KeptJournal::draft`] returns.

use serde::{Deserialize, Serialize};

use crate::journal::{
    JOURNAL_GENESIS_HASH, JournalChain, JournalEntry, JournalEntryBody, JournalError,
    JournalRecord, attach_journal_signature, verify_journal_entry,
};
use crate::protocol::DevicePublicKey;
use crate::usage::UsageReport;

/// Version of the text layout.
const FORMAT: u32 = 1;

/// Most entries in one upload. The server takes up to 5,000.
pub const MAX_UPLOAD_ENTRIES: usize = 1_000;

/// Most bytes of entries in one upload. The server refuses a body over 2 MiB.
pub const MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// The bytes that the hash, the signature and the line break add to the JSON of a [`JournalEntryBody`].
const SIGNED_EXTRA_BYTES: u64 =
    (r#","entry_hash":"","signature_ed25519":"""#.len() + 64 + 86 + 1) as u64;

/// Why the text of a journal cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum KeptJournalError {
    /// The first line cannot be read.
    #[error("invalid header")]
    Header,

    /// The text was written by a newer version.
    #[error("unknown format {0}")]
    UnknownFormat(u32),

    /// An entry does not verify, or does not follow the one before it.
    #[error("entry on line {line} does not count: {source}")]
    Entry {
        /// Number of the line, from 1.
        line: usize,
        /// What is wrong with it.
        source: JournalError,
    },
}

/// The first line of the text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Header {
    format: u32,
    /// Last entry the server acknowledged, or 0.
    acked_seq: u64,
    /// Its hash, or [`JOURNAL_GENESIS_HASH`].
    acked_hash: String,
    /// Last entry that was ever sent. The server may have stored it, so it and every entry before it
    /// stay as they are.
    sent_seq: u64,
}

impl Header {
    fn genesis() -> Self {
        Self {
            format: FORMAT,
            acked_seq: 0,
            acked_hash: JOURNAL_GENESIS_HASH.to_owned(),
            sent_seq: 0,
        }
    }
}

/// Entries to sign. They go after the first `keep` of the entries that are kept, in place of the others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalDraft {
    keep: usize,
    bodies: Vec<JournalEntryBody>,
}

impl JournalDraft {
    /// What has to be signed, oldest first.
    #[must_use]
    pub fn bodies(&self) -> &[JournalEntryBody] {
        &self.bodies
    }
}

/// The entries of a device's journal that the server has not acknowledged.
#[derive(Debug, Clone)]
pub struct KeptJournal {
    device_id: String,
    header: Header,
    entries: Vec<JournalEntry>,
    /// Size of the text without the header.
    entry_bytes: u64,
}

impl KeptJournal {
    /// A journal with no entries yet.
    #[must_use]
    pub fn new(device_id: &str) -> Self {
        Self {
            device_id: device_id.to_owned(),
            header: Header::genesis(),
            entries: Vec::new(),
            entry_bytes: 0,
        }
    }

    /// Read a text. Every entry is verified against `public_key` and the entry before it. An empty text is a
    /// journal with no entries yet.
    ///
    /// # Errors
    ///
    /// Returns [`KeptJournalError`] if a line cannot be read or an entry does not verify.
    pub fn parse(
        text: &str,
        device_id: &str,
        public_key: &DevicePublicKey,
    ) -> Result<Self, KeptJournalError> {
        let mut journal = Self::new(device_id);
        let mut lines = text.lines();
        let Some(first) = lines.next() else {
            return Ok(journal);
        };
        let header: Header = serde_json::from_str(first).map_err(|_| KeptJournalError::Header)?;
        if header.format != FORMAT {
            return Err(KeptJournalError::UnknownFormat(header.format));
        }
        let mut chain = JournalChain::resume(device_id, header.acked_seq, &header.acked_hash);
        for (index, line) in lines.enumerate() {
            let entry = serde_json::from_str(line)
                .map_err(|_| JournalError::Malformed)
                .and_then(|value| verify_journal_entry(&value, public_key))
                .and_then(|entry| {
                    // A field that only a newer version knows was dropped. Written again, the entry would no
                    // longer match its hash.
                    if entry.body.entry_hash()? != entry.entry_hash {
                        return Err(JournalError::Changed {
                            seq: entry.body.seq,
                        });
                    }
                    chain.push(&entry)?;
                    Ok(entry)
                })
                .map_err(|source| KeptJournalError::Entry {
                    line: index + 2,
                    source,
                })?;
            journal.entry_bytes += self::line(&entry).map_or(0, |text| text.len() as u64);
            journal.entries.push(entry);
        }
        journal.header = header;
        Ok(journal)
    }

    /// The whole text.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Malformed`] if an entry has no JSON form.
    pub fn text(&self) -> Result<String, JournalError> {
        let mut text = line(&self.header)?;
        for entry in &self.entries {
            text.push_str(&line(entry)?);
        }
        Ok(text)
    }

    /// Entries the server has not acknowledged, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Size of the entries in [`Self::text`].
    #[must_use]
    pub const fn entry_bytes(&self) -> u64 {
        self.entry_bytes
    }

    /// Make entries of `records` at device time `ts`, to be signed and then passed to [`Self::accept`].
    ///
    /// If the entries would take more than `max_bytes`, every usage sample that was never sent is merged into
    /// one, at the place of the last of them, and the entries from the first of them have to be signed again.
    /// Usage totals are cumulative for each bucket, so the merge loses no time. Heartbeat ticks and tamper
    /// events are never merged or dropped, so the journal can still grow past `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if a record cannot be hashed.
    pub fn draft(
        &self,
        records: Vec<JournalRecord>,
        ts: u64,
        max_bytes: u64,
    ) -> Result<JournalDraft, JournalError> {
        let fresh: Vec<_> = records
            .into_iter()
            .map(|record| JournalEntryBody {
                device_id: self.device_id.clone(),
                seq: 0,
                ts,
                prev_hash: String::new(),
                record: match record {
                    // A server from before `hours` would refuse the entry, and the ones after it.
                    JournalRecord::UsageSample { usage } => JournalRecord::UsageSample {
                        usage: usage.readable_by(1),
                    },
                    other => other,
                },
            })
            .collect();
        let draft = self.chain(self.entries.len(), fresh)?;
        let mut size = self.entry_bytes;
        for body in &draft.bodies {
            size += line(body)?.len() as u64 - 1 + SIGNED_EXTRA_BYTES;
        }
        if size <= max_bytes {
            return Ok(draft);
        }
        self.compact(draft)
    }

    /// Merge the usage samples of `draft` and of the entries before it that were never sent.
    fn compact(&self, draft: JournalDraft) -> Result<JournalDraft, JournalError> {
        let is_usage =
            |body: &JournalEntryBody| matches!(body.record, JournalRecord::UsageSample { .. });
        let keep = self
            .entries
            .iter()
            .position(|e| e.body.seq > self.header.sent_seq && is_usage(&e.body))
            .unwrap_or(self.entries.len());
        let unsent = self.entries[keep..].iter().map(|e| e.body.clone());
        let bodies: Vec<_> = unsent.chain(draft.bodies.iter().cloned()).collect();
        let samples = bodies.iter().filter(|body| is_usage(body)).count();
        if samples < 2 {
            return Ok(draft);
        }
        let mut merged = UsageReport::default();
        let mut left = samples;
        let mut compacted = Vec::with_capacity(bodies.len() - samples + 1);
        for mut body in bodies {
            if let JournalRecord::UsageSample { usage } = body.record {
                merged.merge(usage);
                left -= 1;
                if left > 0 {
                    continue;
                }
                body.record = JournalRecord::UsageSample {
                    usage: std::mem::take(&mut merged),
                };
            }
            compacted.push(body);
        }
        self.chain(keep, compacted)
    }

    /// Number `bodies` and link them, after the first `keep` entries.
    fn chain(
        &self,
        keep: usize,
        mut bodies: Vec<JournalEntryBody>,
    ) -> Result<JournalDraft, JournalError> {
        let (mut seq, mut prev_hash) = self.end_of(keep);
        for body in &mut bodies {
            seq += 1;
            body.seq = seq;
            body.prev_hash = prev_hash;
            prev_hash = body.entry_hash()?;
        }
        Ok(JournalDraft { keep, bodies })
    }

    /// Sequence number and hash of the last of the first `count` entries.
    fn end_of(&self, count: usize) -> (u64, String) {
        count.checked_sub(1).map_or_else(
            || (self.header.acked_seq, self.header.acked_hash.clone()),
            |last| {
                let entry = &self.entries[last];
                (entry.body.seq, entry.entry_hash.clone())
            },
        )
    }

    /// Take over a draft with a signature for each of its entries, as unpadded base64url. Every signature and link is checked, and
    /// nothing changes unless all of them hold. Returns the lines to append to the text, or `None` if entries
    /// were replaced and the whole text has to be.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if a signature does not hold, if one is missing, or if the draft was made for
    /// another journal or would replace an entry that was sent.
    pub fn accept(
        &mut self,
        draft: JournalDraft,
        signatures: &[String],
        public_key: &DevicePublicKey,
    ) -> Result<Option<String>, JournalError> {
        let replaced = self
            .entries
            .get(draft.keep..)
            .ok_or(JournalError::Malformed)?;
        let replaces_sent = replaced
            .first()
            .is_some_and(|entry| entry.body.seq <= self.header.sent_seq);
        if replaces_sent || signatures.len() != draft.bodies.len() {
            return Err(JournalError::Malformed);
        }
        let mut freed = 0;
        for entry in replaced {
            freed += line(entry)?.len() as u64;
        }
        let appends = replaced.is_empty();
        let (seq, hash) = self.end_of(draft.keep);
        let mut chain = JournalChain::resume(&self.device_id, seq, &hash);
        let mut signed = Vec::with_capacity(signatures.len());
        let mut text = String::new();
        for (body, signature) in draft.bodies.into_iter().zip(signatures) {
            let entry = attach_journal_signature(body, signature, public_key)?;
            chain.push(&entry)?;
            text.push_str(&line(&entry)?);
            signed.push(entry);
        }
        self.entry_bytes = self.entry_bytes - freed + text.len() as u64;
        self.entries.truncate(draft.keep);
        self.entries.extend(signed);
        Ok(appends.then_some(text))
    }

    /// The oldest entries, as many as one upload may carry.
    #[must_use]
    pub fn next_upload(&self) -> &[JournalEntry] {
        let mut size = 0_usize;
        let count = self
            .entries
            .iter()
            .take(MAX_UPLOAD_ENTRIES)
            .take_while(|entry| {
                size =
                    size.saturating_add(serde_json::to_vec(entry).map_or(usize::MAX, |j| j.len()));
                size <= MAX_UPLOAD_BYTES
            })
            .count();
        // An entry larger than an upload still goes out alone, or nothing after it ever would.
        &self.entries[..count.max(self.entries.len().min(1))]
    }

    /// Record that entries up to `seq` are about to be sent, so they are never compacted. Returns whether that
    /// changed anything.
    pub const fn mark_sent(&mut self, seq: u64) -> bool {
        let is_new = seq > self.header.sent_seq;
        if is_new {
            self.header.sent_seq = seq;
        }
        is_new
    }

    /// Forget the entries up to `seq`, which the server acknowledged. One that was never sent stays, whatever
    /// the server says. Returns how many entries were forgotten.
    pub fn acknowledge(&mut self, seq: u64) -> usize {
        let seq = seq.min(self.header.sent_seq);
        let count = self
            .entries
            .iter()
            .take_while(|e| e.body.seq <= seq)
            .count();
        (self.header.acked_seq, self.header.acked_hash) = self.end_of(count);
        for entry in self.entries.drain(..count) {
            self.entry_bytes -= line(&entry).map_or(0, |text| text.len() as u64);
        }
        count
    }

    /// Start again from the first entry, because the server says that it has no journal. Returns whether that
    /// happened. A server that acknowledged entries has them, whatever it says now, and would take a second first
    /// entry for a forged one. The journal then stays as it is.
    pub fn start_over(&mut self) -> bool {
        let is_new = self.header.acked_seq == 0;
        if is_new {
            *self = Self::new(&self.device_id);
        }
        is_new
    }
}

fn line(value: &impl Serialize) -> Result<String, JournalError> {
    let mut text = serde_json::to_string(value).map_err(|_| JournalError::Malformed)?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::crypto::hex_encode;
    use crate::jcs::canonicalize_value;
    use crate::journal::{JOURNAL_DOMAIN_PREFIX, journal_signing_message};
    use crate::protocol::DeviceKeypair;
    use crate::usage::{UsageAttributes, UsageRecord};

    const DEVICE: &str = "dev_kept";

    fn tick(uptime: u64) -> JournalRecord {
        JournalRecord::HeartbeatTick {
            monotonic_uptime_sec: uptime,
        }
    }

    fn usage(minutes: u32) -> JournalRecord {
        JournalRecord::UsageSample {
            usage: UsageReport {
                records: vec![UsageRecord {
                    start_unix_ts: 3_600,
                    utc_offset_min: 0,
                    foreground_seconds: minutes * 60,
                    attributes: UsageAttributes::default(),
                }],
                ..UsageReport::default()
            },
        }
    }

    fn sign(draft: &JournalDraft, key: &DeviceKeypair) -> Vec<String> {
        draft
            .bodies()
            .iter()
            .map(|body| key.sign_raw(&journal_signing_message(body).expect("message")))
            .collect()
    }

    fn append(
        journal: &mut KeptJournal,
        key: &DeviceKeypair,
        records: Vec<JournalRecord>,
        max_bytes: u64,
    ) {
        let draft = journal.draft(records, 60, max_bytes).expect("draft");
        let signatures = sign(&draft, key);
        journal
            .accept(draft, &signatures, key.public_key())
            .expect("accept");
        let text = journal.text().expect("text");
        let read = KeptJournal::parse(&text, DEVICE, key.public_key()).expect("parse");
        assert_eq!(read.entries(), journal.entries());
        assert_eq!(read.entry_bytes(), journal.entry_bytes());
        let header = text.find('\n').expect("header") as u64 + 1;
        assert_eq!(header + journal.entry_bytes(), text.len() as u64);
    }

    fn seqs(journal: &KeptJournal) -> Vec<u64> {
        journal.entries().iter().map(|e| e.body.seq).collect()
    }

    #[test]
    fn compaction_starts_above_the_limit_exactly_and_merges_unsent_usage() {
        let key = DeviceKeypair::generate();
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![usage(1), tick(1)], u64::MAX);
        let mut whole = journal.clone();
        append(&mut whole, &key, vec![usage(2), tick(2)], u64::MAX);
        let size = whole.entry_bytes();

        let mut fits = journal.clone();
        append(&mut fits, &key, vec![usage(2), tick(2)], size);
        assert_eq!(fits.entries().len(), 4);

        append(&mut journal, &key, vec![usage(2), tick(2)], size - 1);
        let records: Vec<_> = journal.entries().iter().map(|e| &e.body.record).collect();
        assert_eq!(records, [&tick(1), &usage(2), &tick(2)]);
        assert_eq!(seqs(&journal), [1, 2, 3]);
        assert!(journal.entry_bytes() < size);
    }

    #[test]
    fn what_was_sent_is_never_replaced_and_what_was_not_is_never_acknowledged() {
        let key = DeviceKeypair::generate();
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![usage(1), usage(2)], u64::MAX);
        let forged = journal.draft(vec![usage(3)], 60, 0).expect("draft");
        assert_eq!(forged.keep, 0);
        assert!(journal.mark_sent(2));
        assert!(!journal.mark_sent(1));
        let signatures = sign(&forged, &key);
        assert!(
            journal
                .accept(forged, &signatures, key.public_key())
                .is_err()
        );
        append(&mut journal, &key, vec![usage(3)], 0);
        assert_eq!(seqs(&journal), [1, 2, 3]);

        assert_eq!(journal.acknowledge(1), 1);
        assert_eq!(journal.acknowledge(u64::MAX), 1);
        assert_eq!(seqs(&journal), [3]);
        append(&mut journal, &key, vec![tick(1)], u64::MAX);
        assert_eq!(seqs(&journal), [3, 4]);
    }

    #[test]
    fn a_draft_needs_a_good_signature_for_each_entry_and_the_journal_it_was_made_for() {
        let key = DeviceKeypair::generate();
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![tick(1)], u64::MAX);
        let before = journal.text().expect("text");
        let draft = journal
            .draft(vec![tick(2), tick(3)], 60, u64::MAX)
            .expect("draft");
        let good = sign(&draft, &key);
        let swapped = [good[1].clone(), good[0].clone()];
        let stranger = sign(&draft, &DeviceKeypair::generate());
        for bad in [&good[..1], &swapped, &stranger, &[]] {
            assert!(
                journal
                    .accept(draft.clone(), bad, key.public_key())
                    .is_err()
            );
        }
        assert!(
            KeptJournal::new(DEVICE)
                .accept(draft.clone(), &good, key.public_key())
                .is_err()
        );
        assert_eq!(journal.text().expect("text"), before);
        let lines = journal
            .accept(draft, &good, key.public_key())
            .expect("accept");
        assert_eq!(
            before + &lines.expect("appends"),
            journal.text().expect("text")
        );
    }

    /// Written by the Linux daemon before this module existed, with the key of `[7; 32]`.
    #[test]
    fn a_journal_of_an_earlier_version_is_read_and_written_back_as_it_was() {
        let key = DeviceKeypair::from_secret_bytes(&[7; 32]);
        let old = include_str!("../testdata/kept_journal_v1.jsonl");
        let mut journal = KeptJournal::parse(old, "dev_old", key.public_key()).expect("parse");
        assert_eq!(journal.text().expect("text"), old);
        assert_eq!(seqs(&journal), [2, 3, 4]);
        assert_eq!(journal.acknowledge(4), 1);
    }

    #[test]
    fn an_entry_with_a_field_of_a_newer_version_is_refused_and_not_changed() {
        let key = DeviceKeypair::generate();
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![tick(1)], u64::MAX);
        let text = journal.text().expect("text");
        let (header, entry) = text.split_once('\n').expect("lines");
        let mut entry: serde_json::Value = serde_json::from_str(entry).expect("entry");
        let fields = entry.as_object_mut().expect("object");
        fields.remove("entry_hash");
        fields.remove("signature_ed25519");
        fields.insert("new".to_owned(), 1.into());
        let digest = Sha256::digest(canonicalize_value(&entry).expect("jcs"));
        let message = [JOURNAL_DOMAIN_PREFIX, digest.as_slice()].concat();
        entry["entry_hash"] = hex_encode(&digest).into();
        entry["signature_ed25519"] = key.sign_raw(&message).into();
        assert!(verify_journal_entry(&entry, key.public_key()).is_ok());
        assert!(matches!(
            KeptJournal::parse(&format!("{header}\n{entry}\n"), DEVICE, key.public_key()),
            Err(KeptJournalError::Entry {
                line: 2,
                source: JournalError::Changed { seq: 1 }
            })
        ));
    }

    #[test]
    fn a_journal_that_the_server_acknowledged_never_starts_over() {
        let key = DeviceKeypair::generate();
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![tick(1), tick(2)], u64::MAX);
        journal.mark_sent(1);
        let mut fresh = journal.clone();
        assert!(fresh.start_over());
        assert_eq!(fresh.entries(), []);
        journal.acknowledge(1);
        assert!(!journal.start_over());
        assert_eq!(seqs(&journal), [2]);
    }

    #[test]
    fn a_damaged_text_is_an_error_and_an_empty_one_is_a_new_journal() {
        let key = DeviceKeypair::generate();
        let parse = |text: &str| KeptJournal::parse(text, DEVICE, key.public_key());
        assert_eq!(parse("").expect("new").entries(), []);
        let mut journal = KeptJournal::new(DEVICE);
        append(&mut journal, &key, vec![tick(1), tick(2)], u64::MAX);
        let text = journal.text().expect("text");
        let lines: Vec<&str> = text.lines().collect();
        for damaged in [
            "nonsense".to_owned(),
            text.replace("\"format\":1", "\"format\":2"),
            text.replace("\"ts\":60", "\"ts\":61"),
            text[..text.len() - 20].to_owned(),
            [lines[0], lines[2]].join("\n"),
        ] {
            assert!(parse(&damaged).is_err(), "{damaged}");
        }
        assert!(KeptJournal::parse(&text, "another", key.public_key()).is_err());
    }
}
