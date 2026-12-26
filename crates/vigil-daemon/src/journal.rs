//! The device journal on disk: signed, hash-chained entries that the server has not acknowledged.
//!
//! The file is JSON lines. The first line says where the chain stands with the server, and each line after
//! it is one entry, in order. New entries are appended and synced before anything is sent. The file is
//! replaced in one step only when the server acknowledges entries, when entries are first sent, and when
//! usage samples are compacted.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vigil_core::{
    DeviceKeypair, DevicePublicKey, JOURNAL_GENESIS_HASH, JournalChain, JournalEntry,
    JournalEntryBody, JournalRecord, UsageReport, sign_journal_entry, verify_journal_entry,
};

use crate::state::{StateError, io_error, replace_file};

/// Name of the journal in the state directory.
pub const JOURNAL_FILE: &str = "journal.jsonl";

const TEMPORARY_FILE: &str = "journal.jsonl.tmp";

/// Version of the file layout.
const FORMAT: u32 = 1;

/// Size above which unsent usage samples are merged. Heartbeat ticks and tamper events are never
/// compacted, so the file can still grow past it.
pub const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;

/// Most entries in one upload. The server takes up to 5,000.
const MAX_UPLOAD_ENTRIES: usize = 1_000;

/// Most bytes of entries in one upload. The server refuses a body over 2 MiB.
const MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// The first line of the file.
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

/// The entries of the device's journal that the server has not acknowledged.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    device_id: String,
    max_bytes: u64,
    header: Header,
    entries: Vec<JournalEntry>,
    /// Size of the file.
    bytes: u64,
}

impl Journal {
    /// Open the journal in `dir`, or start one there. Every entry is verified against `public_key` and
    /// the entry before it. A last line that a crash cut short is dropped: it was never synced, so nothing
    /// was sent on the strength of it.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file cannot be read or written, or does not verify.
    pub fn open(
        dir: &Path,
        device_id: &str,
        public_key: &DevicePublicKey,
        max_bytes: u64,
    ) -> Result<Self, StateError> {
        let path = dir.join(JOURNAL_FILE);
        let mut journal = Self {
            path: path.clone(),
            device_id: device_id.to_owned(),
            max_bytes,
            header: Header::genesis(),
            entries: Vec::new(),
            bytes: 0,
        };
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                journal.rewrite()?;
                return Ok(journal);
            }
            Err(e) => return Err(io_error(&path, e)),
        };
        let unreadable = |reason: String| StateError::Unreadable {
            path: path.clone(),
            reason,
        };
        let mut lines: Vec<&str> = raw.split_inclusive('\n').collect();
        let torn = lines.last().is_some_and(|line| !line.ends_with('\n'));
        if torn {
            lines.pop();
        }
        let Some((first, rest)) = lines.split_first() else {
            journal.rewrite()?;
            return Ok(journal);
        };
        let header: Header =
            serde_json::from_str(first).map_err(|_| unreadable("invalid header".to_owned()))?;
        if header.format != FORMAT {
            return Err(unreadable(format!("unknown format {}", header.format)));
        }
        let mut chain = JournalChain::resume(device_id, header.acked_seq, &header.acked_hash);
        for (index, line) in rest.iter().enumerate() {
            let at = |reason| unreadable(format!("entry on line {} {reason}", index + 2));
            let value = serde_json::from_str(line).map_err(|_| at("is not JSON"))?;
            let entry =
                verify_journal_entry(&value, public_key).map_err(|_| at("does not verify"))?;
            chain.push(&entry).map_err(|_| at("does not follow"))?;
            journal.entries.push(entry);
        }
        journal.header = header;
        journal.bytes = lines.iter().map(|line| line.len() as u64).sum();
        if torn {
            journal.rewrite()?;
        }
        Ok(journal)
    }

    /// Entries the server has not acknowledged, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Size of the file in bytes.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Sign `records` as entries at device time `ts` and append them, synced to disk. Then, if the file is
    /// larger than its limit, merge the usage samples that were never sent.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the entries cannot be signed or written. Nothing is kept in memory then.
    pub fn append(
        &mut self,
        records: Vec<JournalRecord>,
        ts: u64,
        keypair: &DeviceKeypair,
    ) -> Result<(), StateError> {
        let (mut seq, mut prev_hash) = self.head();
        let mut fresh = Vec::with_capacity(records.len());
        let mut text = String::new();
        for record in records {
            seq += 1;
            let entry = sign_journal_entry(
                JournalEntryBody {
                    device_id: self.device_id.clone(),
                    seq,
                    ts,
                    prev_hash: prev_hash.clone(),
                    record,
                },
                keypair,
            )?;
            prev_hash.clone_from(&entry.entry_hash);
            text.push_str(&line(&entry)?);
            fresh.push(entry);
        }
        let write = || -> io::Result<()> {
            let mut file = OpenOptions::new().append(true).open(&self.path)?;
            file.write_all(text.as_bytes())?;
            file.sync_data()
        };
        write().map_err(|e| io_error(&self.path, e))?;
        self.bytes += text.len() as u64;
        self.entries.extend(fresh);
        if self.bytes > self.max_bytes {
            self.compact(keypair)?;
        }
        Ok(())
    }

    /// The oldest entries, as many as one upload may carry.
    #[must_use]
    pub fn next_upload(&self) -> &[JournalEntry] {
        let mut size = 0;
        let count = self
            .entries
            .iter()
            .take(MAX_UPLOAD_ENTRIES)
            .take_while(|entry| {
                size += serde_json::to_vec(entry).map_or(usize::MAX, |json| json.len());
                size <= MAX_UPLOAD_BYTES
            })
            .count();
        // An entry larger than an upload still goes out alone, or nothing after it ever would.
        &self.entries[..count.max(self.entries.len().min(1))]
    }

    /// Record that entries up to `seq` are about to be sent, so they are never compacted.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn mark_sent(&mut self, seq: u64) -> Result<(), StateError> {
        if seq <= self.header.sent_seq {
            return Ok(());
        }
        self.header.sent_seq = seq;
        self.rewrite()
    }

    /// Forget the entries up to `seq`, which the server acknowledged.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn acknowledge(&mut self, seq: u64) -> Result<(), StateError> {
        let count = self
            .entries
            .iter()
            .take_while(|e| e.body.seq <= seq)
            .count();
        let Some(last) = count.checked_sub(1).map(|i| &self.entries[i]) else {
            return Ok(());
        };
        self.header.acked_seq = last.body.seq;
        self.header.acked_hash.clone_from(&last.entry_hash);
        self.header.sent_seq = self.header.sent_seq.max(last.body.seq);
        self.entries.drain(..count);
        self.rewrite()
    }

    /// Start again from the first entry, because the server has no journal and kept none of this one.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn start_over(&mut self) -> Result<(), StateError> {
        self.header = Header::genesis();
        self.entries.clear();
        self.rewrite()
    }

    /// Sequence number and hash of the last entry, acknowledged or not.
    fn head(&self) -> (u64, String) {
        self.entries.last().map_or_else(
            || (self.header.acked_seq, self.header.acked_hash.clone()),
            |entry| (entry.body.seq, entry.entry_hash.clone()),
        )
    }

    /// Merge every usage sample that was never sent into one, at the place of the last of them, and sign
    /// the entries from the first of them again. Usage totals are cumulative for each bucket, so the merge
    /// loses no time. Heartbeat ticks and tamper events keep their order and content.
    fn compact(&mut self, keypair: &DeviceKeypair) -> Result<(), StateError> {
        let first_unsent = self
            .entries
            .iter()
            .position(|e| e.body.seq > self.header.sent_seq)
            .unwrap_or(self.entries.len());
        let is_usage =
            |e: &JournalEntry| matches!(e.body.record, JournalRecord::UsageSample { .. });
        let usage: Vec<usize> = (first_unsent..self.entries.len())
            .filter(|&i| is_usage(&self.entries[i]))
            .collect();
        let (Some(&first), Some(&last)) = (usage.first(), usage.last()) else {
            return Ok(());
        };
        if first == last {
            return Ok(());
        }
        let mut merged = UsageReport::default();
        let mut bodies = Vec::with_capacity(self.entries.len() - first);
        for (index, entry) in self.entries.drain(first..).enumerate() {
            let mut body = entry.body;
            if let JournalRecord::UsageSample { usage } = body.record {
                merged.merge(usage);
                if index + first != last {
                    continue;
                }
                body.record = JournalRecord::UsageSample {
                    usage: std::mem::take(&mut merged),
                };
            }
            bodies.push(body);
        }
        let (mut seq, mut prev_hash) = self.head();
        for mut body in bodies {
            seq += 1;
            body.seq = seq;
            body.prev_hash.clone_from(&prev_hash);
            let entry = sign_journal_entry(body, keypair)?;
            prev_hash.clone_from(&entry.entry_hash);
            self.entries.push(entry);
        }
        self.rewrite()
    }

    /// Replace the file with the header and every entry.
    fn rewrite(&mut self) -> Result<(), StateError> {
        let mut text = line(&self.header)?;
        for entry in &self.entries {
            text.push_str(&line(entry)?);
        }
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        replace_file(dir, JOURNAL_FILE, TEMPORARY_FILE, text.as_bytes())
            .map_err(|e| io_error(&self.path, e))?;
        self.bytes = text.len() as u64;
        Ok(())
    }
}

fn line(value: &impl Serialize) -> Result<String, StateError> {
    let mut text = serde_json::to_string(value).map_err(|e| StateError::Unreadable {
        path: PathBuf::from(JOURNAL_FILE),
        reason: e.to_string(),
    })?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use vigil_core::{
        TamperEventKind, TelemetryEvent, TelemetrySeverity, UsageAttributes, UsageRecord,
    };

    use super::*;

    const DEVICE: &str = "dev_journal";
    const T0: u64 = 1_797_753_600;

    struct Fixture {
        dir: tempfile::TempDir,
        keypair: DeviceKeypair,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("tempdir"),
                keypair: DeviceKeypair::generate(),
            }
        }

        fn open(&self, max_bytes: u64) -> Journal {
            let public_key = self.keypair.public_key();
            Journal::open(self.dir.path(), DEVICE, public_key, max_bytes).expect("open")
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join(JOURNAL_FILE)
        }
    }

    fn tick(uptime: u64) -> JournalRecord {
        JournalRecord::HeartbeatTick {
            monotonic_uptime_sec: uptime,
        }
    }

    fn tamper(ts: u64) -> JournalRecord {
        JournalRecord::TamperEvent {
            event: TelemetryEvent {
                event_id: format!("evt_{ts}"),
                ts,
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::FirewallRuleTamper,
                metadata: serde_json::json!({}),
            },
        }
    }

    /// Usage that grows by a minute a sample, with records for many apps so that samples are large.
    fn usage(minutes: u32) -> JournalRecord {
        let records = (0..40)
            .map(|app| UsageRecord {
                start_unix_ts: T0,
                utc_offset_min: 0,
                foreground_seconds: minutes * 60 + app,
                attributes: UsageAttributes {
                    app_id: Some(format!("org.example.app{app}").try_into().expect("app")),
                    ..UsageAttributes::default()
                },
            })
            .collect();
        JournalRecord::UsageSample {
            usage: UsageReport {
                records,
                ..UsageReport::default()
            },
        }
    }

    /// Check the whole chain from the genesis entry, as the server would.
    fn assert_chain_verifies(fixture: &Fixture, entries: &[JournalEntry]) {
        let public_key = fixture.keypair.public_key();
        let mut chain = JournalChain::genesis(DEVICE);
        for entry in entries {
            let value = serde_json::to_value(entry).expect("json");
            let verified = verify_journal_entry(&value, public_key).expect("verifies");
            chain.push(&verified).expect("follows");
        }
    }

    #[test]
    fn entries_survive_a_restart_and_continue_the_chain() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        journal
            .append(vec![tamper(T0), tick(60)], T0, &fixture.keypair)
            .expect("append");
        drop(journal);

        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        assert_eq!(journal.entries().len(), 2);
        journal
            .append(vec![tick(120)], T0 + 60, &fixture.keypair)
            .expect("append");
        let entries = fixture.open(MAX_JOURNAL_BYTES).entries().to_vec();
        assert_eq!(
            entries.iter().map(|e| e.body.seq).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_chain_verifies(&fixture, &entries);
    }

    #[test]
    fn a_line_cut_short_by_a_crash_is_dropped_and_the_chain_goes_on() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        journal
            .append(vec![tick(60), tick(120)], T0, &fixture.keypair)
            .expect("append");
        drop(journal);
        let whole = fs::read(fixture.path()).expect("read");
        fs::write(fixture.path(), &whole[..whole.len() - 20]).expect("truncate");

        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        assert_eq!(journal.entries().len(), 1);
        journal
            .append(vec![tick(180)], T0 + 60, &fixture.keypair)
            .expect("append");
        let entries = fixture.open(MAX_JOURNAL_BYTES).entries().to_vec();
        assert_eq!(entries.len(), 2);
        assert_chain_verifies(&fixture, &entries);
    }

    #[test]
    fn a_changed_entry_or_another_key_is_refused_and_never_taken_for_an_empty_journal() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        journal
            .append(vec![tick(60), tick(120)], T0, &fixture.keypair)
            .expect("append");
        drop(journal);
        let other = DeviceKeypair::generate();
        assert!(matches!(
            Journal::open(
                fixture.dir.path(),
                DEVICE,
                other.public_key(),
                MAX_JOURNAL_BYTES
            ),
            Err(StateError::Unreadable { .. })
        ));

        let text = fs::read_to_string(fixture.path()).expect("read");
        fs::write(
            fixture.path(),
            text.replace("\"ts\":1797753600", "\"ts\":1797753601"),
        )
        .expect("write");
        let public_key = fixture.keypair.public_key();
        assert!(matches!(
            Journal::open(fixture.dir.path(), DEVICE, public_key, MAX_JOURNAL_BYTES),
            Err(StateError::Unreadable { .. })
        ));
    }

    #[test]
    fn acknowledged_entries_are_forgotten_and_the_chain_continues_from_them() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        journal
            .append(vec![tick(60), tick(120), tick(180)], T0, &fixture.keypair)
            .expect("append");
        let all = journal.entries().to_vec();
        journal.mark_sent(2).expect("sent");
        journal.acknowledge(2).expect("ack");
        journal
            .append(vec![tick(240)], T0 + 60, &fixture.keypair)
            .expect("append");
        drop(journal);

        let journal = fixture.open(MAX_JOURNAL_BYTES);
        assert_eq!(
            journal
                .entries()
                .iter()
                .map(|e| e.body.seq)
                .collect::<Vec<_>>(),
            [3, 4]
        );
        let mut whole = all[..2].to_vec();
        whole.extend_from_slice(journal.entries());
        assert_chain_verifies(&fixture, &whole);
    }

    #[test]
    fn compaction_merges_unsent_usage_and_keeps_every_tamper_event_and_tick() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        for minute in 0..20 {
            journal
                .append(
                    vec![tamper(T0 + u64::from(minute)), usage(minute), tick(60)],
                    T0 + u64::from(minute) * 60,
                    &fixture.keypair,
                )
                .expect("append");
        }
        let before = journal.entries().to_vec();
        let limit = journal.bytes() - 1;
        drop(journal);

        let mut journal = fixture.open(limit);
        journal
            .append(vec![tick(1_260)], T0 + 1_260, &fixture.keypair)
            .expect("append");
        assert!(journal.bytes() < limit);
        let after = fixture.open(limit).entries().to_vec();
        assert_chain_verifies(&fixture, &after);

        let kept = |entries: &[JournalEntry], wanted: &str| -> Vec<JournalRecord> {
            let records = entries.iter().map(|e| e.body.record.clone());
            records.filter(|r| r.kind() == wanted).collect()
        };
        assert_eq!(kept(&after, "tamper_event"), kept(&before, "tamper_event"));
        assert_eq!(kept(&after, "heartbeat_tick").len(), 21);
        assert_eq!(kept(&after, "usage_sample"), [usage(19)]);
        let times: Vec<u64> = after.iter().map(|e| e.body.ts).collect();
        assert!(times.is_sorted());
    }

    #[test]
    fn compaction_never_touches_entries_that_were_sent() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(MAX_JOURNAL_BYTES);
        for minute in 0..4 {
            journal
                .append(vec![usage(minute)], T0, &fixture.keypair)
                .expect("append");
        }
        journal.mark_sent(3).expect("sent");
        let sent = journal.entries()[..3].to_vec();
        drop(journal);

        let mut journal = fixture.open(1);
        journal
            .append(vec![usage(5)], T0, &fixture.keypair)
            .expect("append");
        assert_eq!(&journal.entries()[..3], sent.as_slice());
        assert_eq!(journal.entries().len(), 4);
        assert_chain_verifies(&fixture, journal.entries());
    }

    #[test]
    fn an_upload_is_bounded_and_starting_over_begins_a_new_chain() {
        let fixture = Fixture::new();
        let mut journal = fixture.open(u64::MAX);
        let ticks = (0..MAX_UPLOAD_ENTRIES as u64 + 5).map(tick).collect();
        journal.append(ticks, T0, &fixture.keypair).expect("append");
        assert_eq!(journal.next_upload().len(), MAX_UPLOAD_ENTRIES);
        assert_eq!(journal.next_upload()[0].body.seq, 1);

        journal.start_over().expect("start over");
        journal
            .append(vec![tick(1)], T0, &fixture.keypair)
            .expect("append");
        let entries = fixture.open(u64::MAX).entries().to_vec();
        assert_eq!(entries.len(), 1);
        assert_chain_verifies(&fixture, &entries);
    }
}
