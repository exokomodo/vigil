//! The device journal on disk: signed, hash-chained entries that the server has not acknowledged.
//!
//! The file is JSON lines. The first line says where the chain stands with the server, and each line after
//! it is one entry, in order. New entries are appended and synced before anything is sent. The file is
//! replaced in one step only when the server acknowledges entries, when entries are first sent, and when
//! usage samples are compacted. `vigil_core::kept_journal` has the rules, and this module the file.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use vigil_core::{
    DeviceKeypair, DevicePublicKey, JournalEntry, JournalRecord, KeptJournal,
    journal_signing_message,
};

use crate::state::{StateError, io_error, replace_file};

/// Name of the journal in the state directory.
pub const JOURNAL_FILE: &str = "journal.jsonl";

const TEMPORARY_FILE: &str = "journal.jsonl.tmp";

/// Size above which unsent usage samples are merged. Heartbeat ticks and tamper events are never
/// compacted, so the file can still grow past it.
pub const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;

/// The entries of the device's journal that the server has not acknowledged.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    max_bytes: u64,
    kept: KeptJournal,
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
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(io_error(&path, e)),
        };
        let whole = raw.rfind('\n').map_or("", |end| &raw[..=end]);
        let kept = KeptJournal::parse(whole, device_id, public_key).map_err(|e| {
            StateError::Unreadable {
                path: path.clone(),
                reason: e.to_string(),
            }
        })?;
        let journal = Self {
            path,
            max_bytes,
            kept,
        };
        if whole.is_empty() || whole.len() < raw.len() {
            journal.rewrite()?;
        }
        Ok(journal)
    }

    /// Entries the server has not acknowledged, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[JournalEntry] {
        self.kept.entries()
    }

    /// Size of the entries in the file, in bytes.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.kept.entry_bytes()
    }

    /// Sign `records` as entries at device time `ts` and append them, synced to disk. If the entries would be
    /// larger than their limit, the file is replaced instead, with the usage samples merged that were never sent.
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
        let draft = self.kept.draft(records, ts, self.max_bytes)?;
        let signatures = draft
            .bodies()
            .iter()
            .map(|body| Ok(keypair.sign_raw(&journal_signing_message(body)?)))
            .collect::<Result<Vec<_>, StateError>>()?;
        self.change(|kept| Ok(kept.accept(draft, &signatures, keypair.public_key())?))
    }

    /// The oldest entries, as many as one upload may carry.
    #[must_use]
    pub fn next_upload(&self) -> &[JournalEntry] {
        self.kept.next_upload()
    }

    /// Record that entries up to `seq` are about to be sent, so they are never compacted.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn mark_sent(&mut self, seq: u64) -> Result<(), StateError> {
        self.change(|kept| Ok((!kept.mark_sent(seq)).then(String::new)))
    }

    /// Forget the entries up to `seq`, which the server acknowledged.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn acknowledge(&mut self, seq: u64) -> Result<(), StateError> {
        self.change(|kept| Ok((kept.acknowledge(seq) == 0).then(String::new)))
    }

    /// Start again from the first entry, because the server has no journal. Returns whether that happened: it does not
    /// if the server acknowledged entries before.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be replaced.
    pub fn start_over(&mut self) -> Result<bool, StateError> {
        let mut started = false;
        self.change(|kept| {
            started = kept.start_over();
            Ok((!started).then(String::new))
        })?;
        Ok(started)
    }

    /// Append the text that `edit` returns to the file, or replace the file if it returns `None`. If that
    /// fails, the entries in memory stay as they were.
    fn change(
        &mut self,
        edit: impl FnOnce(&mut KeptJournal) -> Result<Option<String>, StateError>,
    ) -> Result<(), StateError> {
        let before = self.kept.clone();
        let written = edit(&mut self.kept).and_then(|text| match text {
            Some(text) if text.is_empty() => Ok(()),
            Some(text) => self.write_lines(&text),
            None => self.rewrite(),
        });
        if written.is_err() {
            self.kept = before;
        }
        written
    }

    fn write_lines(&self, text: &str) -> Result<(), StateError> {
        let write = || -> io::Result<()> {
            let mut file = OpenOptions::new().append(true).open(&self.path)?;
            file.write_all(text.as_bytes())?;
            file.sync_data()
        };
        write().map_err(|e| io_error(&self.path, e))
    }

    /// Replace the file with the header and every entry.
    fn rewrite(&self) -> Result<(), StateError> {
        let text = self.kept.text()?;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        replace_file(dir, JOURNAL_FILE, TEMPORARY_FILE, text.as_bytes())
            .map_err(|e| io_error(&self.path, e))
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::{
        JournalChain, TamperEventKind, TelemetryEvent, TelemetrySeverity, UsageAttributes,
        UsageRecord, UsageReport, verify_journal_entry,
    };

    use vigil_core::kept_journal::MAX_UPLOAD_ENTRIES;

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
