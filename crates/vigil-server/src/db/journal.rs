//! Storage of verified device journal entries, and of the gaps that a journal shows the device spent
//! offline and running.

use rusqlite::{Connection, OptionalExtension, params};
use vigil_core::JournalEntry;

use super::gaps::heartbeat_interval;
use super::{DbError, WriteTransaction, from_i64, to_i64};
use crate::gaps::{GapKind, Period, allowed_silence};

/// Only the chain is kept: the hash of each entry and what kind of record it was, not its content.
/// `REPLACE` deletes rows without running delete triggers, so inserts are guarded as well.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS journal_entries (
        device_id    TEXT NOT NULL REFERENCES devices(id),
        seq          INTEGER NOT NULL,
        ts           INTEGER NOT NULL,
        kind         TEXT NOT NULL,
        prev_hash    TEXT NOT NULL,
        entry_hash   TEXT NOT NULL,
        received_at  INTEGER NOT NULL,
        PRIMARY KEY (device_id, seq)
    );

    CREATE TRIGGER IF NOT EXISTS journal_entries_never_deleted BEFORE DELETE ON journal_entries
    WHEN OLD.device_id NOT IN (SELECT id FROM devices_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'the device journal is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS journal_entries_never_replaced BEFORE INSERT ON journal_entries
    WHEN EXISTS (SELECT 1 FROM journal_entries WHERE device_id = NEW.device_id AND seq = NEW.seq)
    BEGIN SELECT RAISE(ABORT, 'the device journal is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS journal_entries_never_changed BEFORE UPDATE ON journal_entries
    BEGIN SELECT RAISE(ABORT, 'the device journal is permanent'); END;

    CREATE TABLE IF NOT EXISTS gap_journals (
        gap_id       INTEGER PRIMARY KEY REFERENCES gaps(id),
        first_seq    INTEGER NOT NULL,
        last_seq     INTEGER NOT NULL,
        verified_at  INTEGER NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS gap_journals_never_deleted BEFORE DELETE ON gap_journals
    WHEN NOT EXISTS (SELECT 1 FROM gaps g JOIN devices_being_deleted d ON d.id = g.device_id WHERE g.id = OLD.gap_id)
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS gap_journals_never_replaced BEFORE INSERT ON gap_journals
    WHEN EXISTS (SELECT 1 FROM gap_journals WHERE gap_id = NEW.gap_id)
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;

    CREATE TRIGGER IF NOT EXISTS gap_journals_never_changed BEFORE UPDATE ON gap_journals
    BEGIN SELECT RAISE(ABORT, 'the gap ledger is permanent'); END;
";

impl WriteTransaction<'_> {
    /// Sequence number and hash of the last stored journal entry of a device.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn journal_head(&self, device_id: &str) -> Result<Option<(u64, String)>, DbError> {
        let head = self
            .0
            .query_row(
                "SELECT seq, entry_hash FROM journal_entries WHERE device_id = ?1
                 ORDER BY seq DESC LIMIT 1",
                params![device_id],
                |r| Ok((from_i64(r.get(0)?), r.get(1)?)),
            )
            .optional()?;
        Ok(head)
    }

    /// Hash of a stored journal entry.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn journal_entry_hash(&self, device_id: &str, seq: u64) -> Result<Option<String>, DbError> {
        let hash = self
            .0
            .query_row(
                "SELECT entry_hash FROM journal_entries WHERE device_id = ?1 AND seq = ?2",
                params![device_id, to_i64(seq)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(hash)
    }

    /// Store a journal entry whose signature and link to the stored chain were verified.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the device already has an entry with its
    /// sequence number.
    pub fn insert_journal_entry(
        &self,
        entry: &JournalEntry,
        received_at: u64,
    ) -> Result<(), DbError> {
        let body = &entry.body;
        self.0.execute(
            "INSERT INTO journal_entries
                 (device_id, seq, ts, kind, prev_hash, entry_hash, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                body.device_id,
                to_i64(body.seq),
                to_i64(body.ts),
                body.record.kind(),
                body.prev_hash,
                entry.entry_hash,
                to_i64(received_at),
            ],
        )?;
        Ok(())
    }

    /// Mark every closed silence gap of a device that its stored journal covers without a break, and
    /// return their IDs. A gap is covered when the journal has an entry within the allowed silence of
    /// its start and of its end, and no two consecutive entries in between are further apart than that.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_gaps_with_intact_journal(
        &self,
        device_id: &str,
        now: u64,
    ) -> Result<Vec<u64>, DbError> {
        let conn = &self.0;
        let allowed = allowed_silence(heartbeat_interval(conn, device_id)?);
        let candidates = conn
            .prepare(
                "SELECT g.id, g.started_at, g.ended_at FROM gaps g
                 WHERE g.device_id = ?1 AND g.kind = ?2 AND g.ended_at IS NOT NULL
                   AND g.next_seq IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM gap_journals j WHERE j.gap_id = g.id)
                 ORDER BY g.id",
            )?
            .query_map(params![device_id, GapKind::Silence.as_str()], |r| {
                Ok((
                    from_i64(r.get(0)?),
                    (from_i64(r.get(1)?), from_i64(r.get(2)?)),
                ))
            })?
            .collect::<Result<Vec<(u64, Period)>, _>>()?;
        let mut marked = Vec::new();
        for (gap_id, period) in candidates {
            if let Some((first_seq, last_seq)) = covering_entries(conn, device_id, period, allowed)?
            {
                conn.execute(
                    "INSERT INTO gap_journals (gap_id, first_seq, last_seq, verified_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        to_i64(gap_id),
                        to_i64(first_seq),
                        to_i64(last_seq),
                        to_i64(now)
                    ],
                )?;
                marked.push(gap_id);
            }
        }
        Ok(marked)
    }
}

/// The first and last journal entries that cover `period` without a break longer than `allowed`.
fn covering_entries(
    conn: &Connection,
    device_id: &str,
    period: Period,
    allowed: u64,
) -> Result<Option<(u64, u64)>, DbError> {
    let entries = conn
        .prepare(
            "SELECT seq, ts FROM journal_entries
             WHERE device_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY seq",
        )?
        .query_map(
            params![
                device_id,
                to_i64(period.0.saturating_sub(allowed)),
                to_i64(period.1.saturating_add(allowed)),
            ],
            |r| Ok((from_i64(r.get(0)?), from_i64(r.get(1)?))),
        )?
        .collect::<Result<Vec<(u64, u64)>, _>>()?;
    let (Some(&(first_seq, first_ts)), Some(&(last_seq, last_ts))) =
        (entries.first(), entries.last())
    else {
        return Ok(None);
    };
    let unbroken = entries.windows(2).all(|pair| {
        let ((seq, ts), (next_seq, next_ts)) = (pair[0], pair[1]);
        next_seq == seq + 1 && next_ts >= ts && next_ts - ts <= allowed
    });
    let reaches =
        first_ts <= period.0.saturating_add(allowed) && last_ts.saturating_add(allowed) >= period.1;
    Ok((unbroken && reaches).then_some((first_seq, last_seq)))
}
