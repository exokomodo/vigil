//! The hash chain over `audit_log` and `tamper_events`, and its signed checkpoints.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use uuid::Uuid;
use vigil_core::{
    ChainLink, ChainStart, LogCheckpoint, LogRow, ServerKeypair, SignedLogCheckpoint,
    sign_log_checkpoint, verify_log_checkpoint,
};

use super::{Database, DbError, TamperEventRecord, audit_details, from_i64, to_i64};

/// Seconds between signed checkpoints of a log that is growing.
pub const CHECKPOINT_INTERVAL_SECS: u64 = 3_600;

/// The place in the chain of each entry whose row a deletion removed. `vigilctl verify-log` reads it, and
/// only `take_out_of_log` in [`super::record_deletion`] writes it.
///
/// It does not say which table the row was in, because the gaps in the chain do not say that either.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS removed_log_entries (
        chain_number  INTEGER PRIMARY KEY,
        prev_hash     TEXT NOT NULL,
        entry_hash    TEXT NOT NULL
    );";

/// A row to add to `audit_log`.
pub(super) struct NewAuditEntry<'a> {
    /// The organization the entry is about, or `None` for the server itself. The chain does not cover it.
    pub(super) organization_id: Option<&'a str>,
    pub(super) actor_type: &'a str,
    pub(super) actor_id: &'a str,
    pub(super) action: &'a str,
    pub(super) target_id: Option<&'a str>,
    pub(super) details_json: &'a str,
    pub(super) created_at: i64,
}

struct Head {
    chain_id: String,
    entries: u64,
    hash: String,
}

impl Database {
    /// The latest signed checkpoint of the log, or `None` if none was signed yet.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn latest_log_checkpoint(&self) -> Result<Option<SignedLogCheckpoint>, DbError> {
        read_checkpoint(&self.conn.lock().expect("db lock"))
    }

    /// Sign the head of the log if it is time to: the log has entries and no checkpoint of this key
    /// exists, or it has grown and the latest one is [`CHECKPOINT_INTERVAL_SECS`] old. Returns whether
    /// it was signed.
    ///
    /// The log is flushed to disk before the checkpoint can be read, so a power failure never leaves
    /// the log shorter than a checkpoint that was given out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure, in which case the previous checkpoint stays.
    #[allow(clippy::missing_panics_doc)]
    pub fn sign_log_checkpoint_if_due(
        &self,
        keypair: &ServerKeypair,
        now: u64,
    ) -> Result<bool, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        conn.pragma_update(None, "synchronous", "FULL")?;
        let signed = store_checkpoint_if_due(&mut conn, keypair, now);
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        signed
    }
}

fn store_checkpoint_if_due(
    conn: &mut Connection,
    keypair: &ServerKeypair,
    now: u64,
) -> Result<bool, DbError> {
    let tx = conn.transaction()?;
    let head = read_head(&tx)?;
    if head.entries == 0 {
        return Ok(false);
    }
    let latest = read_checkpoint(&tx)?
        .and_then(|signed| verify_log_checkpoint(&signed, keypair.public_key()).ok());
    if latest.is_some_and(|latest| !is_due(&latest, &head, now)) {
        return Ok(false);
    }
    sign_head(&tx, keypair, now)?;
    tx.commit()?;
    Ok(true)
}

/// Sign the log as it is in this transaction.
pub(super) fn sign_head(
    tx: &Transaction<'_>,
    keypair: &ServerKeypair,
    now: u64,
) -> Result<(), DbError> {
    let head = read_head(tx)?;
    let signed = sign_log_checkpoint(
        &LogCheckpoint {
            chain_id: head.chain_id,
            entries: head.entries,
            head_hash: head.hash,
            signed_at: now,
        },
        keypair,
    )?;
    tx.execute(
        "INSERT INTO log_checkpoint (id, payload_jcs, server_pk_b64, signature_ed25519)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
           payload_jcs = excluded.payload_jcs,
           server_pk_b64 = excluded.server_pk_b64,
           signature_ed25519 = excluded.signature_ed25519",
        params![
            signed.payload_jcs,
            signed.server_pk_b64,
            signed.signature_ed25519
        ],
    )?;
    Ok(())
}

fn is_due(latest: &LogCheckpoint, head: &Head, now: u64) -> bool {
    latest.entries != head.entries && now.abs_diff(latest.signed_at) >= CHECKPOINT_INTERVAL_SECS
}

/// Add the chain to a database that has none. Rows that are already there stay outside it, and the
/// start of the chain records how many they are.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS log_chain (
            id                INTEGER PRIMARY KEY CHECK (id = 1),
            chain_id          TEXT NOT NULL,
            older_audit_rows  INTEGER NOT NULL,
            older_event_rows  INTEGER NOT NULL,
            entries           INTEGER NOT NULL,
            head_hash         TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS log_checkpoint (
            id                 INTEGER PRIMARY KEY CHECK (id = 1),
            payload_jcs        TEXT NOT NULL,
            server_pk_b64      TEXT NOT NULL,
            signature_ed25519  TEXT NOT NULL
         );",
    )?;
    if !tx.column_exists(None, "audit_log", "chain_number")? {
        tx.execute_batch(
            "ALTER TABLE audit_log ADD COLUMN chain_number INTEGER;
             ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;
             ALTER TABLE audit_log ADD COLUMN entry_hash TEXT;
             CREATE UNIQUE INDEX idx_audit_log_chain_number ON audit_log (chain_number);
             ALTER TABLE tamper_events ADD COLUMN chain_number INTEGER;
             ALTER TABLE tamper_events ADD COLUMN prev_hash TEXT;
             ALTER TABLE tamper_events ADD COLUMN entry_hash TEXT;
             CREATE UNIQUE INDEX idx_tamper_events_chain_number ON tamper_events (chain_number);",
        )?;
        start_chain(tx)?;
    }
    Ok(())
}

/// Refuse a database whose rows are chained but whose record of the chain is gone.
pub(super) fn check(conn: &Connection) -> Result<(), DbError> {
    if !conn.table_exists(None, "log_chain")? {
        return Err(DbError::LogChainLost);
    }
    read_head(conn).map(drop)
}

fn start_chain(tx: &Transaction<'_>) -> Result<(), DbError> {
    let start = ChainStart {
        chain_id: format!("log_{}", Uuid::new_v4().simple()),
        older_audit_rows: count_rows(tx, "SELECT COUNT(*) FROM audit_log")?,
        older_event_rows: count_rows(tx, "SELECT COUNT(*) FROM tamper_events")?,
    };
    tx.execute(
        "INSERT INTO log_chain
            (id, chain_id, older_audit_rows, older_event_rows, entries, head_hash)
         VALUES (1, ?1, ?2, ?3, 0, ?4)",
        params![
            start.chain_id,
            to_i64(start.older_audit_rows),
            to_i64(start.older_event_rows),
            start.hash()?,
        ],
    )?;
    Ok(())
}

fn count_rows(conn: &Connection, sql: &str) -> Result<u64, DbError> {
    Ok(from_i64(conn.query_row(sql, [], |r| r.get(0))?))
}

fn read_head(conn: &Connection) -> Result<Head, DbError> {
    conn.query_row(
        "SELECT chain_id, entries, head_hash FROM log_chain WHERE id = 1",
        [],
        |r| {
            Ok(Head {
                chain_id: r.get(0)?,
                entries: from_i64(r.get(1)?),
                hash: r.get(2)?,
            })
        },
    )
    .optional()?
    .ok_or(DbError::LogChainLost)
}

fn read_checkpoint(conn: &Connection) -> Result<Option<SignedLogCheckpoint>, DbError> {
    conn.query_row(
        "SELECT payload_jcs, server_pk_b64, signature_ed25519 FROM log_checkpoint WHERE id = 1",
        [],
        |r| {
            Ok(SignedLogCheckpoint {
                payload_jcs: r.get(0)?,
                server_pk_b64: r.get(1)?,
                signature_ed25519: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(DbError::from)
}

fn next_link(tx: &Transaction<'_>, row: &LogRow<'_>) -> Result<ChainLink, DbError> {
    let head = read_head(tx)?;
    Ok(ChainLink::new(head.entries + 1, &head.hash, row)?)
}

fn advance_head(tx: &Transaction<'_>, link: &ChainLink) -> Result<(), DbError> {
    tx.execute(
        "UPDATE log_chain SET entries = ?1, head_hash = ?2 WHERE id = 1",
        params![to_i64(link.number), link.entry_hash],
    )?;
    Ok(())
}

/// Add `entry` to `audit_log` and to the chain.
///
/// The transaction must have taken the write lock when it began, which
/// [`Database::in_transaction`] and [`Connection::transaction`] do here. Two writers would otherwise
/// read the same head.
pub(super) fn append_audit(tx: &Transaction<'_>, entry: &NewAuditEntry<'_>) -> Result<(), DbError> {
    // A development build stops here, so every test that writes an entry checks it. A server in use writes it, because a
    // missing entry would be worse.
    debug_assert!(
        audit_details::are_reviewed(entry.action, entry.details_json),
        "the audit entry {} has details that testdata/audit_details.txt does not list",
        entry.action
    );
    let id: i64 = tx.query_row(
        "SELECT 1 + MAX(
            COALESCE((SELECT MAX(id) FROM audit_log), 0),
            COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'), 0)
         )",
        [],
        |r| r.get(0),
    )?;
    let link = next_link(
        tx,
        &LogRow::AuditLog {
            id,
            actor_type: entry.actor_type,
            actor_id: entry.actor_id,
            action: entry.action,
            target_id: entry.target_id,
            details_json: entry.details_json,
            created_at: entry.created_at,
        },
    )?;
    tx.execute(
        "INSERT INTO audit_log (
            id, actor_type, actor_id, action, target_id, details_json, created_at,
            chain_number, prev_hash, entry_hash, organization_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id,
            entry.actor_type,
            entry.actor_id,
            entry.action,
            entry.target_id,
            entry.details_json,
            entry.created_at,
            to_i64(link.number),
            link.prev_hash,
            link.entry_hash,
            entry.organization_id,
        ],
    )?;
    advance_head(tx, &link)
}

/// Add `evt` to `tamper_events`, under `id`, and to the chain. See [`append_audit`] about the
/// transaction.
pub(super) fn append_event(
    tx: &Transaction<'_>,
    id: &str,
    evt: &TamperEventRecord,
) -> Result<(), DbError> {
    let (seq, event_ts, received_at) = (
        to_i64(evt.seq),
        to_i64(evt.event_ts),
        to_i64(evt.received_at),
    );
    let link = next_link(
        tx,
        &LogRow::TamperEvents {
            id,
            device_id: &evt.device_id,
            seq,
            event_ts,
            received_at,
            severity: &evt.severity,
            kind: &evt.kind,
            metadata_json: &evt.metadata_json,
        },
    )?;
    tx.execute(
        "INSERT INTO tamper_events (
            id, device_id, seq, event_ts, received_at, severity, kind, metadata_json,
            chain_number, prev_hash, entry_hash
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id,
            evt.device_id,
            seq,
            event_ts,
            received_at,
            evt.severity,
            evt.kind,
            evt.metadata_json,
            to_i64(link.number),
            link.prev_hash,
            link.entry_hash,
        ],
    )?;
    advance_head(tx, &link)
}
