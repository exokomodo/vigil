//! `vigilctl verify-log`: check a server database against a checkpoint that was kept elsewhere.

use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, Row, types::FromSqlError};
use serde::Serialize;
use vigil_core::{
    ChainLink, ChainStart, ChainVerifier, LogCheckpoint, LogRow, ServerPublicKey,
    SignedLogCheckpoint, verify_log_checkpoint,
};

const ENTRIES_SQL: &str = "
    SELECT chain_number, prev_hash, entry_hash, 'audit_log',
           id, actor_type, actor_id, action, target_id, details_json, created_at, NULL
    FROM audit_log WHERE chain_number IS NOT NULL
    UNION ALL
    SELECT chain_number, prev_hash, entry_hash, 'tamper_events',
           id, device_id, severity, kind, metadata_json, seq, event_ts, received_at
    FROM tamper_events WHERE chain_number IS NOT NULL
    ORDER BY 1";

#[derive(Debug, Serialize)]
struct VerifyLogSummary {
    valid: bool,
    chain_id: String,
    checkpoint_signed_at: u64,
    entries_covered_by_checkpoint: u64,
    entries_after_checkpoint: u64,
    older_audit_rows_not_covered: u64,
    older_event_rows_not_covered: u64,
}

struct RecordedChain {
    start: ChainStart,
    entries: u64,
    head_hash: String,
}

pub fn run(db: &Path, checkpoint: &Path, server_key: &str) -> Result<(), String> {
    let held = load_checkpoint(checkpoint, &load_server_key(server_key)?)?;
    let summary = verify(db, held)
        .map_err(|e| format!("log verification failed for {}: {e}", db.display()))?;
    let rendered = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to format verification output: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn load_server_key(arg: &str) -> Result<ServerPublicKey, String> {
    let path = Path::new(arg);
    let text = if path.is_file() {
        fs::read_to_string(path)
            .map_err(|e| format!("failed to read server key file {}: {e}", path.display()))?
    } else {
        arg.to_owned()
    };
    ServerPublicKey::from_base64url(&text).map_err(|e| format!("invalid server public key: {e}"))
}

fn load_checkpoint(path: &Path, key: &ServerPublicKey) -> Result<LogCheckpoint, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read checkpoint {}: {e}", path.display()))?;
    let signed: SignedLogCheckpoint =
        serde_json::from_str(&text).map_err(|e| format!("invalid checkpoint JSON: {e}"))?;
    verify_log_checkpoint(&signed, key).map_err(|e| e.to_string())
}

fn verify(db: &Path, held: LogCheckpoint) -> Result<VerifyLogSummary, String> {
    let mut conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let recorded = read_chain(&tx)?;
    let checkpoint_signed_at = held.signed_at;
    let mut verifier = ChainVerifier::new(&recorded.start, held).map_err(|e| e.to_string())?;

    let mut entries = tx.prepare(ENTRIES_SQL).map_err(|e| e.to_string())?;
    let mut rows = entries.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let (link, content) =
            read_entry(row).map_err(|e| format!("an entry cannot be read as written: {e}"))?;
        verifier.push(&link, &content).map_err(|e| e.to_string())?;
    }
    let report = verifier
        .finish(recorded.entries, &recorded.head_hash)
        .map_err(|e| e.to_string())?;
    check_older_rows(
        "audit_log",
        recorded.start.older_audit_rows,
        tx.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE chain_number IS NULL",
            [],
            |r| unsigned(r, 0),
        ),
    )?;
    check_older_rows(
        "tamper_events",
        recorded.start.older_event_rows,
        tx.query_row(
            "SELECT COUNT(*) FROM tamper_events WHERE chain_number IS NULL",
            [],
            |r| unsigned(r, 0),
        ),
    )?;

    Ok(VerifyLogSummary {
        valid: true,
        chain_id: recorded.start.chain_id,
        checkpoint_signed_at,
        entries_covered_by_checkpoint: report.entries_covered,
        entries_after_checkpoint: report.entries_after_checkpoint,
        older_audit_rows_not_covered: recorded.start.older_audit_rows,
        older_event_rows_not_covered: recorded.start.older_event_rows,
    })
}

fn read_chain(conn: &Connection) -> Result<RecordedChain, String> {
    conn.query_row(
        "SELECT chain_id, older_audit_rows, older_event_rows, entries, head_hash
         FROM log_chain WHERE id = 1",
        [],
        |r| {
            Ok(RecordedChain {
                start: ChainStart {
                    chain_id: r.get(0)?,
                    older_audit_rows: unsigned(r, 1)?,
                    older_event_rows: unsigned(r, 2)?,
                },
                entries: unsigned(r, 3)?,
                head_hash: r.get(4)?,
            })
        },
    )
    .map_err(|e| format!("it holds no readable log chain: {e}"))
}

fn read_entry<'a>(row: &'a Row<'_>) -> rusqlite::Result<(ChainLink, LogRow<'a>)> {
    let text = |i: usize| Ok::<&'a str, rusqlite::Error>(row.get_ref(i)?.as_str()?);
    let link = ChainLink {
        number: unsigned(row, 0)?,
        prev_hash: row.get(1)?,
        entry_hash: row.get(2)?,
    };
    let content = if text(3)? == "audit_log" {
        LogRow::AuditLog {
            id: row.get(4)?,
            actor_type: text(5)?,
            actor_id: text(6)?,
            action: text(7)?,
            target_id: row.get_ref(8)?.as_str_or_null()?,
            details_json: text(9)?,
            created_at: row.get(10)?,
        }
    } else {
        LogRow::TamperEvents {
            id: text(4)?,
            device_id: text(5)?,
            severity: text(6)?,
            kind: text(7)?,
            metadata_json: text(8)?,
            seq: row.get(9)?,
            event_ts: row.get(10)?,
            received_at: row.get(11)?,
        }
    };
    Ok((link, content))
}

fn unsigned(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| FromSqlError::OutOfRange(value).into())
}

fn check_older_rows(
    table: &str,
    recorded: u64,
    found: rusqlite::Result<u64>,
) -> Result<(), String> {
    let found = found.map_err(|e| e.to_string())?;
    if found == recorded {
        return Ok(());
    }
    Err(format!(
        "{table} has {found} rows outside the chain, but it had {recorded} when the chain started"
    ))
}
