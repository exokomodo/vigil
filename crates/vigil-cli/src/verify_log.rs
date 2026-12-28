//! `vigilctl verify-log`: check a server database against a checkpoint that was kept elsewhere.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, types::FromSqlError};
use serde::Serialize;
use vigil_core::{
    ChainLink, ChainStart, ChainVerifier, LogCheckpoint, LogRemoval, LogRow, ServerPublicKey,
    SignedLogCheckpoint, utc_date_text, verify_log_checkpoint,
};

const ENTRIES_SQL: &str = "
    SELECT chain_number, prev_hash, entry_hash, 'audit_log',
           id, actor_type, actor_id, action, target_id, details_json, created_at, NULL
    FROM audit_log WHERE chain_number IS NOT NULL
    UNION ALL
    SELECT chain_number, prev_hash, entry_hash, 'tamper_events',
           id, device_id, severity, kind, metadata_json, seq, event_ts, received_at
    FROM tamper_events WHERE chain_number IS NOT NULL";

/// The entries whose row a deletion removed. A database from before that has no such table.
const REMOVED_SQL: &str = "
    UNION ALL
    SELECT chain_number, prev_hash, entry_hash, 'removed_log_entries',
           NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
    FROM removed_log_entries";

#[derive(Debug, Serialize)]
struct VerifyLogSummary {
    valid: bool,
    result: String,
    chain_id: String,
    checkpoint_signed_at: u64,
    entries_covered_by_checkpoint: u64,
    entries_after_checkpoint: u64,
    older_audit_rows_not_covered: u64,
    older_event_rows_not_covered: u64,
    removed_entries: u64,
    removed_entries_covered_by_checkpoint: u64,
    removed_older_audit_rows: u64,
    removed_older_event_rows: u64,
    deletions: Vec<LogRemoval>,
}

struct RecordedChain {
    start: ChainStart,
    entries: u64,
    head_hash: String,
}

pub fn run(db: &Path, checkpoint: &Path, server_key: &str) -> Result<(), String> {
    let key = load_server_key(server_key)?;
    let held = load_checkpoint(checkpoint, &key)?;
    let summary = verify(db, held, &key)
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

fn verify(
    db: &Path,
    held: LogCheckpoint,
    key: &ServerPublicKey,
) -> Result<VerifyLogSummary, String> {
    let mut conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let recorded = read_chain(&tx)?;
    let checkpoint_signed_at = held.signed_at;
    let mut verifier = ChainVerifier::new(&recorded.start, held).map_err(|e| e.to_string())?;

    if let Some(latest) = read_latest_checkpoint(&tx, key)? {
        verifier = verifier.with_latest_checkpoint(latest);
    }

    let has_removed = tx
        .table_exists(None, "removed_log_entries")
        .map_err(|e| e.to_string())?;
    let removed_sql = if has_removed { REMOVED_SQL } else { "" };
    let mut entries = tx
        .prepare(&format!("{ENTRIES_SQL}{removed_sql} ORDER BY 1"))
        .map_err(|e| e.to_string())?;
    let mut rows = entries.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let (link, content) =
            read_entry(row).map_err(|e| format!("an entry cannot be read as written: {e}"))?;
        match content {
            Some(content) => verifier.push(&link, &content),
            None => verifier.push_removed(&link),
        }
        .map_err(|e| e.to_string())?;
    }
    let report = verifier
        .finish(recorded.entries, &recorded.head_hash)
        .map_err(|e| e.to_string())?;
    let removed_older_audit_rows = sum(&report.removals, |r| r.older_audit_rows)?;
    let removed_older_event_rows = sum(&report.removals, |r| r.older_event_rows)?;
    let older_audit_rows_not_covered = check_older_rows(
        "audit_log",
        recorded.start.older_audit_rows,
        removed_older_audit_rows,
        tx.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE chain_number IS NULL",
            [],
            |r| unsigned(r, 0),
        ),
    )?;
    let older_event_rows_not_covered = check_older_rows(
        "tamper_events",
        recorded.start.older_event_rows,
        removed_older_event_rows,
        tx.query_row(
            "SELECT COUNT(*) FROM tamper_events WHERE chain_number IS NULL",
            [],
            |r| unsigned(r, 0),
        ),
    )?;

    let removed_entries = sum(&report.removals, |r| r.entries)?;
    Ok(VerifyLogSummary {
        valid: true,
        result: result_text(
            removed_entries + removed_older_audit_rows + removed_older_event_rows,
            &report.removals,
        ),
        chain_id: recorded.start.chain_id,
        checkpoint_signed_at,
        entries_covered_by_checkpoint: report.entries_covered,
        entries_after_checkpoint: report.entries_after_checkpoint,
        older_audit_rows_not_covered,
        older_event_rows_not_covered,
        removed_entries,
        removed_entries_covered_by_checkpoint: report.removed_covered,
        removed_older_audit_rows,
        removed_older_event_rows,
        deletions: report.removals,
    })
}

/// What a person should know first. A log with removed entries never reads like a complete one.
fn result_text(removed: u64, deletions: &[LogRemoval]) -> String {
    let (Some(first), Some(last)) = (deletions.first(), deletions.last()) else {
        return "No entry is missing, and no deletion is listed.".to_owned();
    };
    let day = |removal: &LogRemoval| {
        u64::try_from(removal.removed_at).map_or_else(
            |_| "an unknown date".to_owned(),
            |at| utc_date_text(at).chars().take(10).collect(),
        )
    };
    let (first, last) = (day(first), day(last));
    let when = if first == last {
        format!("on {first}")
    } else {
        format!("from {first} to {last}")
    };
    let entries = if removed == 1 {
        "1 entry was".to_owned()
    } else {
        format!("{removed} entries were")
    };
    let count = deletions.len();
    let plural = if count == 1 { "" } else { "s" };
    let mut text = format!(
        "THE LOG IS NOT COMPLETE: {entries} removed by {count} deletion{plural}, {when}. \
         Nothing here shows what they said."
    );
    let newer = deletions
        .iter()
        .filter(|removal| !removal.covered_by_checkpoint)
        .count();
    if newer > 0 {
        let verb = if newer == 1 { "is" } else { "are" };
        let _ = write!(
            text,
            " {newer} of the deletions {verb} newer than your checkpoint, which does not vouch for that. \
             Ask the allies whether they were told."
        );
    }
    text
}

/// Add up a number of each deletion. The counts of older rows are only as true as the log is.
fn sum(deletions: &[LogRemoval], count: impl Fn(&LogRemoval) -> u64) -> Result<u64, String> {
    deletions
        .iter()
        .try_fold(0_u64, |total, removal| total.checked_add(count(removal)))
        .filter(|total| i64::try_from(*total).is_ok())
        .ok_or_else(|| "the deletions list more entries than a log can have".to_owned())
}

/// The latest checkpoint in the database, if `key` signed it. Without one, a deletion that is newer than
/// the checkpoint that was kept is refused.
fn read_latest_checkpoint(
    conn: &Connection,
    key: &ServerPublicKey,
) -> Result<Option<LogCheckpoint>, String> {
    let signed = conn
        .query_row(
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
        .map_err(|e| format!("its latest checkpoint cannot be read: {e}"))?;
    Ok(signed.and_then(|signed| verify_log_checkpoint(&signed, key).ok()))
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

/// The place of an entry and its content, or `None` as the content of a removed one.
fn read_entry<'a>(row: &'a Row<'_>) -> rusqlite::Result<(ChainLink, Option<LogRow<'a>>)> {
    let text = |i: usize| Ok::<&'a str, rusqlite::Error>(row.get_ref(i)?.as_str()?);
    let link = ChainLink {
        number: unsigned(row, 0)?,
        prev_hash: row.get(1)?,
        entry_hash: row.get(2)?,
    };
    let content = match text(3)? {
        "removed_log_entries" => return Ok((link, None)),
        "audit_log" => LogRow::AuditLog {
            id: row.get(4)?,
            actor_type: text(5)?,
            actor_id: text(6)?,
            action: text(7)?,
            target_id: row.get_ref(8)?.as_str_or_null()?,
            details_json: text(9)?,
            created_at: row.get(10)?,
        },
        _ => LogRow::TamperEvents {
            id: text(4)?,
            device_id: text(5)?,
            severity: text(6)?,
            kind: text(7)?,
            metadata_json: text(8)?,
            seq: row.get(9)?,
            event_ts: row.get(10)?,
            received_at: row.get(11)?,
        },
    };
    Ok((link, Some(content)))
}

fn unsigned(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| FromSqlError::OutOfRange(value).into())
}

/// Compare the rows outside the chain with their number at its start, less the ones that deletions list.
/// Returns how many are there.
fn check_older_rows(
    table: &str,
    recorded: u64,
    removed: u64,
    found: rusqlite::Result<u64>,
) -> Result<u64, String> {
    let found = found.map_err(|e| e.to_string())?;
    if recorded.checked_sub(removed) == Some(found) {
        return Ok(found);
    }
    let listed = if removed == 0 {
        String::new()
    } else {
        format!(", and deletions list {removed} of them")
    };
    Err(format!(
        "{table} has {found} rows outside the chain, but it had {recorded} when the chain started{listed}"
    ))
}
