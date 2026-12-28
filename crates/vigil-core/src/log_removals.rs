//! Lists of the entries that a deletion removed from the [log chain](crate::log_chain).
//!
//! A list is the details of an audit entry in the same chain, written after the entries it names. Of a
//! removed entry only its [`ChainLink`](crate::ChainLink) stays, so the hashes before and after it still
//! connect. [`ChainVerifier`](crate::ChainVerifier) accepts such an entry only if exactly one list has it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::log_chain::LogRow;

/// What every ID of a deletion starts with. 32 random lowercase hex digits follow.
const DELETION_ID_PREFIX: &str = "del_";

/// Runs of entry numbers: the first and the last of each.
pub(crate) type Runs = Vec<(u64, u64)>;

/// The kind of deletion, which is the action of the audit entry that holds the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalKind {
    /// The record of one person was deleted.
    RecordDeleted,
    /// Entries reached the end of the time for which they are kept.
    EntriesExpired,
}

impl RemovalKind {
    /// The action of the audit entry.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::RecordDeleted => "RECORD_DELETED",
            Self::EntriesExpired => "LOG_ENTRIES_EXPIRED",
        }
    }

    fn from_action(action: &str) -> Option<Self> {
        [Self::RecordDeleted, Self::EntriesExpired]
            .into_iter()
            .find(|kind| kind.action() == action)
    }
}

/// Who started a deletion. It is a role and never an ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalStarter {
    /// The person whose record it was.
    Person,
    /// Whoever runs the server.
    Operator,
    /// Nobody: the time was up.
    Schedule,
}

/// Why the list of a deletion is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemovalListError {
    /// The entry names somebody, or something that is no ID of a deletion.
    #[error("it has to name the system and the random ID of the deletion, and nothing else")]
    Names,
    /// The details are not a list of this format.
    #[error("its details are not in a format that this version knows: {0}")]
    Format(String),
    /// The numbers are not in the one way in which they may be written.
    #[error("its numbers are not ascending runs of entries before it")]
    Numbers,
    /// The count differs from the numbers.
    #[error("it counts {counted} entries, but lists {listed}")]
    Count {
        /// The count in the list.
        counted: u64,
        /// How many numbers the list has.
        listed: u64,
    },
}

/// The entries that one deletion removed, as stored in the details of its audit entry.
///
/// It says how many and which numbers, and nothing about what the entries were. The gaps in the chain show
/// the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalList {
    entries: u64,
    older_audit_rows: u64,
    older_event_rows: u64,
    removed: Vec<(u64, u64)>,
    started_by: RemovalStarter,
}

impl RemovalList {
    /// List the entries with these numbers, and how many rows from before the chain went with them.
    #[must_use]
    pub fn new(
        numbers: &BTreeSet<u64>,
        older_audit_rows: u64,
        older_event_rows: u64,
        started_by: RemovalStarter,
    ) -> Self {
        let mut removed = Runs::new();
        for number in numbers {
            push_run(&mut removed, (*number, *number));
        }
        Self {
            entries: numbers.len() as u64,
            older_audit_rows,
            older_event_rows,
            removed,
            started_by,
        }
    }

    fn check(&self, own_number: u64) -> Result<(), RemovalListError> {
        // The first number may be 1. Each later run leaves at least one entry out before it, or it would be
        // part of the run before.
        let mut lowest = 1;
        let mut listed = 0;
        for &(first, last) in &self.removed {
            if first < lowest || last < first || last >= own_number {
                return Err(RemovalListError::Numbers);
            }
            listed += last - first + 1;
            lowest = last + 2;
        }
        if self.entries != listed {
            return Err(RemovalListError::Count {
                counted: self.entries,
                listed,
            });
        }
        Ok(())
    }
}

/// One deletion that a verified log lists. It names nobody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogRemoval {
    /// Random ID of the deletion.
    pub deletion_id: String,
    /// What kind of deletion it was.
    pub kind: RemovalKind,
    /// Who started it.
    pub started_by: RemovalStarter,
    /// When the server recorded it.
    pub removed_at: i64,
    /// Number of the entry that holds the list.
    pub listed_in_entry: u64,
    /// Whether the checkpoint that somebody kept covers that entry.
    pub covered_by_checkpoint: bool,
    /// How many entries of the chain it removed.
    pub entries: u64,
    /// How many rows of `audit_log` from before the chain it removed.
    pub older_audit_rows: u64,
    /// How many rows of `tamper_events` from before the chain it removed.
    pub older_event_rows: u64,
}

/// Read the list in entry `number`, or `None` if the entry is not about a deletion.
pub(crate) fn read_list(
    number: u64,
    row: &LogRow<'_>,
) -> Result<Option<(LogRemoval, Runs)>, RemovalListError> {
    let LogRow::AuditLog {
        actor_type,
        action,
        target_id,
        details_json,
        created_at,
        ..
    } = *row
    else {
        return Ok(None);
    };
    let Some(kind) = RemovalKind::from_action(action) else {
        return Ok(None);
    };
    let deletion_id = target_id
        .filter(|id| actor_type == "system" && is_deletion_id(id))
        .ok_or(RemovalListError::Names)?;
    let list: RemovalList = serde_json::from_str(details_json)
        .map_err(|err| RemovalListError::Format(err.to_string()))?;
    list.check(number)?;
    let removal = LogRemoval {
        deletion_id: deletion_id.to_owned(),
        kind,
        started_by: list.started_by,
        removed_at: created_at,
        listed_in_entry: number,
        covered_by_checkpoint: false,
        entries: list.entries,
        older_audit_rows: list.older_audit_rows,
        older_event_rows: list.older_event_rows,
    };
    Ok(Some((removal, list.removed)))
}

fn is_deletion_id(id: &str) -> bool {
    id.strip_prefix(DELETION_ID_PREFIX).is_some_and(|digits| {
        digits.len() == 32
            && digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Add `run` to ascending `runs`, as part of the last one if it follows it directly.
pub(crate) fn push_run(runs: &mut Runs, run: (u64, u64)) {
    match runs.last_mut() {
        Some(last) if last.1 + 1 == run.0 => last.1 = run.1,
        _ => runs.push(run),
    }
}

/// The lowest number that only one of the two has, and whether it is `right`. Both are ascending runs
/// that do not touch.
pub(crate) fn first_difference(left: &[(u64, u64)], right: &[(u64, u64)]) -> Option<(u64, bool)> {
    let at = (0..left.len().max(right.len())).find(|&i| left.get(i) != right.get(i))?;
    Some(match (left.get(at), right.get(at)) {
        (Some(l), Some(r)) if l.0 == r.0 => (l.1.min(r.1) + 1, r.1 > l.1),
        (Some(l), Some(r)) => (l.0.min(r.0), r.0 < l.0),
        (Some(l), None) => (l.0, false),
        (None, r) => (r?.0, true),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "del_0123456789abcdef0123456789abcdef";
    const DETAILS: &str = r#"{"entries":4,"older_audit_rows":2,"older_event_rows":1,"removed":[[1,1],[3,5]],"started_by":"person"}"#;

    fn row<'a>(
        actor_type: &'a str,
        action: &'a str,
        target_id: Option<&'a str>,
        details_json: &'a str,
    ) -> LogRow<'a> {
        LogRow::AuditLog {
            id: 9,
            actor_type,
            actor_id: "test",
            action,
            target_id,
            details_json,
            created_at: 7,
        }
    }

    fn read(details: &str) -> Result<Option<(LogRemoval, Runs)>, RemovalListError> {
        read_list(6, &row("system", "RECORD_DELETED", Some(ID), details))
    }

    #[test]
    fn the_format_of_a_list_is_stable() {
        let list = RemovalList::new(&BTreeSet::from([5, 1, 3, 4]), 2, 1, RemovalStarter::Person);
        assert_eq!(
            crate::jcs::to_canonical_string(&list).expect("canonical"),
            DETAILS
        );
        let (removal, runs) = read(DETAILS).expect("valid").expect("a list");
        assert_eq!(runs, [(1, 1), (3, 5)]);
        assert_eq!(
            removal,
            LogRemoval {
                deletion_id: ID.to_owned(),
                kind: RemovalKind::RecordDeleted,
                started_by: RemovalStarter::Person,
                removed_at: 7,
                listed_in_entry: 6,
                covered_by_checkpoint: false,
                entries: 4,
                older_audit_rows: 2,
                older_event_rows: 1,
            }
        );
        let expired = row("system", "LOG_ENTRIES_EXPIRED", Some(ID), DETAILS);
        let (removal, _) = read_list(6, &expired).expect("valid").expect("a list");
        assert_eq!(removal.kind, RemovalKind::EntriesExpired);
    }

    #[test]
    fn only_an_audit_entry_about_a_deletion_is_a_list() {
        let other = row("system", "RECORD_VIEWED", Some(ID), DETAILS);
        assert_eq!(read_list(6, &other), Ok(None));
        let event = LogRow::TamperEvents {
            id: ID,
            device_id: "system",
            seq: 1,
            event_ts: 1,
            received_at: 1,
            severity: "INFO",
            kind: "RECORD_DELETED",
            metadata_json: DETAILS,
        };
        assert_eq!(read_list(6, &event), Ok(None));
    }

    #[test]
    fn a_list_that_names_somebody_is_refused() {
        for (actor_type, target_id) in [
            ("user", Some(ID)),
            ("system", None),
            ("system", Some("usr_sam")),
            ("system", Some("del_sam")),
            ("system", Some("del_0123456789ABCDEF0123456789abcdef")),
        ] {
            let entry = row(actor_type, "RECORD_DELETED", target_id, DETAILS);
            assert_eq!(read_list(6, &entry), Err(RemovalListError::Names));
        }
    }

    #[test]
    fn a_list_in_another_format_is_refused() {
        for details in [
            "{}".to_owned(),
            "[]".to_owned(),
            DETAILS.replace("person", "usr_sam"),
            DETAILS.replace("[3,5]", "[3,5,6]"),
            DETAILS.replace("[3,5]", "[-3,5]"),
            DETAILS.replace(r#""entries":4"#, r#""entries":4,"kinds":1"#),
            DETAILS.replace(r#""entries":4"#, r#""entries":4,"entries":4"#),
        ] {
            assert!(matches!(read(&details), Err(RemovalListError::Format(_))));
        }
    }

    #[test]
    fn numbers_that_are_not_ascending_runs_before_the_list_are_refused() {
        for runs in [
            "[0,1],[3,5]",
            "[3,5],[1,1]",
            "[1,1],[5,3]",
            "[1,3],[3,3]",
            "[1,1],[2,4]",
            "[1,1],[4,6]",
            "[1,1],[3,18446744073709551615]",
        ] {
            assert_eq!(
                read(&DETAILS.replace("[1,1],[3,5]", runs)),
                Err(RemovalListError::Numbers)
            );
        }
    }

    #[test]
    fn a_count_that_does_not_fit_is_refused() {
        for counted in [0, 3, 5] {
            assert_eq!(
                read(&DETAILS.replace(r#""entries":4"#, &format!(r#""entries":{counted}"#))),
                Err(RemovalListError::Count { counted, listed: 4 })
            );
        }
    }

    #[test]
    fn the_first_difference_is_the_lowest_number_that_one_side_lacks() {
        let runs = [(2, 4), (7, 7)];
        assert_eq!(first_difference(&runs, &runs), None);
        for (other, number) in [
            (&[(2, 4)][..], 7),
            (&[(2, 3), (7, 7)][..], 4),
            (&[(3, 4), (7, 7)][..], 2),
            (&[(7, 7)][..], 2),
            (&[][..], 2),
        ] {
            assert_eq!(first_difference(&runs, other), Some((number, false)));
            assert_eq!(first_difference(other, &runs), Some((number, true)));
        }
    }
}
