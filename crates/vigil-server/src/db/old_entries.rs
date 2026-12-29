//! Deleting events, check-ins, answered requests and suggestions, and log entries whose time is over.

use std::collections::BTreeSet;

use rusqlite::params;
use uuid::Uuid;
use vigil_core::{RemovalKind, RemovalStarter, ServerKeypair, TamperEventKind};

use super::holds::EndedRows;
use super::kept_times::{EntryKind, KeptData};
use super::pauses::{HEARTBEAT_BEFORE_EVENT, LONGEST_OFFLINE_PAUSE_SECS};
use super::record_deletion::{ENTRIES, take_out_of_log};
use super::{Database, DbError, WriteTransaction, log_chain, to_i64};
use crate::end_dates::SECS_PER_DAY;

/// The kinds with which a device says how something stands. The latest of each line is shown as the state of the device,
/// so it is no old entry while the device is enrolled.
pub(super) const STATE_REPORTS: [[TamperEventKind; 2]; 5] = [
    [
        TamperEventKind::BrowserNotCovered,
        TamperEventKind::BrowsersCovered,
    ],
    [
        TamperEventKind::CategoryNotBlocked,
        TamperEventKind::CategoriesChecked,
    ],
    [
        TamperEventKind::AppLimitNotEnforced,
        TamperEventKind::AppLimitsEnforced,
    ],
    [
        TamperEventKind::UnnamedConnections,
        TamperEventKind::UnnamedConnections,
    ],
    [TamperEventKind::AppNotBlocked, TamperEventKind::AppsBlocked],
];

/// Entries of the log that stay as long as the record: releases and who may give them, who is an ally and in which role,
/// whose sign-in was turned off, who runs the server, and everything about end dates, holds and deletions.
const STAY_IN_LOG: [&str; 19] = [
    "RECORD_DELETED",
    "RECORD_DELETION_*",
    "HIDDEN_RECORD_DELETION_*",
    "ALLY_DELETION_*",
    "ALLY_ACCOUNT_DELETED",
    "LOG_ENTRIES_EXPIRED",
    "END_DATE_*",
    "HOLD_*",
    "HIDDEN_HOLD_*",
    "UNENROLL_QUORUM_*",
    "CLEAN_UNENROLL*",
    "KEY_HOLDER_CHANGE_*",
    "RELEASE_KEYS_REPORTED",
    "SOLO_EXIT_*",
    "MODERATOR_ASSIGNED",
    "MODERATOR_SIGN_IN_TURNED_*",
    "OPERATOR_CREATED",
    "OPERATOR_REMOVED",
    "SERVER_KEYS_REPLACED",
];

const CHECK_INS: EndedRows<'_> = EndedRows::of("check_ins", "user_id", "created_at < ?1");

/// It has to go first, because it refers to the check-in.
const CHECK_IN_ASKS: EndedRows<'_> = EndedRows {
    from: "check_in_asks JOIN check_ins c ON c.id = check_in_asks.check_in_id",
    table: "check_in_asks",
    person: "c.user_id",
    condition: "c.created_at < ?1",
};

/// One that waits for an answer stays, and so does one whose approval still runs.
const ACCESS_REQUESTS: EndedRows<'_> = EndedRows::of(
    "access_requests",
    "user_id",
    "status <> 'pending' AND COALESCE(resolved_at, created_at) < ?1
       AND NOT EXISTS (SELECT 1 FROM unlock_grants g
                        WHERE g.id = access_requests.grant_id AND g.expires_at >= ?1)",
);

const SUGGESTIONS: EndedRows<'_> = EndedRows::of(
    "block_suggestions",
    "user_id",
    "status <> 'open' AND COALESCE(answered_at, created_at) < ?1",
);

/// Which events end. Left are, although they are older:
/// - the latest report about each state of an enrolled device;
/// - one event of an enrolled device that never sent a heartbeat, or it would look as if nothing ever arrived from it;
/// - a use of an offline code whose pause can be in a silent period, because that period stays and says so.
fn ended_events() -> String {
    let latest = STATE_REPORTS
        .map(|[one, other]| {
            format!(
                "AND tamper_events.rowid NOT IN (
                     SELECT MAX(e.rowid) FROM tamper_events e JOIN devices d ON d.id = e.device_id
                      WHERE d.unenrolled_at IS NULL AND e.kind IN ('{}', '{}') GROUP BY e.device_id)",
                one.as_str(),
                other.as_str()
            )
        })
        .join(" ");
    format!(
        "received_at < ?1 {latest}
         AND tamper_events.rowid NOT IN (
             SELECT MAX(e.rowid) FROM tamper_events e JOIN devices d ON d.id = e.device_id
              WHERE d.unenrolled_at IS NULL AND d.last_heartbeat_at IS NULL AND e.kind <> 'CRITICAL_DEADMAN'
              GROUP BY e.device_id)
         AND tamper_events.id NOT IN (
             SELECT e.id FROM tamper_events e JOIN gaps g ON g.device_id = e.device_id
              WHERE e.kind = 'OFFLINE_UNLOCK_USED'
                AND g.started_at < e.received_at + {LONGEST_OFFLINE_PAUSE_SECS}
                AND (g.ended_at IS NULL OR g.ended_at > COALESCE(
                    (SELECT h.received_at FROM heartbeats h {HEARTBEAT_BEFORE_EVENT}), 0)))"
    )
}

fn ended_log_entries() -> String {
    let stay = STAY_IN_LOG
        .map(|action| format!("AND action NOT GLOB '{action}'"))
        .join(" ");
    format!("created_at < ?1 {stay}")
}

/// The allies of the person ?2, and those whose account was deleted, which ends their assignment.
const ALLIES: &str = "SELECT moderator_id FROM moderator_assignments WHERE user_id = ?2
                      UNION SELECT moderator_id FROM ally_deletion_people WHERE user_id = ?2";

impl WriteTransaction<'_> {
    /// Copy the entries of the log that end and that a hold keeps to `kept_rows`: those about the person, and those by or
    /// about their allies, such as sign-ins.
    fn keep_held_log_entries(&self, condition: &str, cutoff: i64, now: u64) -> Result<(), DbError> {
        let people = self
            .0
            .prepare("SELECT id FROM users")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        // `ENTRIES` has the person as ?1, and `condition` the cutoff.
        let entries = ENTRIES.replace("?1", "?2");
        for user_id in people {
            if self.may_delete_data_of(&user_id, now)? {
                continue;
            }
            let columns = self.columns_as_json("audit_log")?;
            self.0.execute(
                &format!(
                    "INSERT INTO kept_rows (user_id, source, row_json, kept_at)
                     SELECT ?2, 'audit_log', json_object({columns}), ?3 FROM audit_log
                      WHERE ({condition})
                        AND (id IN (SELECT id FROM ({entries}))
                          OR (actor_type = 'moderator' AND actor_id IN ({ALLIES}))
                          OR target_id IN ({ALLIES})
                          OR target_id IN (
                                 SELECT c.id FROM alert_channels c JOIN moderator_assignments a
                                     ON a.moderator_id = c.moderator_id WHERE a.user_id = ?2))"
                ),
                params![cutoff, user_id, to_i64(now)],
            )?;
        }
        Ok(())
    }

    fn ended_in_log(
        &self,
        table: &str,
        condition: &str,
        cutoff: i64,
    ) -> Result<Vec<super::record_deletion::LoggedRow>, DbError> {
        Ok(self
            .0
            .prepare(&format!(
                "SELECT id, chain_number FROM {table} WHERE {condition}"
            ))?
            .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    fn end_rows(
        &self,
        rows: &EndedRows<'_>,
        cutoff: i64,
        now: u64,
    ) -> Result<BTreeSet<String>, DbError> {
        let people = self.keep_held_rows(rows, cutoff, now)?;
        let (table, from, condition) = (rows.table, rows.from, rows.condition);
        self.0.execute(
            &format!("DELETE FROM {table} WHERE rowid IN (SELECT {table}.rowid FROM {from} WHERE {condition})"),
            [cutoff],
        )?;
        Ok(people)
    }
}

impl Database {
    /// End the events, check-ins, answered requests and suggestions, and log entries from before `cutoff`, and note that
    /// for each person. They are deleted, or kept apart while a [hold](crate::holds) is on. Returns whether it was time:
    /// that is once a day, so that the log gets one entry a day with the numbers of those that went.
    ///
    /// All of it is one transaction, with a checkpoint of the log. The entries of the log go before the requests, because a
    /// request says about whom an entry is.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing is deleted then.
    pub fn delete_entries_before(
        &self,
        cutoff: u64,
        keypair: &ServerKeypair,
        now: u64,
    ) -> Result<bool, DbError> {
        let (events, log_entries) = (ended_events(), ended_log_entries());
        self.in_flushed_transaction(|tx| {
            let last = tx.last_cutoff(KeptData::Entries)?;
            if last.is_some_and(|last| cutoff < last.saturating_add(SECS_PER_DAY)) {
                return Ok(false);
            }
            let until = to_i64(cutoff);
            let of_device =
                "(SELECT d.user_id FROM devices d WHERE d.id = tamper_events.device_id)";
            let with_events = tx.keep_held_rows(
                &EndedRows::of("tamper_events", of_device, &events),
                until,
                now,
            )?;
            tx.keep_held_log_entries(&log_entries, until, now)?;
            let audit_rows = tx.ended_in_log("audit_log", &log_entries, until)?;
            let event_rows = tx.ended_in_log("tamper_events", &events, until)?;
            tx.note_deleted(&with_events, EntryKind::Events, cutoff)?;
            if !audit_rows.is_empty() {
                // The entries are not only about one person, and which of them were stays unsaid.
                let everybody =
                    tx.0.prepare("SELECT id FROM users WHERE created_at < ?1")?
                        .query_map([until], |r| r.get(0))?
                        .collect::<Result<BTreeSet<String>, _>>()?;
                tx.note_deleted(&everybody, EntryKind::LogEntries, cutoff)?;
            }
            if !(audit_rows.is_empty() && event_rows.is_empty()) {
                let removed =
                    take_out_of_log(&tx.0, &audit_rows, &event_rows, RemovalStarter::Schedule)?;
                tx.append_audit_log(
                    "system",
                    "vigil-server",
                    RemovalKind::EntriesExpired.action(),
                    Some(&format!("del_{}", Uuid::new_v4().simple())),
                    &serde_json::to_value(&removed)?,
                    now,
                )?;
                // `verify-log` accepts the list only if a checkpoint covers it.
                log_chain::sign_head(&tx.0, keypair, now)?;
            }
            tx.end_rows(&CHECK_IN_ASKS, until, now)?;
            for (rows, kind) in [
                (&CHECK_INS, EntryKind::CheckIns),
                (&ACCESS_REQUESTS, EntryKind::AccessRequests),
                (&SUGGESTIONS, EntryKind::Suggestions),
            ] {
                let people = tx.end_rows(rows, until, now)?;
                tx.note_deleted(&people, kind, cutoff)?;
            }
            tx.set_last_cutoff(KeptData::Entries, cutoff)?;
            Ok(true)
        })
    }
}
