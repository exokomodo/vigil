//! Holds, which stop the deletion of a person's record, and the rows that a hold keeps past their end date.
//!
//! Every deletion of a person's data on schedule goes through [`WriteTransaction::keep_held_rows`], which asks
//! [`WriteTransaction::may_delete_data_of`] in the transaction of the deletion. A row that a hold keeps moves to
//! `kept_rows`. So it is gone from every list, view and calculation at the same moment as without a hold, and nobody
//! can tell from them that there is one.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension as _, Row, Transaction, params};

use super::usage::format_day;
use super::{Database, DbError, WriteTransaction, from_i64, sha256_hex, to_i64};
use crate::holds::{HOLD_GRACE_SECS, Hold, HoldKind, HoldSetter};
use crate::notify::AlertMessage;

/// Created only by the upgrade step and not at every start. If the table is lost, reading it fails and nothing is
/// deleted. An empty table in its place would say that there is no hold.
///
/// `code_hash` is only set for a hold of the person, who opens it with that code. `told` is the last stage of the hold
/// that was made known, see [`crate::holds::tell_about_holds`].
const SCHEMA: &str = "
    CREATE TABLE record_holds (
        id            TEXT PRIMARY KEY,
        user_id       TEXT NOT NULL REFERENCES users(id),
        kind          TEXT NOT NULL CHECK (kind IN ('precaution', 'case', 'order')),
        set_by        TEXT NOT NULL CHECK (set_by IN ('person', 'ally', 'operator')),
        moderator_id  TEXT REFERENCES moderators(id),
        code_hash     TEXT,
        set_at        INTEGER NOT NULL,
        ends_at       INTEGER,
        renewals      INTEGER NOT NULL DEFAULT 0,
        confirmed_at  INTEGER NOT NULL,
        ended_at      INTEGER,
        told          TEXT NOT NULL DEFAULT '',
        CHECK ((kind = 'precaution') = (ends_at IS NOT NULL)),
        CHECK ((set_by = 'ally') = (moderator_id IS NOT NULL)),
        CHECK ((set_by = 'person') = (code_hash IS NOT NULL))
    );

    CREATE INDEX idx_record_holds_user ON record_holds (user_id);

    CREATE TRIGGER record_holds_end_once
    BEFORE UPDATE ON record_holds
    WHEN OLD.ended_at IS NOT NULL AND NEW.ended_at IS NOT OLD.ended_at
    BEGIN SELECT RAISE(ABORT, 'the hold has ended'); END;

    CREATE TABLE kept_rows (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id   TEXT NOT NULL REFERENCES users(id),
        source    TEXT NOT NULL,
        row_json  TEXT NOT NULL,
        kept_at   INTEGER NOT NULL
    );

    CREATE INDEX idx_kept_rows_user ON kept_rows (user_id);
";

/// Schema version 8 creates it, in place of one without the exception.
pub(super) const KEPT: &str = "
    CREATE TRIGGER record_holds_kept
    BEFORE DELETE ON record_holds
    WHEN OLD.user_id NOT IN (SELECT user_id FROM people_being_deleted)
    BEGIN SELECT RAISE(ABORT, 'a hold is ended, never deleted'); END;
";

const COLUMNS: &str =
    "h.id, h.user_id, h.kind, h.set_by, h.moderator_id, h.set_at, h.ends_at, h.renewals,
     h.confirmed_at, h.ended_at, h.told,
     (SELECT display_name FROM moderators m WHERE m.id = h.moderator_id)";

/// The same as `NOT` [`Hold::is_hidden`]. It is in the query, so that a hidden hold cannot even cause an error for
/// somebody who may not know of it.
const VISIBLE: &str = "h.set_by <> 'person' AND h.kind <> 'order'";

/// Schema version 7.
///
/// The new version also keeps an older server away from the database, which would delete in spite of a hold.
pub(super) fn upgrade(tx: &Transaction<'_>) -> Result<(), DbError> {
    if !tx.table_exists(None, "record_holds")? {
        tx.execute_batch(SCHEMA)?;
    }
    Ok(())
}

/// Rows whose end date has come. The texts are constants and never hold a value.
pub(super) struct EndedRows<'a> {
    /// The table, or the table joined with the one that leads to the person.
    pub(super) from: &'static str,
    /// The table that the rows are of.
    pub(super) table: &'static str,
    /// The person whom a row is about.
    pub(super) person: &'static str,
    /// Which rows end. `?1` is the cutoff.
    pub(super) condition: &'a str,
}

impl<'a> EndedRows<'a> {
    /// The rows of a table that has the person or the device in a column.
    pub(super) const fn of(table: &'static str, person: &'static str, condition: &'a str) -> Self {
        Self {
            from: table,
            table,
            person,
            condition,
        }
    }
}

fn read_hold(r: &Row<'_>) -> rusqlite::Result<Hold> {
    let time = |column| Ok::<_, rusqlite::Error>(r.get::<_, Option<i64>>(column)?.map(from_i64));
    let unreadable = |column| {
        rusqlite::Error::InvalidColumnType(column, "hold".to_owned(), rusqlite::types::Type::Text)
    };
    Ok(Hold {
        id: r.get(0)?,
        user_id: r.get(1)?,
        kind: HoldKind::parse(&r.get::<_, String>(2)?).ok_or_else(|| unreadable(2))?,
        set_by: HoldSetter::parse(&r.get::<_, String>(3)?).ok_or_else(|| unreadable(3))?,
        moderator_id: r.get(4)?,
        set_at: from_i64(r.get(5)?),
        ends_at: time(6)?,
        renewals: r.get(7)?,
        confirmed_at: from_i64(r.get(8)?),
        ended_at: time(9)?,
        told: r.get(10)?,
        moderator_name: r.get(11)?,
    })
}

impl WriteTransaction<'_> {
    /// Whether anything of `user_id` may be deleted now: no hold is on, and the last one ended at least
    /// [`HOLD_GRACE_SECS`] ago.
    ///
    /// Every deletion of a person's data has to ask this, in its own transaction. An error means that nobody knows
    /// whether there is a hold, so nothing may be deleted then either.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] if the holds cannot be read.
    pub fn may_delete_data_of(&self, user_id: &str, now: u64) -> Result<bool, DbError> {
        let is_held: bool = self.0.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM record_holds
                 WHERE user_id = ?1
                   AND (COALESCE(ended_at, ends_at) IS NULL OR COALESCE(ended_at, ends_at) > ?2))",
            params![user_id, to_i64(now.saturating_sub(HOLD_GRACE_SECS))],
            |r| r.get(0),
        )?;
        Ok(!is_held)
    }

    /// The columns of a table with their names, for `json_object`.
    pub(super) fn columns_as_json(&self, table: &str) -> Result<String, DbError> {
        Ok(self
            .0
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
            .query_map([table], |r| {
                let name: String = r.get(0)?;
                Ok(format!("'{name}', {table}.{name}"))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .join(", "))
    }

    /// Copy those of `rows` that a hold keeps to `kept_rows`. The caller then takes all of `rows` out of their table, in
    /// the same transaction. Returns everybody whom `rows` are about, with and without a hold.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if it is unknown whom a row is about or whether there is a hold.
    /// Nothing may be deleted then.
    pub(super) fn keep_held_rows(
        &self,
        rows: &EndedRows<'_>,
        cutoff: i64,
        now: u64,
    ) -> Result<BTreeSet<String>, DbError> {
        let EndedRows {
            from,
            table,
            person,
            condition,
        } = rows;
        let people = self
            .0
            .prepare(&format!(
                "SELECT DISTINCT {person} FROM {from} WHERE {condition}"
            ))?
            .query_map([cutoff], |r| r.get(0))?
            .collect::<Result<BTreeSet<String>, _>>()?;
        for user_id in &people {
            if self.may_delete_data_of(user_id, now)? {
                continue;
            }
            let columns = self.columns_as_json(table)?;
            self.0.execute(
                &format!(
                    "INSERT INTO kept_rows (user_id, source, row_json, kept_at)
                     SELECT ?2, '{table}', json_object({columns}), ?3 FROM {from}
                      WHERE ({condition}) AND {person} = ?2"
                ),
                params![cutoff, user_id, to_i64(now)],
            )?;
        }
        Ok(people)
    }

    /// Store a new hold. `code` opens a hold of the person.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn insert_hold(&self, hold: &Hold, code: Option<&str>) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO record_holds
                (id, user_id, kind, set_by, moderator_id, code_hash, set_at, ends_at, renewals, confirmed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                hold.id,
                hold.user_id,
                hold.kind.as_str(),
                hold.set_by.as_str(),
                hold.moderator_id,
                code.map(|code| sha256_hex(code.as_bytes())),
                to_i64(hold.set_at),
                hold.ends_at.map(to_i64),
                hold.renewals,
                to_i64(hold.confirmed_at),
            ],
        )?;
        Ok(())
    }

    /// Store when `hold` ends, how often it was renewed and when somebody last said that it is needed.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, also if the hold was ended before.
    pub fn update_hold(&self, hold: &Hold) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE record_holds SET ends_at = ?2, renewals = ?3, confirmed_at = ?4, ended_at = ?5 WHERE id = ?1",
            params![
                hold.id,
                hold.ends_at.map(to_i64),
                hold.renewals,
                to_i64(hold.confirmed_at),
                hold.ended_at.map(to_i64),
            ],
        )?;
        Ok(())
    }

    /// The holds of `user_id` that everybody concerned may know of, oldest first. It leaves out those that the person
    /// set and orders, and never says that it does.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn visible_holds(&self, user_id: &str) -> Result<Vec<Hold>, DbError> {
        self.0
            .prepare(&format!(
                "SELECT {COLUMNS} FROM record_holds h
                  WHERE h.user_id = ?1 AND {VISIBLE} ORDER BY h.set_at, h.id"
            ))?
            .query_map([user_id], read_hold)?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    /// Every hold of `user_id`, or of everybody, also the hidden ones, oldest first. Only for the server itself and for
    /// whoever runs it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn all_holds(&self, user_id: Option<&str>) -> Result<Vec<Hold>, DbError> {
        self.0
            .prepare(&format!(
                "SELECT {COLUMNS} FROM record_holds h
                  WHERE ?1 IS NULL OR h.user_id = ?1 ORDER BY h.set_at, h.id"
            ))?
            .query_map([user_id], read_hold)?
            .collect::<Result<_, _>>()
            .map_err(DbError::from)
    }

    /// The hold that `user_id` set and that `code` opens.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn hold_with_code(&self, user_id: &str, code: &str) -> Result<Option<Hold>, DbError> {
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM record_holds h WHERE h.user_id = ?1 AND h.code_hash = ?2"
                ),
                params![user_id, sha256_hex(code.as_bytes())],
                read_hold,
            )
            .optional()?)
    }

    /// Record that `stage` of `hold` was made known, and that each of `channel_ids` lacks `alert` about it. Returns
    /// `false`, having done nothing, if somebody else did that since `hold` was read.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_hold_told(
        &self,
        hold: &Hold,
        stage: &str,
        alert: Option<(&AlertMessage, &[String])>,
    ) -> Result<bool, DbError> {
        let marked = self.0.execute(
            "UPDATE record_holds SET told = ?3
              WHERE id = ?1 AND told = ?2 AND renewals = ?4 AND confirmed_at = ?5 AND ended_at IS ?6",
            params![
                hold.id,
                hold.told,
                stage,
                hold.renewals,
                to_i64(hold.confirmed_at),
                hold.ended_at.map(to_i64),
            ],
        )?;
        if marked == 0 {
            return Ok(false);
        }
        if let Some((alert, channel_ids)) = alert {
            for channel_id in channel_ids {
                self.add_alert_retry(channel_id, alert)?;
            }
        }
        Ok(true)
    }
}

impl Database {
    /// Delete the rows that only a hold kept, for everybody whose data may be deleted now. Returns how many there were.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure. Nothing is deleted then.
    pub fn delete_kept_rows(&self, now: u64) -> Result<usize, DbError> {
        self.in_transaction(|tx| {
            let people =
                tx.0.prepare("SELECT DISTINCT user_id FROM kept_rows")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<String>, _>>()?;
            let mut deleted = 0;
            for user_id in people {
                if tx.may_delete_data_of(&user_id, now)? {
                    deleted +=
                        tx.0.execute("DELETE FROM kept_rows WHERE user_id = ?1", [user_id])?;
                }
            }
            Ok(deleted)
        })
    }

    /// The UTC date of a time, `YYYY-MM-DD`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn utc_date(&self, at: u64) -> Result<String, DbError> {
        format_day(&self.conn.lock().expect("db lock"), to_i64(at / 86_400))
    }
}
