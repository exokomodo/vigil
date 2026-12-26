//! What a user suggested that their moderators block, and the answers.

use rusqlite::{OptionalExtension as _, Row, params};
use serde::Serialize;

use super::{Database, DbError, WriteTransaction, from_i64, to_i64};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS block_suggestions (
        id            TEXT PRIMARY KEY,
        user_id       TEXT NOT NULL REFERENCES users(id),
        choice_id     TEXT NOT NULL,
        note          TEXT,
        status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'declined')),
        answered_by   TEXT REFERENCES moderators(id),
        answer_reason TEXT,
        created_at    INTEGER NOT NULL,
        answered_at   INTEGER
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_block_suggestions_open
        ON block_suggestions (user_id, choice_id) WHERE status = 'open';

    CREATE INDEX IF NOT EXISTS idx_block_suggestions_user
        ON block_suggestions (user_id, created_at DESC);

    CREATE TRIGGER IF NOT EXISTS block_suggestions_answered_once
    BEFORE UPDATE ON block_suggestions
    WHEN OLD.status <> 'open'
    BEGIN SELECT RAISE(ABORT, 'block suggestion is already answered'); END;
";

/// A user's wish to have something blocked (`block_suggestions`). It changes nothing by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockSuggestionRecord {
    /// Server-generated ID (`bsg_...`).
    pub id: String,
    /// The user who wrote it.
    pub user_id: String,
    /// ID of the choice in `data/block-choices.toml`. A later version of the file may lack it.
    pub choice_id: String,
    /// What the user added.
    pub note: Option<String>,
    /// `open`, `done` or `declined`.
    pub status: String,
    /// Display name of the moderator who answered.
    pub answered_by: Option<String>,
    /// Why it was declined.
    pub answer_reason: Option<String>,
    /// When the user sent it.
    pub created_at: u64,
    /// When a moderator answered.
    pub answered_at: Option<u64>,
}

const SELECT: &str = "
    SELECT s.id, s.user_id, s.choice_id, s.note, s.status, m.display_name, s.answer_reason,
           s.created_at, s.answered_at
      FROM block_suggestions s LEFT JOIN moderators m ON m.id = s.answered_by";

fn map_record(r: &Row<'_>) -> rusqlite::Result<BlockSuggestionRecord> {
    let answered_at: Option<i64> = r.get(8)?;
    Ok(BlockSuggestionRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        choice_id: r.get(2)?,
        note: r.get(3)?,
        status: r.get(4)?,
        answered_by: r.get(5)?,
        answer_reason: r.get(6)?,
        created_at: from_i64(r.get(7)?),
        answered_at: answered_at.map(from_i64),
    })
}

impl Database {
    /// The latest suggestions of a user, open ones first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_block_suggestions(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<BlockSuggestionRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "{SELECT} WHERE s.user_id = ?1
              ORDER BY s.status = 'open' DESC, s.created_at DESC, s.rowid DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![user_id, to_i64(limit as u64)], map_record)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }
}

impl WriteTransaction<'_> {
    /// The choices for which a user has an open suggestion.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn open_block_suggestions(&self, user_id: &str) -> Result<Vec<String>, DbError> {
        let mut stmt = self.0.prepare(
            "SELECT choice_id FROM block_suggestions WHERE user_id = ?1 AND status = 'open'",
        )?;
        let rows = stmt.query_map([user_id], |r| r.get(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Store an open suggestion.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the user has an open one for the choice.
    pub fn insert_block_suggestion(
        &self,
        id: &str,
        user_id: &str,
        choice_id: &str,
        note: Option<&str>,
        now: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "INSERT INTO block_suggestions (id, user_id, choice_id, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, user_id, choice_id, note, to_i64(now)],
        )?;
        Ok(())
    }

    /// Mark an open suggestion as declined for `reason`, or as done without one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if it was already answered, or [`DbError::Sqlite`] on failure.
    pub fn answer_block_suggestion(
        &self,
        id: &str,
        moderator_id: &str,
        reason: Option<&str>,
        now: u64,
    ) -> Result<(), DbError> {
        let status = if reason.is_some() { "declined" } else { "done" };
        let updated = self.0.execute(
            "UPDATE block_suggestions
                SET status = ?2, answered_by = ?3, answer_reason = ?4, answered_at = ?5
              WHERE id = ?1 AND status = 'open'",
            params![id, status, moderator_id, reason, to_i64(now)],
        )?;
        if updated == 1 {
            Ok(())
        } else {
            Err(DbError::Conflict(
                "this suggestion was already answered".to_owned(),
            ))
        }
    }

    /// A suggestion of `user_id`, or `None` if the user has none with this ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn block_suggestion(
        &self,
        user_id: &str,
        id: &str,
    ) -> Result<Option<BlockSuggestionRecord>, DbError> {
        let sql = format!("{SELECT} WHERE s.user_id = ?1 AND s.id = ?2");
        self.0
            .query_row(&sql, params![user_id, id], map_record)
            .optional()
            .map_err(DbError::from)
    }
}
