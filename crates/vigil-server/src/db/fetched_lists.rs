//! Lists of sites that the server fetched itself. They are the same for everybody, so none belongs to a user.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension as _, params};

use super::{Database, DbError, from_i64, to_i64};
use crate::list_fetch::{ListChanges, ListFacts, ListProblem, SourceFacts};

/// How long a list is kept after a newer one took its place, so that rules that were signed for it can still be
/// published. A longer time would make the database, and every copy of it, much larger.
const KEEP_REPLACED_SECS: u64 = 14 * 86_400;

/// `list_texts` has the lists as their publishers wrote them. `list_sources` has at most one row for each source:
/// the last good text, and why the last attempt failed if it did. `list_source_failures` counts the failures in a row of a
/// source. `fetched_lists` has the compiled lists, of which one
/// has no `replaced_at`, `fetched_list_texts` what each was made of, and `fetched_list_changes` how the newest differs from
/// each older one.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS list_texts (
        sha256   TEXT PRIMARY KEY,
        text     TEXT NOT NULL,
        entries  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS list_sources (
        source_id    TEXT PRIMARY KEY,
        text_sha256  TEXT REFERENCES list_texts(sha256),
        fetched_at   INTEGER,
        tried_at     INTEGER NOT NULL,
        problem      TEXT
    );

    CREATE TABLE IF NOT EXISTS list_source_failures (
        source_id  TEXT PRIMARY KEY,
        failures   INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS fetched_lists (
        sha256       TEXT PRIMARY KEY,
        list         BLOB NOT NULL,
        facts_json   TEXT NOT NULL,
        made_at      INTEGER NOT NULL,
        replaced_at  INTEGER
    );

    CREATE TABLE IF NOT EXISTS fetched_list_texts (
        list_sha256  TEXT NOT NULL REFERENCES fetched_lists(sha256) ON DELETE CASCADE,
        text_sha256  TEXT NOT NULL REFERENCES list_texts(sha256),
        PRIMARY KEY (list_sha256, text_sha256)
    );

    CREATE TABLE IF NOT EXISTS fetched_list_changes (
        list_sha256   TEXT PRIMARY KEY REFERENCES fetched_lists(sha256) ON DELETE CASCADE,
        changes_json  TEXT NOT NULL
    );
";

/// What the server has from one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSource {
    /// The digest of the last good text and when it was fetched. `None` if there never was one.
    pub text: Option<StoredText>,
    /// When the server last tried.
    pub tried_at: u64,
    /// Why the last attempt failed, or `None` if it did not.
    pub problem: Option<ListProblem>,
    /// How many attempts in a row failed.
    pub failures: u64,
}

/// The last good text from a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredText {
    /// The SHA-256 of the text, in hex.
    pub sha256: String,
    /// When it was fetched.
    pub fetched_at: u64,
    /// Sites in it.
    pub entries: u64,
}

/// A compiled list without its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedList {
    /// What a policy names as `categories.list_bundle_sha256` to use it.
    pub sha256: String,
    /// What it was made of.
    pub facts: ListFacts,
    /// When it was made.
    pub made_at: u64,
}

impl Database {
    /// What the server has from a source, or `None` if it never tried.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_source(&self, source_id: &str) -> Result<Option<StoredSource>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT s.text_sha256, s.fetched_at, t.entries, s.tried_at, s.problem, f.failures
             FROM list_sources s LEFT JOIN list_texts t ON t.sha256 = s.text_sha256
             LEFT JOIN list_source_failures f ON f.source_id = s.source_id
             WHERE s.source_id = ?1",
            params![source_id],
            |row| {
                let sha256: Option<String> = row.get(0)?;
                let fetched_at: Option<i64> = row.get(1)?;
                let entries: Option<i64> = row.get(2)?;
                let problem: Option<String> = row.get(4)?;
                Ok(StoredSource {
                    text: sha256.zip(fetched_at).zip(entries).map(
                        |((sha256, fetched_at), entries)| StoredText {
                            sha256,
                            fetched_at: from_i64(fetched_at),
                            entries: from_i64(entries),
                        },
                    ),
                    tried_at: from_i64(row.get(3)?),
                    problem: problem.map(|problem| ListProblem::parse(&problem)),
                    failures: row.get::<_, Option<i64>>(5)?.map_or(0, from_i64),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Store a good text as the newest of a source.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn store_list_text(
        &self,
        source_id: &str,
        (sha256, text): (&str, &str),
        entries: usize,
        now: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            tx.0.execute(
                "INSERT INTO list_texts (sha256, text, entries) VALUES (?1, ?2, ?3)
                 ON CONFLICT (sha256) DO UPDATE SET entries = excluded.entries",
                params![sha256, text, to_i64(entries as u64)],
            )?;
            tx.0.execute(
                "INSERT INTO list_sources (source_id, text_sha256, fetched_at, tried_at, problem)
                 VALUES (?1, ?2, ?3, ?3, NULL)
                 ON CONFLICT (source_id) DO UPDATE SET
                     text_sha256 = excluded.text_sha256, fetched_at = excluded.fetched_at,
                     tried_at = excluded.tried_at, problem = NULL",
                params![source_id, sha256, to_i64(now)],
            )?;
            tx.0.execute(
                "DELETE FROM list_source_failures WHERE source_id = ?1",
                params![source_id],
            )?;
            Ok(())
        })
    }

    /// Record that an attempt failed, and count it. The last good text stays.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn record_list_problem(
        &self,
        source_id: &str,
        problem: ListProblem,
        now: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            tx.0.execute(
                "INSERT INTO list_sources (source_id, tried_at, problem) VALUES (?1, ?2, ?3)
                 ON CONFLICT (source_id) DO UPDATE SET tried_at = excluded.tried_at, problem = excluded.problem",
                params![source_id, to_i64(now), problem.as_str()],
            )?;
            tx.0.execute(
                "INSERT INTO list_source_failures (source_id, failures) VALUES (?1, 1)
                 ON CONFLICT (source_id) DO UPDATE SET failures = failures + 1",
                params![source_id],
            )?;
            Ok(())
        })
    }

    /// A text that a kept list was made of, or that the next one will be made of.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_text(&self, sha256: &str) -> Result<Option<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT text FROM list_texts WHERE sha256 = ?1",
            params![sha256],
            |row| row.get(0),
        )
        .optional()
        .map_err(DbError::from)
    }

    /// The newest list, or `None` if the server has made none.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn newest_fetched_list(&self) -> Result<Option<FetchedList>, DbError> {
        Ok(self
            .fetched_lists()?
            .into_iter()
            .next()
            .filter(|(_, replaced)| !replaced)
            .map(|(list, _)| list))
    }

    /// Every list that is kept, the newest first, and whether a newer one took its place.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn fetched_lists(&self) -> Result<Vec<(FetchedList, bool)>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut query = conn.prepare(
            "SELECT sha256, facts_json, made_at, replaced_at IS NOT NULL FROM fetched_lists
             ORDER BY replaced_at IS NOT NULL, made_at DESC, sha256",
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                from_i64(row.get(2)?),
                row.get::<_, bool>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (sha256, facts, made_at, replaced) = row?;
            let list = FetchedList {
                sha256,
                facts: serde_json::from_str(&facts)?,
                made_at,
            };
            Ok((list, replaced))
        })
        .collect()
    }

    /// The bytes of a list that the server made.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn fetched_list_bytes(&self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT list FROM fetched_lists WHERE sha256 = ?1",
            params![sha256],
            |row| row.get(0),
        )
        .optional()
        .map_err(DbError::from)
    }

    /// How the newest list differs from each older one that is kept, by the digest of the older one. One that could not be
    /// compared is left out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn fetched_list_changes(&self) -> Result<BTreeMap<String, ListChanges>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut query =
            conn.prepare("SELECT list_sha256, changes_json FROM fetched_list_changes")?;
        let rows = query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (sha256, changes) = row?;
            Ok((sha256, serde_json::from_str(&changes)?))
        })
        .collect()
    }

    /// Store a list as the newest, with how it differs from `older` ones, and remove those that nobody needs any more: the ones replaced more than two weeks
    /// ago that no policy in force names, and the texts that belong to no kept list and to no source.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure. Nothing changes then.
    pub fn store_fetched_list(
        &self,
        sha256: &str,
        list: &[u8],
        facts: &ListFacts,
        older: &[(String, ListChanges)],
        now: u64,
    ) -> Result<(), DbError> {
        let facts_json = serde_json::to_string(facts)?;
        self.in_transaction(|tx| {
            tx.0.execute(
                "UPDATE fetched_lists SET replaced_at = ?2 WHERE replaced_at IS NULL AND sha256 <> ?1",
                params![sha256, to_i64(now)],
            )?;
            tx.0.execute(
                "INSERT INTO fetched_lists (sha256, list, facts_json, made_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (sha256) DO UPDATE SET
                     facts_json = excluded.facts_json, made_at = excluded.made_at, replaced_at = NULL",
                params![sha256, list, facts_json, to_i64(now)],
            )?;
            for SourceFacts { text_sha256, .. } in &facts.sources {
                tx.0.execute(
                    "INSERT OR IGNORE INTO fetched_list_texts (list_sha256, text_sha256) VALUES (?1, ?2)",
                    params![sha256, text_sha256],
                )?;
            }
            tx.0.execute(
                "DELETE FROM fetched_lists
                 WHERE replaced_at < ?1
                   AND sha256 NOT IN (
                       SELECT lower(trim(json_extract(p.payload_jcs, '$.categories.list_bundle_sha256')))
                       FROM policies p
                       WHERE json_extract(p.payload_jcs, '$.categories.list_bundle_sha256') IS NOT NULL
                         AND NOT EXISTS (
                             SELECT 1 FROM policies later
                             WHERE later.user_id = p.user_id AND later.device_id IS p.device_id
                               AND later.moderator_key_id = p.moderator_key_id
                               AND later.version > p.version
                         )
                   )",
                params![to_i64(now.saturating_sub(KEEP_REPLACED_SECS))],
            )?;
            tx.0.execute("DELETE FROM fetched_list_changes", [])?;
            for (older_sha256, changes) in older {
                tx.0.execute(
                    "INSERT INTO fetched_list_changes (list_sha256, changes_json)
                     SELECT sha256, ?2 FROM fetched_lists WHERE sha256 = ?1",
                    params![older_sha256, serde_json::to_string(changes)?],
                )?;
            }
            tx.0.execute(
                "DELETE FROM list_texts
                 WHERE sha256 NOT IN (SELECT text_sha256 FROM fetched_list_texts)
                   AND sha256 NOT IN (SELECT text_sha256 FROM list_sources WHERE text_sha256 IS NOT NULL)",
                [],
            )?;
            Ok(())
        })
    }
}
