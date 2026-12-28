//! Fetches the lists of sites that Vigil recommends, and compiles them into one list for everybody.
//!
//! The server needs no moderator for that, and tells nobody about a user. Nothing blocks a site because the server has a
//! list: a device uses one only if its signed policy names the digest.
//!
//! A text that cannot be fetched, fails a check or lost more than half of its sites never takes the place of a good one.
//! The problem is kept and shown to the operator.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use vigil_core::{BlocklistRef, ListSource, ListSourceError, ListSourceSummary, ListSources};

use crate::AppState;
use crate::db::{DbError, StoredSource, sha256_hex};
use crate::destination::{DestinationError, DestinationPolicy, HttpEndpoint};
use crate::notify::NotifyError;

/// Whether a server fetches lists if `--fetch-lists` does not say. Only the program reads it: an [`AppState`] has no fetcher
/// until it is given one, so tests and the demo contact nobody.
pub const FETCH_LISTS_BY_DEFAULT: bool = true;

/// Largest text that is accepted from a source. The largest today has 9 MB.
const MAX_TEXT_BYTES: usize = 32 * 1024 * 1024;

/// Longest time for one download.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// Time between two looks at what is due.
const LOOK_EVERY: Duration = Duration::from_secs(3_600);

/// Shortest time between two looks. Only a server without a list looks more often than [`LOOK_EVERY`].
const LOOK_AT_MOST_EVERY: Duration = Duration::from_secs(60);

const FETCH_EVERY_SECS: u64 = 7 * 86_400;
const TRY_AGAIN_AFTER_SECS: u64 = 86_400;
/// The first break after a failure while there is no list. Each further failure doubles it, up to [`TRY_AGAIN_AFTER_SECS`].
const FIRST_TRY_AGAIN_AFTER_SECS: u64 = 300;

/// Why a source gave no new list. The operator sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListProblem {
    /// Its address may not be contacted: it is not encrypted, or does not lead to the public internet.
    NotAllowed,
    /// It did not answer, or not in time.
    Unreachable,
    /// It answered with something other than the list, such as an error or another address.
    BadAnswer,
    /// The answer was larger than any list should be.
    TooLarge,
    /// The answer is not a working list: see [`ListSourceError`].
    FailedCheck,
    /// The list lost more than half of its sites.
    Shrunk,
    /// The stored word is from another version of the server.
    Unknown,
}

impl ListProblem {
    const ALL: [Self; 6] = [
        Self::NotAllowed,
        Self::Unreachable,
        Self::BadAnswer,
        Self::TooLarge,
        Self::FailedCheck,
        Self::Shrunk,
    ];

    /// The word for it in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::Unreachable => "unreachable",
            Self::BadAnswer => "bad_answer",
            Self::TooLarge => "too_large",
            Self::FailedCheck => "failed_check",
            Self::Shrunk => "shrunk",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(word: &str) -> Self {
        let known = Self::ALL.into_iter().find(|p| p.as_str() == word);
        known.unwrap_or(Self::Unknown)
    }
}

/// What a compiled list was made of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListFacts {
    /// The number of sites in each category.
    pub categories: BTreeMap<String, usize>,
    /// The lists that went into it.
    pub sources: Vec<SourceFacts>,
}

/// What is different in the newest list for one category, compared with an older list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryChange {
    /// Sites in the older list.
    pub before: usize,
    /// Sites that only the newest list blocks.
    pub added: usize,
    /// Sites that only the older list blocks.
    pub removed: usize,
    /// Some of those that were added.
    pub examples_added: Vec<String>,
    /// Some of those that were removed.
    pub examples_removed: Vec<String>,
}

/// What is different in the newest list for each category of either list.
pub type ListChanges = BTreeMap<String, CategoryChange>;

/// Examples of added and of removed sites for each category.
const MOST_EXAMPLES: usize = 10;

fn changes(older: &BlocklistRef<'_>, newest: &BlocklistRef<'_>) -> ListChanges {
    let names = |list: &BlocklistRef<'_>| -> Vec<String> {
        list.categories()
            .iter()
            .map(|&name| name.to_owned())
            .collect()
    };
    let mut changes = ListChanges::new();
    let removed = older.entries_missing_in(newest).into_iter();
    let removed = removed.zip(older.examples_missing_in(newest, MOST_EXAMPLES));
    let counts = older.entries_per_category().into_iter().zip(removed);
    for (name, (before, (removed, examples_removed))) in names(older).into_iter().zip(counts) {
        let change = changes.entry(name).or_default();
        change.before = before;
        change.removed = removed;
        change.examples_removed = examples_removed;
    }
    let added = newest.entries_missing_in(older).into_iter();
    let added = added.zip(newest.examples_missing_in(older, MOST_EXAMPLES));
    for (name, (added, examples_added)) in names(newest).into_iter().zip(added) {
        let change = changes.entry(name).or_default();
        change.added = added;
        change.examples_added = examples_added;
    }
    changes
}

/// One list that went into a compiled one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFacts {
    /// [`ListSource::id`].
    pub id: String,
    /// [`ListSource::categories`].
    pub categories: Vec<String>,
    /// [`ListSource::homepage`].
    pub homepage: String,
    /// [`ListSource::licence`].
    pub licence: String,
    /// Sites taken from it.
    pub entries: usize,
    /// When the publisher last changed it, or `None` if the publisher does not say.
    pub modified_at: Option<u64>,
    /// When the server fetched it.
    pub fetched_at: u64,
    /// The SHA-256 of its text, in hex. The server offers the text under it.
    pub text_sha256: String,
}

/// Why the lists could not be brought up to date.
#[derive(Debug, thiserror::Error)]
pub enum ListFetchError {
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The compiled list is not valid.
    #[error("the compiled list is not valid: {0}")]
    Compiled(#[from] ListSourceError),
    /// The work stopped early.
    #[error("the work on the lists stopped: {0}")]
    Stopped(#[from] tokio::task::JoinError),
}

/// The lists to fetch, and where the server may connect for them.
#[derive(Clone)]
pub struct ListFetcher {
    sources: Arc<ListSources>,
    destinations: Arc<DestinationPolicy>,
    /// Shared by all copies.
    remake_failed: Arc<AtomicBool>,
}

impl ListFetcher {
    /// Fetch the sources that Vigil recommends, over HTTPS from public addresses only. The exceptions that an operator
    /// makes for alerts do not count here.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError`] if the bundled sources are invalid, which a test rules out.
    pub fn bundled() -> Result<Self, ListSourceError> {
        Ok(Self::new(
            ListSources::bundled()?,
            DestinationPolicy::default(),
        ))
    }

    /// Fetch other sources, from where `destinations` permits.
    #[must_use]
    pub fn new(sources: ListSources, destinations: DestinationPolicy) -> Self {
        Self {
            sources: Arc::new(sources),
            destinations: Arc::new(destinations),
            remake_failed: Arc::default(),
        }
    }

    /// The sources that this server fetches.
    #[must_use]
    pub fn sources(&self) -> &[ListSource] {
        &self.sources.sources
    }

    /// Whether the last attempt to bring the list up to date failed in the server itself, such as over a stored text that
    /// fails a check of this version. The list from before stays in use then, for every category.
    #[must_use]
    pub fn remake_failed(&self) -> bool {
        self.remake_failed.load(Ordering::Relaxed)
    }

    /// Fetch every source that is due, one after the other, and compile a new list if one of them gave a new text.
    ///
    /// # Errors
    ///
    /// Returns [`ListFetchError`] if the server itself fails. What a source does wrong is recorded and no error.
    pub async fn fetch_due(&self, state: &Arc<AppState>) -> Result<(), ListFetchError> {
        let outcome = self.fetch_and_compile(state).await;
        self.remake_failed
            .store(outcome.is_err(), Ordering::Relaxed);
        outcome
    }

    /// How long to wait before the next look. A server that never had a list looks again when the next try is due.
    #[must_use]
    pub fn next_look(&self, state: &AppState) -> Duration {
        // What cannot be read waits as long as usual, so that a failing database never leads to more requests.
        if !matches!(state.db.newest_fetched_list(), Ok(None)) {
            return LOOK_EVERY;
        }
        let now = state.clock.now_unix_ts();
        let mut wait = LOOK_EVERY;
        for source in self.sources() {
            if let Ok(Some(past)) = state.db.list_source(&source.id) {
                let due_in = next_try_at(&past, false, now) - now;
                wait = wait.min(Duration::from_secs(due_in));
            }
        }
        wait.max(LOOK_AT_MOST_EVERY)
    }

    async fn fetch_and_compile(&self, state: &Arc<AppState>) -> Result<(), ListFetchError> {
        let has_list = state.db.newest_fetched_list()?.is_some();
        for index in 0..self.sources().len() {
            let source = &self.sources()[index];
            let past = state.db.list_source(&source.id)?;
            if past.as_ref().is_some_and(|past| {
                let now = state.clock.now_unix_ts();
                next_try_at(past, has_list, now) > now
            }) {
                continue;
            }
            let outcome = match self.download(source).await {
                Ok(text) => self.check(state, index, text, past).await?,
                Err(problem) => Err(problem),
            };
            if let Err(problem) = outcome {
                tracing::warn!(source = %source.id, problem = problem.as_str(), "a list of sites was not renewed");
                let now = state.clock.now_unix_ts();
                state.db.record_list_problem(&source.id, problem, now)?;
            }
        }
        let (fetcher, state) = (self.clone(), Arc::clone(state));
        tokio::task::spawn_blocking(move || fetcher.compile_if_newer(&state)).await?
    }

    /// The text of a source as it is on the web.
    async fn download(&self, source: &ListSource) -> Result<String, ListProblem> {
        tokio::time::timeout(DOWNLOAD_TIMEOUT, self.read_answer(source))
            .await
            .map_err(|_| ListProblem::Unreachable)?
    }

    async fn read_answer(&self, source: &ListSource) -> Result<String, ListProblem> {
        let endpoint = HttpEndpoint::parse(&source.url, Arc::clone(&self.destinations))
            .map_err(|_| ListProblem::NotAllowed)?;
        let client = endpoint.client().await.map_err(|err| match err {
            NotifyError::Destination(DestinationError::Unresolved) => ListProblem::Unreachable,
            _ => ListProblem::NotAllowed,
        })?;
        let mut answer = client
            .get(endpoint.url)
            .send()
            .await
            .map_err(|_| ListProblem::Unreachable)?;
        // A redirect is not followed, and leads here too.
        if answer.status() != reqwest::StatusCode::OK {
            return Err(ListProblem::BadAnswer);
        }
        let mut body = Vec::new();
        while let Some(chunk) = answer.chunk().await.map_err(|_| ListProblem::Unreachable)? {
            if body.len() + chunk.len() > MAX_TEXT_BYTES {
                return Err(ListProblem::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body).map_err(|_| ListProblem::BadAnswer)
    }

    /// Store a downloaded text if it is a working list and not much shorter than the last.
    async fn check(
        &self,
        state: &Arc<AppState>,
        index: usize,
        text: String,
        past: Option<StoredSource>,
    ) -> Result<Result<(), ListProblem>, ListFetchError> {
        let (sources, state) = (Arc::clone(&self.sources), Arc::clone(state));
        tokio::task::spawn_blocking(move || {
            let source = &sources.sources[index];
            let entries = match sources.compiler().add(source, &text) {
                Ok(ListSourceSummary { entries, .. }) => entries,
                Err(err) => {
                    tracing::warn!(source = %source.id, error = %err, "a fetched list failed a check");
                    return Ok(Err(ListProblem::FailedCheck));
                }
            };
            let before = past.and_then(|past| past.text).map_or(0, |text| text.entries);
            if (entries as u64) < before.div_ceil(2) {
                return Ok(Err(ListProblem::Shrunk));
            }
            let sha256 = sha256_hex(text.as_bytes());
            let now = state.clock.now_unix_ts();
            state.db.store_list_text(&source.id, (&sha256, &text), entries, now)?;
            Ok(Ok(()))
        })
        .await?
    }

    /// Compile the last good text of every source, unless the newest list was made of them. One text is in memory at a
    /// time.
    fn compile_if_newer(&self, state: &AppState) -> Result<(), ListFetchError> {
        let mut texts = Vec::new();
        for source in self.sources() {
            if let Some(text) = state.db.list_source(&source.id)?.and_then(|s| s.text) {
                texts.push((source, text));
            }
        }
        let newest = state.db.newest_fetched_list()?;
        let is_same = newest.is_some_and(|list| {
            let used = list
                .facts
                .sources
                .iter()
                .map(|used| (&used.id, &used.text_sha256, used.fetched_at));
            used.eq(texts
                .iter()
                .map(|(source, text)| (&source.id, &text.sha256, text.fetched_at)))
        });
        if is_same || texts.is_empty() {
            return Ok(());
        }

        let mut compiler = self.sources.compiler();
        let mut facts = Vec::new();
        for (source, stored) in texts {
            let Some(text) = state.db.list_text(&stored.sha256)? else {
                continue;
            };
            // Without this source, its categories would be open. So there is no new list, and it is fetched again later.
            let summary = match compiler.add(source, &text) {
                Ok(summary) => summary,
                Err(err) => {
                    let past = state.db.list_source(&source.id)?;
                    if past.is_some_and(|past| past.problem.is_none()) {
                        let (problem, now) = (ListProblem::FailedCheck, state.clock.now_unix_ts());
                        state.db.record_list_problem(&source.id, problem, now)?;
                    }
                    return Err(err.into());
                }
            };
            facts.push(SourceFacts {
                id: summary.id,
                categories: summary.categories,
                homepage: summary.homepage,
                licence: summary.licence,
                entries: summary.entries,
                modified_at: summary.modified_at,
                fetched_at: stored.fetched_at,
                text_sha256: stored.sha256,
            });
        }
        let bytes = compiler.finish()?;
        let list = BlocklistRef::parse(&bytes)
            .and_then(|list| list.check_names().map(|()| list))
            .map_err(ListSourceError::from)?;
        let names = list.categories().iter().map(|&name| name.to_owned());
        let facts = ListFacts {
            categories: names.zip(list.entries_per_category()).collect(),
            sources: facts,
        };
        let sha256 = list.payload_sha256_hex();
        let now = state.clock.now_unix_ts();
        let older = compare_kept(state, &sha256, &list)?;
        state
            .db
            .store_fetched_list(&sha256, &bytes, &facts, &older, now)?;
        tracing::info!(sha256 = %sha256, entries = list.entry_count(), "compiled a new list of sites");
        Ok(())
    }
}

/// How `newest` differs from each other list that is kept. One of them is in memory at a time.
fn compare_kept(
    state: &AppState,
    newest_sha256: &str,
    newest: &BlocklistRef<'_>,
) -> Result<Vec<(String, ListChanges)>, DbError> {
    let mut compared = Vec::new();
    for (kept, _) in state.db.fetched_lists()? {
        if kept.sha256 == newest_sha256 {
            continue;
        }
        let Some(bytes) = state.db.fetched_list_bytes(&kept.sha256)? else {
            continue;
        };
        match BlocklistRef::parse(&bytes) {
            Ok(older) => compared.push((kept.sha256, changes(&older, newest))),
            // The page for renewing rules then says that nobody can tell what changed.
            Err(err) => {
                tracing::warn!(sha256 = %kept.sha256, error = %err, "an older list cannot be compared");
            }
        }
    }
    Ok(compared)
}

/// When a source is due, or `now` if it is due already: a week after a good answer, and a day after a bad one. A server
/// that has no list yet tries a failed source again sooner.
pub(crate) fn next_try_at(past: &StoredSource, has_list: bool, now: u64) -> u64 {
    let wait = match past.problem {
        None => FETCH_EVERY_SECS,
        Some(_) if has_list => TRY_AGAIN_AFTER_SECS,
        Some(_) => {
            // Nine doublings are more than a day already.
            let doublings = past.failures.saturating_sub(1).min(9);
            (FIRST_TRY_AGAIN_AFTER_SECS << doublings).min(TRY_AGAIN_AFTER_SECS)
        }
    };
    // A time in the future comes from a clock that was wrong.
    if past.tried_at > now {
        now
    } else {
        past.tried_at.saturating_add(wait).max(now)
    }
}

/// Keep the lists up to date until the task is stopped.
pub fn spawn_list_fetcher(state: Arc<AppState>, fetcher: ListFetcher) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let wait = match fetcher.fetch_due(&state).await {
                Ok(()) => fetcher.next_look(&state),
                Err(err) => {
                    tracing::error!(error = %err, "the lists of sites could not be renewed");
                    LOOK_EVERY
                }
            };
            tokio::time::sleep(wait).await;
        }
    })
}
