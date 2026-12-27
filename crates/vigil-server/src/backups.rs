//! When the last copy of the database was made, as far as the names, sizes and times in the directory of the
//! copies tell. The server never opens a copy, so nothing here says that one can be restored.

use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::AppState;
use crate::api::{ApiError, authenticate_moderator};
use crate::db::DbError;

/// A copy older than this is old. The timer makes one a day, so one day may be missed.
pub const OLD_AFTER_SECS: u64 = 2 * 86_400;

/// Backups have stopped if the newest copy is older than this. That is longer than [`OLD_AFTER_SECS`], because
/// this sends a message to every moderator.
pub const STOPPED_AFTER_SECS: u64 = 4 * 86_400;

/// How far ahead of the server's clock the time of a copy may be. One further ahead was made with a wrong clock.
const CLOCK_TOLERANCE_SECS: u64 = 300;

/// How long the file system may take to answer. A network drive that is gone can take for ever.
const LOOK_LIMIT: Duration = Duration::from_secs(3);

/// What the server knows about the last backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastBackup {
    /// The operator did not name a directory.
    NotSetUp,
    /// The directory could not be read, so nothing is known.
    Unreadable,
    /// The directory was read and has no finished copy.
    NoneFound,
    /// The newest finished copy was begun at this time.
    MadeAt(u64),
}

/// The directory in which `vigil-backup` keeps its copies.
#[derive(Debug)]
pub struct BackupDir {
    path: PathBuf,
    /// Held while a thread reads the directory, so that a drive that never answers holds up one thread only.
    looking: Arc<tokio::sync::Mutex<()>>,
    /// The last problem in the log, so that a monitor that asks every few seconds does not fill it.
    logged: Mutex<Option<String>>,
}

impl BackupDir {
    /// Look for copies in `path`. It need not exist yet.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            looking: Arc::default(),
            logged: Mutex::default(),
        }
    }

    /// Find the newest copy as of `now`. The log says why if there is none.
    pub async fn last_backup(&self, now: u64) -> LastBackup {
        let look = async {
            let guard = Arc::clone(&self.looking).lock_owned().await;
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                newest_copy(&path, now)
            })
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err)))
        };
        let found = tokio::time::timeout(LOOK_LIMIT, look)
            .await
            .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()));
        let (last, problem) = match found {
            Ok(Some(made_at)) => (LastBackup::MadeAt(made_at), None),
            Ok(None) => (
                LastBackup::NoneFound,
                Some("it has no finished copy with a time that can be right".to_owned()),
            ),
            Err(err) => (LastBackup::Unreadable, Some(err.to_string())),
        };
        self.log(problem);
        last
    }

    fn log(&self, problem: Option<String>) {
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(reason) = &problem
            && *logged != problem
        {
            tracing::warn!(
                directory = %self.path.display(),
                reason,
                "no backup of the database is known"
            );
        }
        *logged = problem;
    }
}

/// When the newest finished copy in `dir` was begun.
fn newest_copy(dir: &Path, now: u64) -> io::Result<Option<u64>> {
    let mut newest = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(named_at) = time_in_name(&entry.file_name()) else {
            continue;
        };
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            // The backup script deleted an old copy in the meantime.
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !metadata.is_file() || metadata.len() == 0 {
            continue;
        }
        let written_at = metadata
            .modified()?
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        // Copying a file again makes it look new, and its name does not change. A name can be wrong too.
        let made_at = named_at.min(written_at);
        if made_at <= now.saturating_add(CLOCK_TOLERANCE_SECS) {
            newest = newest.max(Some(made_at));
        }
    }
    Ok(newest)
}

/// The time in a name that `vigil-backup` gives a finished copy, such as `vigil-20260101T000000Z.db`.
fn time_in_name(name: &OsStr) -> Option<u64> {
    let time = name.to_str()?.strip_prefix("vigil-")?;
    let (date, time) = time.strip_suffix("Z.db")?.split_once('T')?;
    if date.len() != 8 || time.len() != 6 {
        return None;
    }
    if !date.bytes().chain(time.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = |digits: &str| digits.parse::<u64>().ok();
    let (year, month, day) = (
        number(&date[..4])?,
        number(&date[4..6])?,
        number(&date[6..])?,
    );
    let (hour, minute, second) = (
        number(&time[..2])?,
        number(&time[2..4])?,
        number(&time[4..])?,
    );
    let in_range = year >= 1970
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    if !in_range {
        return None;
    }
    // Counted in years that begin in March, so that a leap day is the last day of one.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1;
    let days_to_1970 = 719_468;
    Some((days - days_to_1970) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// How the last backup stands, for the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BackupState {
    Recent,
    Old,
    NoneFound,
    Unreadable,
    NotSetUp,
}

/// Answer of `GET /api/v1/mod/last-backup`, and part of what an operator sees.
#[derive(Debug, Serialize)]
pub(crate) struct LastBackupResp {
    state: BackupState,
    /// Absent unless the state is `recent` or `old`.
    #[serde(skip_serializing_if = "Option::is_none")]
    made_at: Option<u64>,
    /// The server's clock, because that of the reader may be wrong.
    server_unix_ts: u64,
}

impl LastBackupResp {
    pub(crate) fn new(last: LastBackup, now: u64) -> Self {
        let (state, made_at) = match last {
            LastBackup::MadeAt(at) if now.saturating_sub(at) > OLD_AFTER_SECS => {
                (BackupState::Old, Some(at))
            }
            LastBackup::MadeAt(at) => (BackupState::Recent, Some(at)),
            LastBackup::NoneFound => (BackupState::NoneFound, None),
            LastBackup::Unreadable => (BackupState::Unreadable, None),
            LastBackup::NotSetUp => (BackupState::NotSetUp, None),
        };
        Self {
            state,
            made_at,
            server_unix_ts: now,
        }
    }
}

/// Look at the backups, and if they have stopped or run again since the last look, store a message for the
/// moderators. [`send_again`](crate::alert_retries::send_again) sends it. Waits [`LOOK_LIMIT`] at most for the
/// file system.
///
/// # Errors
///
/// Returns [`DbError`] if the result cannot be stored.
pub async fn watch(state: &AppState) -> Result<(), DbError> {
    let newest = match state.last_backup().await {
        LastBackup::NotSetUp => return state.db.forget_backup_looks(),
        LastBackup::MadeAt(at) => Some(at),
        LastBackup::NoneFound | LastBackup::Unreadable => None,
    };
    let change = state
        .db
        .record_backup_look(newest, state.clock.now_unix_ts())?;
    if let Some(notice) = change {
        tracing::warn!(?notice, "moderators are told about the backups");
    }
    Ok(())
}

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/mod/last-backup", get(mod_last_backup))
}

/// When the last backup was made, for any signed-in moderator. It is about the server and not about a user, so it
/// needs no assignment and is not recorded as a view.
async fn mod_last_backup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LastBackupResp>, ApiError> {
    authenticate_moderator(&state, &headers)?;
    let last = state.last_backup().await;
    Ok(Json(LastBackupResp::new(last, state.clock.now_unix_ts())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_797_600_000;

    fn named(name: &str) -> Option<u64> {
        time_in_name(OsStr::new(name))
    }

    #[test]
    fn a_name_holds_the_time_in_utc() {
        // Checked with `date -u -d ... +%s`.
        for (name, expected) in [
            ("vigil-19700101T000000Z.db", 0),
            ("vigil-20000229T235959Z.db", 951_868_799),
            ("vigil-20000301T000000Z.db", 951_868_800),
            ("vigil-20261218T160000Z.db", 1_797_609_600),
            ("vigil-20280229T120000Z.db", 1_835_438_400),
            ("vigil-21000301T000000Z.db", 4_107_542_400),
        ] {
            assert_eq!(named(name), Some(expected), "{name}");
        }
    }

    #[test]
    fn other_names_are_not_copies() {
        for name in [
            "vigil-20261218T160000Z.db.partial",
            "vigil-20261218T160000Z.db-journal",
            "vigil-20261218T160000Z.db.keys",
            "vigil-20261218T160000Z.db.gpg",
            "vigil-20261218T160000.db",
            "vigil-20261318T160000Z.db",
            "vigil-20261200T160000Z.db",
            "vigil-20261218T240000Z.db",
            "vigil-19691231T235959Z.db",
            "vigil-+0261218T160000Z.db",
            "vigil-2026121éT160000Z.db",
            "vigil-.db",
            "vigil.db",
            "old-vigil-20261218T160000Z.db",
        ] {
            assert_eq!(named(name), None, "{name}");
        }
    }

    #[test]
    fn a_copy_is_old_after_two_days_and_an_unknown_one_is_never_recent() {
        let state = |last| LastBackupResp::new(last, T0).state;
        assert_eq!(state(LastBackup::MadeAt(T0)), BackupState::Recent);
        assert_eq!(
            state(LastBackup::MadeAt(T0 - OLD_AFTER_SECS)),
            BackupState::Recent
        );
        assert_eq!(
            state(LastBackup::MadeAt(T0 - OLD_AFTER_SECS - 1)),
            BackupState::Old
        );
        assert_eq!(state(LastBackup::NoneFound), BackupState::NoneFound);
        assert_eq!(state(LastBackup::Unreadable), BackupState::Unreadable);
        assert_eq!(state(LastBackup::NotSetUp), BackupState::NotSetUp);
    }

    #[tokio::test(start_paused = true)]
    async fn a_drive_that_does_not_answer_is_unreadable() {
        let dir = BackupDir::new(PathBuf::from("."));
        let _stuck = Arc::clone(&dir.looking).lock_owned().await;
        assert_eq!(dir.last_backup(T0).await, LastBackup::Unreadable);
    }
}
