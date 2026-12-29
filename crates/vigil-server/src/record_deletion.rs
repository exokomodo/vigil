//! Deleting the record of one person: who may ask, the wait of 14 days, and the list that repeats a deletion after a
//! backup was restored. [`crate::db`] deletes, and has the triggers that check the conditions on their own.
//!
//! The person asks on their page ([`crate::record_deletion_routes`]) and the operator with a command. If nobody does, the
//! scheduler asks one year after the last device was released. It has the same conditions, messages and 14 days, and whoever
//! cancels it keeps the record for another year. The scheduler calls [`carry_out`]. **A lawyer has to look at this before
//! anybody outside the owner's household uses it** (#690).
//!
//! An answer never tells of a hold that not everybody may know of. [`ask`] therefore says the same with and without one.
//! Such a hold ends the deletion at some moment of the 14 days, and what everybody is told then is the same as after
//! somebody cancelled it.
//!
//! The list is a small file beside the database and another in the folder of the backups, with random IDs and dates and no
//! names. The database has it as well, so a file that was lost is written again. A database from before a deletion does not
//! know of it. [`DeletionLists::repeat`] then deletes again, before the server answers anybody.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vigil_core::{RemovalStarter, ServerKeypair};

use crate::AppState;
use crate::alert_retries::send_again;
use crate::ally_deletion;
use crate::db::{
    Database, DbError, ListedDeletion, ListedKind, Obstacle, PersonAddress, RecordDeletion, Settled,
};
use crate::keys::replace_private_file;
use crate::notify::DELIVERY_TIMEOUT;
use crate::record_deletion_alerts::PersonMail;

/// How long a deletion waits after it was asked for (14 days). A constraint in the database has the same number.
pub const WAIT_SECS: u64 = 14 * 86_400;

/// How long a record stays after the last device of the person was released, or after a deletion was called off (one year).
/// Then the server asks for the deletion itself.
pub const KEPT_AFTER_RELEASE_SECS: u64 = 365 * 86_400;

const FORMAT_VERSION: u32 = 1;

/// How long the folder of the backups may take to answer. A network drive that is gone can take for ever, and the server
/// has to start all the same.
const BACKUP_LIMIT: Duration = Duration::from_secs(3);

/// Why a deletion was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    /// Conditions that are not met.
    #[error("the record cannot be deleted now")]
    Refused(Vec<Obstacle>),
    /// There is no such person, one is waiting already, or the database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Ask for the deletion of the record of `user_id`. Nothing is deleted before [`WAIT_SECS`] are over.
///
/// `started_by` is the person, the operator, or the schedule once
/// [the record ends](crate::db::WriteTransaction::record_ends_at). An ally can never ask. The caller has to make sure who
/// asks, and has to ask a human about a court case first.
///
/// All allies are told in the same transaction. If that cannot be stored, nobody has asked for anything.
///
/// The operator may see every hold, so for them a hidden one is a reason as well. The person gets the same answer with and
/// without one, because an ally can be the one who reads it.
///
/// # Errors
///
/// Returns [`AskError::Refused`] with every condition that is not met, or [`AskError::Db`] with [`DbError::NotFound`] if
/// there is no such person, with [`DbError::Conflict`] if a deletion is waiting already or `started_by` is the schedule
/// and it is too early, or with another [`DbError`] on failure.
pub fn ask(
    db: &Database,
    user_id: &str,
    started_by: RemovalStarter,
    now: u64,
) -> Result<RecordDeletion, AskError> {
    let actor = match started_by {
        RemovalStarter::Person => ("user", user_id),
        RemovalStarter::Operator => ("operator", "vigil-server"),
        RemovalStarter::Schedule => ("system", "vigil-server"),
    };
    if db.get_user(user_id)?.is_none() {
        return Err(DbError::NotFound("no such user".to_owned()).into());
    }
    db.in_transaction(|tx| {
        // The operator can ask again at once, because the server that tells everybody may be stopped.
        let earlier = if started_by == RemovalStarter::Operator {
            tx.waiting_record_deletion(user_id)?
        } else {
            tx.shown_record_deletion(user_id)?
        };
        if earlier.is_some() {
            return Err(DbError::Conflict(
                "a deletion is waiting already, or was called off a moment ago. If you cancelled it, try again in a few minutes"
                    .to_owned(),
            )
            .into());
        }
        if started_by == RemovalStarter::Schedule
            && tx.record_ends_at(user_id)?.is_none_or(|at| at > now)
        {
            return Err(DbError::Conflict("this record does not end yet".to_owned()).into());
        }
        let mut obstacles = tx.deletion_obstacles(user_id, now)?;
        if started_by == RemovalStarter::Operator
            && !obstacles.contains(&Obstacle::Hold)
            && !tx.may_delete_data_of(user_id, now)?
        {
            obstacles.push(Obstacle::Hold);
        }
        if !obstacles.is_empty() {
            return Err(AskError::Refused(obstacles));
        }
        let deletion = tx.insert_record_deletion(user_id, started_by, now)?;
        tx.append_audit_log(
            actor.0,
            actor.1,
            "RECORD_DELETION_ASKED",
            Some(user_id),
            &serde_json::json!({ "due_at": deletion.due_at }),
            now,
        )?;
        tx.queue_deletion_started(user_id, now)?;
        Ok(deletion)
    })
}

/// Cancel the waiting deletion of the record of `user_id`, as the person or the operator. The caller has to make sure who
/// it is. The scheduler tells the allies, in the same words as for a deletion that was stopped.
///
/// The pages show a deletion as waiting until then. So for the person this also works for one that ended meanwhile, and
/// changes nothing.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if none is waiting, or another [`DbError`] on failure.
pub fn cancel(
    db: &Database,
    user_id: &str,
    cancelled_by: RemovalStarter,
    now: u64,
) -> Result<(), DbError> {
    let actor = match cancelled_by {
        RemovalStarter::Person => ("user", user_id),
        RemovalStarter::Operator => ("operator", "vigil-server"),
        RemovalStarter::Schedule => ("system", "vigil-server"),
    };
    db.in_transaction(|tx| {
        let Some(deletion) = tx.waiting_record_deletion(user_id)? else {
            let is_shown = cancelled_by == RemovalStarter::Person
                && tx.shown_record_deletion(user_id)?.is_some();
            return if is_shown {
                Ok(())
            } else {
                Err(DbError::NotFound("no deletion is waiting".to_owned()))
            };
        };
        tx.end_record_deletion(&deletion.id, true, now)?;
        tx.record_hidden_end(actor, user_id, now)
    })
}

/// What [`settle`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettleReport {
    /// How many records were deleted.
    pub deleted: usize,
    /// How many deletions were stopped, because a condition was no longer met.
    pub stopped: usize,
    /// Where the people can be told whose records were deleted.
    pub addresses: Vec<PersonAddress>,
    /// Whether all of it worked. What failed deleted nothing and is tried again the next time.
    pub all_done: bool,
}

/// Carry out every deletion whose time has come, stop those whose conditions are no longer met, and save the list.
///
/// While the file beside the database cannot be read, nothing is deleted: the server could not write down what it did.
///
/// # Errors
///
/// Returns [`DbError`] if the waiting deletions cannot be read.
pub fn settle(
    db: &Database,
    keypair: &ServerKeypair,
    lists: &DeletionLists,
    now: u64,
) -> Result<SettleReport, DbError> {
    let mut report = SettleReport {
        all_done: true,
        ..SettleReport::default()
    };
    let waiting = db.waiting_record_deletions()?;
    if !waiting.is_empty() && lists.is_damaged() {
        tracing::error!(
            "records wait for their deletion, because the list of deletions cannot be read"
        );
        report.all_done = false;
        return Ok(report);
    }
    for id in waiting {
        match db.settle_record_deletion(&id, keypair, now) {
            Ok(Settled::Waiting) => {}
            Ok(Settled::Stopped) => report.stopped += 1,
            Ok(Settled::Deleted(address)) => {
                report.deleted += 1;
                report.addresses.extend(address);
                lists.has_news();
            }
            Err(err) => {
                report.all_done = false;
                tracing::error!(deletion_id = %id, error = %err, "a record was not deleted");
            }
        }
    }
    report.all_done &= lists.save_news(db);
    Ok(report)
}

/// Ask for the deletion of every record that ends by itself. Returns whether there are messages, and whether all of it worked.
///
/// While something stands in the way that everybody may know of, such as a hold that an ally set, nothing is asked for. It is
/// tried again with each sweep.
fn start_scheduled(state: &AppState, now: u64) -> (bool, bool) {
    let people = match state.db.people_whose_record_ends(now) {
        Ok(people) => people,
        Err(err) => {
            tracing::error!(error = %err, "the records that end by themselves could not be read");
            return (false, false);
        }
    };
    let (mut has_messages, mut all_done) = (false, true);
    for user_id in people {
        match ask(&state.db, &user_id, RemovalStarter::Schedule, now) {
            Ok(_) => has_messages = true,
            // The second one: somebody asked, enrolled a device or deleted the record since the list was read.
            Err(
                AskError::Refused(_) | AskError::Db(DbError::Conflict(_) | DbError::NotFound(_)),
            ) => {}
            Err(AskError::Db(err)) => {
                all_done = false;
                tracing::error!(error = %err, "a record that ends by itself could not be scheduled for deletion");
            }
        }
    }
    (has_messages, all_done)
}

/// How long the server waits before it tries again to send an email to a person. After the last try it gives up.
const MAIL_WAITS: [Duration; 5] = [
    Duration::ZERO,
    Duration::from_mins(1),
    Duration::from_mins(5),
    Duration::from_mins(15),
    Duration::from_mins(45),
];

/// Do what is due about deletions of records and of the [accounts of allies](crate::ally_deletion): [`settle`] them, and
/// tell the allies and the people. Returns whether all of it worked.
///
/// Without [`DeletionLists`] nothing is deleted, because a restored backup could bring it back.
pub async fn carry_out(state: &Arc<AppState>) -> bool {
    let now = state.clock.now_unix_ts();
    let mut all_done = true;
    let mut has_messages = false;
    if state.deletion_lists.is_some() {
        (has_messages, all_done) = start_scheduled(state, now);
        let of_thread = Arc::clone(state);
        // The folder of the backups can take seconds to answer.
        let settled = tokio::task::spawn_blocking(move || {
            of_thread.deletion_lists.as_ref().map(|lists| {
                let records = settle(&of_thread.db, &of_thread.server_keypair, lists, now)?;
                let accounts = ally_deletion::settle(&of_thread.db, lists, now)?;
                Ok::<_, DbError>((records, accounts))
            })
        })
        .await;
        match settled {
            Ok(Some(Ok((records, accounts)))) => {
                all_done &= records.all_done && accounts.all_done;
                has_messages |= records.deleted > 0 || !accounts.deleted.is_empty();
                tell_deleted(state, records.addresses, now);
                ally_deletion::tell_deleted(state, accounts.deleted, now);
            }
            Ok(None) => {}
            Ok(Some(Err(err))) => {
                all_done = false;
                tracing::error!(error = %err, "the deletions that wait could not be read");
            }
            Err(err) => {
                all_done = false;
                tracing::error!(error = %err, "carrying out deletions stopped");
            }
        }
    }
    for told in [tell(state, now), ally_deletion::tell(state, now)] {
        match told {
            Ok(is_new) => has_messages |= is_new,
            Err(err) => {
                all_done = false;
                tracing::error!(error = %err, "messages about deletions wait for the next sweep");
            }
        }
    }
    if has_messages && let Err(err) = send_again(state) {
        all_done = false;
        tracing::error!(error = %err, "messages about deletions not sent yet");
    }
    all_done
}

fn tell_deleted(state: &AppState, addresses: Vec<PersonAddress>, now: u64) {
    if addresses.is_empty() {
        return;
    }
    match state.db.utc_date(now) {
        Ok(on) => {
            for address in addresses {
                mail(
                    state,
                    address,
                    PersonMail::Deleted { on: on.clone() }.parts(),
                );
            }
        }
        Err(err) => tracing::error!(error = %err, "a person was not told of their deletion"),
    }
}

/// Tell people that somebody asked for the deletion of their record, and people and allies of each one that was called off.
/// Each is told once. Returns whether there are new messages to allies.
fn tell(state: &AppState, now: u64) -> Result<bool, DbError> {
    let called_off = state.db.deletions_called_off()?;
    for untold in &called_off {
        let address = state.db.in_transaction(|tx| {
            tx.tell_called_off(untold, now)?;
            tx.person_address(&untold.user_id)
        })?;
        if let Some(address) = address {
            mail(state, address, PersonMail::CalledOff.parts());
        }
    }
    for untold in state.db.deletions_to_tell_person()? {
        let (address, deletion, due_at) = state.db.in_transaction(|tx| {
            tx.mark_start_told_to_person(&untold, now)?;
            let deletion = tx.latest_record_deletion(&untold.user_id)?;
            let due_at = match &deletion {
                Some(deletion) => tx.deletion_due_at(deletion, now)?,
                None => now,
            };
            Ok::<_, DbError>((tx.person_address(&untold.user_id)?, deletion, due_at))
        })?;
        if let Some((address, deletion)) = address.zip(deletion) {
            let text = PersonMail::Started {
                by: deletion.started_by,
                asked: state.db.utc_date(deletion.asked_at)?,
                due: state.db.utc_date(due_at)?,
            };
            mail(state, address, text.parts());
        }
    }
    Ok(!called_off.is_empty())
}

/// Send an email to a person or an ally from the mail account of the operator, if there is one, without waiting for it.
///
/// It is tried for about an hour. The address is only in memory, so that nothing of a deleted record stays in the database.
/// A stop of the server therefore loses the email.
pub(crate) fn mail(
    state: &AppState,
    PersonAddress(address): PersonAddress,
    (subject, body): (&'static str, String),
) {
    let Some(account) = state.dispatcher.mail_account() else {
        return;
    };
    // No reason is logged, because one can quote the address.
    let Ok(notifier) = account.notifier(address) else {
        tracing::warn!(
            "an email about deleting data was not sent, because the address of the person cannot be used"
        );
        return;
    };
    tokio::spawn(async move {
        for wait in MAIL_WAITS {
            tokio::time::sleep(wait).await;
            let sending = notifier.send_text(subject.to_owned(), body.clone());
            if matches!(
                tokio::time::timeout(DELIVERY_TIMEOUT, sending).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
        tracing::warn!(
            "an email about deleting data was not sent, because the mail server did not take it"
        );
    });
}

/// How the list of deletions stands, for whoever runs the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionListState {
    /// Nobody looked yet.
    Unknown,
    /// It is beside the database and in the folder of the backups.
    Complete,
    /// It is only beside the database, because no folder for backups is named.
    OnlyBesideDatabase,
    /// It could not be saved beside the database.
    NotSaved,
    /// It could not be read from or saved in the folder of the backups.
    NotInBackupFolder,
    /// The file was missing. So a record that was deleted may be back, and nobody knows.
    Incomplete,
    /// A deletion in it could not be repeated, so a record or an account that was deleted is back.
    NotRepeated,
    /// The file beside the database is there and cannot be read.
    Damaged,
}

/// How the file beside the database is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Beside {
    /// Nobody looked yet.
    #[default]
    Unknown,
    Fine,
    NotSaved,
    Damaged,
}

#[derive(Debug, Default)]
struct Status {
    beside: Beside,
    backup_problem: bool,
    /// Since when it is known that the file was lost.
    incomplete_since: Option<u64>,
    /// Lines that could not be repeated or whose check value is wrong. They stay in the file.
    left: BTreeMap<String, ListedLine>,
    /// Whether there is something new to save.
    has_news: bool,
    /// Whether the write-ahead log still has to be emptied.
    wal_is_full: bool,
}

/// The files with the list of deletions.
#[derive(Debug)]
pub struct DeletionLists {
    beside: PathBuf,
    in_backups: Option<PathBuf>,
    /// Set while a thread waits for the folder of the backups, so that a drive that never answers holds up one only.
    is_waiting: Arc<AtomicBool>,
    status: Mutex<Status>,
}

/// One deletion in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedLine {
    /// Left out for a record, so that a line looks as before accounts could be deleted.
    #[serde(default, skip_serializing_if = "ListedKind::is_record")]
    kind: ListedKind,
    id: String,
    #[serde(rename = "user_id")]
    subject_id: String,
    asked_at: u64,
    deleted_at: u64,
    started_by: RemovalStarter,
    check: String,
}

impl ListedLine {
    fn new(db: &Database, listed: &ListedDeletion) -> Self {
        Self {
            kind: listed.kind,
            id: listed.id.clone(),
            subject_id: listed.subject_id.clone(),
            asked_at: listed.asked_at,
            deleted_at: listed.deleted_at,
            started_by: listed.started_by,
            check: db.deletion_check(listed),
        }
    }

    fn listed(&self) -> ListedDeletion {
        ListedDeletion {
            kind: self.kind,
            id: self.id.clone(),
            subject_id: self.subject_id.clone(),
            asked_at: self.asked_at,
            deleted_at: self.deleted_at,
            started_by: self.started_by,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    version: u32,
    /// Since when it is known that an earlier file was lost, and that lines can be missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incomplete_since: Option<u64>,
    deletions: Vec<ListedLine>,
}

impl ListFile {
    /// `None` if there is no file.
    fn read(path: &Path) -> io::Result<Option<Self>> {
        let text = match std::fs::read(path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        // The error of the parser could quote an ID.
        serde_json::from_slice::<Self>(&text)
            .ok()
            .filter(|file| file.version == FORMAT_VERSION)
            .map(Some)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "it is not a list of deletions"))
    }

    /// Save this list at `path`, together with what only the file there has. So a file that could not be read before, or
    /// that somebody put back, loses nothing. A file that cannot be read stays as it is.
    fn merge_into(mut self, path: &Path) -> io::Result<Self> {
        if let Some(there) = Self::read(path)? {
            self.incomplete_since = self.incomplete_since.min(there.incomplete_since);
            for line in there.deletions {
                if !self.deletions.iter().any(|known| known.id == line.id) {
                    self.deletions.push(line);
                }
            }
        }
        let mut text = serde_json::to_string_pretty(&self)?;
        text.push('\n');
        replace_private_file(path, &text)?;
        Ok(self)
    }
}

impl DeletionLists {
    /// The files that belong to the database at `db_path`: the path followed by `.deletions`, and a file of the same name in
    /// `backup_dir`.
    #[must_use]
    pub fn new(db_path: &Path, backup_dir: Option<&Path>) -> Self {
        let with_ending = |name: &std::ffi::OsStr| {
            let mut name: OsString = name.to_owned();
            name.push(".deletions");
            name
        };
        Self {
            beside: with_ending(db_path.as_os_str()).into(),
            in_backups: backup_dir
                .zip(db_path.file_name())
                .map(|(dir, name)| dir.join(with_ending(name))),
            is_waiting: Arc::default(),
            status: Mutex::default(),
        }
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How the list stands. The worst problem counts.
    #[must_use]
    pub fn state(&self) -> DeletionListState {
        let status = self.status();
        if status.beside == Beside::Unknown {
            DeletionListState::Unknown
        } else if status.beside == Beside::Damaged {
            DeletionListState::Damaged
        } else if !status.left.is_empty() {
            DeletionListState::NotRepeated
        } else if status.incomplete_since.is_some() {
            DeletionListState::Incomplete
        } else if status.beside == Beside::NotSaved {
            DeletionListState::NotSaved
        } else if status.backup_problem {
            DeletionListState::NotInBackupFolder
        } else if self.in_backups.is_none() {
            DeletionListState::OnlyBesideDatabase
        } else {
            DeletionListState::Complete
        }
    }

    pub(crate) fn is_damaged(&self) -> bool {
        self.status().beside == Beside::Damaged
    }

    pub(crate) fn has_news(&self) {
        let mut status = self.status();
        status.has_news = true;
        status.wal_is_full = true;
    }

    /// Delete again what the list has and the database does not know of, and save the list. Call it before the server
    /// answers anybody.
    ///
    /// What could not be repeated or read is in the log and in [`Self::state`]. The server starts all the same, because a
    /// server that is off protects nobody.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the database cannot say which deletions it knows.
    pub fn repeat(&self, db: &Database, keypair: &ServerKeypair, now: u64) -> Result<(), DbError> {
        let beside = ListFile::read(&self.beside);
        let in_backups = match &self.in_backups {
            Some(path) => {
                let path = path.clone();
                self.ask_backup_folder(move || ListFile::read(&path))
            }
            None => Ok(None),
        };
        let had_list = db.begin_deletion_list(now)?;
        let mut status = Status {
            beside: if beside.is_err() {
                Beside::Damaged
            } else {
                Beside::Fine
            },
            backup_problem: in_backups.is_err(),
            has_news: true,
            wal_is_full: true,
            ..Status::default()
        };
        for (problem, place) in [
            (beside.as_ref().err(), "beside the database"),
            (in_backups.as_ref().err(), "in the folder of the backups"),
        ] {
            if let Some(err) = problem {
                tracing::error!(place, error = %err, "the list of deletions cannot be read, so a deleted record or account may be back");
            }
        }

        let files: Vec<ListFile> = [beside, in_backups]
            .into_iter()
            .filter_map(Result::ok)
            .flatten()
            .collect();
        // A file that is whole makes up for one that was started anew.
        status.incomplete_since = if files.is_empty() {
            had_list.then_some(now)
        } else {
            files
                .iter()
                .map(|file| file.incomplete_since)
                .min()
                .flatten()
        };
        if status.incomplete_since.is_some() {
            tracing::error!(
                file = %self.beside.display(),
                "the list of deletions was lost. If this database is from a backup, records and accounts that were deleted \
                 since then are back, and the server cannot tell"
            );
        } else if files.is_empty() && status.beside == Beside::Fine && !status.backup_problem {
            tracing::info!(file = %self.beside.display(), "started the list of deletions");
        }

        let mut done: BTreeSet<String> = db.listed_deletions()?.into_iter().map(|l| l.id).collect();
        for line in files.into_iter().flat_map(|file| file.deletions) {
            // Both files have it, or the database knows of it.
            if done.contains(&line.id) || status.left.contains_key(&line.check) {
                continue;
            }
            let listed = line.listed();
            if !db.is_genuine_deletion(&listed, &line.check) {
                tracing::error!(
                    "a line in the list of deletions was not written with the keys of this server, so it was not repeated"
                );
                status.left.insert(line.check.clone(), line);
                continue;
            }
            let repeated = match listed.kind {
                ListedKind::Record => db.repeat_record_deletion(&listed, keypair, now),
                ListedKind::AllyAccount => db.repeat_ally_deletion(&listed, now),
            };
            match repeated {
                Ok(was_back) => {
                    if was_back {
                        tracing::warn!(deletion_id = %line.id, "a deleted record or account was back, and was deleted again");
                    }
                    done.insert(line.id);
                }
                Err(err) => {
                    tracing::error!(deletion_id = %line.id, error = %err, "a deleted record or account is back and was not deleted again");
                    status.left.insert(line.check.clone(), line);
                }
            }
        }
        *self.status() = status;
        self.save_news(db);
        Ok(())
    }

    /// Save the list if there is something new, and empty the write-ahead log, which still has what was deleted. Returns
    /// whether nothing is left to do. What failed is tried again the next time.
    pub(crate) fn save_news(&self, db: &Database) -> bool {
        let mut status = self.status();
        if status.wal_is_full {
            match db.empty_write_ahead_log() {
                Ok(true) => status.wal_is_full = false,
                Ok(false) => tracing::warn!(
                    "the write-ahead log still has deleted data, because somebody else reads the database. The server tries again"
                ),
                Err(err) => tracing::error!(error = %err, "could not empty the write-ahead log"),
            }
        }
        if status.has_news
            && let Err(err) = self.save(db, &mut status)
        {
            tracing::error!(error = %err, "could not read which deletions the list must have");
        }
        !status.wal_is_full && !status.has_news
    }

    fn save(&self, db: &Database, status: &mut Status) -> Result<(), DbError> {
        let mut deletions: Vec<ListedLine> = db
            .listed_deletions()?
            .iter()
            .map(|listed| ListedLine::new(db, listed))
            .collect();
        let known: Vec<String> = deletions.iter().map(|line| line.id.clone()).collect();
        deletions.extend(
            status
                .left
                .values()
                .filter(|line| !known.contains(&line.id))
                .cloned(),
        );
        let file = ListFile {
            version: FORMAT_VERSION,
            incomplete_since: status.incomplete_since,
            deletions,
        };
        let mut found = Vec::new();
        // A file that could not be read at the start is left as it is, and nothing more is deleted.
        if status.beside != Beside::Damaged {
            status.beside = match file.clone().merge_into(&self.beside) {
                Ok(merged) => {
                    found.push(merged);
                    Beside::Fine
                }
                Err(err) => {
                    tracing::error!(file = %self.beside.display(), error = %err, "could not save the list of deletions");
                    Beside::NotSaved
                }
            };
        }
        if let Some(path) = &self.in_backups {
            let path = path.clone();
            let to_merge = file.clone();
            let was_known = status.backup_problem;
            status.backup_problem = false;
            match self.ask_backup_folder(move || to_merge.merge_into(&path)) {
                Ok(merged) => found.push(merged),
                Err(err) => {
                    status.backup_problem = true;
                    if !was_known {
                        tracing::error!(
                            error = %err,
                            "could not save the list of deletions in the folder of the backups. A backup that is \
                             restored without it can bring a deleted record or account back"
                        );
                    }
                }
            }
        }
        let mut has_more = false;
        for merged in found {
            has_more |= merged != file;
            status.incomplete_since = status.incomplete_since.min(merged.incomplete_since);
            for line in merged.deletions {
                if !file.deletions.iter().any(|known| known.id == line.id) {
                    status.left.insert(line.check.clone(), line);
                }
            }
        }
        // The other file has to get it as well.
        status.has_news = has_more || status.backup_problem || status.beside == Beside::NotSaved;
        if has_more {
            tracing::warn!(
                "a file with deletions that this server had not read was put back. Restart the server"
            );
        }
        Ok(())
    }

    /// Run `work` in a thread, and give up after [`BACKUP_LIMIT`].
    fn ask_backup_folder<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        if self.is_waiting.swap(true, Ordering::AcqRel) {
            return Err(ErrorKind::TimedOut.into());
        }
        let is_waiting = Arc::clone(&self.is_waiting);
        let (answer, wait) = mpsc::channel();
        std::thread::spawn(move || {
            let done = work();
            is_waiting.store(false, Ordering::Release);
            // Nobody waits any more if it took too long.
            let _ = answer.send(done);
        });
        wait.recv_timeout(BACKUP_LIMIT)
            .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
    }
}
