//! Deleting the account of an ally: who may ask, the wait of 14 days, and who is told. [`crate::db`] has the conditions and
//! deletes, and its triggers check the most important conditions on their own.
//!
//! The ally asks in the console ([`crate::ally_deletion_routes`]) and the operator with a command, for an ally who does not
//! answer. The scheduler calls [`settle`] and [`tell`] through [`crate::record_deletion::carry_out`]. **A lawyer has to look
//! at this before anybody outside the owner's household uses it** (#690).
//!
//! A hold that the ally may not know of never changes an answer or stops anything. What it keeps is copied apart when the
//! account goes, and the text about that is the same for everybody.

use vigil_core::RemovalStarter;

use crate::AppState;
use crate::ally_deletion_alerts::AllyMail;
use crate::db::ally_deletion::ToTell;
use crate::db::{
    AllyAddresses, AllyDeletion, AllyObstacle, AllySettled, Database, DbError, InTheWay,
};
use crate::record_deletion::{DeletionLists, mail};

/// Why a deletion was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    /// Others still need the account.
    #[error("the account cannot be deleted now")]
    Refused(Vec<InTheWay>),
    /// One is waiting already, or the database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Who writes the entry in the log.
fn actor(moderator_id: &str, by: RemovalStarter) -> Result<(&'static str, &str), DbError> {
    match by {
        RemovalStarter::Person => Ok(("moderator", moderator_id)),
        RemovalStarter::Operator => Ok(("operator", "vigil-server")),
        RemovalStarter::Schedule => Err(DbError::Conflict(
            "no account is deleted on schedule".to_owned(),
        )),
    }
}

/// Ask for the deletion of the account of `moderator_id`. Nothing is deleted before
/// [`WAIT_SECS`](crate::record_deletion::WAIT_SECS) are over.
///
/// `started_by` is the ally ([`RemovalStarter::Person`]) or the operator. The caller has to make sure who asks. All
/// messages to channels are stored in the same transaction.
///
/// The operator may see every hold, so for them a hidden one is a reason as well. An ally gets the same answer with and
/// without one.
///
/// # Errors
///
/// Returns [`AskError::Refused`] with everything that others still need the account for, or [`AskError::Db`] with
/// [`DbError::Conflict`] if a deletion is waiting already, or with another [`DbError`] on failure.
pub fn ask(
    db: &Database,
    moderator_id: &str,
    started_by: RemovalStarter,
    now: u64,
) -> Result<AllyDeletion, AskError> {
    let actor = actor(moderator_id, started_by)?;
    db.in_transaction(|tx| {
        if tx
            .latest_ally_deletion(moderator_id)?
            .is_some_and(|latest| latest.state == "waiting")
        {
            return Err(DbError::Conflict("a deletion is waiting already".to_owned()).into());
        }
        let mut obstacles = tx.ally_obstacles(moderator_id, now)?;
        if started_by == RemovalStarter::Operator
            && !obstacles
                .iter()
                .any(|found| found.what == AllyObstacle::Hold)
            && tx.has_held_person(moderator_id, now)?
        {
            obstacles.push(InTheWay {
                what: AllyObstacle::Hold,
                user_ids: Vec::new(),
            });
        }
        if !obstacles.is_empty() {
            return Err(AskError::Refused(obstacles));
        }
        let deletion = tx.insert_ally_deletion(moderator_id, started_by, now)?;
        tx.append_audit_log(
            actor.0,
            actor.1,
            "ALLY_DELETION_ASKED",
            Some(moderator_id),
            &serde_json::json!({ "due_at": deletion.due_at }),
            now,
        )?;
        tx.queue_ally_deletion_started(moderator_id, now)?;
        Ok(deletion)
    })
}

/// Cancel the waiting deletion of the account of `moderator_id`, as the ally or the operator. The caller has to make sure
/// who it is. The scheduler tells those concerned.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if none is waiting, or another [`DbError`] on failure.
pub fn cancel(
    db: &Database,
    moderator_id: &str,
    cancelled_by: RemovalStarter,
    now: u64,
) -> Result<(), DbError> {
    let actor = actor(moderator_id, cancelled_by)?;
    db.in_transaction(|tx| {
        let deletion = tx
            .latest_ally_deletion(moderator_id)?
            .filter(|latest| latest.state == "waiting")
            .ok_or_else(|| DbError::NotFound("no deletion is waiting".to_owned()))?;
        tx.end_ally_deletion(&deletion, actor, true, now)
    })
}

/// What [`settle`] did.
#[derive(Debug, Default)]
pub struct AllyReport {
    /// Where those concerned can be told, for each account that was deleted.
    pub deleted: Vec<AllyAddresses>,
    /// How many deletions were stopped, because others need the account.
    pub stopped: usize,
    /// Whether all of it worked. What failed deleted nothing and is tried again the next time.
    pub all_done: bool,
}

/// Carry out every deletion of an account whose time has come, stop those of accounts that others need again, and save the
/// list for backups.
///
/// # Errors
///
/// Returns [`DbError`] if the waiting deletions cannot be read.
pub fn settle(db: &Database, lists: &DeletionLists, now: u64) -> Result<AllyReport, DbError> {
    let mut report = AllyReport {
        all_done: true,
        ..AllyReport::default()
    };
    let waiting = db.waiting_ally_deletions()?;
    if !waiting.is_empty() && lists.is_damaged() {
        tracing::error!(
            "accounts wait for their deletion, because the list of deletions cannot be read"
        );
        report.all_done = false;
        return Ok(report);
    }
    for id in waiting {
        match db.settle_ally_deletion(&id, now) {
            Ok(AllySettled::Waiting) => {}
            Ok(AllySettled::Stopped) => report.stopped += 1,
            Ok(AllySettled::Deleted(addresses)) => {
                report.deleted.push(addresses);
                lists.has_news();
            }
            Err(err) => {
                report.all_done = false;
                tracing::error!(deletion_id = %id, error = %err, "an account was not deleted");
            }
        }
    }
    report.all_done &= lists.save_news(db);
    Ok(report)
}

/// Tell those concerned about each request that is new and each deletion that was called off, once. Returns whether there
/// are new messages to channels.
pub(crate) fn tell(state: &AppState, now: u64) -> Result<bool, DbError> {
    let called_off = state.db.untold_ally_deletions(ToTell::CalledOff)?;
    for deletion in &called_off {
        let addresses = state
            .db
            .in_transaction(|tx| tx.tell_of_ally_deletion(deletion, ToTell::CalledOff, now))?;
        mail_all(state, addresses, &AllyMail::CalledOff);
    }
    for deletion in state.db.untold_ally_deletions(ToTell::Start)? {
        let (addresses, due_at) = state.db.in_transaction(|tx| {
            Ok::<_, DbError>((
                tx.tell_of_ally_deletion(&deletion, ToTell::Start, now)?,
                tx.ally_deletion_due_at(&deletion, now)?,
            ))
        })?;
        let text = AllyMail::Started {
            asked: state.db.utc_date(deletion.asked_at)?,
            due: state.db.utc_date(due_at)?,
        };
        mail_all(state, addresses, &text);
    }
    Ok(!called_off.is_empty())
}

/// Send the last email about accounts that were deleted at `now`.
pub(crate) fn tell_deleted(state: &AppState, deleted: Vec<AllyAddresses>, now: u64) {
    if deleted.is_empty() {
        return;
    }
    match state.db.utc_date(now) {
        Ok(on) => {
            for addresses in deleted {
                mail_all(state, addresses, &AllyMail::Deleted { on: on.clone() });
            }
        }
        Err(err) => tracing::error!(error = %err, "nobody got an email about a deleted account"),
    }
}

fn mail_all(state: &AppState, addresses: AllyAddresses, text: &AllyMail) {
    if let Some(address) = addresses.ally {
        mail(state, address, text.to_ally());
    }
    for address in addresses.people {
        mail(state, address, text.to_person());
    }
}
