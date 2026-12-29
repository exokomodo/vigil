//! What is said when the account of an ally is to be deleted: to the ally, to the other allies of the people whom they help,
//! and to these people.
//!
//! The texts name nobody, because they pass through other services. The console says who it is.

use vigil_core::TelemetrySeverity;

use crate::db::{Database, DbError};
use crate::notify::{AlertDetails, AlertKind, NoticeKind};
use crate::record_deletion::WAIT_SECS;

pub(crate) const STARTED: AlertKind = AlertKind::Notice(NoticeKind::AllyDeletionStarted);
pub(crate) const OWN_STARTED: AlertKind = AlertKind::Notice(NoticeKind::OwnDeletionStarted);
pub(crate) const CALLED_OFF: AlertKind = AlertKind::Notice(NoticeKind::AllyDeletionCalledOff);
pub(crate) const DELETED: AlertKind = AlertKind::Notice(NoticeKind::AllyAccountDeleted);

/// Everything that channels are told about the deletion of an account. It goes to every channel that is switched on, also
/// one that is set to serious alerts only.
pub(crate) const ALLY_KINDS: [AlertKind; 4] = [STARTED, OWN_STARTED, CALLED_OFF, DELETED];

/// The severity of all of them.
pub(crate) const SEVERITY: TelemetrySeverity = TelemetrySeverity::Warn;

/// One message to a channel. The dates are in UTC, because nobody knows the time zone of an ally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllyAlert {
    /// To the other allies: somebody asked for the deletion.
    Started {
        /// The day.
        asked: String,
        /// The first day on which the account can go.
        due: String,
    },
    /// To the ally whose account it is.
    OwnStarted {
        /// The day.
        asked: String,
        /// The first day on which the account can go.
        due: String,
    },
    /// To all of them: nothing is deleted.
    CalledOff,
    /// To the other allies: the account is gone.
    Deleted {
        /// The day.
        on: String,
    },
}

impl AllyAlert {
    /// The message of this kind that was stored at `raised_at`. `None` for every other kind.
    pub(crate) fn stored(
        db: &Database,
        kind: &str,
        raised_at: u64,
    ) -> Result<Option<(AlertKind, AlertDetails)>, DbError> {
        let Some(kind) = ALLY_KINDS.into_iter().find(|known| known.as_str() == kind) else {
            return Ok(None);
        };
        let on = db.utc_date(raised_at)?;
        let due = db.utc_date(raised_at.saturating_add(WAIT_SECS))?;
        let alert = match kind {
            STARTED => Self::Started { asked: on, due },
            OWN_STARTED => Self::OwnStarted { asked: on, due },
            DELETED => Self::Deleted { on },
            _ => Self::CalledOff,
        };
        Ok(Some((kind, AlertDetails::AllyDeletion(alert))))
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        match self {
            Self::Started { due, .. } | Self::OwnStarted { due, .. } => {
                serde_json::json!({ "deleted_at_the_earliest": due })
            }
            Self::CalledOff => serde_json::json!({}),
            Self::Deleted { on } => serde_json::json!({ "deleted_on": on }),
        }
    }

    pub(crate) fn text(&self) -> String {
        match self {
            Self::Started { asked, due } => format!(
                "On {asked} somebody asked to delete the account of an ally who helps a person that you help too. It is \
                 deleted on {due} at the earliest. What this ally did for the person stays in the record, without their \
                 name. Talk to them if you did not expect this."
            ),
            Self::OwnStarted { asked, due } => format!(
                "On {asked} somebody asked to delete your Vigil account: you in the console, or whoever runs the server \
                 with a command. It is deleted on {due} at the earliest. If you do not want that, sign in and cancel it, or \
                 ask whoever runs the server if you cannot sign in. \
                 If it was neither of you, change your password too, and tell whoever runs the server."
            ),
            Self::CalledOff => CALLED_OFF_TEXT.to_owned(),
            Self::Deleted { on } => format!(
                "The account of an ally who helped a person that you help too was deleted on {on}. What they did for the \
                 person stays in the record, without their name."
            ),
        }
    }
}

const CALLED_OFF_TEXT: &str = "The account of an ally that was to be deleted stays. The ally or whoever runs the server \
     cancelled the deletion, or others need the account.";

/// One email to the ally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AllyMail {
    Started { asked: String, due: String },
    CalledOff,
    Deleted { on: String },
}

impl AllyMail {
    /// The subject and the body.
    pub(crate) fn to_ally(&self) -> (&'static str, String) {
        match self {
            Self::Started { asked, due } => (
                "Vigil: your account is to be deleted",
                format!(
                    "{}\n",
                    AllyAlert::OwnStarted {
                        asked: asked.clone(),
                        due: due.clone()
                    }
                    .text()
                ),
            ),
            Self::CalledOff => (
                "Vigil: your account stays",
                "Your Vigil account was to be deleted, and stays. You or whoever runs the server cancelled the deletion, or \
                 others need the account. Sign in to see what is still open.\n"
                    .to_owned(),
            ),
            Self::Deleted { on } => (
                "Vigil: your account was deleted",
                format!(
                    "Your Vigil account was deleted on {on}, with your name, your address, your password, your alert \
                     channels and your private notes. You cannot sign in any more.\n\n\
                     What you did for the people whom you helped stays in their records, without your name. Your public \
                     key stays too, because old signatures could not be checked otherwise. A law or a hold can keep \
                     parts for longer, and we may not be allowed to tell you.\n\n\
                     Copies of the database can still have your data for a while. Whoever runs the server knows for how \
                     long. This is the last message.\n"
                ),
            ),
        }
    }

    /// The same for a person whom the ally helps.
    pub(crate) fn to_person(&self) -> (&'static str, String) {
        match self {
            Self::Started { asked, due } => (
                "Vigil: one of your allies is leaving",
                format!(
                    "On {asked} somebody asked to delete the account of one of your allies. It is deleted on {due} at the \
                     earliest. Your page says who it is. What they did stays in your record, without their name. If you \
                     need the name, save a copy of your record on your page before then.\n\n\
                     Your devices stay protected. The account can only go if no device needs it.\n"
                ),
            ),
            Self::CalledOff => (
                "Vigil: your ally stays",
                "The account of one of your allies was to be deleted, and stays. The deletion was cancelled, or others \
                 need the account.\n"
                    .to_owned(),
            ),
            Self::Deleted { on } => (
                "Vigil: an ally left",
                format!(
                    "The account of one of your allies was deleted on {on}. What they did stays in your record, without \
                     their name. Your devices stay protected.\n"
                ),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_names_its_dates_and_none_speaks_of_a_hold_that_is_on() {
        let (asked, due) = ("2027-01-02".to_owned(), "2027-01-16".to_owned());
        let started = AllyMail::Started {
            asked: asked.clone(),
            due: due.clone(),
        };
        for text in [
            AllyAlert::Started {
                asked: asked.clone(),
                due: due.clone(),
            }
            .text(),
            started.to_ally().1,
            started.to_person().1,
        ] {
            assert!(text.contains(&asked) && text.contains(&due));
        }
        for text in [
            CALLED_OFF_TEXT.to_owned(),
            AllyMail::CalledOff.to_ally().1,
            AllyMail::CalledOff.to_person().1,
        ] {
            assert!(!text.to_lowercase().contains("hold"));
        }
    }
}
