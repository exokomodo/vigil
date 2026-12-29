//! What the allies and the person are told when a record is to be deleted.
//!
//! The texts name nobody, because they pass through other services. A deletion that somebody cancelled and one that a
//! condition stopped have the same text. Otherwise an ally who sees that no condition was open would know that there is a
//! hold that they may not know of.

use vigil_core::{RemovalStarter, TelemetrySeverity};

use crate::notify::{ABOUT_NOTHING, AlertDetails, AlertKind, AlertMessage, NoticeKind};

pub(crate) const STARTED: AlertKind = AlertKind::Notice(NoticeKind::RecordDeletionStarted);
pub(crate) const CALLED_OFF: AlertKind = AlertKind::Notice(NoticeKind::RecordDeletionCalledOff);
pub(crate) const DELETED: AlertKind = AlertKind::Notice(NoticeKind::RecordDeleted);

/// Everything that the allies are told about a deletion. Each goes to every ally in any role, on every channel that is
/// switched on, also one that is set to serious alerts only.
pub(crate) const DELETION_KINDS: [AlertKind; 3] = [STARTED, CALLED_OFF, DELETED];

/// The severity of all of them.
pub(crate) const SEVERITY: TelemetrySeverity = TelemetrySeverity::Warn;

/// What nobody may be told: whether a deletion was cancelled or stopped, and why.
pub(crate) const CALLED_OFF_TEXT: &str = "Nothing was deleted, and the record stays. Somebody cancelled the deletion on \
     the page of the person or with a command on the server, or something stood in its way. Vigil never says which.";

/// One message to the allies. The times are written in UTC, because nobody knows the time zone of an ally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletionAlert {
    /// Somebody asked for the deletion.
    Started {
        /// Who asked.
        by: RemovalStarter,
        /// When.
        asked: String,
        /// When the record goes at the earliest.
        due: String,
    },
    /// Nothing is deleted. It never says whether somebody cancelled it or a condition stopped it.
    CalledOff,
    /// The record is gone. This is all that a former ally learns.
    Deleted {
        /// The day.
        on: String,
    },
}

impl DeletionAlert {
    const fn kind(&self) -> AlertKind {
        match self {
            Self::Started { .. } => STARTED,
            Self::CalledOff => CALLED_OFF,
            Self::Deleted { .. } => DELETED,
        }
    }

    /// The message about the record of `user_id`, which the last one never names.
    pub(crate) fn message(self, user_id: &str, raised_at: u64) -> AlertMessage {
        let user_id = if matches!(self, Self::Deleted { .. }) {
            ABOUT_NOTHING
        } else {
            user_id
        };
        AlertMessage::new(
            SEVERITY,
            self.kind(),
            ABOUT_NOTHING,
            user_id,
            raised_at,
            &AlertDetails::RecordDeletion(self),
        )
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        match self {
            Self::Started { due, .. } => serde_json::json!({ "deleted_at_the_earliest": due }),
            Self::CalledOff => serde_json::json!({}),
            Self::Deleted { on } => serde_json::json!({ "deleted_on": on }),
        }
    }

    pub(crate) fn text(&self) -> String {
        match self {
            Self::Started {
                by: RemovalStarter::Schedule,
                due,
                ..
            } => format!(
                "The last device of a person you help was released from Vigil a year ago or more. So the server will \
                 delete everything that it has about them, on {due} at the earliest. Until then you can read the record. \
                 The person can keep it for another year, on their page. If there is a court case or an investigation, or \
                 you expect one, set a hold in the console or tell whoever runs the server now."
            ),
            Self::Started { by, asked, due } => format!(
                "On {asked} somebody asked to delete everything that this server has about a person you help. {} It is \
                 deleted on {due} at the earliest. Until then you can read the record, and the deletion can be \
                 cancelled. If there is a court case or an investigation, or you expect one, set a hold in the console \
                 or tell whoever runs the server now.",
                match by {
                    RemovalStarter::Operator =>
                        "Whoever runs the server asked for it, with a command. Ask them why, and talk to the person.",
                    RemovalStarter::Person | RemovalStarter::Schedule =>
                        "It was asked for on the page of the person. Allies make the codes for that page, so please \
                         talk to the person and make sure that it was them.",
                }
            ),
            Self::CalledOff => format!(
                "{CALLED_OFF_TEXT} For a deletion somebody has to ask again. If nobody does and no device is \
                 enrolled, the server starts one after a year. You are told again either way."
            ),
            Self::Deleted { on } => {
                format!("A record that you had access to was deleted on {on}.")
            }
        }
    }
}

/// One email to the person. An ally can have set the address, so it says nothing that an ally may not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PersonMail {
    Started {
        by: RemovalStarter,
        asked: String,
        due: String,
    },
    CalledOff,
    Deleted {
        on: String,
    },
}

impl PersonMail {
    pub(crate) const fn subject(&self) -> &'static str {
        match self {
            Self::Started { .. } => "Vigil: your record is to be deleted",
            Self::CalledOff => "Vigil: the deletion of your record was called off",
            Self::Deleted { .. } => "Vigil: your record was deleted",
        }
    }

    /// The subject and the body.
    pub(crate) fn parts(&self) -> (&'static str, String) {
        (self.subject(), self.body())
    }

    pub(crate) fn body(&self) -> String {
        match self {
            Self::Started {
                by: RemovalStarter::Schedule,
                due,
                ..
            } => format!(
                "Your last device was released from Vigil a year ago or more. So the server will delete everything that it has \
                 about you, on {due} at the earliest. Your allies can see it, and those who have alerts switched on get a \
                 message.\n\n\
                 You need not do anything. If you want to have a copy, save it on your page before then.\n\n\
                 If you want to keep your record for another year, sign in to your page and cancel the deletion. An ally or \
                 whoever runs the server can make a code for you to sign in.\n\n\
                 If there is a court case or an investigation, or you expect one, cancel it and ask a lawyer.\n"
            ),
            Self::Started { asked, due, .. } => format!(
                "On {asked} somebody asked on your Vigil page, or with a command on the server, to delete everything \
                 that the server has about you. It is deleted on {due} at the earliest. Your allies can see it, and those \
                 who have alerts switched on get a message.\n\n\
                 If this was you, save a copy of your record on your page before then.\n\n\
                 If it was not you, sign in to your page and cancel it. Then talk to your allies and to whoever runs the \
                 server. Allies make the codes for your page, so one of them could have done this in your name.\n\n\
                 If there is a court case or an investigation, or you expect one, cancel it and ask a lawyer.\n"
            ),
            Self::CalledOff => format!(
                "{CALLED_OFF_TEXT}\n\nIf you still want your record to be deleted, you can ask for it again on your \
                 page. If nobody does and no device is enrolled, the server starts a deletion after a year, and tells you \
                 first.\n"
            ),
            Self::Deleted { on } => format!(
                "Everything that the Vigil server had about you was deleted on {on}. You cannot sign in any more.\n\n\
                 Copies of the database can still have your data for a while. Whoever runs the server knows for how \
                 long. Messages that were sent and files that somebody saved are not deleted.\n\n\
                 This is the last message. The server no longer has your address.\n"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_message_says_only_the_date() {
        let alert = DeletionAlert::Deleted {
            on: "2027-03-03".to_owned(),
        }
        .message("usr_sam", 5);
        assert_eq!(
            alert.body,
            "A record that you had access to was deleted on 2027-03-03."
        );
        assert_eq!(
            (alert.user_id.as_str(), alert.device_id.as_str()),
            ("none", "none")
        );
    }

    #[test]
    fn nobody_is_told_why_a_deletion_was_called_off() {
        for text in [
            DeletionAlert::CalledOff.text(),
            PersonMail::CalledOff.body(),
        ] {
            assert!(text.contains(CALLED_OFF_TEXT));
            assert!(!text.to_lowercase().contains("hold"));
        }
    }
}
