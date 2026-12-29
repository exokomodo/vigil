//! What is said when whoever runs the server turned the sign-in of an ally off or on: to the ally, to the other allies of
//! the people whom they help, and to these people.
//!
//! The texts name nobody, because they pass through other services. The console says who it is.

use vigil_core::TelemetrySeverity;

use crate::db::{Database, DbError};
use crate::notify::{AlertDetails, AlertKind, NoticeKind};

pub(crate) const ALLY_OFF: AlertKind = AlertKind::Notice(NoticeKind::AllySignInTurnedOff);
pub(crate) const OWN_OFF: AlertKind = AlertKind::Notice(NoticeKind::OwnSignInTurnedOff);
pub(crate) const ALLY_ON: AlertKind = AlertKind::Notice(NoticeKind::AllySignInTurnedOn);
pub(crate) const OWN_ON: AlertKind = AlertKind::Notice(NoticeKind::OwnSignInTurnedOn);

/// They go to every channel that is switched on, also one that is set to serious alerts only. Otherwise somebody could be
/// left without an ally who can act, and nobody would know.
pub(crate) const SWITCH_KINDS: [AlertKind; 4] = [ALLY_OFF, OWN_OFF, ALLY_ON, OWN_ON];

/// The severity of the messages.
pub(crate) const fn severity(is_on: bool) -> TelemetrySeverity {
    if is_on {
        TelemetrySeverity::Warn
    } else {
        TelemetrySeverity::HighTamper
    }
}

/// One message to a channel. It can arrive days late, so it has to stay true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchAlert {
    /// Whether the sign-in was turned on.
    pub is_on: bool,
    /// Whether the message is for the ally whose sign-in it is.
    pub is_own: bool,
    /// The day, in UTC, because nobody knows the time zone of an ally.
    pub day: String,
}

impl SwitchAlert {
    /// The message of this kind that was stored at `raised_at`. `None` for every other kind.
    pub(crate) fn stored(
        db: &Database,
        kind: &str,
        raised_at: u64,
    ) -> Result<Option<(AlertKind, AlertDetails)>, DbError> {
        let Some(kind) = SWITCH_KINDS
            .into_iter()
            .find(|known| known.as_str() == kind)
        else {
            return Ok(None);
        };
        let alert = Self {
            is_on: matches!(kind, ALLY_ON | OWN_ON),
            is_own: matches!(kind, OWN_OFF | OWN_ON),
            day: db.utc_date(raised_at)?,
        };
        Ok(Some((kind, AlertDetails::SignInSwitch(alert))))
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        serde_json::json!({ "changed_on": self.day })
    }

    pub(crate) fn text(&self) -> String {
        let day = &self.day;
        match (self.is_own, self.is_on) {
            (true, false) => format!(
                "On {day} whoever runs the server turned off your sign-in to Vigil. You were signed out, and can neither \
                 sign in nor set a new password until they turn it on again. Codes and invitations that you made and nobody used no longer work. You still get alerts, and \
                 nothing changed on a device. The people you help and their other allies are told. If you did not expect this, ask whoever \
                 runs the server, and talk to the people you help."
            ),
            (true, true) => format!(
                "On {day} whoever runs the server turned on your sign-in to Vigil again. Your password is the one you had. \
                 If somebody else may know it, change it now. The people you help and their other allies are told."
            ),
            (false, false) => format!(
                "On {day} whoever runs the server turned off the sign-in of an ally who helps a person that you help too. \
                 The ally still gets alerts, and nothing changed on a device. But they can see and approve nothing in the \
                 console while it is off, and codes and invitations that they made and nobody used no longer work. The console says who it is and how it stands now. If you did not expect this, \
                 ask the ally and the person."
            ),
            (false, true) => format!(
                "On {day} whoever runs the server turned on the sign-in of an ally again who helps a person that you help \
                 too. The console says who it is and how it stands now. If you did not expect this, ask the ally."
            ),
        }
    }

    /// The subject and the body of the email to the ally.
    pub(crate) fn mail_to_ally(day: &str, is_on: bool) -> (&'static str, String) {
        let subject = if is_on {
            "Vigil: your sign-in was turned on again"
        } else {
            "Vigil: your sign-in was turned off"
        };
        let alert = Self {
            is_on,
            is_own: true,
            day: day.to_owned(),
        };
        (subject, format!("{}\n", alert.text()))
    }

    /// The same for a person whom the ally helps.
    pub(crate) fn mail_to_person(day: &str, is_on: bool) -> (&'static str, String) {
        if is_on {
            (
                "Vigil: the sign-in of your ally was turned on again",
                format!(
                    "On {day} whoever runs the server turned on the sign-in of one of your allies again. Your page says who \
                     it is.\n"
                ),
            )
        } else {
            (
                "Vigil: the sign-in of one of your allies was turned off",
                format!(
                    "On {day} whoever runs the server turned off the sign-in of one of your allies. Your page says who it \
                     is. They still get alerts, and nothing changed on your devices. But they can see and approve nothing \
                     in Vigil while it is off. A code from them that you have not used no longer works, so ask another \
                     ally for a new one. If nobody else helps you, your requests wait until then.\n\n\
                     If you did not expect this, ask your ally and whoever runs the server.\n"
                ),
            )
        }
    }
}
