//! What everybody is told when data will be kept for a shorter time than before.
//!
//! The texts are about everybody on the server and name nobody, because they pass through other services.

use vigil_core::TelemetrySeverity;

use crate::db::KeptData;
use crate::notify::{AlertKind, NoticeKind};

pub(crate) const SHORTER: AlertKind = AlertKind::Notice(NoticeKind::EndDatesShorter);
pub(crate) const STAY: AlertKind = AlertKind::Notice(NoticeKind::EndDatesStay);

/// Both go to every ally in any role, on every channel that is switched on, also one that is set to serious alerts only.
pub(crate) const END_DATE_KINDS: [AlertKind; 2] = [SHORTER, STAY];

/// The severity of both.
pub(crate) const WARNING: TelemetrySeverity = TelemetrySeverity::Warn;

/// Said when a shorter time that was announced does not come.
pub(crate) const STAY_TEXT: &str = "Whoever runs this Vigil server had set a shorter time for how long something is \
     kept, and took that back before it applied. That data is kept at least as long as before.";

const fn name(data: KeptData) -> &'static str {
    match data {
        KeptData::TimeInApps => "time in apps and websites",
        KeptData::Heartbeats => "heartbeats, which are the regular reports of a device",
        KeptData::Entries => "events, check-ins, answered requests and most log entries",
    }
}

/// The shorter times that wait, each with its days and the UTC date from which it applies.
pub(crate) fn shorter_text(waiting: &[(KeptData, u32, String)]) -> String {
    let times = waiting
        .iter()
        .map(|(data, days, from)| {
            format!(
                "- From {from} at the earliest, {} are kept for {days} days.",
                name(*data)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
        .replace("websites are kept", "websites is kept");
    format!(
        "Whoever runs this Vigil server set how long some data is kept. This can be shorter than until now, and it is the \
         same for everybody on the server:\n{times}\nOlder data is deleted then and cannot be brought back. Silent periods \
         of a device stay."
    )
}

/// One email to every person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EndDateMail {
    /// Has the text of [`shorter_text`].
    Shorter(String),
    Stay,
}

impl EndDateMail {
    pub(crate) const fn subject(&self) -> &'static str {
        match self {
            Self::Shorter(_) => "Vigil: older data will be deleted",
            Self::Stay => "Vigil: older data is not deleted earlier after all",
        }
    }

    pub(crate) fn body(&self) -> String {
        match self {
            Self::Shorter(times) => format!(
                "{times}\n\nIf you want to keep what your record has now, sign in to your page and save a copy before \
                 then.\n\nIf there is a court case or an investigation, or you expect one, set a hold on your page and \
                 ask a lawyer. While a hold is on, nothing of your record is deleted.\n"
            ),
            Self::Stay => format!("{STAY_TEXT}\n\nYou need not do anything.\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_names_every_time_that_gets_shorter() {
        let waiting = [
            (KeptData::TimeInApps, 30, "2027-01-03".to_owned()),
            (KeptData::Entries, 180, "2027-01-04".to_owned()),
        ];
        let text = shorter_text(&waiting);
        assert!(text.contains(
            "From 2027-01-03 at the earliest, time in apps and websites is kept for 30 days."
        ));
        assert!(text.contains("From 2027-01-04 at the earliest, events, check-ins,"));
        assert!(!text.contains("heartbeats"));
    }
}
