//! What the allies are told when a person leaves alone.
//!
//! The texts name no person and no device by the name that somebody gave them, because alerts pass through other
//! services. The line below each alert has the IDs.

use vigil_core::{TamperEventKind, TelemetrySeverity};

use crate::notify::{AlertDetails, AlertKind, AlertMessage, NoticeKind};

/// Everything that the allies are told about an exit. Each goes to every ally in any role, on every channel that is
/// switched on, also one that is set to serious alerts only.
pub(crate) const EXIT_KINDS: [AlertKind; 11] = [
    AlertKind::Notice(NoticeKind::SoloExitStarted),
    AlertKind::Notice(NoticeKind::SoloExitStillRunning),
    AlertKind::Notice(NoticeKind::SoloExitHalfTime),
    AlertKind::Notice(NoticeKind::SoloExitLastDay),
    AlertKind::Notice(NoticeKind::SoloExitNotReported),
    AlertKind::Notice(NoticeKind::SoloExitCancelled),
    AlertKind::Notice(NoticeKind::SoloExitLapsed),
    AlertKind::Notice(NoticeKind::SoloExitFinished),
    AlertKind::Notice(NoticeKind::SoloExitWithoutServer),
    AlertKind::Notice(NoticeKind::SoloExitRefused),
    AlertKind::Event(TamperEventKind::ExitNoticeMismatch),
];

/// How often the device declared an exit lately, with this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declarations {
    /// Number of declarations in 30 days.
    pub count: usize,
    /// How many of the earlier ones were cancelled.
    pub cancelled: usize,
    /// How many of the earlier ones nobody confirmed.
    pub lapsed: usize,
}

/// Why the allies have to know about the policy when a person starts to leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDifference {
    /// The newest policy asks for a longer wait than the device counts.
    AsksForMore {
        /// The days in that policy.
        days: u64,
    },
    /// The newest policy disables leaving alone, while the device counts older rules.
    Disabled,
    /// The newest policy cannot be read.
    Unreadable,
}

impl PolicyDifference {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AsksForMore { .. } => "asks_for_more",
            Self::Disabled => "disabled",
            Self::Unreadable => "unreadable",
        }
    }

    fn text(self) -> String {
        match self {
            Self::AsksForMore { days } => format!(
                " The newest rules ask for a wait of {days} days, but the device counts the wait of older ones. \
                 The shorter wait stays."
            ),
            Self::Disabled => {
                " The newest rules disable leaving alone, but the device counts older ones.".to_owned()
            }
            Self::Unreadable => {
                " This server cannot read the newest rules, so it cannot say whether they ask for a longer wait."
                    .to_owned()
            }
        }
    }
}

/// One message about an exit. The times are written in UTC, because nobody knows the time zone of an ally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitAlert {
    /// The person started to leave.
    Started {
        /// When it ends at the earliest.
        ends: String,
        /// How often this happened lately.
        declarations: Declarations,
        /// How the newest policy differs, if it does.
        policy: Option<PolicyDifference>,
    },
    /// The same once more, because no ally said that they have seen it.
    StillRunning {
        /// When it ends at the earliest.
        ends: String,
    },
    /// Half of the wait is over.
    HalfTime {
        /// When it ends at the earliest.
        ends: String,
        /// Whole days until then, rounded up.
        days_left: u64,
    },
    /// The last day runs.
    LastDay {
        /// From when on protection can end.
        ends: String,
    },
    /// The last day should have begun, and the device has not said so.
    NotReported,
    /// The person cancelled.
    Cancelled,
    /// The person did not confirm in time.
    Lapsed,
    /// The person left after the wait.
    Finished {
        /// The wait in days.
        days: u64,
    },
    /// The person left without the server.
    WithoutServer,
    /// The device says that the exit is finished, and the server does not accept that.
    Refused,
    /// The device and the server do not agree about an exit. It has one of a few fixed words.
    Differs(&'static str),
}

impl ExitAlert {
    const fn kind(&self) -> AlertKind {
        AlertKind::Notice(match self {
            Self::Started { .. } => NoticeKind::SoloExitStarted,
            Self::StillRunning { .. } => NoticeKind::SoloExitStillRunning,
            Self::HalfTime { .. } => NoticeKind::SoloExitHalfTime,
            Self::LastDay { .. } => NoticeKind::SoloExitLastDay,
            Self::NotReported => NoticeKind::SoloExitNotReported,
            Self::Cancelled => NoticeKind::SoloExitCancelled,
            Self::Lapsed => NoticeKind::SoloExitLapsed,
            Self::Finished { .. } => NoticeKind::SoloExitFinished,
            Self::WithoutServer => NoticeKind::SoloExitWithoutServer,
            Self::Refused => NoticeKind::SoloExitRefused,
            Self::Differs(_) => return AlertKind::Event(TamperEventKind::ExitNoticeMismatch),
        })
    }

    pub(crate) fn message(self, device_id: &str, user_id: &str, now: u64) -> AlertMessage {
        let severity = if self == Self::Refused {
            TelemetrySeverity::HighTamper
        } else {
            TelemetrySeverity::Warn
        };
        AlertMessage::new(
            severity,
            self.kind(),
            device_id,
            user_id,
            now,
            &AlertDetails::SoloExit(self),
        )
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        match self {
            Self::Started {
                ends,
                declarations,
                policy,
            } => {
                let mut metadata = serde_json::json!({
                    "ends_at_the_earliest": ends,
                    "declared_in_30_days": declarations.count,
                });
                if let Some(PolicyDifference::AsksForMore { days }) = policy {
                    metadata["policy_days"] = serde_json::json!(days);
                }
                metadata
            }
            Self::StillRunning { ends } | Self::LastDay { ends } => {
                serde_json::json!({ "ends_at_the_earliest": ends })
            }
            Self::HalfTime { ends, days_left } => {
                serde_json::json!({ "ends_at_the_earliest": ends, "days_left": days_left })
            }
            Self::Finished { days } => serde_json::json!({ "waited_days": days }),
            Self::Differs(difference) => serde_json::json!({ "difference": difference }),
            Self::NotReported
            | Self::Cancelled
            | Self::Lapsed
            | Self::WithoutServer
            | Self::Refused => serde_json::json!({}),
        }
    }

    pub(crate) fn text(&self) -> String {
        const UNTIL_THEN: &str =
            "The person can cancel on the device. Filtering and reports go on until then.";
        match self {
            Self::Started { ends, declarations, policy } => format!(
                "A person has started to leave Vigil on this device. It ends on {ends} at the earliest. \
                 {UNTIL_THEN}{}{}",
                policy.map_or_default(PolicyDifference::text),
                declarations.text()
            ),
            Self::StillRunning { ends } => format!(
                "Three days ago a person started to leave Vigil on this device, and no ally has said that they have \
                 seen it. It ends on {ends} at the earliest. {UNTIL_THEN}"
            ),
            Self::HalfTime { ends, days_left } => format!(
                "Half of the wait is over. It ends on {ends} at the earliest, in {}. {UNTIL_THEN}",
                match days_left {
                    1 => "1 day".to_owned(),
                    days => format!("{days} days"),
                }
            ),
            Self::LastDay { ends } => format!(
                "Protection on this device can end from {ends}. The person has to confirm it on the device, and can \
                 still cancel."
            ),
            Self::NotReported => {
                "The last day of the wait should have begun, but the device has not reported it. So nobody can say when \
                 protection ends, or whether it is still on. Talk to the person."
                    .to_owned()
            }
            Self::Cancelled => "The person cancelled leaving on this device. Protection goes on.".to_owned(),
            Self::Lapsed => {
                "The wait on this device is over, and the person did not confirm in time. Protection goes on.".to_owned()
            }
            Self::Finished { days } => format!(
                "Protection on this device has ended. The person left alone after a wait of {days} days."
            ),
            Self::WithoutServer => {
                "Protection on this device has ended. The person left without the server, after at least 30 days in \
                 which the device did not get the answers that it needed. This is no ordinary release, and you may \
                 not have been told in time."
                    .to_owned()
            }
            Self::Refused => {
                "The device reports that the person finished leaving, but what this server knows does not support that. \
                 It is recorded as an attempt to remove Vigil, and the device still counts as enrolled. Its \
                 protection may be off."
                    .to_owned()
            }
            Self::Differs(difference) => format!(
                "{} Somebody may be leaving Vigil on this device without the usual notices. Talk to the person.",
                match *difference {
                    "no_notice" => "The device says that somebody started to leave, but this server has no notice of it.",
                    "receipt_missing" => {
                        "The device says that it did not get the receipt of this server for its last notice."
                    }
                    "not_reported" => {
                        "This server has a notice that somebody is leaving, but the device no longer says so."
                    }
                    "another_step" => {
                        "The device and this server do not agree about how far the leaving is."
                    }
                    "older_exit" => "The device speaks of an earlier leaving and not of the latest one.",
                    "notice_refused" => {
                        "The device sent a notice about leaving that does not follow from those before it."
                    }
                    _ => "What the device says about leaving cannot be read.",
                }
            ),
        }
    }
}

impl Declarations {
    fn text(self) -> String {
        if self.count < 2 {
            return String::new();
        }
        format!(
            " It was started {} times in 30 days, with this time. Of the earlier ones, {} cancelled and {} not used.",
            self.count,
            was(self.cancelled),
            was(self.lapsed),
        )
    }
}

fn was(count: usize) -> String {
    if count == 1 {
        "1 was".to_owned()
    } else {
        format!("{count} were")
    }
}
