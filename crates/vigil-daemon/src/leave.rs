//! `vigil-daemon leave`: what the person who leaves alone asks the daemon, what it answers, and every text that they read.
//!
//! The texts are for somebody who may be afraid. They are plain, say what is not known, and push nobody to stay or to go.
//! Nobody is asked for a reason, and there is no place to write one, because the allies would read it.
//!
//! `leave_link` has the socket. `agent/solo_exit.rs` acts on what is asked.

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use vigil_core::{ExitProgress, ExitStage, ExitWay};

/// Where `vigil-daemon run` offers the commands.
pub const DEFAULT_LEAVE_SOCKET: &str = "/run/vigil/leave.sock";

/// The places to get help that the first screen names. Vigil keeps both open, and a test compares them with that list.
const HELP_IN_MANY_COUNTRIES: &str = "findahelpline.com";
const HELP_IN_THE_UNITED_STATES: &str = "thehotline.org";

/// What has to be typed to start, to cancel and to end. Everything else goes back.
pub const WORD_TO_START: &str = "leave";
/// See [`WORD_TO_START`].
pub const WORD_TO_CANCEL: &str = "cancel";
/// See [`WORD_TO_START`].
pub const WORD_TO_END: &str = "end";

const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

/// How many requests wait for the daemon.
const MAX_WAITING: usize = 8;

/// The longest line. A terminal breaks longer ones in the middle of a word.
const WIDTH: usize = 78;

/// What the person wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaveRequest {
    /// Look. It changes nothing, and nothing keeps that somebody looked.
    Look,
    /// Start an exit.
    Start {
        /// The wait that the person was shown. With another one in the rules, nothing starts.
        wait_days: u64,
    },
    /// Cancel the exit.
    Cancel,
    /// End protection now.
    Confirm,
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaveAnswer {
    /// Another account may use the commands, and not the one that asked.
    Refused {
        /// Whether an administrator named one.
        account_is_named: bool,
    },
    /// How it stands, after what was asked for was done.
    Done(LeaveView),
    /// What was asked for did not happen, or not in full.
    NotDone {
        /// Why.
        problem: LeaveProblem,
        /// How it stands.
        view: LeaveView,
    },
    /// The person left, and protection ends.
    Ended(EndReport),
}

/// Why the daemon did not do what was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaveProblem {
    /// An exit runs already.
    AlreadyRunning,
    /// The last start was less than a day ago.
    StartedRecently,
    /// The rules ask for another wait than the one that the person was shown.
    WaitChanged,
    /// No exit runs.
    NotRunning,
    /// The wait is not over.
    TooEarly,
    /// The time since the start of the computer cannot be read, so nothing can be counted.
    ClockUnreadable,
    /// It could not be saved, for example because the disk is full.
    NotSaved,
    /// Something else. The log of the service has it.
    Other,
}

/// What the server and the allies know about an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReport {
    /// The server has it, and tells the allies.
    Reported,
    /// The server does not have it yet. The daemon goes on trying.
    Waiting,
    /// The server does not accept it.
    NotAccepted,
    /// The person has left, and not everything could be switched off yet.
    StillEnding,
}

/// How it stands with leaving alone on this device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveView {
    /// The wait of an exit that is started now, in days.
    pub wait_days: u64,
    /// Seconds until one can be started, if none runs.
    pub start_in_secs: u64,
    /// The latest exit, running or ended.
    pub progress: Option<ExitProgress>,
    /// When the server last answered a report, by the clock of the device (Unix seconds).
    pub server_answered_at: Option<u64>,
    /// Whether that answer said that the server knows about leaving alone.
    pub server_takes_notices: bool,
    /// Whether the server did not accept the last message about this exit.
    pub server_refused: bool,
    /// Whether the time since the start of the computer cannot be read.
    pub clock_is_unreadable: bool,
}

/// A request on its way to the agent. If it is dropped, whoever asked gets no answer.
#[derive(Debug)]
pub struct LeaveCall {
    pub(crate) request: LeaveRequest,
    pub(crate) answer: oneshot::Sender<LeaveAnswer>,
    /// Completes when the answer was handed over, or cannot be.
    pub(crate) delivered: oneshot::Receiver<()>,
}

/// Where the socket puts the requests, and where the agent gets them.
#[must_use]
pub fn leave_calls() -> (mpsc::Sender<LeaveCall>, mpsc::Receiver<LeaveCall>) {
    mpsc::channel(MAX_WAITING)
}

impl LeaveView {
    fn stage(&self) -> Option<ExitStage> {
        self.progress.as_ref().map(|progress| progress.stage)
    }

    /// Whether an exit runs, so that it can be cancelled.
    #[must_use]
    pub fn is_running(&self) -> bool {
        !matches!(
            self.stage(),
            None | Some(ExitStage::Finished | ExitStage::Cancelled | ExitStage::Lapsed)
        )
    }

    /// Why no exit can be started now, if that is so.
    #[must_use]
    pub fn cannot_start(&self) -> Option<LeaveProblem> {
        if self.is_running() {
            Some(LeaveProblem::AlreadyRunning)
        } else if self.clock_is_unreadable {
            Some(LeaveProblem::ClockUnreadable)
        } else {
            (self.start_in_secs > 0).then_some(LeaveProblem::StartedRecently)
        }
    }

    /// Why nothing can be cancelled now, if that is so.
    #[must_use]
    pub fn cannot_cancel(&self) -> Option<LeaveProblem> {
        (!self.is_running()).then_some(LeaveProblem::NotRunning)
    }

    /// Why nothing can be confirmed now, if that is so.
    #[must_use]
    pub fn cannot_confirm(&self) -> Option<LeaveProblem> {
        match self.stage() {
            _ if !self.is_running() => Some(LeaveProblem::NotRunning),
            _ if self.clock_is_unreadable => Some(LeaveProblem::ClockUnreadable),
            Some(ExitStage::Possible { .. }) => None,
            _ => Some(LeaveProblem::TooEarly),
        }
    }
}

/// Writes the texts at one moment.
pub struct LeaveTexts<'a> {
    /// The time now (Unix seconds).
    pub now: u64,
    /// Writes a time as a date for the person, or returns `None` if that is not possible.
    pub date: &'a dyn Fn(u64) -> Option<String>,
}

impl LeaveTexts<'_> {
    /// The moment `at`, which is `left` seconds away.
    fn moment(&self, at: u64, left: u64) -> String {
        (self.date)(at).map_or_else(
            || format!("in about {}", about(left)),
            |date| format!("{date} (in about {})", about(left)),
        )
    }

    /// Everything to know before anything is sent. The question for [`WORD_TO_START`] comes after it.
    #[must_use]
    pub fn first_screen(&self, view: &LeaveView) -> String {
        let days = view.wait_days;
        let mut page = Page::default();
        page.title("Leaving Vigil on this computer");
        page.text(
            "Nothing has started. You can read this and turn back. Vigil does not record that you opened this page, \
             and tells nobody. Your terminal may keep the command in its history.",
        );
        page.text("If you are afraid of somebody who would be told, read the last part first.");

        page.heading("What happens");
        page.item(&format!(
            "You wait {days} days. Blocking and reports go on as they are now until the very end."
        ));
        page.item("The wait begins when your Vigil server confirms it. That usually takes less than a minute.");
        page.item(
            "After the wait you have 7 days to confirm here that you still want to leave. Vigil does not remind you, so \
             write the date down. If you do not confirm, nothing changes, and protection goes on.",
        );
        page.item("When you confirm, protection on this computer ends.");
        page.item("You can cancel at any time before that, on this computer.");
        page.item(
            "This is about this computer only. Your other devices, your account and what was recorded until then stay.",
        );
        self.server_doubts(view, &mut page);

        page.heading("Who is told, and when");
        page.item(
            "All your allies are told, whatever their role is. Nobody can leave without that. This computer does not know \
             their names. Your own page in Vigil shows them.",
        );
        page.item(
            "They are told right away, when half of the wait is over and when the last day begins. They are told again \
             after 3 days if none of them has said that they saw it.",
        );
        page.item("They are also told if you cancel, if you do not confirm in time, and when you have left.");
        page.item(
            "They see which computer it is, when it can end, and how often this was started in the last 30 days. Nobody \
             asks you for a reason, and there is no place to write one.",
        );
        page.item("Whoever runs your Vigil server can see it too.");

        page.heading("Who can change it");
        page.item("No ally, no rule and no server can stop it. A new rule does not make a wait longer that has begun.");
        page.item(
            "Nobody can make the wait shorter, and neither can you. The people who hold the keys for this computer can \
             still release it together, as always.",
        );
        page.item(
            "If the server does not answer, you can leave without it. That takes 30 days in which this computer is \
             switched on or asleep.",
        );
        page.item(
            "Whoever can use this account, or is an administrator of this computer, can cancel it or confirm it too.",
        );

        page.heading("If you are afraid of somebody who would be told");
        page.item(
            "Get advice first, before you start this. Vigil cannot let you leave unnoticed, and it cannot know who is safe \
             for you.",
        );
        page.item(
            "Use a phone or computer that Vigil is not on and that this person cannot open or check. A friend or a library \
             may have one.",
        );
        page.item(&format!(
            "{HELP_IN_MANY_COUNTRIES} lists places to get help in many countries. In the United States there is \
             {HELP_IN_THE_UNITED_STATES}."
        ));
        page.item(
            "Opening one of them on this computer leaves traces. Vigil does not send its name to your allies, but they \
             can see that a browser was used, and when. The browser keeps the name in its history, where others who use \
             this computer can find it. Looking for a VPN or for Tor here can be reported to your allies by name.",
        );
        page.item("If you are in danger now, call the emergency number of your country.");
        page.item("You can also stop using this computer. Your allies then see that it is silent, and since when.");
        page.text("There is no hurry. This page is here whenever you want to come back to it.");
        page.finish()
    }

    /// What the server has not said, if that matters for a start.
    fn server_doubts(&self, view: &LeaveView, page: &mut Page) {
        let Some(at) = view.server_answered_at else {
            page.item(
                "This computer has no answer from the server so far. The wait begins only when there is one.",
            );
            return;
        };
        let silent = self.now.saturating_sub(at);
        if silent >= DAY {
            page.item(&format!(
                "The server last answered this computer about {} ago. The wait begins only when it answers again.",
                about(silent)
            ));
        }
        if !view.server_takes_notices {
            page.item(
                "Your server has not said that it can take such a message. It may be too old for it. Without its answer \
                 the wait does not begin, your allies may hear nothing from Vigil about this, and leaving takes 30 days in \
                 which this computer is switched on or asleep.",
            );
        }
    }

    /// The question before a cancellation.
    #[must_use]
    pub fn cancel_screen(&self) -> String {
        let mut page = Page::default();
        page.title("Cancel leaving Vigil on this computer");
        page.text(
            "The wait stops, and protection goes on. Your allies are told that it was cancelled, and not why. You can start \
             again later, from the beginning, but not within 24 hours of the last start.",
        );
        page.finish()
    }

    /// The question before the end.
    #[must_use]
    pub fn end_screen(&self, view: &LeaveView) -> String {
        let mut page = Page::default();
        page.title("Leave Vigil on this computer now");
        page.text(
            "The wait is over. If you go on, protection on this computer ends now: Vigil no longer blocks anything here, and \
             no longer reports anything after this.",
        );
        page.text("Your allies are told that you have left.");
        if view.leaves_without_server() {
            page.text(
                "You leave without an answer from the server. So your allies hear of it when the server can be reached \
                 again, and the message says that this was not an ordinary release.",
            );
        }
        page.text(
            "This cannot be undone here. To use Vigil on this computer again, it has to be set up again with an ally.",
        );
        page.text("If you are not sure, you can go back. Nothing changes then.");
        page.finish()
    }

    /// How it stands: how far it is, what the server has confirmed, what comes next, and what is unknown.
    #[must_use]
    pub fn status(&self, view: &LeaveView) -> String {
        let mut page = Page::default();
        self.stand(view, &mut page);
        page.finish()
    }

    fn stand(&self, view: &LeaveView, page: &mut Page) {
        let Some(progress) = &view.progress else {
            page.text("Nobody is leaving Vigil on this computer. Protection goes on.");
            page.command(
                "To read how leaving works, which starts nothing:",
                "vigil-daemon leave start",
            );
            return;
        };
        self.stage(progress, page);
        if view.is_running() {
            page.command(
                "Protection and reports go on until you have confirmed the end. You can cancel at any time before that:",
                "vigil-daemon leave cancel",
            );
            self.unknowns(view, progress, page);
            return;
        }
        if progress.receipt_missing {
            page.text(
                "The server has not confirmed that message yet, so your allies may still think that you are leaving. This \
                 computer keeps trying to send it.",
            );
        }
        if view.server_refused {
            page.text(SERVER_REFUSED);
        }
        if view.start_in_secs > 0 {
            page.text(&format!(
                "You can start again in about {}.",
                about(view.start_in_secs)
            ));
        }
    }

    fn stage(&self, progress: &ExitProgress, page: &mut Page) {
        let days = progress.wait_secs / DAY;
        match progress.stage {
            ExitStage::NotCounting => {
                page.text(
                    "You asked to leave Vigil on this computer. The server has not confirmed it yet, so the wait has not \
                     begun, and your allies may not have heard of it. This computer keeps trying to send it.",
                );
                page.text(&format!("Once the server confirms it, the wait is {days} days."));
            }
            ExitStage::Waiting { left_secs } => {
                page.text(&format!(
                    "You are leaving Vigil on this computer. The server has confirmed the start. The wait is {days} days."
                ));
                told(progress, page);
                self.earliest_end(progress, left_secs, page);
                page.text(
                    "Next: when one day is left, the last day begins, and your allies are told again. After the end you have \
                     7 days to confirm. Vigil does not remind you.",
                );
            }
            ExitStage::LastDayNotCounting => {
                page.text(
                    "You are leaving Vigil on this computer, and the wait is almost over. The server has not confirmed yet \
                     that the last day began. The last 24 hours count from when it does. This computer keeps trying.",
                );
                told(progress, page);
            }
            ExitStage::LastDay { left_secs } => {
                page.text(
                    "You are leaving Vigil on this computer. The last day runs, and the server has confirmed that. Your allies \
                     are told that it began.",
                );
                self.earliest_end(progress, left_secs, page);
                page.text(
                    "Next: after that you have 7 days to confirm. Vigil does not remind you. If you do not confirm, nothing \
                     changes, and protection goes on.",
                );
            }
            ExitStage::NeedsServer => page.command(
                "The wait is over, as far as this computer knows. It was restarted since then, so the server has to answer \
                 once before you can confirm. That usually takes a few minutes. Then look again:",
                "vigil-daemon leave status",
            ),
            ExitStage::Possible {
                way,
                lapses_in_secs,
            } => {
                page.text(match way {
                    ExitWay::AfterTheWait => "The wait is over. You can leave Vigil on this computer now.",
                    ExitWay::WithoutServer => {
                        "You can leave Vigil on this computer now, without the server. This computer did not get the answers \
                         that it needs for 30 days in which it was switched on or asleep."
                    }
                });
                let until = self.now.saturating_add(lapses_in_secs);
                page.command("If you still want to, confirm it:", "vigil-daemon leave confirm");
                page.text(&format!(
                    "You can do that until {}. If you do not, nothing changes, and protection goes on.",
                    self.moment(until, lapses_in_secs)
                ));
            }
            ExitStage::Finished => page.text("You have left Vigil on this computer."),
            ExitStage::Cancelled => page.text(
                "Nobody is leaving Vigil on this computer. The last time was cancelled. Protection goes on.",
            ),
            ExitStage::Lapsed => page.text(
                "Nobody is leaving Vigil on this computer. The last wait ended, and nobody confirmed in time. Protection goes \
                 on.",
            ),
        }
    }

    fn earliest_end(&self, progress: &ExitProgress, left_secs: u64, page: &mut Page) {
        let end = progress.ends_at.unwrap_or(self.now + left_secs);
        // The count stands still while the server is silent, and catches up with its next answer.
        let left = left_secs.min(end.saturating_sub(self.now).max(MINUTE));
        page.text(&format!(
            "You can leave from {} at the earliest.",
            self.moment(end, left)
        ));
    }

    /// What a running exit may lack, in plain words.
    fn unknowns(&self, view: &LeaveView, progress: &ExitProgress, page: &mut Page) {
        if view.clock_is_unreadable {
            page.text(
                "This computer cannot read how long it has been running, so no time counts at the moment. An administrator can \
                 look into the log of the service. Your allies are told that something is wrong with the clock.",
            );
        }
        if matches!(progress.stage, ExitStage::Possible { .. }) {
            return;
        }
        let silent = view
            .server_answered_at
            .map(|at| self.now.saturating_sub(at));
        match silent {
            None => page.text("The server has not answered this computer so far."),
            Some(secs) if secs >= DAY => page.text(&format!(
                "The server last answered this computer about {} ago. What you see here is from then. If it answers again, the \
                 time in between counts.",
                about(secs)
            )),
            Some(_) => {}
        }
        if view.server_refused {
            page.text(SERVER_REFUSED);
        } else if progress.receipt_missing && silent.is_some() && !view.server_takes_notices {
            page.text(
                "Your server has not said that it can take such a message. It may be too old for it. Whoever runs it can \
                 update it.",
            );
        }
        let is_held_up = progress.receipt_missing || silent.is_none_or(|secs| secs >= DAY);
        if let Some(left) = progress.without_server_in_secs.filter(|_| is_held_up) {
            page.text(&format!(
                "If nothing comes from the server, you can still leave: after this computer was switched on or asleep for \
                 about {} more.",
                about(left)
            ));
        }
    }

    /// The answer after a start.
    #[must_use]
    pub fn started(&self, view: &LeaveView) -> String {
        let mut page = Page::default();
        self.stand(view, &mut page);
        page.command("To see how it stands:", "vigil-daemon leave status");
        page.finish()
    }

    /// The answer after a cancellation.
    #[must_use]
    pub fn cancelled(&self, view: &LeaveView) -> String {
        let mut page = Page::default();
        page.text("You have cancelled it. Protection goes on.");
        let missing = view.progress.as_ref().is_none_or(|p| p.receipt_missing);
        page.text(if missing {
            "The server has not confirmed that yet, so your allies may still think that you are leaving. This computer keeps \
             trying to send it. The cancellation counts already."
        } else {
            "The server has it, and tells your allies."
        });
        if view.start_in_secs > 0 {
            page.text(&format!(
                "You can start again in about {}.",
                about(view.start_in_secs)
            ));
        }
        page.finish()
    }

    /// Why something did not happen, and how it stands.
    #[must_use]
    pub fn problem(
        &self,
        request: LeaveRequest,
        problem: LeaveProblem,
        view: &LeaveView,
    ) -> String {
        let mut page = Page::default();
        match problem {
            LeaveProblem::AlreadyRunning => page.text("It was started already, and it goes on."),
            LeaveProblem::StartedRecently => page.text(
                "Nothing was started. Leaving can be started once in 24 hours, so that your allies are not told over and over.",
            ),
            LeaveProblem::WaitChanged => page.command(
                &format!(
                    "Nothing was started. The rules changed while you were reading, and the wait is {} days now. If you still \
                     want to start:",
                    view.wait_days
                ),
                "vigil-daemon leave start",
            ),
            LeaveProblem::NotRunning => page.text(match request {
                LeaveRequest::Confirm => "There is nothing to confirm.",
                _ => "There is nothing to cancel.",
            }),
            LeaveProblem::TooEarly => page.text("You cannot confirm it yet. Nothing has changed."),
            LeaveProblem::ClockUnreadable => {
                page.text(
                    "Nothing has changed. This computer cannot read how long it has been running, so it cannot count a wait. An \
                     administrator can look into the log of the service.",
                );
                return page.finish();
            }
            LeaveProblem::NotSaved => {
                page.text(not_saved(request));
                if request == LeaveRequest::Cancel {
                    page.command("To see whether it holds:", "vigil-daemon leave status");
                }
                return page.finish();
            }
            LeaveProblem::Other => {
                page.text(
                    "That did not work, and this program does not know why. An administrator can look into the log of the \
                     service.",
                );
                page.command("To see how it stands:", "vigil-daemon leave status");
                return page.finish();
            }
        }
        if problem != LeaveProblem::WaitChanged {
            self.stand(view, &mut page);
        }
        page.finish()
    }
}

impl LeaveView {
    fn leaves_without_server(&self) -> bool {
        matches!(
            self.stage(),
            Some(ExitStage::Possible {
                way: ExitWay::WithoutServer,
                ..
            })
        )
    }
}

const SERVER_REFUSED: &str = "The server did not accept the last message about this. Nobody can say from here what your allies \
    know. Whoever runs the server can look into it.";

/// What the receipt for the start says about the allies.
fn told(progress: &ExitProgress, page: &mut Page) {
    page.text(&match progress.allies_told {
        None => "It is not known how many allies got a message about the start.".to_owned(),
        Some(0) => "None of your allies has messages switched on, so none was sent. They see it when they sign in to Vigil."
            .to_owned(),
        Some(1) => "The server sends a message about the start to 1 ally. That does not say whether they have read it."
            .to_owned(),
        Some(count) => format!(
            "The server sends a message about the start to {count} allies. That does not say whether they have read it."
        ),
    });
}

const fn not_saved(request: LeaveRequest) -> &'static str {
    match request {
        LeaveRequest::Start { .. } => {
            "Nothing was started, because it could not be saved. The disk may be full. Nobody was told. Make room, and try \
             again."
        }
        LeaveRequest::Cancel => {
            "You have cancelled it, but that could not be saved. The disk may be full. Make room soon: if this computer \
             restarts before it is saved, the wait goes on as if you had not cancelled. Your allies hear of it once it is \
             saved."
        }
        LeaveRequest::Confirm | LeaveRequest::Look => {
            "You have not left yet, because that could not be saved. The disk may be full. Protection goes on. Make room, and \
             confirm again. Your allies are told that the end could not be saved."
        }
    }
}

/// The answer after the end.
#[must_use]
pub fn ended(report: EndReport) -> String {
    let mut page = Page::default();
    page.text(match report {
        EndReport::StillEnding => {
            "You have left Vigil on this computer. Not everything could be switched off yet. This computer tries again by \
             itself."
        }
        _ => "You have left Vigil on this computer. Its protection has ended.",
    });
    page.text(match report {
        EndReport::Reported => "The server has it, and tells your allies.",
        EndReport::Waiting | EndReport::StillEnding => {
            "The server may not have it yet, so your allies may not know. This computer keeps trying to send it."
        }
        EndReport::NotAccepted => {
            "The server did not accept the message. Your allies may see this computer as one where somebody tampered with \
             Vigil. Nobody can say from here what they know."
        }
    });
    page.command(
        "Restart the browsers, so that they forget Vigil's settings. If websites do not open in a few minutes, an \
         administrator can run this:",
        "sudo vigil-daemon restore-system",
    );
    page.finish()
}

/// What another account reads.
#[must_use]
pub fn refused(account_is_named: bool) -> String {
    let mut page = Page::default();
    page.text(if account_is_named {
        "This account cannot do that. It is for the account that an administrator named for Vigil on this computer, and for \
         administrators, with sudo."
    } else {
        "No account of this computer is named for Vigil, so only an administrator can do that, with sudo. They can also name \
         your account: write the line VIGIL_USAGE_ACCOUNT= with its name into /etc/vigil/daemon.env, and restart vigil-daemon."
    });
    page.text("Nothing was changed, and nobody is told that you asked.");
    page.finish()
}

/// What the person reads if no answer comes.
#[must_use]
pub fn no_answer(request: LeaveRequest) -> String {
    let mut page = Page::default();
    match request {
        LeaveRequest::Look => page.text(
            "Vigil does not answer on this computer, so nobody can say how it stands. It may be busy or stopped, or its \
             protection may have ended already.",
        ),
        _ => page.command(
            "Vigil did not answer, so it is not known whether that worked. It may still happen. Wait a few minutes, and look:",
            "vigil-daemon leave status",
        ),
    }
    page.command("To see whether Vigil works here:", "vigil-daemon status");
    page.finish()
}

/// A length of time in words, rounded up, so that nobody comes back too early.
fn about(secs: u64) -> String {
    let (count, unit) = if secs > 2 * DAY {
        (secs.div_ceil(DAY), "day")
    } else if secs > 2 * HOUR {
        (secs.div_ceil(HOUR), "hour")
    } else {
        (secs.div_ceil(MINUTE).max(1), "minute")
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

/// Paragraphs with lines that fit a terminal.
#[derive(Default)]
struct Page {
    lines: Vec<String>,
}

impl Page {
    fn gap(&mut self) {
        if !self.lines.is_empty() {
            self.lines.push(String::new());
        }
    }

    fn title(&mut self, title: &str) {
        self.lines.push(title.to_owned());
        self.lines.push("=".repeat(title.len()));
    }

    fn heading(&mut self, heading: &str) {
        self.gap();
        self.lines.push(heading.to_owned());
    }

    fn text(&mut self, text: &str) {
        self.gap();
        self.wrap(text, "", "");
    }

    /// A text and the command that it is about, on a line of its own.
    fn command(&mut self, text: &str, command: &str) {
        self.text(text);
        self.lines.push(format!("    {command}"));
    }

    fn item(&mut self, text: &str) {
        self.wrap(text, "- ", "  ");
    }

    fn wrap(&mut self, text: &str, first: &str, others: &str) {
        let mut line = first.to_owned();
        let mut is_empty = true;
        for word in text.split_whitespace() {
            if !is_empty && line.len() + 1 + word.len() > WIDTH {
                self.lines
                    .push(std::mem::replace(&mut line, others.to_owned()));
                is_empty = true;
            }
            if !is_empty {
                line.push(' ');
            }
            line.push_str(word);
            is_empty = false;
        }
        self.lines.push(line);
    }

    fn finish(self) -> String {
        self.lines.join("\n")
    }
}

#[cfg(test)]
mod tests;
