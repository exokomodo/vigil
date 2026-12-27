//! "Ask my ally to get in touch": what an account of this computer asked for, kept until the server has it.
//!
//! The browser extension asks for it over the local socket, after a click on its own page, and `vigil-daemon show-notices`
//! after a press on the message that an app was closed. No page on the web can reach these sockets. A program that runs on this computer can, so what it can do is small: the message is fixed, each account
//! has one within [`GAP_SECS`], and each account sees only its own.
//! Nothing here says what was on the screen.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Somebody who presses the button again within this time has asked already.
pub const GAP_SECS: u64 = 30 * 60;

/// The most requests of one account that wait for the server.
const MAX_WAITING: usize = 5;

/// The most accounts whose requests are kept.
const MAX_ACCOUNTS: usize = 16;

/// How long a request that the server refused waits. Each attempt counts towards the check-ins that the person can write
/// in an hour.
const REFUSED_WAIT_SECS: u64 = 86_400;

/// How long an account can see that its request was sent.
const SHOWN_SECS: u64 = 86_400;

/// How many questions wait for the daemon.
const MAX_QUESTIONS: usize = 16;

/// What a program of the user wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllyQuestion {
    /// The person pressed the button.
    Ask,
    /// What became of the last request.
    Status,
}

/// What became of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllyState {
    /// This account has asked for nothing.
    None,
    /// The server does not have it yet. It is kept and sent later.
    Waiting,
    /// The server has it, and shows it to the allies. Whether they also get an alert depends on their channels.
    Sent,
    /// The server does not take it, so no ally knows. It is tried again once a day.
    Refused,
    /// This device cannot send it. Nothing is kept.
    Unavailable,
}

/// The answer for that program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllyAnswer {
    /// What became of the last request of this account.
    pub state: AllyState,
    /// When it was made.
    pub asked_at: Option<u64>,
    /// Whether this very question made it. If not, the person asked a short while ago.
    pub is_new: bool,
}

impl AllyAnswer {
    pub(crate) const UNAVAILABLE: Self = Self {
        state: AllyState::Unavailable,
        asked_at: None,
        is_new: false,
    };
}

/// A question on its way to the agent. If it is dropped, the answer is that this device cannot send it.
#[derive(Debug)]
pub struct AllyCall {
    pub(crate) account: u32,
    pub(crate) question: AllyQuestion,
    pub(crate) answer: oneshot::Sender<AllyAnswer>,
}

/// Where the socket puts the questions, and where the agent gets them.
#[must_use]
pub fn ally_calls() -> (mpsc::Sender<AllyCall>, mpsc::Receiver<AllyCall>) {
    mpsc::channel(MAX_QUESTIONS)
}

#[cfg(any(unix, test))]
/// Put the `question` of `account` to the agent. The future has the answer.
pub(crate) fn call(
    calls: &mpsc::Sender<AllyCall>,
    account: u32,
    question: AllyQuestion,
) -> impl Future<Output = AllyAnswer> + Send + use<> {
    let (answer, answered) = oneshot::channel();
    // If too many wait already, this drops the sender of the answer.
    let _ = calls.try_send(AllyCall {
        account,
        question,
        answer,
    });
    async { answered.await.unwrap_or(AllyAnswer::UNAVAILABLE) }
}

/// One request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeptRequest {
    /// The account that asked, as a number of the operating system.
    account: u32,
    pub(crate) id: String,
    pub(crate) asked_at: u64,
    state: AllyState,
    /// When the server last refused it.
    #[serde(default)]
    refused_at: Option<u64>,
}

/// The requests of all accounts, the oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllyRequests {
    kept: Vec<KeptRequest>,
    /// Whether the last answer of the server said that it reads them.
    pub(crate) server_reads: bool,
}

impl AllyRequests {
    /// Keep a request of `account`, made at `now`. Returns its ID, or `None` if there is no room or the account asked a
    /// short while ago.
    pub(crate) fn ask(&mut self, account: u32, now: u64) -> Option<String> {
        self.forget_old(now);
        let own = || self.kept.iter().filter(|kept| kept.account == account);
        let is_recent = own()
            .next_back()
            // A clock that was set back must not keep somebody from asking.
            .is_some_and(|last| last.asked_at.abs_diff(now) < GAP_SECS);
        let waiting = own().filter(|kept| kept.state != AllyState::Sent).count();
        let accounts: BTreeSet<u32> = self.kept.iter().map(|kept| kept.account).collect();
        let has_room = accounts.contains(&account) || accounts.len() < MAX_ACCOUNTS;
        if is_recent || waiting >= MAX_WAITING || !has_room {
            return None;
        }
        let id = Uuid::new_v4().simple().to_string();
        self.kept.push(KeptRequest {
            account,
            id: id.clone(),
            asked_at: now,
            state: AllyState::Waiting,
            refused_at: None,
        });
        Some(id)
    }

    /// Whether to offer `account` the button at `now`. There is none while its last request waits, was refused, or was
    /// sent a short while ago.
    pub(crate) fn may_offer(&self, account: u32, now: u64) -> bool {
        let last = self.kept.iter().rfind(|kept| kept.account == account);
        last.is_none_or(|last| {
            last.state == AllyState::Sent && last.asked_at.abs_diff(now) >= GAP_SECS
        })
    }

    /// Forget what was sent, except the last request of each account for a day.
    fn forget_old(&mut self, now: u64) {
        let mut newer = BTreeSet::new();
        let mut kept: Vec<KeptRequest> = std::mem::take(&mut self.kept);
        kept.reverse();
        kept.retain(|kept| {
            let is_last = newer.insert(kept.account);
            kept.state != AllyState::Sent || (is_last && kept.asked_at.abs_diff(now) < SHOWN_SECS)
        });
        kept.reverse();
        self.kept = kept;
    }

    /// Take back a request that could not be saved.
    pub(crate) fn withdraw(&mut self, id: &str) {
        self.kept.retain(|kept| kept.id != id);
    }

    /// What became of the last request of `account`, where the question made the one with the ID `new`, if any.
    pub(crate) fn answer(&self, account: u32, new: Option<&str>) -> AllyAnswer {
        let last = self.kept.iter().rfind(|kept| kept.account == account);
        AllyAnswer {
            state: last.map_or(AllyState::None, |last| last.state),
            asked_at: last.map(|last| last.asked_at),
            is_new: last.is_some_and(|last| new == Some(last.id.as_str())),
        }
    }

    /// Whether a request waits that the server has not refused.
    pub(crate) fn has_waiting(&self) -> bool {
        self.kept
            .iter()
            .any(|kept| kept.state == AllyState::Waiting)
    }

    /// The requests to send at `now`.
    pub(crate) fn due(&self, now: u64) -> Vec<KeptRequest> {
        let due = self.kept.iter().filter(|kept| {
            kept.state != AllyState::Sent
                && kept
                    .refused_at
                    .is_none_or(|at| at.abs_diff(now) >= REFUSED_WAIT_SECS)
        });
        due.cloned().collect()
    }

    /// Note what the server said about a request at `now`.
    pub(crate) fn note(&mut self, id: &str, state: AllyState, now: u64) {
        if let Some(kept) = self.kept.iter_mut().find(|kept| kept.id == id) {
            kept.state = state;
            kept.refused_at = (state == AllyState::Refused).then_some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_600_000;
    const SAM: u32 = 1_000;
    const ALEX: u32 = 1_001;

    #[test]
    fn an_account_can_ask_once_in_half_an_hour() {
        let mut requests = AllyRequests::default();
        let first = requests.ask(SAM, NOW).expect("new");
        assert!(requests.answer(SAM, Some(&first)).is_new);
        for later in [0, 1, GAP_SECS - 1] {
            assert_eq!(requests.ask(SAM, NOW + later), None);
        }
        // Also once it was sent.
        requests.note(&first, AllyState::Sent, NOW);
        assert_eq!(requests.ask(SAM, NOW + GAP_SECS - 1), None);
        let answer = requests.answer(SAM, None);
        assert_eq!(
            (answer.state, answer.asked_at),
            (AllyState::Sent, Some(NOW))
        );
        assert!(!answer.is_new);
        let second = requests.ask(SAM, NOW + GAP_SECS).expect("new");
        assert_ne!(first, second);
        assert_eq!(requests.due(NOW).len(), 1);
    }

    #[test]
    fn the_button_is_offered_only_if_a_press_would_make_a_request() {
        let mut requests = AllyRequests::default();
        assert!(requests.may_offer(SAM, NOW));
        let id = requests.ask(SAM, NOW).expect("new");
        for state in [AllyState::Waiting, AllyState::Refused] {
            requests.note(&id, state, NOW);
            assert!(!requests.may_offer(SAM, NOW + 2 * GAP_SECS), "{state:?}");
        }
        requests.note(&id, AllyState::Sent, NOW);
        assert!(!requests.may_offer(SAM, NOW + GAP_SECS - 1));
        assert!(requests.may_offer(SAM, NOW + GAP_SECS));
        assert!(requests.may_offer(ALEX, NOW), "another account");
    }

    #[test]
    fn an_account_neither_sees_nor_blocks_another_one() {
        let mut requests = AllyRequests::default();
        requests.ask(SAM, NOW).expect("new");
        let answer = requests.answer(ALEX, None);
        assert_eq!((answer.state, answer.asked_at), (AllyState::None, None));
        assert!(requests.ask(ALEX, NOW + 1).is_some());
    }

    #[test]
    fn what_waits_is_bounded_and_never_forgotten() {
        let mut requests = AllyRequests::default();
        for n in 0..20 {
            requests.ask(SAM, NOW + n * GAP_SECS);
        }
        let waiting: Vec<u64> = requests.due(NOW).iter().map(|kept| kept.asked_at).collect();
        let first: Vec<u64> = (0..5).map(|n| NOW + n * GAP_SECS).collect();
        assert_eq!(waiting, first);
        assert_eq!(requests.ask(SAM, NOW + 365 * 86_400), None);
        assert_eq!(requests.due(NOW).len(), 5);
        for account in 0..30 {
            requests.ask(account, NOW);
        }
        let accounts: BTreeSet<u32> = requests.kept.iter().map(|kept| kept.account).collect();
        assert_eq!(accounts.len(), MAX_ACCOUNTS);
    }

    #[test]
    fn what_was_sent_is_forgotten_after_a_day() {
        let mut requests = AllyRequests::default();
        let id = requests.ask(SAM, NOW).expect("new");
        requests.note(&id, AllyState::Sent, NOW);
        requests.ask(ALEX, NOW + SHOWN_SECS);
        assert_eq!(requests.answer(SAM, None).state, AllyState::None);
    }

    #[test]
    fn a_refused_request_is_tried_once_a_day() {
        let mut requests = AllyRequests::default();
        let id = requests.ask(SAM, NOW).expect("new");
        for day in 0..3 {
            let now = NOW + day * REFUSED_WAIT_SECS;
            assert_eq!(requests.due(now).len(), 1);
            requests.note(&id, AllyState::Refused, now);
            assert_eq!(requests.due(now + REFUSED_WAIT_SECS - 1).len(), 0);
            assert!(!requests.has_waiting());
        }
    }

    #[test]
    fn a_clock_that_was_set_back_does_not_keep_anybody_from_asking() {
        let mut requests = AllyRequests::default();
        requests.ask(SAM, NOW + 10 * GAP_SECS).expect("new");
        assert!(requests.ask(SAM, NOW).is_some());
    }

    #[tokio::test]
    async fn a_question_that_nobody_takes_is_answered_with_no() {
        let (calls, questions) = ally_calls();
        let waiting: Vec<_> = (0..MAX_QUESTIONS)
            .map(|_| call(&calls, SAM, AllyQuestion::Ask))
            .collect();
        // There is no room for this one.
        assert_eq!(
            call(&calls, SAM, AllyQuestion::Ask).await,
            AllyAnswer::UNAVAILABLE
        );
        // The daemon ends.
        drop(questions);
        for answer in waiting {
            assert_eq!(answer.await, AllyAnswer::UNAVAILABLE);
        }
    }
}
