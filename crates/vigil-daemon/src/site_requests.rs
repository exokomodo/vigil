//! "Ask for this site": the sites that a person asked their ally to open, kept until the server has each request.
//!
//! The browser extension asks for one over the local socket, after a click on its own block page. No page on the web can
//! reach that socket. Only the account that an administrator named may ask, for a site that is blocked because nobody
//! listed it, and only [`MAX_PER_HOUR`] times an hour. A request opens nothing. Only a grant or a policy that the ally
//! signed does.
//! Once the server has a request, the block page can hear what the ally answered ([`SiteDecision`]). The server says
//! whether they did, and an approval counts only once this device has verified the grant that they signed for it.
//! The reason is the person's own words, and is forgotten as soon as the server has it. Neither it nor a site may get
//! into a log, a heartbeat or an event.

use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use vigil_core::{
    AccessRequest, GrantScope, RequestState, SiteRequestError, UnconfirmedRequest, check_reason,
    exact_site, max_grant_lifetime_secs, whole_site,
};

/// The most requests in an hour, and the most that wait for the server. The server takes as many in an hour from one
/// person, over all their devices.
pub const MAX_PER_HOUR: usize = 10;

/// The longest reason, in characters. It has to fit into a message of the extension.
pub const MAX_SITE_REASON_CHARS: usize = 500;

/// How long somebody can see that a request was sent, and does not ask for the same site again.
pub const SHOWN_SECS: u64 = 86_400;

const HOUR_SECS: u64 = 3_600;

/// How many questions wait for the daemon.
const MAX_QUESTIONS: usize = 16;

/// What the block page wants to know or to have done.
#[derive(Clone, PartialEq, Eq)]
pub enum SiteQuestion {
    /// The person pressed the button.
    Ask {
        /// The host that was blocked.
        host: String,
        /// Their own words.
        reason: String,
    },
    /// What became of the last request for the site of this host.
    Status(String),
}

/// What became of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteState {
    /// Nobody has asked for this site in the last day.
    None,
    /// The server does not have it yet. It is kept and sent later.
    Waiting,
    /// The server has it, and shows it to the allies.
    Sent,
    /// The server does not take it, so no ally knows. It is not tried again by itself.
    Refused,
    /// There were too many. Nothing is kept.
    TooMany,
    /// The reason is empty, too long, or holds a signing key. Nothing is kept.
    BadReason,
    /// This is not blocked for being unlisted, or it is not the name of a website. Nothing is kept.
    NotAskable,
    /// This device cannot send it, or not for this account. Nothing is kept.
    Unavailable,
}

/// What the ally answered to a request that the server has, as far as this device can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteDecision {
    /// Nobody has answered it.
    Waiting,
    /// This device has verified the grant that the ally signed for it, and that has not ended.
    Approved,
    /// The server says that the ally approved it, and this device does not have their signed grant yet. Nothing is open.
    ApprovalMissing,
    /// The server says that the ally refused it.
    Refused,
    /// The server says that nobody answered it in time.
    Expired,
    /// The approval is over.
    Over,
    /// This device cannot tell, because the server was not reached or does not list the request, or because the clock
    /// cannot be trusted.
    Unknown,
}

/// The answer for the block page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SiteAnswer {
    /// What became of the last request for this site.
    pub state: SiteState,
    /// What is asked for, such as `*.example.com` for a site with everything under it.
    pub site: Option<String>,
    /// When it was asked for.
    pub asked_at: Option<u64>,
    /// Whether this very question made the request.
    pub is_new: bool,
    /// What the ally answered. Only for a request that the server has, and only when the block page looks.
    pub decision: Option<SiteDecision>,
    /// When the approval begins, if it has not begun.
    pub opens_at: Option<u64>,
    /// When the approval ends. A single-use approval ends sooner once its use has begun.
    pub open_until: Option<u64>,
}

impl SiteAnswer {
    /// Nothing was asked for.
    pub(crate) const fn nothing(state: SiteState, site: Option<String>) -> Self {
        Self {
            state,
            site,
            asked_at: None,
            is_new: false,
            decision: None,
            opens_at: None,
            open_until: None,
        }
    }

    /// The same, with what the ally answered, by how `state` stands on this device.
    pub(crate) fn with_decision(self, state: &RequestState) -> Self {
        let (decision, opens_at, open_until) = match *state {
            RequestState::Waiting => (SiteDecision::Waiting, None, None),
            RequestState::Refused => (SiteDecision::Refused, None, None),
            RequestState::Expired => (SiteDecision::Expired, None, None),
            RequestState::Over => (SiteDecision::Over, None, None),
            RequestState::ApprovalMissing => (SiteDecision::ApprovalMissing, None, None),
            RequestState::Unknown => (SiteDecision::Unknown, None, None),
            RequestState::Approved {
                begins_at, ends_at, ..
            } => (SiteDecision::Approved, begins_at, Some(ends_at)),
        };
        Self {
            decision: Some(decision),
            opens_at,
            open_until,
            ..self
        }
    }
}

/// A question on its way to the agent. If it is dropped, the answer is that this device cannot send it.
pub struct SiteCall {
    pub(crate) account: u32,
    pub(crate) question: SiteQuestion,
    pub(crate) answer: oneshot::Sender<SiteAnswer>,
}

/// Where the socket puts the questions, and where the agent gets them.
#[must_use]
pub fn site_calls() -> (mpsc::Sender<SiteCall>, mpsc::Receiver<SiteCall>) {
    mpsc::channel(MAX_QUESTIONS)
}

#[cfg(any(unix, test))]
/// Put the `question` of `account` to the agent. The future has the answer.
pub(crate) fn call(
    calls: &mpsc::Sender<SiteCall>,
    account: u32,
    question: SiteQuestion,
) -> impl Future<Output = SiteAnswer> + Send + use<> {
    let (answer, answered) = oneshot::channel();
    // If too many wait already, this drops the sender of the answer.
    let _ = calls.try_send(SiteCall {
        account,
        question,
        answer,
    });
    async {
        let nobody = SiteAnswer::nothing(SiteState::Unavailable, None);
        answered.await.unwrap_or(nobody)
    }
}

/// What to ask for so that `host` opens: its whole site, or the name alone if others can have sites below it. `None` if it
/// is not the name of a website.
pub(crate) fn site_of(host: &str) -> Option<String> {
    match whole_site(host) {
        Err(SiteRequestError::SharedDomain) => exact_site(host).ok(),
        site => site.ok(),
    }
}

/// `reason` as it is sent, or `None` if it may not be.
pub(crate) fn usable_reason(reason: &str) -> Option<String> {
    check_reason(reason)
        .ok()
        .filter(|reason| reason.chars().count() <= MAX_SITE_REASON_CHARS)
}

/// One request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeptSite {
    /// The account that asked, as a number of the operating system.
    account: u32,
    site: String,
    /// Gone once the request does not wait any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    asked_at: u64,
    state: SiteState,
}

impl fmt::Debug for KeptSite {
    /// Only what became of it. The site and the reason are private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeptSite({:?})", self.state)
    }
}

impl KeptSite {
    /// The body for the server. It asks for the longest time that an approval may last. The ally can give less.
    pub(crate) fn to_request(&self) -> AccessRequest {
        let scope = GrantScope::AllowDomain(self.site.clone());
        AccessRequest {
            requested_scope: format!("domain:{}", self.site),
            requested_ttl_s: max_grant_lifetime_secs(&scope),
            user_reason: self.reason.clone().unwrap_or_default(),
        }
    }

    /// The same request as one that may have arrived without an answer.
    pub(crate) fn to_unconfirmed(&self) -> UnconfirmedRequest {
        let request = self.to_request();
        UnconfirmedRequest {
            requested_scope: request.requested_scope,
            requested_ttl_s: request.requested_ttl_s,
            first_try_at: self.asked_at,
        }
    }

    fn is_recent(&self, now: u64, secs: u64) -> bool {
        // A clock that was set back must not keep somebody from asking.
        self.asked_at.abs_diff(now) < secs
    }
}

/// The requests of this computer, the oldest first.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SiteRequests(Vec<KeptSite>);

impl fmt::Debug for SiteRequests {
    /// Only how many there are. Sites and reasons are private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SiteRequests({})", self.0.len())
    }
}

impl SiteRequests {
    /// Whether nothing is kept.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forget what was settled and is older than a day.
    pub(crate) fn forget_old(&mut self, now: u64) {
        self.0
            .retain(|kept| kept.state == SiteState::Waiting || kept.is_recent(now, SHOWN_SECS));
    }

    /// Keep a request of `account` for `site`, made at `now`. Returns it, or the answer if there is no new one.
    pub(crate) fn ask(
        &mut self,
        account: u32,
        site: &str,
        reason: String,
        now: u64,
    ) -> Result<KeptSite, SiteAnswer> {
        self.forget_old(now);
        let last = self.answer(account, site, now);
        if matches!(last.state, SiteState::Waiting | SiteState::Sent) {
            return Err(last);
        }
        let own = || self.0.iter().filter(|kept| kept.account == account);
        let recent = own().filter(|kept| kept.is_recent(now, HOUR_SECS)).count();
        let waiting = self.waiting().count();
        if recent >= MAX_PER_HOUR || waiting >= MAX_PER_HOUR {
            let site = Some(site.to_owned());
            return Err(SiteAnswer::nothing(SiteState::TooMany, site));
        }
        let new = KeptSite {
            account,
            site: site.to_owned(),
            reason: Some(reason),
            asked_at: now,
            state: SiteState::Waiting,
        };
        self.0.push(new.clone());
        Ok(new)
    }

    /// Take back a request that could not be saved, or that the server has no room for.
    pub(crate) fn withdraw(&mut self, request: &KeptSite) {
        self.0.retain(|kept| kept != request);
    }

    /// The last request of `account` for `site` that is shown as of `now`.
    fn last(&self, account: u32, site: &str, now: u64) -> Option<&KeptSite> {
        self.0
            .iter()
            .rfind(|kept| kept.account == account && kept.site == site)
            .filter(|kept| kept.state == SiteState::Waiting || kept.is_recent(now, SHOWN_SECS))
    }

    /// What became of the last request of `account` for `site`, as of `now`.
    pub(crate) fn answer(&self, account: u32, site: &str, now: u64) -> SiteAnswer {
        let last = self.last(account, site, now);
        SiteAnswer {
            asked_at: last.map(|last| last.asked_at),
            ..SiteAnswer::nothing(
                last.map_or(SiteState::None, |last| last.state),
                Some(site.to_owned()),
            )
        }
    }

    /// The last request of `account` for `site`, to look for among those that the server lists. `None` unless the
    /// server has it.
    pub(crate) fn sent(&self, account: u32, site: &str, now: u64) -> Option<UnconfirmedRequest> {
        self.last(account, site, now)
            .filter(|kept| kept.state == SiteState::Sent)
            .map(KeptSite::to_unconfirmed)
    }

    /// The requests that the server does not have.
    pub(crate) fn waiting(&self) -> impl Iterator<Item = &KeptSite> {
        self.0
            .iter()
            .filter(|kept| kept.state == SiteState::Waiting)
    }

    /// Note that `request` does not wait any more, and forget the reason.
    pub(crate) fn settle(&mut self, request: &KeptSite, state: SiteState) {
        if let Some(kept) = self.0.iter_mut().find(|kept| *kept == request) {
            kept.state = state;
            kept.reason = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_600_000;
    const SAM: u32 = 1_000;
    const ALEX: u32 = 1_001;

    fn ask(
        requests: &mut SiteRequests,
        account: u32,
        site: &str,
        now: u64,
    ) -> Result<KeptSite, SiteState> {
        let asked = requests.ask(account, site, "For work".to_owned(), now);
        asked.map_err(|answer| answer.state)
    }

    #[test]
    fn the_whole_site_is_asked_for_unless_strangers_have_sites_below_it() {
        for (host, site) in [
            ("www.example.com", Some("*.example.com")),
            ("shop.example.com", Some("*.shop.example.com")),
            ("sam.github.io", Some("*.sam.github.io")),
            ("github.io", Some("github.io")),
            ("192.0.2.1", None),
            ("[2001:db8::1]", None),
            ("localhost", None),
            ("example.com/path?q=words", None),
            ("", None),
        ] {
            assert_eq!(site_of(host).as_deref(), site, "{host}");
        }
    }

    #[test]
    fn a_reason_is_short_and_there() {
        assert_eq!(usable_reason(" For work \n").as_deref(), Some("For work"));
        assert!(usable_reason(&"é".repeat(MAX_SITE_REASON_CHARS)).is_some());
        for wrong in [" \n", &"x".repeat(MAX_SITE_REASON_CHARS + 1)] {
            assert_eq!(usable_reason(wrong), None);
        }
    }

    #[test]
    fn what_was_settled_is_forgotten_after_a_day_and_what_waits_is_not() {
        let mut requests = SiteRequests::default();
        let sent = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        ask(&mut requests, SAM, "b.test", NOW).expect("new");
        requests.settle(&sent, SiteState::Sent);
        requests.forget_old(NOW + SHOWN_SECS - 1);
        assert_eq!(requests.0.len(), 2);
        requests.forget_old(NOW + SHOWN_SECS);
        assert_eq!(requests.0.len(), 1);
        assert_eq!(requests.0[0].state, SiteState::Waiting);
    }

    #[test]
    fn a_site_is_asked_for_once_until_it_is_settled_and_a_day_has_passed() {
        let mut requests = SiteRequests::default();
        let first = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        // However long it waits.
        let later = NOW + 5 * SHOWN_SECS;
        assert_eq!(
            ask(&mut requests, SAM, "a.test", later),
            Err(SiteState::Waiting)
        );
        requests.settle(&first, SiteState::Sent);
        assert_eq!(
            ask(&mut requests, SAM, "a.test", NOW + SHOWN_SECS - 1),
            Err(SiteState::Sent)
        );
        assert!(ask(&mut requests, SAM, "a.test", NOW + SHOWN_SECS).is_ok());
        assert_eq!(requests.0.len(), 1, "the old one is forgotten");
    }

    #[test]
    fn a_refused_request_can_be_made_again_at_once() {
        let mut requests = SiteRequests::default();
        let first = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        requests.settle(&first, SiteState::Refused);
        assert_eq!(
            requests.answer(SAM, "a.test", NOW).state,
            SiteState::Refused
        );
        assert!(ask(&mut requests, SAM, "a.test", NOW + 1).is_ok());
    }

    #[test]
    fn there_is_a_limit_for_an_hour_and_for_what_waits() {
        let mut requests = SiteRequests::default();
        for n in 0..MAX_PER_HOUR {
            let new = ask(&mut requests, SAM, &format!("{n}.test"), NOW).expect("new");
            requests.settle(&new, SiteState::Refused);
        }
        let too_many = Err(SiteState::TooMany);
        assert_eq!(ask(&mut requests, SAM, "z.test", NOW + 3_599), too_many);
        assert_eq!(requests.answer(SAM, "z.test", NOW).state, SiteState::None);
        assert!(ask(&mut requests, SAM, "z.test", NOW + 3_600).is_ok());

        let mut requests = SiteRequests::default();
        for n in 0..20 {
            let _ = ask(&mut requests, SAM, &format!("{n}.test"), NOW + n * 86_400);
        }
        assert_eq!(requests.waiting().count(), MAX_PER_HOUR);
        assert_eq!(ask(&mut requests, SAM, "z.test", NOW * 2), too_many);
    }

    #[test]
    fn a_clock_that_was_set_back_does_not_keep_anybody_from_asking() {
        let mut requests = SiteRequests::default();
        for n in 0..MAX_PER_HOUR {
            let at = NOW + 10 * SHOWN_SECS;
            let new = ask(&mut requests, SAM, &format!("{n}.test"), at).expect("new");
            requests.settle(&new, SiteState::Sent);
        }
        assert!(ask(&mut requests, SAM, "0.test", NOW).is_ok());
    }

    #[test]
    fn an_account_does_not_see_what_another_one_asked_for() {
        let mut requests = SiteRequests::default();
        ask(&mut requests, SAM, "a.test", NOW).expect("new");
        assert_eq!(requests.answer(ALEX, "a.test", NOW).state, SiteState::None);
    }

    #[test]
    fn the_reason_is_forgotten_once_it_is_settled_and_never_printed() {
        let mut requests = SiteRequests::default();
        let new = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        let saved = serde_json::to_string(&requests).expect("json");
        assert!(saved.contains("For work"));
        assert_eq!(format!("{requests:?}"), "SiteRequests(1)");
        let read: SiteRequests = serde_json::from_str(&saved).expect("read");
        assert_eq!(read, requests);
        requests.settle(&new, SiteState::Sent);
        let saved = serde_json::to_string(&requests).expect("json");
        assert!(!saved.contains("reason"));
    }

    #[test]
    fn only_a_request_that_the_server_has_is_looked_for_there() {
        let mut requests = SiteRequests::default();
        let new = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        assert_eq!(requests.sent(SAM, "a.test", NOW), None, "still waiting");
        requests.settle(&new, SiteState::Sent);
        let sent = requests.sent(SAM, "a.test", NOW).expect("sent");
        assert_eq!(sent.requested_scope, "domain:a.test");
        assert_eq!(sent.first_try_at, NOW);
        assert_eq!(requests.sent(ALEX, "a.test", NOW), None, "another account");
        assert_eq!(requests.sent(SAM, "b.test", NOW), None, "another site");
        assert_eq!(requests.sent(SAM, "a.test", NOW + SHOWN_SECS), None);
    }

    #[test]
    fn what_the_ally_answered_is_said_as_the_device_sees_it() {
        let mut requests = SiteRequests::default();
        let new = ask(&mut requests, SAM, "a.test", NOW).expect("new");
        requests.settle(&new, SiteState::Sent);
        let asked = requests.answer(SAM, "a.test", NOW);
        assert_eq!(asked.decision, None, "nobody looked yet");
        let approved = asked.clone().with_decision(&RequestState::Approved {
            opens: vigil_core::Subject::WholeSite("a.test".to_owned()),
            differs: false,
            begins_at: Some(NOW + 60),
            ends_at: NOW + 3_600,
            waits_for_use: false,
        });
        assert_eq!(approved.decision, Some(SiteDecision::Approved));
        assert_eq!(
            (approved.opens_at, approved.open_until),
            (Some(NOW + 60), Some(NOW + 3_600))
        );
        for (state, decision) in [
            (RequestState::Waiting, SiteDecision::Waiting),
            (RequestState::ApprovalMissing, SiteDecision::ApprovalMissing),
            (RequestState::Refused, SiteDecision::Refused),
            (RequestState::Expired, SiteDecision::Expired),
            (RequestState::Over, SiteDecision::Over),
            (RequestState::Unknown, SiteDecision::Unknown),
        ] {
            let answer = asked.clone().with_decision(&state);
            assert_eq!(answer.decision, Some(decision));
            assert_eq!((answer.opens_at, answer.open_until), (None, None));
            assert_eq!(answer.state, SiteState::Sent);
        }
        let json = serde_json::to_value(&approved).expect("json");
        assert_eq!(json["decision"], "approved");
        assert_eq!(json["open_until"], NOW + 3_600);
        let missing = asked.with_decision(&RequestState::ApprovalMissing);
        let json = serde_json::to_value(&missing).expect("json");
        assert_eq!(json["decision"], "approval_missing");
    }

    #[tokio::test]
    async fn a_question_that_nobody_takes_is_answered_with_no() {
        let (calls, questions) = site_calls();
        let waiting: Vec<_> = (0..=MAX_QUESTIONS)
            .map(|_| call(&calls, SAM, SiteQuestion::Status("a.test".to_owned())))
            .collect();
        drop(questions);
        for answer in waiting {
            assert_eq!(answer.await.state, SiteState::Unavailable);
        }
    }
}
