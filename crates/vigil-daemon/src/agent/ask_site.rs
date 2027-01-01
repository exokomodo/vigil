//! Sends what the person asked for on the block page of the browser extension, signed by the device, and tells the page
//! what the ally answered.

use serde::Deserialize;
use vigil_core::{
    AccessRequest, ClockHealth, GrantsNow, ListedRequest, RequestState, SendResult, show_requests,
};

use super::DaemonAgent;
use crate::ally_requests::AllyRequests;
use crate::site_requests::{
    SiteAnswer, SiteCall, SiteDecision, SiteQuestion, SiteRequests, SiteState, site_of,
    usable_reason,
};

const PATH: &str = "/api/v1/access-requests";

/// For how many seconds the requests that the server listed are used again, so that block pages that look again and
/// again do not each ask the server.
const LISTED_FRESH_SECS: u64 = 15;

/// Who may ask for sites, and what the server said last about the requests.
#[derive(Debug, Default)]
pub(super) struct SiteAsking {
    /// The account that may ask for a site. An administrator named it.
    asker: Option<u32>,
    /// The requests that the server listed for this device last, with the monotonic second at which it did.
    listed: Option<(u64, Vec<ListedRequest>)>,
}

/// The requests that the server has for this device.
#[derive(Deserialize)]
struct Listed {
    requests: Vec<ListedRequest>,
}

impl DaemonAgent {
    /// Go on with what was asked of the ally before the daemon stopped.
    pub(super) fn resume_requests(&mut self, ally: AllyRequests, sites: SiteRequests) {
        self.ally_requests = ally;
        self.site_requests = sites;
    }

    /// Let `account` ask the ally for sites. An administrator named it.
    pub fn let_ask_for_sites(&mut self, account: u32) {
        self.site_asking.asker = Some(account);
        self.tell_browsers_about_site_requests();
    }

    /// Who may ask for a site now. `None` if this device cannot send that.
    fn may_ask_for_sites(&self) -> Option<u32> {
        let can_send = self.user_id.is_some() && !self.released && !self.unenrolled;
        self.site_asking.asker.filter(|_| can_send)
    }

    /// Tell the extension whether it may offer the button.
    pub(super) fn tell_browsers_about_site_requests(&self) {
        let asker = self.may_ask_for_sites();
        self.browser_state
            .send_if_modified(|state| state.set_site_asker(asker));
    }

    /// Answer the block page. A new request is saved first and then sent at once, if the server can be reached. Returns
    /// whether the next heartbeat should come soon: after a new request, because it sends what still waits and the
    /// answer to it says how often the server wants the next ones while somebody waits, and after an approval whose
    /// grant this device does not have yet, because a heartbeat fetches it.
    pub async fn take_site_call(
        &mut self,
        call: SiteCall,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> bool {
        let clock = self.clock.peek(monotonic_secs, wall_unix_ts);
        let answered = self.answer_about_site(call.account, call.question, clock, monotonic_secs);
        let answered = answered.await;
        let is_urgent = answered.is_new || answered.decision == Some(SiteDecision::ApprovalMissing);
        // Whoever asked may be gone. What it asked for stays.
        let _ = call.answer.send(answered);
        is_urgent
    }

    async fn answer_about_site(
        &mut self,
        account: u32,
        question: SiteQuestion,
        clock: ClockHealth,
        monotonic_secs: u64,
    ) -> SiteAnswer {
        let now = clock.trusted_now();
        if self.may_ask_for_sites() != Some(account) {
            return SiteAnswer::nothing(SiteState::Unavailable, None);
        }
        let (host, reason) = match question {
            SiteQuestion::Status(host) => (host, None),
            SiteQuestion::Ask { host, reason } => (host, Some(reason)),
        };
        // Whoever asks may say anything. A site that is blocked for another reason would stay blocked.
        let askable = Some(host.as_str())
            .filter(|host| self.dns_proxy.is_unlisted(host))
            .and_then(site_of)
            // The deny list can name `example.com` and not `www.example.com`. No request may name a denied site.
            .filter(|site| !self.dns_proxy.is_denied_page(site.trim_start_matches("*.")));
        let Some(reason) = reason else {
            return self
                .status_of_site(account, &host, askable, clock, monotonic_secs)
                .await;
        };
        let Some(site) = askable else {
            return SiteAnswer::nothing(SiteState::NotAskable, None);
        };
        let Some(reason) = usable_reason(&reason) else {
            return SiteAnswer::nothing(SiteState::BadReason, Some(site));
        };
        let new = match self.site_requests.ask(account, &site, reason, now) {
            Ok(new) => new,
            Err(answer) => return answer,
        };
        if !self.save(false) {
            // It could be lost, so nobody may say that it is kept.
            self.site_requests.withdraw(&new);
            return SiteAnswer::nothing(SiteState::Unavailable, Some(site));
        }
        // The list of the server does not have it yet.
        self.site_asking.listed = None;
        match self.submit_access_request(&new.to_request(), now).await {
            SendResult::Sent => self.site_requests.settle(&new, SiteState::Sent),
            SendResult::Refused => self.site_requests.settle(&new, SiteState::Refused),
            SendResult::TooMany => {
                self.site_requests.withdraw(&new);
                self.save(false);
                return SiteAnswer::nothing(SiteState::TooMany, Some(site));
            }
            SendResult::NotReached | SendResult::NoAnswer => {}
        }
        self.save(false);
        SiteAnswer {
            is_new: true,
            ..self.site_requests.answer(account, &site, now)
        }
    }

    /// What became of the last request of `account` for the site of `host`, which `askable` names if it can be asked
    /// for. Once the ally approved a site, it is not unlisted any more, so a request that was made is looked for then
    /// too. Without one, only a site that can be asked for has an answer.
    async fn status_of_site(
        &mut self,
        account: u32,
        host: &str,
        askable: Option<String>,
        clock: ClockHealth,
        monotonic_secs: u64,
    ) -> SiteAnswer {
        let now = clock.trusted_now();
        let Some(site) = askable.clone().or_else(|| site_of(host)) else {
            return SiteAnswer::nothing(SiteState::NotAskable, None);
        };
        let answer = self.site_requests.answer(account, &site, now);
        if answer.state == SiteState::None && askable.is_none() {
            return SiteAnswer::nothing(SiteState::NotAskable, None);
        }
        let Some(sent) = self.site_requests.sent(account, &site, now) else {
            return answer;
        };
        let listed = self.listed_requests_now(now, monotonic_secs).await;
        let found = listed.and_then(|listed| sent.find_in(listed)).cloned();
        // A server that was not reached, or that does not list it, says nothing about what the ally answered.
        let state = found.map_or(RequestState::Unknown, |found| {
            self.state_on_device(found, clock)
        });
        answer.with_decision(&state)
    }

    /// How `request` stands by the grants that this device verified. The server's word that it was approved opens
    /// nothing.
    fn state_on_device(&self, request: ListedRequest, clock: ClockHealth) -> RequestState {
        let uses = self.dns_proxy.grant_ledger().uses().borrow().clone();
        let now = GrantsNow {
            grants: &self.active_grants,
            uses: &uses,
            clock,
            opening: None,
        };
        show_requests(&[request], now)
            .pop()
            .map_or(RequestState::Unknown, |shown| shown.state)
    }

    /// The requests that the server lists for this device, fetched again unless they are fresh. `None` if the server does
    /// not say.
    async fn listed_requests_now(
        &mut self,
        now: u64,
        monotonic_secs: u64,
    ) -> Option<&[ListedRequest]> {
        let is_fresh = self.site_asking.listed.as_ref().is_some_and(|(at, _)| {
            *at <= monotonic_secs && monotonic_secs - *at < LISTED_FRESH_SECS
        });
        if !is_fresh {
            let listed = self.listed_access_requests(now).await;
            if listed.is_none() {
                tracing::warn!("could not look what became of a request for a site");
            }
            self.site_asking.listed = listed.map(|listed| (monotonic_secs, listed));
        }
        self.site_asking
            .listed
            .as_ref()
            .map(|(_, listed)| listed.as_slice())
    }

    /// Send the requests for sites that the server does not have, the oldest first, and forget the old ones it has. The
    /// next heartbeat that the server acknowledges tries again.
    pub(super) async fn send_site_requests(&mut self, now: u64) {
        self.site_requests.forget_old(now);
        let waiting: Vec<_> = self.site_requests.waiting().cloned().collect();
        if waiting.is_empty() || self.user_id.is_none() || self.released || self.unenrolled {
            return;
        }
        // An earlier try may have arrived without an answer, and the ally must not get it twice.
        let Some(listed) = self.listed_access_requests(now).await else {
            tracing::warn!("could not look for a request for a site; it is kept");
            return;
        };
        for request in waiting {
            let sent = if request.to_unconfirmed().has_arrived(&listed) {
                SendResult::Sent
            } else {
                self.submit_access_request(&request.to_request(), now).await
            };
            let state = match sent {
                SendResult::Sent => SiteState::Sent,
                SendResult::Refused => {
                    tracing::warn!("the server does not take a request for a site");
                    SiteState::Refused
                }
                SendResult::NotReached | SendResult::NoAnswer | SendResult::TooMany => {
                    tracing::warn!("could not send a request for a site; it is kept");
                    return;
                }
            };
            self.site_requests.settle(&request, state);
            self.site_asking.listed = None;
            self.save(false);
        }
    }

    /// The latest requests that the server has for this device, or `None` if it does not say.
    async fn listed_access_requests(&self, now: u64) -> Option<Vec<ListedRequest>> {
        let answer = self.signed_get(PATH, now).await.ok()?;
        let answer = answer.error_for_status().ok()?;
        let listed: Listed = answer.json().await.ok()?;
        Some(listed.requests)
    }

    /// Ask the ally for an exception. Returns what became of this try. What was asked for and why goes into no log.
    pub async fn submit_access_request(&self, request: &AccessRequest, now: u64) -> SendResult {
        let Ok(body) = serde_json::to_vec(request) else {
            return SendResult::Refused;
        };
        match self.signed_post(PATH, now, body).await {
            Ok(answer) => SendResult::of(true, Some(answer.status().as_u16())),
            Err(err) => SendResult::of(!err.is_connect(), None),
        }
    }
}
