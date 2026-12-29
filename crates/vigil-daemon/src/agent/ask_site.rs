//! Sends what the person asked for on the block page of the browser extension, signed by the device.

use serde::Deserialize;
use vigil_core::{AccessRequest, ListedRequest, SendResult};

use super::DaemonAgent;
use crate::ally_requests::AllyRequests;
use crate::site_requests::{
    SiteAnswer, SiteCall, SiteQuestion, SiteRequests, SiteState, site_of, usable_reason,
};

const PATH: &str = "/api/v1/access-requests";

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
        self.site_asker = Some(account);
        self.tell_browsers_about_site_requests();
    }

    /// Who may ask for a site now. `None` if this device cannot send that.
    fn may_ask_for_sites(&self) -> Option<u32> {
        let can_send = self.user_id.is_some() && !self.released && !self.unenrolled;
        self.site_asker.filter(|_| can_send)
    }

    /// Tell the extension whether it may offer the button.
    pub(super) fn tell_browsers_about_site_requests(&self) {
        let asker = self.may_ask_for_sites();
        self.browser_state
            .send_if_modified(|state| state.set_site_asker(asker));
    }

    /// Answer the block page. A new request is saved first and then sent at once, if the server can be reached. Returns
    /// whether there is a new one, so that the next heartbeat should come soon: it sends what still waits, and the answer
    /// to it says how often the server wants the next ones while somebody waits.
    pub async fn take_site_call(
        &mut self,
        call: SiteCall,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> bool {
        let now = self.clock.peek(monotonic_secs, wall_unix_ts).trusted_now();
        let answered = self.answer_about_site(call.account, call.question, now);
        let answered = answered.await;
        let is_new = answered.is_new;
        // Whoever asked may be gone. What it asked for stays.
        let _ = call.answer.send(answered);
        is_new
    }

    async fn answer_about_site(
        &mut self,
        account: u32,
        question: SiteQuestion,
        now: u64,
    ) -> SiteAnswer {
        if self.may_ask_for_sites() != Some(account) {
            return SiteAnswer::nothing(SiteState::Unavailable, None);
        }
        let (host, reason) = match question {
            SiteQuestion::Status(host) => (host, None),
            SiteQuestion::Ask { host, reason } => (host, Some(reason)),
        };
        // Whoever asks may say anything. A site that is blocked for another reason would stay blocked.
        let site = Some(host.as_str())
            .filter(|host| self.dns_proxy.is_unlisted(host))
            .and_then(site_of)
            // The deny list can name `example.com` and not `www.example.com`. No request may name a denied site.
            .filter(|site| !self.dns_proxy.is_denied_page(site.trim_start_matches("*.")));
        let Some(site) = site else {
            return SiteAnswer::nothing(SiteState::NotAskable, None);
        };
        let Some(reason) = reason else {
            return self.site_requests.answer(account, &site, now);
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

    /// Send the requests for sites that the server does not have, the oldest first, and forget the old ones it has. The next heartbeat that the server
    /// acknowledges tries again.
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
