//! Sends what the people at this computer ask of their ally, signed by the device.

use vigil_core::AllyRequest;

use super::DaemonAgent;
use crate::ally_requests::{AllyAnswer, AllyCall, AllyQuestion, AllyState};
use crate::notices::{NoticeFor, What};

impl DaemonAgent {
    /// Whether this device can send such a request, as far as is known.
    const fn can_ask_ally(&self) -> bool {
        self.ally_requests.server_reads
            && self.user_id.is_some()
            && !self.released
            && !self.unenrolled
    }

    /// Whether a request waits for the server, and was not refused.
    #[must_use]
    pub fn has_waiting_ally_requests(&self) -> bool {
        self.can_ask_ally() && self.ally_requests.has_waiting()
    }

    /// Mark those of `notices` that get a button to ask the ally: an app was closed, and a press would make a request.
    pub(super) fn offer_to_ask_ally(
        &mut self,
        notices: &mut [NoticeFor],
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        if !self.can_ask_ally() {
            return;
        }
        let now = self.clock.peek(monotonic_secs, wall_unix_ts).trusted_now();
        for notice in notices.iter_mut().filter(|n| n.what == What::Closed) {
            notice.asks_ally = self.ally_requests.may_offer(notice.account, now);
        }
    }

    /// Answer a program of the user. A new request is saved first and then sent at once, if the server can be reached.
    pub async fn take_ally_call(&mut self, call: AllyCall, monotonic_secs: u64, wall_unix_ts: u64) {
        let AllyCall {
            account,
            question,
            answer,
        } = call;
        let answered = match question {
            AllyQuestion::Status => self.ally_requests.answer(account, None),
            AllyQuestion::Ask => self.ask_ally(account, monotonic_secs, wall_unix_ts).await,
        };
        // Whoever asked may be gone. What it asked for stays.
        let _ = answer.send(answered);
    }

    async fn ask_ally(
        &mut self,
        account: u32,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> AllyAnswer {
        if !self.can_ask_ally() {
            return AllyAnswer::UNAVAILABLE;
        }
        let now = self.clock.peek(monotonic_secs, wall_unix_ts).trusted_now();
        let new = self.ally_requests.ask(account, now);
        if let Some(id) = &new
            && !self.save(false)
        {
            // It could be lost, so nobody may say that it is kept.
            self.ally_requests.withdraw(id);
            return AllyAnswer::UNAVAILABLE;
        }
        // Asking again and again sends nothing, so it cannot hold up the heartbeats.
        if new.is_some() {
            self.send_ally_requests(now).await;
        }
        self.ally_requests.answer(account, new.as_deref())
    }

    /// Remember whether the server reads these requests, and send those that wait if it does.
    pub(super) async fn follow_ally_requests(&mut self, server_reads: bool, now: u64) {
        if self.ally_requests.server_reads != server_reads {
            self.ally_requests.server_reads = server_reads;
            self.save(false);
        }
        self.tell_browsers_about_ally_requests();
        self.send_ally_requests(now).await;
    }

    /// Tell the extension whether it may offer the button.
    pub(super) fn tell_browsers_about_ally_requests(&self) {
        let can_ask = self.can_ask_ally();
        self.browser_state
            .send_if_modified(|state| state.set_asks_ally(can_ask));
        self.tell_browsers_about_site_requests();
    }

    /// Send every request that the server does not have, the oldest first. The next heartbeat that the server
    /// acknowledges tries again.
    async fn send_ally_requests(&mut self, now: u64) {
        if !self.can_ask_ally() {
            return;
        }
        let Some(user_id) = &self.user_id else {
            return;
        };
        let path = format!("/api/v1/user/{user_id}/check-ins");
        for request in self.ally_requests.due(now) {
            let body = serde_json::to_vec(&AllyRequest::new(request.id.clone(), request.asked_at));
            let Ok(body) = body else {
                return;
            };
            let state = match self.signed_post(&path, now, body).await {
                Ok(answer) if answer.status().is_success() => AllyState::Sent,
                // The server read it and said no. Others mean that it may take it later.
                Ok(answer) if matches!(answer.status().as_u16(), 400 | 403 | 404 | 413 | 422) => {
                    tracing::warn!("the server does not take a check-in; it is kept");
                    AllyState::Refused
                }
                Ok(_) | Err(_) => {
                    tracing::warn!("could not send a check-in; it is kept");
                    return;
                }
            };
            self.ally_requests.note(&request.id, state, now);
            self.save(false);
        }
    }
}
