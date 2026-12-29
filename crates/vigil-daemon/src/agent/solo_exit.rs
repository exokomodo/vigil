//! Counts the wait of a person who leaves alone, and tells the server about each step.
//!
//! Nothing here decides when protection ends. `vigil_core::SoloExit` does, from what the person did on this device. The
//! server moves the count on and can hold it up, but what it says or refuses starts, confirms and cancels nothing.
//!
//! A step is saved before anybody hears of it. Until the end is saved, everything goes on as without an exit.

use std::time::Duration;

use reqwest::StatusCode;
use serde::Deserialize;
use vigil_core::{
    ExitMoment, ExitNotice, ExitStep, SignedExitMessage, SoloExitError, SoloExitProof,
    TamperEventKind, TelemetryEvent, TelemetrySeverity, VerifiedHeartbeatAnswer, exit_wait_secs,
    sign_exit_notice, verify_exit_receipt,
};

use super::{DaemonAgent, DaemonError, RELEASED_DEVICE_ANSWER, http_error};
use crate::leave::{EndReport, LeaveAnswer, LeaveCall, LeaveProblem, LeaveRequest, LeaveView};
use crate::solo_exit::SoloExits;
use crate::state::StateStore;

const DAY_SECS: u64 = 86_400;

/// How long an end waits until whoever confirmed it has the answer.
const HAND_OVER_PATIENCE: Duration = Duration::from_secs(2);

const NOTICE_PATH: &str = "/api/v1/solo-exit";

#[derive(Debug, Deserialize)]
struct NoticeResponse {
    receipt: SignedExitMessage,
}

/// What the server answered to a notice.
enum NoticeAnswer {
    Receipt(SignedExitMessage),
    /// It has read the notice and does not take it. The answer is not signed, so it says nothing about the exit.
    Refused,
    /// It has recorded the end of this device and takes nothing more.
    HasReleased,
}

impl DaemonAgent {
    /// Go on with what the state file says about exits and about the end of protection.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::SoloExit`] if it does not fit together. The daemon must not start then.
    pub(super) fn resume_exits(
        &mut self,
        solo_exits: Box<SoloExits>,
        released: bool,
    ) -> Result<(), DaemonError> {
        solo_exits.check_saved(&self.device_id, &self.server_pk, released)?;
        self.solo_exits = solo_exits;
        self.released = released;
        Ok(())
    }

    /// Before a heartbeat: count the time that has passed, and send the notices that wait.
    pub(super) async fn follow_exit(&mut self, wall_unix_ts: u64) {
        self.look_at_exit(wall_unix_ts);
        self.try_to_send_exit_notices(wall_unix_ts).await;
    }

    /// Count the time that has passed on the running clock. The caller saves the state.
    pub(super) fn look_at_exit(&mut self, wall_unix_ts: u64) {
        if self.solo_exits.is_empty() || self.released {
            return;
        }
        let running = self.running_clock.read();
        if self.solo_exits.is_new_clock_failure(&running) {
            tracing::error!("the running clock cannot be read; no time counts for the exit");
            self.push_exit_event(
                TamperEventKind::ClockTamper,
                TelemetrySeverity::HighTamper,
                serde_json::json!({
                    "reason": "The time since the start of the device cannot be read. A running exit stands still",
                }),
            );
        }
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        log_failure(self.solo_exits.look(at));
    }

    /// Count the time in an answer of the server, and note whether it reads what heartbeats say about exits. The caller
    /// saves the state.
    pub(super) fn count_exit(&mut self, answer: &VerifiedHeartbeatAnswer, wall_unix_ts: u64) {
        self.solo_exits
            .note_server_reads(answer.answer.reads_solo_exits);
        if self.solo_exits.is_empty() {
            return;
        }
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        log_failure(self.solo_exits.take_answer(answer, at));
    }

    /// Send the notices that wait. If that fails, they are sent before the next heartbeat.
    pub(super) async fn try_to_send_exit_notices(&mut self, wall_unix_ts: u64) {
        // Boxed, so that no heartbeat needs the space for what is rarely sent.
        if let Err(err) = Box::pin(self.send_exit_notices(wall_unix_ts)).await {
            tracing::warn!(error = %err, "could not send a notice of the exit; it is kept");
        }
    }

    /// Send every notice without a receipt, in order. After a notice that the server refuses, no later one of the same
    /// exit is sent. Those of the next exit are, because the server may have nothing against them.
    async fn send_exit_notices(&mut self, wall_unix_ts: u64) -> Result<(), DaemonError> {
        let mut refused = Vec::new();
        self.solo_exits.note_refused(Vec::new());
        while let Some(notice) = self.solo_exits.next_to_send(&refused).cloned() {
            // This also keeps the receipt for the notice before. The server signs no second one after a later notice.
            self.try_save(false)?;
            let message = sign_exit_notice(&notice, &self.device_keypair)?;
            match self.post_exit_notice(&message, wall_unix_ts).await? {
                NoticeAnswer::Receipt(receipt) => {
                    self.take_exit_receipt(&notice, &receipt, wall_unix_ts)?;
                    self.try_save(false)?;
                }
                NoticeAnswer::Refused => {
                    tracing::warn!(
                        step = notice.step.as_str(),
                        "the server refused a notice of the exit; it is kept, and the exit goes on"
                    );
                    // The server never takes this one later.
                    self.release_not_counted |= notice.step == ExitStep::Finished;
                    refused.push(notice.exit_id);
                    self.solo_exits.note_refused(refused.clone());
                }
                NoticeAnswer::HasReleased => {
                    self.solo_exits.note_server_has_released();
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn post_exit_notice(
        &self,
        message: &SignedExitMessage,
        wall_unix_ts: u64,
    ) -> Result<NoticeAnswer, DaemonError> {
        let body = serde_json::to_vec(message)?;
        let resp = self
            .signed_post(NOTICE_PATH, wall_unix_ts, body)
            .await
            .map_err(|e| http_error(&e))?;
        let status = resp.status();
        if status.is_success() {
            let answer: NoticeResponse = resp.json().await.map_err(|e| http_error(&e))?;
            return Ok(NoticeAnswer::Receipt(answer.receipt));
        }
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::CONFLICT {
            return Ok(NoticeAnswer::Refused);
        }
        if self.released && status == StatusCode::FORBIDDEN && text.contains(RELEASED_DEVICE_ANSWER)
        {
            return Ok(NoticeAnswer::HasReleased);
        }
        Err(DaemonError::Http(format!(
            "POST {NOTICE_PATH} failed ({status}): {text}"
        )))
    }

    /// Take `receipt` if it is for exactly `notice`. With the one for the end, the report that releases the device on the
    /// server joins the queue. The server refuses that report before it has the notice.
    fn take_exit_receipt(
        &mut self,
        notice: &ExitNotice,
        receipt: &SignedExitMessage,
        wall_unix_ts: u64,
    ) -> Result<(), DaemonError> {
        verify_exit_receipt(receipt, notice, &self.server_pk)?;
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        let exit_id = &notice.exit_id;
        self.solo_exits
            .take_receipt(exit_id, receipt, &self.server_pk, at)?;
        tracing::info!(
            step = notice.step.as_str(),
            "the server has a notice of the exit"
        );
        if notice.step == ExitStep::Finished {
            self.push_exit_event(
                TamperEventKind::CleanUnenroll,
                TelemetrySeverity::Info,
                serde_json::json!({ "mechanism": "solo_exit", "exit_id": exit_id }),
            );
        }
        Ok(())
    }

    fn push_exit_event(
        &mut self,
        kind: TamperEventKind,
        severity: TelemetrySeverity,
        metadata: serde_json::Value,
    ) {
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", uuid::Uuid::new_v4().simple()),
            ts: self.clock.high_water_unix_ts(),
            severity,
            kind,
            metadata,
        });
    }

    /// Whether protection ended with an exit that the server neither has nor refused.
    pub(super) fn has_unreported_exit(&self) -> bool {
        self.solo_exits.has_unreported_end() && !self.release_not_counted
    }

    /// Send the notices of a finished exit. Does nothing if none was finished.
    pub(super) async fn report_finished_exit(
        &mut self,
        wall_unix_ts: u64,
    ) -> Result<(), DaemonError> {
        if self.has_unreported_exit() {
            Box::pin(self.send_exit_notices(wall_unix_ts)).await?;
        }
        if self.has_unreported_exit() {
            return Err(DaemonError::Http(
                "the server does not take an earlier notice of the exit yet".to_owned(),
            ));
        }
        Ok(())
    }

    /// Leave the proof of a finished exit when protection has ended, if there is none yet. The server may never come back,
    /// and root restores the system without it.
    pub(super) fn keep_first_exit_proof(&mut self) {
        if let Some(store) = self.store.clone()
            && !store.has_exit_proof()
        {
            self.proof_is_new |= self.keep_exit_proof(&store);
        }
    }

    /// Whether the daemon should end now and be started again, because only root can restore the system, and does that when
    /// the daemon has ended. The report is saved, and the next run goes on with it. True only in the run that left the first
    /// proof of a release or an exit.
    #[must_use]
    pub const fn should_let_root_restore(&self) -> bool {
        self.proof_is_new
    }

    /// Leave the proof of a finished exit, with the receipts so far, where the step that restores the system can check it.
    /// Returns whether there is one now. A full disk does not hold the person back.
    pub(super) fn keep_exit_proof(&self, store: &StateStore) -> bool {
        let kept = match self.solo_exit_proof() {
            Ok(None) => return false,
            Ok(Some(proof)) => store.save_exit_proof(&proof).map_err(DaemonError::from),
            Err(err) => Err(err.into()),
        };
        kept.inspect_err(|err| {
            tracing::error!(
                error = %err,
                "could not keep the proof of the exit; the settings of the system have to be restored by hand"
            );
        })
        .is_ok()
    }

    fn solo_exit_proof(&self) -> Result<Option<SoloExitProof>, SoloExitError> {
        let Some((way, exit)) = self.solo_exits.proof() else {
            return Ok(None);
        };
        let sign = |notice| sign_exit_notice(notice, &self.device_keypair);
        Ok(Some(SoloExitProof {
            device_id: self.device_id.clone(),
            device_pk_b64: self.device_keypair.public_key().to_base64url(),
            server_pk_b64: self.server_pk.to_base64url(),
            way,
            notices: exit.notices().map(sign).collect::<Result<_, _>>()?,
            receipts: exit.receipts().to_vec(),
        }))
    }
}

/// A look can only fail when it makes a notice. The exit stays as it was then, and the next look tries again.
fn log_failure(result: Result<(), SoloExitError>) {
    if let Err(err) = result {
        tracing::error!(error = %err, "could not go on with the exit; protection goes on");
    }
}

const fn problem_of(err: &DaemonError) -> LeaveProblem {
    match err {
        DaemonError::SoloExit(SoloExitError::AlreadyStarted) => LeaveProblem::AlreadyRunning,
        DaemonError::SoloExit(SoloExitError::DeclaredRecently) => LeaveProblem::StartedRecently,
        DaemonError::SoloExit(SoloExitError::NotRunning) => LeaveProblem::NotRunning,
        DaemonError::SoloExit(SoloExitError::TooEarly) => LeaveProblem::TooEarly,
        DaemonError::SoloExit(SoloExitError::ClockUnknown) => LeaveProblem::ClockUnreadable,
        DaemonError::State(_) => LeaveProblem::NotSaved,
        _ => LeaveProblem::Other,
    }
}

/// What the person at the device does, with `vigil-daemon leave`.
impl DaemonAgent {
    /// Do what the person asked for, and answer. After an end this waits a moment until the answer was handed over, because
    /// the caller closes the socket then.
    pub async fn take_leave_call(&mut self, call: LeaveCall, wall_unix_ts: u64) {
        let LeaveCall {
            request,
            answer,
            delivered,
        } = call;
        let answered = Box::pin(self.answer_leave_request(request, wall_unix_ts)).await;
        // Whoever asked may be gone. What was asked for stays.
        let is_sent = answer.send(answered).is_ok();
        if is_sent && self.released {
            let _ = tokio::time::timeout(HAND_OVER_PATIENCE, delivered).await;
        }
    }

    pub(crate) async fn answer_leave_request(
        &mut self,
        request: LeaveRequest,
        wall_unix_ts: u64,
    ) -> LeaveAnswer {
        let done = match request {
            LeaveRequest::Look => Ok(()),
            LeaveRequest::Start { wait_days } if wait_days != self.exit_wait_days() => {
                let view = self.leave_view(wall_unix_ts);
                let problem = view.cannot_start().unwrap_or(LeaveProblem::WaitChanged);
                return LeaveAnswer::NotDone { problem, view };
            }
            LeaveRequest::Start { .. } => self.declare_solo_exit(wall_unix_ts).await,
            LeaveRequest::Cancel => self.cancel_solo_exit(wall_unix_ts).await,
            LeaveRequest::Confirm => self.confirm_solo_exit(wall_unix_ts).await.map(drop),
        };
        if let Err(err) = &done {
            tracing::warn!(error = %err, "a request about leaving alone was not done in full");
        }
        if self.released {
            return LeaveAnswer::Ended(self.end_report());
        }
        let view = self.leave_view(wall_unix_ts);
        match done {
            Ok(()) => LeaveAnswer::Done(view),
            Err(err) => LeaveAnswer::NotDone {
                problem: problem_of(&err),
                view,
            },
        }
    }

    /// Whether a message about an exit waits for the server, which has not refused it.
    #[must_use]
    pub fn has_waiting_exit_notice(&self) -> bool {
        self.solo_exits.has_notice_to_send()
    }

    /// The wait of an exit that is started now.
    fn exit_wait_days(&self) -> u64 {
        let policy = self.active_policy.as_ref();
        exit_wait_secs(policy.and_then(|policy| policy.exit_wait_days)) / DAY_SECS
    }

    /// How it stands. Looking changes nothing: the time is counted in a copy.
    fn leave_view(&self, wall_unix_ts: u64) -> LeaveView {
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        let mut exits = self.solo_exits.clone();
        log_failure(exits.look(at));
        let latest = exits.latest();
        LeaveView {
            wait_days: self.exit_wait_days(),
            start_in_secs: latest.map_or(0, |exit| exit.declare_again_in(at)),
            progress: latest.map(|exit| exit.progress(&self.server_pk)),
            server_answered_at: self.last_heartbeat_ack_at,
            server_takes_notices: self.solo_exits.server_reads(),
            server_refused: self.solo_exits.server_refused_latest(),
            clock_is_unreadable: running.boot.is_empty(),
        }
    }

    fn end_report(&self) -> EndReport {
        if !self.unenrolled {
            EndReport::StillEnding
        } else if self.release_not_counted {
            EndReport::NotAccepted
        } else if self.has_unreported_exit() || self.has_unsent_events() {
            EndReport::Waiting
        } else {
            EndReport::Reported
        }
    }

    fn may_change_exit(&self) -> Result<(), DaemonError> {
        if self.released || self.unenrolled {
            return Err(DaemonError::InvalidState(
                "protection has ended on this device".to_owned(),
            ));
        }
        if self.store.is_none() {
            return Err(DaemonError::InvalidState(
                "an exit cannot be saved without a state directory".to_owned(),
            ));
        }
        Ok(())
    }

    /// Start an exit with the wait of the policy in force. If it cannot be saved, it has not begun.
    pub(crate) async fn declare_solo_exit(&mut self, wall_unix_ts: u64) -> Result<(), DaemonError> {
        self.may_change_exit()?;
        let policy = self.active_policy.as_ref();
        let wait_days = policy.and_then(|policy| policy.exit_wait_days);
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        let before = self.solo_exits.clone();
        self.solo_exits.look(at)?;
        self.solo_exits.declare(&self.device_id, wait_days, at)?;
        if let Err(err) = self.try_save(false) {
            self.solo_exits = before;
            // The failure may have come after the file was replaced.
            self.save(false);
            return Err(err.into());
        }
        self.try_to_send_exit_notices(wall_unix_ts).await;
        Ok(())
    }

    /// Cancel the exit. That holds at once. If it cannot be saved, this returns an error, every later save tries again, and
    /// the server hears of it only then.
    pub(crate) async fn cancel_solo_exit(&mut self, wall_unix_ts: u64) -> Result<(), DaemonError> {
        self.may_change_exit()?;
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        self.solo_exits.cancel(at)?;
        self.try_save(false)?;
        self.try_to_send_exit_notices(wall_unix_ts).await;
        Ok(())
    }

    /// Finish the exit and end protection, if that is possible now and can be saved.
    pub(crate) async fn confirm_solo_exit(
        &mut self,
        wall_unix_ts: u64,
    ) -> Result<vigil_core::ExitWay, DaemonError> {
        self.may_change_exit()?;
        let running = self.running_clock.read();
        let at = ExitMoment {
            running: &running,
            wall_unix_ts,
        };
        let before = self.solo_exits.clone();
        let way = match self.solo_exits.confirm(at) {
            Ok(way) => way,
            Err(err) => {
                // It may have lapsed just now.
                self.save(false);
                return Err(err.into());
            }
        };
        self.released = true;
        if let Err(err) = self.try_save(false) {
            self.released = false;
            self.solo_exits = before;
            if self.solo_exits.is_new_unsaved_end() {
                self.push_exit_event(
                    TamperEventKind::UninstallAttempt,
                    TelemetrySeverity::HighTamper,
                    serde_json::json!({
                        "reason": "The end of an exit could not be saved. Protection goes on",
                    }),
                );
            }
            // The failure may have come after the file was replaced.
            self.save(false);
            return Err(err.into());
        }
        tracing::warn!(?way, "the person left alone; protection ends");
        self.report_and_end(wall_unix_ts).await?;
        Ok(way)
    }
}

#[cfg(test)]
mod tests;
