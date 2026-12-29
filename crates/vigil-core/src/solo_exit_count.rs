//! Whether a person may leave Vigil alone now, counted on the device.
//!
//! A [`SoloExit`] begins, is cancelled and is finished only by what the person does on the device. What the server says
//! can move the count on, and a missing receipt can hold it up, but nothing from the server starts or ends an exit.
//!
//! Two clocks count, and the wall clock is neither of them:
//!
//! - The time in the server's signed answers. While the device runs, it counts for no more than passed on the running
//!   clock. Across a restart it counts in full, because nothing on the device measures the time while it is off.
//! - The running clock of the device, which nobody can set and which goes on during sleep. It alone counts for the way
//!   without a server. Time while the device is off does not count there.
//!
//! Where a reading is missing or makes no sense, no time passes.

use serde::{Deserialize, Serialize};

use crate::offline_opening::SinceBoot;
use crate::protocol::{ServerPublicKey, VerifiedHeartbeatAnswer};
use crate::solo_exit::{
    DAY_SECS, ExitNotice, ExitReceipt, ExitReport, ExitStep, SignedExitMessage, SoloExitError,
    check_chain, check_receipt_covers, exit_wait_secs, new_exit_id, read_exit_receipt,
    verify_exit_receipt,
};

/// How long before its end the last day of a wait is announced, and how long it lasts from the receipt for that.
pub const LAST_DAY_SECS: u64 = DAY_SECS;

/// How long the person can confirm, from the moment it is possible.
pub const CONFIRM_WITHIN_SECS: u64 = 7 * DAY_SECS;

/// How long after one declaration the next one is refused.
pub const DECLARE_AGAIN_SECS: u64 = DAY_SECS;

/// How long the device has to run without the server before the person can leave without it. No policy changes it.
pub const WITHOUT_SERVER_SECS: u64 = 30 * DAY_SECS;

/// The clocks of the device at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitMoment<'a> {
    /// The running clock, sleep included.
    pub running: &'a SinceBoot,
    /// The wall clock (Unix seconds). It is written into notices, and nothing is counted by it.
    pub wall_unix_ts: u64,
}

/// How an exit was finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitWay {
    /// The wait has passed, and the server confirmed both notices.
    AfterTheWait,
    /// The device ran for [`WITHOUT_SERVER_SECS`] without the server. The allies may not have heard of it, and the
    /// record must not show it as an ordinary release.
    WithoutServer,
}

/// How far an exit is, for the person at the device. All times are as of the last look and the last answer of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitProgress {
    /// Where it stands, and how much time is left.
    pub stage: ExitStage,
    /// The wait, fixed when it was started.
    pub wait_secs: u64,
    /// The earliest end, by the server's clock (Unix seconds). `None` while nobody can say.
    pub ends_at: Option<u64>,
    /// To how many allies the server put out the start, by its receipt. `None` without one.
    pub allies_told: Option<u32>,
    /// Whether the server has not confirmed the latest step.
    pub receipt_missing: bool,
    /// How long the device still has to run until the person can leave without the server, if nothing changes before.
    /// `None` if the exit has ended.
    pub without_server_in_secs: Option<u64>,
}

/// Where an exit stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitStage {
    /// The server has not confirmed the start, so the wait does not run.
    NotCounting,
    /// The wait runs.
    Waiting {
        /// Seconds until its end.
        left_secs: u64,
    },
    /// The server has not confirmed that the last day began, so that day does not run.
    LastDayNotCounting,
    /// The last day runs.
    LastDay {
        /// Seconds until the person can confirm.
        left_secs: u64,
    },
    /// The wait is over, but the device was restarted. The server has to say first whether it is too late.
    NeedsServer,
    /// The person can confirm now.
    Possible {
        /// The way out.
        way: ExitWay,
        /// Seconds until the exit lapses.
        lapses_in_secs: u64,
    },
    /// The person confirmed.
    Finished,
    /// The person cancelled.
    Cancelled,
    /// Nobody confirmed in time.
    Lapsed,
}

/// Time that passed on the running clock while the device was on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunningTime {
    boot: String,
    last_secs: u64,
    total_secs: u64,
}

impl RunningTime {
    fn begin(now: &SinceBoot) -> Self {
        Self {
            boot: now.boot.clone(),
            last_secs: now.secs,
            total_secs: 0,
        }
    }

    /// Whether `now` can follow the last reading.
    fn can_read(&self, now: &SinceBoot) -> bool {
        !now.boot.is_empty() && (now.boot != self.boot || now.secs >= self.last_secs)
    }

    fn observe(&mut self, now: &SinceBoot) {
        if !self.can_read(now) {
            return;
        }
        // After a restart, only what passes from this reading on is known to come after the last one.
        if now.boot == self.boot {
            self.total_secs = self.total_secs.saturating_add(now.secs - self.last_secs);
        } else {
            self.boot.clone_from(&now.boot);
        }
        self.last_secs = now.secs;
    }
}

/// Time that passed by the server's clock since a time that it signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerTime {
    start: u64,
    now: u64,
    /// The start of the device in which the server last spoke, the running clock at its first word then, and what `now`
    /// was at that moment.
    boot: String,
    anchor_secs: u64,
    anchor_now: u64,
}

impl ServerTime {
    /// `running` must have been checked with [`RunningTime::can_read`].
    fn begin(start: u64, running: &SinceBoot) -> Self {
        Self {
            start,
            now: start,
            boot: running.boot.clone(),
            anchor_secs: running.secs,
            anchor_now: start,
        }
    }

    fn observe(&mut self, server_unix_ts: u64, running: &SinceBoot) {
        if running.boot.is_empty() {
            return;
        }
        if running.boot == self.boot {
            let Some(passed) = running.secs.checked_sub(self.anchor_secs) else {
                return;
            };
            let most = self.anchor_now.saturating_add(passed);
            self.now = self.now.max(server_unix_ts.min(most));
        } else {
            self.now = self.now.max(server_unix_ts);
            self.boot.clone_from(&running.boot);
            self.anchor_secs = running.secs;
            self.anchor_now = self.now;
        }
    }

    const fn passed(&self) -> u64 {
        self.now.saturating_sub(self.start)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    /// No receipt for `declared` yet, so nothing counts but the way without a server.
    Declared,
    /// The wait runs.
    Waiting { wait: ServerTime },
    /// No receipt for `last_day` yet.
    LastDayAnnounced { wait: ServerTime },
    /// The last day runs, or is over.
    LastDay {
        wait: ServerTime,
        last_day: ServerTime,
    },
    /// Finished, cancelled or lapsed.
    Ended,
}

/// An exit of this device, as the device saves it.
///
/// The device has to save it after every call that takes `&mut self`, and before it acts on the outcome: before it tells
/// the person that an exit has begun, sends a notice, or ends protection. If it cannot be saved, the step has not
/// happened. It keeps an ended exit until the next one begins, because [`SoloExit::declare`] asks for it.
///
/// Until [`SoloExit::confirm`] has returned a way out, filtering and reporting go on unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoloExit {
    declared: ExitNotice,
    /// The notices after `declared`, oldest first.
    later: Vec<ExitNotice>,
    receipts: Vec<SignedExitMessage>,
    /// The steps that `receipts` are for.
    receipt_steps: Vec<ExitStep>,
    phase: Phase,
    /// Running time since the current phase began.
    in_phase: RunningTime,
    /// What `in_phase` was when the server last answered. An answer without the awaited receipt does not count.
    server_heard_at: u64,
    /// What `in_phase` was when the device first saw that the person can confirm.
    possible_since: Option<u64>,
    since_declared: RunningTime,
    /// The same by the server's clock, from its first answer after the declaration on.
    since_declared_by_server: Option<ServerTime>,
}

impl SoloExit {
    /// Start an exit, because the person asked for it on this device and confirmed it there.
    ///
    /// `latest` is the exit before this one, if there was any. `wait_days` is what the policy in force says. The wait is
    /// fixed with this, and no later policy changes it. Nothing counts towards it until the receipt has come.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::AlreadyStarted`] if `latest` still runs or was finished,
    /// [`SoloExitError::DeclaredRecently`] within [`DECLARE_AGAIN_SECS`] of its declaration, however it ended, and
    /// [`SoloExitError::ClockUnknown`] if the running clock cannot be read.
    pub fn declare(
        latest: Option<&Self>,
        device_id: &str,
        wait_days: Option<u64>,
        at: ExitMoment<'_>,
    ) -> Result<Self, SoloExitError> {
        if at.running.boot.is_empty() {
            return Err(SoloExitError::ClockUnknown);
        }
        if let Some(latest) = latest {
            if latest.is_running() || latest.last_step() == ExitStep::Finished {
                return Err(SoloExitError::AlreadyStarted);
            }
            if latest.declare_again_in(at) > 0 {
                return Err(SoloExitError::DeclaredRecently);
            }
        }
        let declared = ExitNotice {
            exit_id: new_exit_id()?,
            device_id: device_id.to_owned(),
            step: ExitStep::Declared,
            wait_secs: exit_wait_secs(wait_days),
            device_unix_ts: at.wall_unix_ts,
            previous_sha256: None,
        };
        declared.check()?;
        Ok(Self {
            declared,
            later: Vec::new(),
            receipts: Vec::new(),
            receipt_steps: Vec::new(),
            phase: Phase::Declared,
            in_phase: RunningTime::begin(at.running),
            server_heard_at: 0,
            possible_since: None,
            since_declared: RunningTime::begin(at.running),
            since_declared_by_server: None,
        })
    }

    /// Seconds until another exit can be declared after this one has ended, as [`DECLARE_AGAIN_SECS`] asks.
    #[must_use]
    pub fn declare_again_in(&self, at: ExitMoment<'_>) -> u64 {
        let mut running = self.since_declared.clone();
        running.observe(at.running);
        let by_server = self.since_declared_by_server.as_ref();
        let passed = by_server.map_or(0, ServerTime::passed);
        DECLARE_AGAIN_SECS.saturating_sub(running.total_secs.max(passed))
    }

    /// How far the exit was at the last look. `server_key` is the pinned key, with which the receipts were taken.
    #[must_use]
    pub fn progress(&self, server_key: &ServerPublicKey) -> ExitProgress {
        let wait_secs = self.declared.wait_secs;
        let ends_at = match &self.phase {
            Phase::Waiting { wait } => Some(wait.start.saturating_add(wait_secs)),
            Phase::LastDay { wait, last_day } => {
                let end = wait.start.saturating_add(wait_secs);
                Some(end.max(last_day.start.saturating_add(LAST_DAY_SECS)))
            }
            Phase::Declared | Phase::LastDayAnnounced { .. } | Phase::Ended => None,
        };
        let running = self.in_phase.total_secs;
        let since_heard = running.saturating_sub(self.server_heard_at);
        let without_server = WITHOUT_SERVER_SECS.saturating_sub(since_heard);
        let at_the_latest =
            (self.left_when_phase_began() + WITHOUT_SERVER_SECS).saturating_sub(running);
        let mut receipts = self.receipts.iter().zip(&self.receipt_steps);
        let of_start = receipts.find(|(_, step)| **step == ExitStep::Declared);
        ExitProgress {
            stage: self.stage(),
            wait_secs,
            ends_at,
            allies_told: of_start
                .and_then(|(message, _)| read_exit_receipt(message, server_key).ok())
                .map(|receipt| receipt.allies_told),
            receipt_missing: !self.has_receipt(self.last_step()),
            without_server_in_secs: self.is_running().then(|| without_server.min(at_the_latest)),
        }
    }

    fn stage(&self) -> ExitStage {
        if let Some(way) = self.possible_way() {
            let running = self.in_phase.total_secs;
            let since = self.possible_since.unwrap_or(running);
            let by_server = self.secs_past_the_end().unwrap_or(0);
            let passed = by_server.max(running.saturating_sub(since));
            return ExitStage::Possible {
                way,
                lapses_in_secs: CONFIRM_WITHIN_SECS.saturating_sub(passed),
            };
        }
        let left = |time: &ServerTime, whole: u64| whole.saturating_sub(time.passed());
        match &self.phase {
            Phase::Declared => ExitStage::NotCounting,
            Phase::Waiting { wait } => ExitStage::Waiting {
                left_secs: left(wait, self.declared.wait_secs),
            },
            Phase::LastDayAnnounced { .. } => ExitStage::LastDayNotCounting,
            Phase::LastDay { wait, last_day } => {
                match left(wait, self.declared.wait_secs).max(left(last_day, LAST_DAY_SECS)) {
                    0 => ExitStage::NeedsServer,
                    left_secs => ExitStage::LastDay { left_secs },
                }
            }
            Phase::Ended => match self.last_step() {
                ExitStep::Finished => ExitStage::Finished,
                ExitStep::Lapsed => ExitStage::Lapsed,
                ExitStep::Cancelled | ExitStep::Declared | ExitStep::LastDay => {
                    ExitStage::Cancelled
                }
            },
        }
    }

    /// Every notice of this exit so far, oldest first. The device signs them with
    /// [`sign_exit_notice`](crate::sign_exit_notice) and sends each until it has a receipt.
    pub fn notices(&self) -> impl Iterator<Item = &ExitNotice> {
        std::iter::once(&self.declared).chain(&self.later)
    }

    /// The oldest notice without a receipt. The device sends it until it has one, and no later notice before that.
    #[must_use]
    pub fn next_to_send(&self) -> Option<&ExitNotice> {
        self.notices().find(|notice| !self.has_receipt(notice.step))
    }

    /// What a heartbeat says about this exit.
    #[must_use]
    pub fn report(&self) -> ExitReport {
        let last_step = self.last_step();
        ExitReport {
            exit_id: self.declared.exit_id.clone(),
            last_step,
            receipt_missing: !self.has_receipt(last_step),
        }
    }

    fn has_receipt(&self, step: ExitStep) -> bool {
        self.receipt_steps.contains(&step)
    }

    /// Check an exit that the device `device_id` has saved and read again, before anything goes by it.
    ///
    /// This finds a file that was damaged or mixed up.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError`] if the exit is for another device, a receipt is not one that `server_key` signed for its
    /// notice, or the notices, the receipts and the count do not fit together. The device must not go on with it.
    pub fn check_saved(
        &self,
        device_id: &str,
        server_key: &ServerPublicKey,
    ) -> Result<(), SoloExitError> {
        if self.declared.device_id != device_id {
            return Err(SoloExitError::AnotherDevice);
        }
        check_chain(self.notices())?;

        let mut fits = self.receipts.len() == self.receipt_steps.len();
        let mut received = Vec::new();
        for (message, step) in self.receipts.iter().zip(&self.receipt_steps) {
            let notice = self.notices().find(|notice| notice.step == *step);
            let notice = notice.ok_or(SoloExitError::Damaged)?;
            let receipt = verify_exit_receipt(message, notice, server_key)?;
            fits &= !received.iter().any(|(other, _)| other == step);
            received.push((*step, receipt.received_at));
        }
        let received_at = |step| {
            let mut of_step = received.iter().filter(|(other, _)| *other == step);
            of_step.next().map(|(_, at)| *at)
        };
        let declared = received_at(ExitStep::Declared);
        let announced = received_at(ExitStep::LastDay);
        let last_step = self.last_step();
        fits &= match &self.phase {
            Phase::Declared => last_step == ExitStep::Declared && declared.is_none(),
            Phase::Waiting { wait } => {
                last_step == ExitStep::Declared && declared == Some(wait.start)
            }
            Phase::LastDayAnnounced { wait } => {
                last_step == ExitStep::LastDay
                    && declared == Some(wait.start)
                    && announced.is_none()
            }
            Phase::LastDay { wait, last_day } => {
                last_step == ExitStep::LastDay
                    && declared == Some(wait.start)
                    && announced.is_some_and(|at| at <= last_day.start)
            }
            Phase::Ended => !last_step.is_running(),
        };
        if fits {
            Ok(())
        } else {
            Err(SoloExitError::Damaged)
        }
    }

    /// The receipts that were taken, at most one for each notice.
    #[must_use]
    pub fn receipts(&self) -> &[SignedExitMessage] {
        &self.receipts
    }

    /// The step in the latest notice.
    #[must_use]
    pub fn last_step(&self) -> ExitStep {
        self.last_notice().step
    }

    /// Whether the exit was neither finished nor cancelled and has not lapsed.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        !matches!(self.phase, Phase::Ended)
    }

    /// Look at the clocks. The device does this regularly, because running time that it did not see before a restart is
    /// lost to the count. An exit that nobody confirmed in time lapses here.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::Crypto`] if a notice cannot be made.
    pub fn look(&mut self, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        self.since_declared.observe(at.running);
        if self.is_running() {
            self.in_phase.observe(at.running);
            self.settle(at)?;
        }
        Ok(())
    }

    /// Take the time in an answer that the server signed. It moves the count on, and 24 hours before the end it makes the
    /// notice of the last day.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::Crypto`] if a notice cannot be made.
    pub fn take_answer(
        &mut self,
        answer: &VerifiedHeartbeatAnswer,
        at: ExitMoment<'_>,
    ) -> Result<(), SoloExitError> {
        // A reading behind the last one is no moment at which anything can be counted.
        let readable = self.since_declared.can_read(at.running);
        self.look(at)?;
        if !readable {
            return Ok(());
        }
        let server_unix_ts = answer.answer.server_unix_ts;
        match &mut self.since_declared_by_server {
            Some(passed) => passed.observe(server_unix_ts, at.running),
            None => {
                self.since_declared_by_server = Some(ServerTime::begin(server_unix_ts, at.running));
            }
        }
        match &mut self.phase {
            Phase::Declared | Phase::Ended => return Ok(()),
            Phase::LastDayAnnounced { wait } => {
                wait.observe(server_unix_ts, at.running);
                return Ok(());
            }
            Phase::Waiting { wait } => {
                wait.observe(server_unix_ts, at.running);
                if wait.passed() >= self.declared.wait_secs.saturating_sub(LAST_DAY_SECS) {
                    let wait = wait.clone();
                    self.give_notice(ExitStep::LastDay, at)?;
                    self.begin_phase(Phase::LastDayAnnounced { wait }, at);
                    return Ok(());
                }
            }
            Phase::LastDay { wait, last_day } => {
                wait.observe(server_unix_ts, at.running);
                last_day.observe(server_unix_ts, at.running);
            }
        }
        self.server_heard_at = self.in_phase.total_secs;
        self.settle(at)
    }

    /// Take a receipt for one of the notices. Only the first receipt for a notice counts.
    ///
    /// The one for the declaration starts the wait, and the one for the last day starts that day. Any other is only
    /// kept. From an awaited receipt on, what had passed on the way without a server no longer counts.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError`] if the server did not sign it for exactly one of the notices of this exit, or if the
    /// running clock cannot be read. The receipt is not taken then, and the device has to ask for it again.
    pub fn take_receipt(
        &mut self,
        message: &SignedExitMessage,
        server_key: &ServerPublicKey,
        at: ExitMoment<'_>,
    ) -> Result<ExitReceipt, SoloExitError> {
        let receipt = read_exit_receipt(message, server_key)?;
        if receipt.device_id != self.declared.device_id {
            return Err(SoloExitError::AnotherDevice);
        }
        if receipt.exit_id != self.declared.exit_id {
            return Err(SoloExitError::AnotherExit);
        }
        let notice = self
            .notices()
            .find(|notice| notice.step == receipt.step)
            .ok_or(SoloExitError::AnotherStep)?;
        check_receipt_covers(&receipt, notice)?;
        if !self.since_declared.can_read(at.running) {
            return Err(SoloExitError::ClockUnknown);
        }
        self.look(at)?;
        if self.has_receipt(receipt.step) {
            return Ok(receipt);
        }
        self.receipts.push(message.clone());
        self.receipt_steps.push(receipt.step);
        let next = match (&self.phase, receipt.step) {
            (Phase::Declared, ExitStep::Declared) => Phase::Waiting {
                wait: ServerTime::begin(receipt.received_at, at.running),
            },
            (Phase::LastDayAnnounced { wait }, ExitStep::LastDay) => Phase::LastDay {
                // The notice was made after the time in `wait`, so an earlier time in its receipt is wrong.
                last_day: ServerTime::begin(receipt.received_at.max(wait.now), at.running),
                wait: wait.clone(),
            },
            _ => return Ok(receipt),
        };
        self.begin_phase(next, at);
        Ok(receipt)
    }

    /// Which way out the person could confirm at the last look, if any.
    #[must_use]
    pub fn possible_way(&self) -> Option<ExitWay> {
        if let Phase::LastDay { last_day, .. } = &self.phase
            && self.secs_past_the_end().is_some()
            // The device may have been off for longer than the time to confirm. Only the server can say.
            && last_day.boot == self.in_phase.boot
        {
            return Some(ExitWay::AfterTheWait);
        }
        if !self.is_running() {
            return None;
        }
        let running = self.in_phase.total_secs;
        // A server that answers and never lets its time go on, or never lets it reach the end, cannot hold anybody for
        // longer than what was left of the wait and the time without a server.
        (running.saturating_sub(self.server_heard_at) >= WITHOUT_SERVER_SECS
            || running >= self.left_when_phase_began() + WITHOUT_SERVER_SECS)
            .then_some(ExitWay::WithoutServer)
    }

    /// How much of the wait, or of the last day, was left when the phase began.
    const fn left_when_phase_began(&self) -> u64 {
        match &self.phase {
            Phase::Declared | Phase::LastDayAnnounced { .. } | Phase::Ended => 0,
            Phase::Waiting { .. } => self.declared.wait_secs.saturating_sub(LAST_DAY_SECS),
            Phase::LastDay { .. } => LAST_DAY_SECS,
        }
    }

    /// Finish the exit, because the person confirmed it on this device. Protection may end once this is saved.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::TooEarly`] if it is not possible yet, [`SoloExitError::NotRunning`] if the exit was
    /// cancelled, is finished or has lapsed, also just now, and [`SoloExitError::ClockUnknown`] if the running clock
    /// cannot be read. Protection goes on.
    pub fn confirm(&mut self, at: ExitMoment<'_>) -> Result<ExitWay, SoloExitError> {
        self.look(at)?;
        if !self.is_running() {
            return Err(SoloExitError::NotRunning);
        }
        if !self.in_phase.can_read(at.running) {
            return Err(SoloExitError::ClockUnknown);
        }
        let way = self.possible_way().ok_or(SoloExitError::TooEarly)?;
        self.end(ExitStep::Finished, at)?;
        Ok(way)
    }

    /// Cancel the exit, because the person asked for it on this device. It works at any moment and without the server.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError::NotRunning`] if the exit has ended already.
    pub fn cancel(&mut self, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        self.look(at)?;
        if !self.is_running() {
            return Err(SoloExitError::NotRunning);
        }
        self.end(ExitStep::Cancelled, at)
    }

    fn last_notice(&self) -> &ExitNotice {
        self.later.last().unwrap_or(&self.declared)
    }

    /// Seconds since the wait and the last day were both over by the server's clock, if they are.
    fn secs_past_the_end(&self) -> Option<u64> {
        let Phase::LastDay { wait, last_day } = &self.phase else {
            return None;
        };
        let past_wait = wait.passed().checked_sub(self.declared.wait_secs)?;
        let past_last_day = last_day.passed().checked_sub(LAST_DAY_SECS)?;
        Some(past_wait.min(past_last_day))
    }

    /// Note since when the person can confirm, and let the exit lapse if that is too long ago.
    fn settle(&mut self, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        if self.possible_way().is_none() {
            self.possible_since = None;
            return Ok(());
        }
        let running = self.in_phase.total_secs;
        let since = *self.possible_since.get_or_insert(running);
        let by_server = self.secs_past_the_end().unwrap_or(0);
        if by_server.max(running.saturating_sub(since)) >= CONFIRM_WITHIN_SECS {
            self.end(ExitStep::Lapsed, at)?;
        }
        Ok(())
    }

    fn begin_phase(&mut self, phase: Phase, at: ExitMoment<'_>) {
        self.phase = phase;
        self.in_phase = RunningTime::begin(at.running);
        self.server_heard_at = 0;
        self.possible_since = None;
    }

    fn end(&mut self, step: ExitStep, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        self.give_notice(step, at)?;
        self.phase = Phase::Ended;
        Ok(())
    }

    fn give_notice(&mut self, step: ExitStep, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        let previous = self.last_notice();
        let notice = ExitNotice {
            step,
            device_unix_ts: at.wall_unix_ts,
            previous_sha256: Some(previous.sha256()?),
            ..previous.clone()
        };
        self.later.push(notice);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ServerKeypair;
    use crate::solo_exit::{sign_exit_receipt, verify_exit_receipt};

    const DEVICE: &str = "dev_solo_exit";
    const T0: u64 = 1_797_532_800;
    const DAY: u64 = DAY_SECS;
    const HOUR: u64 = 3_600;

    fn answer(server_unix_ts: u64) -> VerifiedHeartbeatAnswer {
        // `SoloExit` takes an answer that was verified before, so the signature does not matter here.
        let answer = serde_json::json!({
            "server_unix_ts": server_unix_ts,
            "latest_policy_version": 1,
            "pending_grant_ids": [],
            "server_time_sig_ed25519": "",
        });
        VerifiedHeartbeatAnswer {
            answer: serde_json::from_value(answer).expect("answer"),
            answers_request: true,
        }
    }

    /// A device with its exit, its running clock and its wall clock, and the clock of its server.
    struct Device {
        exit: SoloExit,
        running: SinceBoot,
        wall: u64,
        server_now: u64,
        server: ServerKeypair,
    }

    impl Device {
        fn declared(wait_days: Option<u64>) -> Self {
            let running = SinceBoot {
                boot: "boot-1".to_owned(),
                secs: 5_000,
            };
            let at = ExitMoment {
                running: &running,
                wall_unix_ts: T0,
            };
            Self {
                exit: SoloExit::declare(None, DEVICE, wait_days, at).expect("declare"),
                running,
                wall: T0,
                server_now: T0,
                server: ServerKeypair::generate(),
            }
        }

        fn waiting() -> Self {
            let mut device = Self::declared(None);
            device.receipt(ExitStep::Declared).expect("receipt");
            device
        }

        /// At the start of the last day, 13 days after the declaration.
        fn in_last_day() -> Self {
            let mut device = Self::waiting();
            device.pass(13 * DAY);
            device.hear();
            device.receipt(ExitStep::LastDay).expect("receipt");
            device
        }

        /// Do `act` now. The exit is saved and read back before it, as over a restart.
        fn act<T>(&mut self, act: impl FnOnce(&mut SoloExit, ExitMoment<'_>) -> T) -> T {
            let saved = serde_json::to_string(&self.exit).expect("save");
            let read: SoloExit = serde_json::from_str(&saved).expect("load");
            assert_eq!(read, self.exit);
            read.check_saved(DEVICE, self.server.public_key())
                .expect("whole");
            self.exit = read;
            let at = ExitMoment {
                running: &self.running,
                wall_unix_ts: self.wall,
            };
            act(&mut self.exit, at)
        }

        /// Time passes while the device runs.
        fn pass(&mut self, secs: u64) {
            self.running.secs += secs;
            self.wall += secs;
            self.server_now += secs;
        }

        /// The device is off for `secs`, and starts again.
        fn off(&mut self, secs: u64) {
            self.running.boot.push('+');
            self.running.secs = 20;
            self.wall += secs;
            self.server_now += secs;
        }

        fn look(&mut self) {
            self.act(SoloExit::look).expect("look");
        }

        fn hear(&mut self) {
            let answer = answer(self.server_now);
            self.act(|exit, at| exit.take_answer(&answer, at))
                .expect("answer");
        }

        fn notice(&self, step: ExitStep) -> ExitNotice {
            let mut notices = self.exit.notices();
            notices
                .find(|notice| notice.step == step)
                .expect("notice")
                .clone()
        }

        fn signed_receipt(&self, notice: &ExitNotice) -> SignedExitMessage {
            let receipt = ExitReceipt {
                exit_id: notice.exit_id.clone(),
                device_id: notice.device_id.clone(),
                step: notice.step,
                notice_sha256: notice.sha256().expect("digest"),
                received_at: self.server_now,
                allies_told: 1,
            };
            sign_exit_receipt(&receipt, &self.server).expect("sign")
        }

        fn receipt(&mut self, step: ExitStep) -> Result<ExitReceipt, SoloExitError> {
            let signed = self.signed_receipt(&self.notice(step));
            self.take(&signed)
        }

        fn take(&mut self, signed: &SignedExitMessage) -> Result<ExitReceipt, SoloExitError> {
            let key = self.server.public_key().clone();
            self.act(|exit, at| exit.take_receipt(signed, &key, at))
        }

        fn confirm(&mut self) -> Result<ExitWay, SoloExitError> {
            self.act(SoloExit::confirm)
        }

        fn cancel(&mut self) {
            self.act(SoloExit::cancel).expect("cancel");
        }

        fn declare_again(&self) -> Result<SoloExit, SoloExitError> {
            let at = ExitMoment {
                running: &self.running,
                wall_unix_ts: self.wall,
            };
            SoloExit::declare(Some(&self.exit), DEVICE, None, at)
        }

        fn steps(&self) -> Vec<ExitStep> {
            self.exit.notices().map(|notice| notice.step).collect()
        }

        #[track_caller]
        fn assert_too_early(&mut self) {
            assert!(matches!(self.confirm(), Err(SoloExitError::TooEarly)));
            assert!(self.exit.is_running());
        }

        #[track_caller]
        fn assert_not_running(&mut self) {
            assert!(matches!(self.confirm(), Err(SoloExitError::NotRunning)));
        }
    }

    #[test]
    fn an_exit_takes_the_wait_a_last_day_and_a_confirmation() {
        let mut device = Device::waiting();
        for _ in 0..12 {
            device.pass(DAY);
            device.hear();
            device.assert_too_early();
        }
        device.pass(DAY - 1);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::Declared);
        device.pass(1);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::LastDay);
        device.receipt(ExitStep::LastDay).expect("receipt");
        device.pass(DAY - 1);
        device.hear();
        device.assert_too_early();
        device.pass(1);
        // The running clock alone does not end the wait.
        device.assert_too_early();
        device.hear();
        assert_eq!(device.exit.possible_way(), Some(ExitWay::AfterTheWait));
        assert!(device.exit.is_running());
        assert_eq!(device.confirm().expect("confirm"), ExitWay::AfterTheWait);
        assert_eq!(
            device.steps(),
            [ExitStep::Declared, ExitStep::LastDay, ExitStep::Finished]
        );
        device.assert_not_running();

        let notices: Vec<_> = device.exit.notices().cloned().collect();
        for pair in notices.windows(2) {
            pair[1].check().expect("allowed");
            assert_eq!(
                pair[1].previous_sha256.as_deref(),
                Some(pair[0].sha256().expect("digest").as_str())
            );
            assert_eq!(pair[1].exit_id, pair[0].exit_id);
            assert_eq!(pair[1].wait_secs, 14 * DAY);
        }
        assert_eq!(device.exit.receipts().len(), 2);
        for (receipt, notice) in device.exit.receipts().iter().zip(&notices) {
            verify_exit_receipt(receipt, notice, device.server.public_key()).expect("proof");
        }
    }

    #[test]
    fn the_wait_is_what_the_policy_said_at_the_declaration() {
        for (days, wait) in [
            (Some(0), 14),
            (Some(13), 14),
            (Some(20), 20),
            (Some(31), 30),
        ] {
            let mut device = Device::declared(days);
            device.receipt(ExitStep::Declared).expect("receipt");
            device.pass((wait - 1) * DAY - 1);
            device.hear();
            assert_eq!(device.exit.last_step(), ExitStep::Declared);
            device.pass(1);
            device.hear();
            assert_eq!(device.exit.last_step(), ExitStep::LastDay);
            assert_eq!(device.notice(ExitStep::LastDay).wait_secs, wait * DAY);
        }
    }

    #[test]
    fn nothing_counts_before_the_receipt() {
        let mut device = Device::declared(None);
        for _ in 0..20 {
            device.pass(DAY);
            device.hear();
        }
        device.assert_too_early();
        device.receipt(ExitStep::Declared).expect("receipt");
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::Declared);
        device.pass(13 * DAY - 1);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::Declared);
    }

    #[test]
    fn the_last_day_does_not_begin_without_its_receipt() {
        let mut device = Device::waiting();
        device.pass(13 * DAY);
        device.hear();
        for _ in 0..29 {
            device.pass(DAY);
            device.hear();
            device.assert_too_early();
        }
        device.receipt(ExitStep::LastDay).expect("receipt");
        device.pass(DAY - 1);
        device.hear();
        device.assert_too_early();
    }

    #[test]
    fn a_receipt_has_to_be_for_this_very_notice() {
        let mut device = Device::declared(None);
        let notice = device.notice(ExitStep::Declared);
        let other_id = format!("exit_{}", "0b".repeat(16));
        for (changed, expected) in [
            (
                ExitNotice {
                    device_id: "dev_other".to_owned(),
                    ..notice.clone()
                },
                "signed for another device",
            ),
            (
                ExitNotice {
                    exit_id: other_id,
                    ..notice.clone()
                },
                "the receipt is for another exit",
            ),
            (
                ExitNotice {
                    step: ExitStep::LastDay,
                    ..notice.clone()
                },
                "the receipt is for a step that this exit has not taken",
            ),
            (
                ExitNotice {
                    device_unix_ts: 1,
                    ..notice.clone()
                },
                "the receipt is for another notice",
            ),
        ] {
            let signed = device.signed_receipt(&changed);
            let refusal = device.take(&signed).expect_err("refused");
            assert_eq!(refusal.to_string(), expected);
        }
        let good = device.signed_receipt(&notice);
        let other_key = ServerKeypair::generate().public_key().clone();
        let refusal = device.act(|exit, at| exit.take_receipt(&good, &other_key, at));
        assert!(matches!(refusal, Err(SoloExitError::Crypto(_))));
        assert_eq!(device.exit.phase, Phase::Declared);
        assert_eq!(device.exit.receipts(), []);
    }

    #[test]
    fn the_server_alone_starts_confirms_and_cancels_nothing() {
        let mut device = Device::in_last_day();
        let last_day = device.notice(ExitStep::LastDay);
        for step in [ExitStep::Finished, ExitStep::Cancelled, ExitStep::Lapsed] {
            let invented = ExitNotice {
                step,
                ..last_day.clone()
            };
            let signed = device.signed_receipt(&invented);
            assert!(matches!(
                device.take(&signed),
                Err(SoloExitError::AnotherStep)
            ));
        }
        device.pass(2 * DAY);
        device.hear();
        assert!(device.exit.is_running());
        assert_eq!(device.exit.last_step(), ExitStep::LastDay);
    }

    #[test]
    fn a_receipt_counts_once() {
        let mut device = Device::waiting();
        let notice = device.notice(ExitStep::Declared);
        // A second receipt that says that the notice came long ago.
        device.server_now -= 20 * DAY;
        let earlier = device.signed_receipt(&notice);
        device.server_now += 20 * DAY;
        device.take(&earlier).expect("read");
        assert_eq!(device.exit.receipts().len(), 1);
        device.off(12 * DAY);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::Declared);
    }

    #[test]
    fn a_new_exit_takes_nothing_from_a_cancelled_one() {
        let mut device = Device::in_last_day();
        let old = [ExitStep::Declared, ExitStep::LastDay]
            .map(|step| device.signed_receipt(&device.notice(step)));
        device.cancel();
        device.assert_not_running();
        assert_eq!(device.exit.last_step(), ExitStep::Cancelled);
        device.exit = device.declare_again().expect("13 days later");
        for signed in &old {
            assert!(matches!(
                device.take(signed),
                Err(SoloExitError::AnotherExit)
            ));
        }
        device.receipt(ExitStep::Declared).expect("receipt");
        device.pass(13 * DAY - 1);
        device.hear();
        assert_eq!(device.steps(), [ExitStep::Declared]);
        device.assert_too_early();
    }

    #[test]
    fn a_cancelled_exit_stays_cancelled() {
        let mut device = Device::declared(None);
        device.cancel();
        device.receipt(ExitStep::Declared).expect("only kept");
        device.receipt(ExitStep::Cancelled).expect("only kept");
        for _ in 0..40 {
            device.pass(DAY);
            device.hear();
        }
        device.assert_not_running();
        assert_eq!(device.steps(), [ExitStep::Declared, ExitStep::Cancelled]);
        let again = device.act(SoloExit::cancel);
        assert!(matches!(again, Err(SoloExitError::NotRunning)));
    }

    #[test]
    fn the_wall_clock_counts_for_nothing() {
        let mut device = Device::waiting();
        for wall in [0, T0 + 400 * DAY, u64::MAX] {
            device.wall = wall;
            device.look();
            device.hear();
            device.assert_too_early();
            device.off(0);
        }
        assert_eq!(device.steps(), [ExitStep::Declared]);

        let mut device = Device::in_last_day();
        device.wall = u64::MAX;
        device.hear();
        device.assert_too_early();
    }

    #[test]
    fn a_jump_of_the_server_gives_nothing_while_the_device_runs() {
        let mut device = Device::waiting();
        device.server_now += 40 * DAY;
        for _ in 0..12 {
            device.pass(DAY);
            device.hear();
        }
        device.pass(DAY - 1);
        device.hear();
        assert_eq!(device.steps(), [ExitStep::Declared]);
        device.pass(1);
        device.hear();
        device.receipt(ExitStep::LastDay).expect("receipt");
        device.server_now += 40 * DAY;
        device.pass(DAY - 1);
        device.hear();
        device.assert_too_early();
        device.pass(1);
        device.hear();
        device.confirm().expect("a day on both clocks");
    }

    #[test]
    fn a_server_that_goes_back_holds_the_count_until_it_has_caught_up() {
        let mut device = Device::waiting();
        device.pass(5 * DAY);
        device.hear();
        device.server_now -= 3 * DAY;
        device.off(0);
        device.hear();
        device.pass(3 * DAY);
        device.hear();
        device.pass(8 * DAY - 1);
        device.hear();
        assert_eq!(device.steps(), [ExitStep::Declared]);
        device.pass(1);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::LastDay);
    }

    #[test]
    fn time_while_the_device_was_off_counts_but_the_last_day_is_still_to_come() {
        let mut device = Device::waiting();
        device.off(60 * DAY);
        device.look();
        device.assert_too_early();
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::LastDay);
        device.assert_too_early();
        device.receipt(ExitStep::LastDay).expect("receipt");
        device.pass(DAY - 1);
        device.hear();
        device.assert_too_early();
        device.pass(1);
        device.hear();
        device.confirm().expect("confirm");
    }

    #[test]
    fn an_early_time_in_the_receipt_does_not_shorten_the_last_day() {
        let mut device = Device::waiting();
        device.pass(13 * DAY);
        device.hear();
        device.server_now -= 5 * DAY;
        let early = device.signed_receipt(&device.notice(ExitStep::LastDay));
        device.server_now += 5 * DAY;
        device.take(&early).expect("receipt");
        device.off(DAY - 1);
        device.hear();
        device.assert_too_early();
    }

    #[test]
    fn time_offline_counts_with_the_next_answer() {
        let mut device = Device::waiting();
        device.pass(13 * DAY);
        device.look();
        assert_eq!(device.steps(), [ExitStep::Declared]);
        device.hear();
        assert_eq!(device.exit.last_step(), ExitStep::LastDay);
    }

    #[test]
    fn it_lapses_after_7_days_without_a_confirmation() {
        // With the server, without it, and with the device off.
        for (hears, off) in [(true, false), (false, false), (true, true)] {
            let ready = || {
                let mut device = Device::in_last_day();
                device.pass(DAY);
                device.hear();
                device
            };
            let wait = |device: &mut Device, secs| {
                if off {
                    device.off(secs);
                } else {
                    device.pass(secs);
                }
                if hears {
                    device.hear();
                }
            };
            let mut in_time = ready();
            wait(&mut in_time, 7 * DAY - 1);
            in_time.confirm().expect("within 7 days");

            let mut late = ready();
            wait(&mut late, 7 * DAY);
            late.assert_not_running();
            assert_eq!(late.exit.last_step(), ExitStep::Lapsed);
        }
    }

    #[test]
    fn after_a_restart_only_the_server_can_say_that_the_7_days_are_not_over() {
        let mut device = Device::in_last_day();
        device.pass(DAY);
        device.hear();
        device.off(30 * DAY);
        device.assert_too_early();
        device.hear();
        device.assert_not_running();
        assert_eq!(device.exit.last_step(), ExitStep::Lapsed);
    }

    #[test]
    fn without_a_server_it_takes_30_days_of_running_time() {
        let mut device = Device::declared(Some(14));
        for _ in 0..29 {
            device.pass(DAY);
            device.look();
            // Time while it is off is not known, and does not count.
            device.off(9 * DAY);
            device.look();
        }
        device.pass(DAY - 1);
        device.assert_too_early();
        device.pass(1);
        assert_eq!(device.confirm().expect("confirm"), ExitWay::WithoutServer);
        assert_eq!(device.steps(), [ExitStep::Declared, ExitStep::Finished]);
    }

    #[test]
    fn without_a_server_it_lapses_after_7_days_too() {
        let mut device = Device::declared(None);
        device.pass(30 * DAY);
        device.look();
        device.pass(7 * DAY);
        device.assert_not_running();
        assert_eq!(device.exit.last_step(), ExitStep::Lapsed);
    }

    #[test]
    fn a_server_that_answers_and_gives_no_receipt_does_not_close_the_way_out() {
        let mut device = Device::declared(None);
        for _ in 0..30 {
            device.assert_too_early();
            device.pass(DAY);
            device.hear();
        }
        assert_eq!(device.confirm().expect("confirm"), ExitWay::WithoutServer);

        let mut device = Device::waiting();
        device.pass(13 * DAY);
        device.hear();
        for _ in 0..30 {
            device.assert_too_early();
            device.pass(DAY);
            device.hear();
        }
        assert_eq!(device.confirm().expect("confirm"), ExitWay::WithoutServer);
    }

    #[test]
    fn a_late_receipt_brings_back_the_usual_rule() {
        let mut device = Device::declared(None);
        device.pass(31 * DAY);
        device.look();
        assert_eq!(device.exit.possible_way(), Some(ExitWay::WithoutServer));
        device.receipt(ExitStep::Declared).expect("receipt");
        device.assert_too_early();
        device.pass(13 * DAY - 1);
        device.hear();
        device.assert_too_early();
        assert_eq!(device.steps(), [ExitStep::Declared]);
    }

    #[test]
    fn a_server_that_goes_away_later_has_to_be_away_for_30_days() {
        for mut device in [Device::waiting(), Device::in_last_day()] {
            device.pass(HOUR);
            device.hear();
            device.pass(12 * HOUR);
            device.assert_too_early();
            // Any answer starts it again, also one with a time that moves nothing on.
            device.server_now = T0;
            device.hear();
            device.pass(30 * DAY - 1);
            device.assert_too_early();
            device.pass(1);
            assert_eq!(device.confirm().expect("confirm"), ExitWay::WithoutServer);
        }
    }

    #[test]
    fn a_server_whose_time_stands_still_cannot_hold_anybody_for_ever() {
        for (mut device, days) in [(Device::waiting(), 43), (Device::in_last_day(), 31)] {
            let stands = device.server_now;
            for _ in 0..days {
                device.assert_too_early();
                device.pass(DAY);
                device.server_now = stands;
                device.hear();
            }
            assert_eq!(device.confirm().expect("confirm"), ExitWay::WithoutServer);
        }
    }

    #[test]
    fn a_running_clock_that_cannot_be_read_counts_for_nothing() {
        let unread = SinceBoot {
            boot: String::new(),
            secs: 90 * DAY,
        };
        let at = ExitMoment {
            running: &unread,
            wall_unix_ts: T0,
        };
        assert!(matches!(
            SoloExit::declare(None, DEVICE, None, at),
            Err(SoloExitError::ClockUnknown)
        ));

        let mut device = Device::declared(None);
        let good = std::mem::replace(&mut device.running, unread.clone());
        assert!(matches!(
            device.receipt(ExitStep::Declared),
            Err(SoloExitError::ClockUnknown)
        ));
        assert!(matches!(device.confirm(), Err(SoloExitError::ClockUnknown)));
        device.running = good;
        device.receipt(ExitStep::Declared).expect("receipt");
        device.server_now += 40 * DAY;
        let good = std::mem::replace(&mut device.running, unread);
        device.hear();
        device.running = good;
        device.hear();
        assert_eq!(device.steps(), [ExitStep::Declared]);

        // Behind the last reading, and then where it was.
        let mut device = Device::in_last_day();
        device.pass(DAY);
        device.hear();
        device.running.secs -= 1;
        assert!(matches!(device.confirm(), Err(SoloExitError::ClockUnknown)));
        device.running.secs += 1;
        device.confirm().expect("confirm");
    }

    #[test]
    fn it_can_be_declared_once_in_24_hours() {
        let mut device = Device::declared(None);
        assert!(matches!(
            device.declare_again(),
            Err(SoloExitError::AlreadyStarted)
        ));
        device.pass(HOUR);
        device.cancel();
        device.pass(23 * HOUR - 1);
        device.wall += 9 * DAY;
        assert!(matches!(
            device.declare_again(),
            Err(SoloExitError::DeclaredRecently)
        ));
        device.pass(1);
        let again = device.declare_again().expect("a day later");
        assert_ne!(again.declared.exit_id, device.exit.declared.exit_id);
        assert_eq!(again.receipts(), []);
    }

    #[test]
    fn a_restart_does_not_shorten_the_24_hours() {
        let mut device = Device::declared(None);
        device.hear();
        device.cancel();
        device.off(DAY - 1);
        // Nobody can say yet how long it was off.
        assert!(matches!(
            device.declare_again(),
            Err(SoloExitError::DeclaredRecently)
        ));
        device.hear();
        assert!(matches!(
            device.declare_again(),
            Err(SoloExitError::DeclaredRecently)
        ));
        device.pass(1);
        device.hear();
        device.declare_again().expect("a day later");
    }

    #[test]
    fn a_finished_exit_is_the_last_one() {
        let mut device = Device::in_last_day();
        device.pass(DAY);
        device.hear();
        device.confirm().expect("confirm");
        device.pass(9 * DAY);
        assert!(matches!(
            device.declare_again(),
            Err(SoloExitError::AlreadyStarted)
        ));
    }

    #[test]
    fn notices_are_sent_in_order_and_the_report_is_about_the_last_one() {
        let mut device = Device::waiting();
        assert_eq!(device.exit.next_to_send(), None);
        assert!(!device.exit.report().receipt_missing);
        device.pass(13 * DAY);
        device.hear();
        device.cancel();
        let next = |device: &Device| device.exit.next_to_send().map(|notice| notice.step);
        assert_eq!(next(&device), Some(ExitStep::LastDay));
        let report = device.exit.report();
        assert_eq!(report.exit_id, device.exit.declared.exit_id);
        assert_eq!(report.last_step, ExitStep::Cancelled);
        assert!(report.receipt_missing);
        device.receipt(ExitStep::LastDay).expect("receipt");
        assert_eq!(next(&device), Some(ExitStep::Cancelled));
        assert!(device.exit.report().receipt_missing);
        device.receipt(ExitStep::Cancelled).expect("receipt");
        assert_eq!(next(&device), None);
        assert!(!device.exit.report().receipt_missing);
    }

    #[test]
    fn a_saved_exit_that_does_not_fit_together_is_refused() {
        let device = Device::in_last_day();
        let key = device.server.public_key();
        let refused = |change: &dyn Fn(&mut SoloExit)| {
            let mut exit = device.exit.clone();
            change(&mut exit);
            exit.check_saved(DEVICE, key).is_err()
        };
        assert!(!refused(&|_| {}));
        assert!(matches!(
            device.exit.check_saved("dev_other", key),
            Err(SoloExitError::AnotherDevice)
        ));
        let other_key = ServerKeypair::generate();
        assert!(matches!(
            device.exit.check_saved(DEVICE, other_key.public_key()),
            Err(SoloExitError::Crypto(_))
        ));

        assert!(refused(&|exit| exit.declared.wait_secs = 1));
        assert!(refused(&|exit| exit.declared.wait_secs = 20 * DAY));
        assert!(refused(&|exit| exit.declared.step = ExitStep::Lapsed));
        assert!(refused(&|exit| exit.later.clear()));
        assert!(refused(&|exit| exit.later[0].wait_secs = 20 * DAY));
        assert!(refused(&|exit| exit.later[0].step = ExitStep::Finished));
        assert!(refused(
            &|exit| exit.later[0].previous_sha256 = Some("0".repeat(64))
        ));
        assert!(refused(&|exit| exit.receipts.truncate(1)));
        assert!(refused(&|exit| exit.receipts.swap(0, 1)));
        assert!(refused(&|exit| {
            exit.receipts.truncate(1);
            exit.receipt_steps.truncate(1);
        }));
        assert!(refused(&|exit| {
            exit.receipts.push(exit.receipts[0].clone());
            exit.receipt_steps.push(ExitStep::Declared);
        }));
        assert!(refused(&|exit| exit.phase = Phase::Ended));
        assert!(refused(&|exit| exit.phase = Phase::Declared));
        for days in [1, 14] {
            assert!(refused(&|exit| {
                if let Phase::LastDay { wait, .. } = &mut exit.phase {
                    wait.start -= days * DAY;
                }
            }));
            assert!(refused(&|exit| {
                if let Phase::LastDay { last_day, .. } = &mut exit.phase {
                    last_day.start -= days * DAY;
                }
            }));
        }

        let mut ended = Device::declared(None);
        ended.cancel();
        let key = ended.server.public_key();
        let mut goes_on = ended.exit.clone();
        goes_on.phase = Phase::Declared;
        assert!(goes_on.check_saved(DEVICE, key).is_err());
        let mut after_the_end = ended.exit.clone();
        let at = ExitMoment {
            running: &ended.running,
            wall_unix_ts: T0,
        };
        after_the_end
            .give_notice(ExitStep::Finished, at)
            .expect("notice");
        assert!(after_the_end.check_saved(DEVICE, key).is_err());
    }

    #[test]
    fn a_saved_exit_with_an_unknown_field_is_refused() {
        let device = Device::waiting();
        let mut saved = serde_json::to_value(&device.exit).expect("save");
        saved["added_later"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SoloExit>(saved).is_err());
    }

    #[test]
    fn progress_says_what_is_left_and_when_nobody_can_say() {
        let mut device = Device::declared(Some(20));
        let of = |device: &Device| device.exit.progress(device.server.public_key());
        device.pass(DAY);
        device.look();
        let progress = of(&device);
        assert_eq!(progress.stage, ExitStage::NotCounting);
        assert_eq!((progress.ends_at, progress.allies_told), (None, None));
        assert!(progress.receipt_missing);
        assert_eq!(progress.without_server_in_secs, Some(29 * DAY));

        device.receipt(ExitStep::Declared).expect("receipt");
        let start = device.server_now;
        let left = |left_secs| ExitStage::Waiting { left_secs };
        assert_eq!(of(&device).stage, left(20 * DAY));
        device.pass(18 * DAY);
        device.look();
        assert_eq!(of(&device).stage, left(20 * DAY), "only the server counts");
        assert_eq!(of(&device).without_server_in_secs, Some(12 * DAY));
        device.hear();
        let progress = of(&device);
        assert_eq!(progress.stage, left(2 * DAY));
        assert_eq!(progress.ends_at, Some(start + 20 * DAY));
        assert_eq!(progress.allies_told, Some(1));
        assert!(!progress.receipt_missing);

        device.pass(DAY + HOUR);
        device.hear();
        assert_eq!(of(&device).stage, ExitStage::LastDayNotCounting);
        assert_eq!(of(&device).ends_at, None);
        assert!(of(&device).receipt_missing);
        device.receipt(ExitStep::LastDay).expect("receipt");
        assert_eq!(of(&device).stage, ExitStage::LastDay { left_secs: DAY });
        assert_eq!(of(&device).ends_at, Some(start + 20 * DAY + HOUR));
        device.pass(DAY);
        device.hear();
        let possible = |way, lapses_in_secs| ExitStage::Possible {
            way,
            lapses_in_secs,
        };
        let after = ExitWay::AfterTheWait;
        assert_eq!(of(&device).stage, possible(after, 7 * DAY));
        device.pass(DAY);
        device.look();
        assert_eq!(of(&device).stage, possible(after, 6 * DAY));
        device.off(HOUR);
        device.look();
        assert_eq!(of(&device).stage, ExitStage::NeedsServer);
        device.hear();
        assert!(matches!(of(&device).stage, ExitStage::Possible { .. }));
        device.confirm().expect("confirm");
        assert_eq!(of(&device).stage, ExitStage::Finished);
        assert_eq!(of(&device).without_server_in_secs, None);
    }

    #[test]
    fn progress_agrees_with_what_can_be_confirmed_without_the_server() {
        let mut device = Device::declared(None);
        device.pass(WITHOUT_SERVER_SECS - 1);
        device.look();
        let progress = device.exit.progress(device.server.public_key());
        assert_eq!(progress.stage, ExitStage::NotCounting);
        assert_eq!(progress.without_server_in_secs, Some(1));
        device.assert_too_early();
        device.pass(1);
        device.look();
        let progress = device.exit.progress(device.server.public_key());
        assert_eq!(
            progress.stage,
            ExitStage::Possible {
                way: ExitWay::WithoutServer,
                lapses_in_secs: CONFIRM_WITHIN_SECS,
            }
        );
        assert_eq!(progress.without_server_in_secs, Some(0));
        device.cancel();
        let progress = device.exit.progress(device.server.public_key());
        assert_eq!(progress.stage, ExitStage::Cancelled);
    }

    #[test]
    fn the_time_until_another_start_is_what_a_start_goes_by() {
        let mut device = Device::declared(None);
        device.pass(HOUR);
        device.cancel();
        let again = |device: &Device| {
            device.exit.declare_again_in(ExitMoment {
                running: &device.running,
                wall_unix_ts: device.wall,
            })
        };
        assert_eq!(again(&device), 23 * HOUR);
        device.pass(23 * HOUR - 1);
        assert_eq!(again(&device), 1);
        device.declare_again().expect_err("too soon");
        device.pass(1);
        assert_eq!(again(&device), 0);
        device.declare_again().expect("a day later");
    }
}
