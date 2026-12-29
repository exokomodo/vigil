//! What the daemon keeps about a person who leaves alone, and the running clock that their wait is counted with.
//!
//! `vigil_core::SoloExit` makes every decision. The agent saves the exit, sends its notices and asks the core
//! (`agent/solo_exit.rs`).
//!
//! **Nobody can start, confirm or cancel an exit with this program yet.** The functions for that exist only while the unit
//! tests of this crate are compiled. This test is compiled against the crate as programs use it, where they are missing:
//!
//! ```
//! let _ = vigil_daemon::DaemonAgent::is_released;
//! ```
//! ```compile_fail
//! let _ = vigil_daemon::DaemonAgent::declare_solo_exit;
//! ```
//! ```compile_fail
//! let _ = vigil_daemon::DaemonAgent::confirm_solo_exit;
//! ```
//! ```compile_fail
//! let _ = vigil_daemon::DaemonAgent::cancel_solo_exit;
//! ```

use serde::{Deserialize, Serialize};
use vigil_core::{
    ExitMoment, ExitNotice, ExitReport, ExitStep, ExitWay, ServerPublicKey, SignedExitMessage,
    SinceBoot, SoloExit, SoloExitError, VerifiedHeartbeatAnswer,
};

/// The exits of this device, as they stand in the state file.
///
/// A daemon that does not know a field here must not go on without it. So every change of this type, or of
/// [`SoloExit`], needs a new format number of the state file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoloExits {
    /// The latest exit, running or ended.
    latest: Option<SoloExit>,
    /// The exits before it that the server lacks a notice of, oldest first. All of them have ended.
    earlier: Vec<SoloExit>,
    /// How the person left. There is one only if the latest exit is finished, and then protection has ended.
    way: Option<ExitWay>,
    /// Whether the server's last answer said that it reads what a heartbeat says about an exit.
    server_reads: bool,
    /// Whether the server said that it has recorded the end of this device, so that it takes no more notices.
    #[serde(skip)]
    server_has_released: bool,
    #[serde(skip)]
    reported: Reported,
}

/// What this run of the daemon has reported, so that it does not repeat it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Reported {
    /// The running clock cannot be read.
    clock: bool,
    /// The end could not be saved.
    unsaved_end: bool,
}

impl SoloExits {
    /// Whether no exit was ever started on this device.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.latest.is_none()
    }

    /// The latest exit, running or ended.
    #[must_use]
    pub const fn latest(&self) -> Option<&SoloExit> {
        self.latest.as_ref()
    }

    /// Check what was read from the state file of the device `device_id`. `released` is what the file says about the
    /// whole device.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError`] if something does not fit together. The daemon must not start with it.
    pub(crate) fn check_saved(
        &self,
        device_id: &str,
        server_key: &ServerPublicKey,
        released: bool,
    ) -> Result<(), SoloExitError> {
        for exit in self.earlier.iter().chain(&self.latest) {
            exit.check_saved(device_id, server_key)?;
        }
        let is_finished = |exit: &SoloExit| exit.last_step() == ExitStep::Finished;
        let finished = self.latest.as_ref().is_some_and(is_finished);
        let earlier_ended = self
            .earlier
            .iter()
            .all(|exit| !exit.is_running() && !is_finished(exit));
        let has_latest = self.latest.is_some() || self.earlier.is_empty();
        if earlier_ended && has_latest && self.way.is_some() == finished && (released || !finished)
        {
            Ok(())
        } else {
            Err(SoloExitError::Damaged)
        }
    }

    /// What the next heartbeat says, if the server reads it.
    pub(crate) fn report(&self) -> Option<ExitReport> {
        let latest = self.latest.as_ref().filter(|_| self.server_reads);
        latest.map(SoloExit::report)
    }

    pub(crate) const fn note_server_reads(&mut self, reads: bool) {
        self.server_reads = reads;
    }

    pub(crate) const fn note_server_has_released(&mut self) {
        self.server_has_released = true;
    }

    /// Whether an exit runs whose time cannot be counted because `now` was not read. True only the first time.
    pub(crate) fn is_new_clock_failure(&mut self, now: &SinceBoot) -> bool {
        let fails = now.boot.is_empty() && self.latest.as_ref().is_some_and(SoloExit::is_running);
        fails && !std::mem::replace(&mut self.reported.clock, fails)
    }

    pub(crate) fn look(&mut self, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        self.latest.as_mut().map_or(Ok(()), |exit| exit.look(at))
    }

    pub(crate) fn take_answer(
        &mut self,
        answer: &VerifiedHeartbeatAnswer,
        at: ExitMoment<'_>,
    ) -> Result<(), SoloExitError> {
        let latest = self.latest.as_mut();
        latest.map_or(Ok(()), |exit| exit.take_answer(answer, at))
    }

    /// The next notice for the server: the oldest without a receipt, of the oldest exit that is not in `refused`.
    pub(crate) fn next_to_send(&self, refused: &[String]) -> Option<&ExitNotice> {
        let exits = self.earlier.iter().chain(&self.latest);
        exits
            .filter_map(SoloExit::next_to_send)
            .find(|notice| !refused.contains(&notice.exit_id))
    }

    /// Take a receipt for a notice of the exit `exit_id`. An earlier exit is forgotten with its last receipt.
    pub(crate) fn take_receipt(
        &mut self,
        exit_id: &str,
        receipt: &SignedExitMessage,
        server_key: &ServerPublicKey,
        at: ExitMoment<'_>,
    ) -> Result<(), SoloExitError> {
        let exit = self
            .earlier
            .iter_mut()
            .chain(&mut self.latest)
            .find(|exit| exit.report().exit_id == exit_id)
            .ok_or(SoloExitError::AnotherExit)?;
        exit.take_receipt(receipt, server_key, at)?;
        self.earlier.retain(|exit| exit.next_to_send().is_some());
        Ok(())
    }

    /// Whether protection has ended with an exit and the server has not taken every notice of that.
    pub(crate) fn has_unreported_end(&self) -> bool {
        self.way.is_some()
            && !self.server_has_released
            && self
                .latest
                .as_ref()
                .and_then(SoloExit::next_to_send)
                .is_some()
    }

    /// What proves a finished exit, for the step that restores the system. `None` if no exit was finished.
    pub(crate) fn proof(&self) -> Option<(ExitWay, &SoloExit)> {
        self.way.zip(self.latest.as_ref())
    }
}

/// What only the person at the device may do. The commands for it are to come, and until then only tests can.
#[cfg(test)]
impl SoloExits {
    pub(crate) fn declare(
        &mut self,
        device_id: &str,
        wait_days: Option<u64>,
        at: ExitMoment<'_>,
    ) -> Result<(), SoloExitError> {
        let exit = SoloExit::declare(self.latest.as_ref(), device_id, wait_days, at)?;
        let before = self.latest.replace(exit);
        // The server has to hear the end of that one first. It takes no new exit while the old one runs for it.
        self.earlier
            .extend(before.filter(|exit| exit.next_to_send().is_some()));
        Ok(())
    }

    pub(crate) fn cancel(&mut self, at: ExitMoment<'_>) -> Result<(), SoloExitError> {
        let latest = self.latest.as_mut().ok_or(SoloExitError::NotRunning)?;
        latest.cancel(at)
    }

    pub(crate) fn confirm(&mut self, at: ExitMoment<'_>) -> Result<ExitWay, SoloExitError> {
        let latest = self.latest.as_mut().ok_or(SoloExitError::NotRunning)?;
        let way = latest.confirm(at)?;
        self.way = Some(way);
        Ok(way)
    }

    /// Whether the failure to save the end is not reported yet. True only the first time.
    pub(crate) const fn is_new_unsaved_end(&mut self) -> bool {
        !std::mem::replace(&mut self.reported.unsaved_end, true)
    }
}

/// The notices of a finished exit and the receipts for them, so that they can be checked again after the device has been
/// forgotten. It holds no secret. Nothing reads it yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoloExitProof {
    /// The device that its person left.
    pub device_id: String,
    /// The key that signed the notices.
    pub device_pk_b64: String,
    /// The key that signed the receipts.
    pub server_pk_b64: String,
    /// How the device says that the person left. After a wait without the server there may be no receipts.
    pub way: ExitWay,
    /// Every notice, oldest first.
    pub notices: Vec<SignedExitMessage>,
    /// The receipts that the device got.
    pub receipts: Vec<SignedExitMessage>,
}

/// Where the time since the start of the device comes from.
#[derive(Debug, Clone, Default)]
pub(crate) enum RunningClock {
    /// The kernel, sleep included.
    #[default]
    System,
    #[cfg(test)]
    Set(SinceBoot),
}

impl RunningClock {
    /// The time now. Its `boot` is empty if it cannot be read, and then nothing is counted.
    pub(crate) fn read(&self) -> SinceBoot {
        match self {
            Self::System => since_boot().unwrap_or_else(|| SinceBoot {
                boot: String::new(),
                secs: 0,
            }),
            #[cfg(test)]
            Self::Set(now) => now.clone(),
        }
    }
}

#[cfg(target_os = "linux")]
fn since_boot() -> Option<SinceBoot> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Some(SinceBoot {
        boot: boot.trim().to_owned(),
        secs: u64::try_from(now.tv_sec).ok()?,
    })
}

/// Only the Linux service counts so far.
#[cfg(not(target_os = "linux"))]
const fn since_boot() -> Option<SinceBoot> {
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn the_running_clock_is_that_of_this_start_with_sleep() {
        let first = RunningClock::default().read();
        let uptime = std::fs::read_to_string("/proc/uptime").expect("uptime");
        let uptime = uptime.split('.').next().and_then(|secs| secs.parse().ok());
        let uptime: u64 = uptime.expect("seconds");
        let second = RunningClock::default().read();
        assert_ne!(first.boot, "");
        assert_eq!(first.boot, second.boot);
        // The kernel gives this one with the time asleep.
        assert!((first.secs..=second.secs).contains(&uptime));
    }
}
