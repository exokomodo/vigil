//! A hold on a process, so that what is read about it cannot come from a later process with the same number.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use vigil_core::{AppId, CloseOrder, ObservedProcess};

use crate::flatpak::app_of_process;
use crate::usage::FrontWindow;

/// A process that the kernel holds. It needs no rights over the process.
#[derive(Debug)]
pub struct HeldProcess(OwnedFd);

impl HeldProcess {
    /// Take hold of the process that has the number `pid` now.
    ///
    /// # Errors
    ///
    /// Returns [`Errno`] if the kernel gives no hold: [`Errno::SRCH`] if there is no such process.
    pub fn open(pid: u32) -> Result<Self, Errno> {
        let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
        pidfd_open(pid.ok_or(Errno::INVAL)?, PidfdFlags::empty()).map(Self)
    }

    /// Wait until the whole process ended, and not only its first thread. If the kernel cannot say so, it did not.
    #[must_use]
    pub fn has_ended_within(&self, time: Duration) -> bool {
        let deadline = Instant::now() + time;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(timeout) = Timespec::try_from(left) else {
                return false;
            };
            let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Err(Errno::INTR) => {}
                result => return result.is_ok_and(|ready| ready > 0),
            }
        }
    }
}

impl AsFd for HeldProcess {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// What `/proc` says about the process that has this number now.
#[must_use]
pub fn observe(proc_dir: &Path, pid: u32) -> Option<ObservedProcess> {
    let dir = proc_dir.join(pid.to_string());
    let read = |file: &str| fs::read(dir.join(file)).ok();
    ObservedProcess::from_proc(
        &read("stat")?,
        &read("status")?,
        &read("comm")?,
        &read("cgroup")?,
    )
}

/// Hundredths of a second since the computer started, with the time that it was asleep. Linux gives the start of a
/// process in the same unit and by the same clock, on every processor that Vigil is built for.
#[must_use]
pub fn uptime_ticks() -> Option<u64> {
    ticks(&fs::read_to_string("/proc/uptime").ok()?)
}

/// The first number in `12345.67 45678.90`.
fn ticks(uptime: &str) -> Option<u64> {
    let (secs, hundredths) = uptime.split_whitespace().next()?.split_once('.')?;
    if hundredths.len() != 2 {
        return None;
    }
    let secs: u64 = secs.parse().ok()?;
    secs.checked_mul(100)?.checked_add(hundredths.parse().ok()?)
}

/// Whether the process `pid` started the process `child`, itself or through others. If that cannot be read, it may
/// have.
#[must_use]
pub fn may_have_started(pid: u32, child: u32) -> bool {
    /// Far more than there are between a desktop and a program in it.
    const MAX_PARENTS: usize = 64;
    let mut at = child;
    for _ in 0..MAX_PARENTS {
        match parent(at) {
            Some(parent) if parent == pid => return true,
            Some(0) => return false,
            Some(parent) => at = parent,
            None => return true,
        }
    }
    true
}

/// The name stands in brackets and can hold brackets itself, so the fields are counted from the last one.
fn parent(pid: u32) -> Option<u32> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let end_of_name = stat.iter().rposition(|byte| *byte == b')')?;
    let fields = std::str::from_utf8(&stat[end_of_name + 1..]).ok()?;
    fields.split_whitespace().nth(1)?.parse().ok()
}

/// The process of the window in front. What is known about it was read once, while it was held.
#[derive(Debug, Clone)]
pub struct FrontProcess {
    hold: Arc<HeldProcess>,
    /// The account that it runs under.
    pub account: u32,
    /// Its name. A byte that is not text is replaced.
    pub name: String,
    /// The ID of the Flatpak app that it belongs to, if it belongs to one.
    pub package: Option<AppId>,
    /// The order that would end this process and no other. `None` if the kernel did not say enough for one.
    pub order: Option<CloseOrder>,
    /// Whether Vigil's own reader of the foreground may have been started by it. A desktop starts that, so ending this
    /// process could end the whole session.
    pub is_above_reader: bool,
    /// Where its window is.
    pub window: Option<FrontWindow>,
}

impl FrontProcess {
    /// Take hold of the process that has the number `pid` now, and read about it. `None` if it has ended or cannot be
    /// read.
    #[must_use]
    pub fn open(pid: u32) -> Option<Self> {
        let hold = HeldProcess::open(pid).ok()?;
        let dir = Path::new("/proc").join(pid.to_string());
        let account = fs::metadata(&dir).ok()?.uid();
        let observed = observe(Path::new("/proc"), pid);
        // One name for the decision and the order.
        let name = match &observed {
            Some(observed) => observed.comm.clone(),
            None => fs::read(dir.join("comm")).ok()?,
        };
        let process = Self {
            hold: Arc::new(hold),
            account,
            name: String::from_utf8_lossy(&name).into_owned(),
            package: app_of_process(&dir),
            order: observed.map(|observed| CloseOrder::new(pid, &observed)),
            is_above_reader: false,
            window: None,
        };
        // Asked last: if it ended, what was read can belong to another process.
        (!process.has_ended()).then_some(process)
    }

    /// Whether it has the name that it had when it was opened. A program can become another one.
    #[must_use]
    pub fn has_same_name(&self) -> bool {
        let order = self.order.as_ref();
        let observed = order.and_then(|order| observe(Path::new("/proc"), order.pid));
        observed.is_some_and(|now| String::from_utf8_lossy(&now.comm) == self.name)
            && !self.has_ended()
    }

    /// Whether it has ended. Another process may have its number then.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.hold.has_ended_within(Duration::ZERO)
    }
}

/// Start a program for a test, and wait until it has its own name.
///
/// `spawn` can return a moment before the kernel gives the new process its name. Until then it has the name of the
/// thread that started it, so a test that reads it at once sees a program that changes its name.
#[cfg(test)]
pub(crate) fn start_sleep() -> std::process::Child {
    let child = std::process::Command::new("sleep").arg("60").spawn();
    let child = child.expect("sleep");
    let name = format!("/proc/{}/comm", child.id());
    while fs::read_to_string(&name).expect("name") != "sleep\n" {
        std::thread::sleep(Duration::from_millis(1));
    }
    child
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_read_does_not_outlive_the_process() {
        let mut child = start_sleep();
        let pid = child.id();
        let process = FrontProcess::open(pid).expect("it runs");
        assert_eq!(
            process.account,
            fs::metadata("/proc/self").expect("self").uid()
        );
        assert!(!process.has_ended());
        child.kill().expect("our own process");
        child.wait().expect("it ends");
        assert!(process.has_ended());
        assert!(FrontProcess::open(pid).is_none());
        assert!(FrontProcess::open(0).is_none());
        assert!(FrontProcess::open(u32::MAX).is_none());
    }

    #[test]
    fn the_start_of_a_process_is_on_the_clock_of_the_computer() {
        let before = uptime_ticks().expect("uptime");
        let mut child = start_sleep();
        let process = FrontProcess::open(child.id());
        child.kill().expect("our own process");
        child.wait().expect("it ends");
        let after = uptime_ticks().expect("uptime");
        if let Some(order) = process.expect("it runs").order {
            assert!((before..=after).contains(&order.start_time));
        }
        assert_eq!(ticks("350735.47 234388.90\n"), Some(35_073_547));
        for wrong in ["", "1", "1.5 2.0", "x.00", "-1.00"] {
            assert_eq!(ticks(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn whatever_started_a_program_is_known_as_its_parent() {
        let own = std::process::id();
        let mut child = start_sleep();
        assert!(may_have_started(own, child.id()));
        assert!(!may_have_started(child.id(), own));
        let pid = child.id();
        child.kill().expect("our own process");
        child.wait().expect("it ends");
        assert!(may_have_started(own, pid), "nobody can tell any more");
    }
}
