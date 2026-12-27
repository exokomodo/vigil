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
use vigil_core::ObservedProcess;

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

/// The process of the window in front. Its account and name were read once, while it was held.
#[derive(Debug, Clone)]
pub struct FrontProcess {
    hold: Arc<HeldProcess>,
    /// The account that it runs under.
    pub account: u32,
    /// Its name. A byte that is not text is replaced.
    pub name: String,
}

impl FrontProcess {
    /// Take hold of the process that has the number `pid` now, and read about it. `None` if it has ended or cannot be
    /// read.
    #[must_use]
    pub fn open(pid: u32) -> Option<Self> {
        let hold = HeldProcess::open(pid).ok()?;
        let dir = Path::new("/proc").join(pid.to_string());
        let account = fs::metadata(&dir).ok()?.uid();
        let name = fs::read(dir.join("comm")).ok()?;
        let process = Self {
            hold: Arc::new(hold),
            account,
            name: String::from_utf8_lossy(&name).into_owned(),
        };
        // Asked last: if it ended, what was read can belong to another process.
        (!process.has_ended()).then_some(process)
    }

    /// Whether it has ended. Another process may have its number then.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.hold.has_ended_within(Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn what_was_read_does_not_outlive_the_process() {
        let mut child = Command::new("sleep").arg("60").spawn().expect("sleep");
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
}
