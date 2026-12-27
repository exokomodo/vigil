//! The connection, and the hold on the process.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal, test_kill_process};
use vigil_core::{
    CloseOrder, CloserAnswer, CloserRefusal, CloserRequest, MAX_CLOSER_REQUEST_BYTES,
    ObservedProcess,
};

/// How long an order may take to arrive.
const ORDER_TIME: Duration = Duration::from_secs(1);

/// How long a program may take to end by itself.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long the kernel may take to end it by force. A program that waits for a disk can take longer.
const FORCE_TIME: Duration = Duration::from_secs(5);

/// Answer the one order on standard input.
///
/// # Errors
///
/// Returns [`io::Error`] if standard input is not a socket, or if the answer cannot be sent.
pub fn serve_standard_input() -> io::Result<()> {
    let mut stream = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let answer = answer(&mut stream, &Closer::default())?;
    let mut line = serde_json::to_vec(&answer)?;
    line.push(b'\n');
    stream.set_write_timeout(Some(ORDER_TIME))?;
    stream.write_all(&line)
}

/// The log gets the number of the process and the answer, and never its name.
fn answer(stream: &mut UnixStream, closer: &Closer) -> io::Result<CloserAnswer> {
    if !is_from_owner(stream)? {
        eprintln!("an order from another account: refused");
        return Ok(CloserAnswer::Refused(CloserRefusal::Caller));
    }
    let request = read_line(stream).and_then(|line| CloserRequest::parse(&line));
    Ok(match request {
        Ok(CloserRequest::Close(order)) => {
            let answer = closer.close(&order);
            eprintln!("process {}: {answer:?}", order.pid);
            answer
        }
        Ok(CloserRequest::SelfTest) => {
            let answer = closer.self_test();
            eprintln!("self-test: {answer:?}");
            answer
        }
        Err(refusal) => {
            eprintln!("an order that is not valid: {refusal:?}");
            CloserAnswer::Refused(refusal)
        }
    })
}

/// Whether the other end belongs to the account that owns the socket file. The permissions of that file say the same,
/// and this still holds if they were changed.
fn is_from_owner(stream: &UnixStream) -> io::Result<bool> {
    let address = stream.local_addr()?;
    let Some(path) = address.as_pathname() else {
        return Ok(false);
    };
    let caller = socket_peercred(stream)?;
    Ok(caller.uid.as_raw() == fs::metadata(path)?.st_uid())
}

/// Read up to the first line break. Nothing may come after it.
fn read_line(stream: &mut UnixStream) -> Result<Vec<u8>, CloserRefusal> {
    let deadline = Instant::now() + ORDER_TIME;
    let mut line = Vec::new();
    let mut buffer = [0; MAX_CLOSER_REQUEST_BYTES + 2];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return Err(CloserRefusal::TooSlow);
        }
        let length = match stream.read(&mut buffer) {
            Ok(0) => return Err(CloserRefusal::Malformed),
            Ok(length) => length,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CloserRefusal::TooSlow),
        };
        line.extend_from_slice(&buffer[..length]);
        if let Some(end) = line.iter().position(|byte| *byte == b'\n') {
            if end + 1 != line.len() {
                return Err(CloserRefusal::Malformed);
            }
            line.truncate(end);
            return Ok(line);
        }
        if line.len() > MAX_CLOSER_REQUEST_BYTES {
            return Err(CloserRefusal::Malformed);
        }
    }
}

/// Ends processes. The fields are different in tests only.
struct Closer {
    proc_dir: PathBuf,
    patience: Duration,
}

impl Default for Closer {
    fn default() -> Self {
        Self {
            proc_dir: PathBuf::from("/proc"),
            patience: PATIENCE,
        }
    }
}

impl Closer {
    fn close(&self, order: &CloseOrder) -> CloserAnswer {
        // First the hold and then the checks. What was read then belongs to the process that is held.
        let process = match HeldProcess::open(order.pid) {
            Ok(process) => process,
            Err(Errno::SRCH) => return CloserAnswer::AlreadyGone,
            Err(_) => return CloserAnswer::Refused(CloserRefusal::CannotOpen),
        };
        if let Some(objection) = self.objection(&process, order) {
            return objection;
        }
        match process.signal(Signal::TERM) {
            Ok(()) => {}
            Err(Errno::SRCH) => return CloserAnswer::AlreadyGone,
            Err(_) => return CloserAnswer::Refused(CloserRefusal::NotPermitted),
        }
        if process.has_ended_within(self.patience) {
            return CloserAnswer::Closed;
        }
        // The process can have started another program in its place while it was held, one with more rights included.
        // It keeps its number and its start time then. So everything is checked again. A few microseconds remain
        // between this check and the signal. In them the process could still become a program with more rights, but only
        // one that the same person starts from this very process.
        match self.objection(&process, order) {
            None => {}
            Some(CloserAnswer::AlreadyGone) => return CloserAnswer::Closed,
            Some(objection) => return objection,
        }
        match process.signal(Signal::KILL) {
            Ok(()) => {}
            Err(Errno::SRCH) => return CloserAnswer::Closed,
            Err(_) => return CloserAnswer::Refused(CloserRefusal::NotPermitted),
        }
        if process.has_ended_within(FORCE_TIME) {
            CloserAnswer::Closed
        } else {
            CloserAnswer::StillRunning
        }
    }

    /// Why the process must not get a signal.
    fn objection(&self, process: &HeldProcess, order: &CloseOrder) -> Option<CloserAnswer> {
        let observed = observe(&self.proc_dir, order.pid);
        // Asked last: if the process ended, its number can belong to another one, and that is what was read.
        if process.has_ended_within(Duration::ZERO) {
            return Some(CloserAnswer::AlreadyGone);
        }
        match observed {
            Some(observed) => order.objection(&observed),
            None => Some(CloserAnswer::Refused(CloserRefusal::CannotRead)),
        }
    }

    /// Do everything on process 1 that closing needs, except for a signal that has an effect. It runs as root and never
    /// ends, so this fails without the right to end programs of other accounts.
    fn self_test(&self) -> CloserAnswer {
        const FIRST: u32 = 1;
        if HeldProcess::open(FIRST).is_err() {
            CloserAnswer::Refused(CloserRefusal::CannotOpen)
        } else if observe(&self.proc_dir, FIRST).is_none() {
            CloserAnswer::Refused(CloserRefusal::CannotRead)
        } else if test_kill_process(Pid::INIT).is_err() {
            CloserAnswer::Refused(CloserRefusal::NotPermitted)
        } else {
            CloserAnswer::SelfTestPassed
        }
    }
}

/// What `/proc` says about the process that has this number now.
fn observe(proc_dir: &Path, pid: u32) -> Option<ObservedProcess> {
    let dir = proc_dir.join(pid.to_string());
    let read = |file: &str| fs::read(dir.join(file)).ok();
    ObservedProcess::from_proc(
        &read("stat")?,
        &read("status")?,
        &read("comm")?,
        &read("cgroup")?,
    )
}

/// A process that the kernel holds for the helper. A signal reaches this one or none, never a later process with the
/// same number.
struct HeldProcess(OwnedFd);

impl HeldProcess {
    fn open(pid: u32) -> Result<Self, Errno> {
        let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
        pidfd_open(pid.ok_or(Errno::INVAL)?, PidfdFlags::empty()).map(Self)
    }

    fn signal(&self, signal: Signal) -> Result<(), Errno> {
        pidfd_send_signal(&self.0, signal)
    }

    /// Wait until the whole process ended, and not only its first thread. If the kernel cannot say so, it did not.
    fn has_ended_within(&self, time: Duration) -> bool {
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

#[cfg(test)]
mod tests;
