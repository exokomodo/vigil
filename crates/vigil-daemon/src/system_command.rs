//! Runs a program of the system for a moment and reads what it says. A program that does not end in time is ended, so that
//! it can never hold up the daemon when the computer shuts down.

use std::io::{self, Read, Write as _};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// How long a program may take. The daemon has to end within a few seconds after it was told to.
const LIMIT: Duration = Duration::from_secs(2);

/// The most that is read of what a program says. Some of it comes from other programs.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// What a program said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Said {
    /// Whether it ended with status 0.
    pub success: bool,
    /// Its output.
    pub stdout: String,
    /// Its errors and remarks.
    pub stderr: String,
}

/// Something that runs programs: the system, or a stand-in for it in tests.
pub trait Commands: Send + Sync {
    /// Run `program` with `args`, and give it `input`.
    ///
    /// # Errors
    ///
    /// Returns an error if the program cannot be started, does not end in time or says too much.
    fn run(&self, program: &str, args: &[&str], input: &str) -> io::Result<Said>;
}

/// Runs programs on this computer.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommands;

impl Commands for SystemCommands {
    fn run(&self, program: &str, args: &[&str], input: &str) -> io::Result<Said> {
        run_within(LIMIT, program, args, input)
    }
}

fn run_within(limit: Duration, program: &str, args: &[&str], input: &str) -> io::Result<Said> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().map(read_beside);
    let stderr = child.stderr.take().map(read_beside);
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_owned();
        // A program that ends without reading its input says why in its errors.
        thread::spawn(move || drop(stdin.write_all(input.as_bytes())));
    }
    let until = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= until {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    };
    let text = |reader: Option<thread::JoinHandle<Vec<u8>>>| {
        let bytes = reader.and_then(|reader| reader.join().ok());
        let bytes = bytes.unwrap_or_default();
        // The beginning alone could pass for all of it.
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    };
    Ok(Said {
        success: status.success(),
        stdout: text(stdout)?,
        stderr: text(stderr)?,
    })
}

fn read_beside(from: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        // What was read until an error is still of use, and the status of the program counts.
        let _ = from.take(MAX_BYTES + 1).read_to_end(&mut bytes);
        bytes
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn passes_on_input_output_and_status() {
        let said = SystemCommands
            .run("/bin/sh", &["-c", "cat; echo problem >&2; exit 3"], "text")
            .expect("run");
        assert!(!said.success);
        assert_eq!(said.stdout, "text");
        assert_eq!(said.stderr, "problem\n");
    }

    #[test]
    fn refuses_what_is_too_long_to_read_whole() {
        let script = "head -c 5000000 /dev/zero";
        let err = run_within(Duration::from_secs(20), "/bin/sh", &["-c", script], "");
        assert_eq!(
            err.expect_err("too long").kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn ends_a_program_that_takes_too_long() {
        let began = Instant::now();
        let err = run_within(Duration::from_millis(100), "/bin/sleep", &["30"], "")
            .expect_err("it takes too long");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(10));
    }
}
