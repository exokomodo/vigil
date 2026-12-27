//! What the server logs during one test, apart from the tests that run at the same time.
//!
//! `tracing` remembers for the whole process whether anybody reads a line. A subscriber for one thread therefore loses the
//! lines that a test without one reaches first. This one is for the whole process and stays.

use std::cell::Cell;
use std::collections::HashSet;
use std::io;
use std::sync::{LazyLock, Mutex, Once};
use std::thread::{self, ThreadId};

#[derive(Default)]
struct Log {
    lines: Vec<(ThreadId, String)>,
    /// The threads of tests that read the log.
    tests: HashSet<ThreadId>,
}

static LOG: LazyLock<Mutex<Log>> = LazyLock::new(Mutex::default);

struct Writer;

impl io::Write for Writer {
    /// Called once for each line.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(bytes).into_owned();
        let mut log = LOG.lock().expect("log");
        log.lines.push((thread::current().id(), line));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The log from [`TestLog::start`] on.
pub struct TestLog {
    test: ThreadId,
    start: usize,
    taken: Cell<usize>,
}

impl TestLog {
    /// Call this on the thread of the test, before the server does anything.
    pub fn start() -> Self {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(|| Writer)
                .init();
        });
        let test = thread::current().id();
        let mut log = LOG.lock().expect("log");
        log.tests.insert(test);
        let start = log.lines.len();
        Self {
            test,
            start,
            taken: Cell::new(start),
        }
    }

    /// What this test's own thread logged since the last call. The tasks of a `#[tokio::test]` run there too.
    pub fn take(&self) -> String {
        let log = LOG.lock().expect("log");
        let from = self.taken.replace(log.lines.len());
        let own = log.lines[from..].iter().filter(|(by, _)| *by == self.test);
        own.map(|(_, line)| line.as_str()).collect()
    }

    /// Everything since the start that can come from this test, for a check that something is not there. That is the
    /// log of its own thread and of each thread that is not known to be another test's, such as the ones of
    /// `spawn_blocking`.
    pub fn with_other_threads(&self) -> String {
        let log = LOG.lock().expect("log");
        let lines = log.lines[self.start..].iter();
        lines
            .filter(|(by, _)| *by == self.test || !log.tests.contains(by))
            .map(|(_, line)| line.as_str())
            .collect()
    }
}
