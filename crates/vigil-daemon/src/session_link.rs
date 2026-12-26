//! The socket over which a Wayland session tells the daemon which process is in front.
//!
//! The daemon has an account of its own and cannot ask the compositor. `vigil-daemon report-foreground` runs in the
//! session, asks every few seconds ([`crate::wayland`]) and connects here once for each answer. The daemon takes it only
//! from the account and session that are active at `seat0`, and looks up the name of the process itself. Without a recent answer,
//! the foreground is unknown.

use std::io::{self, Write};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;

use crate::browser_link::serve_each;
use crate::usage::{SESSION_REPORT_INTERVAL, SessionFront, SessionReport, SessionReports};
use crate::wayland::{Compositor, IdleWatch};

/// How long the daemon waits for one message, and the session for the daemon.
const PATIENCE: Duration = Duration::from_secs(1);

/// The longest message that is read.
const MAX_REPORT_BYTES: u64 = 1024;

/// Keep the latest report of every session in `reports`. Runs until its task is aborted.
pub async fn receive_sessions(listener: UnixListener, reports: SessionReports) {
    serve_each(listener, |stream, peer| {
        let reports = reports.clone();
        async move {
            let mut json = Vec::new();
            let mut stream = stream.take(MAX_REPORT_BYTES);
            tokio::time::timeout(PATIENCE, stream.read_to_end(&mut json)).await??;
            let report: SessionReport = serde_json::from_slice(&json)?;
            reports.note(peer.uid(), report, Instant::now());
            Ok(())
        }
    })
    .await;
}

/// Tell the daemon that listens at `socket` what is in front in this session, until the session ends. `variable` reads
/// the environment.
///
/// # Errors
///
/// Returns [`io::Error`] if this is no session of a compositor that can say it, or once it has ended.
pub fn report_foreground(
    socket: &Path,
    variable: impl Fn(&str) -> Option<String>,
) -> io::Result<()> {
    let compositor = Compositor::find(&variable).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "this works in sessions of Hyprland and sway only",
        )
    })?;
    // One account can have several sessions, and only one of them is on the screen.
    let session = variable("XDG_SESSION_ID").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "XDG_SESSION_ID does not say which session this is",
        )
    })?;
    let watch = IdleWatch::start(&variable)?;
    let mut failing = false;
    while let Some(idle) = watch.is_idle() {
        let told = tell(socket, &session, &compositor, idle);
        // Once, and not every few seconds.
        if let (Err(err), false) = (&told, failing) {
            tracing::warn!(error = %err, "the daemon does not learn what is in front");
        }
        failing = told.is_err();
        thread::sleep(SESSION_REPORT_INTERVAL);
    }
    Err(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the session has ended",
    ))
}

fn tell(socket: &Path, session: &str, compositor: &Compositor, idle: bool) -> io::Result<()> {
    let (front, failed) = match compositor.focused() {
        _ if idle => (SessionFront::Idle, Ok(())),
        Ok(None) => (SessionFront::Nothing, Ok(())),
        Ok(Some(window)) => {
            let (pid, class) = (window.pid, window.class);
            (SessionFront::Window { pid, class }, Ok(()))
        }
        // Said, so that the window from before does not count any longer.
        Err(err) => (SessionFront::Unknown, Err(err)),
    };
    let report = SessionReport {
        session: session.to_owned(),
        front,
    };
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_write_timeout(Some(PATIENCE))?;
    stream.write_all(&serde_json::to_vec(&report)?)?;
    failed
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[tokio::test]
    async fn a_report_counts_for_the_account_that_sent_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("foreground.sock");
        let listener = crate::browser_link::listen(&path).expect("listen");
        let reports = SessionReports::default();
        let receiving = tokio::spawn(receive_sessions(listener, reports.clone()));
        let account = std::fs::metadata(dir.path()).expect("own file").uid();
        let send = |message: Vec<u8>| {
            let path = path.clone();
            let send = move || {
                let mut stream = std::os::unix::net::UnixStream::connect(path)?;
                stream.write_all(&message)
            };
            tokio::task::spawn_blocking(send)
        };

        // None of these is a report, and the next one is still read.
        for bad in [
            Vec::new(),
            b"{}".to_vec(),
            br#"{"session": "1", "front": "idle", "title": "My diary"}"#.to_vec(),
            vec![b' '; 64 * 1024],
        ] {
            // The daemon may hang up before it has all been sent.
            let _ = send(bad).await.expect("sent");
        }
        // Neither do connections that say nothing hold it up.
        let silent: Vec<_> = (0..10)
            .map(|_| std::os::unix::net::UnixStream::connect(&path).expect("connect"))
            .collect();
        let front = SessionFront::Window {
            pid: 42,
            class: Some("foot".to_owned()),
        };
        let report = SessionReport {
            session: "3".to_owned(),
            front: front.clone(),
        };
        let json = serde_json::to_vec(&report).expect("json");
        send(json).await.expect("sent").expect("whole");
        let arrived = async {
            while reports.latest(account, "3", Instant::now()).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let arrived = tokio::time::timeout(Duration::from_secs(20), arrived).await;
        arrived.expect("a report");
        drop(silent);
        assert_eq!(reports.latest(account, "3", Instant::now()), Some(front));
        assert_eq!(reports.latest(account + 1, "3", Instant::now()), None);
        receiving.abort();
    }

    #[test]
    fn a_session_of_another_kind_is_refused() {
        let refused = report_foreground(Path::new("/nowhere"), |_| None);
        assert_eq!(
            refused.expect_err("refused").kind(),
            io::ErrorKind::Unsupported
        );
    }
}
