//! Ends one program on Linux when the daemon orders it. This is the only part of Vigil that may end programs of other
//! accounts, so it is short, has no network and opens no file but four in `/proc`.
//!
//! systemd starts it for one connection, with the socket as standard input. It reads one order, answers and ends.
//! `vigil_core::close_order` has the format and decides what is refused. The daemon gives the orders (`vigil_daemon::app_closing`).

use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match linux::serve_standard_input() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("no answer was sent: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("vigil-closer: only for Linux");
    ExitCode::FAILURE
}
