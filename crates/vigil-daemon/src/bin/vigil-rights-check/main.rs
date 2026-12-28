//! Says on Linux whether every person is kept from becoming root. Only root may read the rules of `sudo`, so the daemon
//! cannot tell by itself.
//!
//! systemd starts it for one connection, with the socket as standard input. It reads nothing from the caller, answers
//! `yes`, `no` or `unknown` and ends. `vigil_daemon::health` reads the files and decides. Neither the answer nor the log
//! has the name of an account or a rule.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("no answer was sent: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn serve() -> std::io::Result<()> {
    use std::path::Path;
    use vigil_daemon::health::{lack_root_answer, people_lack_root};
    use vigil_daemon::helper_socket::{from_standard_input, is_from_owner, send_line};

    let mut stream = from_standard_input()?;
    let lack_root = if is_from_owner(&stream)? {
        people_lack_root(Path::new("/etc"))
    } else {
        eprintln!("a question from another account: refused");
        None
    };
    send_line(&mut stream, lack_root_answer(lack_root).into())
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("vigil-rights-check: only for Linux");
    ExitCode::FAILURE
}
