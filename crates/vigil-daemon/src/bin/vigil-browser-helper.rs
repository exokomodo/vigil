//! Connects the browser extension with the daemon. A browser starts this for the extension, as the user, and talks
//! to it through standard input and output. It copies bytes both ways, keeps nothing and decides nothing: the
//! extension checks what the daemon sends.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    /// The path to give the daemon as `--browser-socket`.
    const SOCKET: &str = "/run/vigil/browser.sock";
    /// Another path, for tests.
    const SOCKET_ENV: &str = "VIGIL_BROWSER_SOCKET";

    let path = std::env::var_os(SOCKET_ENV).unwrap_or_else(|| SOCKET.into());
    match std::os::unix::net::UnixStream::connect(&path).and_then(relay) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "vigil-browser-helper: no connection with the daemon at {}: {err}",
                path.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Copies both ways until the browser or the daemon hangs up.
#[cfg(unix)]
fn relay(daemon: std::os::unix::net::UnixStream) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::net::Shutdown;

    let mut to_daemon = daemon.try_clone()?;
    std::thread::spawn(move || {
        // Ends when the browser closes the connection, and the daemon then closes its side.
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut to_daemon);
        let _ = to_daemon.shutdown(Shutdown::Both);
    });
    let mut from_daemon = daemon;
    let mut browser = std::io::stdout().lock();
    let mut buffer = [0; 8192];
    loop {
        let length = from_daemon.read(&mut buffer)?;
        if length == 0 {
            return Ok(());
        }
        browser.write_all(&buffer[..length])?;
        browser.flush()?;
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("vigil-browser-helper: not available on this system yet");
    ExitCode::FAILURE
}
