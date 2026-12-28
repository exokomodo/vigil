//! What the helpers have in common that systemd starts for one connection, with the socket as standard input.

use std::fs;
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::net::sockopt::socket_peercred;

/// How long the caller may take to accept an answer.
const ANSWER_TIME: Duration = Duration::from_secs(1);

/// The connection on standard input.
///
/// # Errors
///
/// Returns [`io::Error`] if standard input cannot be duplicated.
pub fn from_standard_input() -> io::Result<UnixStream> {
    Ok(UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?))
}

/// Whether the other end belongs to the account that owns the socket file. The permissions of that file say the same,
/// and this still holds if they were changed.
///
/// # Errors
///
/// Returns [`io::Error`] if this is not a connection to a socket file, or if either account cannot be read.
pub fn is_from_owner(stream: &UnixStream) -> io::Result<bool> {
    let address = stream.local_addr()?;
    let Some(path) = address.as_pathname() else {
        return Ok(false);
    };
    let caller = socket_peercred(stream)?;
    Ok(caller.uid.as_raw() == fs::metadata(path)?.st_uid())
}

/// Send an answer of one line.
///
/// # Errors
///
/// Returns [`io::Error`] if the caller is gone or does not take the answer in time.
pub fn send_line(stream: &mut UnixStream, mut line: Vec<u8>) -> io::Result<()> {
    line.push(b'\n');
    stream.set_write_timeout(Some(ANSWER_TIME))?;
    stream.write_all(&line)
}
