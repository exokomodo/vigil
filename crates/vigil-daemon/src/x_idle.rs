//! How long ago an X server last saw input from a person, from its `MIT-SCREEN-SAVER` extension.
//!
//! This speaks the few messages of the X11 protocol that the question needs, over the local socket, and
//! signs in with no credentials. Like `xprop`, it works if the X server lets the daemon's user connect.

use std::io::{self, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Longest wait for the X server.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a question from before is still waiting for the X server.
static ASKING: AtomicBool = AtomicBool::new(false);

/// The time since the X server at `display`, such as `:0`, saw input. `None` if it does not say.
pub fn time_since_input(display: &str) -> Option<Duration> {
    let number = display_number(display)?;
    if ASKING.swap(true, Ordering::AcqRel) {
        return None;
    }
    let (sender, receiver) = mpsc::channel();
    // Connecting has no time limit of its own, so a server that hangs may only ever hold this one thread.
    let asked = thread::Builder::new().spawn(move || {
        let answer = connect(number).and_then(ask);
        ASKING.store(false, Ordering::Release);
        let _ = sender.send(answer);
    });
    if asked.is_err() {
        ASKING.store(false, Ordering::Release);
        return None;
    }
    receiver.recv_timeout(TIMEOUT).ok()?.ok()
}

/// The number in `:0` or `:0.0`. A display on another machine has none here.
fn display_number(display: &str) -> Option<u16> {
    let local = display.strip_prefix(':')?;
    let (number, screen) = local.split_once('.').unwrap_or((local, "0"));
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (digits(number) && digits(screen))
        .then(|| number.parse().ok())
        .flatten()
}

/// X servers listen on this abstract socket, which `PrivateTmp` in the systemd unit does not hide.
fn connect(display_number: u16) -> io::Result<UnixStream> {
    let address = SocketAddr::from_abstract_name(format!("/tmp/.X11-unix/X{display_number}"))?;
    let stream = UnixStream::connect_addr(&address)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

fn ask(mut stream: impl Read + Write) -> io::Result<Duration> {
    // Little-endian, protocol 11.0, and no authorization.
    stream.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    let mut head = [0; 8];
    stream.read_exact(&mut head)?;
    let mut setup = vec![0; usize::from(u16_at(&head, 6)?) * 4];
    stream.read_exact(&mut setup)?;
    if head[0] != 1 {
        return Err(refused("the X server refused the connection"));
    }
    let vendor = usize::from(u16_at(&setup, 16)?).next_multiple_of(4);
    let formats = usize::from(*setup.get(21).ok_or_else(|| refused("short setup"))?) * 8;
    let root = u32_at(&setup, 32 + vendor + formats)?;

    let name = b"MIT-SCREEN-SAVER";
    let mut query = vec![98, 0, 6, 0, 16, 0, 0, 0];
    query.extend_from_slice(name);
    stream.write_all(&query)?;
    let extension = reply(&mut stream)?;
    if extension[8] == 0 {
        return Err(refused("the X server cannot tell when it saw input"));
    }

    let mut query = vec![extension[9], 1, 2, 0];
    query.extend_from_slice(&root.to_le_bytes());
    stream.write_all(&query)?;
    let info = reply(&mut stream)?;
    Ok(Duration::from_millis(u64::from(u32_at(&info, 16)?)))
}

fn reply(stream: &mut impl Read) -> io::Result<[u8; 32]> {
    let mut reply = [0; 32];
    stream.read_exact(&mut reply)?;
    if reply[0] == 1 {
        Ok(reply)
    } else {
        Err(refused("the X server answered with an error"))
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

fn u16_at(bytes: &[u8], at: usize) -> io::Result<u16> {
    let found = bytes.get(at..at + 2).and_then(|b| b.try_into().ok());
    found
        .map(u16::from_le_bytes)
        .ok_or_else(|| refused("short answer"))
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    let found = bytes.get(at..at + 4).and_then(|b| b.try_into().ok());
    found
        .map(u32::from_le_bytes)
        .ok_or_else(|| refused("short answer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: u32 = 0x4d2;

    /// Answers from a script, and what was asked.
    struct Script {
        answers: io::Cursor<Vec<u8>>,
        asked: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.answers.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.asked.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn setup(status: u8) -> Vec<u8> {
        let mut body = vec![0; 32];
        body[16] = 5;
        body[21] = 2;
        body.extend_from_slice(b"Vigil\0\0\0");
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&ROOT.to_le_bytes());
        let mut answer = vec![status, 0, 11, 0, 0, 0];
        let words = u16::try_from(body.len() / 4).expect("short");
        answer.extend_from_slice(&words.to_le_bytes());
        answer.extend_from_slice(&body);
        answer
    }

    fn answer(kind: u8, fields: &[(usize, &[u8])]) -> Vec<u8> {
        let mut answer = vec![0; 32];
        answer[0] = kind;
        for (at, bytes) in fields {
            answer[*at..at + bytes.len()].copy_from_slice(bytes);
        }
        answer
    }

    fn run(answers: &[Vec<u8>]) -> (io::Result<Duration>, Vec<u8>) {
        let mut script = Script {
            answers: io::Cursor::new(answers.concat()),
            asked: Vec::new(),
        };
        (ask(&mut script), script.asked)
    }

    #[test]
    fn the_time_since_input_is_read() {
        let (found, asked) = run(&[
            setup(1),
            answer(1, &[(8, &[1, 144])]),
            answer(1, &[(12, &[9; 4]), (16, &61_500_u32.to_le_bytes())]),
        ]);
        assert_eq!(found.expect("an answer"), Duration::from_millis(61_500));
        let mut last = vec![144, 1, 2, 0];
        last.extend_from_slice(&ROOT.to_le_bytes());
        assert!(asked.ends_with(&last));
    }

    #[test]
    fn a_server_that_does_not_say_is_an_error() {
        let extension = || answer(1, &[(8, &[1, 144])]);
        for answers in [
            vec![],
            vec![setup(0)],
            vec![setup(1)],
            vec![vec![1, 0, 11, 0, 0, 0, 0, 0]],
            vec![setup(1), answer(1, &[])],
            vec![setup(1), extension()],
            vec![setup(1), extension(), answer(0, &[])],
        ] {
            assert!(run(&answers).0.is_err(), "{answers:?}");
        }
    }

    #[test]
    fn only_a_display_on_this_machine_is_asked() {
        for (display, number) in [
            (":0", Some(0)),
            (":12.1", Some(12)),
            ("", None),
            (":", None),
            (":0.", None),
            (":+1", None),
            (":99999", None),
            ("host:0", None),
            ("0", None),
        ] {
            assert_eq!(display_number(display), number, "{display}");
        }
    }
}
