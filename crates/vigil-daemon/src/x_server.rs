//! What an X server knows: how long ago it last saw input from a person, from its `MIT-SCREEN-SAVER` extension, and
//! which process a window belongs to, from its `X-Resource` extension.
//!
//! This speaks the few messages of the X11 protocol that the questions need, over the local socket, and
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
    question(display, ask_time)
}

/// The process that opened `window`, a number such as `0x3a00007`, on the X server at `display`. The server has it from
/// the kernel. What a window says about itself in `_NET_WM_PID` can be anything. `None` if the server does not say, as
/// for a program on another computer.
pub fn window_owner(display: &str, window: &str) -> Option<u32> {
    let window = window_number(window)?;
    question(display, move |stream| ask_owner(stream, window))
}

/// Ask `window` on the X server at `display` to close, as its title bar does, if the process `owner` still has it. The
/// program decides what it does then, for example ask about unsaved work. `None` if it was not asked, for example
/// because it does not know this request.
pub fn ask_to_close(display: &str, window: u32, owner: u32) -> Option<()> {
    question(display, move |stream| ask_window(stream, window, owner))
}

/// The number in `0x3a00007`.
#[must_use]
pub fn window_number(window: &str) -> Option<u32> {
    u32::from_str_radix(window.strip_prefix("0x")?, 16).ok()
}

fn question<T: Send + 'static>(
    display: &str,
    ask: impl FnOnce(UnixStream) -> io::Result<T> + Send + 'static,
) -> Option<T> {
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

fn ask_time(mut stream: impl Read + Write) -> io::Result<Duration> {
    let root = sign_in(&mut stream)?;
    let screen_saver = extension(&mut stream, "MIT-SCREEN-SAVER")?;
    let mut query = vec![screen_saver, 1, 2, 0];
    query.extend_from_slice(&root.to_le_bytes());
    stream.write_all(&query)?;
    let info = reply(&mut stream)?;
    Ok(Duration::from_millis(u64::from(u32_at(&info, 16)?)))
}

/// Version 1.2 of the extension has the question for the process.
fn ask_owner(mut stream: impl Read + Write, window: u32) -> io::Result<u32> {
    sign_in(&mut stream)?;
    owner_of(&mut stream, window)
}

fn owner_of(stream: &mut (impl Read + Write), window: u32) -> io::Result<u32> {
    /// The question for the number of a process on this computer.
    const LOCAL_CLIENT_PID: u32 = 2;
    /// Far more than the answer about one window takes, in units of four bytes.
    const MAX_ANSWER: u32 = 64;
    let resource = extension(stream, "X-Resource")?;
    stream.write_all(&[resource, 0, 2, 0, 1, 2, 0, 0])?;
    let version = reply(stream)?;
    if (u16_at(&version, 8)?, u16_at(&version, 10)?) < (1, 2) {
        return Err(refused("the X server is too old to tell whose a window is"));
    }

    let mut query = vec![resource, 4, 4, 0];
    for number in [1, window, LOCAL_CLIENT_PID] {
        query.extend_from_slice(&number.to_le_bytes());
    }
    stream.write_all(&query)?;
    let head = reply(stream)?;
    let ids = rest_of(&head, MAX_ANSWER, stream)?;
    // One ID: the client, what is told about it, the length in bytes, and the number.
    let is_answer =
        u32_at(&head, 8)? == 1 && u32_at(&ids, 4)? == LOCAL_CLIENT_PID && u32_at(&ids, 8)? == 4;
    let pid = u32_at(&ids, 12)?;
    if is_answer && pid > 0 {
        Ok(pid)
    } else {
        Err(refused("the X server does not know the process"))
    }
}

/// The request is a message to the window itself. The window manager is not asked, because some of them end a program
/// that does not know the request.
fn ask_window(mut stream: impl Read + Write, window: u32, owner: u32) -> io::Result<()> {
    /// The type of a property that is a list of atoms.
    const ATOM: u32 = 4;
    /// Far more requests than a window knows, in units of four bytes.
    const MAX_ANSWER: u32 = 64;
    const CLIENT_MESSAGE: u8 = 33;
    let stream = &mut stream;
    sign_in(stream)?;
    if owner_of(stream, window)? != owner {
        return Err(refused("the window belongs to another process by now"));
    }
    let protocols = atom(stream, "WM_PROTOCOLS")?;
    let delete = atom(stream, "WM_DELETE_WINDOW")?;

    let mut query = vec![20, 0, 6, 0];
    for number in [window, protocols, ATOM, 0, MAX_ANSWER] {
        query.extend_from_slice(&number.to_le_bytes());
    }
    stream.write_all(&query)?;
    let head = reply(stream)?;
    let known = rest_of(&head, MAX_ANSWER, stream)?;
    if head[1] != 32 || !known.chunks_exact(4).any(|a| a == delete.to_le_bytes()) {
        return Err(refused("the window does not know the request to close"));
    }

    let mut event = vec![25, 0, 11, 0];
    event.extend_from_slice(&window.to_le_bytes());
    event.extend_from_slice(&[0, 0, 0, 0, CLIENT_MESSAGE, 32, 0, 0]);
    for number in [window, protocols, delete, 0, 0, 0, 0] {
        event.extend_from_slice(&number.to_le_bytes());
    }
    stream.write_all(&event)?;
    // Nothing answers an event. If it was refused, that comes before the answer to another question.
    atom(stream, "WM_PROTOCOLS").map(drop)
}

/// The number that the X server has for `name`.
fn atom(stream: &mut (impl Read + Write), name: &str) -> io::Result<u32> {
    let atom = named(stream, 16, name)?;
    u32_at(&atom, 8)
}

/// What follows the first 32 bytes of an answer. Longer than `most` units of four bytes is refused.
fn rest_of(head: &[u8; 32], most: u32, stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let length = u32_at(head, 4)?;
    if length > most {
        return Err(refused("long answer"));
    }
    let mut rest = Vec::new();
    stream.take(u64::from(length) * 4).read_to_end(&mut rest)?;
    Ok(rest)
}

/// Begin to talk to the X server, and return the number of its first screen's root window.
fn sign_in(stream: &mut (impl Read + Write)) -> io::Result<u32> {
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
    u32_at(&setup, 32 + vendor + formats)
}

/// The number that messages to the extension `name` begin with.
fn extension(stream: &mut (impl Read + Write), name: &str) -> io::Result<u8> {
    let extension = named(stream, 98, name)?;
    if extension[8] == 0 {
        return Err(refused("the X server does not have the extension"));
    }
    Ok(extension[9])
}

/// The answer to the request `code`, which has nothing but a name.
fn named(stream: &mut (impl Read + Write), code: u8, name: &str) -> io::Result<[u8; 32]> {
    let length = u8::try_from(name.len()).map_err(|_| refused("long name"))?;
    let padded = name.len().next_multiple_of(4);
    let units = u8::try_from(2 + padded / 4).map_err(|_| refused("long name"))?;
    let mut query = vec![code, 0, units, 0, length, 0, 0, 0];
    query.extend_from_slice(name.as_bytes());
    query.resize(8 + padded, 0);
    stream.write_all(&query)?;
    reply(stream)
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

    fn script(answers: &[Vec<u8>]) -> Script {
        Script {
            answers: io::Cursor::new(answers.concat()),
            asked: Vec::new(),
        }
    }

    fn run(answers: &[Vec<u8>]) -> (io::Result<Duration>, Vec<u8>) {
        let mut script = script(answers);
        (ask_time(&mut script), script.asked)
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn a_window_is_asked_to_close_if_it_knows_that_and_is_still_of_the_process() {
        const WINDOW: u32 = 0x3a0_0007;
        const PID: u32 = 4242;
        const PROTOCOLS: u32 = 300;
        const DELETE: u32 = 301;
        const OTHER: u32 = 302;
        let atom = |atom: u32| answer(1, &[(8, &atom.to_le_bytes())]);
        let known = |format: u8, atoms: &[u32]| {
            let length = u32::try_from(atoms.len()).expect("short").to_le_bytes();
            [answer(1, &[(1, &[format]), (4, &length)]), words(atoms)].concat()
        };
        let ask = |pid: u32, known: Vec<u8>, last: Vec<u8>| {
            let owner = [answer(1, &[(4, &[4]), (8, &[1])]), words(&[0, 2, 4, pid])].concat();
            let extension = answer(1, &[(8, &[1, 150])]);
            let version = answer(1, &[(8, &[1, 0, 2, 0])]);
            let mut script = script(&[
                setup(1),
                extension,
                version,
                owner,
                atom(PROTOCOLS),
                atom(DELETE),
                known,
                last,
            ]);
            let done = ask_window(&mut script, WINDOW, PID);
            (done.is_ok(), script.asked)
        };
        // SendEvent to the window itself, with no mask, and in it a ClientMessage of 32-bit numbers.
        let head = [25, 0, 11, 0, 7, 0, 0xa0, 3, 0, 0, 0, 0, 33, 32, 0, 0];
        let rest = words(&[WINDOW, PROTOCOLS, DELETE, 0, 0, 0, 0]);
        let event = [head.as_slice(), &rest].concat();
        let is_sent = |asked: &[u8]| asked.windows(event.len()).any(|part| part == event);

        let (done, asked) = ask(PID, known(32, &[OTHER, DELETE]), atom(PROTOCOLS));
        assert!(done && is_sent(&asked));
        for (pid, known) in [
            (PID + 1, known(32, &[DELETE])),
            (PID, known(32, &[OTHER])),
            (PID, known(32, &[])),
            (PID, known(0, &[])),
            (PID, known(8, &[DELETE])),
            (PID, known(32, &[0; 65])),
            (PID, answer(0, &[])),
        ] {
            let (done, asked) = ask(pid, known, atom(PROTOCOLS));
            assert!(!done && !is_sent(&asked));
        }
        let (done, _) = ask(PID, known(32, &[DELETE]), answer(0, &[]));
        assert!(!done, "the X server refused the event");
    }

    #[test]
    fn the_x_server_says_whose_a_window_is() {
        const WINDOW: u32 = 0x3a0_0007;
        let version = |minor: u8| answer(1, &[(8, &[1, 0, minor, 0])]);
        let owner = |count: u32, ids: &[u32]| {
            let length = u32::try_from(ids.len()).expect("short");
            let head = answer(1, &[(4, &length.to_le_bytes()), (8, &count.to_le_bytes())]);
            [head, words(ids)].concat()
        };
        let ask = |version: Vec<u8>, owner: Vec<u8>| {
            let extension = answer(1, &[(8, &[1, 150])]);
            let mut script = script(&[setup(1), extension, version, owner]);
            (ask_owner(&mut script, WINDOW), script.asked)
        };

        let (found, asked) = ask(version(2), owner(1, &[0x3a0_0000, 2, 4, 4242]));
        assert_eq!(found.expect("an answer"), 4242);
        let last = [vec![150, 4, 4, 0], words(&[1, WINDOW, 2])].concat();
        assert!(asked.ends_with(&last));

        for (version, owner) in [
            (version(1), owner(1, &[0x3a0_0000, 2, 4, 4242])),
            (version(2), owner(0, &[])),
            (version(2), owner(1, &[0x3a0_0000, 1, 4, 4242])),
            (version(2), owner(1, &[0x3a0_0000, 2, 0])),
            (version(2), owner(1, &[0x3a0_0000, 2, 4, 0])),
            (version(2), owner(1, &[0x3a0_0000, 2])),
            (version(2), owner(1, &[0; 65])),
            (version(2), answer(0, &[])),
            (version(2), Vec::new()),
        ] {
            assert!(ask(version, owner).0.is_err());
        }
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
