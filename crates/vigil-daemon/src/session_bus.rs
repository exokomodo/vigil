//! The part of D-Bus that [`crate::desktop_front`] and [`crate::notice_link`] need: a name on the session bus, calls to
//! it, calls from it, and one signal.
//!
//! A message is a head, padding and a body. The head says how long everything is, so a message that makes no sense can
//! be skipped, and the next one still be read. Only calls whose argument is a string are understood.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Longest wait for the bus, or for an answer that comes over it.
const PATIENCE: Duration = Duration::from_secs(2);

/// Far above what anybody has a reason to send here.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// How many signals wait until somebody asks for them.
const MAX_SIGNALS: usize = 16;

/// The byte order of this computer, as a message names it.
const BYTE_ORDER: u8 = if cfg!(target_endian = "little") {
    b'l'
} else {
    b'B'
};

const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The kinds of message.
const CALL: u8 = 1;
const RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;

/// The flag of a call that wants no answer.
const NO_ANSWER: u8 = 1;

/// The fields of the head.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const ANSWER_TO: u8 = 5;
const DESTINATION: u8 = 6;
const SENDER: u8 = 7;
const SIGNATURE: u8 = 8;

/// Take a name from an earlier program, let a later one take it, and do not wait for it. An earlier one can be left from
/// a session that has ended.
const TAKE_NAME: u32 = 1 | 2 | 4;

/// The answer of a bus that gave the name.
const NAME_IS_OURS: u32 = 1;

/// A method of an object that a program has on the bus.
#[derive(Debug, Clone, Copy)]
pub struct Method<'a> {
    /// The name of the program.
    pub service: &'a str,
    /// The object.
    pub path: &'a str,
    /// The interface of the method.
    pub interface: &'a str,
    /// The method.
    pub member: &'a str,
}

const fn of_the_bus(member: &str) -> Method<'_> {
    Method {
        service: BUS,
        path: BUS_PATH,
        interface: BUS,
        member,
    }
}

/// An argument of a call.
#[derive(Debug, Clone, Copy)]
pub enum Argument<'a> {
    /// A string.
    Text(&'a str),
    /// A number.
    Number(u32),
    /// A number that can be below zero.
    Signed(i32),
    /// A list of strings.
    Texts(&'a [&'a str]),
    /// Values with names.
    Named(&'a [(&'a str, Named)]),
}

/// A value with a name.
#[derive(Debug, Clone, Copy)]
pub enum Named {
    /// A small number.
    Byte(u8),
    /// Yes or no.
    Flag(bool),
}

impl Argument<'_> {
    const fn signature(self) -> &'static str {
        match self {
            Self::Text(_) => "s",
            Self::Number(_) => "u",
            Self::Signed(_) => "i",
            Self::Texts(_) => "as",
            Self::Named(_) => "a{sv}",
        }
    }

    fn put(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Text(text) => put_text(bytes, text),
            Self::Number(number) => put_number(bytes, number),
            Self::Signed(number) => put_number(bytes, number.cast_unsigned()),
            Self::Texts(texts) => put_list(bytes, 4, |bytes| {
                for text in texts {
                    put_text(bytes, text);
                }
            }),
            Self::Named(values) => put_list(bytes, 8, |bytes| {
                for (name, value) in values {
                    pad(bytes, 8);
                    put_text(bytes, name);
                    match *value {
                        Named::Byte(byte) => {
                            put_signature(bytes, "y");
                            bytes.push(byte);
                        }
                        Named::Flag(flag) => {
                            put_signature(bytes, "b");
                            put_number(bytes, flag.into());
                        }
                    }
                }
            }),
        }
    }
}

/// A call that arrived.
#[derive(Debug, PartialEq, Eq)]
pub struct Call {
    /// The name that the bus gave the connection of the caller. A program cannot choose it.
    pub sender: String,
    /// The argument, if it is one string.
    pub text: Option<String>,
    /// The number of the call, if the caller waits for an answer.
    pub serial: Option<u32>,
}

/// A signal that arrived, with a number and a text.
#[derive(Debug, PartialEq, Eq)]
pub struct Signal {
    /// The name that the bus gave the connection of the sender. A program cannot choose it.
    pub sender: String,
    /// The first argument.
    pub number: u32,
    /// The second argument.
    pub text: String,
}

/// A connection to the session bus with a name of its own, on which others call one method.
#[derive(Debug)]
pub struct SessionBus<S = UnixStream> {
    stream: S,
    serial: u32,
    /// The method that others can call.
    served: Method<'static>,
    /// The signal to listen for.
    followed: Option<Method<'static>>,
    /// Those that arrived, also during a call.
    signals: VecDeque<Signal>,
}

impl SessionBus {
    /// Connect to the bus of the session whose environment `variable` reads, as `account`, and take the name of
    /// `served` from whoever has it.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if there is no bus, or it does not give the name.
    pub fn connect(
        variable: impl Fn(&str) -> Option<String>,
        account: u32,
        served: Method<'static>,
    ) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_of_bus(variable)?)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        Self::sign_in(stream, account, served)
    }

    /// The next call of the method, or `None` if there is none for as long as `patience`. Whoever gets it has to
    /// [`answer`](Self::answer) it.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] once the bus has hung up or given the name to another program.
    pub fn next_call(&mut self, patience: Duration) -> io::Result<Option<Call>> {
        let until = Instant::now() + patience;
        while let Some(first) = self.first_byte_until(until)? {
            if let Some(Incoming::Call(call)) = self.read_message(first)? {
                return Ok(Some(call));
            }
        }
        Ok(None)
    }

    /// The next signal of the kind that [`follow_signal`](Self::follow_signal) named, or `None` if there is none for as
    /// long as `patience`. Any program in the session can send one.
    ///
    /// # Errors
    ///
    /// As [`Self::next_call`].
    pub fn next_signal(&mut self, patience: Duration) -> io::Result<Option<Signal>> {
        let until = Instant::now() + patience;
        loop {
            if let Some(signal) = self.signals.pop_front() {
                return Ok(Some(signal));
            }
            let Some(first) = self.first_byte_until(until)? else {
                return Ok(None);
            };
            self.read_message(first)?;
        }
    }

    /// The first byte of the next message, or `None` if there is none until `until`.
    fn first_byte_until(&mut self, until: Instant) -> io::Result<Option<u8>> {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        self.stream.set_read_timeout(Some(left))?;
        let first = self.first_byte();
        self.stream.set_read_timeout(Some(PATIENCE))?;
        first
    }
}

/// What a message means here.
#[derive(Debug)]
enum Incoming {
    Call(Call),
    /// The answer to the call with this number.
    Answer(u32, io::Result<Body>),
}

/// The arguments of a message, and their types.
#[derive(Debug)]
struct Body {
    signature: String,
    bytes: Vec<u8>,
}

impl Body {
    fn text(&self) -> Option<String> {
        let mut reader = Reader::new(&self.bytes);
        let text = (self.signature == "s").then(|| reader.text().ok())??;
        reader.is_at_end().then_some(text)
    }

    fn number(&self) -> Option<u32> {
        let bytes = matches!(self.signature.as_str(), "u" | "i").then_some(&self.bytes)?;
        Some(u32::from_ne_bytes(bytes.as_slice().try_into().ok()?))
    }

    /// The texts, if there is nothing but some texts or one list of them.
    fn texts(&self) -> Option<Vec<String>> {
        let mut reader = Reader::new(&self.bytes);
        if self.signature == "as" {
            reader.number().ok()?;
        } else if self.signature.contains(|kind| kind != 's') {
            return None;
        }
        let mut texts = Vec::new();
        while !reader.is_at_end() {
            texts.push(reader.text().ok()?);
        }
        Some(texts)
    }

    fn number_and_text(&self) -> Option<(u32, String)> {
        let mut reader = Reader::new(&self.bytes);
        let read = (self.signature == "us")
            .then(|| Some((reader.number().ok()?, reader.text().ok()?)))??;
        reader.is_at_end().then_some(read)
    }
}

impl<S: Read + Write> SessionBus<S> {
    fn sign_in(stream: S, account: u32, served: Method<'static>) -> io::Result<Self> {
        let mut bus = Self {
            stream,
            serial: 0,
            served,
            followed: None,
            signals: VecDeque::new(),
        };
        let mut hello = b"\0AUTH EXTERNAL ".to_vec();
        for digit in account.to_string().bytes() {
            hello.extend(format!("{digit:02x}").bytes());
        }
        hello.extend(b"\r\n");
        bus.stream.write_all(&hello)?;
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n") {
            let mut byte = [0];
            bus.stream.read_exact(&mut byte)?;
            answer.extend(byte);
            if answer.len() > 1024 {
                return Err(unexpected("the session bus talks nonsense"));
            }
        }
        if !answer.starts_with(b"OK ") {
            return Err(unexpected("the session bus refuses this account"));
        }
        bus.stream.write_all(b"BEGIN\r\n")?;
        bus.call(&of_the_bus("Hello"), &[])?;

        let given = bus.call(
            &of_the_bus("RequestName"),
            &[Argument::Text(served.service), Argument::Number(TAKE_NAME)],
        )?;
        if given.number() != Some(NAME_IS_OURS) {
            return Err(unexpected("the session bus does not give the name"));
        }
        Ok(bus)
    }

    /// Whether the connection `sender` has the well-known name `name`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the bus has hung up. A name that nobody has, or no answer in time, is no error.
    pub fn has_name(&mut self, sender: &str, name: &str) -> io::Result<bool> {
        match self.call(&of_the_bus("GetNameOwner"), &[Argument::Text(name)]) {
            Ok(owner) => Ok(owner.text().as_deref() == Some(sender)),
            // Nobody has it, or a busy bus did not say who does.
            Err(err) if matches!(err.kind(), io::ErrorKind::Other | io::ErrorKind::TimedOut) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// Call `method` with `texts`, and return the number that it answers with, if it does.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if there is no answer in time, or if the answer is an error, which is of the kind
    /// [`io::ErrorKind::Other`].
    pub fn ask(&mut self, method: &Method<'_>, texts: &[&str]) -> io::Result<Option<u32>> {
        let texts: Vec<Argument<'_>> = texts.iter().map(|text| Argument::Text(text)).collect();
        self.ask_with(method, &texts)
    }

    /// As [`Self::ask`], with arguments of any kind.
    ///
    /// # Errors
    ///
    /// As [`Self::ask`].
    pub fn ask_with(
        &mut self,
        method: &Method<'_>,
        arguments: &[Argument<'_>],
    ) -> io::Result<Option<u32>> {
        self.call(method, arguments).map(|body| body.number())
    }

    /// Call `method` without arguments, and return the texts that it answers with.
    ///
    /// # Errors
    ///
    /// As [`Self::ask`], and if the answer is something else.
    pub fn ask_texts(&mut self, method: &Method<'_>) -> io::Result<Vec<String>> {
        let texts = self.call(method, &[])?.texts();
        texts.ok_or_else(|| unexpected("the answer is no text"))
    }

    /// Have the bus pass on the signal `signal` of the program that has the name in it.
    ///
    /// # Errors
    ///
    /// As [`Self::ask`].
    pub fn follow_signal(&mut self, signal: Method<'static>) -> io::Result<()> {
        let Method {
            service,
            path,
            interface,
            member,
        } = signal;
        let rule = format!(
            "type='signal',sender='{service}',path='{path}',interface='{interface}',member='{member}'"
        );
        self.call(&of_the_bus("AddMatch"), &[Argument::Text(&rule)])?;
        self.followed = Some(signal);
        Ok(())
    }

    /// Answer `call` with `text`. Unanswered calls add up at the bus until it refuses the caller further ones.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the bus has hung up.
    pub fn answer(&mut self, call: &Call, text: &str) -> io::Result<()> {
        let Some(serial) = call.serial else {
            return Ok(());
        };
        let mut body = Vec::new();
        put_text(&mut body, text);
        let fields = [
            (DESTINATION, "s", call.sender.as_str()),
            (SIGNATURE, "g", "s"),
        ];
        self.send(RETURN, &fields, Some(serial), &body).map(drop)
    }

    /// Calls that arrive before the answer are answered and otherwise lost. The callers here call again soon.
    fn call(&mut self, method: &Method<'_>, arguments: &[Argument<'_>]) -> io::Result<Body> {
        let mut body = Vec::new();
        let mut signature = String::new();
        for argument in arguments {
            argument.put(&mut body);
            signature += argument.signature();
        }
        let fields = [
            (PATH, "o", method.path),
            (INTERFACE, "s", method.interface),
            (MEMBER, "s", method.member),
            (DESTINATION, "s", method.service),
            (SIGNATURE, "g", &signature),
        ];
        let serial = self.send(CALL, &fields, None, &body)?;
        let until = Instant::now() + PATIENCE;
        while Instant::now() < until {
            let first = self.first_byte()?;
            let first = first.ok_or(io::ErrorKind::TimedOut)?;
            match self.read_message(first)? {
                Some(Incoming::Answer(to, answer)) if to == serial => return answer,
                Some(Incoming::Call(call)) => self.answer(&call, "")?,
                _ => {}
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    fn send(
        &mut self,
        kind: u8,
        fields: &[(u8, &str, &str)],
        answer_to: Option<u32>,
        body: &[u8],
    ) -> io::Result<u32> {
        self.serial = self.serial.checked_add(1).unwrap_or(1);
        let message = message(kind, self.serial, fields, answer_to, body)?;
        self.stream.write_all(&message)?;
        Ok(self.serial)
    }

    /// The first byte of the next message, or `None` if none comes for as long as the stream waits.
    fn first_byte(&mut self) -> io::Result<Option<u8>> {
        let mut byte = [0];
        loop {
            return match self.stream.read(&mut byte) {
                Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => Ok(Some(byte[0])),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    Ok(None)
                }
                Err(err) => Err(err),
            };
        }
    }

    /// Read the message that begins with `first`. `None` if it means nothing here. A call of anything but the served
    /// method is refused.
    fn read_message(&mut self, first: u8) -> io::Result<Option<Incoming>> {
        let mut message = vec![first];
        message.resize(16, 0);
        self.stream.read_exact(&mut message[1..])?;
        let mut head = Reader::new(&message[4..]);
        let (body_length, serial, fields_length) = (head.number()?, head.number()?, head.number()?);
        let body_start = (16 + fields_length as usize).next_multiple_of(8);
        let length = body_start.saturating_add(body_length as usize);
        if message[0] != BYTE_ORDER || length > MAX_MESSAGE_BYTES {
            return Err(unexpected("a message of the session bus cannot be read"));
        }
        message.resize(length, 0);
        self.stream.read_exact(&mut message[16..])?;
        let (kind, flags) = (message[1], message[2]);
        let fields = &message[..16 + fields_length as usize];
        let Ok(fields) = Fields::read(fields) else {
            return Ok(None);
        };
        let body = Body {
            signature: fields.signature,
            bytes: message[body_start..].to_vec(),
        };
        match kind {
            CALL => {
                let served = fields.path == self.served.path
                    && fields.member == self.served.member
                    && [self.served.interface, ""].contains(&fields.interface.as_str());
                let serial = (flags & NO_ANSWER == 0).then_some(serial);
                if !served && serial.is_some() {
                    let unknown = "org.freedesktop.DBus.Error.UnknownMethod";
                    let answer = [
                        (DESTINATION, "s", fields.sender.as_str()),
                        (ERROR_NAME, "s", unknown),
                    ];
                    self.send(ERROR, &answer, serial, &[])?;
                }
                let call = Call {
                    sender: fields.sender,
                    text: body.text(),
                    serial,
                };
                Ok(served.then_some(Incoming::Call(call)))
            }
            RETURN => Ok(fields.answer_to.map(|to| Incoming::Answer(to, Ok(body)))),
            ERROR => {
                let error = io::Error::other(fields.error_name);
                Ok(fields.answer_to.map(|to| Incoming::Answer(to, Err(error))))
            }
            SIGNAL if fields.sender == BUS && fields.member == "NameLost" => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "another vigil-daemon has taken over",
            )),
            SIGNAL => {
                let is_followed = self.followed.is_some_and(|followed| {
                    fields.path == followed.path
                        && fields.interface == followed.interface
                        && fields.member == followed.member
                });
                if let Some((number, text)) = body.number_and_text()
                    && is_followed
                    && self.signals.len() < MAX_SIGNALS
                {
                    self.signals.push_back(Signal {
                        sender: fields.sender,
                        number,
                        text,
                    });
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

/// The socket of the session bus.
fn socket_of_bus(variable: impl Fn(&str) -> Option<String>) -> io::Result<PathBuf> {
    let Some(address) = variable("DBUS_SESSION_BUS_ADDRESS") else {
        let runtime = variable("XDG_RUNTIME_DIR");
        let runtime = runtime.ok_or_else(|| unexpected("there is no session bus"))?;
        return Ok(PathBuf::from(runtime).join("bus"));
    };
    let mut ways = address
        .split(';')
        .filter_map(|way| way.strip_prefix("unix:"));
    let path = ways.find_map(|way| way.split(',').find_map(|part| part.strip_prefix("path=")));
    // Other characters are written as `%` and two digits, which no usual path needs.
    path.filter(|path| !path.contains('%'))
        .map(PathBuf::from)
        .ok_or_else(|| unexpected("the address of the session bus is not a path"))
}

fn message(
    kind: u8,
    serial: u32,
    fields: &[(u8, &str, &str)],
    answer_to: Option<u32>,
    body: &[u8],
) -> io::Result<Vec<u8>> {
    let too_long = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let mut message = vec![BYTE_ORDER, kind, 0, 1];
    message.extend(u32::try_from(body.len()).map_err(too_long)?.to_ne_bytes());
    message.extend(serial.to_ne_bytes());
    message.extend([0; 4]);
    for (field, signature, value) in fields {
        if *field == SIGNATURE && value.is_empty() {
            continue;
        }
        pad(&mut message, 8);
        message.push(*field);
        put_signature(&mut message, signature);
        if *signature == "g" {
            put_signature(&mut message, value);
        } else {
            put_text(&mut message, value);
        }
    }
    if let Some(serial) = answer_to {
        pad(&mut message, 8);
        message.push(ANSWER_TO);
        put_signature(&mut message, "u");
        pad(&mut message, 4);
        message.extend(serial.to_ne_bytes());
    }
    let length = u32::try_from(message.len() - 16).map_err(too_long)?;
    message[12..16].copy_from_slice(&length.to_ne_bytes());
    pad(&mut message, 8);
    message.extend(body);
    Ok(message)
}

fn pad(bytes: &mut Vec<u8>, to: usize) {
    bytes.resize(bytes.len().next_multiple_of(to), 0);
}

fn put_number(bytes: &mut Vec<u8>, number: u32) {
    pad(bytes, 4);
    bytes.extend(number.to_ne_bytes());
}

/// A list whose elements begin at multiples of `align`. Its length does not count the padding before the first one.
fn put_list(bytes: &mut Vec<u8>, align: usize, elements: impl FnOnce(&mut Vec<u8>)) {
    put_number(bytes, 0);
    let length_at = bytes.len() - 4;
    pad(bytes, align);
    let start = bytes.len();
    elements(bytes);
    let length = u32::try_from(bytes.len() - start).unwrap_or(u32::MAX);
    bytes[length_at..length_at + 4].copy_from_slice(&length.to_ne_bytes());
}

fn put_text(bytes: &mut Vec<u8>, text: &str) {
    pad(bytes, 4);
    let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
    bytes.extend(length.to_ne_bytes());
    bytes.extend(text.bytes());
    bytes.push(0);
}

fn put_signature(bytes: &mut Vec<u8>, signature: &str) {
    bytes.push(u8::try_from(signature.len()).unwrap_or(u8::MAX));
    bytes.extend(signature.bytes());
    bytes.push(0);
}

/// What the head of a message says. A field that is missing is empty.
#[derive(Debug, Default)]
struct Fields {
    path: String,
    interface: String,
    member: String,
    error_name: String,
    answer_to: Option<u32>,
    sender: String,
    signature: String,
}

impl Fields {
    /// Read the fields after the first 16 bytes of `message`.
    fn read(message: &[u8]) -> io::Result<Self> {
        let mut reader = Reader::new(message);
        reader.take(16)?;
        let mut fields = Self::default();
        while !reader.is_at_end() {
            reader.align(8)?;
            let field = reader.take(1)?[0];
            let signature = reader.signature()?;
            let mut text = String::new();
            let mut number = None;
            match signature.as_str() {
                "s" | "o" => text = reader.text()?,
                "g" => text = reader.signature()?,
                "u" => number = Some(reader.number()?),
                _ => return Err(unexpected("a field of an unknown type")),
            }
            match field {
                PATH => fields.path = text,
                INTERFACE => fields.interface = text,
                MEMBER => fields.member = text,
                ERROR_NAME => fields.error_name = text,
                ANSWER_TO => fields.answer_to = number,
                SENDER => fields.sender = text,
                SIGNATURE => fields.signature = text,
                _ => {}
            }
        }
        Ok(fields)
    }
}

/// Reads values one after the other. Each starts at a multiple of its size.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    const fn is_at_end(&self) -> bool {
        self.at == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        let taken = rest.get(..length);
        let taken = taken.ok_or_else(|| unexpected("a message ends too early"))?;
        self.at += length;
        Ok(taken)
    }

    fn align(&mut self, to: usize) -> io::Result<()> {
        self.take(self.at.next_multiple_of(to) - self.at).map(drop)
    }

    fn number(&mut self) -> io::Result<u32> {
        self.align(4)?;
        let mut number = [0; 4];
        number.copy_from_slice(self.take(4)?);
        Ok(u32::from_ne_bytes(number))
    }

    fn text(&mut self) -> io::Result<String> {
        let length = self.number()? as usize;
        self.ended_text(length)
    }

    fn signature(&mut self) -> io::Result<String> {
        let length = usize::from(self.take(1)?[0]);
        self.ended_text(length)
    }

    fn ended_text(&mut self, length: usize) -> io::Result<String> {
        let text = std::str::from_utf8(self.take(length)?);
        let text = text.map_err(|_| unexpected("a text is not UTF-8"))?;
        if self.take(1)? != [0] {
            return Err(unexpected("a text does not end"));
        }
        Ok(text.to_owned())
    }
}

fn unexpected(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// A bus that says what a test told it to.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// The other end of a connection.
    pub struct Peer(pub UnixStream);

    /// A call that a test bus got: its number, its method and its texts.
    pub type Asked = (u32, String, Vec<String>);

    impl Peer {
        pub fn write(&mut self, bytes: &[u8]) {
            self.0.write_all(bytes).expect("write");
        }

        /// The next message that was sent to the bus.
        fn read(&mut self) -> (u8, u32, Fields, Vec<u8>) {
            let mut message = vec![0; 16];
            self.0.read_exact(&mut message).expect("head");
            let mut head = Reader::new(&message[4..]);
            let [body, serial, fields] = [(); 3].map(|()| head.number().expect("head"));
            let start = (16 + fields as usize).next_multiple_of(8);
            message.resize(start + body as usize, 0);
            self.0.read_exact(&mut message[16..]).expect("rest");
            let fields = Fields::read(&message[..16 + fields as usize]).expect("fields");
            (message[1], serial, fields, message[start..].to_vec())
        }

        /// The next call, with those of its arguments that are texts, up to the end of the first list of texts.
        pub fn asked(&mut self) -> Asked {
            let (kind, serial, fields, body) = self.read();
            assert_eq!(kind, CALL);
            let mut reader = Reader::new(&body);
            let mut texts = Vec::new();
            let mut kinds = fields.signature.chars();
            while let Some(kind) = kinds.next() {
                if kind == 'a' {
                    if kinds.next() == Some('s') {
                        let length = reader.number().expect("length") as usize;
                        let end = reader.at + length;
                        while reader.at < end {
                            texts.push(reader.text().expect("text"));
                        }
                    }
                    break;
                }
                if kind == 's' {
                    texts.push(reader.text().expect("text"));
                } else {
                    reader.number().expect("number");
                }
            }
            (serial, fields.member, texts)
        }

        /// The next answer: its text, or `None` if it is an error, and the call that it is for.
        pub fn answered(&mut self) -> (Option<String>, Option<u32>) {
            let (kind, _, fields, body) = self.read();
            assert!([RETURN, ERROR].contains(&kind));
            let text = (kind == RETURN).then(|| Reader::new(&body).text().expect("text"));
            (text, fields.answer_to)
        }

        pub fn answer(&mut self, to: u32, text: &str) {
            let mut body = Vec::new();
            put_text(&mut body, text);
            let fields = [(SENDER, "s", BUS), (SIGNATURE, "g", "s")];
            self.write(&message(RETURN, 9, &fields, Some(to), &body).expect("message"));
        }

        pub fn answer_number(&mut self, to: u32, number: u32) {
            let fields = [(SIGNATURE, "g", "u")];
            self.write(
                &message(RETURN, 9, &fields, Some(to), &number.to_ne_bytes()).expect("message"),
            );
        }

        /// Answer with a list of texts, or with the texts one by one.
        pub fn answer_texts(&mut self, to: u32, texts: &[&str], as_list: bool) {
            let mut body = Vec::new();
            if as_list {
                Argument::Texts(texts).put(&mut body);
            } else {
                for text in texts {
                    put_text(&mut body, text);
                }
            }
            let each = "s".repeat(texts.len());
            let fields = [(SIGNATURE, "g", if as_list { "as" } else { &each })];
            self.write(&message(RETURN, 9, &fields, Some(to), &body).expect("message"));
        }

        /// Send `signal` as `sender`, with a number and a text.
        pub fn signal_with(&mut self, sender: &str, signal: &Method<'_>, number: u32, text: &str) {
            let mut body = Vec::new();
            put_number(&mut body, number);
            put_text(&mut body, text);
            let fields = [
                (PATH, "o", signal.path),
                (INTERFACE, "s", signal.interface),
                (MEMBER, "s", signal.member),
                (SENDER, "s", sender),
                (SIGNATURE, "g", "us"),
            ];
            self.write(&message(SIGNAL, 6, &fields, None, &body).expect("message"));
        }

        pub fn refuse(&mut self, to: u32) {
            let fields = [(ERROR_NAME, "s", "org.freedesktop.DBus.Error.NameHasNoOwner")];
            self.write(&message(ERROR, 9, &fields, Some(to), &[]).expect("message"));
        }

        /// Call `method` as `sender`, with `text`.
        pub fn call(&mut self, sender: &str, method: &Method<'_>, text: &str) {
            let mut body = Vec::new();
            put_text(&mut body, text);
            self.call_with(sender, method, "s", &body);
        }

        pub fn call_with(
            &mut self,
            sender: &str,
            method: &Method<'_>,
            signature: &str,
            body: &[u8],
        ) {
            let fields = [
                (PATH, "o", method.path),
                (INTERFACE, "s", method.interface),
                (MEMBER, "s", method.member),
                (SENDER, "s", sender),
                (SIGNATURE, "g", signature),
            ];
            self.write(&message(CALL, 77, &fields, None, body).expect("message"));
        }

        pub fn signal(&mut self, sender: &str, member: &str) {
            let fields = [
                (PATH, "o", BUS_PATH),
                (INTERFACE, "s", BUS),
                (MEMBER, "s", member),
                (SENDER, "s", sender),
            ];
            self.write(&message(SIGNAL, 5, &fields, None, &[]).expect("message"));
        }

        /// Let a program sign in.
        pub fn welcome(&mut self, given: u32) {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                let mut byte = [0];
                self.0.read_exact(&mut byte).expect("line");
                line.extend(byte);
            }
            // The digits of 1000.
            assert_eq!(line, b"\0AUTH EXTERNAL 31303030\r\n");
            self.write(b"OK 0123456789abcdef\r\n");
            let mut begin = [0; 7];
            self.0.read_exact(&mut begin).expect("begin");
            assert_eq!(&begin, b"BEGIN\r\n");
            let (serial, member, _) = self.asked();
            assert_eq!(member, "Hello");
            self.answer(serial, ":1.5");
            self.signal(BUS, "NameAcquired");
            let (serial, member, texts) = self.asked();
            assert_eq!((member.as_str(), texts.len()), ("RequestName", 1));
            self.answer_number(serial, given);
        }
    }

    /// A connection that signed in as account 1000, and the bus at its other end.
    pub fn connected(served: Method<'static>) -> (SessionBus, Peer) {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        for end in [&ours, &theirs] {
            end.set_read_timeout(Some(Duration::from_secs(20)))
                .expect("patience");
        }
        let mut peer = Peer(theirs);
        let bus = std::thread::spawn(move || SessionBus::sign_in(ours, 1000, served));
        peer.welcome(1);
        (bus.join().expect("thread").expect("signed in"), peer)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Peer, connected};
    use super::*;

    #[test]
    fn arguments_look_as_the_specification_says() {
        if BYTE_ORDER != b'l' {
            return;
        }
        let put = |argument: Argument<'_>| {
            // As after a number, so that the padding shows.
            let mut bytes = vec![9; 4];
            argument.put(&mut bytes);
            bytes[4..].to_vec()
        };
        assert_eq!(put(Argument::Signed(-1)), [255; 4]);
        assert_eq!(put(Argument::Texts(&[])), [0; 4]);
        let texts = put(Argument::Texts(&["a", "bc"]));
        assert_eq!(texts, b"\x0f\0\0\0\x01\0\0\0a\0\0\0\x02\0\0\0bc\0");
        let named = [("u", Named::Byte(2)), ("t", Named::Flag(true))];
        let expected: &[u8] = b"\x20\0\0\0\
            \x01\0\0\0u\0\x01y\0\x02\0\0\0\0\0\0\
            \x01\0\0\0t\0\x01b\0\0\0\0\x01\0\0\0";
        let mut named = put(Argument::Named(&named));
        assert_eq!(named.split_off(4 + 16 + 16), b"", "two entries");
        assert_eq!(named, expected);
    }

    const SERVED: Method<'static> = Method {
        service: "org.example.Test",
        path: "/org/example/Test",
        interface: "org.example.Test",
        member: "Say",
    };
    const LONG: Duration = Duration::from_secs(20);

    fn call(text: Option<&str>) -> Call {
        Call {
            sender: ":1.7".to_owned(),
            text: text.map(str::to_owned),
            serial: Some(77),
        }
    }

    #[test]
    fn the_socket_comes_from_the_address_or_the_runtime_directory() {
        let socket = |address: Option<&str>| {
            socket_of_bus(|name| match name {
                "DBUS_SESSION_BUS_ADDRESS" => address.map(str::to_owned),
                "XDG_RUNTIME_DIR" => Some("/run/user/1".to_owned()),
                _ => None,
            })
        };
        for (address, path) in [
            (None, "/run/user/1/bus"),
            (Some("unix:path=/a/bus"), "/a/bus"),
            (Some("unix:path=/a/bus,guid=12"), "/a/bus"),
            (Some("tcp:host=a;unix:guid=1,path=/a/bus"), "/a/bus"),
        ] {
            assert_eq!(socket(address).expect("path"), PathBuf::from(path));
        }
        for bad in ["", "tcp:host=a", "unix:abstract=/a", "unix:path=/a%20b"] {
            assert!(socket(Some(bad)).is_err(), "{bad}");
        }
        assert!(socket_of_bus(|_| None).is_err());
    }

    #[test]
    fn a_message_looks_as_the_specification_says() {
        if BYTE_ORDER != b'l' {
            return;
        }
        let mut body = Vec::new();
        put_text(&mut body, "abc");
        let fields = [(PATH, "o", "/a"), (SIGNATURE, "g", "s")];
        let expected: &[u8] = b"l\x01\0\x01\x08\0\0\0\x02\0\0\0\x1f\0\0\0\
            \x01\x01o\0\x02\0\0\0/a\0\0\0\0\0\0\
            \x08\x01g\0\x01s\0\0\
            \x05\x01u\0\x03\0\0\0\
            \x03\0\0\0abc\0";
        let mut built = message(CALL, 2, &fields, Some(3), &body).expect("message");
        // The length of the fields: 16 for the path, 8 for the signature and 8 for the number.
        assert_eq!(built[12..16], 32u32.to_le_bytes());
        built[12] = 0x1f;
        assert_eq!(built, expected);
    }

    #[test]
    fn calls_are_answered_and_read() {
        let (mut bus, mut peer) = connected(SERVED);
        peer.call(":1.7", &SERVED, "hello");
        let got = bus.next_call(LONG).expect("bus");
        assert_eq!(got, Some(call(Some("hello"))));
        bus.answer(&call(None), "good day").expect("answered");
        assert_eq!(peer.answered(), (Some("good day".to_owned()), Some(77)));
        let unasked = Call {
            serial: None,
            ..call(None)
        };
        bus.answer(&unasked, "good day").expect("nothing sent");

        // Another method, then one string too few, one too many, a number, and a string that ends too early.
        peer.call(
            ":1.7",
            &Method {
                member: "Other",
                ..SERVED
            },
            "hello",
        );
        let two = [2, 0, 2, 0].map(u32::to_ne_bytes).concat();
        for (signature, body) in [
            ("", &[][..]),
            ("ss", &two),
            ("s", &two),
            ("u", &[1, 0, 0, 0]),
            ("s", &[255, 255, 255, 255]),
        ] {
            peer.call_with(":1.7", &SERVED, signature, body);
            let got = bus.next_call(LONG).expect("bus");
            assert_eq!(got, Some(call(None)), "{signature}");
        }
        assert_eq!(peer.answered(), (None, Some(77)));
        assert_eq!(bus.next_call(Duration::from_millis(20)).expect("bus"), None);
    }

    #[test]
    fn a_message_with_a_broken_head_is_skipped() {
        let (mut bus, mut peer) = connected(SERVED);
        let fields = [(PATH, "o", "/a")];
        let good = message(CALL, 4, &fields, None, &[]).expect("message");
        for (at, byte) in [(17, 200), (18, b'x'), (19, 1), (20, 200), (24, 0xff)] {
            let mut broken = good.clone();
            broken[at] = byte;
            peer.write(&broken);
        }
        peer.call(":1.7", &SERVED, "hello");
        let got = bus.next_call(LONG).expect("bus");
        assert_eq!(got, Some(call(Some("hello"))));
    }

    #[test]
    fn an_owner_of_a_name_is_told_from_others() {
        let (mut bus, mut peer) = connected(SERVED);
        let asking = std::thread::spawn(move || {
            let mut has = || bus.has_name(":1.7", "org.example.Shell");
            [has(), has(), has()].map(|found| found.expect("answer"))
        });
        let (serial, member, texts) = peer.asked();
        assert_eq!(member, "GetNameOwner");
        assert_eq!(texts, ["org.example.Shell"]);
        // A call and the answer to another question come first.
        peer.call(":1.9", &SERVED, "hello");
        peer.answer(serial + 100, ":1.9");
        peer.answer(serial, ":1.7");
        assert_eq!(peer.answered(), (Some(String::new()), Some(77)));
        let (serial, ..) = peer.asked();
        peer.answer(serial, ":1.70");
        let (serial, ..) = peer.asked();
        peer.refuse(serial);
        assert_eq!(asking.join().expect("thread"), [true, false, false]);
    }

    #[test]
    fn only_the_followed_signal_is_kept_also_if_it_comes_during_a_call() {
        const PRESSED: Method<'static> = Method {
            member: "Pressed",
            ..SERVED
        };
        let (mut bus, mut peer) = connected(SERVED);
        let asking = std::thread::spawn(move || {
            bus.follow_signal(PRESSED).expect("followed");
            let texts = [(); 3].map(|()| bus.ask_texts(&SERVED).ok());
            (bus, texts)
        });
        peer.signal_with(":1.7", &PRESSED, 1, "too early");
        let (serial, member, texts) = peer.asked();
        assert_eq!(member, "AddMatch");
        assert_eq!(
            texts,
            [
                "type='signal',sender='org.example.Test',path='/org/example/Test',\
              interface='org.example.Test',member='Pressed'"
            ]
        );
        peer.answer(serial, "");
        let (serial, ..) = peer.asked();
        peer.signal_with(":1.7", &PRESSED, 7, "ask");
        peer.signal_with(":1.7", &SERVED, 8, "another signal");
        peer.signal(":1.7", "Pressed");
        peer.answer_texts(serial, &["a", "bcd"], true);
        let (serial, ..) = peer.asked();
        peer.answer_texts(serial, &["e", "f"], false);
        let (serial, ..) = peer.asked();
        peer.answer_number(serial, 3);
        let (mut bus, texts) = asking.join().expect("thread");
        let owned = |texts: [&str; 2]| Some(texts.map(str::to_owned).to_vec());
        assert_eq!(texts, [owned(["a", "bcd"]), owned(["e", "f"]), None]);
        let pressed = Signal {
            sender: ":1.7".to_owned(),
            number: 7,
            text: "ask".to_owned(),
        };
        assert_eq!(bus.next_signal(LONG).expect("bus"), Some(pressed));
        let more = bus.next_signal(Duration::from_millis(20));
        assert_eq!(more.expect("bus"), None);
    }

    #[test]
    fn it_ends_when_the_name_or_the_bus_is_gone() {
        let (mut bus, mut peer) = connected(SERVED);
        peer.signal(":1.7", "NameLost");
        assert_eq!(bus.next_call(Duration::from_millis(20)).expect("bus"), None);
        peer.signal(BUS, "NameLost");
        let lost = bus.next_call(LONG).expect_err("name lost");
        assert_eq!(lost.kind(), io::ErrorKind::ConnectionAborted);

        let (mut bus, peer) = connected(SERVED);
        drop(peer);
        assert!(bus.next_call(LONG).is_err());

        let (mut bus, mut peer) = connected(SERVED);
        let huge = [u32::MAX, 1, 8].map(u32::to_ne_bytes).concat();
        peer.write(&[&[BYTE_ORDER, CALL, 0, 1], huge.as_slice()].concat());
        assert!(bus.next_call(LONG).is_err());
    }

    #[test]
    fn a_bus_that_refuses_is_an_error() {
        let refused = |answer: &'static [u8]| {
            let (ours, mut theirs) = UnixStream::pair().expect("pair");
            theirs.write_all(answer).expect("write");
            theirs
                .shutdown(std::net::Shutdown::Write)
                .expect("shutdown");
            SessionBus::sign_in(ours, 1000, SERVED).is_err()
        };
        assert!(refused(b"REJECTED EXTERNAL\r\n"));
        assert!(refused(b""));
        assert!(refused(&[b'a'; 4096]));

        let (ours, theirs) = UnixStream::pair().expect("pair");
        let bus = std::thread::spawn(move || SessionBus::sign_in(ours, 1000, SERVED));
        // Somebody else has the name.
        Peer(theirs).welcome(3);
        assert!(bus.join().expect("thread").is_err());
    }
}
