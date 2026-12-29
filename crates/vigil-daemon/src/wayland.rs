//! Which window has the input focus in a Wayland session, and whether the session is idle.
//!
//! Wayland itself does not tell one program about the windows of the others. Hyprland and sway answer such questions
//! over sockets of their own. They describe the whole window. Only its process and its class are kept, never its title.
//!
//! Whether anybody is there comes from the `ext-idle-notify-v1` protocol, of which this speaks the few messages that
//! the question needs.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::Duration;

use serde::Deserialize;

/// A session is idle after this long without input, unless a video or a call keeps it awake.
const IDLE_AFTER: Duration = Duration::from_mins(5);

/// Longest wait for the compositor.
const PATIENCE: Duration = Duration::from_secs(2);

/// Far above what a tree of windows takes.
const MAX_ANSWER_BYTES: u32 = 16 * 1024 * 1024;

/// The window with the input focus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusedWindow {
    /// Its process.
    pub pid: u32,
    /// The class or app ID that it gives itself.
    pub class: Option<String>,
    /// What the compositor calls the window, if that can be read.
    pub handle: Option<String>,
}

/// A compositor that says which window has the input focus, and the socket where it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compositor {
    /// Hyprland.
    Hyprland(PathBuf),
    /// Sway, and others that speak its protocol.
    Sway(PathBuf),
}

impl Compositor {
    /// The compositor of the session whose environment `variable` reads, if it is one of these.
    #[must_use]
    pub fn find(variable: impl Fn(&str) -> Option<String>) -> Option<Self> {
        if let Some(instance) = variable("HYPRLAND_INSTANCE_SIGNATURE") {
            let runtime = PathBuf::from(variable("XDG_RUNTIME_DIR")?);
            let socket = runtime.join("hypr").join(instance).join(".socket.sock");
            return Some(Self::Hyprland(socket));
        }
        variable("SWAYSOCK").map(|path| Self::Sway(path.into()))
    }

    /// The window with the input focus, or `None` if no window has it.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the compositor does not answer in time, or not as expected.
    pub fn focused(&self) -> io::Result<Option<FocusedWindow>> {
        let mut stream = self.connect()?;
        match self {
            Self::Hyprland(_) => ask_hyprland(&mut stream),
            Self::Sway(_) => ask_sway(&mut stream),
        }
    }

    /// Ask the window that [`Self::focused`] gave `handle` for to close, as its close button does. The program decides
    /// what it does then.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the compositor does not do it, for example because the window is gone.
    pub fn ask_to_close(&self, handle: &str) -> io::Result<()> {
        match self {
            Self::Hyprland(_) => {
                // Which of the two it understands depends on the language of its configuration.
                let new = format!("hl.dsp.window.close({{window=\"address:{handle}\"}})");
                let old = format!("closewindow address:{handle}");
                close_in_hyprland(&mut self.connect()?, &new)
                    .or_else(|_| close_in_hyprland(&mut self.connect()?, &old))
            }
            Self::Sway(_) => close_in_sway(&mut self.connect()?, handle),
        }
    }

    fn connect(&self) -> io::Result<UnixStream> {
        let (Self::Hyprland(path) | Self::Sway(path)) = self;
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        Ok(stream)
    }
}

fn close_in_hyprland(stream: &mut (impl Read + Write), dispatch: &str) -> io::Result<()> {
    stream.write_all(format!("dispatch {dispatch}").as_bytes())?;
    let mut answer = Vec::new();
    stream
        .take(u64::from(MAX_ANSWER_BYTES))
        .read_to_end(&mut answer)?;
    if answer.trim_ascii() == b"ok" {
        Ok(())
    } else {
        Err(unexpected("Hyprland did not close the window"))
    }
}

fn close_in_sway(stream: &mut (impl Read + Write), handle: &str) -> io::Result<()> {
    #[derive(Deserialize)]
    struct Done {
        success: bool,
    }
    const RUN_COMMAND: u32 = 0;
    // Sway calls it `kill`, and asks the window.
    let command = format!("[con_id={handle}] kill");
    let done: Vec<Done> = serde_json::from_slice(&ask_i3(stream, RUN_COMMAND, &command)?)?;
    if !done.is_empty() && done.iter().all(|done| done.success) {
        Ok(())
    } else {
        Err(unexpected("sway did not close the window"))
    }
}

fn ask_hyprland(stream: &mut (impl Read + Write)) -> io::Result<Option<FocusedWindow>> {
    #[derive(Deserialize)]
    struct HyprlandWindow {
        address: Option<String>,
        pid: Option<u32>,
        class: Option<String>,
    }
    stream.write_all(b"j/activewindow")?;
    let mut json = Vec::new();
    stream
        .take(u64::from(MAX_ANSWER_BYTES))
        .read_to_end(&mut json)?;
    // Without a focused window, it answers with an empty object.
    if json.trim_ascii() == b"{}" {
        return Ok(None);
    }
    let window: HyprlandWindow = serde_json::from_str(&String::from_utf8_lossy(&json))?;
    // It becomes part of a command, so nothing but a number passes.
    let handle = window.address.filter(|address| {
        let digits = address.strip_prefix("0x").unwrap_or_default();
        (1..=16).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    focused_window(window.pid, window.class, handle).map(Some)
}

fn ask_sway(stream: &mut (impl Read + Write)) -> io::Result<Option<FocusedWindow>> {
    #[derive(Deserialize)]
    struct SwayProperties {
        class: Option<String>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct SwayNode {
        #[serde(rename = "type")]
        kind: String,
        id: Option<u64>,
        focused: bool,
        pid: Option<u32>,
        app_id: Option<String>,
        window_properties: Option<SwayProperties>,
        nodes: Vec<Self>,
        floating_nodes: Vec<Self>,
    }
    fn find(node: SwayNode) -> Option<SwayNode> {
        if node.focused {
            return Some(node);
        }
        let inside = node.nodes.into_iter().chain(node.floating_nodes);
        inside.into_iter().find_map(find)
    }
    const GET_TREE: u32 = 4;
    let tree = ask_i3(stream, GET_TREE, "")?;
    // The class of a window can hold bytes that are not text.
    let focused = find(serde_json::from_str(&String::from_utf8_lossy(&tree))?);
    // An empty workspace can have the focus as well.
    let Some(window) = focused.filter(|node| node.kind.ends_with("con")) else {
        return Ok(None);
    };
    let class = window.window_properties.and_then(|known| known.class);
    let handle = window.id.map(|id| id.to_string());
    focused_window(window.pid, window.app_id.or(class), handle).map(Some)
}

/// The answer of sway to a message of `kind`, in the protocol that it has from i3.
fn ask_i3(stream: &mut (impl Read + Write), kind: u32, text: &str) -> io::Result<Vec<u8>> {
    const MAGIC: &[u8; 6] = b"i3-ipc";
    let length = u32::try_from(text.len()).map_err(|_| unexpected("a long command"))?;
    let mut question = MAGIC.to_vec();
    question.extend(length.to_ne_bytes());
    question.extend(kind.to_ne_bytes());
    question.extend(text.bytes());
    stream.write_all(&question)?;
    let mut head = [0; 14];
    stream.read_exact(&mut head)?;
    let length = u32_at(&head, 6)?;
    if !head.starts_with(MAGIC) || length > MAX_ANSWER_BYTES {
        return Err(unexpected("not an answer of sway"));
    }
    let mut json = vec![0; length as usize];
    stream.read_exact(&mut json)?;
    Ok(json)
}

fn focused_window(
    pid: Option<u32>,
    class: Option<String>,
    handle: Option<String>,
) -> io::Result<FocusedWindow> {
    let pid = pid.filter(|pid| *pid > 0);
    let pid = pid.ok_or_else(|| unexpected("the process of the window is not known"))?;
    let class = class.filter(|class| !class.is_empty());
    Ok(FocusedWindow { pid, class, handle })
}

/// Follows whether the session is idle, for as long as the compositor runs.
#[derive(Debug)]
pub struct IdleWatch(Arc<AtomicU8>);

const IN_USE: u8 = 0;
const IDLE: u8 = 1;
const ENDED: u8 = 2;

impl IdleWatch {
    /// Start to follow the session whose environment `variable` reads.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if there is no Wayland session, or it does not say when it is idle.
    pub fn start(variable: impl Fn(&str) -> Option<String>) -> io::Result<Self> {
        let display = variable("WAYLAND_DISPLAY").unwrap_or_else(|| "wayland-0".to_owned());
        let runtime = variable("XDG_RUNTIME_DIR").unwrap_or_default();
        // An absolute path in `WAYLAND_DISPLAY` replaces the directory.
        let mut stream = UnixStream::connect(PathBuf::from(runtime).join(display))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        ask_for_idle(&mut stream)?;
        stream.set_read_timeout(None)?;

        let state = Arc::new(AtomicU8::new(IN_USE));
        let shared = Arc::clone(&state);
        thread::Builder::new().spawn(move || {
            while let Ok(idle) = next_change(&mut stream) {
                shared.store(if idle { IDLE } else { IN_USE }, Ordering::Release);
            }
            shared.store(ENDED, Ordering::Release);
        })?;
        Ok(Self(state))
    }

    /// Whether the session is idle, or `None` once the compositor has hung up.
    #[must_use]
    pub fn is_idle(&self) -> Option<bool> {
        match self.0.load(Ordering::Acquire) {
            ENDED => None,
            state => Some(state == IDLE),
        }
    }
}

/// The objects of the Wayland connection. The first is there from the start, and the others get their numbers here.
const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;
const LISTED: u32 = 3;
const SEAT: u32 = 4;
const NOTIFIER: u32 = 5;
const NOTIFICATION: u32 = 6;

/// Ask to be told when nobody has used the first seat for [`IDLE_AFTER`].
fn ask_for_idle(stream: &mut (impl Read + Write)) -> io::Result<()> {
    // `get_registry`, then `sync`, whose answer comes after everything that the registry lists.
    stream.write_all(&request(DISPLAY, 1, &REGISTRY.to_ne_bytes()))?;
    stream.write_all(&request(DISPLAY, 0, &LISTED.to_ne_bytes()))?;
    let (mut seat, mut notifier) = (None, None);
    loop {
        let (object, event, body) = next_event(stream)?;
        if object == LISTED {
            break;
        }
        if (object, event) == (REGISTRY, 0) {
            let name = u32_at(&body, 0)?;
            let length = u32_at(&body, 4)? as usize;
            let interface = body.get(8..(8 + length).saturating_sub(1));
            match interface {
                Some(b"wl_seat") => seat = seat.or(Some(name)),
                Some(b"ext_idle_notifier_v1") => notifier = Some(name),
                _ => {}
            }
        }
    }
    let (Some(seat), Some(notifier)) = (seat, notifier) else {
        return Err(unexpected("the compositor does not say when it is idle"));
    };
    stream.write_all(&bind(seat, b"wl_seat\0", SEAT))?;
    stream.write_all(&bind(notifier, b"ext_idle_notifier_v1\0", NOTIFIER))?;
    let after = u32::try_from(IDLE_AFTER.as_millis()).unwrap_or(u32::MAX);
    let wanted = [NOTIFICATION, after, SEAT].map(u32::to_ne_bytes).concat();
    // `get_idle_notification`
    stream.write_all(&request(NOTIFIER, 1, &wanted))
}

/// Wait until the session becomes idle, or is in use again.
fn next_change(stream: &mut impl Read) -> io::Result<bool> {
    loop {
        let (object, event, _) = next_event(stream)?;
        if object == NOTIFICATION {
            // `idled` is 0 and `resumed` is 1.
            return Ok(event == 0);
        }
    }
}

/// The request to call the global `name` by the number `id`, at version 1.
fn bind(name: u32, interface: &[u8], id: u32) -> Vec<u8> {
    let length = u32::try_from(interface.len()).unwrap_or(u32::MAX);
    let mut body = [name, length].map(u32::to_ne_bytes).concat();
    body.extend(interface);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend([1, id].map(u32::to_ne_bytes).concat());
    request(REGISTRY, 0, &body)
}

fn request(object: u32, code: u32, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(8 + body.len()).unwrap_or(u32::MAX);
    let mut message = [object, length << 16 | code].map(u32::to_ne_bytes).concat();
    message.extend(body);
    message
}

/// The next event: its object, its number and what it says.
fn next_event(stream: &mut impl Read) -> io::Result<(u32, u32, Vec<u8>)> {
    let mut head = [0; 8];
    stream.read_exact(&mut head)?;
    let (object, code) = (u32_at(&head, 0)?, u32_at(&head, 4)?);
    let length = (code >> 16) as usize;
    let length = length.checked_sub(8);
    let mut body = vec![0; length.ok_or_else(|| unexpected("short event"))?];
    stream.read_exact(&mut body)?;
    let event = code & 0xffff;
    if (object, event) == (DISPLAY, 0) {
        return Err(unexpected("the compositor refused a request"));
    }
    Ok((object, event, body))
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    let found = bytes.get(at..at + 4).and_then(|b| b.try_into().ok());
    found
        .map(u32::from_ne_bytes)
        .ok_or_else(|| unexpected("short answer"))
}

fn unexpected(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers from a script, and what was asked.
    struct Script {
        answers: io::Cursor<Vec<u8>>,
        asked: Vec<u8>,
    }

    impl Script {
        fn new(answers: impl Into<Vec<u8>>) -> Self {
            Self {
                answers: io::Cursor::new(answers.into()),
                asked: Vec::new(),
            }
        }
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

    fn window(pid: u32, class: Option<&str>, handle: Option<&str>) -> FocusedWindow {
        let [class, handle] = [class, handle].map(|text| text.map(str::to_owned));
        FocusedWindow { pid, class, handle }
    }

    #[test]
    fn the_compositor_is_found_by_the_variables_that_it_sets() {
        let find = |set: &[(&str, &str)]| {
            Compositor::find(|name| {
                let found = set.iter().find(|(key, _)| *key == name);
                found.map(|(_, value)| (*value).to_owned())
            })
        };
        let runtime = ("XDG_RUNTIME_DIR", "/run/user/1");
        assert_eq!(
            find(&[runtime, ("HYPRLAND_INSTANCE_SIGNATURE", "abc_1")]),
            Some(Compositor::Hyprland(
                "/run/user/1/hypr/abc_1/.socket.sock".into()
            ))
        );
        assert_eq!(
            find(&[runtime, ("SWAYSOCK", "/run/user/1/sway.sock")]),
            Some(Compositor::Sway("/run/user/1/sway.sock".into()))
        );
        assert_eq!(find(&[runtime]), None);
    }

    #[test]
    fn hyprland_names_the_process_and_the_class() {
        let ask = |answer: &str| {
            let mut script = Script::new(answer);
            let found = ask_hyprland(&mut script);
            assert_eq!(script.asked, b"j/activewindow");
            found
        };
        let answer = r#"{"address": "0x1", "pid": 42, "class": "foot", "title": "My diary"}"#;
        let found = Some(window(42, Some("foot"), Some("0x1")));
        assert_eq!(ask(answer).expect("answer"), found);
        for address in ["", "0x", "42", "0x11112222333344445", "0x1;exec", "0x1\\\""] {
            let answer = format!(r#"{{"address": "{address}", "pid": 42, "class": ""}}"#);
            let found = ask(&answer).expect("answer");
            assert_eq!(found, Some(window(42, None, None)), "{address}");
        }
        let mut script = Script::new(b"{\"pid\": 42, \"class\": \"a\xff\"}");
        let found = ask_hyprland(&mut script).expect("a class that is not all text");
        assert_eq!(found, Some(window(42, Some("a\u{fffd}"), None)));
        assert_eq!(ask("{}\n").expect("answer"), None);
        for bad in ["", "unknown request", r#"{"pid": -1}"#, r#"{"class": "a"}"#] {
            assert!(ask(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sway_names_the_focused_window_of_its_tree() {
        let ask = |magic: &str, json: &str| {
            let length = u32::try_from(json.len()).expect("length");
            let head = [length, 4].map(u32::to_ne_bytes).concat();
            let mut script = Script::new([magic.as_bytes(), &head, json.as_bytes()].concat());
            let found = ask_sway(&mut script);
            let asked = [0u32, 4].map(u32::to_ne_bytes).concat();
            assert_eq!(script.asked, [b"i3-ipc", asked.as_slice()].concat());
            found
        };
        let tree = |inside: &str| {
            format!(
                r#"{{"type": "root", "focused": false, "nodes": [
                    {{"type": "con", "focused": false, "pid": 1, "app_id": "other", "nodes": []}},
                    {{"type": "workspace", "focused": false, "nodes": [], "floating_nodes": [{inside}]}}
                ]}}"#
            )
        };
        let native = r#"{"type": "con", "id": 7, "focused": true, "pid": 42, "app_id": "foot", "name": "My diary"}"#;
        let found = ask("i3-ipc", &tree(native)).expect("answer");
        assert_eq!(found, Some(window(42, Some("foot"), Some("7"))));
        let x11 = r#"{"type": "floating_con", "focused": true, "pid": 43, "app_id": null,
            "window_properties": {"class": "Steam", "title": "My diary"}}"#;
        let found = ask("i3-ipc", &tree(x11));
        assert_eq!(
            found.expect("answer"),
            Some(window(43, Some("Steam"), None))
        );
        for nothing in [r#"{"type": "workspace", "focused": true}"#, ""] {
            assert_eq!(ask("i3-ipc", &tree(nothing)).expect("answer"), None);
        }
        assert!(ask("i3-ipc", r#"{"type": "con", "focused": true}"#).is_err());
        assert!(ask("i3-ipx", &tree(native)).is_err());
        assert!(ask("i3-ipc", "no json").is_err());
    }

    #[test]
    fn a_compositor_is_asked_to_close_the_window_that_it_named() {
        let sway = |answer: &str| {
            let length = u32::try_from(answer.len()).expect("length");
            let head = [length, 0].map(u32::to_ne_bytes).concat();
            let mut script = Script::new([b"i3-ipc", head.as_slice(), answer.as_bytes()].concat());
            let done = close_in_sway(&mut script, "7");
            let command = b"[con_id=7] kill";
            let head = [15u32, 0].map(u32::to_ne_bytes).concat();
            assert_eq!(script.asked, [b"i3-ipc", head.as_slice(), command].concat());
            done
        };
        assert!(sway(r#"[{"success": true}]"#).is_ok());
        for bad in [
            r#"[{"success": false, "error": "No matching node."}]"#,
            r#"[{"success": true}, {"success": false}]"#,
            "[]",
            "{}",
        ] {
            assert!(sway(bad).is_err(), "{bad}");
        }

        for (answer, is_done) in [("ok", true), ("Window not found", false), ("", false)] {
            let mut script = Script::new(answer);
            let done = close_in_hyprland(&mut script, "closewindow address:0x1");
            assert_eq!(done.is_ok(), is_done, "{answer}");
            assert_eq!(script.asked, b"dispatch closewindow address:0x1");
        }
    }

    /// An event that lists the global `interface` as `name`.
    fn global(name: u32, interface: &str) -> Vec<u8> {
        let length = u32::try_from(interface.len() + 1).expect("length");
        let mut body = [name, length].map(u32::to_ne_bytes).concat();
        body.extend(interface.as_bytes());
        body.push(0);
        body.resize(body.len().next_multiple_of(4), 0);
        body.extend(9u32.to_ne_bytes());
        request(REGISTRY, 0, &body)
    }

    #[test]
    fn a_compositor_is_asked_to_say_when_nobody_is_there() {
        let listed = request(LISTED, 0, &7u32.to_ne_bytes());
        let answers = [
            global(1, "wl_compositor"),
            global(11, "wl_seat"),
            global(12, "wl_seat"),
            global(30, "ext_idle_notifier_v1"),
            listed.clone(),
        ];
        let mut script = Script::new(answers.concat());
        ask_for_idle(&mut script).expect("asked");
        let words: Vec<u32> = script
            .asked
            .chunks(4)
            .map(|word| u32_at(word, 0).expect("word"))
            .collect();
        let text = |text: &[u8]| -> Vec<u32> {
            let words = text.chunks(4);
            words.map(|word| u32_at(word, 0).expect("word")).collect()
        };
        let expected = [
            vec![1, 12 << 16 | 1, 2],
            vec![1, 12 << 16, 3],
            vec![2, 32 << 16, 11, 8],
            text(b"wl_seat\0"),
            vec![1, 4],
            vec![2, 48 << 16, 30, 21],
            text(b"ext_idle_notifier_v1\0\0\0\0"),
            vec![1, 5],
            vec![5, 20 << 16 | 1, 6, 300_000, 4],
        ];
        assert_eq!(words, expected.concat());

        for missing in [global(11, "wl_seat"), global(30, "ext_idle_notifier_v1")] {
            let mut script = Script::new([missing, listed.clone()].concat());
            assert!(ask_for_idle(&mut script).is_err());
        }
        assert!(ask_for_idle(&mut Script::new(global(11, "wl_seat"))).is_err());
    }

    #[test]
    fn changes_are_followed_until_the_compositor_hangs_up_or_refuses() {
        let events = [
            request(SEAT, 0, &3u32.to_ne_bytes()),
            request(NOTIFICATION, 0, &[]),
            request(DISPLAY, 1, &3u32.to_ne_bytes()),
            request(NOTIFICATION, 1, &[]),
        ];
        let mut stream = io::Cursor::new(events.concat());
        assert!(next_change(&mut stream).expect("idle"));
        assert!(!next_change(&mut stream).expect("in use"));
        assert!(next_change(&mut stream).is_err());
        let refused = [request(DISPLAY, 0, &[0; 12]), request(NOTIFICATION, 0, &[])];
        assert!(next_change(&mut io::Cursor::new(refused.concat())).is_err());
        let short = [NOTIFICATION, 4 << 16].map(u32::to_ne_bytes).concat();
        assert!(next_change(&mut io::Cursor::new(short)).is_err());
    }
}
