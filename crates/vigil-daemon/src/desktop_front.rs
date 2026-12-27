//! What is in front in a session of KDE Plasma or GNOME.
//!
//! Neither tells other programs. Each can run a small script of ours inside itself, which calls
//! [`REPORT`] on the session bus every few seconds: `desktop/kwin-foreground.js` in `KWin`, which is loaded from here,
//! and the extension in `desktop/gnome`, which the user turns on. If the script is missing or stops, no call comes, and
//! the foreground is unknown.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use crate::session_bus::{Call, Method, SessionBus};
use crate::usage::{CLOSE_WINDOW, SessionFront};

/// What the scripts call, with a [`SessionFront`] as JSON. If the answer is [`CLOSE_WINDOW`], they ask the window that
/// they named to close.
pub const REPORT: Method<'static> = Method {
    service: "com.exokomodo.vigil.Foreground",
    path: "/com/exokomodo/vigil/Foreground",
    interface: "com.exokomodo.vigil.Foreground",
    member: "Report",
};

const KWIN_SCRIPT: &str = include_str!("../desktop/kwin-foreground.js");

/// The name of that script in `KWin`.
const KWIN_SCRIPT_NAME: &str = "vigil-foreground";

/// After this long without a call, the script is no longer there.
const SILENCE: Duration = Duration::from_secs(15);

/// A desktop that runs a script of ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desktop {
    /// KDE Plasma 6.
    Plasma,
    /// GNOME.
    Gnome,
}

impl Desktop {
    /// The desktop of the Wayland session whose environment `variable` reads, if it is one of these.
    #[must_use]
    pub fn find(variable: impl Fn(&str) -> Option<String>) -> Option<Self> {
        variable("WAYLAND_DISPLAY")?;
        variable("XDG_CURRENT_DESKTOP")?
            .split(':')
            .find_map(|name| match name {
                "KDE" => Some(Self::Plasma),
                "GNOME" => Some(Self::Gnome),
                _ => None,
            })
    }

    /// The name on the session bus of the process that runs the script.
    const fn bus_name(self) -> &'static str {
        match self {
            Self::Plasma => "org.kde.KWin",
            Self::Gnome => "org.gnome.Shell",
        }
    }
}

/// Hears what the script in the desktop says.
#[derive(Debug)]
pub struct DesktopWatch {
    desktop: Desktop,
    bus: SessionBus,
    /// Where `KWin` reads the script.
    script: PathBuf,
    /// Whether the log says already that the script is missing.
    warned: bool,
}

impl DesktopWatch {
    /// Start to listen in the session of `account` whose environment `variable` reads.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the session bus is missing or refuses, or the script for `KWin` cannot be written.
    pub fn start(
        desktop: Desktop,
        account: u32,
        variable: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Self> {
        let bus = SessionBus::connect(&variable, account, REPORT)?;
        let runtime = variable("XDG_RUNTIME_DIR")
            .ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR is not set"))?;
        let script = PathBuf::from(runtime).join("vigil-foreground.js");
        let mut watch = Self {
            desktop,
            bus,
            script,
            warned: false,
        };
        if desktop == Desktop::Plasma {
            std::fs::write(&watch.script, KWIN_SCRIPT)?;
            watch.load_or_warn();
        }
        Ok(watch)
    }

    /// What the script says next, or `None` if it says nothing for a while. What cannot be read is unknown. The call
    /// has to be answered with [`Self::answer`].
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] once the session bus has hung up, or another program like this one has taken over.
    pub fn hear(&mut self) -> io::Result<Option<(SessionFront, Call)>> {
        self.hear_within(SILENCE)
    }

    /// Answer the `call` of the script. `close` is whether to ask the window that it named to close.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the session bus has hung up.
    pub fn answer(&mut self, call: &Call, close: bool) -> io::Result<()> {
        self.bus.answer(call, if close { CLOSE_WINDOW } else { "" })
    }

    fn hear_within(&mut self, silence: Duration) -> io::Result<Option<(SessionFront, Call)>> {
        let Some(call) = self.bus.next_call(silence)? else {
            if self.desktop == Desktop::Plasma {
                self.load_or_warn();
            } else {
                self.warn("the Vigil extension of GNOME Shell says nothing. Is it turned on?");
            }
            return Ok(None);
        };
        // Any program of the session can call. Only the desktop itself knows.
        if !self.bus.has_name(&call.sender, self.desktop.bus_name())? {
            self.answer(&call, false)?;
            return Ok(None);
        }
        self.warned = false;
        let json = call.text.as_deref();
        let front = json.and_then(|json| serde_json::from_str(json).ok());
        Ok(Some((front.unwrap_or(SessionFront::Unknown), call)))
    }

    fn load_or_warn(&mut self) {
        if let Err(err) = self.load_into_kwin() {
            self.warn(&format!("KWin does not run the script of Vigil: {err}"));
        }
    }

    /// Once, and not after every silence.
    fn warn(&mut self, why: &str) {
        if !self.warned {
            tracing::warn!("the foreground is unknown: {why}");
        }
        self.warned = true;
    }

    fn load_into_kwin(&mut self) -> io::Result<()> {
        let method = |member| Method {
            service: Desktop::Plasma.bus_name(),
            path: "/Scripting",
            interface: "org.kde.kwin.Scripting",
            member,
        };
        let script = self.script.to_str();
        let script = script.ok_or_else(|| io::Error::other("the path is not UTF-8"))?;
        // An earlier one may be older than this program.
        self.bus.ask(&method("unloadScript"), &[KWIN_SCRIPT_NAME])?;
        let arguments = [script, KWIN_SCRIPT_NAME];
        let id = self.bus.ask(&method("loadScript"), &arguments)?;
        // KWin says -1 if it did not load the script.
        if id.is_none_or(|id| id > i32::MAX.unsigned_abs()) {
            return Err(io::Error::other("KWin did not load it"));
        }
        self.bus.ask(&method("start"), &[]).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_bus::testing::{Peer, connected};

    fn watch(desktop: Desktop) -> (DesktopWatch, Peer) {
        let (bus, peer) = connected(REPORT);
        let script = PathBuf::from("/run/user/1000/vigil-foreground.js");
        let watch = DesktopWatch {
            desktop,
            bus,
            script,
            warned: false,
        };
        (watch, peer)
    }

    /// What is made of `text` from the connection `:1.7`, while `owner` has the name of the desktop. Only the desktop is
    /// told to close a window.
    fn heard(desktop: Desktop, text: &str, owner: Option<&str>) -> Option<SessionFront> {
        let (mut watch, mut peer) = watch(desktop);
        peer.call(":1.7", &REPORT, text);
        let next = std::thread::spawn(move || {
            let (front, call) = watch.hear().expect("bus")?;
            watch.answer(&call, true).expect("bus");
            Some(front)
        });
        let (serial, member, names) = peer.asked();
        assert_eq!(member, "GetNameOwner");
        assert_eq!(names, [desktop.bus_name()]);
        match owner {
            Some(owner) => peer.answer(serial, owner),
            None => peer.refuse(serial),
        }
        let heard = next.join().expect("thread");
        let answer = if heard.is_some() { "close" } else { "" };
        assert_eq!(peer.answered(), (Some(answer.to_owned()), Some(77)));
        heard
    }

    #[test]
    fn the_desktop_is_found_by_its_name() {
        let find = |name: Option<&str>, display: Option<&str>| {
            Desktop::find(|variable| {
                let found = match variable {
                    "XDG_CURRENT_DESKTOP" => name,
                    "WAYLAND_DISPLAY" => display,
                    _ => None,
                };
                found.map(str::to_owned)
            })
        };
        let display = Some("wayland-0");
        assert_eq!(find(Some("KDE"), display), Some(Desktop::Plasma));
        assert_eq!(find(Some("GNOME"), display), Some(Desktop::Gnome));
        assert_eq!(find(Some("ubuntu:GNOME"), display), Some(Desktop::Gnome));
        assert_eq!(find(Some("COSMIC"), display), None);
        assert_eq!(find(None, display), None);
        assert_eq!(find(Some("KDE"), None), None, "a session of X11");
    }

    #[test]
    fn what_the_scripts_say_is_read() {
        // The same texts as in desktop/tests/foreground.test.mjs.
        let window = |pid, class: Option<&str>| SessionFront::Window {
            pid,
            class: class.map(str::to_owned),
        };
        for (text, front) in [
            (
                r#"{"window":{"pid":42,"class":"org.kde.kate"}}"#,
                window(42, Some("org.kde.kate")),
            ),
            (r#"{"window":{"pid":43,"class":null}}"#, window(43, None)),
            (r#""nothing""#, SessionFront::Nothing),
            (r#""idle""#, SessionFront::Idle),
            (r#""unknown""#, SessionFront::Unknown),
        ] {
            assert_eq!(heard(Desktop::Gnome, text, Some(":1.7")), Some(front));
        }
    }

    #[test]
    fn nonsense_from_the_desktop_is_unknown() {
        for text in [
            "",
            "idle",
            "{}",
            "null",
            r#"{"window":{}}"#,
            r#"{"window":{"pid":-1,"class":null}}"#,
            r#"{"window":{"pid":"42","class":null}}"#,
            r#""idle" "idle""#,
        ] {
            let heard = heard(Desktop::Plasma, text, Some(":1.7"));
            assert_eq!(heard, Some(SessionFront::Unknown), "{text}");
        }
    }

    #[test]
    fn only_the_desktop_itself_is_heard() {
        assert_eq!(heard(Desktop::Gnome, r#""idle""#, Some(":1.8")), None);
        assert_eq!(heard(Desktop::Plasma, r#""nothing""#, None), None);
    }

    #[test]
    fn a_silent_extension_says_nothing_and_not_idle() {
        let (mut watch, _peer) = watch(Desktop::Gnome);
        let next = watch.hear_within(Duration::from_millis(20));
        assert_eq!(next.expect("bus"), None);
    }

    #[test]
    fn a_silent_script_is_loaded_into_kwin_again() {
        for id in [3, u32::MAX] {
            let (mut watch, mut peer) = watch(Desktop::Plasma);
            let next = std::thread::spawn(move || {
                let next = watch.hear_within(Duration::from_millis(20));
                (next.expect("bus"), watch)
            });
            let (serial, member, texts) = peer.asked();
            assert_eq!(member, "unloadScript");
            assert_eq!(texts, ["vigil-foreground"]);
            peer.answer_number(serial, 0);
            let (serial, member, texts) = peer.asked();
            assert_eq!(member, "loadScript");
            let script = "/run/user/1000/vigil-foreground.js";
            assert_eq!(texts, [script, "vigil-foreground"]);
            peer.answer_number(serial, id);
            if id == 3 {
                let (serial, member, texts) = peer.asked();
                assert_eq!((member.as_str(), texts.len()), ("start", 0));
                peer.answer_number(serial, 0);
            }
            // A refusal is no reason to stop. It is tried again after the next silence.
            assert_eq!(next.join().expect("thread").0, None);
        }
    }

    #[test]
    fn the_script_calls_what_is_served_here() {
        for script in [KWIN_SCRIPT, include_str!("../desktop/gnome/extension.js")] {
            for name in [REPORT.service, REPORT.path, REPORT.interface, REPORT.member] {
                assert!(script.contains(name), "{name}");
            }
        }
    }
}
