//! Samples of which app has the input focus, and whether anyone is using the device.
//!
//! Only the process name of the focused window is read, never its title or contents. On Linux this works
//! for an X11 session at `seat0` whose X server lets the daemon's user connect, for example after
//! `xhost +si:localuser:_vigil`. Anything else, including a Wayland session, counts as unknown.
//! Whether the session is idle is checked against the last input that the X server saw.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use vigil_core::AppId;

/// How often the foreground is sampled.
pub const USAGE_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// A session counts as idle or locked only if there was no input for this long.
const MIN_IDLE: Duration = Duration::from_mins(1);

/// What one sample found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundSample {
    /// The app with the input focus, if any has it, by the name of its process.
    pub app: Option<AppId>,
    /// The class that the focused window gives itself.
    pub window_class: Option<AppId>,
    /// Whether the session is idle or locked and gets no input, or nobody is signed in at the seat.
    pub idle: bool,
    /// Minutes that local time is ahead of UTC.
    pub utc_offset_min: i32,
}

/// Sample the foreground now. Returns `None` when it cannot be known. This runs commands and blocks.
#[must_use]
pub fn sample_foreground() -> Option<ForegroundSample> {
    let utc_offset_min = local_utc_offset()?;
    let nobody = |idle| ForegroundSample {
        app: None,
        window_class: None,
        idle,
        utc_offset_min,
    };
    let session = run(
        "loginctl",
        &["show-seat", "seat0", "-p", "ActiveSession", "--value"],
    )?;
    let session = session.trim();
    if session.is_empty() {
        return Some(nobody(true));
    }
    let properties = parse_properties(&run(
        "loginctl",
        &[
            "show-session",
            session,
            "-p",
            "Type",
            "-p",
            "Display",
            "-p",
            "Active",
            "-p",
            "IdleHint",
            "-p",
            "LockedHint",
        ],
    )?);
    let property = |key: &str| properties.get(key).map(String::as_str);
    if property("Active") == Some("no") {
        return Some(nobody(true));
    }
    if property("Type") != Some("x11") {
        return None;
    }
    let display = property("Display")?;
    let said_idle = property("IdleHint") == Some("yes") || property("LockedHint") == Some("yes");
    if said_idle && no_input_for_a_while(time_since_input(display))? {
        return Some(nobody(true));
    }
    let xprop = |args: &[&str]| {
        let mut full = vec!["-display", display];
        full.extend_from_slice(args);
        run("xprop", &full)
    };
    let window = parse_active_window(&xprop(&["-root", "_NET_ACTIVE_WINDOW"])?)?;
    if window == "0x0" {
        return Some(nobody(false));
    }
    let about = xprop(&["-id", &window, "_NET_WM_PID", "WM_CLASS"])?;
    let pid = about.lines().find_map(parse_window_pid)?;
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(ForegroundSample {
        app: Some(app_id_from_name(&comm)?),
        window_class: about.lines().find_map(parse_window_class),
        idle: false,
        utc_offset_min,
    })
}

/// Minutes that local time is ahead of UTC, or `None` if that cannot be known. This runs a command and blocks.
#[must_use]
pub fn local_utc_offset() -> Option<i32> {
    parse_utc_offset(&run("date", &["+%z"])?)
}

#[cfg(target_os = "linux")]
use crate::x_idle::time_since_input;

#[cfg(not(target_os = "linux"))]
const fn time_since_input(_display: &str) -> Option<Duration> {
    None
}

/// Whether a session that says it is idle or locked can be. `None` if the time since the last input is
/// unknown, because then nobody can tell.
fn no_input_for_a_while(since_input: Option<Duration>) -> Option<bool> {
    since_input.map(|since| since >= MIN_IDLE)
}

/// The standard output of a command that succeeded within a few seconds.
fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new("timeout")
        .arg("5")
        .arg(program)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
}

/// The offset that `date +%z` prints, such as `+0530`, in minutes, if a time zone can have it.
fn parse_utc_offset(text: &str) -> Option<i32> {
    let text = text.trim();
    let (sign, digits) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits[..2].parse().ok()?;
    let minutes: i32 = digits[2..].parse().ok()?;
    let offset = sign * (hours * 60 + minutes);
    (minutes < 60 && offset % 15 == 0 && (-720..=840).contains(&offset)).then_some(offset)
}

/// `Key=value` lines, as `loginctl show-session` prints them.
fn parse_properties(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// The window in `_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007`.
fn parse_active_window(text: &str) -> Option<String> {
    let id = text.trim().rsplit_once("# ")?.1.split(',').next()?.trim();
    let valid = id.strip_prefix("0x").is_some_and(|hex| {
        !hex.is_empty() && hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    });
    valid.then(|| id.to_owned())
}

/// The process in `_NET_WM_PID(CARDINAL) = 1234`.
fn parse_window_pid(text: &str) -> Option<u32> {
    text.trim()
        .strip_prefix("_NET_WM_PID")?
        .rsplit_once("= ")?
        .1
        .parse()
        .ok()
        .filter(|pid| *pid > 0)
}

/// The second name in `WM_CLASS(STRING) = "Navigator", "firefox"`, which is the class.
fn parse_window_class(text: &str) -> Option<AppId> {
    let names = text.trim().strip_prefix("WM_CLASS")?.split_once(" = ")?.1;
    let class = names.rsplit_once(", ")?.1;
    app_id_from_name(class.strip_prefix('"')?.strip_suffix('"')?)
}

/// An app ID made of a process name or a window class. Characters that an app ID cannot hold become `_`.
fn app_id_from_name(name: &str) -> Option<AppId> {
    let id: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_+!.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    AppId::try_from(id).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_utc_offset_is_one_that_a_time_zone_can_have() {
        for (text, offset) in [
            ("+0000\n", Some(0)),
            ("+0530", Some(330)),
            ("+0545", Some(345)),
            ("-0800", Some(-480)),
            ("+1400", Some(840)),
            ("-1200", Some(-720)),
            ("+1500", None),
            ("-1300", None),
            ("+0510", None),
            ("+0070", None),
            ("0100", None),
            ("+01:00", None),
            ("+01", None),
            ("", None),
            ("+-100", None),
        ] {
            assert_eq!(parse_utc_offset(text), offset, "{text}");
        }
    }

    #[test]
    fn session_properties_are_read() {
        let properties =
            parse_properties("Name=sam\nType=x11\nDisplay=:0\nIdleHint=no\nnonsense\n");
        assert_eq!(properties.get("Name").map(String::as_str), Some("sam"));
        assert_eq!(properties.get("Display").map(String::as_str), Some(":0"));
        assert_eq!(properties.len(), 4);
    }

    #[test]
    fn a_session_is_idle_only_without_input() {
        for (since_input, idle) in [
            (Some(0), Some(false)),
            (Some(59), Some(false)),
            (Some(60), Some(true)),
            (Some(3_600), Some(true)),
            (None, None),
        ] {
            let since_input = since_input.map(Duration::from_secs);
            assert_eq!(no_input_for_a_while(since_input), idle, "{since_input:?}");
        }
    }

    #[test]
    fn the_active_window_is_read_from_xprop() {
        for (text, window) in [
            (
                "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007\n",
                Some("0x3a00007"),
            ),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0", Some("0x0")),
            (
                "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1, 0x0",
                Some("0x1"),
            ),
            ("_NET_ACTIVE_WINDOW:  not found.", None),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x", None),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1; rm -rf", None),
            ("", None),
        ] {
            assert_eq!(parse_active_window(text).as_deref(), window, "{text}");
        }
    }

    #[test]
    fn the_process_of_a_window_is_read_from_xprop() {
        assert_eq!(
            parse_window_pid("_NET_WM_PID(CARDINAL) = 1234\n"),
            Some(1234)
        );
        assert_eq!(parse_window_pid("_NET_WM_PID(CARDINAL) = 0"), None);
        assert_eq!(parse_window_pid("_NET_WM_PID:  not found."), None);
        assert_eq!(parse_window_pid("_NET_WM_PID(CARDINAL) = -1"), None);
    }

    #[test]
    fn the_class_of_a_window_is_read_from_xprop() {
        for (text, class) in [
            (
                r#"WM_CLASS(STRING) = "Navigator", "firefox""#,
                Some("firefox"),
            ),
            (r#"WM_CLASS(UTF8_STRING) = "code", "Code""#, Some("Code")),
            (r#"WM_CLASS(STRING) = "a", "My App""#, Some("My_App")),
            (r#"WM_CLASS(STRING) = "alone""#, None),
            (r#"WM_CLASS(STRING) = "", """#, None),
            ("WM_CLASS:  not found.", None),
            ("_NET_WM_PID(CARDINAL) = 1234", None),
            ("", None),
        ] {
            let found = parse_window_class(text).map(|a| a.as_str().to_owned());
            assert_eq!(found.as_deref(), class, "{text}");
        }
        assert_eq!(parse_window_pid(r#"WM_CLASS(STRING) = "a", "b = 7""#), None);
    }

    #[test]
    fn a_process_name_becomes_an_app_id() {
        let id = |name: &str| app_id_from_name(name).map(|a| a.as_str().to_owned());
        assert_eq!(id("firefox\n").as_deref(), Some("firefox"));
        assert_eq!(id("Web Content").as_deref(), Some("Web_Content"));
        assert_eq!(id("kworker/0:1").as_deref(), Some("kworker_0_1"));
        assert_eq!(id("").as_deref(), None);
        assert_eq!(id("a..b").as_deref(), None);
    }
}
