//! Samples of which app has the input focus, and whether anyone is using the device.
//!
//! Only the process of the focused window is read, never its title or contents: the name of the process, or
//! the ID of its Flatpak app. On Linux this works for an X11 session at `seat0` whose X server lets the
//! daemon's user connect, for example after `xhost +si:localuser:_vigil`. Anything else, including a Wayland
//! session, counts as unknown.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use vigil_core::AppId;

/// How often the foreground is sampled.
pub const USAGE_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// What one sample found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundSample {
    /// The app with the input focus, if any has it.
    pub app: Option<AppId>,
    /// Whether the session is idle or locked, or nobody is signed in at the seat.
    pub idle: bool,
    /// Minutes that local time is ahead of UTC.
    pub utc_offset_min: i32,
}

/// Sample the foreground now. Returns `None` when it cannot be known. This runs commands and blocks.
#[must_use]
pub fn sample_foreground() -> Option<ForegroundSample> {
    let utc_offset_min = parse_utc_offset(&run("date", &["+%z"])?)?;
    let nobody = |idle| ForegroundSample {
        app: None,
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
    if property("Active") == Some("no")
        || property("IdleHint") == Some("yes")
        || property("LockedHint") == Some("yes")
    {
        return Some(nobody(true));
    }
    if property("Type") != Some("x11") {
        return None;
    }
    let display = property("Display")?;
    let xprop = |args: &[&str]| {
        let mut full = vec!["-display", display];
        full.extend_from_slice(args);
        run("xprop", &full)
    };
    let window = parse_active_window(&xprop(&["-root", "_NET_ACTIVE_WINDOW"])?)?;
    if window == "0x0" {
        return Some(nobody(false));
    }
    let pid = parse_window_pid(&xprop(&["-id", &window, "_NET_WM_PID"])?)?;
    let app = app_of_window(Path::new("/proc"), pid, || {
        xprop(&["-id", &window, "WM_CLASS"])
    })?;
    Some(ForegroundSample {
        app: Some(app),
        idle: false,
        utc_offset_min,
    })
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
        .rsplit_once("= ")?
        .1
        .parse()
        .ok()
        .filter(|pid| *pid > 0)
}

/// The app behind a window that says it belongs to process `pid`. `window_class` prints its `WM_CLASS`.
///
/// A Flatpak app has process IDs of its own and puts one of those on its windows, where it is usually the
/// ID of a kernel thread outside. A kernel thread has no windows, so the process is then looked for in the
/// Flatpak apps. The window class only tells apart several apps with the same process ID, and `None` is
/// returned if it cannot.
fn app_of_window(
    proc_dir: &Path,
    pid: u32,
    window_class: impl FnOnce() -> Option<String>,
) -> Option<AppId> {
    let process = proc_dir.join(pid.to_string());
    let runs_a_program = std::fs::read_to_string(process.join("status"))
        .is_ok_and(|status| status.lines().any(|line| line.starts_with("VmSize:")));
    if runs_a_program {
        return flatpak_app(&process).or_else(|| {
            app_id_from_process_name(&std::fs::read_to_string(process.join("comm")).ok()?)
        });
    }
    let candidates: BTreeSet<String> = std::fs::read_dir(proc_dir)
        .ok()?
        .flatten()
        .filter(|entry| {
            std::fs::read_to_string(entry.path().join("status"))
                .is_ok_and(|status| sandboxed_pid(&status) == Some(pid))
        })
        .filter_map(|entry| flatpak_app(&entry.path()))
        .map(String::from)
        .collect();
    let mut found: Vec<String> = candidates.into_iter().collect();
    if found.len() > 1 {
        let class = window_class()?;
        found.retain(|id| class_names_app(&class, id));
    }
    let id = found.pop().filter(|_| found.is_empty())?;
    AppId::try_from(id).ok()
}

/// The process ID that a process in a PID namespace of its own sees, from `/proc/<pid>/status`.
fn sandboxed_pid(status: &str) -> Option<u32> {
    let ids = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
    ids.split_whitespace().skip(1).last()?.parse().ok()
}

/// The ID of the Flatpak app that a process belongs to, from the systemd scope that Flatpak starts it in.
fn flatpak_app(process: &Path) -> Option<AppId> {
    let cgroup = std::fs::read_to_string(process.join("cgroup")).ok()?;
    let id = cgroup.lines().find_map(|line| {
        let scope = line.rsplit('/').next()?.strip_prefix("app-flatpak-")?;
        Some(scope.strip_suffix(".scope")?.rsplit_once('-')?.0)
    })?;
    AppId::try_from(id.replace(r"\x2d", "-")).ok()
}

/// Whether `WM_CLASS(STRING) = "freetube", "FreeTube"` has the ID of an app, or the last part of it.
fn class_names_app(class: &str, app_id: &str) -> bool {
    let short = app_id.rsplit('.').next().unwrap_or(app_id);
    class
        .split('"')
        .skip(1)
        .step_by(2)
        .any(|name| name.eq_ignore_ascii_case(app_id) || name.eq_ignore_ascii_case(short))
}

/// An app ID made of a process name. Characters that an app ID cannot hold become `_`.
fn app_id_from_process_name(name: &str) -> Option<AppId> {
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

    /// A `/proc` with kernel thread 2, a browser, and three Flatpak apps that each see themselves as 2 or 7.
    fn proc_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let add = |pid: &str, comm: &str, status: &str, scope: &str| {
            let process = dir.path().join(pid);
            std::fs::create_dir(&process).expect("process");
            let user = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
            for (file, text) in [
                ("comm", format!("{comm}\n")),
                ("status", format!("Name:\t{comm}\n{status}\n")),
                ("cgroup", format!("{user}/{scope}\n")),
            ] {
                std::fs::write(process.join(file), text).expect("file");
            }
        };
        let program = |ids: &str| format!("NSpid:\t{ids}\nVmSize:\t  100 kB");
        add("2", "kthreadd", "NSpid:\t2", "");
        add("900", "firefox", &program("900"), "app-firefox-900.scope");
        add(
            "1200",
            "freetube",
            &program("1200\t2"),
            "app-flatpak-io.freetubeapp.FreeTube-1190.scope",
        );
        add(
            "1300",
            "dev.geopjr.Tuba",
            &program("1300\t2"),
            "app-flatpak-dev.geopjr.Tuba-1290.scope",
        );
        add(
            "1400",
            "jellyfinmediapl",
            &program("1400\t7"),
            r"app-flatpak-com.github.iwalton3.jellyfin\x2dmedia\x2dplayer-1390.scope",
        );
        dir
    }

    #[test]
    fn a_window_of_a_flatpak_app_is_found_by_the_process_id_in_its_sandbox() {
        let dir = proc_dir();
        let app = |pid, class: Option<&str>| {
            app_of_window(dir.path(), pid, || class.map(str::to_owned)).map(String::from)
        };
        assert_eq!(app(900, None).as_deref(), Some("firefox"));
        let jellyfin = Some("com.github.iwalton3.jellyfin-media-player");
        assert_eq!(app(7, None).as_deref(), jellyfin);
        assert_eq!(
            app(1400, None).as_deref(),
            jellyfin,
            "an X server may translate the process ID"
        );
        let freetube = r#"WM_CLASS(STRING) = "freetube", "FreeTube""#;
        assert_eq!(
            app(2, Some(freetube)).as_deref(),
            Some("io.freetubeapp.FreeTube")
        );
        let tuba = r#"WM_CLASS(STRING) = "dev.geopjr.Tuba", "dev.geopjr.Tuba""#;
        assert_eq!(app(2, Some(tuba)).as_deref(), Some("dev.geopjr.Tuba"));
    }

    #[test]
    fn a_window_whose_app_cannot_be_told_is_unknown_and_never_a_kernel_thread() {
        let dir = proc_dir();
        let app =
            |pid, class: Option<&str>| app_of_window(dir.path(), pid, || class.map(str::to_owned));
        assert_eq!(app(2, None), None);
        assert_eq!(app(2, Some("WM_CLASS:  not found.")), None);
        assert_eq!(app(2, Some(r#"WM_CLASS(STRING) = "x", "Other""#)), None);
        assert_eq!(app(55, None), None);
    }

    #[test]
    fn a_process_name_becomes_an_app_id() {
        let id = |name: &str| app_id_from_process_name(name).map(|a| a.as_str().to_owned());
        assert_eq!(id("firefox\n").as_deref(), Some("firefox"));
        assert_eq!(id("Web Content").as_deref(), Some("Web_Content"));
        assert_eq!(id("kworker/0:1").as_deref(), Some("kworker_0_1"));
        assert_eq!(id("").as_deref(), None);
        assert_eq!(id("a..b").as_deref(), None);
    }
}
