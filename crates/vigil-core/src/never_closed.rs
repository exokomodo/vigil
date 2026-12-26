//! Programs that Vigil must never close, whatever a limit names.
//!
//! Without them a person loses their whole session and everything open in it, or cannot sign in or unlock the screen.
//! So a wrong name in a limit must not reach them. Nothing closes apps yet (#262).

use crate::sensitive_apps::BASELINE_LOCK_SCREEN_APPS;

/// Longest process name that Linux keeps in `/proc/<pid>/comm`, in bytes. A longer one is cut there.
const LINUX_PROCESS_NAME_LEN: usize = 15;

/// Desktops, window managers and what draws for them.
const DESKTOPS: &[&str] = &[
    "awesome",
    "bspwm",
    "budgie-wm",
    "cinnamon",
    "cosmic-comp",
    "cosmic-panel",
    "cosmic-session",
    "dwm",
    "enlightenment",
    "fluxbox",
    "gala",
    "gnome-shell",
    "herbstluftwm",
    "hyprland",
    "i3",
    "icewm",
    "kwin_wayland",
    "kwin_wayland_wrapper",
    "kwin_x11",
    "labwc",
    "marco",
    "metacity",
    "muffin",
    "mutter",
    "mutter-x11-frames",
    "niri",
    "openbox",
    "phoc",
    "phosh",
    "plasmashell",
    "qtile",
    "river",
    "sway",
    "wayfire",
    "weston",
    "xfdesktop",
    "xfwm4",
    "xmonad",
    "xorg",
    "xwayland",
    "xwayland-satellite",
];

/// What starts a session and keeps it running.
const SESSION_MANAGERS: &[&str] = &[
    "(sd-pam)",
    "cinnamon-session",
    "cinnamon-session-binary",
    "dbus-broker",
    "dbus-broker-launch",
    "dbus-daemon",
    "dbus-run-session",
    "gnome-session",
    "gnome-session-binary",
    "gnome-session-ctl",
    "gnome-session-service",
    "init",
    "ksmserver",
    "lxqt-session",
    "lxsession",
    "mate-session",
    "plasma_session",
    "start-hyprland",
    "startplasma-wayland",
    "startplasma-x11",
    "startx",
    "systemd",
    "uwsm",
    "xdg-desktop-portal",
    "xfce4-session",
    "xinit",
];

/// Sign-in screens, and lock screens beside [`BASELINE_LOCK_SCREEN_APPS`].
const SIGN_IN_AND_LOCK: &[&str] = &[
    "agetty",
    "gdm",
    "gdm-session-worker",
    "gdm-wayland-session",
    "gdm-x-session",
    "greetd",
    "gtklock",
    "i3lock",
    "kscreenlocker_greet",
    "light-locker",
    "lightdm",
    "login",
    "physlock",
    "sddm",
    "sddm-greeter",
    "sddm-greeter-qt6",
    "sddm-helper",
    "slock",
    "sshd",
    "vlock",
    "waylock",
    "xscreensaver",
    "xsecurelock",
];

/// Vigil's own programs.
const VIGIL: &[&str] = &["vigil-browser-helper", "vigil-daemon"];

/// Whether the program with this process name must never be closed.
///
/// `process_name` is the whole name or what Linux keeps of it. Upper and lower case are the same. The name has to
/// match exactly, so that an app is not spared because its name contains one of these. A name that is empty was not
/// read, and what is unknown is never closed.
///
/// A program chooses its own name, so this protects against mistakes and proves nothing about the program.
#[must_use]
pub fn is_never_closed(process_name: &str) -> bool {
    let name = process_name.trim().to_ascii_lowercase();
    let lists = [
        DESKTOPS,
        SESSION_MANAGERS,
        SIGN_IN_AND_LOCK,
        BASELINE_LOCK_SCREEN_APPS,
        VIGIL,
    ];
    name.is_empty()
        || lists
            .into_iter()
            .flatten()
            .any(|&listed| name == listed || Some(name.as_str()) == cut_by_linux(listed))
}

/// What Linux keeps of a name that is too long for it.
fn cut_by_linux(name: &str) -> Option<&str> {
    (name.len() > LINUX_PROCESS_NAME_LEN)
        .then(|| name.get(..LINUX_PROCESS_NAME_LEN))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_its_sign_in_and_its_lock_screen_are_never_closed() {
        for name in [
            "gnome-shell",
            "Hyprland",
            " sway ",
            "Xorg",
            "systemd",
            "swaylock",
            "hyprlock",
            "sddm",
            "vigil-daemon",
        ] {
            assert!(is_never_closed(name), "{name}");
        }
    }

    #[test]
    fn a_name_that_linux_cut_is_recognised() {
        for (whole, cut) in [
            ("gnome-session-binary", "gnome-session-b"),
            ("xdg-desktop-portal", "xdg-desktop-por"),
            ("kscreenlocker_greet", "kscreenlocker_g"),
            ("gnome-screensaver", "gnome-screensav"),
        ] {
            assert!(is_never_closed(whole), "{whole}");
            assert!(is_never_closed(cut), "{cut}");
            assert!(!is_never_closed(&cut[..14]), "{cut}");
        }
    }

    #[test]
    fn a_name_that_was_not_read_is_never_closed() {
        assert!(is_never_closed(""));
        assert!(is_never_closed("  "));
    }

    #[test]
    fn an_ordinary_app_is_not_spared_for_a_similar_name() {
        for name in [
            "steam",
            "firefox",
            "swayimg",
            "i3-game",
            "my-sway",
            "gnome-shell-game",
            "loginquest",
        ] {
            assert!(!is_never_closed(name), "{name}");
        }
    }

    #[test]
    fn the_lists_are_written_as_they_are_compared() {
        for list in [DESKTOPS, SESSION_MANAGERS, SIGN_IN_AND_LOCK, VIGIL] {
            assert!(list.is_sorted(), "{list:?}");
            assert!(list.iter().all(|name| *name == name.to_ascii_lowercase()));
        }
    }
}
