//! Programs that Vigil must never close, whatever a limit names.
//!
//! Without them a person loses their whole session and everything open in it, cannot sign in or unlock the screen, or
//! cannot use the computer at all because their screen reader is gone. So a wrong name in a limit must not reach them.

use crate::sensitive_apps::BASELINE_LOCK_SCREEN_APPS;

/// Longest process name that Linux keeps in `/proc/<pid>/comm`, in bytes. A longer one is cut there.
const LINUX_PROCESS_NAME_LEN: usize = 15;

/// Desktops, window managers and what draws for them.
const DESKTOPS: &[&str] = &[
    "awesome",
    "bspwm",
    "budgie-panel",
    "budgie-wm",
    "cage",
    "cinnamon",
    "cosmic-comp",
    "cosmic-panel",
    "cosmic-session",
    "dwm",
    "enlightenment",
    "fluxbox",
    "gala",
    "gamescope",
    "gamescope-wl",
    "gnome-shell",
    "herbstluftwm",
    "hyprland",
    "i3",
    "icewm",
    "kwin_wayland",
    "kwin_wayland_wrapper",
    "kwin_x11",
    "labwc",
    "lxqt-panel",
    "marco",
    "mate-panel",
    "metacity",
    "muffin",
    "mutter",
    "mutter-x11-frames",
    "nemo-desktop",
    "niri",
    "openbox",
    "phoc",
    "phosh",
    "plasmashell",
    "qs",
    "qtile",
    "quickshell",
    "river",
    "sway",
    "waybar",
    "wayfire",
    "weston",
    "xfce4-panel",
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
    "cinnamon-screensaver",
    "cosmic-greeter",
    "gdm",
    "gdm-session-worker",
    "gdm-wayland-session",
    "gdm-x-session",
    "greetd",
    "gtklock",
    "i3lock",
    "kscreenlocker_greet",
    "lemurs",
    "light-locker",
    "lightdm",
    "login",
    "ly",
    "ly-dm",
    "mate-screensaver",
    "mate-screensaver-dialog",
    "physlock",
    "plasma-login-greeter",
    "plasmalogin",
    "plasmalogin-greeter",
    "plasmalogin-helper",
    "sddm",
    "sddm-greeter",
    "sddm-greeter-qt6",
    "sddm-helper",
    "slock",
    "sshd",
    "vlock",
    "waylock",
    "xfce4-screensaver",
    "xfce4-screensaver-dialog",
    "xscreensaver",
    "xsecurelock",
];

/// Screen readers, magnifiers, braille displays and other programs without which somebody cannot use the computer, and
/// the programs that others type with.
const ASSISTIVE_AND_INPUT: &[&str] = &[
    "at-spi-bus-launcher",
    "at-spi2-registryd",
    "brltty",
    "espeakup",
    "fcitx5",
    "ibus-daemon",
    "ibus-ui-gtk3",
    "ibus-wayland",
    "ibus-x11",
    "kmag",
    "kmousetool",
    "onboard",
    "orca",
    "plasma-keyboard",
    "speech-dispatcher",
    "squeekboard",
    "wvkbd-deskintl",
    "wvkbd-mobintl",
    "xbrlapi",
];

/// What asks for passwords and keeps them.
const PASSWORD_PROMPTS: &[&str] = &[
    "budgie-polkit-dialog",
    "gcr-prompter",
    "gnome-keyring-daemon",
    "hyprpolkitagent",
    "ksecretd",
    "ksshaskpass",
    "kwalletd5",
    "kwalletd6",
    "lxqt-openssh-askpass",
    "lxqt-policykit-agent",
    "pinentry",
    "pinentry-curses",
    "pinentry-gnome3",
    "pinentry-gtk",
    "pinentry-gtk-2",
    "pinentry-qt",
    "pinentry-tty",
    "polkit-gnome-authentication-agent-1",
    "polkit-kde-authentication-agent-1",
    "polkit-mate-authentication-agent-1",
    "ssh-askpass",
    "x11-ssh-askpass",
];

/// Terminals. Whatever runs in one ends with it, and that can be an update of the system.
const TERMINALS: &[&str] = &[
    "alacritty",
    "contour",
    "cool-retro-term",
    "cosmic-term",
    "deepin-terminal",
    "foot",
    "footclient",
    "ghostty",
    "gnome-terminal",
    "gnome-terminal-server",
    "guake",
    "kgx",
    "kitty",
    "kmscon",
    "konsole",
    "lxterminal",
    "mate-terminal",
    "ptyxis",
    "ptyxis-agent",
    "qterminal",
    "rio",
    "sakura",
    "st",
    "terminator",
    "terminology",
    "tilda",
    "tilix",
    "urxvt",
    "urxvtd",
    "wezterm",
    "wezterm-gui",
    "wezterm-mux-server",
    "xfce4-terminal",
    "xterm",
    "yakuake",
];

/// Vigil's own programs.
const VIGIL: &[&str] = &["vigil-browser-helper", "vigil-closer", "vigil-daemon"];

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
        ASSISTIVE_AND_INPUT,
        PASSWORD_PROMPTS,
        TERMINALS,
        VIGIL,
    ];
    name.is_empty()
        || lists
            .into_iter()
            .flatten()
            .any(|&listed| is_name_of(&name, listed))
}

/// Whether `name`, in lowercase, is `listed`, or what NixOS makes or Linux keeps of it.
pub(crate) fn is_name_of(name: &str, listed: &str) -> bool {
    is_kept_from(name, listed) || is_kept_from(name, &wrapped_by_nixos(listed))
}

/// Whether `name` is `listed`, or what Linux keeps of it.
fn is_kept_from(name: &str, listed: &str) -> bool {
    name == listed || Some(name) == cut_by_linux(listed)
}

/// NixOS puts a script in the place of many programs and starts the program itself under this name.
fn wrapped_by_nixos(name: &str) -> String {
    format!(".{name}-wrapped")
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
            "vigil-closer",
        ] {
            assert!(is_never_closed(name), "{name}");
        }
    }

    #[test]
    fn what_somebody_needs_to_use_the_computer_is_never_closed() {
        for name in [
            "orca",
            "speech-dispatcher",
            "at-spi2-registryd",
            "brltty",
            "fcitx5",
            "pinentry-gnome3",
            "polkit-kde-authentication-agent-1",
        ] {
            assert!(is_never_closed(name), "{name}");
        }
    }

    #[test]
    fn a_terminal_is_never_closed() {
        for name in [
            "kitty",
            "foot",
            "konsole",
            "gnome-terminal-server",
            "gnome-terminal-",
            "xterm",
        ] {
            assert!(is_never_closed(name), "{name}");
        }
    }

    #[test]
    fn a_name_that_nixos_wrapped_is_recognised() {
        for name in [
            ".Hyprland-wrapped",
            ".Hyprland-wrapp",
            ".gnome-shell-wr",
            ".kscreenlocker_",
            ".orca-wrapped",
        ] {
            assert!(is_never_closed(name), "{name}");
        }
        for name in [
            ".firefox-wrapped",
            ".steam-wrapped",
            ".sway",
            "sway-wrapped",
        ] {
            assert!(!is_never_closed(name), "{name}");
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
        for list in [
            DESKTOPS,
            SESSION_MANAGERS,
            SIGN_IN_AND_LOCK,
            ASSISTIVE_AND_INPUT,
            PASSWORD_PROMPTS,
            TERMINALS,
            VIGIL,
        ] {
            assert!(list.is_sorted(), "{list:?}");
            assert!(list.iter().all(|name| *name == name.to_ascii_lowercase()));
        }
    }
}
