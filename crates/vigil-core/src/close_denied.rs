//! Closing the apps that `apps.deny` names on computers: which names a policy may turn that on for, and which apps take
//! others with them.
//!
//! An ally turns it on with `apps.close_denied`, so that rules signed before it change nothing. The Linux daemon
//! follows it.

use crate::known_browsers::is_closed_in_strict;
use crate::never_closed::{is_name_of, is_never_closed};
use crate::policy::AppsConfig;
use crate::process_names::AppNames;
use crate::usage::{AppCategory, AppId};
use crate::usage_collect::categorize_app;

/// What runs programs that other people wrote: interpreters, shells, runtimes and sandboxes. Many programs have one of
/// these names, so closing it reaches far more than the app that somebody meant.
///
/// Without version numbers, because [`is_shared_name`] leaves them out.
const SHARED_NAMES: &[&str] = &[
    "bash",
    "beam.smp",
    "bun",
    "busybox",
    "bwrap",
    "cscript",
    "dash",
    "deno",
    "dotnet",
    "electron",
    "fish",
    "flatpak",
    "gjs",
    "gjs-console",
    "guile",
    "java",
    "javaw",
    "ksh",
    "lua",
    "luajit",
    "mono",
    "mono-sgen",
    "node",
    "nodejs",
    "nw",
    "perl",
    "php",
    "powershell",
    "pwsh",
    "pypy",
    "python",
    "pythonw",
    "qml",
    "qmlscene",
    "ruby",
    "rundll",
    "sh",
    "snap",
    "tclsh",
    "wine",
    "wine-preloader",
    "wine64-preloader",
    "wish",
    "wscript",
    "zsh",
];

/// Programs from which other programs are started, and which take those with them.
const LAUNCHERS: &[&str] = &[
    "bottles",
    "cartridges",
    "com.heroicgameslauncher.hgl",
    "com.usebottles.bottles",
    "com.valvesoftware.steam",
    "epicgameslauncher",
    "gamehub",
    "heroic",
    "itch",
    "lutris",
    "minecraft-launcher",
    "minigalaxy",
    "net.lutris.lutris",
    "playnite",
    "prismlauncher",
    "retroarch",
    "steam",
];

/// Why nobody should sign that denied apps are closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CloseDeniedError {
    /// Many programs have the name.
    #[error(
        "many programs run under the name '{0}', so all of them would be closed. Take it out of apps.deny and name the \
         program itself, if it has a name of its own, or leave out close_denied"
    )]
    SharedName(String),
    /// Vigil never closes the program.
    #[error(
        "Vigil never closes '{0}', because a person could lose their session or their work, or could not use the \
         computer. Take it out of apps.deny, or leave out close_denied"
    )]
    NeverClosed(String),
}

/// Whether many programs run under this name, so that it does not say which one is meant.
///
/// Upper and lower case are the same, and a version at the end makes no difference: `python3.13` is `python`.
#[must_use]
pub fn is_shared_name(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let without_version = name.trim_end_matches(|c: char| c.is_ascii_digit() || ".-_".contains(c));
    SHARED_NAMES
        .iter()
        .any(|shared| is_name_of(name, shared) || without_version == *shared)
}

/// Check that `apps` can close what it denies, before it is signed or published. Without `close_denied`, every name is
/// accepted, as before.
///
/// A device does not refuse a signed policy for this.
///
/// # Errors
///
/// Returns [`CloseDeniedError`] for the first name in `apps.deny` that must not be closed.
pub fn check_close_denied(apps: &AppsConfig) -> Result<(), CloseDeniedError> {
    for name in names_to_close(apps) {
        let shown = || name.escape_debug().to_string();
        if is_never_closed(name) {
            return Err(CloseDeniedError::NeverClosed(shown()));
        }
        if is_shared_name(name) {
            return Err(CloseDeniedError::SharedName(shown()));
        }
    }
    Ok(())
}

/// Whether a Linux computer has to close `app` because `apps` denies it by name. The one rule for that, whatever looks
/// at it.
///
/// It is false for a name that must not be closed, also if a signed policy asks for it. [`check_close_denied`] says that
/// there is one.
#[must_use]
pub fn closes_denied_app(apps: &AppsConfig, app: &str) -> bool {
    denied_name_to_close(apps, app).is_some()
}

/// The name in `apps.deny` for which a Linux computer has to close `app`, as the ally wrote it.
///
/// Linux can cut the names of two programs to the same one. If the other is a program that is never closed, this still
/// has the name, and whoever closes the process refuses it. So the ally hears that the app stays open.
#[must_use]
pub fn denied_name_to_close<'a>(apps: &'a AppsConfig, app: &str) -> Option<&'a str> {
    let app = app.trim();
    let may_close = |name: &&str| !is_never_closed(name) && !is_shared_name(name);
    let meant = |name: &&str| AppNames::LinuxProcesses.means(name, app);
    let mut names = names_to_close(apps).filter(may_close).filter(meant);
    let first = names.next().filter(|_| !is_shared_name(app))?;
    // One that is written out counts before one that Linux cuts.
    Some(
        names
            .find(|name| *name == app && first != app)
            .unwrap_or(first),
    )
}

/// Whether `apps` denies an app by name and says that denied apps are closed.
#[must_use]
pub fn closes_any_denied_app(apps: &AppsConfig) -> bool {
    names_to_close(apps).next().is_some()
}

/// The browsers and launchers that `apps` closes. Everything that runs in one closes with it.
#[must_use]
pub fn closed_with_contents(apps: &AppsConfig) -> Vec<&str> {
    let has_contents = |name: &&str| {
        let app = AppId::try_from((*name).to_owned());
        LAUNCHERS.contains(&name.to_ascii_lowercase().as_str())
            || is_closed_in_strict(name)
            || app.is_ok_and(|app| categorize_app(&app).0 == AppCategory::Browsers)
    };
    names_to_close(apps).filter(has_contents).collect()
}

/// The names in `apps.deny`, if they are to be closed. An empty one names nothing.
fn names_to_close(apps: &AppsConfig) -> impl Iterator<Item = &str> {
    let denied = apps.deny.iter().filter(|_| apps.close_denied);
    denied
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::crypto::{
        CryptoError, ModeratorKeypair, POLICY_DOMAIN_PREFIX, SignedEnvelope, sign_policy,
        verify_payload_signature, verify_policy,
    };
    use crate::jcs::to_canonical_string;
    use crate::policy::PolicyBundle;
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::{PolicyLimitError, check_policy_limits};

    #[test]
    fn a_device_closes_what_is_named_and_never_a_name_that_must_not_be_closed() {
        let names = [" game ", "python3", "bash", "systemd", ""];
        let apps = denying(&names, true).apps;
        assert!(closes_denied_app(&apps, "game"));
        for other in ["Game", "game2", "python3", "bash", "systemd", ""] {
            assert!(!closes_denied_app(&apps, other), "{other}");
        }
        assert!(closes_any_denied_app(&apps));

        let off = denying(&names, false).apps;
        assert!(!closes_denied_app(&off, "game"));
        assert!(!closes_any_denied_app(&off));
        assert!(!closes_any_denied_app(&denying(&[""], true).apps));
    }

    fn denying(names: &[&str], close_denied: bool) -> PolicyBundle {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 1, 1);
        policy.apps.deny = names.iter().map(|name| (*name).to_owned()).collect();
        policy.apps.close_denied = close_denied;
        policy
    }

    #[test]
    fn a_name_that_linux_cuts_closes_the_app_and_keeps_its_spelling() {
        let named = |deny: &[&str], app: &str| {
            let policy = denying(deny, true);
            denied_name_to_close(&policy.apps, app).map(str::to_owned)
        };
        let cut = "gnome-calculato";
        assert_eq!(
            named(&["gnome-calculator"], cut).as_deref(),
            Some("gnome-calculator")
        );
        assert_eq!(named(&[cut], cut).as_deref(), Some(cut));
        assert_eq!(named(&["gnome-calculator", cut], cut).as_deref(), Some(cut));
        assert_eq!(named(&["gnome-calculator"], "gnome-calculat"), None);
        // Linux keeps the same of this name as of one that many programs have.
        assert_eq!(named(&["wine64-preloaded-game"], "wine64-preloade"), None);
        // The rule means the program, and whoever would end the process sees that it can be one that has to stay.
        let portal = "xdg-desktop-por";
        assert!(named(&["xdg-desktop-portrait"], portal).is_some());
        assert!(is_never_closed(portal));
    }

    #[test]
    fn a_name_that_many_programs_share_is_refused_and_named() {
        for name in [
            "python3",
            "python3.13",
            "Python.exe",
            "electron",
            "electron37",
            "java",
            "node",
            "node-22",
            " bash ",
            "lua5.4",
            "wine64-preloader",
            // What Linux keeps of the last one, and what NixOS makes of another.
            "wine64-preloade",
            ".electron-wrapped",
        ] {
            assert!(is_shared_name(name), "{name}");
            let policy = denying(&["supertux", name], true);
            let expected = CloseDeniedError::SharedName(name.trim().to_owned());
            assert_eq!(
                check_policy_limits(&policy),
                Err(PolicyLimitError::CloseDenied(expected))
            );
        }
        let refused = check_close_denied(&denying(&["python3"], true).apps).expect_err("shared");
        let text = refused.to_string();
        assert!(text.contains("'python3'") && text.contains("Take it out of apps.deny"));
    }

    #[test]
    fn a_program_that_is_never_closed_is_refused_and_named() {
        for name in ["gnome-shell", "Konsole", "orca", "vigil-daemon"] {
            assert_eq!(
                check_close_denied(&denying(&[name], true).apps),
                Err(CloseDeniedError::NeverClosed(name.to_owned()))
            );
        }
    }

    #[test]
    fn names_of_apps_are_accepted_and_so_is_every_name_without_the_switch() {
        let apps = [
            "supertux",
            "com.example.bets",
            "pythonista",
            "nodered",
            "steam",
            "firefox",
            "",
            "7",
        ];
        for name in apps {
            assert!(!is_shared_name(name), "{name}");
        }
        assert_eq!(check_policy_limits(&denying(&apps, true)), Ok(()));
        assert_eq!(check_policy_limits(&denying(&[], true)), Ok(()));
        let shared = denying(&["python3", "konsole"], false);
        assert_eq!(check_policy_limits(&shared), Ok(()));
    }

    #[test]
    fn a_browser_and_a_launcher_take_their_contents_with_them() {
        let names = ["supertux", " Steam ", "firefox", "net.lutris.Lutris"];
        let policy = denying(&names, true);
        assert_eq!(
            closed_with_contents(&policy.apps),
            ["Steam", "firefox", "net.lutris.Lutris"]
        );
        assert_eq!(closed_with_contents(&denying(&names, false).apps), [""; 0]);
        let strict = build_starter_policy(StarterProfileKind::Strict, "pol", "usr", None, 1, 1);
        assert_eq!(closed_with_contents(&strict.apps), strict.apps.deny);
    }

    #[test]
    fn only_the_strict_starter_profile_closes_denied_apps() {
        for (kind, closes) in [
            (StarterProfileKind::Standard, false),
            (StarterProfileKind::Strict, true),
            (StarterProfileKind::Focus, false),
        ] {
            let mut policy = build_starter_policy(kind, "pol", "usr", None, 1, 1);
            assert_eq!(policy.apps.close_denied, closes);
            // `strict` names browsers from the start, and the others nothing.
            assert_eq!(closes_any_denied_app(&policy.apps), closes);
            assert_eq!(closes_denied_app(&policy.apps, "epiphany"), closes);
            assert!(!closes_denied_app(&policy.apps, "firefox"));
            policy.apps.deny.push("supertux".to_owned());
            assert_eq!(closes_denied_app(&policy.apps, "supertux"), closes);
        }
    }

    #[test]
    fn it_is_signed_like_any_policy_and_an_old_reader_ignores_it() {
        // The section as a build from before the switch reads it.
        #[derive(Deserialize)]
        struct OldApps {
            deny: Vec<String>,
        }
        #[derive(Deserialize)]
        struct OldPolicy {
            apps: OldApps,
        }

        let off = to_canonical_string(&denying(&["supertux"], false)).expect("canonical");
        assert!(!off.contains("close_denied"));
        let read: PolicyBundle = serde_json::from_str(&off).expect("policy from before the switch");
        assert!(!read.apps.close_denied);
        assert_eq!(to_canonical_string(&read).expect("canonical"), off);

        let policy = denying(&["supertux"], true);
        let keypair = ModeratorKeypair::generate();
        let signed = sign_policy(&policy, &keypair).expect("sign");
        verify_payload_signature(
            &signed.payload_jcs,
            &signed.signature_ed25519,
            POLICY_DOMAIN_PREFIX,
            keypair.public_key(),
        )
        .expect("signed as v1");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);
        let old: OldPolicy = serde_json::from_str(&signed.payload_jcs).expect("old reader");
        assert_eq!(old.apps.deny, ["supertux"]);

        for changed in [r#""close_denied":false"#, r#""close_denied":null"#] {
            let payload_jcs = signed
                .payload_jcs
                .replace(r#""close_denied":true"#, changed);
            assert_ne!(payload_jcs, signed.payload_jcs);
            let tampered = SignedEnvelope {
                payload_jcs,
                ..signed.clone()
            };
            assert!(matches!(
                verify_policy(&tampered, keypair.public_key()),
                Err(CryptoError::InvalidSignature)
            ));
        }
    }
}
