//! Whether a program is the one that a rule names, on a system that keeps only the beginning of a long name.

use crate::policy::AppsConfig;

/// Longest process name that Linux keeps in `/proc/<pid>/comm`, in bytes. A longer one is cut there.
pub const LINUX_PROCESS_NAME_LEN: usize = 15;

/// How a device knows the apps that it compares with the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppNames {
    /// By their whole names. On a phone `com.example.bet` and `com.example.bets` are two apps.
    #[default]
    Whole,
    /// By the names of their processes on Linux, which cuts long ones.
    LinuxProcesses,
}

impl AppNames {
    /// Whether `rule`, a name in a policy or a grant, means `app`. The one rule for that, whatever looks at it.
    ///
    /// On Linux a long name also means the program that has what is left of it. Several programs can have the same
    /// beginning, and nothing here can tell them apart, so the rule means them all.
    #[must_use]
    pub fn means(self, rule: &str, app: &str) -> bool {
        let rule = rule.trim();
        rule == app || (self == Self::LinuxProcesses && kept_by_linux(rule).as_deref() == Some(app))
    }
}

/// The whole name of `app` as the ally wrote it, for telling the user about it. `app` is as a Linux computer knows it.
///
/// Every rule in `apps` counts, also one that is not reached. `None` if none names the app, for example because only a
/// category covers it. `None` too if rules have several names that mean it, because nothing tells which one it is. What
/// Linux keeps is right for all of them.
#[must_use]
pub fn name_in_rules<'a>(apps: &'a AppsConfig, app: &str) -> Option<&'a str> {
    let is_name = |name: &&str| !name.starts_with("category:");
    let meant = |name: &&str| AppNames::LinuxProcesses.means(name, app);
    let mut names = apps.targets().filter(is_name).filter(meant);
    let first = names.next()?;
    names.all(|name| name == first).then_some(first)
}

/// The app ID of a program whose whole name is `name`, if Linux cuts that name. `None` if it keeps all of it.
#[must_use]
pub fn kept_by_linux(name: &str) -> Option<String> {
    cut_by_linux(name.trim()).map(|kept| app_id_text(&String::from_utf8_lossy(kept)))
}

/// What Linux keeps of a name that is too long for it. That can end inside a character.
pub(crate) fn cut_by_linux(name: &str) -> Option<&[u8]> {
    let name = name.as_bytes();
    (name.len() > LINUX_PROCESS_NAME_LEN).then(|| &name[..LINUX_PROCESS_NAME_LEN])
}

/// The text of an app ID made of the name of a process or the class of a window. Characters that an app ID cannot hold
/// become `_`. So does a dot with nothing before it or after it, such as the last one of `mullvadbrowser.`, which is what
/// Linux keeps of `mullvadbrowser.real`.
#[must_use]
pub fn app_id_text(name: &str) -> String {
    let keep = |c: char| c.is_ascii_alphanumeric() || "-_+!".contains(c);
    let mut text = String::with_capacity(name.len());
    let mut chars = name.trim().chars().peekable();
    while let Some(c) = chars.next() {
        let is_between = !text.is_empty() && !text.ends_with('.') && chars.peek().is_some();
        let kept = keep(c) || (c == '.' && is_between);
        text.push(if kept { c } else { '_' });
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::AppId;

    const LINUX: AppNames = AppNames::LinuxProcesses;

    #[test]
    fn a_long_name_means_what_linux_keeps_of_it() {
        for rule in ["gnome-calculator", " gnome-calculator ", "gnome-calculato"] {
            assert!(LINUX.means(rule, "gnome-calculato"), "{rule}");
        }
        assert!(LINUX.means("gnome-calculator", "gnome-calculator"));
    }

    #[test]
    fn only_a_name_of_the_full_length_counts_as_cut() {
        assert!(!LINUX.means("gnome-calculator", "gnome-calculat"));
        assert!(!LINUX.means("gnome-calculator", "gnome"));
        assert!(!LINUX.means("gnome-calculato", "gnome-calculat"));
        assert!(!LINUX.means("steam", "stea"));
        // A window can have a long class. That is not cut, so only the same one is meant.
        assert!(!LINUX.means("gnome-calculato", "gnome-calculator"));
        assert!(!LINUX.means("org.office.suite.calc", "org.office.suite.writer"));
    }

    #[test]
    fn programs_with_the_same_beginning_are_all_meant() {
        let kept = kept_by_linux("gnome-calculator-beta").expect("cut");
        assert!(LINUX.means("gnome-calculator", &kept));
    }

    #[test]
    fn a_name_can_be_cut_inside_a_character() {
        // The 15th byte is the first of the two of `ö`.
        let rule = "abcdefghijklmnöx";
        let comm = String::from_utf8_lossy(&rule.as_bytes()[..15]).into_owned();
        assert_eq!(app_id_text(&comm), "abcdefghijklmn_");
        assert!(LINUX.means(rule, &app_id_text(&comm)));
        // A blank at the cut is not part of an app ID.
        assert!(LINUX.means("some long names x", "some_long_names"));
        assert!(LINUX.means("abcdefghijklmn op", "abcdefghijklmn"));
    }

    #[test]
    fn a_dot_stays_only_between_two_parts() {
        for (name, text) in [
            ("mullvadbrowser.", "mullvadbrowser_"),
            (".hidden", "_hidden"),
            ("a..b", "a._b"),
            ("a...b", "a._.b"),
            ("a.", "a_"),
            ("a..", "a._"),
            ("a. ", "a_"),
            ("a.b", "a.b"),
            ("org.mozilla.firefox", "org.mozilla.firefox"),
            ("firefox.real", "firefox.real"),
        ] {
            assert_eq!(app_id_text(name), text, "{name}");
            assert!(AppId::try_from(text.to_owned()).is_ok(), "{name}");
        }
        assert_eq!(app_id_text("..."), "_._");
        assert_eq!(app_id_text(""), "");
    }

    #[test]
    fn a_name_that_is_an_app_id_stays_as_it_is() {
        for name in [
            "a.b.c",
            "notepad++.exe",
            "x_.y",
            "Calculator_8we!App",
            "-.-a",
        ] {
            assert!(AppId::try_from(name.to_owned()).is_ok(), "{name}");
            assert_eq!(app_id_text(name), name);
        }
    }

    #[test]
    fn a_long_name_that_linux_cuts_after_a_dot_means_what_is_left_of_it() {
        for (rule, app) in [
            ("mullvadbrowser.real", "mullvadbrowser_"),
            ("a.program..with.dots", "a.program._with"),
        ] {
            let comm = String::from_utf8_lossy(&rule.as_bytes()[..15]).into_owned();
            assert_eq!(app_id_text(&comm), app);
            assert!(LINUX.means(rule, app), "{rule}");
            assert_eq!(name_in_rules(&rules(&[rule], &[], &[]), app), Some(rule));
        }
        assert!(!LINUX.means("mullvadbrowser", "mullvadbrowser_"));
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Rules with `denied` in the list, `limited` in a limit and `at_night` in a curfew.
    fn rules(denied: &[&str], limited: &[&str], at_night: &[&str]) -> AppsConfig {
        let limit = serde_json::json!({"id": "l", "apps": limited, "mode": "strict"});
        let curfew = serde_json::json!({
            "id": "c", "apps": at_night, "days": ["mon"], "block_start_local": "20:00",
            "block_end_local": "21:00", "timezone": "UTC",
        });
        AppsConfig {
            deny: strings(denied),
            limits: vec![serde_json::from_value(limit).expect("limit")],
            schedules: vec![serde_json::from_value(curfew).expect("curfew")],
            ..AppsConfig::default()
        }
    }

    #[test]
    fn an_app_gets_the_name_that_the_rules_have_for_it_if_there_is_only_one() {
        let (long, cut, beta) = (
            "gnome-calculator",
            "gnome-calculato",
            "gnome-calculator-beta",
        );
        for (rules, expected) in [
            (rules(&[" gnome-calculator "], &[], &[]), Some(long)),
            (rules(&[], &["chess", long], &[]), Some(long)),
            (rules(&[], &[], &[long]), Some(long)),
            (rules(&[long], &[long], &["category:games"]), Some(long)),
            (rules(&[cut], &[], &[]), Some(cut)),
            // It can be either.
            (rules(&[long, beta], &[], &[]), None),
            (rules(&[], &[beta], &[long]), None),
            (rules(&[long], &[], &[cut]), None),
            (rules(&["chess"], &["category:games"], &[]), None),
            (rules(&[], &[], &[]), None),
        ] {
            assert_eq!(name_in_rules(&rules, cut), expected, "{rules:?}");
        }
        assert_eq!(
            name_in_rules(&rules(&[], &["category:browsers"], &[]), "category_browse"),
            None
        );
    }

    #[test]
    fn elsewhere_only_the_whole_name_counts() {
        assert!(AppNames::Whole.means(" com.example.bet ", "com.example.bet"));
        assert!(!AppNames::Whole.means("com.example.bets", "com.example.bet"));
    }
}
