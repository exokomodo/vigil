//! Whether a program is the one that a rule names, on a system that keeps only the beginning of a long name.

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
/// become `_`.
#[must_use]
pub fn app_id_text(name: &str) -> String {
    let keep = |c: char| c.is_ascii_alphanumeric() || "-_+!.".contains(c);
    name.trim()
        .chars()
        .map(|c| if keep(c) { c } else { '_' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn elsewhere_only_the_whole_name_counts() {
        assert!(AppNames::Whole.means(" com.example.bet ", "com.example.bet"));
        assert!(!AppNames::Whole.means("com.example.bets", "com.example.bet"));
    }
}
