//! Whether the people who use a Linux device can become root.

use std::fs;
use std::io;
use std::path::Path;

use vigil_core::ProtectionTier;

/// Groups whose members are, or can make themselves, root.
const ROOT_GROUPS: &[&str] = &[
    "root", "sudo", "wheel", "admin", "adm", "disk", "docker", "libvirt", "lxd", "incus",
];

/// First user ID that Linux distributions give to people.
const FIRST_PERSON_UID: u32 = 1_000;

/// User ID of `nobody`.
const NOBODY_UID: u32 = 65_534;

/// What [`people_lack_root`] reads below `/etc`. The unit of `vigil-rights-check` shows that program these files only.
pub const RIGHTS_FILES: [&str; 7] = [
    "passwd",
    "group",
    "sudoers",
    "sudoers.d",
    "sudoers-rs",
    "doas.conf",
    "sudo.conf",
];

/// Whether every person with an account on this machine is kept from becoming root, as far as the
/// account files and the `sudo` rules under `etc` tell.
///
/// `Some(false)` means that somebody was found who is not. `None` means that nobody was found, and that something could
/// not be read or understood. `/etc/sudoers` is readable by root only, so a daemon that runs as its own user never
/// gets `Some(true)` where `sudo` is installed. `vigil-rights-check` may read it. Accounts and rules from a directory
/// service are not seen.
#[must_use]
pub fn people_lack_root(etc: &Path) -> Option<bool> {
    let passwd = fs::read_to_string(etc.join("passwd")).ok()?;
    let group = fs::read_to_string(etc.join("group")).ok();
    let sudoers = read_sudoers(etc).ok();
    let lack_root = accounts_lack_root(&passwd, group.as_deref(), sudoers.as_deref());
    // Rules that are not read here: `doas` has another format, `sudo-rs` can have a file of its own, and some
    // distributions keep the rules of `sudo` in /usr/etc.
    let other_rules = [
        etc.join("doas.conf"),
        etc.join("sudoers-rs"),
        etc.with_file_name("usr/etc/sudoers"),
        etc.with_file_name("usr/etc/sudo.conf"),
    ];
    let none_there = || {
        let mut found = other_rules.iter().map(|path| path.try_exists());
        found.all(|there| matches!(there, Ok(false)))
    };
    lack_root.filter(|lack_root| !lack_root || (none_there() && sudo_reads_its_usual_rules(etc)))
}

/// Whether `sudo.conf` leaves it to the usual plugin, with its usual settings, who has rights.
fn sudo_reads_its_usual_rules(etc: &Path) -> bool {
    let settings = match fs::read_to_string(etc.join("sudo.conf")) {
        Ok(settings) => settings,
        Err(err) => return err.kind() == io::ErrorKind::NotFound,
    };
    settings.lines().all(|line| {
        let line = line.split('#').next().unwrap_or_default().trim();
        let words: Vec<&str> = line.split_whitespace().collect();
        let starts_with = |word: &str| words.first().is_some_and(|w| w.eq_ignore_ascii_case(word));
        if line.ends_with('\\') {
            // What the next line adds is not looked at.
            false
        } else if starts_with("Plugin") {
            matches!(
                words[1..],
                [
                    "sudoers_policy" | "sudoers_io" | "sudoers_audit",
                    "sudoers.so"
                ]
            )
        } else {
            !(starts_with("Path") && words.get(1) == Some(&"plugin_dir"))
        }
    })
}

/// What is known from the daemon's own look and from what `vigil-rights-check` said. One of them is enough to know that
/// somebody can become root.
#[must_use]
pub const fn both_looks(own: Option<bool>, helper: Option<bool>) -> Option<bool> {
    match (own, helper) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, None) => None,
    }
}

/// How `vigil-rights-check` says the result of [`people_lack_root`].
#[must_use]
pub const fn lack_root_answer(people_lack_root: Option<bool>) -> &'static str {
    match people_lack_root {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

/// Read what [`lack_root_answer`] wrote, with the line break after it. Anything else is unknown.
#[must_use]
pub fn read_lack_root_answer(line: &[u8]) -> Option<bool> {
    match line {
        b"yes\n" => Some(true),
        b"no\n" => Some(false),
        _ => None,
    }
}

/// The tier that follows from [`people_lack_root`]. What is not known never counts as the higher one.
#[must_use]
pub const fn protection_tier(people_lack_root: Option<bool>) -> ProtectionTier {
    match people_lack_root {
        Some(true) => ProtectionTier::Tier2Hardened,
        Some(false) | None => ProtectionTier::Tier1Standard,
    }
}

/// The text of every `sudo` rule file under `etc`, or an empty string if there is none.
fn read_sudoers(etc: &Path) -> io::Result<String> {
    let absent_is_empty = |result: io::Result<String>| match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    };
    let mut rules = absent_is_empty(fs::read_to_string(etc.join("sudoers")))?;
    let entries = match fs::read_dir(etc.join("sudoers.d")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(rules),
        entries => entries?,
    };
    for entry in entries {
        rules.push('\n');
        rules.push_str(&fs::read_to_string(entry?.path())?);
    }
    Ok(rules)
}

fn accounts_lack_root(passwd: &str, group: Option<&str>, sudoers: Option<&str>) -> Option<bool> {
    // One way to root is enough to know the answer, whatever else cannot be read.
    let mut all_understood = group.is_some() && sudoers.is_some();
    let mut people = Vec::new();
    for line in passwd.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, uid, gid, _, _, shell] = fields[..] else {
            all_understood = false;
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            all_understood = false;
            continue;
        };
        if uid == 0 && name != "root" {
            return Some(false);
        }
        let can_log_in = !shell.ends_with("/nologin") && !shell.ends_with("/false");
        if uid >= FIRST_PERSON_UID && uid != NOBODY_UID && can_log_in {
            people.push(Person { name, uid, gid });
        }
    }
    let groups = group.unwrap_or_default().lines();
    for line in groups.filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, gid, members] = fields[..] else {
            all_understood = false;
            continue;
        };
        let has_person = people.iter().any(|person| {
            person.gid == gid || members.split(',').any(|member| member == person.name)
        });
        if ROOT_GROUPS.contains(&name) && has_person {
            return Some(false);
        }
    }
    for line in logical_lines(sudoers.unwrap_or_default()) {
        match people_with_rights(&line, &people) {
            Some(true) => return Some(false),
            Some(false) => {}
            None => all_understood = false,
        }
    }
    // Without a person there is nobody whose rights could be separate.
    (all_understood && !people.is_empty()).then_some(true)
}

/// The lines of a `sudo` rule file, each with the ones that continue it. A comment ends with its line, also after a
/// backslash.
fn logical_lines(rules: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut unfinished = String::new();
    for line in rules.lines() {
        unfinished.push_str(line);
        if !line.contains('#')
            && let Some(start) = unfinished.trim_end().strip_suffix('\\')
        {
            unfinished = format!("{start} ");
        } else {
            lines.push(std::mem::take(&mut unfinished));
        }
    }
    lines.push(unfinished);
    lines
}

/// An account that somebody can sign in to.
struct Person<'a> {
    name: &'a str,
    uid: u32,
    gid: &'a str,
}

/// Whether a line of a `sudo` rule file gives one of `people` rights, other than through [`ROOT_GROUPS`]. `None` if that
/// is not clear.
fn people_with_rights(line: &str, people: &[Person]) -> Option<bool> {
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return Some(false);
    };
    // A list of names can have blanks before a comma.
    let names_follow = words
        .clone()
        .next()
        .is_some_and(|word| word.starts_with(','));
    match first {
        "ALL" if !people.is_empty() => Some(true),
        "@includedir" | "#includedir" if words.next() == Some("/etc/sudoers.d") => Some(false),
        "@includedir" | "#includedir" | "@include" | "#include" => None,
        name if people.iter().any(|person| person.name == name) => Some(true),
        _ if names_follow => None,
        "root" | "Defaults" => Some(false),
        _ => {
            let qualified_default = first
                .strip_prefix("Defaults")
                .is_some_and(|rest| rest.starts_with(['@', ':', '!', '>']));
            let root_group = first
                .strip_prefix('%')
                .is_some_and(|group| ROOT_GROUPS.contains(&group));
            if qualified_default || root_group {
                return Some(false);
            }
            let after_hash = first.strip_prefix('#')?;
            let number = after_hash.strip_prefix('-').unwrap_or(after_hash);
            if !number.starts_with(|c: char| c.is_ascii_digit()) {
                return Some(false);
            }
            let is_person = |uid: u32| people.iter().any(|person| person.uid == uid);
            after_hash.parse().is_ok_and(is_person).then_some(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        _vigil:x:996:996::/home/_vigil:/usr/sbin/nologin\n\
        sam:x:1000:1000::/home/sam:/bin/bash\n\
        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\nsudo:x:27:\ndocker:x:998:\nsam:x:1000:\n";
    const SUDOERS: &str = "# comment\nDefaults env_reset\nDefaults:%sudo env_keep += \"X\"\n\n\
        root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) \\\n  ALL\n@includedir /etc/sudoers.d\n";

    fn judge(passwd: &str, group: &str, sudoers: &str) -> Option<bool> {
        accounts_lack_root(passwd, Some(group), Some(sudoers))
    }

    #[test]
    fn people_without_a_way_to_root_are_separate() {
        assert_eq!(judge(PASSWD, GROUP, SUDOERS), Some(true));
        assert_eq!(judge(PASSWD, GROUP, ""), Some(true));
    }

    #[test]
    fn a_way_to_root_is_found_in_every_file() {
        let member = GROUP.replace("docker:x:998:", "docker:x:998:kim,sam");
        assert_eq!(judge(PASSWD, &member, SUDOERS), Some(false));
        let primary_group = PASSWD.replace("sam:x:1000:1000:", "sam:x:1000:27:");
        assert_eq!(judge(&primary_group, GROUP, SUDOERS), Some(false));
        let second_root = format!("{PASSWD}toor:x:0:0::/root:/bin/sh\n");
        assert_eq!(judge(&second_root, GROUP, SUDOERS), Some(false));
        for rule in [
            "sam ALL=(ALL) NOPASSWD: ALL",
            "#1000 ALL=(ALL) ALL",
            "ALL ALL=(ALL) ALL",
        ] {
            let sudoers = format!("{SUDOERS}{rule}\n");
            assert_eq!(judge(PASSWD, GROUP, &sudoers), Some(false), "{rule}");
        }
    }

    #[test]
    fn a_rule_is_read_as_sudo_reads_it() {
        for (rules, expected) in [
            ("# a comment \\\nsam ALL=(ALL) ALL\n", Some(false)),
            (
                "root ALL=(ALL) ALL # why \\\nsam ALL=(ALL) ALL\n",
                Some(false),
            ),
            ("sam \\\n  ALL=(ALL) ALL\n", Some(false)),
            ("root ALL = /bin/a, \\ \n  /bin/b\n", Some(true)),
            ("Defaults x += \"a \\\n b\"", Some(true)),
            ("sam , root ALL=(ALL) ALL\n", Some(false)),
            ("root , sam ALL=(ALL) ALL\n", None),
            ("root \\\n , sam ALL=(ALL) ALL\n", None),
            ("%sudo ,sam ALL=(ALL) ALL\n", None),
            ("root, sam ALL=(ALL) ALL\n", None),
            ("#-1, sam ALL=(ALL) ALL\n", None),
        ] {
            assert_eq!(judge(PASSWD, GROUP, rules), expected, "{rules}");
        }
    }

    #[test]
    fn a_way_to_root_counts_whatever_else_cannot_be_read() {
        let member = GROUP.replace("sudo:x:27:", "sudo:x:27:sam");
        assert_eq!(accounts_lack_root(PASSWD, Some(&member), None), Some(false));
        let broken = format!("odd\n{member}");
        assert_eq!(judge(PASSWD, &broken, SUDOERS), Some(false));
    }

    #[test]
    fn what_cannot_be_judged_is_unknown() {
        let nobody_here = PASSWD.replace("/bin/bash\n", "/usr/sbin/nologin\n");
        assert_eq!(judge(&nobody_here, GROUP, SUDOERS), None);
        assert_eq!(judge("sam:x:1000\n", GROUP, SUDOERS), None);
        assert_eq!(judge(PASSWD, "sudo\n", SUDOERS), None);
        assert_eq!(accounts_lack_root(PASSWD, None, Some(SUDOERS)), None);
        assert_eq!(accounts_lack_root(PASSWD, Some(GROUP), None), None);
        for rule in [
            "%family ALL=(ALL) ALL",
            "kim ALL=(ALL) ALL",
            "#1001 ALL=(ALL) ALL",
            "User_Alias KIDS = sam",
            "@include /srv/rules",
            "@includedir /srv/rules",
        ] {
            let sudoers = format!("{SUDOERS}{rule}\n");
            assert_eq!(judge(PASSWD, GROUP, &sudoers), None, "{rule}");
        }
    }

    #[test]
    fn only_a_confirmed_separation_is_the_higher_tier() {
        let etc = tempfile::tempdir().expect("tempdir");
        let tier = || protection_tier(people_lack_root(etc.path()));
        assert_eq!(people_lack_root(etc.path()), None);
        assert_eq!(tier(), ProtectionTier::Tier1Standard);

        fs::write(etc.path().join("passwd"), PASSWD).expect("write");
        fs::write(etc.path().join("group"), GROUP).expect("write");
        assert_eq!(people_lack_root(etc.path()), Some(true));
        assert_eq!(tier(), ProtectionTier::Tier2Hardened);

        for other_rules in ["doas.conf", "sudoers-rs"] {
            fs::write(etc.path().join(other_rules), "").expect("write");
            assert_eq!(people_lack_root(etc.path()), None);
            assert_eq!(tier(), ProtectionTier::Tier1Standard);
            fs::remove_file(etc.path().join(other_rules)).expect("remove");
        }

        let member = GROUP.replace("sudo:x:27:", "sudo:x:27:sam");
        fs::write(etc.path().join("group"), member).expect("write");
        assert_eq!(people_lack_root(etc.path()), Some(false));
        assert_eq!(tier(), ProtectionTier::Tier1Standard);
    }

    #[test]
    fn rules_of_sudo_outside_etc_are_not_overlooked() {
        let root = tempfile::tempdir().expect("tempdir");
        let etc = root.path().join("etc");
        fs::create_dir(&etc).expect("mkdir");
        fs::write(etc.join("passwd"), PASSWD).expect("write");
        fs::write(etc.join("group"), GROUP).expect("write");
        assert_eq!(people_lack_root(&etc), Some(true));
        let vendor = root.path().join("usr/etc");
        fs::create_dir_all(&vendor).expect("mkdir");
        fs::write(vendor.join("sudoers"), SUDOERS).expect("write");
        assert_eq!(people_lack_root(&etc), None);
    }

    #[test]
    fn an_answer_is_one_of_three_words() {
        assert_eq!(lack_root_answer(Some(true)), "yes");
        assert_eq!(lack_root_answer(Some(false)), "no");
        assert_eq!(lack_root_answer(None), "unknown");
        for answer in [Some(true), Some(false), None] {
            let line = format!("{}\n", lack_root_answer(answer));
            assert_eq!(read_lack_root_answer(line.as_bytes()), answer);
        }
        for odd in ["", "yes", "YES\n", "yes\nno\n", "yes \n"] {
            assert_eq!(read_lack_root_answer(odd.as_bytes()), None, "{odd}");
        }
    }

    #[test]
    fn one_look_is_enough_to_find_somebody_with_rights() {
        let all = [Some(true), Some(false), None];
        for other in all {
            assert_eq!(both_looks(Some(false), other), Some(false));
            assert_eq!(both_looks(other, Some(false)), Some(false));
        }
        assert_eq!(both_looks(None, Some(true)), Some(true));
        assert_eq!(both_looks(Some(true), None), Some(true));
        assert_eq!(both_looks(None, None), None);
    }

    #[test]
    fn settings_that_change_where_sudo_looks_are_unknown() {
        let etc = tempfile::tempdir().expect("tempdir");
        fs::write(etc.path().join("passwd"), PASSWD).expect("write");
        fs::write(etc.path().join("group"), GROUP).expect("write");
        fs::write(etc.path().join("sudoers"), SUDOERS).expect("write");
        for (settings, expected) in [
            ("", Some(true)),
            (
                "# Plugin other other.so \\\nSet disable_coredump false\n",
                Some(true),
            ),
            ("Plugin sudoers_policy sudoers.so # usual\n", Some(true)),
            (
                "Path askpass /usr/bin/ask\nDebug sudo /x all@warn\n",
                Some(true),
            ),
            ("Plugin sudoers_policy sudoers.so sudoers_file=/x\n", None),
            ("plugin other_policy other.so\n", None),
            ("Plugin sudoers_policy /srv/sudoers.so\n", None),
            ("Path plugin_dir /srv\n", None),
            ("Plugin sudoers_policy \\\n sudoers.so\n", None),
        ] {
            fs::write(etc.path().join("sudo.conf"), settings).expect("write");
            assert_eq!(people_lack_root(etc.path()), expected, "{settings}");
        }
        fs::remove_file(etc.path().join("sudo.conf")).expect("remove");
        // A directory cannot be read as a file, whoever runs the test.
        fs::create_dir(etc.path().join("sudo.conf")).expect("mkdir");
        assert_eq!(people_lack_root(etc.path()), None);
    }

    #[test]
    fn rules_are_read_from_every_file_and_unreadable_ones_are_an_error() {
        let etc = tempfile::tempdir().expect("tempdir");
        assert_eq!(read_sudoers(etc.path()).expect("no sudo").len(), 0);

        fs::write(etc.path().join("sudoers"), SUDOERS).expect("write");
        let extra = etc.path().join("sudoers.d");
        fs::create_dir(&extra).expect("mkdir");
        fs::write(extra.join("sam"), "sam ALL=(ALL) ALL").expect("write");
        let rules = read_sudoers(etc.path()).expect("read");
        assert_eq!(judge(PASSWD, GROUP, &rules), Some(false));

        // A directory cannot be read as a file, whoever runs the test.
        fs::create_dir(extra.join("odd")).expect("mkdir");
        assert!(read_sudoers(etc.path()).is_err());
    }
}
