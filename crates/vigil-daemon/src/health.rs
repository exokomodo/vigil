//! Whether the people who use a Linux device can become root.

use std::fs;
use std::io;
use std::path::Path;

/// Groups whose members are, or can make themselves, root.
const ROOT_GROUPS: &[&str] = &[
    "root", "sudo", "wheel", "admin", "adm", "disk", "docker", "libvirt", "lxd", "incus",
];

/// First user ID that Linux distributions give to people.
const FIRST_PERSON_UID: u32 = 1_000;

/// User ID of `nobody`.
const NOBODY_UID: u32 = 65_534;

/// Whether every person with an account on this machine is kept from becoming root, as far as the
/// account files and the `sudo` rules tell.
///
/// Anything that cannot be read or understood counts as "no". `/etc/sudoers` is readable by root only,
/// so a daemon that runs as its own user reports "no" wherever `sudo` is installed. Accounts from a
/// directory service are not seen.
#[must_use]
pub fn people_lack_root() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let (Ok(passwd), Ok(group), Ok(sudoers)) = (
        fs::read_to_string("/etc/passwd"),
        fs::read_to_string("/etc/group"),
        read_sudoers(Path::new("/etc")),
    ) else {
        return false;
    };
    // `doas` does the same as `sudo`, with rules in another format.
    !Path::new("/etc/doas.conf").exists() && accounts_lack_root(&passwd, &group, &sudoers)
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

fn accounts_lack_root(passwd: &str, group: &str, sudoers: &str) -> bool {
    let mut people = Vec::new();
    for line in passwd.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, uid, gid, _, _, shell] = fields[..] else {
            return false;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            return false;
        };
        if uid == 0 && name != "root" {
            return false;
        }
        let can_log_in = !shell.ends_with("/nologin") && !shell.ends_with("/false");
        if uid >= FIRST_PERSON_UID && uid != NOBODY_UID && can_log_in {
            people.push((name, gid));
        }
    }
    for line in group.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, gid, members] = fields[..] else {
            return false;
        };
        let has_person = people.iter().any(|(person, primary_gid)| {
            *primary_gid == gid || members.split(',').any(|member| member == *person)
        });
        if ROOT_GROUPS.contains(&name) && has_person {
            return false;
        }
    }
    // Without a person there is nobody whose rights could be separate.
    !people.is_empty()
        && sudoers
            .replace("\\\n", " ")
            .lines()
            .all(grants_no_person_root)
}

/// Whether a line of a `sudo` rule file is one that gives nobody rights beyond [`ROOT_GROUPS`].
fn grants_no_person_root(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return true;
    };
    match first {
        "root" | "Defaults" => true,
        "@includedir" | "#includedir" => words.next() == Some("/etc/sudoers.d"),
        "@include" | "#include" => false,
        _ => {
            let qualified_default = first
                .strip_prefix("Defaults")
                .is_some_and(|rest| rest.starts_with(['@', ':', '!', '>']));
            let names_a_uid =
                first.starts_with('#') && first[1..].starts_with(|c: char| c.is_ascii_digit());
            let comment = first.starts_with('#') && !names_a_uid;
            let root_group = first
                .strip_prefix('%')
                .is_some_and(|group| ROOT_GROUPS.contains(&group));
            qualified_default || comment || root_group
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

    #[test]
    fn people_without_a_way_to_root_are_separate() {
        assert!(accounts_lack_root(PASSWD, GROUP, SUDOERS));
        assert!(accounts_lack_root(PASSWD, GROUP, ""));
    }

    #[test]
    fn a_way_to_root_is_found_in_every_file() {
        let member = GROUP.replace("docker:x:998:", "docker:x:998:kim,sam");
        assert!(!accounts_lack_root(PASSWD, &member, SUDOERS));
        let primary_group = PASSWD.replace("sam:x:1000:1000:", "sam:x:1000:27:");
        assert!(!accounts_lack_root(&primary_group, GROUP, SUDOERS));
        let second_root = format!("{PASSWD}toor:x:0:0::/root:/bin/sh\n");
        assert!(!accounts_lack_root(&second_root, GROUP, SUDOERS));
        for rule in [
            "sam ALL=(ALL) NOPASSWD: ALL",
            "#1000 ALL=(ALL) ALL",
            "ALL ALL=(ALL) ALL",
            "%family ALL=(ALL) ALL",
            "User_Alias KIDS = sam",
            "@include /srv/rules",
            "@includedir /srv/rules",
        ] {
            let sudoers = format!("{SUDOERS}{rule}\n");
            assert!(!accounts_lack_root(PASSWD, GROUP, &sudoers), "{rule}");
        }
    }

    #[test]
    fn what_cannot_be_judged_is_not_separate() {
        let nobody_here = PASSWD.replace("/bin/bash\n", "/usr/sbin/nologin\n");
        assert!(!accounts_lack_root(&nobody_here, GROUP, SUDOERS));
        assert!(!accounts_lack_root("sam:x:1000\n", GROUP, SUDOERS));
        assert!(!accounts_lack_root(PASSWD, "sudo\n", SUDOERS));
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
        assert!(!accounts_lack_root(PASSWD, GROUP, &rules));

        // A directory cannot be read as a file, whoever runs the test.
        fs::create_dir(extra.join("odd")).expect("mkdir");
        assert!(read_sudoers(etc.path()).is_err());
    }
}
