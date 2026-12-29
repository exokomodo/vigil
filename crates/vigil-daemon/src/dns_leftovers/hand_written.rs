//! Finds Vigil's proxy in the settings of `dhclient`, `dhcpcd`, `resolvconf`, `openresolv` and `netconfig`.
//!
//! Each format is read only as far as its own manual describes it. What goes beyond that is reported as not checked.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::iter::Peekable;
use std::path::Path;
use std::str::Chars;

use super::{VIGIL, below, is_vigil, not_checked, read_lines, servers};
use crate::system_restore::{Outcome, Step};

/// What one file says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    /// The settings that name Vigil's proxy.
    settings: BTreeSet<&'static str>,
    /// Whether something in the file could name it in a way that is not understood here.
    has_unknown: bool,
}

struct Format {
    paths: &'static [&'static str],
    read: fn(&str) -> Found,
    /// What to do after the edit.
    then: &'static str,
}

const FORMATS: [Format; 5] = [
    Format {
        // The first is that of Debian and Fedora, the second that of the program itself.
        paths: &["/etc/dhcp/dhclient.conf", "/etc/dhclient.conf"],
        read: dhclient,
        then: "restart the computer, or run ifdown IFACE && ifup IFACE, with the name of the interface in place of IFACE",
    },
    Format {
        paths: &["/etc/dhcpcd.conf"],
        read: dhcpcd,
        then: "run as root: dhcpcd -n",
    },
    Format {
        paths: &[
            "/etc/resolvconf/resolv.conf.d/head",
            "/etc/resolvconf/resolv.conf.d/base",
            "/etc/resolvconf/resolv.conf.d/tail",
        ],
        read: resolv_conf,
        then: "run as root: resolvconf -u",
    },
    Format {
        paths: &["/etc/resolvconf.conf"],
        read: |text| {
            shell(
                text,
                &[
                    "name_servers",
                    "name_servers_append",
                    "prepend_nameservers",
                    "append_nameservers",
                ],
            )
        },
        then: "run as root: resolvconf -u",
    },
    Format {
        paths: &["/etc/sysconfig/network/config"],
        read: |text| shell(text, &["NETCONFIG_DNS_STATIC_SERVERS"]),
        then: "run as root: netconfig update -f",
    },
];

/// Look below `root` in the files that a person writes for these programs.
pub(super) fn find(root: &Path) -> Vec<Step> {
    let mut steps = Vec::new();
    for format in &FORMATS {
        for path in format.paths {
            let text = match read_text(&below(root, path)) {
                Ok(Some(text)) => text,
                Ok(None) => continue,
                Err(err) => {
                    steps.push(not_checked(*path, &err));
                    continue;
                }
            };
            let found = (format.read)(&text);
            if !found.settings.is_empty() {
                let settings: Vec<_> = found.settings.iter().copied().collect();
                let detail = format!(
                    "it names {VIGIL}, where Vigil answered, as a DNS server in: {}. Vigil did not set this, so it does not \
                     change it. Unless another resolver runs there, take the address out, and the whole setting if it names \
                     no other. Then {}. If lookups still fail, the network gives no DNS server by itself: then write the \
                     address of one that works there, often that of the router",
                    settings.join(", "),
                    format.then
                );
                steps.push(Step::new(*path, Outcome::NotRestored, detail));
            }
            if found.has_unknown {
                let what = if found.settings.is_empty() {
                    (*path).to_owned()
                } else {
                    format!("the rest of {path}")
                };
                steps.push(not_checked(what, &io::ErrorKind::InvalidData.into()));
            }
        }
    }
    steps
}

/// The text of the file at `path`, or `None` if there is none. A link is followed only within its directory, as the manual
/// of `resolvconf` suggests for `tail`, or to `/dev/null`.
fn read_text(path: &Path) -> io::Result<Option<String>> {
    if path.is_symlink() {
        let target = match path.canonicalize() {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            target => target?,
        };
        let dir = path.parent().map(fs::canonicalize).transpose()?;
        if target != Path::new("/dev/null") && target.parent() != dir.as_deref() {
            return Err(io::Error::other("a link to elsewhere"));
        }
    }
    let mut text = String::new();
    let read = read_lines(path, |line| {
        text.push_str(line);
        text.push('\n');
    })?;
    Ok(read.map(|()| text))
}

/// `dhclient.conf(5)`: statements that end with `;`, in blocks of `{` and `}`, over any number of lines. Keywords are not
/// case-sensitive, and `#` begins a comment outside of quotes. It can include no other file.
fn dhclient(text: &str) -> Found {
    const KEYWORDS: [(&str, &str); 5] = [
        ("supersede", "supersede domain-name-servers"),
        ("prepend", "prepend domain-name-servers"),
        ("append", "append domain-name-servers"),
        ("default", "default domain-name-servers"),
        // In a lease that is written down for networks without a DHCP server.
        ("option", "option domain-name-servers"),
    ];
    let mut found = Found::default();
    let mut statement = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                chars.by_ref().find(|c| *c == '\n');
                statement.push(' ');
            }
            '"' => {
                // Only the names of other options are in quotes.
                statement.push('"');
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => {
                            chars.next();
                        }
                        Some(_) => {}
                        None => {
                            found.has_unknown = true;
                            break;
                        }
                    }
                }
            }
            ';' | '{' | '}' => {
                let words = statement.to_ascii_lowercase();
                let mut words = words.split_whitespace();
                let keyword = words.next().unwrap_or_default();
                let setting = KEYWORDS.iter().find(|(name, _)| *name == keyword);
                let option = words.next().unwrap_or_default();
                if let Some((_, setting)) = setting
                    && matches!(option, "domain-name-servers" | "dhcp.domain-name-servers")
                {
                    let value = words.collect::<Vec<_>>().join(" ");
                    for server in servers(&value) {
                        if is_vigil(server) {
                            found.settings.insert(setting);
                        } else if server.parse::<std::net::IpAddr>().is_err() {
                            // A name or an expression, which can stand for any address.
                            found.has_unknown = true;
                        }
                    }
                }
                statement.clear();
            }
            c => statement.push(c),
        }
    }
    // The last statement has no end.
    found.has_unknown |= !statement.trim().is_empty();
    found
}

/// `dhcpcd.conf(5)`: one option in a line, with `#` before a comment. `interface`, `ssid` and `profile` begin a block, and an
/// empty value takes back what was set before. It can include no other file.
fn dhcpcd(text: &str) -> Found {
    const SETTING: &str = "static domain_name_servers";
    let mut found = Found::default();
    let mut names_vigil = false;
    for line in text.lines().map(str::trim) {
        let (option, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if matches!(option, "interface" | "ssid" | "profile") {
            // What is taken back in one block still counts elsewhere.
            if std::mem::take(&mut names_vigil) {
                found.settings.insert(SETTING);
            }
            continue;
        }
        let Some((name, value)) = value.split_once('=') else {
            continue;
        };
        if option != "static" || name.trim() != "domain_name_servers" {
            continue;
        }
        let value = value.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            names_vigil = false;
        }
        let is_address = |server: &str| server.parse::<std::net::IpAddr>().is_ok();
        let value = value.replace('"', " ");
        names_vigil |= servers(&value).any(is_vigil);
        found.has_unknown |= !servers(&value).all(is_address);
    }
    if names_vigil {
        found.settings.insert(SETTING);
    }
    found
}

/// `resolv.conf(5)`, of which `resolvconf(8)` puts pieces together: a keyword and its value in a line, with `#` or `;` before a
/// comment.
fn resolv_conf(text: &str) -> Found {
    let mut found = Found::default();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver") && words.next().is_some_and(is_vigil) {
            found.settings.insert("nameserver");
        }
    }
    found
}

/// A file that a shell runs, as `resolvconf.conf(5)` and `netconfig(8)` say. Only a file of plain assignments is understood,
/// because any other command can set `names` too.
fn shell(text: &str, names: &[&'static str]) -> Found {
    let mut found = Found::default();
    let mut values: BTreeMap<&str, String> = BTreeMap::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace() || *c == ';').is_some() {}
        if chars.next_if_eq(&'#').is_some() {
            chars.by_ref().find(|c| *c == '\n');
            continue;
        }
        if chars.peek().is_none() {
            break;
        }
        let mut name = String::new();
        while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
            name.push(c);
        }
        if name == "export" {
            continue;
        }
        let adds = chars.next_if_eq(&'+').is_some();
        let value = chars.next_if_eq(&'=').and_then(|_| word(&mut chars));
        let Some((value, is_fixed)) = value.filter(|_| !name.is_empty()) else {
            found.has_unknown = true;
            break;
        };
        if let Some(name) = names.iter().find(|known| **known == name) {
            found.has_unknown |= !is_fixed;
            let all = values.entry(name).or_default();
            if !adds {
                all.clear();
            }
            all.push_str(&value);
        }
    }
    for (name, value) in values {
        if value.split_whitespace().any(is_vigil) {
            found
                .settings
                .extend(names.iter().find(|known| **known == name));
        }
    }
    found
}

/// The next word of a shell, without its quotes, and whether it is the same each time. `None` if it does not end as one.
fn word(chars: &mut Peekable<Chars<'_>>) -> Option<(String, bool)> {
    let (mut word, mut is_fixed) = (String::new(), true);
    while let Some(c) = chars.next_if(|c| !c.is_whitespace() && *c != ';') {
        match c {
            '\'' => loop {
                match chars.next()? {
                    '\'' => break,
                    c => word.push(c),
                }
            },
            '"' => loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => word.extend(chars.next().filter(|c| *c != '\n')),
                    c => {
                        is_fixed &= !matches!(c, '$' | '`');
                        word.push(c);
                    }
                }
            },
            '\\' => word.extend(chars.next().filter(|c| *c != '\n')),
            '(' | ')' | '&' | '|' | '<' | '>' => return None,
            c => {
                is_fixed &= !matches!(c, '$' | '`' | '*' | '?' | '[' | '~' | '{');
                word.push(c);
            }
        }
    }
    Some((word, is_fixed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(settings: &[&'static str]) -> Found {
        Found {
            settings: settings.iter().copied().collect(),
            has_unknown: false,
        }
    }

    fn unknown(settings: &[&'static str]) -> Found {
        Found {
            has_unknown: true,
            ..names(settings)
        }
    }

    #[test]
    fn dhclient_is_read_as_its_manual_says() {
        for (text, expected) in [
            ("#prepend domain-name-servers 127.0.0.1;\n", names(&[])),
            (
                "supersede domain-name-servers 192.0.2.1, 127.0.0.10;",
                names(&[]),
            ),
            (
                "supersede domain-name-servers 127.0.0.1;",
                names(&["supersede domain-name-servers"]),
            ),
            (
                "interface \"eth0\" {\n Prepend # why; not\n  domain-name-servers 192.0.2.1,\n 127.0.0.1;\n}\n",
                names(&["prepend domain-name-servers"]),
            ),
            (
                "lease { option domain-name-servers 127.0.0.1; }\nappend domain-name-servers 127.0.0.1;default domain-name-servers 127.0.0.1;",
                names(&[
                    "append domain-name-servers",
                    "default domain-name-servers",
                    "option domain-name-servers",
                ]),
            ),
            // Other settings and what is in quotes.
            (
                "request domain-name-servers, routers;\nsend host-name = gethostname();\nsupersede host-name \"; supersede domain-name-servers 127.0.0.1;\\\"\";\nprepend ntp-servers 127.0.0.1;",
                names(&[]),
            ),
            ("supersede domain-name-servers localhost;", unknown(&[])),
            ("supersede domain-name-servers 127.0.0.1", unknown(&[])),
            ("supersede host-name \"open;", unknown(&[])),
        ] {
            assert_eq!(dhclient(text), expected, "{text}");
        }
    }

    #[test]
    fn dhcpcd_is_read_as_its_manual_says() {
        const SETTING: &str = "static domain_name_servers";
        for (text, expected) in [
            ("#static domain_name_servers=127.0.0.1\n", names(&[])),
            (
                "static domain_name_servers=192.0.2.1 127.0.0.10\nstatic routers=127.0.0.1",
                names(&[]),
            ),
            (
                "  static domain_name_servers=127.0.0.1\n",
                names(&[SETTING]),
            ),
            (
                "interface eth0\nstatic\tdomain_name_servers=192.0.2.1 127.0.0.1 2001:db8::1\n",
                names(&[SETTING]),
            ),
            (
                "static domain_name_servers=127.0.0.1\nstatic domain_name_servers=\n",
                names(&[]),
            ),
            // Other interfaces still have it.
            (
                "static domain_name_servers=127.0.0.1\ninterface eth0\nstatic domain_name_servers=\n",
                names(&[SETTING]),
            ),
            ("static domain_name_servers=127.0.0\\.1\n", unknown(&[])),
        ] {
            assert_eq!(dhcpcd(text), expected, "{text}");
        }
    }

    #[test]
    fn pieces_of_a_resolv_conf_are_read_as_its_manual_says() {
        for (text, expected) in [
            (
                "# nameserver 127.0.0.1\n;nameserver 127.0.0.1\n",
                names(&[]),
            ),
            ("nameserver 127.0.0.53\nsearch 127.0.0.1\n", names(&[])),
            (
                "nameserver 192.0.2.1\nnameserver\t127.0.0.1\noptions edns0\n",
                names(&["nameserver"]),
            ),
        ] {
            assert_eq!(resolv_conf(text), expected, "{text}");
        }
    }

    #[test]
    fn a_shell_file_is_understood_only_if_it_is_made_of_assignments() {
        for (text, expected) in [
            ("#a=127.0.0.1\nb=127.0.0.1\n", names(&[])),
            ("a=\"192.0.2.1 127.0.0.10\"\n", names(&[])),
            ("a=127.0.0.1 # Vigil\n", names(&["a"])),
            ("export a='192.0.2.1 127.0.0.1'; other=$x", names(&["a"])),
            // Over two lines, which the manual suggests for some settings.
            ("a=\"192.0.2.1\n127.0.0.1\"\n", names(&["a"])),
            ("other='\na=127.0.0.1\n'\n", names(&[])),
            ("a=127.0.0.1\na=192.0.2.1\n", names(&[])),
            ("a=127.0.0.1\na+=\" 192.0.2.1\"\n", names(&["a"])),
            ("a=\"$a 127.0.0.1\"\n", unknown(&["a"])),
            ("a=127.0.0.1\nif true; then a=; fi\n", unknown(&["a"])),
            (". /etc/more\n", unknown(&[])),
            ("other=$(cat /etc/more)\n", unknown(&[])),
            ("a=\"127.0.0.1\n", unknown(&[])),
        ] {
            assert_eq!(shell(text, &["a"]), expected, "{text}");
        }
    }

    #[test]
    fn a_file_is_reported_with_what_to_do_and_a_link_to_elsewhere_is_unchecked() {
        let root = tempfile::tempdir().expect("tempdir");
        let at = |path: &str| {
            let path = below(root.path(), path);
            fs::create_dir_all(path.parent().expect("parent")).expect("directory");
            path
        };
        assert_eq!(find(root.path()), []);
        for (path, text) in [
            (
                "/etc/dhcp/dhclient.conf",
                "append domain-name-servers 127.0.0.1;",
            ),
            ("/etc/dhcpcd.conf", "static domain_name_servers=127.0.0.1"),
            (
                "/etc/resolvconf/resolv.conf.d/original",
                "nameserver 127.0.0.1",
            ),
            ("/etc/resolvconf.conf", "name_servers=127.0.0.1\n. /more"),
            (
                "/etc/sysconfig/network/config",
                "NETCONFIG_DNS_STATIC_SERVERS=\"192.0.2.9 127.0.0.1\"",
            ),
            ("/elsewhere", "nameserver 127.0.0.1"),
        ] {
            fs::write(at(path), text).expect("write");
        }
        let link = |target: &str, path: &str| {
            std::os::unix::fs::symlink(target, at(path)).expect("link");
        };
        link("original", "/etc/resolvconf/resolv.conf.d/tail");
        link("../../../elsewhere", "/etc/resolvconf/resolv.conf.d/head");
        link("/dev/null", "/etc/resolvconf/resolv.conf.d/base");
        // Root could read a file without permissions.
        fs::create_dir_all(at("/etc/dhclient.conf")).expect("directory");

        let steps = find(root.path());
        let seen: Vec<_> = steps.iter().map(|s| (s.what.as_str(), s.outcome)).collect();
        assert_eq!(
            seen,
            [
                ("/etc/dhcp/dhclient.conf", Outcome::NotRestored),
                ("/etc/dhclient.conf", Outcome::NotChecked),
                ("/etc/dhcpcd.conf", Outcome::NotRestored),
                ("/etc/resolvconf/resolv.conf.d/head", Outcome::NotChecked),
                ("/etc/resolvconf/resolv.conf.d/tail", Outcome::NotRestored),
                ("/etc/resolvconf.conf", Outcome::NotRestored),
                ("the rest of /etc/resolvconf.conf", Outcome::NotChecked),
                ("/etc/sysconfig/network/config", Outcome::NotRestored),
            ]
        );
        assert!(steps.iter().all(|step| !step.detail.contains("192.0.2.")));
        assert!(steps[7].detail.contains("netconfig update -f"));

        // Too large to be a file of settings.
        let large = "#".repeat(usize::try_from(super::super::MAX_BYTES).expect("size") + 1);
        fs::write(at("/etc/dhcpcd.conf"), large).expect("write");
        let steps = find(root.path());
        assert_eq!(steps[2].outcome, Outcome::NotChecked);
    }
}
