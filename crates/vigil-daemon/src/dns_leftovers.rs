//! Finds settings of `NetworkManager` and `systemd-resolved` that still send lookups to Vigil after it has ended.
//!
//! Vigil never writes these. A person did, so they are named with the command that undoes them, and never changed.
//!
//! **A connection file can hold passwords, and its name is often that of a Wi-Fi network.** So only the lines about DNS
//! are looked at, no other address is kept, and the name of a connection goes nowhere but [`Step::only_for_root`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Read as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::system_restore::{Outcome, Step};

/// Where Vigil's proxy answered.
const VIGIL: &str = "127.0.0.1";

const MAX_BYTES: u64 = 1024 * 1024;

/// Where `NetworkManager` keeps connections. Of two files with the same UUID, the one in the earlier directory counts.
const CONNECTIONS: [&str; 3] = [
    "/run/NetworkManager/system-connections",
    "/etc/NetworkManager/system-connections",
    "/usr/lib/NetworkManager/system-connections",
];

/// Endings that `NetworkManager` passes over in the directory of the administrator.
const NOT_A_CONNECTION: [&str; 8] = [
    "~", ".bak", ".rpmnew", ".rpmsave", ".rpmorig", ".pacnew", ".pacsave", ".swp",
];

/// The settings of one program, which come from one main file and from drop-ins.
struct Program {
    /// The first that exists counts.
    main: &'static [&'static str],
    /// Of two files with the same name, the one in the earlier directory counts.
    drop_ins: &'static [&'static str],
    is_section: fn(&str) -> bool,
    keys: &'static [&'static str],
    /// As in a regular expression.
    key_pattern: &'static str,
    /// Whether an empty value takes back what the files before it named.
    empty_resets: bool,
    then: &'static str,
}

const PROGRAMS: [Program; 2] = [
    Program {
        main: &[
            "/etc/systemd/resolved.conf",
            "/run/systemd/resolved.conf",
            "/usr/local/lib/systemd/resolved.conf",
            "/usr/lib/systemd/resolved.conf",
        ],
        drop_ins: &[
            "/etc/systemd/resolved.conf.d",
            "/run/systemd/resolved.conf.d",
            "/usr/local/lib/systemd/resolved.conf.d",
            "/usr/lib/systemd/resolved.conf.d",
        ],
        is_section: |section| section == "Resolve",
        keys: &["DNS", "FallbackDNS"],
        key_pattern: "(Fallback)?DNS",
        empty_resets: true,
        then: "systemctl restart systemd-resolved",
    },
    Program {
        main: &["/etc/NetworkManager/NetworkManager.conf"],
        drop_ins: &[
            "/etc/NetworkManager/conf.d",
            "/run/NetworkManager/conf.d",
            "/usr/lib/NetworkManager/conf.d",
        ],
        is_section: |section| section.starts_with("global-dns-domain-"),
        keys: &["servers"],
        key_pattern: "servers",
        empty_resets: false,
        then: "nmcli general reload",
    },
];

/// Look below `root` for settings that name the address where Vigil answered. A place that cannot be read is a step of its
/// own, because nobody knows what it says.
pub(crate) fn find(root: &Path) -> Vec<Step> {
    let mut steps = connections(root);
    for program in &PROGRAMS {
        steps.extend(program.steps(root));
    }
    steps
}

fn below(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

fn not_checked(what: impl Into<String>, err: &io::Error) -> Step {
    Step::new(
        what,
        Outcome::NotChecked,
        format!(
            "could not be checked ({}); if lookups fail, see whether it names {VIGIL}, where Vigil answered",
            err.kind()
        ),
    )
}

/// The names of the files in the directory `dir`, sorted. A missing one is empty.
fn names_in(root: &Path, dir: &str) -> io::Result<BTreeSet<String>> {
    let entries = match fs::read_dir(below(root, dir)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        entries => entries?,
    };
    let name = |entry: io::Result<fs::DirEntry>| {
        let name = entry?.file_name();
        name.into_string()
            .map_err(|_| io::ErrorKind::InvalidFilename.into())
    };
    entries.map(name).collect()
}

/// Pass each setting in the file to `see`, as section, key and value, and forget it. `None` if there is no such file.
fn read_settings(path: &Path, mut see: impl FnMut(&str, &str, &str)) -> io::Result<Option<()>> {
    // Opening a pipe would wait for ever.
    match fs::metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        // How a drop-in or a connection is switched off.
        Ok(metadata) if !metadata.is_file() && path.canonicalize()? == Path::new("/dev/null") => {
            return Ok(Some(()));
        }
        metadata => {
            let metadata = metadata?;
            if !metadata.is_file() || metadata.len() > MAX_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
    let mut file = BufReader::new(File::open(path)?.take(MAX_BYTES));
    let (mut section, mut raw) = (String::new(), Vec::new());
    while file.read_until(b'\n', &mut raw)? > 0 {
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            name.clone_into(&mut section);
        } else if !line.starts_with(['#', ';'])
            && let Some((key, value)) = line.split_once('=')
        {
            see(&section, key.trim(), value.trim());
        }
        raw.clear();
    }
    Ok(Some(()))
}

/// Whether one DNS server in a setting is Vigil's proxy, however it is written: with a port, an interface, the name of a
/// certificate or a protocol.
fn is_vigil(server: &str) -> bool {
    let server = server
        .split_once("://")
        .map_or(server, |(_, address)| address);
    let address = server.split(['#', '%']).next().unwrap_or_default();
    let address = address.strip_suffix(":53").unwrap_or(address);
    address
        .parse()
        .is_ok_and(|ip: IpAddr| ip == Ipv4Addr::LOCALHOST)
}

fn servers(value: &str) -> impl Iterator<Item = &str> {
    value
        .split([',', ';', ' ', '\t'])
        .filter(|server| !server.is_empty())
}

/// What matters of a connection.
#[derive(Default)]
struct Connection {
    uuid: Option<Uuid>,
    id: String,
    is_automatic: bool,
    ignores_automatic_dns: bool,
    /// How many servers it names.
    servers: usize,
    /// Which of them are Vigil's proxy.
    of_vigil: Vec<usize>,
    /// Whether Vigil's proxy is named by its address alone.
    is_plain: bool,
}

impl Connection {
    fn read(path: &Path) -> io::Result<Option<Self>> {
        let mut found = Self {
            is_plain: true,
            ..Self::default()
        };
        let read = read_settings(path, |section, key, value| match (section, key) {
            ("connection", "uuid") => found.uuid = Uuid::try_parse(value).ok(),
            ("connection", "id") => value.clone_into(&mut found.id),
            ("ipv4", "method") => found.is_automatic = value == "auto",
            ("ipv4", "ignore-auto-dns") => {
                found.ignores_automatic_dns = matches!(value, "true" | "1");
            }
            ("ipv4", "dns") => {
                let ours = servers(value).enumerate().filter(|(_, s)| is_vigil(s));
                let ours: Vec<_> = ours.collect();
                found.servers = servers(value).count();
                found.is_plain = matches!(ours[..], [(_, VIGIL)]);
                found.of_vigil = ours.into_iter().map(|(index, _)| index).collect();
            }
            _ => {}
        })?;
        Ok(read.map(|()| found))
    }

    /// The commands that take Vigil's proxy out of the connection `selector`, as `nmcli` names one.
    fn undo(&self, selector: &str) -> String {
        let mut command = format!("nmcli connection modify {selector}");
        let is_last = self.of_vigil.len() == self.servers;
        let mut hint = "";
        if is_last && !self.is_automatic {
            command.push_str(" ipv4.dns ADDRESS");
            hint = ", with the address of a DNS server that works, often that of the router, in place of ADDRESS";
        } else {
            if self.is_plain {
                let _ = write!(command, " -ipv4.dns {VIGIL}");
            } else {
                // The last one first, because those after it move up.
                for index in self.of_vigil.iter().rev() {
                    let _ = write!(command, " -ipv4.dns {index}");
                }
            }
            if is_last && self.ignores_automatic_dns {
                command.push_str(" ipv4.ignore-auto-dns no");
            }
        }
        format!("{command}{hint}; if it is in use now, then run: nmcli connection up {selector}")
    }
}

fn connections(root: &Path) -> Vec<Step> {
    const UNREADABLE: &str = "connections in ";
    let mut steps = Vec::new();
    let mut seen = BTreeSet::new();
    for dir in CONNECTIONS {
        let names = match names_in(root, dir) {
            Ok(names) => names,
            Err(err) => {
                steps.push(not_checked(format!("{UNREADABLE}{dir}"), &err));
                continue;
            }
        };
        let is_connection = |name: &String| {
            !name.starts_with('.')
                && (name.ends_with(".nmconnection")
                    || dir.starts_with("/etc")
                        && !NOT_A_CONNECTION.iter().any(|end| name.ends_with(end)))
        };
        // The names of the files stay out of what is written down, so they share a step.
        let mut unreadable = Vec::new();
        let mut last_error = None;
        for name in names.into_iter().filter(is_connection) {
            let connection = match Connection::read(&below(root, dir).join(&name)) {
                Ok(Some(connection)) => connection,
                Ok(None) => continue,
                Err(err) => {
                    unreadable.push(name);
                    last_error = Some(err);
                    continue;
                }
            };
            if connection.uuid.is_some_and(|uuid| !seen.insert(uuid))
                || connection.of_vigil.is_empty()
            {
                continue;
            }
            steps.push(connection_step(&connection, dir, &name));
        }
        if let Some(err) = last_error {
            let what = format!("{} of the {UNREADABLE}{dir}", unreadable.len());
            let step = not_checked(what, &err);
            steps.push(step.only_for_root(&unreadable.join(", ")));
        }
    }
    steps
}

fn connection_step(connection: &Connection, dir: &str, file: &str) -> Step {
    let (what, run) = if let Some(uuid) = connection.uuid {
        let undo = connection.undo(&format!("uuid {uuid}"));
        (
            format!("NetworkManager connection {uuid}"),
            format!("run as root: {undo}"),
        )
    } else {
        let undo = connection.undo("uuid UUID");
        (
            format!("a NetworkManager connection without a UUID in its file in {dir}"),
            format!(
                "find its UUID with: nmcli --fields UUID,FILENAME connection show, and run as root: {undo}"
            ),
        )
    };
    let name = if connection.id.is_empty() {
        file
    } else {
        &connection.id
    };
    Step::new(
        what,
        Outcome::NotRestored,
        format!(
            "it sends lookups to {VIGIL}, where Vigil answered. Vigil did not set this, so it does not change it. Unless \
             another resolver runs there, {run}"
        ),
    )
    .only_for_root(name)
}

/// What one file says about Vigil's proxy.
#[derive(Default, Clone, Copy)]
struct Lines {
    /// A line names nothing else.
    alone: bool,
    /// A line names another server too.
    with_others: bool,
}

impl Program {
    fn steps(&self, root: &Path) -> Vec<Step> {
        let mut steps = Vec::new();
        let mut files = Vec::new();
        for path in self.main {
            // What cannot be looked at is there, and reading it says why.
            if !matches!(fs::metadata(below(root, path)), Err(e) if e.kind() == io::ErrorKind::NotFound)
            {
                files.push((*path).to_owned());
                break;
            }
        }
        let is_drop_in = |name: &String| Path::new(name).extension().is_some_and(|e| e == "conf");
        let mut drop_ins = BTreeMap::new();
        for dir in self.drop_ins {
            match names_in(root, dir) {
                Ok(names) => {
                    for name in names.into_iter().filter(is_drop_in) {
                        let path = format!("{dir}/{name}");
                        drop_ins.entry(name).or_insert(path);
                    }
                }
                Err(err) => steps.push(not_checked(*dir, &err)),
            }
        }
        files.extend(drop_ins.into_values());

        // By key, because an empty value takes back only its own.
        let mut found: BTreeMap<(String, String), Lines> = BTreeMap::new();
        for path in files {
            let read = read_settings(&below(root, &path), |section, key, value| {
                if !(self.is_section)(section) || !self.keys.contains(&key) {
                    return;
                }
                if value.is_empty() && self.empty_resets {
                    found.retain(|(_, other), _| other != key);
                }
                let ours = servers(value).filter(|server| is_vigil(server)).count();
                if ours > 0 {
                    let lines = found.entry((path.clone(), key.to_owned())).or_default();
                    let is_alone = ours == servers(value).count();
                    lines.alone |= is_alone;
                    lines.with_others |= !is_alone;
                }
            });
            if let Err(err) = read {
                steps.push(not_checked(path, &err));
            }
        }

        let mut by_file: BTreeMap<String, Lines> = BTreeMap::new();
        for ((path, _), lines) in found {
            let all = by_file.entry(path).or_default();
            all.alone |= lines.alone;
            all.with_others |= lines.with_others;
        }
        steps.extend(by_file.into_iter().map(|(path, lines)| {
            let detail = format!(
                "it sends lookups to {VIGIL}, where Vigil answered. Vigil did not set this, so it does not change it. \
                 Unless another resolver runs there, run as root: {}",
                self.undo(&path, lines)
            );
            Step::new(path, Outcome::NotRestored, detail)
        }));
        steps
    }

    /// The commands that take Vigil's proxy out of the file at `path`. A line that names nothing else becomes a comment,
    /// because an empty one could take back servers that another file names.
    fn undo(&self, path: &str, lines: Lines) -> String {
        const OURS: &str = r"([a-z+]+:\/\/)?127\.0\.0\.1(:53)?([%#][^,; \t]*)?";
        let key = format!(r"^\s*{}\s*=", self.key_pattern);
        let mut command = "sed -i -E".to_owned();
        if lines.alone {
            let _ = write!(command, r" -e '/{key}\s*({OURS}[,; \t]*)+$/s/^/#/'");
        }
        if lines.with_others {
            let _ = write!(command, r" -e '/{key}/s/\b{OURS}([,; \t]+|$)//g'");
        }
        let quoted = path.replace('\'', r"'\''");
        format!("{command} '{quoted}' && {}", self.then)
    }
}
