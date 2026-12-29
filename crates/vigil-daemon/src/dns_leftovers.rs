//! Finds settings of `NetworkManager`, `systemd-resolved`, `systemd-networkd` and `ifupdown`, and `ifcfg` files, that still
//! send lookups to Vigil after it has ended. [`hand_written`] does that for DHCP clients and for what writes `resolv.conf`.
//!
//! Vigil never writes these. A person did, so they are named with the command that undoes them, and never changed.
//!
//! **A connection file can hold passwords, and its name is often that of a Wi-Fi network.** So only the lines about DNS
//! are looked at, no other address is kept, and the name of a connection goes nowhere but [`Step::only_for_root`].

mod hand_written;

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
    /// The keys and what follows them, as a regular expression.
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
        key_pattern: r"(Fallback)?DNS\s*=",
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
        key_pattern: r"servers\s*=",
        empty_resets: false,
        then: "nmcli general reload",
    },
];

/// Look below `root` for settings that name the address where Vigil answered. A place that cannot be read is a step of its
/// own, because nobody knows what it says.
pub(crate) fn find(root: &Path) -> Vec<Step> {
    let mut steps = connections(root);
    steps.extend(ifcfg_connections(root));
    for program in &PROGRAMS {
        steps.extend(program.steps(root));
    }
    steps.extend(networks(root));
    steps.extend(interfaces(root));
    steps.extend(hand_written::find(root));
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

/// The files in `dirs` that end with `extension`, by name. Of two with the same name, the one in the earlier directory
/// counts. Then the directories that cannot be read.
fn files_by_name(
    root: &Path,
    dirs: &[impl AsRef<str>],
    extension: &str,
) -> (BTreeMap<String, String>, Vec<(String, io::Error)>) {
    let (mut files, mut unreadable) = (BTreeMap::new(), Vec::new());
    for dir in dirs.iter().map(AsRef::as_ref) {
        match names_in(root, dir) {
            Ok(names) => {
                let has_extension =
                    |name: &String| Path::new(name).extension().is_some_and(|e| e == extension);
                for name in names.into_iter().filter(has_extension) {
                    let path = format!("{dir}/{name}");
                    files.entry(name).or_insert(path);
                }
            }
            Err(err) => unreadable.push((dir.to_owned(), err)),
        }
    }
    (files, unreadable)
}

/// Pass each line of the file to `see`, without the space around it, and forget it. `None` if there is no such file.
fn read_lines(path: &Path, mut see: impl FnMut(&str)) -> io::Result<Option<()>> {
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
    let mut raw = Vec::new();
    while file.read_until(b'\n', &mut raw)? > 0 {
        see(String::from_utf8_lossy(&raw).trim());
        raw.clear();
    }
    Ok(Some(()))
}

/// Pass each setting in the file to `see`, as section, key and value. `None` if there is no such file.
fn read_settings(path: &Path, mut see: impl FnMut(&str, &str, &str)) -> io::Result<Option<()>> {
    let mut section = String::new();
    read_lines(path, |line| {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            name.clone_into(&mut section);
        } else if !line.starts_with(['#', ';'])
            && let Some((key, value)) = line.split_once('=')
        {
            see(&section, key.trim(), value.trim());
        }
    })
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
    let mut seen = BTreeSet::new();
    let in_dir = |dir: &&str| {
        let is_connection = |name: &str| {
            !name.starts_with('.')
                && (name.ends_with(".nmconnection")
                    || dir.starts_with("/etc")
                        && !NOT_A_CONNECTION.iter().any(|end| name.ends_with(end)))
        };
        connections_in(root, dir, is_connection, Connection::read, "", &mut seen)
    };
    CONNECTIONS.iter().flat_map(in_dir).collect()
}

fn ifcfg_connections(root: &Path) -> Vec<Step> {
    let is_connection = |name: &str| {
        let mut others = NOT_A_CONNECTION.iter().chain(&[".orig", ".rej"]);
        name.starts_with("ifcfg-") && !others.any(|end| name.ends_with(end))
    };
    let read = Connection::read_ifcfg;
    let seen = &mut BTreeSet::new();
    connections_in(root, IFCFG_DIR, is_connection, read, IFCFG_NOTE, seen)
}

/// The connections in `dir` that name Vigil's proxy and whose UUID is not in `seen`.
fn connections_in(
    root: &Path,
    dir: &str,
    is_connection: impl Fn(&str) -> bool,
    read: fn(&Path) -> io::Result<Option<Connection>>,
    note: &str,
    seen: &mut BTreeSet<Uuid>,
) -> Vec<Step> {
    const UNREADABLE: &str = "connections in ";
    let names = match names_in(root, dir) {
        Ok(names) => names,
        Err(err) => return vec![not_checked(format!("{UNREADABLE}{dir}"), &err)],
    };
    let mut steps = Vec::new();
    // The names of the files stay out of what is written down, so they share a step.
    let mut unreadable = Vec::new();
    let mut last_error = None;
    for name in names.into_iter().filter(|name| is_connection(name)) {
        let connection = match read(&below(root, dir).join(&name)) {
            Ok(Some(connection)) => connection,
            Ok(None) => continue,
            Err(err) => {
                unreadable.push(name);
                last_error = Some(err);
                continue;
            }
        };
        if connection.uuid.is_some_and(|uuid| !seen.insert(uuid)) || connection.of_vigil.is_empty()
        {
            continue;
        }
        steps.push(connection_step(&connection, dir, &name, note));
    }
    if let Some(err) = last_error {
        let what = format!("{} of the {UNREADABLE}{dir}", unreadable.len());
        steps.push(not_checked(what, &err).only_for_root(&unreadable.join(", ")));
    }
    steps
}

/// `note` is what else there is to say about the kind of file.
fn connection_step(connection: &Connection, dir: &str, file: &str, note: &str) -> Step {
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
             another resolver runs there, {run}{note}"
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

impl Lines {
    fn add(&mut self, value: &str) {
        let ours = servers(value).filter(|server| is_vigil(server)).count();
        let is_alone = ours == servers(value).count();
        self.alone |= ours > 0 && is_alone;
        self.with_others |= ours > 0 && !is_alone;
    }

    const fn name_vigil(self) -> bool {
        self.alone || self.with_others
    }

    /// The command that takes Vigil's proxy out of the lines in `file` that begin with `key`, a regular expression. A line
    /// that names nothing else becomes a comment, because an empty one could take back servers that another file names.
    fn undo(self, key: &str, file: &str) -> String {
        const OURS: &str = r"([a-z+]+:\/\/)?127\.0\.0\.1(:53)?([%#][^,; \t]*)?";
        let mut command = "sed -i -E".to_owned();
        if self.alone {
            let _ = write!(command, r" -e '/^\s*{key}\s*({OURS}[,; \t]*)+$/s/^/#/'");
        }
        if self.with_others {
            let _ = write!(command, r" -e '/^\s*{key}/s/\b{OURS}([,; \t]+|$)//g'");
        }
        format!("{command} '{}'", file.replace('\'', r"'\''"))
    }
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
        let (drop_ins, unreadable) = files_by_name(root, self.drop_ins, "conf");
        files.extend(drop_ins.into_values());
        for (dir, err) in unreadable {
            steps.push(not_checked(dir, &err));
        }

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
                if servers(value).any(is_vigil) {
                    let lines = found.entry((path.clone(), key.to_owned())).or_default();
                    lines.add(value);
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
                 Unless another resolver runs there, run as root: {} && {}",
                lines.undo(self.key_pattern, &path),
                self.then
            );
            Step::new(path, Outcome::NotRestored, detail)
        }));
        steps
    }
}

/// Older connections of `NetworkManager`, which the `network-scripts` of Red Hat read too.
const IFCFG_DIR: &str = "/etc/sysconfig/network-scripts";

const IFCFG_NOTE: &str = ". If nmcli does not know this connection, NetworkManager does not read the file. Then only the \
     older network scripts can use it, if they are installed: take the line with 127.0.0.1 out of the file, and PEERDNS=no \
     too, and run ifdown and ifup for the interface";

impl Connection {
    /// Read an `ifcfg` file, which is made of assignments for a shell.
    fn read_ifcfg(path: &Path) -> io::Result<Option<Self>> {
        let mut found = Self {
            is_plain: true,
            ..Self::default()
        };
        // By number, because the lines can be in any order. The last one counts.
        let mut dns = BTreeMap::new();
        let read = read_settings(path, |_, key, value| {
            let value = shell_word(value);
            match key {
                "UUID" => found.uuid = Uuid::try_parse(value).ok(),
                "NAME" => value.clone_into(&mut found.id),
                "BOOTPROTO" => found.is_automatic = matches!(value, "dhcp" | "bootp"),
                "PEERDNS" => {
                    found.ignores_automatic_dns = matches!(value, "no" | "false" | "n" | "f" | "0");
                }
                _ => {
                    if let Some(number) = key.strip_prefix("DNS").and_then(|n| n.parse().ok()) {
                        let number: u32 = number;
                        let server = (!value.is_empty()).then(|| is_vigil(value));
                        dns.insert(number, server);
                    }
                }
            }
        })?;
        let servers: Vec<bool> = dns.into_values().flatten().collect();
        found.servers = servers.len();
        let ours = servers.iter().enumerate().filter(|(_, ours)| **ours);
        found.of_vigil = ours.map(|(index, _)| index).collect();
        found.is_plain = found.of_vigil.len() == 1;
        Ok(read.map(|()| found))
    }
}

/// The first word of a value in a shell file, without its quotes.
fn shell_word(value: &str) -> &str {
    match value.chars().next() {
        Some(quote @ ('"' | '\'')) => value[1..].split(quote).next().unwrap_or_default(),
        _ => value.split([' ', '\t', '#']).next().unwrap_or_default(),
    }
}

/// A file of `systemd-networkd` or `ifupdown` that names Vigil's proxy.
struct NetworkFile {
    path: String,
    lines: Lines,
    /// Whether it is about one Wi-Fi network, whose name the file often has.
    is_private: bool,
}

impl NetworkFile {
    /// `key` is a regular expression for the setting, and `then` is what to run after the edit, with what else to know.
    fn step(&self, key: &str, then: &str) -> Step {
        let (file, hint) = if self.is_private {
            ("FILE", ", with the path of the file in place of FILE")
        } else {
            (self.path.as_str(), "")
        };
        let undo = self.lines.undo(key, file);
        self.step_with(&format!("run as root{hint}: {undo} && {then}"))
    }

    fn step_with(&self, advice: &str) -> Step {
        let detail = format!(
            "it names {VIGIL}, where Vigil answered, as a DNS server. Vigil did not set this, so it does not change it. \
             Unless another resolver runs there, {advice}"
        );
        if self.is_private {
            Step::new(a_file_beside(&self.path), Outcome::NotRestored, detail)
                .only_for_root(&self.path)
        } else {
            Step::new(self.path.as_str(), Outcome::NotRestored, detail)
        }
    }
}

fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn a_file_beside(path: &str) -> String {
    format!("a file in {}", directory(path))
}

/// For a file that may be about a Wi-Fi network. Nobody knows, because it could not be read.
fn file_not_checked(path: &str, err: &io::Error) -> Step {
    not_checked(a_file_beside(path), err).only_for_root(path)
}

const NETWORKS: [&str; 4] = [
    "/etc/systemd/network",
    "/run/systemd/network",
    "/usr/local/lib/systemd/network",
    "/usr/lib/systemd/network",
];

/// The networks of `systemd-networkd`, each with its drop-ins.
fn networks(root: &Path) -> Vec<Step> {
    const THEN: &str = "networkctl reload. If lookups still fail, the network gives no DNS server by itself, or UseDNS=no \
         ignores it: then take that line out, or write DNS=ADDRESS below [Network], with the address of a DNS server that \
         works, often that of the router, and run the last command again";
    const NETPLAN: &str = "take it out of the files in /etc/netplan, from which netplan makes this one, and run as root: \
         netplan apply. If lookups still fail, write the address of a DNS server that works there, often that of the router";
    let (networks, unreadable) = files_by_name(root, &NETWORKS, "network");
    let cannot_list = |(dir, err): (String, io::Error)| not_checked(dir, &err);
    let mut steps: Vec<Step> = unreadable.into_iter().map(cannot_list).collect();
    for (name, path) in networks {
        let dirs = NETWORKS.map(|dir| format!("{dir}/{name}.d"));
        let (drop_ins, unreadable) = files_by_name(root, &dirs, "conf");
        for (dir, err) in unreadable {
            steps.push(file_not_checked(&dir, &err));
        }
        let mut is_private = false;
        let mut found: BTreeMap<String, Lines> = BTreeMap::new();
        for path in std::iter::once(path).chain(drop_ins.into_values()) {
            let read = read_settings(&below(root, &path), |section, key, value| {
                match (section, key) {
                    ("Match", "SSID") => is_private = true,
                    // An empty value takes back what was named before.
                    ("Network", "DNS") if value.is_empty() => found.clear(),
                    ("Network", "DNS") => found.entry(path.clone()).or_default().add(value),
                    _ => {}
                }
            });
            if let Err(err) = read {
                steps.push(file_not_checked(&path, &err));
            }
        }
        for (path, lines) in found.into_iter().filter(|(_, lines)| lines.name_vigil()) {
            let is_from_netplan = path.starts_with("/run/") && path.contains("netplan");
            let file = NetworkFile {
                path,
                lines,
                is_private,
            };
            steps.push(if is_from_netplan {
                file.step_with(NETPLAN)
            } else {
                file.step(r"DNS\s*=", THEN)
            });
        }
    }
    steps
}

const INTERFACES: &str = "/etc/network/interfaces";

/// The interfaces of `ifupdown`, with the files that the main one includes.
fn interfaces(root: &Path) -> Vec<Step> {
    const THEN: &str = "ifdown IFACE && ifup IFACE, with the name of the interface in place of IFACE, or restart the \
         computer. If lookups still fail, the network gives no DNS server by itself: then write dns-nameservers ADDRESS in \
         place of that line, with the address of a DNS server that works, often that of the router, and do the same again";
    let mut steps = Vec::new();
    let mut seen = BTreeSet::new();
    let mut files = vec![INTERFACES.to_owned()];
    while let Some(path) = files.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let mut lines = Lines::default();
        let mut is_private = false;
        let mut is_understood = true;
        let read = read_lines(&below(root, &path), |line| {
            let (key, value) = line.split_once([' ', '\t']).unwrap_or((line, ""));
            let mut include = |includes: io::Result<Vec<String>>| match includes {
                Ok(more) => files.extend(more),
                Err(_) => is_understood = false,
            };
            match key {
                // The setting goes on in the next line.
                "dns-nameservers" | "dns-nameserver" if value.ends_with('\\') => {
                    is_understood = false;
                }
                "dns-nameservers" | "dns-nameserver" => lines.add(value),
                "wpa-ssid" | "wireless-essid" => is_private = true,
                "source" => {
                    for pattern in value.split_whitespace() {
                        include(included(root, &path, pattern));
                    }
                }
                "source-directory" => include(included_directory(root, &path, value.trim())),
                _ => {}
            }
        });
        if let Err(err) = read {
            steps.push(if path == INTERFACES {
                not_checked(path, &err)
            } else {
                file_not_checked(&path, &err)
            });
            continue;
        }
        if !is_understood {
            let what = format!("what {} includes", a_file_beside(&path));
            let err = io::ErrorKind::InvalidData.into();
            steps.push(not_checked(what, &err).only_for_root(&path));
        }
        if lines.name_vigil() {
            let file = NetworkFile {
                path,
                lines,
                is_private,
            };
            steps.push(file.step(r"dns-nameservers?\s", THEN));
        }
    }
    steps
}

/// The path `path` in the file `from`. An error if a shell would have to say what it means.
fn absolute(from: &str, path: &str) -> io::Result<String> {
    if path.is_empty() || path.contains(['$', '~', '`', '"', '\'', '\\', '[', '{', '(']) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", directory(from))
    })
}

/// The files that `source PATTERN` in the file `from` includes.
fn included(root: &Path, from: &str, pattern: &str) -> io::Result<Vec<String>> {
    const WILD: [char; 2] = ['*', '?'];
    let pattern = absolute(from, pattern)?;
    if !pattern.contains(WILD) {
        return Ok(vec![pattern]);
    }
    let (dir, name) = pattern.rsplit_once('/').unwrap_or_default();
    if dir.contains(WILD) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let names = names_in(root, dir)?.into_iter();
    let names =
        names.filter(|n| !n.starts_with('.') && matches_pattern(n.as_bytes(), name.as_bytes()));
    Ok(names.map(|name| format!("{dir}/{name}")).collect())
}

/// The files that `source-directory DIR` in the file `from` includes.
fn included_directory(root: &Path, from: &str, dir: &str) -> io::Result<Vec<String>> {
    let dir = absolute(from, dir)?;
    if dir.contains(['*', '?']) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let is_included = |name: &String| {
        let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        name.chars().all(is_plain)
    };
    let names = names_in(root, &dir)?.into_iter().filter(is_included);
    Ok(names.map(|name| format!("{dir}/{name}")).collect())
}

/// Whether `name` matches `pattern`, in which `*` stands for any text and `?` for one character.
fn matches_pattern(name: &[u8], pattern: &[u8]) -> bool {
    match (name, pattern) {
        ([], []) => true,
        (_, [b'*', rest @ ..]) => {
            matches_pattern(name, rest) || !name.is_empty() && matches_pattern(&name[1..], pattern)
        }
        ([_, name @ ..], [b'?', pattern @ ..]) => matches_pattern(name, pattern),
        ([a, name @ ..], [b, pattern @ ..]) => a == b && matches_pattern(name, pattern),
        _ => false,
    }
}
