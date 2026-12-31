//! Sets up a Linux computer with the settings that the console wrote: `vigil-daemon set-up`.
//!
//! It runs as root and before the computer joined. One that joined already is left alone, so this cannot give it
//! another server or other keys. The resolver comes last, so that a setup that failed leaves lookups as they were.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vigil_core::{MIN_RELEASE_THRESHOLD, ModeratorPublicKey, ReleaseKeyHolders};

use crate::enrolled_device;
use crate::state::{holds_device, read_exit_proof, read_release_proof};
use crate::status::{DNS_PROBE_TIMEOUT, probe_dns_proxy};
use crate::system_restore::{
    RESOLV_CONF, RESOLV_CONF_BEFORE, VIGIL_RESOLV_CONF, exists, is_vigil_resolv_conf,
};

/// The settings that the systemd unit reads.
pub const DAEMON_ENV: &str = "/etc/vigil/daemon.env";

const UNIT: &str = "vigil-daemon.service";

const SERVER_URL: &str = "VIGIL_SERVER_URL";
const MODERATOR_PK: &str = "VIGIL_MODERATOR_PK";
const RELEASE_HOLDERS: &str = "VIGIL_RELEASE_HOLDERS";
const DEVICE_NAME: &str = "VIGIL_DEVICE_NAME";
const TOKEN: &str = "VIGIL_ENROLLMENT_TOKEN";
const NAMES: [&str; 5] = [
    SERVER_URL,
    MODERATOR_PK,
    RELEASE_HOLDERS,
    DEVICE_NAME,
    TOKEN,
];

/// The server allows no longer name.
const LONGEST_NAME: usize = 100;

/// Far more than the settings need.
const LARGEST_FILE: u64 = 16 * 1024;

const LOOK_AGAIN: Duration = Duration::from_millis(500);

/// Why a file is not one with settings from the console. It repeats nothing from the file, which has a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    /// A line is not one of the settings.
    #[error(
        "line {0} is not a setting from the console. Save the file there again, and do not change it"
    )]
    UnknownLine(usize),
    /// A setting is there twice.
    #[error("{0} is there twice")]
    Twice(&'static str),
    /// A setting is missing.
    #[error("{0} is missing")]
    Missing(&'static str),
    /// A setting does not have its form.
    #[error("{0} is not in its proper form")]
    Malformed(&'static str),
}

/// What the console wrote for one computer. Not `Debug`, so that the token cannot be printed.
pub struct Settings {
    server_url: String,
    moderator: String,
    holders: Vec<String>,
    device_name: String,
    token: String,
}

impl Settings {
    /// Read the text that the console wrote. It has five settings and nothing else.
    ///
    /// # Errors
    ///
    /// Returns [`SettingsError`] if anything is missing, unknown or not in its form.
    pub fn parse(text: &str) -> Result<Self, SettingsError> {
        let mut found: [Option<&str>; NAMES.len()] = [None; NAMES.len()];
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let unknown = SettingsError::UnknownLine(index + 1);
            let (name, value) = line.split_once('=').ok_or(unknown)?;
            let at = NAMES.iter().position(|known| *known == name);
            let at = at.ok_or(unknown)?;
            if found[at].replace(value).is_some() {
                return Err(SettingsError::Twice(NAMES[at]));
            }
        }
        let value = |name: &'static str| {
            let at = NAMES.iter().position(|known| *known == name);
            at.and_then(|at| found[at])
                .ok_or(SettingsError::Missing(name))
        };
        let malformed = SettingsError::Malformed;

        let moderator = ModeratorPublicKey::from_base64url(value(MODERATOR_PK)?)
            .map_err(|_| malformed(MODERATOR_PK))?;
        let holders = value(RELEASE_HOLDERS)?;
        ReleaseKeyHolders::with_moderator(&moderator, holders, MIN_RELEASE_THRESHOLD)
            .map_err(|_| malformed(RELEASE_HOLDERS))?;
        let holders = holders.split(',').map(str::trim);
        let token = value(TOKEN)?;
        let is_token = token.strip_prefix("enr_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !is_token {
            return Err(malformed(TOKEN));
        }
        Ok(Self {
            server_url: server_address(value(SERVER_URL)?).ok_or(malformed(SERVER_URL))?,
            moderator: moderator.to_base64url(),
            holders: holders
                .filter(|key| !key.is_empty())
                .map(str::to_owned)
                .collect(),
            device_name: device_name(value(DEVICE_NAME)?).ok_or(malformed(DEVICE_NAME))?,
            token: token.to_owned(),
        })
    }

    /// The address of the server.
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// The name of the computer in the console.
    #[must_use]
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// The public key of the moderator, whose rules the computer will obey.
    #[must_use]
    pub fn moderator(&self) -> &str {
        &self.moderator
    }

    /// The public keys of the others who can help to release the computer.
    #[must_use]
    pub fn holders(&self) -> &[String] {
        &self.holders
    }

    /// The lines for [`DAEMON_ENV`].
    fn lines(&self) -> [String; NAMES.len()] {
        [
            format!("{SERVER_URL}={}", self.server_url),
            format!("{MODERATOR_PK}={}", self.moderator),
            format!("{RELEASE_HOLDERS}={}", self.holders.join(",")),
            format!("{DEVICE_NAME}={}", quoted(&self.device_name)),
            format!("{TOKEN}={}", self.token),
        ]
    }
}

/// The address without a path. Plain HTTP is only for a server on the same computer, as in the console.
fn server_address(text: &str) -> Option<String> {
    let url = reqwest::Url::parse(text).ok()?;
    let is_local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    let is_plain = url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    let is_allowed = url.scheme() == "https" || (url.scheme() == "http" && is_local);
    (is_plain && is_allowed).then(|| url.origin().ascii_serialization())
}

/// Reads a name between double quotes, as the console writes it.
fn device_name(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut name = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        name.push(match c {
            '\\' => chars
                .next()
                .filter(|c| matches!(c, '"' | '\\' | '$' | '`'))?,
            '"' | '$' | '`' => return None,
            c if c.is_control() => return None,
            c => c,
        });
    }
    let is_name = !name.trim().is_empty() && name.chars().count() <= LONGEST_NAME;
    is_name.then_some(name)
}

/// systemd reads what is between the quotes as it was typed.
fn quoted(name: &str) -> String {
    let mut text = String::from('"');
    for c in name.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            text.push('\\');
        }
        text.push(c);
    }
    text.push('"');
    text
}

/// The file from the console, which stays open so that the same one is emptied later.
pub struct SettingsFile {
    file: File,
    can_empty: bool,
}

impl SettingsFile {
    /// Open the file and read what is in it.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if it is no text file of a usual size, or cannot be read.
    pub fn open(path: &Path) -> io::Result<(Self, String)> {
        if !fs::metadata(path)?.is_file() {
            return Err(io::Error::other("it is not a file"));
        }
        // It can be on something that nobody can write to.
        let (mut file, can_empty) = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => (file, true),
            Err(_) => (File::open(path)?, false),
        };
        let mut text = String::new();
        (&mut file)
            .take(LARGEST_FILE + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > LARGEST_FILE {
            return Err(io::Error::other("it is too large"));
        }
        Ok((Self { file, can_empty }, text))
    }

    /// Take the token away. Returns whether the file is empty now.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.can_empty
            && self
                .file
                .set_len(0)
                .and_then(|()| self.file.sync_all())
                .is_ok()
    }
}

/// What this asks of the system.
pub trait System {
    /// Start the daemon now and with every start of the computer.
    ///
    /// # Errors
    ///
    /// Returns the reason if that failed.
    fn start_daemon(&self) -> Result<(), String>;

    /// Stop it, and do not start it again.
    ///
    /// # Errors
    ///
    /// Returns the reason if that failed.
    fn stop_daemon(&self) -> Result<(), String>;

    /// Whether Vigil answers lookups, also those that it passes on.
    fn answers_lookups(&self) -> bool;

    /// Mark a file so that nobody can change it by accident. Returns whether that worked.
    fn lock(&self, path: &Path) -> bool;
}

/// This computer, with systemd.
pub struct ThisComputer;

fn systemctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemctl: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    Err(format!("systemctl {}: {}", args.join(" "), said.trim()))
}

impl System for ThisComputer {
    fn start_daemon(&self) -> Result<(), String> {
        systemctl(&["enable", UNIT])?;
        // Not `start`: one that runs already would go on with the settings from before.
        systemctl(&["restart", UNIT])
    }

    fn stop_daemon(&self) -> Result<(), String> {
        systemctl(&["disable", "--now", UNIT])
    }

    fn answers_lookups(&self) -> bool {
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        probe_dns_proxy(proxy, DNS_PROBE_TIMEOUT) == Some(true)
    }

    fn lock(&self, path: &Path) -> bool {
        Command::new("chattr")
            .arg("+i")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
}

/// Why the computer was not set up, or not completely.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// It has a device already.
    #[error("this computer has joined Vigil already, so nothing was changed")]
    AlreadyJoined,

    /// It has a release from before.
    #[error(
        "this computer was released before, so nothing was changed. Remove the package of vigil-daemon with its \
         settings and install it again. The guide says how"
    )]
    Released,

    /// There are two resolver settings from before Vigil, and one would be lost.
    #[error(
        "{RESOLV_CONF_BEFORE} has a resolver from before Vigil, but {RESOLV_CONF} is another one, so nothing was \
         changed. Decide which one is right, and delete the first file"
    )]
    TwoResolvers,

    /// A file could not be read or written.
    #[error("{0}: {1}")]
    File(&'static str, io::Error),

    /// The service did not start.
    #[error("the service of Vigil could not be started, so the computer did not join. {0}")]
    NotStarted(String),

    /// The daemon did not enroll in time.
    #[error(
        "the computer did not join, and the service was stopped again. Lookups work as before. The reason is in the \
         log, in the first such message: journalctl -u vigil-daemon.service -g 'could not start'. If the token was used \
         or is too old, make new settings in the console before you try again"
    )]
    NotJoined,

    /// It is enrolled, but the resolver was not changed.
    #[error(
        "the computer joined, but Vigil does not answer lookups, so {RESOLV_CONF} was not changed and websites may \
         not open. Look at the log: journalctl -u vigil-daemon.service. Then follow \"System Resolver\" in the guide"
    )]
    NoAnswer,

    /// It is enrolled, but the resolver could not be changed.
    #[error(
        "the computer joined, but {RESOLV_CONF} could not be changed, so websites may not open: {0}. Follow \
         \"System Resolver\" in the guide"
    )]
    Resolver(io::Error),
}

/// What a setup did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    /// Whether the resolver settings are locked against changes by accident.
    pub is_locked: bool,
}

/// Sets up the computer whose files are below one root directory.
pub struct Setup<'a> {
    root: &'a Path,
    state_dir: &'a Path,
    system: &'a dyn System,
    patience: Duration,
}

impl<'a> Setup<'a> {
    /// `root` is `/`, except in tests. `patience` is how long the daemon has for each of two steps: joining, and
    /// answering lookups.
    #[must_use]
    pub const fn new(
        root: &'a Path,
        state_dir: &'a Path,
        system: &'a dyn System,
        patience: Duration,
    ) -> Self {
        Self {
            root,
            state_dir,
            system,
            patience,
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// Whether this computer can be set up. Changes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`SetupError`] with the reason if it cannot.
    pub fn check(&self) -> Result<(), SetupError> {
        if holds_device(self.state_dir) {
            return Err(SetupError::AlreadyJoined);
        }
        // One that cannot be read is there as well.
        let is_released = !matches!(read_release_proof(self.state_dir), Ok(None))
            || !matches!(read_exit_proof(self.state_dir), Ok(None));
        if is_released {
            return Err(SetupError::Released);
        }
        if exists(&self.at(RESOLV_CONF_BEFORE)) && !self.has_vigil_resolver() {
            return Err(SetupError::TwoResolvers);
        }
        Ok(())
    }

    /// Write the settings, start the daemon, wait until it joined, and send the lookups of the system to it. `joined`
    /// is called once the token is used up.
    ///
    /// # Errors
    ///
    /// Returns [`SetupError`] with the step that failed and what is changed by then.
    pub fn run(&self, settings: &Settings, joined: impl FnOnce()) -> Result<Finished, SetupError> {
        self.check()?;
        let file = |err| SetupError::File(DAEMON_ENV, err);
        self.write_settings(&settings.lines()).map_err(file)?;
        let started = self.system.start_daemon();
        let has_joined = started.is_ok() && self.wait_for(|| holds_device(self.state_dir));
        if !has_joined {
            let stopped = self.system.stop_daemon();
            // It can have joined at the last moment. Then it has to go on.
            if !holds_device(self.state_dir) {
                self.remove_token().map_err(file)?;
                started.map_err(SetupError::NotStarted)?;
                stopped.map_err(SetupError::NotStarted)?;
                return Err(SetupError::NotJoined);
            }
            self.system.start_daemon().map_err(SetupError::NotStarted)?;
        }
        joined();
        // Without it the computer works, and what is said after an exit is only less certain.
        if let Err(err) = enrolled_device::replace(self.root, self.state_dir) {
            tracing::warn!(error = %err, "could not note which device this is");
        }
        self.remove_token().map_err(file)?;
        if !self.wait_for(|| self.system.answers_lookups()) {
            return Err(SetupError::NoAnswer);
        }
        self.point_resolver().map_err(SetupError::Resolver)?;
        Ok(Finished {
            is_locked: self.system.lock(&self.at(RESOLV_CONF)),
        })
    }

    fn wait_for(&self, is_done: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + self.patience;
        loop {
            if is_done() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(LOOK_AGAIN.min(self.patience));
        }
    }

    /// Replace the five settings, and keep every other line that an administrator has there.
    fn write_settings(&self, lines: &[String]) -> io::Result<()> {
        let path = self.at(DAEMON_ENV);
        let before = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(err),
        };
        let others = before.lines().filter(|line| {
            let name = line.split_once('=').map(|(name, _)| name.trim());
            !name.is_some_and(|name| NAMES.contains(&name))
        });
        let text: Vec<&str> = others.chain(lines.iter().map(String::as_str)).collect();
        replace(&path, &(text.join("\n") + "\n"))
    }

    fn remove_token(&self) -> io::Result<()> {
        let path = self.at(DAEMON_ENV);
        let text = fs::read_to_string(&path)?;
        let is_token = |line: &&str| {
            line.split_once('=')
                .is_some_and(|(name, _)| name.trim() == TOKEN)
        };
        let kept: Vec<&str> = text.lines().filter(|line| !is_token(line)).collect();
        replace(&path, &(kept.join("\n") + "\n"))
    }

    fn has_vigil_resolver(&self) -> bool {
        fs::read_to_string(self.at(RESOLV_CONF)).is_ok_and(|text| is_vigil_resolv_conf(&text))
    }

    /// Keep the present file, or the link that it is, where a release looks for it, and write another one.
    fn point_resolver(&self) -> io::Result<()> {
        if self.has_vigil_resolver() {
            return Ok(());
        }
        let current = self.at(RESOLV_CONF);
        let before = self.at(RESOLV_CONF_BEFORE);
        // Somebody may have put one there since the check.
        if exists(&before) {
            return Err(io::Error::other(format!("{RESOLV_CONF_BEFORE} is there")));
        }
        let had_one = exists(&current);
        if had_one {
            fs::rename(&current, &before)?;
        }
        let write = || {
            // Not a file that is renamed: SELinux gives this one its label by its name.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&current)?;
            file.write_all((VIGIL_RESOLV_CONF.join("\n") + "\n").as_bytes())?;
            // Every program has to read it, whatever the umask is.
            file.set_permissions(fs::Permissions::from_mode(0o644))
        };
        let written = write();
        if written.is_err() && had_one {
            fs::rename(&before, &current)?;
        }
        written
    }
}

/// Write a file that only root can read, so that no reader ever sees a part of it.
fn replace(path: &Path, text: &str) -> io::Result<()> {
    let new = path.with_extension("env.new");
    match fs::remove_file(&new) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, path)
}

/// `key` in groups of four letters, which are easier to compare than one long line.
#[must_use]
pub fn in_groups(key: &str) -> String {
    let letters: Vec<char> = key.chars().collect();
    let groups: Vec<String> = letters.chunks(4).map(String::from_iter).collect();
    groups.join(" ")
}
