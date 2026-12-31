//! `vigil-daemon set-up` changes nothing until everything is right, never touches a computer that joined, and keeps
//! the resolver as it was if the setup fails.
#![cfg(target_os = "linux")]

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair};
use vigil_daemon::enrolled_device::{self, DEVICE_RECORD};
use vigil_daemon::set_up::{
    DAEMON_ENV, Finished, Settings, SettingsError, SettingsFile, Setup, SetupError, System,
    in_groups,
};
use vigil_daemon::system_restore::RESOLV_CONF_BEFORE;

const RESOLV_CONF: &str = "/etc/resolv.conf";
const OLD_RESOLVER: &str = "nameserver 192.0.2.1\n";
const VIGIL_RESOLVER: &str = "nameserver 127.0.0.1\noptions edns0\n";
const NAME: &str = r#"Sam's "big" $HOME \ computer"#;

fn key() -> String {
    ModeratorKeypair::generate().public_key().to_base64url()
}

fn token() -> String {
    format!("enr_{}", Uuid::new_v4().simple())
}

/// The lines that the console writes.
fn lines(token: &str) -> [(&'static str, String); 5] {
    [
        ("VIGIL_SERVER_URL", "https://vigil.example.test".to_owned()),
        ("VIGIL_MODERATOR_PK", key()),
        ("VIGIL_RELEASE_HOLDERS", format!("{},{}", key(), key())),
        (
            "VIGIL_DEVICE_NAME",
            r#""Sam's \"big\" \$HOME \\ computer""#.to_owned(),
        ),
        ("VIGIL_ENROLLMENT_TOKEN", token.to_owned()),
    ]
}

fn text(lines: &[(&str, String)]) -> String {
    let lines = lines
        .iter()
        .map(|(name, value)| format!("{name}={value}\n"));
    lines.collect()
}

fn settings() -> Settings {
    parse(&text(&lines(&token()))).expect("settings")
}

fn parse(text: &str) -> Result<Settings, SettingsError> {
    Settings::parse(text)
}

#[derive(PartialEq)]
enum Joins {
    AtStart,
    WhileItIsStopped,
    Never,
}

/// A computer in a temporary directory, whose daemon does what a test says.
struct Computer {
    root: tempfile::TempDir,
    joins: Joins,
    answers: bool,
    starts: bool,
    calls: RefCell<Vec<&'static str>>,
    /// The settings when the daemon was started first.
    env_at_start: RefCell<String>,
    had_vigil_resolver: Cell<bool>,
}

impl Computer {
    fn new() -> Self {
        let computer = Self {
            root: tempfile::tempdir().expect("tempdir"),
            joins: Joins::AtStart,
            answers: true,
            starts: true,
            calls: RefCell::default(),
            env_at_start: RefCell::default(),
            had_vigil_resolver: Cell::new(false),
        };
        fs::create_dir_all(computer.at("/etc/vigil")).expect("directory");
        fs::create_dir_all(computer.state_dir()).expect("directory");
        fs::write(computer.at(RESOLV_CONF), OLD_RESOLVER).expect("write");
        computer
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn state_dir(&self) -> PathBuf {
        self.at("/var/lib/vigil")
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).expect("read")
    }

    fn join(&self) {
        let key = ServerKeypair::from_secret_bytes(&[7; 32]);
        let key = key.public_key().to_base64url();
        let state = serde_json::json!({ "device_id": "dev_new", "server_pk_b64": key });
        fs::write(self.state_dir().join("state.json"), state.to_string()).expect("write");
    }

    fn set_up(&self) -> (Result<Finished, SetupError>, bool) {
        let mut joined = false;
        let state_dir = self.state_dir();
        let setup = Setup::new(self.root.path(), &state_dir, self, Duration::ZERO);
        let result = setup.run(&settings(), || joined = true);
        (result, joined)
    }

    /// The settings without the token, and no part of a file left beside them.
    fn assert_no_token(&self) {
        assert!(
            !self.read(DAEMON_ENV).contains("enr_"),
            "the token is there"
        );
        let files = fs::read_dir(self.at("/etc/vigil")).expect("directory");
        for file in files.flatten() {
            let text = fs::read_to_string(file.path()).unwrap_or_default();
            assert!(!text.contains("enr_"), "the token is in another file");
        }
    }

    fn assert_old_resolver(&self) {
        assert_eq!(self.read(RESOLV_CONF), OLD_RESOLVER);
        assert!(!self.at(RESOLV_CONF_BEFORE).exists());
    }
}

impl System for Computer {
    fn start_daemon(&self) -> Result<(), String> {
        self.calls.borrow_mut().push("start");
        if self.env_at_start.borrow().is_empty() {
            *self.env_at_start.borrow_mut() = self.read(DAEMON_ENV);
        }
        if !self.starts {
            return Err("no such unit".to_owned());
        }
        if self.joins == Joins::AtStart {
            self.join();
        }
        Ok(())
    }

    fn stop_daemon(&self) -> Result<(), String> {
        self.calls.borrow_mut().push("stop");
        if self.joins == Joins::WhileItIsStopped {
            self.join();
        }
        Ok(())
    }

    fn answers_lookups(&self) -> bool {
        let is_vigil = self.read(RESOLV_CONF) == VIGIL_RESOLVER;
        self.had_vigil_resolver.set(is_vigil);
        self.answers
    }

    fn lock(&self, path: &Path) -> bool {
        self.calls.borrow_mut().push("lock");
        path == self.at(RESOLV_CONF)
    }
}

#[test]
fn a_computer_joins_and_then_sends_its_lookups_to_vigil() {
    let computer = Computer::new();
    let own = "# a line of the administrator\nVIGIL_USAGE_ACCOUNT=sam\n";
    let old = format!("{own}VIGIL_MODERATOR_PK=\n VIGIL_ENROLLMENT_TOKEN=enr_old\n");
    fs::write(computer.at(DAEMON_ENV), old).expect("write");

    let (result, joined) = computer.set_up();
    assert_eq!(result.expect("set up"), Finished { is_locked: true });
    assert!(joined);
    assert_eq!(*computer.calls.borrow(), ["start", "lock"]);

    let at_start = computer.env_at_start.borrow();
    assert!(at_start.starts_with(own), "a line of somebody else is gone");
    assert_eq!(at_start.matches("VIGIL_MODERATOR_PK=").count(), 1);
    assert_eq!(at_start.matches("VIGIL_ENROLLMENT_TOKEN=enr_").count(), 1);
    assert!(!at_start.contains("enr_old"), "the old token was used");
    assert!(at_start.contains(r#"VIGIL_DEVICE_NAME="Sam's \"big\" \$HOME \\ computer""#));

    computer.assert_no_token();
    assert!(computer.read(DAEMON_ENV).starts_with(own));
    let mode = |path| {
        fs::metadata(computer.at(path))
            .expect("file")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(DAEMON_ENV), 0o600);
    assert_eq!(mode(RESOLV_CONF), 0o644);
    assert!(
        !computer.had_vigil_resolver.get(),
        "the resolver came first"
    );
    assert_eq!(computer.read(RESOLV_CONF), VIGIL_RESOLVER);
    assert_eq!(computer.read(RESOLV_CONF_BEFORE), OLD_RESOLVER);
    assert_eq!(recorded(&computer), "dev_new");
}

fn recorded(computer: &Computer) -> String {
    let record = enrolled_device::read(computer.root.path()).expect("readable");
    record.expect("a record").device_id
}

#[test]
fn a_setup_replaces_the_record_of_a_device_whose_state_was_lost() {
    let computer = Computer::new();
    let old = r#"{"device_id":"dev_old","server_pk_b64":"another"}"#;
    fs::write(computer.at(DEVICE_RECORD), old).expect("write");
    computer.set_up().0.expect("set up");
    assert_eq!(recorded(&computer), "dev_new");
}

#[test]
fn a_resolver_that_is_a_link_is_kept_as_one() {
    let computer = Computer::new();
    let link = computer.at(RESOLV_CONF);
    let target = computer.at("/etc/stub-resolv.conf");
    fs::rename(&link, &target).expect("rename");
    symlink(&target, &link).expect("link");
    computer.set_up().0.expect("set up");
    assert_eq!(fs::read_to_string(&target).expect("read"), OLD_RESOLVER);
    assert_eq!(
        fs::read_link(computer.at(RESOLV_CONF_BEFORE)).expect("a link"),
        target
    );
    assert!(!link.is_symlink());
    assert_eq!(computer.read(RESOLV_CONF), VIGIL_RESOLVER);
}

#[test]
fn a_computer_that_joined_or_was_released_is_left_alone() {
    let computer = Computer::new();
    computer.join();
    assert!(matches!(
        computer.set_up().0,
        Err(SetupError::AlreadyJoined)
    ));

    let [released, left] = ["release.json", "solo-exit.json"].map(|name| {
        let computer = Computer::new();
        let proof = computer.state_dir().join(name);
        fs::write(proof, "it cannot be read").expect("write");
        assert!(matches!(computer.set_up().0, Err(SetupError::Released)));
        computer
    });

    for computer in [computer, released, left] {
        assert!(
            !computer.at(DAEMON_ENV).exists(),
            "the settings were written"
        );
        assert!(computer.calls.borrow().is_empty());
        computer.assert_old_resolver();
    }
}

#[test]
fn a_second_resolver_from_before_is_not_lost() {
    let computer = Computer::new();
    fs::write(computer.at(RESOLV_CONF_BEFORE), "nameserver 192.0.2.2\n").expect("write");
    assert!(matches!(computer.set_up().0, Err(SetupError::TwoResolvers)));
    assert!(computer.calls.borrow().is_empty());

    // As on a computer whose resolver was changed by hand already.
    fs::write(computer.at(RESOLV_CONF), VIGIL_RESOLVER).expect("write");
    computer.set_up().0.expect("set up");
    assert_eq!(computer.read(RESOLV_CONF_BEFORE), "nameserver 192.0.2.2\n");
}

#[test]
fn a_setup_that_fails_leaves_no_token_and_no_new_resolver() {
    for (starts, refused) in [(true, "did not join"), (false, "no such unit")] {
        let computer = Computer {
            joins: Joins::Never,
            starts,
            ..Computer::new()
        };
        let (result, joined) = computer.set_up();
        let error = result.expect_err("it did not join").to_string();
        assert!(error.contains(refused), "another reason");
        assert!(!joined, "the file would be emptied");
        assert_eq!(*computer.calls.borrow(), ["start", "stop"]);
        computer.assert_no_token();
        computer.assert_old_resolver();
    }
}

#[test]
fn a_computer_that_joins_at_the_last_moment_goes_on() {
    let computer = Computer {
        joins: Joins::WhileItIsStopped,
        ..Computer::new()
    };
    let (result, joined) = computer.set_up();
    result.expect("set up");
    assert!(joined);
    assert_eq!(*computer.calls.borrow(), ["start", "stop", "start", "lock"]);
    computer.assert_no_token();
}

#[test]
fn the_resolver_stays_if_vigil_does_not_answer() {
    let computer = Computer {
        answers: false,
        ..Computer::new()
    };
    let (result, joined) = computer.set_up();
    assert!(matches!(result, Err(SetupError::NoAnswer)));
    assert!(joined);
    assert_eq!(*computer.calls.borrow(), ["start"], "a joined one goes on");
    computer.assert_no_token();
    computer.assert_old_resolver();
}

#[test]
fn settings_are_read_as_the_console_wrote_them() {
    let lines = lines(&token());
    let dos = text(&lines).replace('\n', "\r\n") + "\r\n";
    for text in [text(&lines), dos] {
        let settings = parse(&text).expect("settings");
        assert_eq!(settings.server_url(), "https://vigil.example.test");
        assert_eq!(settings.device_name(), NAME);
        assert_eq!(settings.moderator(), lines[1].1);
        assert_eq!(settings.holders().join(","), lines[2].1);
    }
}

#[test]
fn the_file_that_the_console_saves_is_accepted() {
    // web/tests/add-device.test.mjs writes the same file.
    let settings = parse(include_str!("../testdata/setup.vigil")).expect("settings");
    assert_eq!(
        settings.device_name(),
        r#"Zoë's "2nd" $HOME `id` \ <b>computer</b> #;"#
    );
    assert_eq!(settings.holders().len(), 2);
}

#[test]
fn nothing_but_the_settings_of_the_console_is_accepted() {
    let token = token();
    let good = lines(&token);
    let with = |at: usize, value: &str| {
        let mut lines = good.clone();
        value.clone_into(&mut lines[at].1);
        parse(&text(&lines)).err()
    };
    for (at, name, values) in [
        (
            0,
            "VIGIL_SERVER_URL",
            vec![
                "",
                "vigil.example.test",
                "http://vigil.example.test",
                "https://sam@vigil.example.test",
                "https://vigil.example.test/other",
                "https://vigil.example.test/?a=b",
                "file:///etc/passwd",
            ],
        ),
        (1, "VIGIL_MODERATOR_PK", vec!["", "short"]),
        (2, "VIGIL_RELEASE_HOLDERS", vec!["short", &good[1].1]),
        (
            3,
            "VIGIL_DEVICE_NAME",
            vec![
                "",
                "desk",
                r#""""#,
                r#"" ""#,
                r#""a"b""#,
                r#""a\""#,
                r#""$HOME""#,
                "\"a\tb\"",
            ],
        ),
        (
            4,
            "VIGIL_ENROLLMENT_TOKEN",
            vec!["", "enr_", "enr_a b", "x"],
        ),
    ] {
        for value in values {
            let refused = with(at, value);
            assert_eq!(
                refused,
                Some(SettingsError::Malformed(name)),
                "setting {at}"
            );
        }
        let missing: Vec<_> = good.iter().filter(|(n, _)| *n != name).cloned().collect();
        let refused = parse(&text(&missing)).err();
        assert_eq!(refused, Some(SettingsError::Missing(name)));
        let twice = text(&good) + &text(&good[at..=at]);
        assert_eq!(parse(&twice).err(), Some(SettingsError::Twice(name)));
    }
    let long = format!("\"{}\"", "x".repeat(101));
    assert!(with(3, &long).is_some());
    assert!(
        with(2, "").is_none(),
        "the console allows it, with a warning"
    );
    assert!(
        with(0, "http://127.0.0.1:8080").is_none(),
        "to try Vigil out"
    );
    for line in ["VIGIL_BROWSER_SOCKET=/x", "LD_PRELOAD=/x", "# note", "x"] {
        let refused = parse(&(text(&good) + line)).err();
        assert_eq!(refused, Some(SettingsError::UnknownLine(6)));
    }
}

#[test]
fn the_file_is_emptied_and_not_another_one_with_its_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("setup.vigil");
    fs::write(&path, "the settings").expect("write");
    let (file, text) = SettingsFile::open(&path).expect("open");
    assert_eq!(text, "the settings");
    let moved = dir.path().join("moved");
    fs::rename(&path, &moved).expect("rename");
    fs::write(&path, "something else").expect("write");
    assert!(file.empty());
    assert_eq!(fs::read_to_string(&moved).expect("read"), "");
    assert_eq!(fs::read_to_string(&path).expect("read"), "something else");

    assert!(SettingsFile::open(dir.path()).is_err(), "a directory");
    fs::write(&path, "x".repeat(20_000)).expect("write");
    assert!(SettingsFile::open(&path).is_err(), "too large");
}

#[test]
fn a_key_is_shown_in_groups_of_four_and_nothing_of_it_is_left_out() {
    let key = key();
    let shown = in_groups(&key);
    assert!(shown.split(' ').rev().skip(1).all(|group| group.len() == 4));
    assert!(shown.replace(' ', "") == key, "the key was changed");
    assert_eq!(in_groups("abcdefghij"), "abcd efgh ij");
    assert_eq!(in_groups(""), "");
}
