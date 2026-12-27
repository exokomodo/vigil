//! Signing keys that come from a command, and the protection of key files.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use vigil_core::{
    CosignedEnvelope, MODERATOR_KEY_TEXT_PREFIX, ModeratorKeypair, ModeratorPublicKey,
    moderator_key_text,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
const PRINT: &str = "type";
#[cfg(not(windows))]
const PRINT: &str = "cat";

#[cfg(windows)]
const SAVE_STDIN: &str = "findstr v";
#[cfg(not(windows))]
const SAVE_STDIN: &str = "cat";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("vigil cli {label} {} {n}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("utf8").to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vigilctl(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vigilctl"));
    command.args(args);
    command
}

fn run(args: &[&str]) -> Output {
    vigilctl(args).output().expect("run vigilctl")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn succeed(args: &[&str]) -> Output {
    let output = run(args);
    assert!(output.status.success(), "{}", stderr(&output));
    output
}

fn new_key() -> (ModeratorKeypair, String) {
    let keypair = ModeratorKeypair::generate();
    let text = moderator_key_text(&keypair).to_string();
    (keypair, text)
}

fn key_body(key: &str) -> &str {
    key.trim()
        .strip_prefix(MODERATOR_KEY_TEXT_PREFIX)
        .expect("prefix")
}

fn assert_hides(output: &Output, key: &str) {
    let shown = [&output.stdout[..], &output.stderr[..]].concat();
    let shown = String::from_utf8_lossy(&shown).to_ascii_lowercase();
    assert!(
        !shown.contains(&key_body(key)[8..16].to_ascii_lowercase()),
        "the output shows the key"
    );
}

fn print_file(path: &str) -> String {
    format!("{PRINT} \"{path}\"")
}

fn write_policy(dir: &TempDir) -> String {
    let policy = dir.path("policy.toml");
    succeed(&["init-policy", "--user-id", "usr_cmd", "--out", &policy]);
    policy
}

const GRANT: [&str; 7] = [
    "sign-grant",
    "--device-id",
    "dev_01",
    "--scope",
    "pause_all",
    "--reason",
    "test",
];

#[test]
fn every_signing_command_reads_the_key_from_a_command() {
    let dir = TempDir::new("sign");
    let policy = write_policy(&dir);
    let key_path = dir.path("key.txt");
    let (_, key) = new_key();
    fs::write(&key_path, format!("{key}\n")).expect("write key");
    let command = print_file(&key_path);

    for base in [
        vec!["sign-policy", "--policy", policy.as_str()],
        [&GRANT[..], &["--grant-id", "grt_1", "--now", "4"]].concat(),
    ] {
        let from_command = succeed(&[&base[..], &["--key-cmd", &command]].concat());
        let from_file = succeed(&[&base[..], &["--key", &key_path]].concat());
        assert_eq!(from_command.stdout, from_file.stdout);
        assert_hides(&from_command, &key);

        let both = run(&[&base[..], &["--key", &key_path, "--key-cmd", &command]].concat());
        assert!(!both.status.success());
        assert!(!run(&base).status.success());
    }
}

#[test]
fn key_holders_sign_with_a_key_from_a_command() {
    let dir = TempDir::new("cosign");
    let [(first, first_text), (second, second_text)] = [new_key(), new_key()];
    let saved = |name: &str, key: &str| {
        let path = dir.path(name);
        fs::write(&path, key).expect("write key");
        path
    };
    let first_path = saved("first.txt", &first_text);
    let second_path = saved("second.txt", &second_text);
    let holders = [first.public_key(), second.public_key()].map(ModeratorPublicKey::to_base64url);
    let message = ["--device-id", "dev_01", "--reason", "test"];
    let release = ["sign-release", "--holders-version", "1"];
    let change = ["sign-key-holders", "--version", "2", "--holder"];
    let change = [&change[..], &[&holders[0], "--holder", &holders[1]]].concat();

    for (number, command) in [&release[..], &change].into_iter().enumerate() {
        let base = [command, &message].concat();
        let load = print_file(&first_path);
        let signed = succeed(&[&base[..], &["--key-cmd", &load]].concat());
        assert_hides(&signed, &first_text);
        assert!(!run(&base).status.success());
        let both = [&base[..], &["--key", &first_path, "--key-cmd", &load]].concat();
        assert!(!run(&both).status.success());

        let envelope = dir.path(&format!("signed{number}.json"));
        fs::write(&envelope, &signed.stdout).expect("write envelope");
        let base = ["cosign", "--envelope", &envelope];
        let load = print_file(&second_path);
        let from_command = succeed(&[&base[..], &["--key-cmd", &load]].concat());
        let from_file = succeed(&[&base[..], &["--key", &second_path]].concat());
        assert_eq!(from_command.stdout, from_file.stdout);
        assert_hides(&from_command, &second_text);
        assert!(!run(&base).status.success());
        let cosigned: CosignedEnvelope =
            serde_json::from_slice(&from_command.stdout).expect("envelope");
        let signers = cosigned.signatures.iter().map(|s| &*s.moderator_key_id);
        assert!(signers.eq([first.key_id(), second.key_id()]));
    }
}

#[test]
fn a_key_command_can_ask_on_the_terminal() {
    let dir = TempDir::new("prompt");
    let (_, key) = new_key();
    let mut child = vigilctl(&GRANT)
        .args([
            "--key-cmd",
            &format!("echo unlock the vault>&2 && {SAVE_STDIN}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run vigilctl");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{key}\n").as_bytes())
        .expect("answer");
    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("unlock the vault"));
    assert_hides(&output, &key);
    drop(dir);
}

#[test]
fn a_key_command_that_yields_no_key_is_refused_without_showing_its_output() {
    let dir = TempDir::new("refused");
    let (_, key) = new_key();
    let file = |name: &str, content: &[u8]| {
        let path = dir.path(name);
        fs::write(&path, content).expect("write");
        print_file(&path)
    };
    let good = file("good", key.as_bytes());
    let cut_short = &key[..key.len() - 1];
    let mut not_text = key.clone().into_bytes();
    not_text.push(0xFF);

    for (command, expected) in [
        (format!("{good} && exit 3"), "failed (exit"),
        (file("empty", b""), "printed nothing"),
        (file("blank", b" \r\n\n"), "printed nothing"),
        (file("short", cut_short.as_bytes()), "cut short"),
        (file("twice", key.repeat(2).as_bytes()), "usable key"),
        (file("other", key_body(&key).as_bytes()), "not a Vigil key"),
        (file("binary", &not_text), "not text"),
        (
            file("long", key.repeat(20_000).as_bytes()),
            "more than 16384",
        ),
        (format!("echo {key}"), "contains a signing key"),
    ] {
        let output = run(&[&GRANT[..], &["--key-cmd", &command]].concat());
        assert!(!output.status.success(), "{expected} was accepted");
        assert_eq!(output.stdout.len(), 0);
        assert!(
            stderr(&output).contains(expected),
            "{} does not say {expected}",
            stderr(&output)
        );
        assert_hides(&output, &key);
    }
}

#[test]
fn keygen_stores_a_key_that_the_same_command_then_signs_with() {
    let dir = TempDir::new("store");
    let entry = dir.path("entry");
    let public = dir.path("key.pub");
    let envelope = dir.path("signed.json");
    let policy = write_policy(&dir);
    let store = format!("{SAVE_STDIN} > \"{entry}\"");
    let load = print_file(&entry);
    let keygen = [
        "keygen",
        "--store",
        &store,
        "--key-cmd",
        &load,
        "--pub-out",
        &public,
    ];

    let output = succeed(&keygen);
    let saved = fs::read_to_string(&entry).expect("entry");
    assert_eq!(saved.trim_end().lines().count(), 1);
    assert_hides(&output, &saved);
    succeed(&[
        "sign-policy",
        "--policy",
        &policy,
        "--key-cmd",
        &load,
        "--out",
        &envelope,
    ]);
    succeed(&[
        "verify-policy",
        "--envelope",
        &envelope,
        "--pubkey",
        &public,
    ]);

    let again = run(&keygen);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("entry exists"));
    assert_eq!(fs::read_to_string(&entry).expect("entry"), saved);

    fs::write(&entry, "something else").expect("write");
    assert!(!run(&keygen).status.success());
    assert_eq!(fs::read_to_string(&entry).expect("entry"), "something else");
}

#[test]
fn keygen_does_not_report_a_key_that_was_not_stored() {
    let dir = TempDir::new("store-failed");
    let entry = dir.path("entry");
    let public = dir.path("key.pub");
    let load = print_file(&entry);
    let other = dir.path("other");
    let (_, other_key) = new_key();
    fs::write(&other, &other_key).expect("write");

    let print_new_key = format!("{SAVE_STDIN} && exit 3");
    let forget = SAVE_STDIN.to_owned();
    let swap = format!("{} > \"{entry}\"", print_file(&other));
    for (store, expected) in [
        (&print_new_key, "did not save"),
        (&forget, "cannot be read back"),
        (&swap, "a different key"),
    ] {
        let output = run(&[
            "keygen",
            "--store",
            store,
            "--key-cmd",
            &load,
            "--pub-out",
            &public,
        ]);
        assert!(!output.status.success(), "{expected} was accepted");
        assert_eq!(output.stdout.len(), 0);
        let shown = stderr(&output);
        assert!(shown.contains(expected), "{shown} does not say {expected}");
        assert!(!shown.contains(MODERATOR_KEY_TEXT_PREFIX));
        assert!(!Path::new(&public).exists());
    }
}

#[test]
fn keygen_store_needs_a_way_to_read_back_and_writes_no_file() {
    let dir = TempDir::new("store-args");
    let out = dir.path("key.json");
    let entry = dir.path("entry");
    let load = print_file(&entry);
    let store = format!("{SAVE_STDIN} > \"{entry}\"");
    for args in [
        vec!["keygen", "--store", store.as_str()],
        vec!["keygen", "--key-cmd", &load],
        vec![
            "keygen",
            "--store",
            &store,
            "--key-cmd",
            &load,
            "--out",
            &out,
        ],
    ] {
        assert!(!run(&args).status.success());
        assert!(!Path::new(&out).exists());
        assert!(!Path::new(&entry).exists());
    }
}

#[cfg(unix)]
mod unix {
    use std::io::Read as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn set_mode(path: &str, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn mode(path: &str) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn a_key_file_that_others_can_read_gets_a_warning() {
        let dir = TempDir::new("warn");
        let path = dir.path("key.txt");
        let (_, key) = new_key();
        fs::write(&path, &key).expect("write key");
        for (bits, warns) in [
            (0o600, false),
            (0o400, false),
            (0o640, true),
            (0o604, true),
            (0o644, true),
        ] {
            set_mode(&path, bits);
            let output = succeed(&[&GRANT[..], &["--key", &path]].concat());
            assert_eq!(stderr(&output).contains("warning:"), warns, "mode {bits:o}");
            assert_hides(&output, &key);
        }
    }

    #[test]
    fn keygen_replaces_a_readable_file_without_exposing_the_new_key() {
        let dir = TempDir::new("replace");
        let path = dir.path("key.json");
        let link = dir.path("link.json");
        fs::write(&path, "old").expect("write");
        set_mode(&path, 0o644);
        symlink(&path, &link).expect("symlink");
        let mut opened_before = fs::File::open(&path).expect("open");

        succeed(&["keygen", "--out", &link]);

        assert_eq!(mode(&path), 0o600);
        assert!(fs::symlink_metadata(&link).expect("link").is_symlink());
        succeed(&["key-text", "--key", &path]);
        let mut seen = String::new();
        opened_before.read_to_string(&mut seen).expect("read");
        assert_eq!(seen, "old");
        assert_eq!(fs::read_dir(&dir.0).expect("list").count(), 2);
    }

    #[test]
    fn keygen_creates_private_files_and_still_writes_to_devices() {
        let dir = TempDir::new("create");
        let path = dir.path("key.json");
        succeed(&["keygen", "--out", &path]);
        assert_eq!(mode(&path), 0o600);
        succeed(&["keygen", "--out", "/dev/null"]);
        assert!(!fs::metadata("/dev/null").expect("metadata").is_file());
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    /// A keychain of its own, so that the test never touches the one of whoever runs it.
    struct Keychain(String);

    impl Keychain {
        fn new(dir: &TempDir) -> Self {
            let keychain = Self(dir.path("test.keychain-db"));
            for action in ["create-keychain", "unlock-keychain"] {
                assert!(keychain.security(&[action, "-p", "test"]).success());
            }
            keychain
        }

        fn security(&self, args: &[&str]) -> std::process::ExitStatus {
            Command::new("security")
                .args(args)
                .arg(&self.0)
                .status()
                .expect("run security")
        }
    }

    impl Drop for Keychain {
        fn drop(&mut self) {
            self.security(&["delete-keychain"]);
        }
    }

    /// The recipe in `docs/signing-key-storage.md`, with a keychain named at the end of each command.
    #[test]
    fn the_keychain_recipe_stores_a_key_and_refuses_to_replace_it() {
        let dir = TempDir::new("keychain");
        let keychain = Keychain::new(&dir);
        let path = &keychain.0;
        let load =
            format!("security find-generic-password -a vigil -s vigil-signing-key -w '{path}'");
        let store = format!(
            "sed \"s|^|add-generic-password -a vigil -s vigil-signing-key -w |; s|$| '{path}'|\" | security -i"
        );
        let read_back = || {
            let output = Command::new("/bin/sh").args(["-c", &load]).output();
            String::from_utf8(output.expect("load").stdout).expect("utf8")
        };

        let stored = succeed(&["keygen", "--store", &store, "--key-cmd", &load]);
        let key = read_back();
        assert_hides(&stored, &key);
        succeed(&[&GRANT[..], &["--key-cmd", &load]].concat());

        let (_, other) = new_key();
        let mut again = Command::new("/bin/sh")
            .args(["-c", &store])
            .stdin(Stdio::piped())
            .spawn()
            .expect("run store");
        let mut stdin = again.stdin.take().expect("stdin");
        stdin
            .write_all(format!("{other}\n").as_bytes())
            .expect("write key");
        drop(stdin);
        assert!(!again.wait().expect("wait").success());
        assert_eq!(read_back(), key);
    }
}
