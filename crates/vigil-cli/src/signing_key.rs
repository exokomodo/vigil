//! Where `vigilctl` gets the Moderator signing key from, and where `keygen` puts a new one.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Args;
use vigil_core::{
    MODERATOR_KEY_TEXT_PREFIX, ModeratorKeypair, moderator_key_text, parse_moderator_key,
};
use zeroize::Zeroizing;

use crate::key_command::{KeyCommandError, read_key, store_key};

const KEEP_OLDER_KEY: &str =
    "Before you delete an entry with this name, check that it does not hold a key you already use";

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct KeySource {
    /// File with the Moderator signing key: one line of text, or JSON from `vigilctl keygen`.
    #[arg(long)]
    key: Option<PathBuf>,

    /// Command that prints the Moderator signing key, for example from a password manager.
    /// Runs in `/bin/sh`, or `cmd.exe` on Windows. Never put the key itself in it.
    #[arg(long, value_name = "COMMAND")]
    key_cmd: Option<String>,
}

impl KeySource {
    pub fn load(&self) -> Result<ModeratorKeypair, String> {
        match (&self.key, &self.key_cmd) {
            (Some(path), None) => load_key_file(path),
            (None, Some(command)) => {
                read_key(command).map_err(|e| format!("cannot get the key from --key-cmd: {e}"))
            }
            _ => Err("provide either --key or --key-cmd".to_owned()),
        }
    }
}

pub fn load_key_file(path: &Path) -> Result<ModeratorKeypair, String> {
    let content = read_key_file(path).map_err(|e| {
        if holds_key_text(path) {
            "--key takes the path of a file, not the key itself. Save the key in a file that only you can read"
                .to_owned()
        } else {
            format!("failed to read key {}: {e}", path.display())
        }
    })?;
    parse_moderator_key(&content)
        .map_err(|e| format!("cannot use the key in {}: {e}", path.display()))
}

fn read_key_file(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let mut file = File::open(path)?;
    if others_can_read(&file.metadata()?) {
        eprintln!(
            "warning: the permissions of {} let other users of this computer read the key. Set them to 600",
            path.display()
        );
    }
    let mut content = Zeroizing::new(String::new());
    file.read_to_string(&mut content)?;
    Ok(content)
}

#[cfg(unix)]
fn others_can_read(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    metadata.is_file() && metadata.permissions().mode() & 0o044 != 0
}

#[cfg(not(unix))]
fn others_can_read(_metadata: &fs::Metadata) -> bool {
    false
}

fn holds_key_text(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .contains(MODERATOR_KEY_TEXT_PREFIX)
}

/// Create a key, hand it to `store`, and return it once `key_cmd` has read the same key back.
pub fn create_stored_key(store: &str, key_cmd: &str) -> Result<ModeratorKeypair, String> {
    match read_key(key_cmd) {
        Err(KeyCommandError::Failed(_) | KeyCommandError::Empty) => eprintln!(
            "note: --key-cmd found no key yet, which is expected for a new entry. Storing a new key"
        ),
        Err(e @ (KeyCommandError::HoldsKey | KeyCommandError::Io(_))) => {
            return Err(format!("cannot use --key-cmd: {e}"));
        }
        Ok(_) | Err(_) => {
            return Err(
                "--key-cmd already prints something, so the entry exists. No key was created. Use another name for the new entry"
                    .to_owned(),
            );
        }
    }

    let keypair = ModeratorKeypair::generate();
    store_key(store, &moderator_key_text(&keypair))
        .map_err(|e| format!("--store did not save the new key: {e}. {KEEP_OLDER_KEY}"))?;
    let stored = read_key(key_cmd).map_err(|e| {
        format!(
            "the new key cannot be read back with --key-cmd: {e}. Do not use it. {KEEP_OLDER_KEY}"
        )
    })?;
    if stored.public_key() != keypair.public_key() {
        return Err(format!(
            "--key-cmd reads back a different key. Do not use the new key. {KEEP_OLDER_KEY}"
        ));
    }
    Ok(keypair)
}

/// Write a key file that nobody else can read at any moment, also when it replaces an existing file.
#[cfg(unix)]
pub fn write_key_file(path: &Path, contents: &str) -> Result<(), String> {
    let failed = |e| format!("failed to write key file {}: {e}", path.display());
    match fs::metadata(path) {
        Ok(existing) if existing.is_file() => {
            replace_file(&fs::canonicalize(path).map_err(failed)?, contents).map_err(failed)
        }
        Ok(_) => fs::write(path, contents).map_err(failed),
        Err(_) => create_private(path, contents).map_err(failed),
    }
}

#[cfg(unix)]
fn replace_file(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.tmp", std::process::id()));
    let temporary = path.with_file_name(name);
    create_private(&temporary, contents)?;
    fs::rename(&temporary, path).inspect_err(|_| {
        let _ = fs::remove_file(&temporary);
    })
}

#[cfg(unix)]
fn create_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .inspect_err(|_| {
            let _ = fs::remove_file(path);
        })
}

#[cfg(not(unix))]
pub fn write_key_file(path: &Path, contents: &str) -> Result<(), String> {
    fs::write(path, contents)
        .map_err(|e| format!("failed to write key file {}: {e}", path.display()))
}
