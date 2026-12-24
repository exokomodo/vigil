//! What the daemon keeps in its state directory, so that a restart continues as the same device.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vigil_core::{GrantUses, ReleaseKeyHolders, SignedEnvelope};

use crate::outbox::Outbox;

/// Version of the file layout. A daemon refuses a file with a number it does not know.
const FORMAT: u32 = 2;

/// Layout without [`DaemonState::release_holders`]. The file is replaced by one in the current layout with
/// the next save.
const FORMAT_WITH_ONE_KEY: u32 = 1;

const STATE_FILE: &str = "state.json";
const TEMPORARY_FILE: &str = "state.json.tmp";
const LOCK_FILE: &str = "lock";

/// Errors from [`StateStore`].
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Reading or writing a file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory concerned.
        path: PathBuf,
        /// What went wrong.
        source: io::Error,
    },

    /// Another daemon uses the directory.
    #[error("{0} is in use by another vigil-daemon")]
    InUse(PathBuf),

    /// The file is not something this version wrote.
    #[error("{path} cannot be read ({reason}). To enroll again as a new device, remove it")]
    Unreadable {
        /// The state file.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
}

/// The identity of an enrolled device and everything it must not forget.
///
/// It holds the device's private key and offline secret, so it has no `Debug` output.
#[derive(Clone, Serialize, Deserialize)]
pub struct DaemonState {
    /// [`FORMAT`], or [`FORMAT_WITH_ONE_KEY`] in a file of an earlier version.
    format: u32,
    /// Device ID that the server assigned.
    pub device_id: String,
    /// Device private key.
    pub device_key_b64: String,
    /// Secret for offline codes.
    pub offline_secret_b64: String,
    /// Moderator key pinned at enrollment.
    pub moderator_pk_b64: String,
    /// The keys that can release the device. Only a file of an earlier version has none, and then the
    /// pinned moderator key is the only one.
    #[serde(default)]
    pub release_holders: Option<ReleaseKeyHolders>,
    /// Server key received at enrollment.
    pub server_pk_b64: String,
    /// Highest sequence number the server may have seen.
    pub last_seq: u64,
    /// Highest offline challenge counter issued.
    pub offline_counter: u32,
    /// Latest trusted time.
    pub clock_high_water: u64,
    /// The policy in force, still signed. Its version is the floor for the next one.
    pub policy: Option<SignedEnvelope>,
    /// Events and counters the server has not acknowledged.
    pub outbox: Outbox,
    /// Hashes of the grants that were reported as unreadable, so that each is reported once.
    pub unreadable_grants: BTreeSet<String>,
    /// Uses of single-use grants. Files from before they were recorded do not have it.
    #[serde(default)]
    pub grant_uses: GrantUses,
    /// Hashes of the releases and key holder changes that were refused, so that each is reported once.
    #[serde(default)]
    pub refused_releases: BTreeSet<String>,
    /// Whether a verified release ended enforcement. Only the final report is still to be sent.
    pub released: bool,
    /// Whether the daemon was asked to stop and saved this on its way out.
    pub stopped_cleanly: bool,
    /// When this was saved, by the device's wall clock.
    pub saved_at: u64,
}

impl DaemonState {
    /// State of a device that was just enrolled.
    #[must_use]
    pub fn new(
        device_id: String,
        device_key_b64: String,
        offline_secret_b64: String,
        moderator_pk_b64: String,
        server_pk_b64: String,
        release_holders: ReleaseKeyHolders,
    ) -> Self {
        Self {
            format: FORMAT,
            device_id,
            device_key_b64,
            offline_secret_b64,
            moderator_pk_b64,
            release_holders: Some(release_holders),
            server_pk_b64,
            last_seq: 0,
            offline_counter: 0,
            clock_high_water: 0,
            policy: None,
            outbox: Outbox::default(),
            unreadable_grants: BTreeSet::new(),
            grant_uses: GrantUses::default(),
            refused_releases: BTreeSet::new(),
            released: false,
            stopped_cleanly: false,
            saved_at: 0,
        }
    }
}

/// A state directory, held by one daemon at a time.
#[derive(Debug)]
pub struct StateStore {
    dir: PathBuf,
    /// Locked for as long as the store exists.
    _lock: File,
}

impl StateStore {
    /// Open `dir`, creating it for the current user alone if it does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the directory cannot be written or another daemon uses it.
    pub fn open(dir: &Path) -> Result<Self, StateError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|e| io_error(dir, e))?;

        let path = dir.join(LOCK_FILE);
        let lock = private_file()
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        match lock.try_lock() {
            Ok(()) => Ok(Self {
                dir: dir.to_owned(),
                _lock: lock,
            }),
            Err(fs::TryLockError::WouldBlock) => Err(StateError::InUse(dir.to_owned())),
            Err(fs::TryLockError::Error(e)) => Err(io_error(&path, e)),
        }
    }

    /// Read the saved state. `None` means that no device was enrolled from this directory.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if a file exists but cannot be used. It is never treated as absent,
    /// because enrolling again would leave the old device looking as if it went silent.
    pub fn load(&self) -> Result<Option<DaemonState>, StateError> {
        let path = self.dir.join(STATE_FILE);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(&path, e)),
        };
        let unreadable = |reason| StateError::Unreadable {
            path: path.clone(),
            reason,
        };
        // The parser's message can quote the file, which holds the device key.
        let state: DaemonState = serde_json::from_slice(&raw)
            .map_err(|e| unreadable(format!("invalid at line {}", e.line())))?;
        match (state.format, &state.release_holders) {
            (FORMAT, Some(_)) | (FORMAT_WITH_ONE_KEY, None) => {}
            (FORMAT | FORMAT_WITH_ONE_KEY, _) => {
                return Err(unreadable("the release key holders do not fit".to_owned()));
            }
            (other, _) => return Err(unreadable(format!("unknown format {other}"))),
        }
        Ok(Some(state))
    }

    /// Replace the saved state in one step. A crash leaves either the old or the new file.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub fn save(&self, state: &DaemonState) -> Result<(), StateError> {
        let temporary = self.dir.join(TEMPORARY_FILE);
        let write = || -> io::Result<()> {
            // Created anew each time, so that the file has these permissions and not those of a
            // leftover.
            match fs::remove_file(&temporary) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = private_file().create_new(true).open(&temporary)?;
            file.write_all(&serde_json::to_vec(state)?)?;
            file.sync_all()?;
            fs::rename(&temporary, self.dir.join(STATE_FILE))?;
            self.sync_dir()
        };
        write().map_err(|e| io_error(&temporary, e))
    }

    /// Forget the device after its release was reported.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be removed.
    pub fn clear(&self) -> Result<(), StateError> {
        let path = self.dir.join(STATE_FILE);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_error(&path, e)),
            _ => self.sync_dir().map_err(|e| io_error(&self.dir, e)),
        }
    }

    /// Make a rename or removal survive a power cut. Windows has no equivalent.
    fn sync_dir(&self) -> io::Result<()> {
        if cfg!(unix) {
            File::open(&self.dir)?.sync_all()?;
        }
        Ok(())
    }
}

/// Options for a file that only the current user can read.
fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn io_error(path: &Path, source: io::Error) -> StateError {
    StateError::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::ModeratorKeypair;

    use super::*;

    fn state(device_id: &str) -> DaemonState {
        let blank = String::new;
        let key = ModeratorKeypair::generate().public_key().clone();
        DaemonState::new(
            device_id.to_owned(),
            blank(),
            blank(),
            blank(),
            blank(),
            ReleaseKeyHolders::from_single_key(key),
        )
    }

    #[test]
    fn state_survives_a_new_store_and_is_gone_after_a_release() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("state");
        let store = StateStore::open(&dir).expect("open");
        assert!(store.load().expect("load").is_none());
        let mut saved = state("dev_1");
        saved.last_seq = 41;
        store.save(&saved).expect("save");
        saved.last_seq = 42;
        store.save(&saved).expect("save again");
        drop(store);

        let store = StateStore::open(&dir).expect("open again");
        let loaded = store.load().expect("load").expect("state");
        assert_eq!(loaded.device_id, "dev_1");
        assert_eq!(loaded.last_seq, 42);
        store.clear().expect("clear");
        assert!(store.load().expect("load").is_none());
    }

    #[test]
    fn a_directory_serves_one_daemon_at_a_time() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = StateStore::open(tmp.path()).expect("open");
        assert!(matches!(
            StateStore::open(tmp.path()),
            Err(StateError::InUse(_))
        ));
        drop(first);
        StateStore::open(tmp.path()).expect("free again");
    }

    #[test]
    fn a_damaged_or_foreign_file_is_an_error_and_not_a_new_device() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let path = tmp.path().join(STATE_FILE);
        store.save(&state("dev_1")).expect("save");

        let whole = fs::read(&path).expect("read");
        fs::write(&path, &whole[..whole.len() / 2]).expect("truncate");
        assert!(matches!(store.load(), Err(StateError::Unreadable { .. })));

        let mut newer = state("dev_1");
        newer.format = FORMAT + 1;
        store.save(&newer).expect("save");
        assert!(matches!(store.load(), Err(StateError::Unreadable { .. })));
    }

    #[test]
    fn a_file_without_key_holders_is_only_accepted_from_an_earlier_version() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let mut saved = state("dev_1");
        saved.release_holders = None;
        store.save(&saved).expect("save");
        assert!(matches!(store.load(), Err(StateError::Unreadable { .. })));

        saved.format = FORMAT_WITH_ONE_KEY;
        store.save(&saved).expect("save");
        let loaded = store.load().expect("load").expect("state");
        assert!(loaded.release_holders.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_daemon_user_can_read_the_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("state");
        let store = StateStore::open(&dir).expect("open");
        // A leftover that everyone can read must not lend its permissions to the new file.
        let leftover = dir.join(TEMPORARY_FILE);
        fs::write(&leftover, "").expect("leftover");
        fs::set_permissions(&leftover, fs::Permissions::from_mode(0o644)).expect("chmod");
        store.save(&state("dev_1")).expect("save");

        let mode = |path: &Path| fs::metadata(path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(STATE_FILE)), 0o600);
    }
}
