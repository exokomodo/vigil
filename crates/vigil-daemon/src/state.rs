//! What the daemon keeps in its state directory, so that a restart continues as the same device.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::extension_watch::{ExtensionStates, PictureStates};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vigil_core::{
    AnswerRecord, BrowserProblem, CategoryReport, CosignedEnvelope, DeviceClock, DevicePublicKey,
    GrantUses, JournalError, OfflineTries, ReleaseError, ReleaseGrant, ReleaseKeyHolders,
    SignedEnvelope, SoloExitProof, UnlockGrant, UsageAggregator, UseReports, verify_release,
};
#[cfg(target_os = "linux")]
use vigil_core::{EnrolledDevice, ServerPublicKey};

use crate::ally_requests::AllyRequests;
use crate::app_limits::AppLimitTracker;
use crate::connection_watch::ConnectionCount;
use crate::denied_apps::DeniedApps;
use crate::journal::{JOURNAL_FILE, Journal};
use crate::learning_week::LearningWeek;
use crate::limit_watch::LimitWatch;
use crate::notices::Notices;
use crate::outbox::Outbox;
use crate::site_requests::SiteRequests;
use crate::solo_exit::SoloExits;
use crate::usage_today::UsageDay;
use crate::warnings::Warned;

/// Version of the file layout. A daemon refuses a file with a number it does not know, and says so apart
/// when the file is from a newer daemon.
const FORMAT: u32 = 4;

/// Layout from before `SoloExit::allow_without_server` existed. The file is replaced by one in the current layout with
/// the next save.
const FORMAT_WITHOUT_OFFLINE_OPT_IN: u32 = 3;

/// Layout without [`DaemonState::solo_exits`]. A daemon that writes it would forget a running exit, so it must not read
/// a later file. The file is replaced by one in the current layout with the next save.
const FORMAT_WITHOUT_EXITS: u32 = 2;

/// Layout without [`DaemonState::release_holders`]. The file is replaced by one in the current layout with
/// the next save.
const FORMAT_WITH_ONE_KEY: u32 = 1;

const STATE_FILE: &str = "state.json";
const TEMPORARY_FILE: &str = "state.json.tmp";

/// Added to the names of [`STATE_FILE`] and [`JOURNAL_FILE`] when the server did not count the release. Vigil has
/// ended then, so they hold no device any more.
const NOT_COUNTED_SUFFIX: &str = ".release-not-counted";

/// Start of the name of a category list that the server delivered.
const LIST_FILE_PREFIX: &str = "category-list-";

const TEMPORARY_LIST_FILE: &str = "category-list.tmp";
const LOCK_FILE: &str = "lock";

/// Holds the names in the notes of the learning week, apart from everything else that the daemon keeps.
const LEARNING_FILE: &str = "learning-week.json";
const TEMPORARY_LEARNING_FILE: &str = "learning-week.json.tmp";

/// Holds the [`ReleaseProof`]. It outlives [`STATE_FILE`] and goes when a device is enrolled again.
const PROOF_FILE: &str = "release.json";
const TEMPORARY_PROOF_FILE: &str = "release.json.tmp";

/// Holds the [`SoloExitProof`]. It outlives [`STATE_FILE`] and goes when a device is enrolled again.
const EXIT_PROOF_FILE: &str = "solo-exit.json";
const TEMPORARY_EXIT_PROOF_FILE: &str = "solo-exit.json.tmp";

/// Far more than a release with every possible signature takes.
const MAX_PROOF_BYTES: u64 = 256 * 1024;

/// Far more than a state takes, with the reports of a long time without the server.
#[cfg(target_os = "linux")]
const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;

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

    /// The proof of a release or an exit, or root's record of the device, is not something this version wrote.
    #[error("{path} cannot be read ({reason})")]
    UnreadableProof {
        /// The file.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },

    /// A journal entry could not be signed.
    #[error("could not sign a journal entry: {0}")]
    Journal(#[from] JournalError),

    /// A newer vigil-daemon wrote the file. Removing it would enroll this device again as a new one.
    #[error(
        "{path} was written by a newer vigil-daemon (format {found}); run that version or later. Do not remove the file: this device would enroll again as a new one"
    )]
    NewerFormat {
        /// The state file.
        path: PathBuf,
        /// The format it has.
        found: u32,
    },
}

/// Only the format of a state file, read before the rest so that a newer file is recognized even
/// when its other fields have changed.
#[derive(Deserialize)]
struct Format {
    format: u32,
}

/// Whether an ally paused blocking on this device, by grants that it checked itself and by trusted time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseState {
    /// Nobody could tell.
    #[default]
    Unknown,
    /// No pause runs.
    None,
    /// One runs until then (Unix seconds).
    Until(u64),
}

/// The identity of an enrolled device and everything it must not forget.
///
/// It holds the device's private key and offline secret, so it has no `Debug` output.
#[derive(Clone, Serialize, Deserialize)]
pub struct DaemonState {
    /// [`FORMAT`], or [`FORMAT_WITHOUT_EXITS`] or [`FORMAT_WITH_ONE_KEY`] in a file of an earlier version.
    format: u32,
    /// Device ID that the server assigned.
    pub device_id: String,
    /// The user the device belongs to. Files from before it was recorded do not have it.
    #[serde(default)]
    pub user_id: Option<String>,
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
    /// The offline codes that were tried and not accepted.
    #[serde(default, skip_serializing_if = "OfflineTries::is_empty")]
    pub offline_tries: OfflineTries,
    /// Active filtering pause opened by an offline code, so it survives a restart and a grant sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_pause: Option<UnlockGrant>,
    /// Latest trusted time. After a restart without the server, it can come from the wall clock alone.
    pub clock_high_water: u64,
    /// Latest trusted time that goes back to an answer of the server. Files from before it was kept apart do not have
    /// it.
    #[serde(default)]
    pub clock_confirmed: Option<u64>,
    /// What to remember about the server's answers. Files from before answers were signed do not have it.
    #[serde(default)]
    pub answer_record: AnswerRecord,
    /// The policy in force, still signed. Its version is the floor for the next one.
    pub policy: Option<SignedEnvelope>,
    /// Events and counters the server has not acknowledged.
    pub outbox: Outbox,
    /// Hashes of the grants that were reported as unreadable, so that each is reported once.
    pub unreadable_grants: BTreeSet<String>,
    /// Hash of the policy last refused and reported.
    #[serde(default)]
    pub refused_policy: Option<String>,
    /// Uses of single-use grants. Files from before they were recorded do not have it.
    #[serde(default)]
    pub grant_uses: GrantUses,
    /// The grants for one use that the server still hears about. [`StateStore::load`] always returns some, also from
    /// files from before it was kept. Some of those have a `use_reports`, which does not say what is uncertain.
    #[serde(default)]
    pub grant_reports: Option<UseReports>,
    /// Hashes of the releases and key holder changes that were refused, so that each is reported once.
    #[serde(default)]
    pub refused_releases: BTreeSet<String>,
    /// When the server last acknowledged a heartbeat, by the device's wall clock. Files from before it
    /// was recorded do not have it.
    #[serde(default)]
    pub last_heartbeat_ack_at: Option<u64>,
    /// Whether blocking was paused when the daemon last looked, for `vigil-daemon status`. It is true only while the
    /// daemon runs, which saves every change, and a daemon that starts does not go by it.
    #[serde(default)]
    pub pause: PauseState,
    /// Today's app sessions and the limit events still to be sent. Files from before they were kept do
    /// not have them.
    #[serde(default)]
    pub app_limits: AppLimitTracker,
    /// The time of today by category, for the user's own desktop.
    #[serde(default)]
    pub usage_day: UsageDay,
    /// Foreground time the server has not acknowledged. Files from before it was measured do not have it.
    #[serde(default)]
    pub usage: UsageAggregator,
    /// The browsers that were last reported as not covered. `None` before the first report.
    #[serde(default)]
    pub browsers_reported: Option<BTreeMap<String, BrowserProblem>>,
    /// What that report said about the extension. `None` if the daemon did not look for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_reported: Option<ExtensionStates>,
    /// What it said about hiding pictures. `None` if it said nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_sites_reported: Option<PictureStates>,
    /// What was last reported about the denied categories. `None` before the first report.
    #[serde(default)]
    pub categories_reported: Option<CategoryReport>,
    /// Whether strict limits can be enforced, and what was last reported about it.
    #[serde(default)]
    pub limit_watch: LimitWatch,
    /// What became of the denied apps that were open.
    #[serde(default)]
    pub denied_apps: DeniedApps,
    /// The connections that no allowed DNS answer explains, since the last report.
    #[serde(default)]
    pub connection_count: ConnectionCount,
    /// The notices that running programs got before they are closed.
    #[serde(default)]
    pub notices: Notices,
    /// What the people here asked of their ally.
    #[serde(default)]
    pub ally_requests: AllyRequests,
    /// The sites that the people here asked for.
    #[serde(default, skip_serializing_if = "SiteRequests::is_empty")]
    pub site_requests: SiteRequests,
    /// The warnings of today that an app will be closed, so that none is repeated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warned: Vec<Warned>,
    /// The person who leaves alone. A file of an earlier version has none.
    #[serde(default, skip_serializing_if = "SoloExits::is_empty")]
    pub solo_exits: Box<SoloExits>,
    /// Whether a verified release or a finished exit ended enforcement. Only the final report is still to be sent.
    pub released: bool,
    /// Whether the server answered that the report of that release does not count.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub release_not_counted: bool,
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
            user_id: None,
            device_key_b64,
            offline_secret_b64,
            moderator_pk_b64,
            release_holders: Some(release_holders),
            server_pk_b64,
            last_seq: 0,
            offline_counter: 0,
            offline_tries: OfflineTries::default(),
            offline_pause: None,
            clock_high_water: 0,
            clock_confirmed: None,
            answer_record: AnswerRecord::default(),
            policy: None,
            outbox: Outbox::default(),
            unreadable_grants: BTreeSet::new(),
            refused_policy: None,
            grant_uses: GrantUses::default(),
            grant_reports: Some(UseReports::default()),
            refused_releases: BTreeSet::new(),
            last_heartbeat_ack_at: None,
            pause: PauseState::Unknown,
            app_limits: AppLimitTracker::default(),
            usage_day: UsageDay::default(),
            usage: UsageAggregator::default(),
            browsers_reported: None,
            extension_reported: None,
            unknown_sites_reported: None,
            categories_reported: None,
            limit_watch: LimitWatch::default(),
            denied_apps: DeniedApps::default(),
            connection_count: ConnectionCount::default(),
            notices: Notices::default(),
            ally_requests: AllyRequests::default(),
            site_requests: SiteRequests::default(),
            warned: Vec::new(),
            solo_exits: Box::default(),
            released: false,
            release_not_counted: false,
            stopped_cleanly: false,
            saved_at: 0,
        }
    }

    /// The clock of a device that starts again with this state.
    #[must_use]
    pub fn resume_clock(&self, wall_unix_ts: u64, monotonic_secs: u64) -> DeviceClock {
        DeviceClock::resume(
            wall_unix_ts,
            monotonic_secs,
            self.clock_high_water,
            self.clock_confirmed.unwrap_or(self.clock_high_water),
        )
    }
}

/// The release that ended enforcement and what it was checked with, so that it can be checked again after the
/// device has been forgotten. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseProof {
    /// The device that was released.
    pub device_id: String,
    /// The keys that the device had pinned.
    pub holders: ReleaseKeyHolders,
    /// The release with its signatures.
    pub release: CosignedEnvelope,
    /// When the device accepted it.
    pub accepted_at: u64,
}

impl ReleaseProof {
    /// Check the signatures and the terms again, as of the time when the device accepted them.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] if the device should not have accepted this.
    pub fn verify(&self) -> Result<ReleaseGrant, ReleaseError> {
        verify_release(
            &self.release,
            &self.holders,
            &self.device_id,
            self.accepted_at,
        )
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
        read_saved(&self.dir)
    }

    /// Replace the saved state in one step. A crash leaves either the old or the new file.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub fn save(&self, state: &DaemonState) -> Result<(), StateError> {
        let bytes = serde_json::to_vec(state).map_err(io::Error::from);
        bytes
            .and_then(|bytes| replace_file(&self.dir, STATE_FILE, TEMPORARY_FILE, &bytes))
            .map_err(|e| io_error(&self.dir.join(TEMPORARY_FILE), e))
    }

    /// Open the device's journal in this directory, creating it if there is none.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file cannot be read or written, or does not verify.
    pub fn journal(
        &self,
        device_id: &str,
        public_key: &DevicePublicKey,
        max_bytes: u64,
    ) -> Result<Journal, StateError> {
        Journal::open(&self.dir, device_id, public_key, max_bytes)
    }

    /// Where the category list with the digest `sha256` is kept. The digest must have been checked with
    /// `validate_sha256_hex`, because it becomes part of the name.
    #[must_use]
    pub fn category_list_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(category_list_name(sha256))
    }

    /// Keep a category list that the server delivered.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub fn save_category_list(&self, sha256: &str, bytes: &[u8]) -> Result<(), StateError> {
        let name = category_list_name(sha256);
        replace_file(&self.dir, &name, TEMPORARY_LIST_FILE, bytes)
            .map_err(|e| io_error(&self.dir.join(&name), e))
    }

    /// Remove every delivered list but those with the digests in `keep`, which are in lowercase.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if a file cannot be removed.
    pub fn remove_category_lists_except(&self, keep: &[String]) -> Result<(), StateError> {
        for entry in fs::read_dir(&self.dir).map_err(|e| io_error(&self.dir, e))? {
            let entry = entry.map_err(|e| io_error(&self.dir, e))?;
            let name = entry.file_name();
            let is_list = name.to_str().is_some_and(|name| {
                let is_kept = |sha256: &String| category_list_name(sha256) == name;
                name.starts_with(LIST_FILE_PREFIX) && !keep.iter().any(is_kept)
            });
            if is_list {
                fs::remove_file(entry.path()).map_err(|e| io_error(&entry.path(), e))?;
            }
        }
        Ok(())
    }

    /// Read the notes of the learning week. `None` means that there are none.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if a file exists but cannot be used. Its message has no name from the file.
    pub(crate) fn learning_week(&self) -> Result<Option<LearningWeek>, StateError> {
        let path = self.dir.join(LEARNING_FILE);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(&path, e)),
        };
        let week = serde_json::from_slice(&raw).map_err(|e| StateError::Unreadable {
            path,
            reason: format!("invalid at line {}", e.line()),
        })?;
        Ok(Some(week))
    }

    /// Replace the notes of the learning week in one step.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub(crate) fn save_learning_week(&self, week: &LearningWeek) -> Result<(), StateError> {
        let bytes = serde_json::to_vec(week).map_err(io::Error::from);
        bytes
            .and_then(|bytes| {
                replace_file(&self.dir, LEARNING_FILE, TEMPORARY_LEARNING_FILE, &bytes)
            })
            .map_err(|e| io_error(&self.dir.join(LEARNING_FILE), e))
    }

    /// Remove the notes of the learning week, if there are any.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file exists and cannot be removed.
    pub(crate) fn remove_learning_week(&self) -> Result<(), StateError> {
        for name in [LEARNING_FILE, TEMPORARY_LEARNING_FILE] {
            let path = self.dir.join(name);
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_error(&path, e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Keep the proof of a release that was just verified.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub fn save_release_proof(&self, proof: &ReleaseProof) -> Result<(), StateError> {
        let bytes = serde_json::to_vec(proof).map_err(io::Error::from);
        bytes
            .and_then(|bytes| replace_file(&self.dir, PROOF_FILE, TEMPORARY_PROOF_FILE, &bytes))
            .map_err(|e| io_error(&self.dir.join(PROOF_FILE), e))
    }

    /// Keep the proof of an exit that was just finished.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be written.
    pub fn save_exit_proof(&self, proof: &SoloExitProof) -> Result<(), StateError> {
        let bytes = serde_json::to_vec(proof).map_err(io::Error::from);
        let replace = |bytes: Vec<u8>| {
            replace_file(
                &self.dir,
                EXIT_PROOF_FILE,
                TEMPORARY_EXIT_PROOF_FILE,
                &bytes,
            )
        };
        bytes
            .and_then(replace)
            .map_err(|e| io_error(&self.dir.join(EXIT_PROOF_FILE), e))
    }

    /// Whether there is a proof of an exit, readable or not.
    #[must_use]
    pub fn has_exit_proof(&self) -> bool {
        fs::symlink_metadata(self.dir.join(EXIT_PROOF_FILE)).is_ok()
    }

    /// Remove the proof of an earlier release or exit, which says nothing about a device that is enrolled now.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if a file exists and cannot be removed.
    pub fn remove_release_proof(&self) -> Result<(), StateError> {
        for name in [PROOF_FILE, EXIT_PROOF_FILE] {
            let path = self.dir.join(name);
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_error(&path, e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Forget the device after its release was reported. The [`ReleaseProof`] stays.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if the file cannot be removed.
    pub fn clear(&self) -> Result<(), StateError> {
        for name in [STATE_FILE, JOURNAL_FILE] {
            let path = self.dir.join(name);
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_error(&path, e)),
                _ => {}
            }
        }
        self.remove_category_lists_except(&[])?;
        self.remove_learning_week()?;
        sync_dir(&self.dir).map_err(|e| io_error(&self.dir, e))
    }

    /// Keep the key and the state of a device whose release the server did not count, under other names. The
    /// directory holds no device any more then. Returns where the state is.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Io`] if a file cannot be renamed.
    pub fn set_aside(&self) -> Result<PathBuf, StateError> {
        let kept_state = kept_path(&self.dir, STATE_FILE);
        let kept_journal = kept_path(&self.dir, JOURNAL_FILE);
        let unless_missing = |path: &Path, result: io::Result<()>| match result {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_error(path, e)),
            _ => Ok(()),
        };
        // The state is renamed last, so that a daemon that was interrupted does this again. It starts a new journal
        // then, which must not replace the kept one.
        if holds_device(&self.dir) {
            if kept_state.exists() {
                // Both are from an earlier device.
                unless_missing(&kept_journal, fs::remove_file(&kept_journal))?;
                unless_missing(&kept_state, fs::remove_file(&kept_state))?;
            }
            if !kept_journal.exists() {
                let journal = self.dir.join(JOURNAL_FILE);
                unless_missing(&journal, fs::rename(&journal, &kept_journal))?;
            }
            let state = self.dir.join(STATE_FILE);
            fs::rename(&state, &kept_state).map_err(|e| io_error(&state, e))?;
        }
        self.clear()?;
        Ok(kept_state)
    }
}

fn kept_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{NOT_COUNTED_SUFFIX}"))
}

/// The state of a device in `dir` that Vigil ended on although the server did not count its release. `None` if there
/// is none, or another device since.
#[must_use]
pub fn uncounted_release(dir: &Path) -> Option<PathBuf> {
    let kept = kept_path(dir, STATE_FILE);
    (!holds_device(dir) && kept.exists()).then_some(kept)
}

fn category_list_name(sha256: &str) -> String {
    format!("{LIST_FILE_PREFIX}{}.blk", sha256.to_ascii_lowercase())
}

/// Replace `name` in `dir` with `bytes` in one step, through `temporary`. A crash leaves either the old or
/// the new file.
pub(crate) fn replace_file(
    dir: &Path,
    name: &str,
    temporary: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let temporary = dir.join(temporary);
    // Created anew each time, so that the file has these permissions and not those of a leftover.
    match fs::remove_file(&temporary) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = private_file().create_new(true).open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, dir.join(name))?;
    sync_dir(dir)
}

/// Make a rename or removal survive a power cut. Windows has no equivalent.
fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Read the state saved in `dir` without holding the directory, as `vigil-daemon status` does while a
/// daemon runs. `None` means that no device was enrolled from it.
///
/// # Errors
///
/// Returns [`StateError`] if a file exists but cannot be used.
pub fn read_saved(dir: &Path) -> Result<Option<DaemonState>, StateError> {
    let path = dir.join(STATE_FILE);
    let raw = match fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(&path, e)),
    };
    parse_saved(path, &raw).map(Some)
}

/// Read the text of the state file at `path`.
fn parse_saved(path: PathBuf, raw: &[u8]) -> Result<DaemonState, StateError> {
    let unreadable = |reason| StateError::Unreadable {
        path: path.clone(),
        reason,
    };
    // The parser's message can quote the file, which holds the device key.
    let invalid = |e: serde_json::Error| unreadable(format!("invalid at line {}", e.line()));
    let Format { format } = serde_json::from_slice(raw).map_err(invalid)?;
    if format > FORMAT {
        return Err(StateError::NewerFormat {
            path,
            found: format,
        });
    }
    let mut state: DaemonState = serde_json::from_slice(raw).map_err(invalid)?;
    let last_active = state.clock_high_water;
    state
        .grant_reports
        .get_or_insert_with(|| UseReports::after_upgrade(last_active));
    if format <= FORMAT_WITHOUT_EXITS && !state.solo_exits.is_empty() {
        return Err(unreadable(format!(
            "format {format} has no exits, and there is one"
        )));
    }
    match (format, &state.release_holders) {
        (FORMAT | FORMAT_WITHOUT_OFFLINE_OPT_IN | FORMAT_WITHOUT_EXITS, Some(_))
        | (FORMAT_WITH_ONE_KEY, None) => Ok(state),
        (
            FORMAT | FORMAT_WITHOUT_OFFLINE_OPT_IN | FORMAT_WITHOUT_EXITS | FORMAT_WITH_ONE_KEY,
            _,
        ) => Err(unreadable("the release key holders do not fit".to_owned())),
        _ => Err(unreadable(format!("unknown format {format}"))),
    }
}

/// Whether `dir` holds a device, readable or not. Anything unclear counts as one.
#[must_use]
pub fn holds_device(dir: &Path) -> bool {
    !matches!(fs::symlink_metadata(dir.join(STATE_FILE)), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Read the proof of a release that is kept in `dir`. It is not checked yet. `None` means that there is none.
///
/// # Errors
///
/// Returns [`StateError`] if the file exists but cannot be used.
pub fn read_release_proof(dir: &Path) -> Result<Option<ReleaseProof>, StateError> {
    read_kept(&dir.join(PROOF_FILE), MAX_PROOF_BYTES)
}

/// Read the proof of a finished exit that is kept in `dir`. It is not checked yet. `None` means that there is none.
///
/// # Errors
///
/// Returns [`StateError`] if the file exists but cannot be used.
pub fn read_exit_proof(dir: &Path) -> Result<Option<SoloExitProof>, StateError> {
    read_kept(&dir.join(EXIT_PROOF_FILE), MAX_PROOF_BYTES)
}

/// Which device is enrolled from `dir`, for the record that root keeps. `None` if there is none.
///
/// # Errors
///
/// Returns [`StateError`] if the file exists but cannot be used.
#[cfg(target_os = "linux")]
pub(crate) fn read_enrolled_device(dir: &Path) -> Result<Option<EnrolledDevice>, StateError> {
    /// The rest of the state does not matter here.
    #[derive(Deserialize)]
    struct Identity {
        device_id: String,
        server_pk_b64: String,
    }
    let identity = read_kept(&dir.join(STATE_FILE), MAX_STATE_BYTES)?;
    Ok(identity.map(|identity: Identity| EnrolledDevice {
        device_id: identity.device_id,
        server_pk_b64: identity.server_pk_b64,
    }))
}

/// What the state in `dir` says about how Vigil ended for its device, if it did and the report is still to be sent. `None`
/// for every other state, one that cannot be used or whose report did not count included.
#[cfg(target_os = "linux")]
pub(crate) fn read_unreported_end(dir: &Path) -> Option<UnreportedEnd> {
    let path = dir.join(STATE_FILE);
    let raw = read_regular(&path, MAX_STATE_BYTES).ok()??;
    let state = parse_saved(path, &raw).ok()?;
    if !state.released || state.release_not_counted {
        return None;
    }
    let server_key = ServerPublicKey::from_base64url(&state.server_pk_b64).ok()?;
    let exits = &state.solo_exits;
    exits
        .check_saved(&state.device_id, &server_key, state.released)
        .ok()?;
    let ended_by = match exits.proof() {
        Some((_, exit)) => SavedEnd::Exit {
            exit_id: exit.report().exit_id,
        },
        None => SavedEnd::Release {
            holders: state.release_holders?,
        },
    };
    Some(UnreportedEnd {
        ended_by,
        device: EnrolledDevice {
            device_id: state.device_id,
            server_pk_b64: state.server_pk_b64,
        },
    })
}

/// What [`read_unreported_end`] finds.
#[cfg(target_os = "linux")]
pub(crate) struct UnreportedEnd {
    pub(crate) ended_by: SavedEnd,
    pub(crate) device: EnrolledDevice,
}

/// What the proof beside the state has to agree with.
#[cfg(target_os = "linux")]
pub(crate) enum SavedEnd {
    /// The person left alone, with this exit.
    Exit { exit_id: String },
    /// Enough of these key holders released the device.
    Release { holders: ReleaseKeyHolders },
}

/// Read a JSON file of at most `max_bytes`, as [`read_regular`] does. An error quotes nothing from the file.
pub(crate) fn read_kept<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<T>, StateError> {
    let Some(raw) = read_regular(path, max_bytes)? else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| StateError::UnreadableProof {
            path: path.to_owned(),
            reason: format!("invalid at line {}", e.line()),
        })
}

/// Read a file of at most `max_bytes`. Root reads some from a directory that belongs to another account, so this follows
/// no link.
fn read_regular(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, StateError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(path, e)),
    };
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(StateError::UnreadableProof {
            path: path.to_owned(),
            reason: "not a file that Vigil wrote".to_owned(),
        });
    }
    fs::read(path).map(Some).map_err(|e| io_error(path, e))
}

/// Options for a file that only the current user can read.
pub(crate) fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> StateError {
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
    fn what_was_set_aside_survives_an_interruption_and_makes_room_for_the_next_device() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let at = |name: &str| tmp.path().join(name);
        let kept = |name| fs::read_to_string(kept_path(tmp.path(), name)).expect("kept");
        let device = |id: &str| {
            store.save(&state(id)).expect("save");
            fs::write(at(JOURNAL_FILE), format!("journal of {id}")).expect("journal");
        };
        device("dev_1");
        assert_eq!(uncounted_release(tmp.path()), None);
        // It was ended after the first step, and began a new journal when it started again.
        fs::rename(at(JOURNAL_FILE), kept_path(tmp.path(), JOURNAL_FILE)).expect("rename");
        fs::write(at(JOURNAL_FILE), "a new one").expect("journal");
        for _ in 0..2 {
            let path = store.set_aside().expect("set aside");
            assert_eq!(uncounted_release(tmp.path()), Some(path));
            assert_eq!(kept(JOURNAL_FILE), "journal of dev_1");
            assert!(kept(STATE_FILE).contains("dev_1"));
            assert!(!at(JOURNAL_FILE).exists());
        }

        device("dev_2");
        assert_eq!(uncounted_release(tmp.path()), None);
        store.set_aside().expect("set aside");
        assert_eq!(kept(JOURNAL_FILE), "journal of dev_2");
        assert!(kept(STATE_FILE).contains("dev_2"));
    }

    #[test]
    fn the_last_acknowledged_heartbeat_is_kept_and_unknown_in_older_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let mut saved = state("dev_1");
        assert_eq!(saved.last_heartbeat_ack_at, None);
        saved.last_heartbeat_ack_at = Some(1_700_000_000);
        store.save(&saved).expect("save");
        assert_eq!(
            read_saved(tmp.path())
                .expect("read")
                .expect("state")
                .last_heartbeat_ack_at,
            Some(1_700_000_000)
        );

        let path = tmp.path().join(STATE_FILE);
        let mut older: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        older
            .as_object_mut()
            .expect("object")
            .remove("last_heartbeat_ack_at");
        fs::write(&path, serde_json::to_vec(&older).expect("json")).expect("write");
        let loaded = store.load().expect("load").expect("state");
        assert_eq!(loaded.last_heartbeat_ack_at, None);
    }

    #[test]
    fn state_can_be_read_while_a_daemon_holds_the_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        assert!(read_saved(tmp.path()).expect("read").is_none());
        let store = StateStore::open(tmp.path()).expect("open");
        store.save(&state("dev_1")).expect("save");
        let read = read_saved(tmp.path()).expect("read").expect("state");
        assert_eq!(read.device_id, "dev_1");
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

        let mut older = state("dev_1");
        older.format = 0;
        store.save(&older).expect("save");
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

    #[test]
    fn a_file_from_before_exits_is_read_and_has_none() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let mut saved = state("dev_1");
        saved.format = FORMAT_WITHOUT_EXITS;
        store.save(&saved).expect("save");
        let raw = fs::read_to_string(tmp.path().join(STATE_FILE)).expect("read");
        assert!(!raw.contains("solo_exits"));
        let loaded = store.load().expect("load").expect("state");
        assert!(loaded.solo_exits.is_empty());
    }

    #[test]
    fn a_file_from_a_newer_daemon_is_refused_and_left_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let path = tmp.path().join(STATE_FILE);
        let newer = format!(r#"{{"format": {}, "something_new": true}}"#, FORMAT + 1);
        fs::write(&path, &newer).expect("write");

        let refused = store.load();
        assert!(
            matches!(refused, Err(StateError::NewerFormat { found, .. }) if found == FORMAT + 1),
            "{:?}",
            refused.err()
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), newer);
    }

    /// A file saved by a release from before single-use grants were recorded.
    const BEFORE_GRANT_USES: &str =
        include_str!("../tests/fixtures/state-format-1-before-grant-uses.json");

    #[test]
    fn a_file_from_an_earlier_release_keeps_the_identity_counters_and_unsent_events() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        fs::write(tmp.path().join(STATE_FILE), BEFORE_GRANT_USES).expect("write");

        let loaded = store.load().expect("load").expect("state");
        assert_eq!(loaded.device_id, "dev_fixture");
        assert_eq!(loaded.device_key_b64, "fake-device-key");
        assert_eq!(loaded.offline_secret_b64, "fake-offline-secret");
        assert_eq!(loaded.moderator_pk_b64, "fake-moderator-key");
        assert_eq!(
            (
                loaded.last_seq,
                loaded.offline_counter,
                loaded.clock_high_water
            ),
            (41, 3, 1_797_600_000)
        );
        let raw: serde_json::Value = serde_json::from_str(BEFORE_GRANT_USES).expect("fixture");
        let outbox: Outbox = serde_json::from_value(raw["outbox"].clone()).expect("outbox");
        assert_eq!(loaded.outbox, outbox);
        assert_eq!(loaded.outbox.next_batch().events.len(), 1);
        assert_eq!(loaded.clock_confirmed, None);
        assert_eq!(loaded.answer_record, AnswerRecord::default());
        assert_eq!(loaded.grant_uses, GrantUses::default());
        assert_eq!(loaded.app_limits, AppLimitTracker::default());
        assert_eq!(loaded.offline_pause, None);

        store.save(&loaded).expect("save");
        let again = store.load().expect("load").expect("state");
        assert_eq!(again.outbox, outbox);
        assert_eq!(again.last_seq, 41);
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
