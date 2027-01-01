//! Root's own record of which device this computer is and which key its server has.
//!
//! Everything else that says so belongs to the daemon's account. After an exit, [`crate::system_restore`] compares what
//! the daemon left with this record. Root writes it when it sets the computer up, or else at the first stop of the
//! daemon, so that computers that were enrolled before get one too.
//!
//! What goes in comes from the daemon's state. So the record shows that nothing was exchanged since then, and not that the
//! state was right at that time.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use vigil_core::{EnrolledDevice, ServerPublicKey, validate_device_id};

use crate::state::{StateError, io_error, read_enrolled_device, read_kept, replace_file};
use crate::system_restore::log_has;

/// The record. It holds no secret.
pub const DEVICE_RECORD: &str = "/etc/vigil/enrolled-device.json";

const MAX_RECORD_BYTES: u64 = 4 * 1024;

/// Why the record was not written.
#[derive(Debug, thiserror::Error)]
pub enum NoteError {
    /// A file cannot be read or written.
    #[error(transparent)]
    State(#[from] StateError),

    /// The state names no device or no key.
    #[error("the state of the daemon has no usable device ID or server key")]
    Malformed,

    /// The record is for a device that never ended here.
    #[error(
        "{DEVICE_RECORD} names another device or another server key, and that device was not released. The record stays. \
         If this computer was enrolled again, an administrator can delete it"
    )]
    AnotherDevice,
}

fn path_below(root: &Path) -> PathBuf {
    root.join(DEVICE_RECORD.trim_start_matches('/'))
}

fn is_owned_by_current_user(uid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        uid == rustix::process::geteuid().as_raw()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Ok(output) = std::process::Command::new("/usr/bin/id").arg("-u").output() else {
            return false;
        };
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u32>()
                .ok()
                == Some(uid)
    }
}

/// Read the record below `root`. `None` means that there is none.
///
/// # Errors
///
/// Returns [`StateError`] if the file cannot be used, or if another account can write to it.
pub fn read(root: &Path) -> Result<Option<EnrolledDevice>, StateError> {
    let path = path_below(root);
    let record = read_kept(&path, MAX_RECORD_BYTES)?;
    if record.is_some() {
        let metadata = fs::symlink_metadata(&path).map_err(|e| io_error(&path, e))?;
        // Whoever runs this is root, except in tests.
        let is_own = is_owned_by_current_user(metadata.uid());
        if !is_own || metadata.mode() & 0o022 != 0 {
            return Err(StateError::UnreadableProof {
                path,
                reason: "another account can change it".to_owned(),
            });
        }
    }
    Ok(record)
}

/// Write down which device `state_dir` holds, unless that is recorded already. A record of another device is replaced only
/// if that one was released or left.
///
/// # Errors
///
/// Returns [`NoteError`] if there is a record that must stay, or a file cannot be read or written.
pub fn note(root: &Path, state_dir: &Path) -> Result<(), NoteError> {
    let recorded = read(root)?;
    let Some(device) = device_in(state_dir)? else {
        return Ok(());
    };
    match recorded {
        Some(recorded) if recorded == device => Ok(()),
        // The same device never gets another server key.
        Some(recorded)
            if recorded.device_id == device.device_id
                || !log_has(root, "device_id", &recorded.device_id) =>
        {
            Err(NoteError::AnotherDevice)
        }
        _ => write(root, &device),
    }
}

/// Write down which device `state_dir` holds, whatever the record says. Only for the setup that root has just made.
///
/// # Errors
///
/// Returns [`NoteError`] if a file cannot be read or written.
pub fn replace(root: &Path, state_dir: &Path) -> Result<(), NoteError> {
    device_in(state_dir)?.map_or(Ok(()), |device| write(root, &device))
}

fn device_in(state_dir: &Path) -> Result<Option<EnrolledDevice>, NoteError> {
    let device = read_enrolled_device(state_dir)?;
    let is_usable = device.as_ref().is_none_or(|device| {
        validate_device_id(&device.device_id).is_ok()
            && ServerPublicKey::from_base64url(&device.server_pk_b64).is_ok()
    });
    is_usable.then_some(device).ok_or(NoteError::Malformed)
}

fn write(root: &Path, device: &EnrolledDevice) -> Result<(), NoteError> {
    let path = path_below(root);
    let failed = |e| NoteError::State(io_error(&path, e));
    let bytes = serde_json::to_vec(device).map_err(|e| failed(e.into()))?;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Err(failed(io::Error::other("no such place")));
    };
    replace_file(dir, name, &format!("{name}.new"), &bytes).map_err(failed)
}
