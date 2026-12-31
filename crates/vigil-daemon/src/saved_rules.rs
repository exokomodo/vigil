//! Loads the firewall rules of the policy that a device saved: `vigil-daemon load-rules`.
//!
//! `vigil-rules.service` runs it while the computer starts, before any network is set up. It needs neither the server nor
//! the daemon, changes nothing on the disk and reports nothing. The daemon loads the same rules when it starts, watches
//! them, and reports what is wrong with the state.

use std::path::Path;
use std::sync::Arc;

use vigil_core::ModeratorPublicKey;

use crate::agent::{DaemonError, verify_saved_policy};
use crate::firewall::{FirewallBackend, FirewallWatchdog, NftablesConfig};
use crate::state::read_saved;

/// What became of the saved rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedRules {
    /// They are in force.
    Loaded {
        /// The version of the policy that they are from.
        policy_version: u64,
    },
    /// No device is enrolled, so there are none.
    NoDevice,
    /// The device was released or its person has left. Nothing may be enforced, also while the report of that waits.
    Ended,
    /// The device has no policy yet.
    NoPolicy,
}

/// Put the firewall rules of the device in `state_dir` in force, after checking the signature of its policy with the key
/// that the device pinned.
///
/// # Errors
///
/// Returns [`DaemonError`] if the state or its policy cannot be used, or if the rules cannot be loaded.
pub fn load_saved_rules(
    state_dir: &Path,
    config: &NftablesConfig,
    firewall: Arc<dyn FirewallBackend>,
) -> Result<SavedRules, DaemonError> {
    let Some(state) = read_saved(state_dir)? else {
        return Ok(SavedRules::NoDevice);
    };
    if state.released {
        return Ok(SavedRules::Ended);
    }
    let Some(envelope) = state.policy else {
        return Ok(SavedRules::NoPolicy);
    };
    let moderator = ModeratorPublicKey::from_base64url(&state.moderator_pk_b64)?;
    let policy = verify_saved_policy(&envelope, &moderator)?.policy;
    FirewallWatchdog::new(firewall).apply_policy(&policy, config)?;
    Ok(SavedRules::Loaded {
        policy_version: policy.policy_version,
    })
}
