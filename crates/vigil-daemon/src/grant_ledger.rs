//! Begins and ends the uses of single-use grants, and saves each one before it takes effect.

use std::sync::{Arc, Mutex, Weak};

use vigil_core::{GrantUse, GrantUses, UnlockGrant};

use crate::state::{DaemonState, StateError, StateStore};

/// The uses that this device has begun, and where they are saved.
#[derive(Debug, Default)]
pub struct GrantLedger {
    /// Held while the state file is written, so that neither writer undoes the other.
    recorded: Mutex<Recorded>,
}

#[derive(Debug, Default)]
struct Recorded {
    uses: GrantUses,
    /// Weak, because the agent owns the state directory and frees it when it ends.
    store: Option<Weak<StateStore>>,
}

impl GrantLedger {
    /// Continue with `uses`, and save to `store` from now on. Without a store, uses are kept in memory.
    #[allow(clippy::missing_panics_doc)]
    pub fn resume(&self, uses: GrantUses, store: Option<&Arc<StateStore>>) {
        let store = store.map(Arc::downgrade);
        *self.recorded.lock().expect("grant ledger lock") = Recorded { uses, store };
    }

    /// Whether `grant` applies at `now`. This begins its use if it has none yet.
    ///
    /// A use that cannot be saved does not begin, because a restart would forget it.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn permits(&self, grant: &UnlockGrant, now: u64) -> bool {
        let mut recorded = self.recorded.lock().expect("grant ledger lock");
        match recorded.uses.of(grant, now) {
            GrantUse::Running => return true,
            GrantUse::Spent => return false,
            GrantUse::Unused => {}
        }
        let mut uses = recorded.uses.clone();
        uses.begin(grant, now);
        if let Some(store) = &recorded.store
            && !save_uses(store, &uses)
        {
            tracing::error!(
                grant_id = grant.grant_id,
                "could not record the use of a grant"
            );
            return false;
        }
        recorded.uses = uses;
        true
    }

    /// Save `state` to `store` with the uses recorded so far.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file cannot be written.
    #[allow(clippy::missing_panics_doc)]
    pub fn save(&self, store: &StateStore, mut state: DaemonState) -> Result<(), StateError> {
        let recorded = self.recorded.lock().expect("grant ledger lock");
        state.grant_uses.clone_from(&recorded.uses);
        store.save(&state)
    }
}

/// Whether `uses` were saved in the state file.
fn save_uses(store: &Weak<StateStore>, uses: &GrantUses) -> bool {
    let Some(store) = store.upgrade() else {
        return false;
    };
    let saved = store.load().and_then(|state| {
        let Some(mut state) = state else {
            return Ok(false);
        };
        state.grant_uses.clone_from(uses);
        store.save(&state).map(|()| true)
    });
    saved.unwrap_or_else(|err| {
        tracing::error!(error = %err, "could not save the daemon's state");
        false
    })
}
