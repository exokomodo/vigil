//! Begins and ends the uses of single-use grants, and saves each one before it takes effect.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;
use vigil_core::{GrantUse, GrantUses, UnlockGrant};

use crate::state::{DaemonState, StateError, StateStore};

/// The uses that this device has begun, and where they are saved.
#[derive(Debug, Default)]
pub struct GrantLedger {
    /// Held while the state file is written, so that neither writer undoes the other. Weak, because the agent
    /// owns the state directory and frees it when it ends.
    store: Mutex<Option<Weak<StateStore>>>,
    /// Changed only while `store` is held.
    uses: watch::Sender<GrantUses>,
    /// The grants whose use began in a browser and could not be saved, by ID.
    not_saved: Mutex<BTreeSet<String>>,
}

impl GrantLedger {
    /// Continue with `uses`, and save to `store` from now on. Without a store, uses are kept in memory.
    #[allow(clippy::missing_panics_doc)]
    pub fn resume(&self, uses: GrantUses, store: Option<&Arc<StateStore>>) {
        let mut current = self.store.lock().expect("grant ledger lock");
        *current = store.map(Arc::downgrade);
        self.uses.send_replace(uses);
    }

    /// The uses recorded so far, and every change of them.
    #[must_use]
    pub fn uses(&self) -> watch::Receiver<GrantUses> {
        self.uses.subscribe()
    }

    /// Whether `grant` applies at `now`. This begins its use if it has none yet.
    ///
    /// A use that cannot be saved does not begin, because a restart would forget it.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn permits(&self, grant: &UnlockGrant, now: u64) -> bool {
        let store = self.store.lock().expect("grant ledger lock");
        let mut uses = self.uses.borrow().clone();
        match uses.of(grant, now) {
            GrantUse::Running => return true,
            GrantUse::Spent => return false,
            GrantUse::Unused => {}
        }
        uses.begin(grant, now);
        self.record(store.as_ref(), uses)
    }

    /// End every use `secs` sooner, because trusted time was set back by as much. The caller saves the state next, with
    /// the time itself.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_back(&self, secs: u64) {
        let _writing = self.store.lock().expect("grant ledger lock");
        self.uses.send_modify(|uses| uses.set_back(secs));
    }

    /// Record that the use of `grant` has begun elsewhere on the device and ends at `ends_at`, or sooner. Returns
    /// whether that is saved.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn begun_elsewhere(&self, grant: &UnlockGrant, ends_at: u64, now: u64) -> bool {
        let store = self.store.lock().expect("grant ledger lock");
        let mut uses = self.uses.borrow().clone();
        uses.begun_elsewhere(grant, ends_at, now);
        let saved = *self.uses.borrow() == uses || self.record(store.as_ref(), uses);
        let mut not_saved = self.not_saved.lock().expect("grant ledger lock");
        if saved {
            not_saved.remove(&grant.grant_id);
        } else {
            not_saved.insert(grant.grant_id.clone());
        }
        saved
    }

    /// The grants of which this record does not say that their use has begun, although it has.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn not_saved(&self) -> BTreeSet<String> {
        self.not_saved.lock().expect("grant ledger lock").clone()
    }

    /// Save `uses` to `store`, which the caller has locked, and then use them. Returns whether that worked.
    fn record(&self, store: Option<&Weak<StateStore>>, uses: GrantUses) -> bool {
        if store.is_some_and(|store| !save_uses(store, &uses)) {
            tracing::error!("could not record the use of a grant");
            return false;
        }
        self.uses.send_replace(uses);
        true
    }

    /// Save `state` to `store` with the uses recorded so far.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file cannot be written.
    #[allow(clippy::missing_panics_doc)]
    pub fn save(&self, store: &StateStore, mut state: DaemonState) -> Result<(), StateError> {
        let _writing = self.store.lock().expect("grant ledger lock");
        state.grant_uses.clone_from(&self.uses.borrow());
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
