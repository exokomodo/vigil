//! What an offline code opened on a device that measures it with its own monotonic clock.
//!
//! The device may have no confirmed time when it takes a code, because it is offline. An opening therefore does not go
//! by trusted time. It lasts as long as the code says from the moment the code was accepted, by a clock that nobody can
//! set and that runs during sleep. That clock begins again when the device restarts, and then the opening is over.

use serde::{Deserialize, Serialize};

use crate::offline::OfflineAction;
use crate::policy::GrantScope;

/// The time since the device started, and which start that was.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SinceBoot {
    /// Differs for each start of the device. Empty if the device could not read it.
    pub boot: String,
    /// Seconds since that start, sleep included.
    pub secs: u64,
}

/// What an accepted code opened, as the device saves it. It is no grant: no moderator signed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineOpening {
    /// What the code said.
    pub action: OfflineAction,
    /// Counter of the challenge.
    pub counter: u32,
    boot: String,
    begun_at: u64,
}

/// An [`OfflineOpening`] that runs now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningOpening {
    /// The ID that decisions give as their reason.
    pub grant_id: String,
    /// The seconds until it ends. Never 0.
    pub left_secs: u64,
}

impl OfflineOpening {
    /// Begin at `now` what the code for the challenge with `counter` opens. `None` if nobody could tell later whether
    /// the device was restarted.
    #[must_use]
    pub fn begin(action: OfflineAction, counter: u32, now: &SinceBoot) -> Option<Self> {
        (!now.boot.is_empty()).then(|| Self {
            action,
            counter,
            boot: now.boot.clone(),
            begun_at: now.secs,
        })
    }

    /// The opening if it runs at `now`. It has ended if the device was restarted, or if that is not known.
    #[must_use]
    pub fn running(&self, now: &SinceBoot) -> Option<RunningOpening> {
        if self.boot.is_empty() || self.boot != now.boot {
            return None;
        }
        let (secs, scope) = self.action.pause();
        if !matches!(
            scope,
            GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass
        ) {
            return None;
        }
        let left_secs = secs.checked_sub(now.secs.checked_sub(self.begun_at)?)?;
        (left_secs > 0).then(|| RunningOpening {
            grant_id: self.action.opening("", self.counter, 0).grant_id,
            left_secs,
        })
    }

    /// Whichever of `self` and `other` lasts longer from `now` on, so that a second code never shortens the first.
    #[must_use]
    pub fn or_longer(self, other: Option<Self>, now: &SinceBoot) -> Self {
        let left = |opening: &Self| opening.running(now).map(|running| running.left_secs);
        match other {
            Some(other) if left(&other) > left(&self) => other,
            _ => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(boot: &str, secs: u64) -> SinceBoot {
        SinceBoot {
            boot: boot.to_owned(),
            secs,
        }
    }

    fn begun(action: OfflineAction) -> OfflineOpening {
        OfflineOpening::begin(action, 7, &at("4", 1_000)).expect("a known start")
    }

    #[test]
    fn it_runs_as_long_as_the_code_says_and_not_a_second_more() {
        for (action, secs) in [
            (OfflineAction::Captive15m, 900),
            (OfflineAction::Pause1h, 3_600),
            (OfflineAction::Pause24h, 86_400),
            (OfflineAction::AllowTempNetwork, 3_600),
        ] {
            let opening = begun(action);
            let left = |secs| opening.running(&at("4", secs)).map(|r| r.left_secs);
            assert_eq!(left(1_000), Some(secs));
            assert_eq!(left(1_000 + secs - 1), Some(1));
            assert_eq!(left(1_000 + secs), None);
            assert_eq!(left(u64::MAX), None);
        }
    }

    #[test]
    fn it_ends_with_a_restart_and_when_nobody_can_tell() {
        let opening = begun(OfflineAction::Pause24h);
        // The clock of the next start can be behind the saved time or past it.
        for now in [at("5", 10), at("5", 1_001), at("", 1_001), at("4", 999)] {
            assert_eq!(opening.running(&now), None);
        }
        let unknown = OfflineOpening::begin(OfflineAction::Pause1h, 7, &at("", 1_000));
        assert_eq!(unknown, None);
        let damaged = OfflineOpening {
            boot: String::new(),
            ..opening
        };
        assert_eq!(damaged.running(&at("", 1_001)), None);
    }

    #[test]
    fn a_second_code_does_not_shorten_the_first() {
        let now = at("4", 2_000);
        let day = begun(OfflineAction::Pause24h);
        let hour = OfflineOpening::begin(OfflineAction::Pause1h, 8, &now).expect("opening");
        assert_eq!(hour.clone().or_longer(Some(day.clone()), &now), day);
        assert_eq!(day.clone().or_longer(Some(hour.clone()), &now), day);
        let later = at("5", 2_000);
        let after = OfflineOpening::begin(OfflineAction::Pause1h, 9, &later).expect("opening");
        assert_eq!(after.clone().or_longer(Some(day), &later), after);
        assert_eq!(after.clone().or_longer(None, &later), after);
    }
}
