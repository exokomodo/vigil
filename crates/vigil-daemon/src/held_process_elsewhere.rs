//! The part of `held_process.rs` that the usage sampler needs, for systems on which nothing says what is in front.

use vigil_core::{AppId, CloseOrder};

use crate::usage::FrontWindow;

/// The process of the window in front, which nobody knows here.
#[derive(Debug, Clone)]
pub struct FrontProcess {
    /// The account that it runs under.
    pub account: u32,
    /// Its name.
    pub name: String,
    /// The ID of the Flatpak app that it belongs to, if it belongs to one.
    pub package: Option<AppId>,
    /// The order that would end it.
    pub order: Option<CloseOrder>,
    /// Whether it may have started Vigil's own reader of the foreground.
    pub is_above_reader: bool,
    /// Where its window is.
    pub window: Option<FrontWindow>,
}

/// Nothing is closed here, so nobody needs the clock.
#[must_use]
pub const fn uptime_ticks() -> Option<u64> {
    None
}

/// Nobody can tell that it did not.
#[must_use]
pub const fn may_have_started(_pid: u32, _child: u32) -> bool {
    true
}

impl FrontProcess {
    /// No process can be held here.
    #[must_use]
    pub const fn open(_pid: u32) -> Option<Self> {
        None
    }

    /// Whether it has the name that it had. Nobody can tell.
    #[must_use]
    pub const fn has_same_name(&self) -> bool {
        false
    }

    /// Whether it has ended. Nobody can tell that it has not.
    #[must_use]
    pub const fn has_ended(&self) -> bool {
        true
    }
}
