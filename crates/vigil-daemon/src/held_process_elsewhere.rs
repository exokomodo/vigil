//! The part of `held_process.rs` that the usage sampler needs, for systems on which nothing says what is in front.

/// The process of the window in front, which nobody knows here.
#[derive(Debug, Clone)]
pub struct FrontProcess {
    /// The account that it runs under.
    pub account: u32,
    /// Its name.
    pub name: String,
}

impl FrontProcess {
    /// No process can be held here.
    #[must_use]
    pub const fn open(_pid: u32) -> Option<Self> {
        None
    }

    /// Whether it has ended. Nobody can tell that it has not.
    #[must_use]
    pub const fn has_ended(&self) -> bool {
        true
    }
}
