//! The grant limits that the server applies to every grant submitted to it.
//!
//! The limits are defined in `vigil-core`, which `vigilctl` reads too. A device does not check them.

pub use vigil_core::{
    GrantLimitError, MAX_START_DELAY_SECS, MAX_TRAVEL_WINDOW_SECS, check_grant_limits,
    max_grant_lifetime_secs as max_lifetime_secs,
};
