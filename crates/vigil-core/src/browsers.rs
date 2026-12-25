//! What a device reports about the browsers on it that do not have Vigil's settings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Why a browser counts as not covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserProblem {
    /// The settings file for this browser is not there.
    SettingsMissing,
    /// The settings are there, but at least one has another value than Vigil's.
    SettingsChanged,
    /// Vigil has no settings for this browser.
    NotSupported,
    /// The browser is a Snap or Flatpak package. Nobody checked that it reads the settings.
    UnverifiedPackage,
    /// The device could not find out.
    Unknown,
}

/// Why a browser that was not covered no longer counts as such.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserResolution {
    /// Vigil's settings are in place.
    SettingsInPlace,
    /// The browser is not installed anymore.
    Removed,
}

/// The metadata of `BROWSER_NOT_COVERED` and `BROWSERS_COVERED`. Browsers are named from a fixed list, so
/// it never tells what else is installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserReport {
    /// Every browser that is not covered now, and why.
    pub not_covered: BTreeMap<String, BrowserProblem>,
    /// The browsers that the report before this one had and this one does not. One that could not be
    /// checked before and is not there now is left out, because nobody knows whether it ever was.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved: BTreeMap<String, BrowserResolution>,
}
