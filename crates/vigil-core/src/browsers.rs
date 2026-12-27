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
    /// Vigil has no settings for this browser, or none that cover it.
    NotSupported,
    /// The browser is a Snap or Flatpak package. Nobody saw both the settings and the whole extension work in it.
    UnverifiedPackage,
    /// The browser ran for a while without a connection from the Vigil extension. Sent only to a server that said it reads this.
    ExtensionMissing,
    /// The browser does not know all of Vigil's settings yet. Sent only to a server that said it reads this.
    VersionTooOld,
    /// The device could not find out.
    Unknown,
}

/// What a device knows about the Vigil extension in a browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionState {
    /// It was connected when the browser ran last. That is a sign and not proof.
    Connected,
    /// The browser ran for a while without a connection from it.
    Missing,
    /// The browser has not run for long enough to tell.
    NotSeen,
    /// The device cannot see which programs run.
    Unknown,
}

/// What a device knows about a browser and [the rule that hides pictures](crate::hidden_pictures).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PictureRule {
    /// The extension in it said that it follows the rule, when the browser ran last. That is a sign and not proof.
    Followed,
    /// The extension in it is connected and does not say so. It may be too old.
    NotFollowed,
    /// Nobody has seen either.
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
    /// The Vigil extension is connected again.
    ExtensionConnected,
    /// The device no longer looks for the extension, or cannot. Nobody knows whether it is there.
    ExtensionNotChecked,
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
    /// The Vigil extension in each installed browser that it can be set up in. `None` if the device does not
    /// look for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<BTreeMap<String, ExtensionState>>,
    /// The same browsers, and whether they hide pictures on unknown sites. `None` if the policy in force does not hide
    /// any, or if the device does not look for the extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_sites: Option<BTreeMap<String, PictureRule>>,
}
