//! What the browser extension recognised, on its way to the server, and whether every browser reports it.
//!
//! The extension says of what kind something was, where, how sure it is and what became of it. The daemon checks that, adds
//! the time and the system, and makes a [`ContentFinding`] of it. It never takes over the name of a site or a text,
//! whatever the extension sends, and it says nothing about them in its log.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde::de::IgnoredAny;
use tokio::sync::mpsc;
use vigil_core::{
    Confidence, ContentAction, ContentAnalysisState, ContentCategory, ContentFinding,
    ContentPlatform, ContentSurface,
};

use crate::extension_watch::{ExtensionLook, one_more};

/// How many findings wait for the daemon. The extension waits when there are more, and none is dropped.
const MAX_WAITING: usize = 64;

/// The same thing within this time is one finding, so that a page that loads itself again and again cannot fill the record.
const SAME_SECS: u64 = 60;

/// How long ago the extension may say that something was. It keeps a finding while the daemon is away.
const MAX_AGE_SECS: u64 = 30 * 86_400;

/// How many looks in a row a browser may run without saying that it reports findings. Looks are 15 seconds apart, and the
/// extension connects again once a minute.
const LOOKS_UNTIL_FAILED: u32 = 8;

/// Stands for all browsers when nobody can tell which of them run. No browser has this process ID.
const ANY_BROWSER: u32 = 0;

/// A finding as the extension says it. Any other field, such as the name of a site, is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct BrowserFinding {
    category: ContentCategory,
    confidence_percent: Confidence,
    surface: ContentSurface,
    action: ContentAction,
    /// How many seconds ago it was, by the extension.
    #[serde(default)]
    age_secs: u64,
}

impl BrowserFinding {
    /// Whether `other` differs in nothing but the time and how sure it is.
    fn is_like(&self, other: &Self) -> bool {
        let labels = |found: &Self| (found.category, found.surface, found.action);
        labels(self) == labels(other)
    }
}

/// What an extension sent as a finding. Nothing of what this version does not know is kept, not even for the log.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
pub enum SentFinding {
    /// One with values that this version knows.
    Known(BrowserFinding),
    /// Anything else.
    Unknown(IgnoredAny),
}

impl SentFinding {
    /// The finding. `None` if this version does not know a value, or a browser cannot have it.
    #[must_use]
    pub fn known(self) -> Option<BrowserFinding> {
        let Self::Known(finding) = self else {
            return None;
        };
        matches!(
            finding.surface,
            ContentSurface::Search | ContentSurface::Page
        )
        .then_some(finding)
    }
}

/// Where the socket puts the findings, and where the agent gets them.
#[must_use]
pub fn browser_findings() -> (mpsc::Sender<BrowserFinding>, mpsc::Receiver<BrowserFinding>) {
    mpsc::channel(MAX_WAITING)
}

/// Remembers when each kind of finding was last kept.
#[derive(Debug, Default)]
pub(crate) struct RecentFindings(Vec<(BrowserFinding, u64)>);

impl RecentFindings {
    /// The finding to report for `found`, which arrived at `now`. `None` if it is the same as one a moment before.
    pub(crate) fn take(&mut self, found: BrowserFinding, now: u64) -> Option<ContentFinding> {
        let found_at = now.saturating_sub(found.age_secs.min(MAX_AGE_SECS));
        let last = self.0.iter_mut().find(|(known, _)| known.is_like(&found));
        match last {
            Some((_, at)) if at.abs_diff(found_at) < SAME_SECS => return None,
            Some((_, at)) => *at = found_at,
            None => self.0.push((found, found_at)),
        }
        Some(ContentFinding {
            category: found.category,
            confidence_percent: found.confidence_percent,
            surface: found.surface,
            platform: ContentPlatform::current(),
            domain: None,
            found_at,
            action: found.action,
        })
    }
}

/// Whether every browser that runs reports findings.
#[derive(Debug, Default)]
pub(crate) struct AnalysisWatch {
    /// For how many looks each browser has not said so.
    looks_silent: BTreeMap<u32, u32>,
    /// `None` until somebody could tell.
    state: Option<ContentAnalysisState>,
}

impl AnalysisWatch {
    /// Take a look into account. `asked` says whether the rules ask for findings, and `look` is `None` if browsers cannot
    /// connect at all.
    pub(crate) fn update(&mut self, asked: bool, look: Option<&ExtensionLook>) {
        if !asked {
            *self = Self::default();
            return;
        }
        let silent = look
            .and_then(ExtensionLook::without_findings)
            .unwrap_or_else(|| BTreeSet::from([ANY_BROWSER]));
        self.looks_silent = one_more(&self.looks_silent, silent.into_iter());
        match self.looks_silent.values().max() {
            // This includes that no browser runs. There is nothing to look at then.
            None => self.state = Some(ContentAnalysisState::Running),
            Some(looks) if *looks >= LOOKS_UNTIL_FAILED => {
                self.state = Some(ContentAnalysisState::Failed);
            }
            // A browser that was just opened may still say so.
            Some(_) => {}
        }
    }

    /// The state for a heartbeat. `None` if nobody can tell yet.
    pub(crate) const fn state(&self, asked: bool) -> Option<ContentAnalysisState> {
        if asked {
            self.state
        } else {
            Some(ContentAnalysisState::Disabled)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use vigil_core::ContentReport;

    use super::*;

    const NOW: u64 = 1_797_600_000;

    fn sent() -> Value {
        json!({ "category": "adult", "confidence_percent": 100, "surface": "search", "action": "block" })
    }

    fn with(field: &str, value: Value) -> Value {
        let mut finding = sent();
        finding[field] = value;
        finding
    }

    fn known(sent: &Value) -> Option<BrowserFinding> {
        let sent = SentFinding::deserialize(sent).expect("anything can be read");
        sent.known()
    }

    fn read(sent: &Value) -> BrowserFinding {
        known(sent).expect("a finding")
    }

    #[test]
    fn a_finding_never_has_a_site_or_a_text() {
        let mut leaking = sent();
        for field in ["domain", "url", "text", "term", "found_at", "platform"] {
            leaking[field] = "secret.example".into();
        }
        let finding = RecentFindings::default().take(read(&leaking), NOW);
        let event = finding.expect("new").to_telemetry_event();
        assert_eq!(
            event.metadata,
            json!({
                "category": "adult",
                "confidence_percent": 100,
                "surface": "search",
                "platform": ContentPlatform::current(),
                "found_at": NOW,
                "action": "block",
            })
        );
        assert!(ContentReport::from_event(&event).is_ok());
    }

    #[test]
    fn what_a_browser_cannot_say_is_refused() {
        for (field, value) in [
            ("category", json!("gambling")),
            ("category", Value::Null),
            ("confidence_percent", json!(101)),
            ("surface", json!("image")),
            ("surface", json!("in_app_text")),
            ("action", json!("nothing")),
            ("age_secs", json!(-1)),
        ] {
            assert_eq!(known(&with(field, value)), None, "{field}");
        }
        for sent in [json!("adult"), json!([]), json!({}), Value::Null] {
            assert_eq!(known(&sent), None);
        }
    }

    #[test]
    fn the_same_thing_within_a_minute_is_one_finding() {
        let mut recent = RecentFindings::default();
        let search = read(&sent());
        let page = read(&with("surface", json!("page")));
        let paused = read(&with("action", json!("none")));
        assert!(recent.take(search, NOW).is_some());
        for later in 0..SAME_SECS {
            assert_eq!(recent.take(search, NOW + later), None);
        }
        let less_sure = read(&with("confidence_percent", json!(99)));
        assert_eq!(recent.take(less_sure, NOW + 1), None);
        assert!(recent.take(page, NOW + 1).is_some());
        assert!(recent.take(paused, NOW + 1).is_some());
        assert!(recent.take(search, NOW + SAME_SECS).is_some());
    }

    #[test]
    fn a_finding_that_had_to_wait_has_its_own_time() {
        let mut recent = RecentFindings::default();
        let mut at = |age: u64, now| {
            let found = recent.take(read(&with("age_secs", json!(age))), now);
            found.map(|finding| finding.found_at)
        };
        assert_eq!(at(300, NOW), Some(NOW - 300));
        assert_eq!(at(290, NOW), None);
        assert_eq!(at(0, NOW), Some(NOW));
        assert_eq!(at(u64::MAX, NOW), Some(NOW - MAX_AGE_SECS));
    }

    #[test]
    fn without_a_way_to_connect_it_fails_and_is_never_called_running() {
        use ContentAnalysisState::{Disabled, Failed};
        for look in [None, Some(ExtensionLook::default())] {
            let mut watch = AnalysisWatch::default();
            watch.update(false, look.as_ref());
            assert_eq!(watch.state(false), Some(Disabled));
            assert_eq!(watch.state(true), None, "the rules changed since the look");
            for _ in 1..LOOKS_UNTIL_FAILED {
                watch.update(true, look.as_ref());
                assert_eq!(watch.state(true), None);
            }
            watch.update(true, look.as_ref());
            assert_eq!(watch.state(true), Some(Failed));
            assert_eq!(watch.state(false), Some(Disabled));
        }
    }
}
