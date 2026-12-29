//! What on-device content analysis may report: labels, never the content.
//!
//! No type here can hold text, an image, a path or a full host name. A finding travels as the metadata of
//! a [`TamperEventKind::LocalAiFlagged`] event, and the server checks it with [`ContentReport::from_event`].

use std::fmt::Write as _;

use getrandom::SysRng;
use getrandom::rand_core::{Rng, UnwrapErr};
use serde::de::IntoDeserializer;
use serde::de::value::Error as ValueError;
use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::protocol::TelemetryEvent;

/// What a finding is about. `data/content-categories.toml` describes each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContentCategory {
    /// Pornography and other sexually explicit text or images.
    Adult,
    /// Looking for ways around the filter.
    ProxyBypass,
}

impl ContentCategory {
    /// The name used in a finding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adult => "adult",
            Self::ProxyBypass => "proxy-bypass",
        }
    }

    /// The category with this name, or `None` if this version does not know it.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let name: serde::de::value::StrDeserializer<'_, ValueError> = name.into_deserializer();
        Self::deserialize(name).ok()
    }
}

/// Where the content was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentSurface {
    /// A search as it was typed or sent.
    Search,
    /// The text of a web page.
    Page,
    /// An image on the screen.
    Image,
    /// Text inside an app.
    InAppText,
}

/// The system the finding was made on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentPlatform {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
    /// iOS or iPadOS.
    Ios,
    /// Android.
    Android,
    /// Any other system.
    Other,
}

impl ContentPlatform {
    /// The system this code was built for.
    #[must_use]
    pub fn current() -> Self {
        match std::env::consts::OS {
            "linux" => Self::Linux,
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            "ios" => Self::Ios,
            "android" => Self::Android,
            _ => Self::Other,
        }
    }
}

/// What the device did about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentAction {
    /// Nothing but report it.
    None,
    /// Covered or stopped the content until the user chose to go on.
    Pause,
    /// Made the user wait.
    Delay,
    /// Offered to contact an ally.
    AllyPrompt,
    /// Blocked the site or app.
    Block,
}

impl ContentAction {
    /// The name used in a finding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pause => "pause",
            Self::Delay => "delay",
            Self::AllyPrompt => "ally_prompt",
            Self::Block => "block",
        }
    }
}

/// How sure the classifier was, in whole percent from 0 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Confidence(u8);

impl Confidence {
    /// Round a score from 0.0 to 1.0. A score outside that range becomes the nearest end of it, and one
    /// that is not a number becomes 0.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn from_score(score: f64) -> Self {
        Self((score.clamp(0.0, 1.0) * 100.0).round() as u8)
    }

    /// The value in percent.
    #[must_use]
    pub const fn percent(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Confidence {
    type Error = &'static str;

    fn try_from(percent: u8) -> Result<Self, Self::Error> {
        if percent <= 100 {
            Ok(Self(percent))
        } else {
            Err("confidence is above 100 percent")
        }
    }
}

impl From<Confidence> for u8 {
    fn from(confidence: Confidence) -> Self {
        confidence.0
    }
}

/// Second-level labels that many countries use as shared suffixes, such as `co.uk` and `com.au`.
const SHARED_SECOND_LEVELS: [&str; 18] = [
    "ac", "co", "com", "edu", "go", "gob", "gouv", "gov", "ltd", "me", "mil", "ne", "net", "nom",
    "or", "org", "plc", "sch",
];

/// Top-level names of home and company networks, where the next label often names a device or a person.
pub(crate) const PRIVATE_TOP_LEVELS: [&str; 6] =
    ["arpa", "home", "internal", "lan", "local", "localhost"];

/// The text is not a domain that [`RegistrableDomain`] can hold. The error does not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a registrable domain in lowercase ASCII")]
pub struct NotRegistrableDomain;

/// The part of a host name that someone registered, such as `example.com`.
///
/// There is no public suffix list here, so this always has exactly two labels. A registrable domain never
/// has fewer, so nothing below it can get in. Where a suffix is longer, less is said: `sam.github.io`
/// becomes `github.io`, and a host under a suffix like `co.uk` has no value at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RegistrableDomain(String);

impl RegistrableDomain {
    /// Reduce a host name. Returns `None` for an IP address, a name on a private network, anything that is
    /// not a host name in ASCII, and a host under a shared suffix like `co.uk`.
    #[must_use]
    pub fn from_host(host: &str) -> Option<Self> {
        let host = public_host(host)?;
        let (rest, top) = host.rsplit_once('.')?;
        let name = rest.rsplit_once('.').map_or(rest, |(_, name)| name);
        let domain = format!("{name}.{top}");
        (!is_shared_country_suffix(&domain)).then_some(Self(domain))
    }

    /// The domain as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RegistrableDomain {
    type Error = NotRegistrableDomain;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::from_host(&text)
            .filter(|domain| domain.0 == text)
            .ok_or(NotRegistrableDomain)
    }
}

impl From<RegistrableDomain> for String {
    fn from(domain: RegistrableDomain) -> Self {
        domain.0
    }
}

/// A host name in lowercase and without a final dot, if it has at least two labels and can be a public one.
pub(crate) fn public_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let (_, top) = host.rsplit_once('.')?;
    (!PRIVATE_TOP_LEVELS.contains(&top) && is_host_name(&host)).then_some(host)
}

/// Whether `host` is written like a full host name in lowercase, which says nothing about whether it exists or is
/// public. Verifying a signed policy depends on this, so it must never look at a list or get stricter.
pub(crate) fn is_host_name(host: &str) -> bool {
    let is_top_level = |top: &str| {
        top.len() >= 2 && (top.bytes().all(|b| b.is_ascii_alphabetic()) || top.starts_with("xn--"))
    };
    host.len() <= 253
        && host
            .rsplit_once('.')
            .is_some_and(|(_, top)| is_top_level(top))
        && host.split('.').all(is_host_label)
}

/// Whether `domain` is a suffix like `co.uk`.
pub(crate) fn is_shared_country_suffix(domain: &str) -> bool {
    domain
        .split_once('.')
        .is_some_and(|(name, top)| top.len() == 2 && SHARED_SECOND_LEVELS.contains(&name))
}

fn is_host_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Everything a device may say about content it recognized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentFinding {
    /// What it is about.
    pub category: ContentCategory,
    /// How sure the classifier was.
    pub confidence_percent: Confidence,
    /// Where the content was.
    pub surface: ContentSurface,
    /// The system the finding was made on.
    pub platform: ContentPlatform,
    /// The site, if there was one and it can be named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<RegistrableDomain>,
    /// Unix timestamp (seconds) of the finding.
    pub found_at: u64,
    /// What the device did.
    pub action: ContentAction,
}

impl ContentFinding {
    /// The event that reports this finding, under a new random ID.
    #[must_use]
    pub fn to_telemetry_event(&self) -> TelemetryEvent {
        TelemetryEvent {
            event_id: random_event_id(),
            ts: self.found_at,
            severity: TelemetrySeverity::Warn,
            kind: TamperEventKind::LocalAiFlagged,
            metadata: serde_json::json!(self),
        }
    }
}

/// Findings that a device could not keep until the server answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DroppedFindings {
    /// Why they are missing.
    pub reason: DropReason,
    /// How many.
    pub dropped_events: u64,
    /// Unix timestamp (seconds) of the first.
    pub first_ts: u64,
    /// Unix timestamp (seconds) of the last.
    pub last_ts: u64,
}

/// Why findings are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// The queue of unsent events was full.
    EventsDroppedFromFullQueue,
}

/// The event does not have the form of a content report. The error says nothing about what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed content report")]
pub struct MalformedContentReport;

/// The two things that a [`TamperEventKind::LocalAiFlagged`] event may say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContentReport {
    /// Something was recognized.
    Finding(ContentFinding),
    /// Findings were lost.
    Dropped(DroppedFindings),
}

impl ContentReport {
    /// Read the report in `event`.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedContentReport`] if the event has another kind, an ID that is not random, a field
    /// or value that is not part of the contract, or a finding from another time than its own.
    pub fn from_event(event: &TelemetryEvent) -> Result<Self, MalformedContentReport> {
        if event.kind != TamperEventKind::LocalAiFlagged || !is_random_event_id(&event.event_id) {
            return Err(MalformedContentReport);
        }
        match Self::deserialize(&event.metadata) {
            Ok(Self::Finding(finding)) if finding.found_at != event.ts => {
                Err(MalformedContentReport)
            }
            report => report.map_err(|_| MalformedContentReport),
        }
    }
}

fn random_event_id() -> String {
    let mut bytes = [0; 16];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    bytes.iter().fold("evt_".to_owned(), |mut id, byte| {
        let _ = write!(id, "{byte:02x}");
        id
    })
}

/// Whether `id` has the form of the random IDs that clients give events: `evt_` and 32 lowercase hex digits.
#[must_use]
pub fn is_random_event_id(id: &str) -> bool {
    id.strip_prefix("evt_").is_some_and(|digits| {
        digits.len() == 32
            && digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Whether a device analyses content at the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentAnalysisState {
    /// It works. This includes times when there is nothing that it may look at.
    Running,
    /// It waits until the battery is charged.
    PausedBattery,
    /// It waits until the device has cooled down.
    PausedThermal,
    /// It is switched off, or this client has none.
    Disabled,
    /// It should run and does not work.
    Failed,
}

impl ContentAnalysisState {
    /// The name used in a heartbeat.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::PausedBattery => "paused_battery",
            Self::PausedThermal => "paused_thermal",
            Self::Disabled => "disabled",
            Self::Failed => "failed",
        }
    }
}

/// The state in a heartbeat as it was received.
///
/// A client can only make one from a [`ContentAnalysisState`]. A state from a newer client is kept as
/// received until the signature is checked, because it is part of what was signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReportedAnalysisState(String);

impl ReportedAnalysisState {
    /// The state as it was received, which may be any text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The state, or `None` if this version does not know it.
    #[must_use]
    pub fn state(&self) -> Option<ContentAnalysisState> {
        let name: serde::de::value::StrDeserializer<'_, ValueError> =
            self.as_str().into_deserializer();
        ContentAnalysisState::deserialize(name).ok()
    }

    /// Replace a state that this version does not know with the word `unrecognized`.
    pub fn discard_unrecognized(&mut self) {
        if self.state().is_none() {
            "unrecognized".clone_into(&mut self.0);
        }
    }
}

impl From<ContentAnalysisState> for ReportedAnalysisState {
    fn from(state: ContentAnalysisState) -> Self {
        Self(state.as_str().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};

    use super::*;
    use crate::protocol::{
        DeviceKeypair, SignedHeartbeat, sign_heartbeat, verify_heartbeat, verify_heartbeat_json,
    };

    const TS: u64 = 1_797_600_000;

    #[test]
    fn categories_and_actions_have_the_names_of_a_finding() {
        for category in [ContentCategory::Adult, ContentCategory::ProxyBypass] {
            assert_eq!(json!(category), category.as_str());
            assert_eq!(ContentCategory::parse(category.as_str()), Some(category));
        }
        assert_eq!(ContentCategory::parse("something-newer"), None);
        for action in [
            ContentAction::None,
            ContentAction::Pause,
            ContentAction::Delay,
            ContentAction::AllyPrompt,
            ContentAction::Block,
        ] {
            assert_eq!(json!(action), action.as_str());
        }
    }

    fn finding() -> ContentFinding {
        ContentFinding {
            category: ContentCategory::Adult,
            confidence_percent: Confidence::from_score(0.94),
            surface: ContentSurface::Image,
            platform: ContentPlatform::Android,
            domain: RegistrableDomain::from_host("www.example.com"),
            found_at: TS,
            action: ContentAction::None,
        }
    }

    fn event(metadata: Value) -> TelemetryEvent {
        TelemetryEvent {
            metadata,
            ..finding().to_telemetry_event()
        }
    }

    fn with(field: &str, value: Value) -> Value {
        let mut metadata = json!(finding());
        metadata[field] = value;
        metadata
    }

    #[test]
    fn a_finding_says_only_what_the_contract_lists() {
        let event = finding().to_telemetry_event();
        assert_eq!(
            event.metadata,
            json!({
                "category": "adult",
                "confidence_percent": 94,
                "surface": "image",
                "platform": "android",
                "domain": "example.com",
                "found_at": TS,
                "action": "none",
            })
        );
        assert_eq!(event.kind, TamperEventKind::LocalAiFlagged);
        assert_eq!(event.ts, TS);
        assert_eq!(
            ContentReport::from_event(&event),
            Ok(ContentReport::Finding(finding()))
        );
        assert_ne!(event.event_id, finding().to_telemetry_event().event_id);
    }

    #[test]
    fn a_finding_without_a_domain_leaves_it_out() {
        let finding = ContentFinding {
            domain: None,
            ..finding()
        };
        let event = finding.to_telemetry_event();
        assert!(event.metadata.get("domain").is_none());
        assert_eq!(
            ContentReport::from_event(&event),
            Ok(ContentReport::Finding(finding))
        );
    }

    #[test]
    fn anything_outside_the_contract_is_refused() {
        for (field, value) in [
            ("text", json!("what was typed")),
            ("url", json!("https://example.com/a")),
            ("app_id", json!("org.example.app")),
            ("thumbnail", json!([1, 2, 3])),
            ("category", json!("a sentence")),
            ("category", json!("Adult")),
            ("confidence_percent", json!(101)),
            ("confidence_percent", json!(-1)),
            ("confidence_percent", json!(94.123_456)),
            ("confidence_percent", json!("94")),
            ("surface", json!("screen")),
            ("platform", json!("plan9")),
            ("domain", json!("www.example.com")),
            ("domain", json!("example.com/a")),
            ("domain", json!({ "name": "example.com" })),
            ("found_at", json!(TS + 1)),
            ("action", json!("friction_shield")),
        ] {
            let event = event(with(field, value.clone()));
            assert_eq!(
                ContentReport::from_event(&event),
                Err(MalformedContentReport),
                "{field}: {value}"
            );
        }
        for metadata in [json!(null), json!("text"), json!([]), json!({})] {
            assert!(ContentReport::from_event(&event(metadata)).is_err());
        }
        for field in ["category", "confidence_percent", "surface", "action"] {
            let mut metadata = json!(finding());
            metadata.as_object_mut().expect("object").remove(field);
            assert!(
                ContentReport::from_event(&event(metadata)).is_err(),
                "{field}"
            );
        }
        for id in [
            "evt_1",
            "what was typed",
            "evt_0123456789ABCDEF0123456789ABCDEF",
        ] {
            let event = TelemetryEvent {
                event_id: id.to_owned(),
                ..finding().to_telemetry_event()
            };
            assert!(ContentReport::from_event(&event).is_err(), "{id}");
        }
        let other_kind = TelemetryEvent {
            kind: TamperEventKind::ClockTamper,
            ..finding().to_telemetry_event()
        };
        assert!(ContentReport::from_event(&other_kind).is_err());
    }

    #[test]
    fn a_report_of_dropped_findings_has_a_fixed_form_too() {
        let dropped = json!({
            "reason": "events_dropped_from_full_queue",
            "dropped_events": 3,
            "first_ts": TS - 5,
            "last_ts": TS,
        });
        assert!(matches!(
            ContentReport::from_event(&event(dropped.clone())),
            Ok(ContentReport::Dropped(DroppedFindings {
                dropped_events: 3,
                ..
            }))
        ));
        for (field, value) in [("reason", "what was typed"), ("text", "what was typed")] {
            let mut altered = dropped.clone();
            altered[field] = value.into();
            assert!(ContentReport::from_event(&event(altered)).is_err());
        }
    }

    #[test]
    fn a_host_is_reduced_and_never_says_more_than_the_registrable_domain() {
        for (host, expected) in [
            ("example.com", Some("example.com")),
            ("WWW.Example.COM.", Some("example.com")),
            ("a.b.c.example.org", Some("example.org")),
            ("sam.github.io", Some("github.io")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            ("shop.xn--p1ai", Some("shop.xn--p1ai")),
            ("t.co", Some("t.co")),
            ("www.example.co.uk", None),
            ("co.uk", None),
            ("example.com.au", None),
            ("com", None),
            ("", None),
            (".", None),
            ("example..com", None),
            ("example.com..", None),
            ("192.0.2.7", None),
            ("2001:db8::1", None),
            ("sams-laptop.local", None),
            ("7.2.0.192.in-addr.arpa", None),
            ("https://example.com", None),
            ("example.com:443", None),
            ("example.com/path.example.org", None),
            ("name@example.com", None),
            ("what was typed.com", None),
            ("bücher.example", None),
            ("-a.example.com", None),
        ] {
            let domain = RegistrableDomain::from_host(host);
            assert_eq!(
                domain.as_ref().map(RegistrableDomain::as_str),
                expected,
                "{host}"
            );
        }
        assert!(RegistrableDomain::from_host(&format!("{}.com", "a".repeat(64))).is_none());
        assert!(RegistrableDomain::from_host(&"a.".repeat(200)).is_none());
    }

    #[test]
    fn a_domain_is_checked_when_it_is_read() {
        let read = |text: &str| serde_json::from_value::<RegistrableDomain>(json!(text));
        assert_eq!(read("example.com").expect("valid").as_str(), "example.com");
        for text in [
            "www.example.com",
            "Example.com",
            "example.com.",
            " example.com",
            "co.uk",
        ] {
            let error = read(text).expect_err(text).to_string();
            assert!(!error.contains(text), "{error}");
        }
    }

    #[test]
    fn a_score_becomes_whole_percent() {
        for (score, percent) in [
            (0.0, 0),
            (0.29, 29),
            (0.876, 88),
            (1.0, 100),
            (7.0, 100),
            (-1.0, 0),
            (f64::NAN, 0),
            (f64::INFINITY, 100),
        ] {
            assert_eq!(Confidence::from_score(score).percent(), percent, "{score}");
        }
    }

    /// Every category. The match does not compile until a new one is added to it.
    fn all_categories() -> BTreeSet<ContentCategory> {
        std::iter::successors(Some(ContentCategory::Adult), |category| match category {
            ContentCategory::Adult => Some(ContentCategory::ProxyBypass),
            ContentCategory::ProxyBypass => None,
        })
        .collect()
    }

    #[test]
    fn the_data_files_and_the_enum_list_the_same_categories() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Category {
            description: String,
        }
        #[derive(Deserialize)]
        struct Taxonomy {
            license: String,
            categories: BTreeMap<ContentCategory, Category>,
        }
        #[derive(Deserialize)]
        struct KeywordLists {
            lists: BTreeMap<String, crate::url_filter::KeywordList>,
        }

        let taxonomy: Taxonomy =
            toml::from_str(include_str!("../../../data/content-categories.toml"))
                .expect("taxonomy");
        assert_eq!(taxonomy.license, "CC0-1.0");
        assert!(
            taxonomy
                .categories
                .values()
                .all(|c| !c.description.is_empty())
        );
        assert_eq!(
            taxonomy.categories.into_keys().collect::<BTreeSet<_>>(),
            all_categories()
        );

        let keywords: KeywordLists =
            toml::from_str(include_str!("../../../data/explicit-terms.toml")).expect("keywords");
        assert!(!keywords.lists.is_empty());
        let without_category: Vec<String> = keywords
            .lists
            .into_iter()
            .filter(|(_, list)| list.category.is_none())
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            without_category,
            ["cc0-alcohol-terms-v1", "cc0-gambling-terms-v1"]
        );
    }

    const STATES: [ContentAnalysisState; 5] = [
        ContentAnalysisState::Running,
        ContentAnalysisState::PausedBattery,
        ContentAnalysisState::PausedThermal,
        ContentAnalysisState::Disabled,
        ContentAnalysisState::Failed,
    ];

    #[test]
    fn a_state_is_read_back_and_an_unknown_one_is_not_kept() {
        for state in STATES {
            let mut reported = ReportedAnalysisState::from(state);
            assert_eq!(json!(reported), json!(state));
            assert_eq!(reported.state(), Some(state));
            reported.discard_unrecognized();
            assert_eq!(reported.state(), Some(state));
        }
        let mut newer: ReportedAnalysisState =
            serde_json::from_value(json!("what was typed")).expect("any text is read");
        assert_eq!(newer.state(), None);
        newer.discard_unrecognized();
        assert_eq!(json!(newer), json!("unrecognized"));
    }

    /// `HealthFlags` as servers up to 0.2.0 read them.
    #[derive(Serialize, Deserialize)]
    struct OldHealthFlags {
        local_ai_state: String,
        #[serde(flatten)]
        others: BTreeMap<String, bool>,
    }

    #[test]
    fn old_and_new_versions_verify_each_others_heartbeats() {
        let keypair = DeviceKeypair::generate();
        let heartbeat = |state: &str, events: Value| -> SignedHeartbeat {
            let payload = serde_json::from_value(json!({
                "device_id": "dev_1",
                "seq": 1,
                "device_unix_ts": TS,
                "monotonic_uptime_sec": 1,
                "active_policy_version": 0,
                "active_policy_sha256": "",
                "platform": "linux",
                "os_version": "6.12",
                "client_version": "0.2.0",
                "protection_tier": "TIER_1_STANDARD",
                "health_flags": {
                    "dns_proxy_active": true,
                    "network_filter_active": true,
                    "device_owner_or_mdm_active": true,
                    "clock_verified": true,
                    "local_ai_state": state,
                },
                "counters_since_last": {
                    "dns_queries_total": 0,
                    "dns_blocked": 0,
                    "sni_blocked": 0,
                    "bypass_attempts_blocked": 0,
                },
                "events": events,
            }))
            .expect("payload");
            sign_heartbeat(payload, &keypair).expect("sign")
        };

        // A state of a newer client, and one of an older one that is not in the contract.
        for state in ["disabled", "paused_for_reasons_of_the_future"] {
            let received = json!(heartbeat(state, json!([])));
            let read: SignedHeartbeat = serde_json::from_value(received).expect("read");
            verify_heartbeat(&read, keypair.public_key()).expect("a new server verifies it");
        }

        // An old server parses the flags into its own type and serializes them again.
        let events = json!([finding().to_telemetry_event()]);
        let mut received = json!(heartbeat("running", events));
        let flags: OldHealthFlags =
            serde_json::from_value(received["health_flags"].clone()).expect("old flags");
        received["health_flags"] = json!(flags);
        verify_heartbeat_json(&received, keypair.public_key()).expect("an old server verifies it");

        received["events"][0]["metadata"]["category"] = "proxy-bypass".into();
        assert!(verify_heartbeat_json(&received, keypair.public_key()).is_err());
    }
}
