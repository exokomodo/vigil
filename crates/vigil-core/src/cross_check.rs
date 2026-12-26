//! Cross-checks of independent signals from one device. No signal is complete or trustworthy alone, so a
//! contradiction between two of them is recorded as a finding.
//!
//! The rules are data: `data/cross-check-rules.toml` is compiled in, and a server may load another file
//! with the same shape. Each finding names its rule and a confidence, never content.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::content::ContentAnalysisState;
use crate::usage::{MAX_USAGE_AGE_DAYS, USAGE_BUCKET_SECS, format_duration};

const BUNDLED_RULES_TOML: &str = include_str!("../../../data/cross-check-rules.toml");

const BUCKET_SECS: u64 = USAGE_BUCKET_SECS as u64;

/// Why a set of rules was refused.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    /// The text is not TOML of the expected shape.
    #[error("the rules are not valid TOML of the expected shape: {0}")]
    Parse(#[from] toml::de::Error),
    /// A value is out of range. The text names the field and what it accepts.
    #[error("{0}")]
    Invalid(&'static str),
}

/// How strongly a finding suggests that protection did not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    /// Worth a look.
    Low,
    /// Likely.
    Medium,
    /// Hard to explain any other way.
    High,
}

impl FindingConfidence {
    /// The name used in the rules and in storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// The words for it, such as "high confidence".
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "low confidence",
            Self::Medium => "medium confidence",
            Self::High => "high confidence",
        }
    }

    /// Read a stored name back. An unknown one is [`Self::Low`], the weakest claim.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        [Self::Medium, Self::High]
            .into_iter()
            .find(|c| c.as_str() == text)
            .unwrap_or(Self::Low)
    }
}

/// Which comparison produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingRule {
    /// An hour of heavy use with almost no DNS lookups: the filter was bypassed.
    UseWithoutLookups,
    /// Usage reported for time in which no heartbeats arrived: use that was not seen.
    UseDuringSilence,
    /// The home DNS gateway answered the device while no heartbeats arrived: the app or tunnel was off.
    GatewaySawSilentDevice,
    /// Content analysis off or failed during an hour of browsing, while the policy asks for it.
    AnalysisOffDuringBrowsing,
}

impl FindingRule {
    /// Every rule.
    pub const ALL: [Self; 4] = [
        Self::UseWithoutLookups,
        Self::UseDuringSilence,
        Self::GatewaySawSilentDevice,
        Self::AnalysisOffDuringBrowsing,
    ];

    /// The name used in the rules and in storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseWithoutLookups => "use_without_lookups",
            Self::UseDuringSilence => "use_during_silence",
            Self::GatewaySawSilentDevice => "gateway_saw_silent_device",
            Self::AnalysisOffDuringBrowsing => "analysis_off_during_browsing",
        }
    }

    /// Read a stored name back.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.as_str() == text)
    }

    /// What a finding of this rule suggests, in plain words.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::UseWithoutLookups => {
                "The device was in use for most of an hour, but its filter saw almost no lookups. The filter may have been bypassed."
            }
            Self::UseDuringSilence => {
                "The device reported use for time in which it sent no heartbeats. It was in use while Vigil was not reporting."
            }
            Self::GatewaySawSilentDevice => {
                "The home network filter saw the device while it sent no heartbeats. The Vigil app or its tunnel may have been off."
            }
            Self::AnalysisOffDuringBrowsing => {
                "The device was used for browsing while content analysis was off or failing, although the policy asks for it."
            }
        }
    }
}

/// A source of information about a device that a finding can be drawn from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// Heartbeats, and the silences between them.
    Heartbeats,
    /// The DNS lookups that heartbeats count.
    DnsLookups,
    /// Foreground time by app category.
    Usage,
    /// The state of content analysis that heartbeats report.
    ContentAnalysis,
    /// Lookups that the home DNS gateway answered for the device.
    HomeGateway,
    /// The device's signed policy.
    Policy,
    /// Battery level. No client reports it yet.
    Battery,
    /// When the screen was locked and unlocked. No client reports it yet.
    ScreenLock,
}

impl SignalKind {
    /// Signals that no client reports yet, so that no finding can draw on them.
    pub const NEVER_REPORTED: [Self; 2] = [Self::Battery, Self::ScreenLock];

    /// The name of the signal in plain words.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Heartbeats => "Heartbeats",
            Self::DnsLookups => "DNS lookups",
            Self::Usage => "Usage",
            Self::ContentAnalysis => "Content analysis",
            Self::HomeGateway => "Home network filter",
            Self::Policy => "Policy",
            Self::Battery => "Battery level",
            Self::ScreenLock => "Screen lock and unlock",
        }
    }
}

/// What one signal said, as a finding was drawn from it. Numbers, times and fixed labels only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    /// Foreground time in every app category over the time of the finding.
    Usage {
        /// Seconds in the foreground.
        foreground_secs: u64,
        /// The least that the rule looks for.
        min_secs: u32,
    },
    /// Foreground time in browsers over the time of the finding.
    Browsing {
        /// Seconds in the foreground.
        foreground_secs: u64,
        /// The least that the rule looks for.
        min_secs: u32,
    },
    /// DNS lookups counted by the heartbeats of the time of the finding.
    DnsLookups {
        /// Heartbeats received.
        heartbeats: u64,
        /// Lookups that they report together.
        lookups: u64,
        /// The most that the rule allows.
        max_lookups: u64,
    },
    /// Heartbeats that all reported content analysis off or failed.
    AnalysisOff {
        /// How many there were.
        heartbeats: u64,
    },
    /// No heartbeat arrived after one was due.
    Silence {
        /// When a heartbeat was first overdue.
        overdue_from: u64,
        /// When the next one arrived. `None` if none had when the finding was made.
        ended_at: Option<u64>,
    },
    /// The home DNS gateway answered the device.
    GatewaySighting {
        /// When it last did.
        at: u64,
        /// When a heartbeat was first overdue.
        overdue_from: u64,
    },
    /// The device's policy asks for content analysis.
    PolicyAsksForAnalysis,
}

impl Evidence {
    /// The signal it comes from.
    #[must_use]
    pub const fn signal(&self) -> SignalKind {
        match self {
            Self::Usage { .. } | Self::Browsing { .. } => SignalKind::Usage,
            Self::DnsLookups { .. } => SignalKind::DnsLookups,
            Self::AnalysisOff { .. } => SignalKind::ContentAnalysis,
            Self::Silence { .. } => SignalKind::Heartbeats,
            Self::GatewaySighting { .. } => SignalKind::HomeGateway,
            Self::PolicyAsksForAnalysis => SignalKind::Policy,
        }
    }

    /// What the signal said, in plain words.
    #[must_use]
    pub fn said(&self) -> String {
        let heartbeats = |n: u64| {
            if n == 1 {
                "1 heartbeat".to_owned()
            } else {
                format!("{n} heartbeats")
            }
        };
        match *self {
            Self::Usage {
                foreground_secs,
                min_secs,
            } => format!(
                "In use for {}. The rule looks for at least {}.",
                format_duration(foreground_secs),
                format_duration(u64::from(min_secs))
            ),
            Self::Browsing {
                foreground_secs,
                min_secs,
            } => format!(
                "Browsers in use for {}. The rule looks for at least {}.",
                format_duration(foreground_secs),
                format_duration(u64::from(min_secs))
            ),
            Self::DnsLookups {
                heartbeats: n,
                lookups,
                max_lookups,
            } => format!(
                "{} counted {lookups} lookups together. The rule allows at most {max_lookups}.",
                heartbeats(n)
            ),
            Self::AnalysisOff { heartbeats: n } => format!(
                "Every one of {} said content analysis was off or failing.",
                heartbeats(n)
            ),
            Self::Silence {
                overdue_from,
                ended_at: Some(ended_at),
            } => format!(
                "No heartbeat arrived for {} after one was due.",
                format_duration(ended_at.saturating_sub(overdue_from))
            ),
            Self::Silence { ended_at: None, .. } => {
                "No heartbeat had arrived since one was due.".to_owned()
            }
            Self::GatewaySighting { at, overdue_from } => format!(
                "Answered a lookup from the device {} after a heartbeat was due.",
                format_duration(at.saturating_sub(overdue_from))
            ),
            Self::PolicyAsksForAnalysis => "Asks for content analysis.".to_owned(),
        }
    }
}

/// A rule that compares usage with the heartbeats of the same hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupRule {
    /// Confidence of its findings.
    pub confidence: FindingConfidence,
    /// Least foreground time in the hour.
    pub min_foreground_secs: u32,
    /// Least heartbeats received in the hour for a comparison to be made.
    pub min_heartbeats: u32,
    /// Most DNS lookups those heartbeats may report together.
    pub max_lookups: u64,
}

/// A rule that needs a least amount of usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageRule {
    /// Confidence of its findings.
    pub confidence: FindingConfidence,
    /// Least foreground time.
    pub min_foreground_secs: u32,
}

/// A rule without thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainRule {
    /// Confidence of its findings.
    pub confidence: FindingConfidence,
}

/// A versioned set of rules. A rule that is `None` is off.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCheckRules {
    /// The licence of the file, if it says.
    #[serde(default)]
    pub license: Option<String>,
    /// Recorded with every finding. At least 1.
    pub version: u32,
    /// How far back a sweep looks, in hours.
    pub lookback_hours: u32,
    /// See [`FindingRule::UseWithoutLookups`].
    pub use_without_lookups: Option<LookupRule>,
    /// See [`FindingRule::UseDuringSilence`].
    pub use_during_silence: Option<UsageRule>,
    /// See [`FindingRule::GatewaySawSilentDevice`].
    pub gateway_saw_silent_device: Option<PlainRule>,
    /// See [`FindingRule::AnalysisOffDuringBrowsing`].
    pub analysis_off_during_browsing: Option<UsageRule>,
}

impl CrossCheckRules {
    /// The rules in `data/cross-check-rules.toml`.
    ///
    /// # Panics
    ///
    /// Never: a test checks that the bundled file is valid.
    #[must_use]
    pub fn bundled() -> Self {
        Self::from_toml(BUNDLED_RULES_TOML).expect("bundled cross-check rules")
    }

    /// Read and check rules.
    ///
    /// # Errors
    ///
    /// [`RulesError::Parse`] if the text has another shape or an unknown field, and
    /// [`RulesError::Invalid`] if a value is out of range.
    pub fn from_toml(text: &str) -> Result<Self, RulesError> {
        let rules: Self = toml::from_str(text)?;
        rules.check()?;
        Ok(rules)
    }

    fn check(&self) -> Result<(), RulesError> {
        let usage_ok = |secs: u32| (1..=USAGE_BUCKET_SECS).contains(&secs);
        if self.version == 0 {
            return Err(RulesError::Invalid("`version` must be at least 1"));
        }
        if !(1..=MAX_USAGE_AGE_DAYS * 24).contains(&self.lookback_hours) {
            return Err(RulesError::Invalid(
                "`lookback_hours` must be from 1 to 744 (31 days)",
            ));
        }
        let thresholds = [
            self.use_without_lookups.map(|r| r.min_foreground_secs),
            self.use_during_silence.map(|r| r.min_foreground_secs),
            self.analysis_off_during_browsing
                .map(|r| r.min_foreground_secs),
        ];
        if !thresholds.into_iter().flatten().all(usage_ok) {
            return Err(RulesError::Invalid(
                "`min_foreground_secs` must be from 1 to 3600 (one hour)",
            ));
        }
        if self
            .use_without_lookups
            .is_some_and(|r| r.min_heartbeats == 0)
        {
            return Err(RulesError::Invalid("`min_heartbeats` must be at least 1"));
        }
        Ok(())
    }

    /// How far back a sweep looks, in seconds.
    #[must_use]
    pub fn lookback_secs(&self) -> u64 {
        u64::from(self.lookback_hours) * BUCKET_SECS
    }
}

/// A heartbeat as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatSignal {
    /// When the server received it.
    pub received_at: u64,
    /// DNS lookups that it counts since the heartbeat before.
    pub dns_queries: u64,
    /// The state of content analysis that it reports, if it reports a known one.
    pub analysis_state: Option<ContentAnalysisState>,
}

/// Foreground time in one usage bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageSignal {
    /// Start of the bucket, Unix seconds.
    pub bucket_start: u64,
    /// Whether it was in a browser. Its category may be that of the website.
    pub in_browser: bool,
    /// Seconds with the input focus.
    pub foreground_seconds: u32,
}

/// A silent period of the gap ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Silence {
    /// Its row in the ledger.
    pub gap_id: u64,
    /// When the last heartbeat before it arrived.
    pub started_at: u64,
    /// When the next one arrived. `None` while it lasts.
    pub ended_at: Option<u64>,
    /// How long after the start a heartbeat was still on time.
    pub allowed_silence_sec: u64,
}

impl Silence {
    /// The part of the silence in which a heartbeat was overdue.
    fn overdue(&self) -> (u64, Option<u64>) {
        (
            self.started_at.saturating_add(self.allowed_silence_sec),
            self.ended_at,
        )
    }
}

/// What the server knows about one device over the lookback window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timeline {
    /// Heartbeats, in any order.
    pub heartbeats: Vec<HeartbeatSignal>,
    /// Usage, in any order.
    pub usage: Vec<UsageSignal>,
    /// Silent periods.
    pub silences: Vec<Silence>,
    /// When the home DNS gateway last answered the device.
    pub gateway_last_query_at: Option<u64>,
    /// Whether the device's policy asks for content analysis.
    pub analysis_required: bool,
}

/// A disagreement between signals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The rule that found it.
    pub rule: FindingRule,
    /// How sure the rule is.
    pub confidence: FindingConfidence,
    /// Start of the time it is about.
    pub started_at: u64,
    /// End of that time.
    pub ended_at: u64,
    /// The silent period that it helps explain.
    pub gap_id: Option<u64>,
    /// What each signal that it was drawn from said.
    pub evidence: Vec<Evidence>,
    /// Signals that could have confirmed or contradicted it but that the device did not report.
    pub unavailable: Vec<SignalKind>,
}

/// Signals that the device did not report over the whole of `timeline`, and those no client reports.
fn unavailable(timeline: &Timeline) -> Vec<SignalKind> {
    [
        (timeline.usage.is_empty(), SignalKind::Usage),
        (
            timeline
                .heartbeats
                .iter()
                .all(|hb| hb.analysis_state.is_none()),
            SignalKind::ContentAnalysis,
        ),
        (
            timeline.gateway_last_query_at.is_none(),
            SignalKind::HomeGateway,
        ),
    ]
    .into_iter()
    .filter_map(|(missing, kind)| missing.then_some(kind))
    .chain(SignalKind::NEVER_REPORTED)
    .collect()
}

#[derive(Default)]
struct Hour {
    total: u64,
    browsing: u64,
}

/// Compare the signals of `timeline` by every rule that is on.
#[must_use]
pub fn evaluate(timeline: &Timeline, rules: &CrossCheckRules) -> Vec<Finding> {
    let mut hours: BTreeMap<u64, Hour> = BTreeMap::new();
    for usage in &timeline.usage {
        let hour = hours.entry(usage.bucket_start).or_default();
        let secs = u64::from(usage.foreground_seconds);
        hour.total += secs;
        if usage.in_browser {
            hour.browsing += secs;
        }
    }
    let heartbeats_in = |start: u64| {
        timeline
            .heartbeats
            .iter()
            .filter(move |hb| hb.received_at > start && hb.received_at <= start + BUCKET_SECS)
    };
    let hour_finding = |rule, confidence, start: u64, evidence| Finding {
        rule,
        confidence,
        started_at: start,
        ended_at: start + BUCKET_SECS,
        gap_id: None,
        evidence,
        unavailable: unavailable(timeline),
    };
    let mut findings = Vec::new();

    if let Some(rule) = rules.use_without_lookups {
        for (&start, hour) in &hours {
            let heartbeats: Vec<_> = heartbeats_in(start).collect();
            let lookups: u64 = heartbeats.iter().map(|hb| hb.dns_queries).sum();
            if hour.total >= u64::from(rule.min_foreground_secs)
                && heartbeats.len() >= rule.min_heartbeats as usize
                && lookups <= rule.max_lookups
            {
                findings.push(hour_finding(
                    FindingRule::UseWithoutLookups,
                    rule.confidence,
                    start,
                    vec![
                        Evidence::Usage {
                            foreground_secs: hour.total,
                            min_secs: rule.min_foreground_secs,
                        },
                        Evidence::DnsLookups {
                            heartbeats: heartbeats.len() as u64,
                            lookups,
                            max_lookups: rule.max_lookups,
                        },
                    ],
                ));
            }
        }
    }

    if let Some(rule) = rules
        .analysis_off_during_browsing
        .filter(|_| timeline.analysis_required)
    {
        for (&start, hour) in &hours {
            let heartbeats: Vec<_> = heartbeats_in(start).collect();
            let all_off = heartbeats.iter().all(|hb| {
                matches!(
                    hb.analysis_state,
                    Some(ContentAnalysisState::Disabled | ContentAnalysisState::Failed)
                )
            });
            if hour.browsing >= u64::from(rule.min_foreground_secs)
                && !heartbeats.is_empty()
                && all_off
            {
                findings.push(hour_finding(
                    FindingRule::AnalysisOffDuringBrowsing,
                    rule.confidence,
                    start,
                    vec![
                        Evidence::PolicyAsksForAnalysis,
                        Evidence::Browsing {
                            foreground_secs: hour.browsing,
                            min_secs: rule.min_foreground_secs,
                        },
                        Evidence::AnalysisOff {
                            heartbeats: heartbeats.len() as u64,
                        },
                    ],
                ));
            }
        }
    }

    findings.extend(silence_findings(timeline, &hours, rules));
    findings
}

/// Findings that help explain the silences of `timeline`.
fn silence_findings(
    timeline: &Timeline,
    hours: &BTreeMap<u64, Hour>,
    rules: &CrossCheckRules,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(rule) = rules.use_during_silence {
        for silence in &timeline.silences {
            let (from, Some(to)) = silence.overdue() else {
                continue;
            };
            let inside: Vec<_> = hours
                .range(from..)
                .take_while(|&(&start, _)| start + BUCKET_SECS <= to)
                .collect();
            let total: u64 = inside.iter().map(|(_, hour)| hour.total).sum();
            if let (Some(&(&first, _)), Some(&(&last, _))) = (inside.first(), inside.last())
                && total >= u64::from(rule.min_foreground_secs)
            {
                findings.push(Finding {
                    rule: FindingRule::UseDuringSilence,
                    confidence: rule.confidence,
                    started_at: first,
                    ended_at: last + BUCKET_SECS,
                    gap_id: Some(silence.gap_id),
                    evidence: vec![
                        Evidence::Silence {
                            overdue_from: from,
                            ended_at: Some(to),
                        },
                        Evidence::Usage {
                            foreground_secs: total,
                            min_secs: rule.min_foreground_secs,
                        },
                    ],
                    unavailable: unavailable(timeline),
                });
            }
        }
    }

    if let (Some(rule), Some(query_at)) = (
        rules.gateway_saw_silent_device,
        timeline.gateway_last_query_at,
    ) {
        for silence in &timeline.silences {
            let (from, to) = silence.overdue();
            if query_at > from && to.is_none_or(|to| query_at < to) {
                findings.push(Finding {
                    rule: FindingRule::GatewaySawSilentDevice,
                    confidence: rule.confidence,
                    started_at: silence.started_at,
                    ended_at: query_at,
                    gap_id: Some(silence.gap_id),
                    evidence: vec![
                        Evidence::Silence {
                            overdue_from: from,
                            ended_at: to,
                        },
                        Evidence::GatewaySighting {
                            at: query_at,
                            overdue_from: from,
                        },
                    ],
                    unavailable: unavailable(timeline),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::AppCategory;

    const T0: u64 = 1_797_753_600;
    const HOUR: u64 = 3_600;

    fn rules() -> CrossCheckRules {
        CrossCheckRules::bundled()
    }

    fn heartbeat(at: u64, dns_queries: u64) -> HeartbeatSignal {
        HeartbeatSignal {
            received_at: at,
            dns_queries,
            analysis_state: Some(ContentAnalysisState::Disabled),
        }
    }

    fn usage(bucket_start: u64, category: AppCategory, secs: u32) -> UsageSignal {
        UsageSignal {
            bucket_start,
            in_browser: category == AppCategory::Browsers,
            foreground_seconds: secs,
        }
    }

    fn rules_of(findings: &[Finding]) -> Vec<FindingRule> {
        findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn the_bundled_rules_parse_and_turn_every_rule_on() {
        let rules = rules();
        assert_eq!(rules.version, 1);
        assert_eq!(rules.lookback_secs(), 48 * HOUR);
        assert_eq!(rules.license.as_deref(), Some("CC0-1.0"));
        assert!(rules.use_without_lookups.is_some());
        assert!(rules.use_during_silence.is_some());
        assert!(rules.gateway_saw_silent_device.is_some());
        assert!(rules.analysis_off_during_browsing.is_some());
    }

    #[test]
    fn rules_with_an_unknown_field_or_a_nonsense_value_are_refused() {
        let base = "version = 1\nlookback_hours = 48\n";
        for text in [
            "version = 1\nlookback_hours = 48\nspeed = 3\n",
            "version = 0\nlookback_hours = 48\n",
            "version = 1\nlookback_hours = 0\n",
            "version = 1\nlookback_hours = 745\n",
            "version = 1\n",
            &format!(
                "{base}[use_during_silence]\nconfidence = \"high\"\nmin_foreground_secs = 0\n"
            ),
            &format!(
                "{base}[use_during_silence]\nconfidence = \"high\"\nmin_foreground_secs = 3601\n"
            ),
            &format!(
                "{base}[use_during_silence]\nconfidence = \"sure\"\nmin_foreground_secs = 60\n"
            ),
            &format!("{base}[gateway_saw_silent_device]\nconfidence = \"high\"\nextra = 1\n"),
            &format!(
                "{base}[use_without_lookups]\nconfidence = \"low\"\nmin_foreground_secs = 60\n\
                 min_heartbeats = 0\nmax_lookups = 1\n"
            ),
            "not toml",
        ] {
            assert!(CrossCheckRules::from_toml(text).is_err(), "{text}");
        }
        let empty = CrossCheckRules::from_toml(base).expect("no rules");
        assert_eq!(empty.use_without_lookups, None);
    }

    #[test]
    fn an_hour_of_use_with_almost_no_lookups_is_a_bypass() {
        let rule = rules().use_without_lookups.expect("on");
        let timeline = |secs, lookups, beats: &[u64]| Timeline {
            usage: vec![
                usage(T0, AppCategory::Video, secs / 2),
                usage(T0, AppCategory::Games, secs - secs / 2),
            ],
            heartbeats: beats.iter().map(|&at| heartbeat(at, lookups)).collect(),
            ..Timeline::default()
        };
        let min = rule.min_foreground_secs;
        let few = rule.max_lookups / 2;
        let found = evaluate(&timeline(min, few, &[T0 + 900, T0 + HOUR]), &rules());
        assert_eq!(
            found,
            vec![Finding {
                rule: FindingRule::UseWithoutLookups,
                confidence: FindingConfidence::Medium,
                started_at: T0,
                ended_at: T0 + HOUR,
                gap_id: None,
                evidence: vec![
                    Evidence::Usage {
                        foreground_secs: u64::from(min),
                        min_secs: min,
                    },
                    Evidence::DnsLookups {
                        heartbeats: 2,
                        lookups: few * 2,
                        max_lookups: rule.max_lookups,
                    },
                ],
                unavailable: vec![
                    SignalKind::HomeGateway,
                    SignalKind::Battery,
                    SignalKind::ScreenLock
                ],
            }]
        );
        for (secs, lookups, beats) in [
            (min - 1, few, vec![T0 + 900, T0 + HOUR]),
            (min, rule.max_lookups, vec![T0 + 900, T0 + HOUR]),
            (min, 0, vec![T0 + 900]),
            (min, 0, vec![T0, T0 + HOUR + 1]),
        ] {
            let found = evaluate(&timeline(secs, lookups, &beats), &rules());
            assert!(found.is_empty(), "{secs} {lookups} {beats:?}");
        }
    }

    #[test]
    fn use_reported_for_a_silence_is_use_that_was_not_seen() {
        let silence = Silence {
            gap_id: 7,
            started_at: T0,
            ended_at: Some(T0 + 5 * HOUR),
            allowed_silence_sec: 960,
        };
        let timeline = |usage: Vec<UsageSignal>, silence: Silence| Timeline {
            usage,
            silences: vec![silence],
            ..Timeline::default()
        };
        let found = evaluate(
            &timeline(
                vec![
                    usage(T0, AppCategory::Games, 3_000),
                    usage(T0 + HOUR, AppCategory::Games, 200),
                    usage(T0 + 3 * HOUR, AppCategory::Social, 100),
                    usage(T0 + 4 * HOUR, AppCategory::Social, 3_000),
                ],
                silence,
            ),
            &rules(),
        );
        assert_eq!(
            found,
            vec![Finding {
                rule: FindingRule::UseDuringSilence,
                confidence: FindingConfidence::High,
                started_at: T0 + HOUR,
                ended_at: T0 + 5 * HOUR,
                gap_id: Some(7),
                evidence: vec![
                    Evidence::Silence {
                        overdue_from: T0 + 960,
                        ended_at: Some(T0 + 5 * HOUR),
                    },
                    Evidence::Usage {
                        foreground_secs: 3_300,
                        min_secs: 300,
                    },
                ],
                unavailable: vec![
                    SignalKind::ContentAnalysis,
                    SignalKind::HomeGateway,
                    SignalKind::Battery,
                    SignalKind::ScreenLock
                ],
            }]
        );
        let below = vec![usage(T0 + HOUR, AppCategory::Games, 299)];
        assert_eq!(
            evaluate(&timeline(below, silence), &rules()),
            Vec::<Finding>::new()
        );
        let open = Silence {
            ended_at: None,
            ..silence
        };
        let enough = vec![usage(T0 + HOUR, AppCategory::Games, 300)];
        assert_eq!(
            evaluate(&timeline(enough.clone(), open), &rules()),
            Vec::<Finding>::new()
        );
        assert_eq!(evaluate(&timeline(enough, silence), &rules()).len(), 1);
    }

    #[test]
    fn the_gateway_seeing_a_silent_device_means_the_app_or_tunnel_was_off() {
        let silence = Silence {
            gap_id: 3,
            started_at: T0,
            ended_at: None,
            allowed_silence_sec: 960,
        };
        let timeline = |query_at, silence| Timeline {
            gateway_last_query_at: Some(query_at),
            silences: vec![silence],
            ..Timeline::default()
        };
        assert_eq!(
            evaluate(&timeline(T0 + 961, silence), &rules()),
            vec![Finding {
                rule: FindingRule::GatewaySawSilentDevice,
                confidence: FindingConfidence::High,
                started_at: T0,
                ended_at: T0 + 961,
                gap_id: Some(3),
                evidence: vec![
                    Evidence::Silence {
                        overdue_from: T0 + 960,
                        ended_at: None,
                    },
                    Evidence::GatewaySighting {
                        at: T0 + 961,
                        overdue_from: T0 + 960,
                    },
                ],
                unavailable: vec![
                    SignalKind::Usage,
                    SignalKind::ContentAnalysis,
                    SignalKind::Battery,
                    SignalKind::ScreenLock
                ],
            }]
        );
        let closed = Silence {
            ended_at: Some(T0 + HOUR),
            ..silence
        };
        for (query_at, silence) in [(T0 + 960, silence), (T0 + HOUR, closed), (T0 - 10, silence)] {
            assert_eq!(
                evaluate(&timeline(query_at, silence), &rules()),
                Vec::<Finding>::new()
            );
        }
        assert_eq!(
            evaluate(&timeline(T0 + HOUR - 1, closed), &rules()).len(),
            1
        );
    }

    #[test]
    fn browsing_with_analysis_off_counts_only_when_the_policy_asks_for_analysis() {
        let min = rules()
            .analysis_off_during_browsing
            .expect("on")
            .min_foreground_secs;
        let timeline = |required, secs, states: &[Option<ContentAnalysisState>]| Timeline {
            usage: vec![usage(T0, AppCategory::Browsers, secs)],
            heartbeats: states
                .iter()
                .map(|&analysis_state| HeartbeatSignal {
                    analysis_state,
                    // Lookups keep the bypass rule quiet.
                    ..heartbeat(T0 + 600, 1_000)
                })
                .collect(),
            analysis_required: required,
            ..Timeline::default()
        };
        let off = Some(ContentAnalysisState::Disabled);
        let failed = Some(ContentAnalysisState::Failed);
        let found = evaluate(&timeline(true, min, &[off, failed]), &rules());
        assert_eq!(
            rules_of(&found),
            vec![FindingRule::AnalysisOffDuringBrowsing]
        );
        assert_eq!(
            found[0].evidence,
            vec![
                Evidence::PolicyAsksForAnalysis,
                Evidence::Browsing {
                    foreground_secs: u64::from(min),
                    min_secs: min,
                },
                Evidence::AnalysisOff { heartbeats: 2 },
            ]
        );
        assert_eq!(
            found[0].unavailable,
            vec![
                SignalKind::HomeGateway,
                SignalKind::Battery,
                SignalKind::ScreenLock
            ]
        );
        for (required, secs, states) in [
            (false, min, vec![off]),
            (true, min - 1, vec![off]),
            (true, min, vec![]),
            (true, min, vec![off, None]),
            (true, min, vec![off, Some(ContentAnalysisState::Running)]),
        ] {
            let found = evaluate(&timeline(required, secs, &states), &rules());
            assert!(found.is_empty(), "{required} {secs} {states:?}");
        }
    }

    #[test]
    fn a_rule_that_is_off_finds_nothing() {
        let rules = CrossCheckRules::from_toml("version = 2\nlookback_hours = 1\n").expect("rules");
        let timeline = Timeline {
            usage: vec![usage(T0, AppCategory::Browsers, 3_600)],
            heartbeats: vec![heartbeat(T0 + 1, 0), heartbeat(T0 + 2, 0)],
            silences: vec![Silence {
                gap_id: 1,
                started_at: T0 - HOUR,
                ended_at: Some(T0 + 2 * HOUR),
                allowed_silence_sec: 0,
            }],
            gateway_last_query_at: Some(T0 + 10),
            analysis_required: true,
        };
        assert_eq!(evaluate(&timeline, &rules), Vec::<Finding>::new());
        let mut found = rules_of(&evaluate(&timeline, &CrossCheckRules::bundled()));
        found.sort();
        assert_eq!(found, FindingRule::ALL);
    }

    #[test]
    fn names_are_read_back_as_they_were_stored() {
        for rule in FindingRule::ALL {
            assert_eq!(FindingRule::parse(rule.as_str()), Some(rule));
            assert_eq!(serde_json::json!(rule), rule.as_str());
        }
        for confidence in [
            FindingConfidence::Low,
            FindingConfidence::Medium,
            FindingConfidence::High,
        ] {
            assert_eq!(FindingConfidence::parse(confidence.as_str()), confidence);
            assert_eq!(serde_json::json!(confidence), confidence.as_str());
        }
        assert_eq!(FindingRule::parse("newer"), None);
    }

    #[test]
    fn evidence_is_told_in_plain_words_with_numbers_and_no_content() {
        let cases = [
            (
                Evidence::Usage {
                    foreground_secs: 2_700,
                    min_secs: 1_800,
                },
                SignalKind::Usage,
                "In use for 45m. The rule looks for at least 30m.",
            ),
            (
                Evidence::Browsing {
                    foreground_secs: 3_600,
                    min_secs: 1_800,
                },
                SignalKind::Usage,
                "Browsers in use for 1h 0m. The rule looks for at least 30m.",
            ),
            (
                Evidence::DnsLookups {
                    heartbeats: 4,
                    lookups: 2,
                    max_lookups: 5,
                },
                SignalKind::DnsLookups,
                "4 heartbeats counted 2 lookups together. The rule allows at most 5.",
            ),
            (
                Evidence::AnalysisOff { heartbeats: 1 },
                SignalKind::ContentAnalysis,
                "Every one of 1 heartbeat said content analysis was off or failing.",
            ),
            (
                Evidence::Silence {
                    overdue_from: T0,
                    ended_at: Some(T0 + 2 * HOUR + 600),
                },
                SignalKind::Heartbeats,
                "No heartbeat arrived for 2h 10m after one was due.",
            ),
            (
                Evidence::Silence {
                    overdue_from: T0,
                    ended_at: None,
                },
                SignalKind::Heartbeats,
                "No heartbeat had arrived since one was due.",
            ),
            (
                Evidence::GatewaySighting {
                    at: T0 + 1_200,
                    overdue_from: T0,
                },
                SignalKind::HomeGateway,
                "Answered a lookup from the device 20m after a heartbeat was due.",
            ),
            (
                Evidence::PolicyAsksForAnalysis,
                SignalKind::Policy,
                "Asks for content analysis.",
            ),
        ];
        for (evidence, signal, said) in cases {
            assert_eq!(evidence.signal(), signal);
            assert_eq!(evidence.said(), said);
            let json = serde_json::to_value(evidence).expect("json");
            assert_eq!(
                serde_json::from_value::<Evidence>(json).expect("back"),
                evidence
            );
        }
        for rule in FindingRule::ALL {
            assert!(rule.summary().ends_with('.'), "{rule:?}");
        }
        assert_eq!(FindingConfidence::High.label(), "high confidence");
        assert_eq!(SignalKind::ScreenLock.label(), "Screen lock and unlock");
    }
}
