//! Built-in ExoKomodo-authored (`CC0-1.0` / `MIT-0`) starter accountability profiles.
//!
//! Provides ready-to-apply [`PolicyBundle`] presets (`standard`, `strict`, `focus`) and
//! structured [`StarterProfileMetadata`] for `vigilctl init-policy` and `/api/v1/profiles`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::known_browsers::{KnownBrowser, browsers_closed_in_strict};
use crate::policy::{
    AntiBypassConfig, AppLimit, AppSchedule, AppsConfig, CategoriesConfig, DomainsConfig,
    EnforcementConfig, KeywordsConfig, LimitMode, LocalAiConfig, PolicyBundle, ProtectionTier,
    SafeSearchConfig, SafeSearchLevel, Weekday,
};

/// Built-in starter policy presets for fast device onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StarterProfileKind {
    /// Balanced everyday accountability: `adult` & `explicit-video` categories blocked, strict
    /// `SafeSearch`, anti-bypass enabled, `TIER_2_HARDENED`, and balanced heartbeat intervals.
    Standard,
    /// High-accountability preset: stricter category blocks (`proxy-bypass`, `anonymizer`),
    /// moderate->strict `YouTube` filtering, faster heartbeat cadence (5 min / 30 min grace).
    Strict,
    /// Evening focus & rest preset: adds a nightly social/video app curfew schedule (22:00–07:00)
    /// alongside baseline content protection.
    Focus,
}

impl StarterProfileKind {
    /// Canonical lowercase slug for CLI flags, filenames, and API payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Strict => "strict",
            Self::Focus => "focus",
        }
    }

    /// Return all built-in starter profile variants in display order.
    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::Standard, Self::Strict, Self::Focus]
    }
}

impl fmt::Display for StarterProfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StarterProfileKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "strict" => Ok(Self::Strict),
            "focus" => Ok(Self::Focus),
            other => Err(format!(
                "unknown starter profile '{other}' (expected standard, strict, or focus)"
            )),
        }
    }
}

/// Descriptive catalog entry exposed by `GET /api/v1/profiles` and the Web Portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterProfileMetadata {
    /// Canonical profile identifier (`standard`, `strict`, `focus`).
    pub id: String,
    /// Human-friendly display title.
    pub name: String,
    /// One-line summary suitable for profile cards.
    pub tagline: String,
    /// Concise behavioral summary explaining enforcement guarantees.
    pub summary: String,
    /// Human-readable `SafeSearch` summary.
    pub safesearch_summary: String,
    /// Default heartbeat interval (seconds).
    pub heartbeat_interval_sec: u64,
    /// Dead-man's-switch silence grace window (seconds).
    pub heartbeat_grace_sec: u64,
    /// Whether this preset includes an evening app curfew schedule.
    pub has_curfew: bool,
    /// Denied blocklist categories active by default.
    pub denied_categories: Vec<String>,
}

/// Return metadata for all built-in starter accountability profiles.
#[must_use]
pub fn starter_profile_catalog() -> Vec<StarterProfileMetadata> {
    vec![
        StarterProfileMetadata {
            id: "standard".to_owned(),
            name: "Standard Accountability".to_owned(),
            tagline: "Balanced everyday protection with anti-bypass DNS/QUIC controls".to_owned(),
            summary: "Blocks websites with adult content, explicit video, AI companions and ways around the filter, once the rules name a list of sites. Keeps strict safe search on in Google, Bing and DuckDuckGo, and YouTube in its moderate mode. Blocks iCloud Private Relay, and the common VPNs and DNS services that would go around the filter. Blocks searches for adult content, and pages that label themselves as adult, in browsers on Linux that have Vigil's extension connected. The device reports every 15 minutes, and you are told when it is silent for more than 4 hours. Linux computers report when social and video apps and websites take more than 2 hours a day, and close nothing then.".to_owned(),
            safesearch_summary: "Strict Search · YouTube Moderate".to_owned(),
            heartbeat_interval_sec: 900,
            heartbeat_grace_sec: 14_400,
            has_curfew: false,
            denied_categories: vec![
                "adult".to_owned(),
                "explicit-video".to_owned(),
                "proxy-bypass".to_owned(),
                "ai-companions".to_owned(),
            ],
        },
        StarterProfileMetadata {
            id: "strict".to_owned(),
            name: "Strict Guardrail".to_owned(),
            tagline: "Alerts after a short silence, strict SafeSearch everywhere, and more that is closed".to_owned(),
            summary: format!("Blocks websites with adult content, explicit video, AI companions and ways around the filter, with VPN services and Tor, and search engines other than Google and DuckDuckGo, once the rules name a list of sites. Keeps strict safe search on, and YouTube in its strictest mode. Blocks iCloud Private Relay, and the common VPNs and DNS services that would go around the filter. In browsers on Linux that have Vigil's extension connected, turns off image and video search, and blocks searches for adult content and for ways around the filter, pages that label themselves as adult, and addresses with /nsfw or /proxy in them. The device reports every 5 minutes, and you are told when it is silent for more than 30 minutes. Limits social and video apps and websites to 1 hour a day, and the apps to 20 opens a day with a wait of 15 minutes after each use. Closes the browsers that Vigil has no settings for: {}. Other apps that the rules deny by name close too. So far only Linux computers close apps. Nothing closes websites when the time is up: Linux computers report it.", names_of_closed_browsers()),
            safesearch_summary: "Strict All Providers + No Image or Video Search".to_owned(),
            heartbeat_interval_sec: 300,
            heartbeat_grace_sec: 1_800,
            has_curfew: false,
            denied_categories: vec![
                "adult".to_owned(),
                "explicit-video".to_owned(),
                "proxy-bypass".to_owned(),
                "ai-companions".to_owned(),
                "anonymizer".to_owned(),
                "search-engines".to_owned(),
            ],
        },
        StarterProfileMetadata {
            id: "focus".to_owned(),
            name: "Focus & Rest Curfew".to_owned(),
            tagline: "Standard filtering plus a nightly 22:00–07:00 distraction curfew".to_owned(),
            summary: "Blocks the same websites and searches as Standard Accountability, and has the same rules for safe search, YouTube, VPNs and DNS. Also closes social and video apps from 22:00 to 07:00, and at any hour while Vigil cannot trust the clock of the device. Social and video websites stay open in those hours. Limits social and video apps and websites to 90 minutes a day, and the apps to a wait of 10 minutes after each use. So far only Linux computers close these apps. Nothing closes websites when the time is up: Linux computers report it. The device reports every 10 minutes, and you are told when it is silent for more than 2 hours.".to_owned(),
            safesearch_summary: "Strict Search · YouTube Moderate + Nightly Curfew".to_owned(),
            heartbeat_interval_sec: 600,
            heartbeat_grace_sec: 7_200,
            has_curfew: true,
            denied_categories: vec![
                "adult".to_owned(),
                "explicit-video".to_owned(),
                "proxy-bypass".to_owned(),
                "ai-companions".to_owned(),
            ],
        },
    ]
}

/// What people call the browsers that the `strict` profile closes.
#[must_use]
pub fn names_of_closed_browsers() -> String {
    let names: Vec<&str> = browsers_closed_in_strict().map(|b| b.name).collect();
    names.join(", ")
}

/// Construct a deterministic [`PolicyBundle`] for a built-in [`StarterProfileKind`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_starter_policy(
    kind: StarterProfileKind,
    policy_id: impl Into<String>,
    user_id: impl Into<String>,
    device_id: Option<String>,
    issued_at: u64,
    ttl_days: u64,
) -> PolicyBundle {
    let clamped_days = ttl_days.max(1);
    let expires_at = issued_at.saturating_add(clamped_days.saturating_mul(86_400));

    let (enforcement, safesearch, categories, apps, keywords) = match kind {
        StarterProfileKind::Standard => (
            EnforcementConfig {
                min_protection_tier: ProtectionTier::Tier2Hardened,
                heartbeat_interval_sec: 900,
                heartbeat_grace_sec: 14_400,
                fail_closed_on_clock_tamper: true,
                block_quic_for_monitored: true,
                strip_ech_records: true,
            },
            SafeSearchConfig {
                google: SafeSearchLevel::Strict,
                youtube: SafeSearchLevel::Moderate,
                bing: SafeSearchLevel::Strict,
                duckduckgo: SafeSearchLevel::Strict,
                block_image_search: false,
                block_video_search: false,
                hide_unknown_site_images: false,
                known_sites_sha256: None,
            },
            CategoriesConfig {
                deny: vec![
                    "adult".to_owned(),
                    "explicit-video".to_owned(),
                    "proxy-bypass".to_owned(),
                    "ai-companions".to_owned(),
                ],
                list_bundle_sha256: None,
            },
            AppsConfig {
                limits: vec![social_video_limit(120, None, None, LimitMode::Soft)],
                ..AppsConfig::default()
            },
            KeywordsConfig {
                url_path_deny: Vec::new(),
                search_query_deny_lists: vec!["cc0-explicit-terms-v1".to_owned()],
            },
        ),
        StarterProfileKind::Strict => (
            EnforcementConfig {
                min_protection_tier: ProtectionTier::Tier2Hardened,
                heartbeat_interval_sec: 300,
                heartbeat_grace_sec: 1_800,
                fail_closed_on_clock_tamper: true,
                block_quic_for_monitored: true,
                strip_ech_records: true,
            },
            SafeSearchConfig {
                google: SafeSearchLevel::Strict,
                youtube: SafeSearchLevel::Strict,
                bing: SafeSearchLevel::Strict,
                duckduckgo: SafeSearchLevel::Strict,
                block_image_search: true,
                block_video_search: true,
                hide_unknown_site_images: false,
                known_sites_sha256: None,
            },
            CategoriesConfig {
                deny: vec![
                    "adult".to_owned(),
                    "explicit-video".to_owned(),
                    "proxy-bypass".to_owned(),
                    "ai-companions".to_owned(),
                    "anonymizer".to_owned(),
                    "search-engines".to_owned(),
                ],
                list_bundle_sha256: None,
            },
            AppsConfig {
                limits: vec![social_video_limit(
                    60,
                    Some(20),
                    Some(15),
                    LimitMode::Strict,
                )],
                deny: browsers_closed_in_strict()
                    .flat_map(KnownBrowser::names)
                    .map(str::to_owned)
                    .collect(),
                close_denied: true,
                ..AppsConfig::default()
            },
            KeywordsConfig {
                url_path_deny: vec!["/nsfw".to_owned(), "/proxy".to_owned()],
                search_query_deny_lists: vec![
                    "cc0-explicit-terms-v1".to_owned(),
                    "cc0-bypass-terms-v1".to_owned(),
                ],
            },
        ),
        StarterProfileKind::Focus => (
            EnforcementConfig {
                min_protection_tier: ProtectionTier::Tier2Hardened,
                heartbeat_interval_sec: 600,
                heartbeat_grace_sec: 7_200,
                fail_closed_on_clock_tamper: true,
                block_quic_for_monitored: true,
                strip_ech_records: true,
            },
            SafeSearchConfig {
                google: SafeSearchLevel::Strict,
                youtube: SafeSearchLevel::Moderate,
                bing: SafeSearchLevel::Strict,
                duckduckgo: SafeSearchLevel::Strict,
                block_image_search: false,
                block_video_search: false,
                hide_unknown_site_images: false,
                known_sites_sha256: None,
            },
            CategoriesConfig {
                deny: vec![
                    "adult".to_owned(),
                    "explicit-video".to_owned(),
                    "proxy-bypass".to_owned(),
                    "ai-companions".to_owned(),
                ],
                list_bundle_sha256: None,
            },
            AppsConfig {
                deny: Vec::new(),
                close_denied: false,
                schedules: vec![AppSchedule {
                    id: "nightly-rest-curfew".to_owned(),
                    apps: vec!["category:social".to_owned(), "category:video".to_owned()],
                    days: vec![
                        Weekday::Mon,
                        Weekday::Tue,
                        Weekday::Wed,
                        Weekday::Thu,
                        Weekday::Fri,
                        Weekday::Sat,
                        Weekday::Sun,
                    ],
                    block_start_local: "22:00".to_owned(),
                    block_end_local: "07:00".to_owned(),
                    timezone: "UTC".to_owned(),
                }],
                limits: vec![social_video_limit(90, None, Some(10), LimitMode::Strict)],
            },
            KeywordsConfig {
                url_path_deny: Vec::new(),
                search_query_deny_lists: vec!["cc0-explicit-terms-v1".to_owned()],
            },
        ),
    };

    PolicyBundle {
        schema_version: 1,
        policy_id: policy_id.into(),
        policy_version: 1,
        user_id: user_id.into(),
        device_id,
        issued_at,
        not_before: issued_at,
        expires_at,
        enforcement,
        anti_bypass: AntiBypassConfig::default(),
        safesearch,
        categories,
        domains: DomainsConfig::default(),
        apps,
        keywords,
        local_ai: LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
        solo_exit_enabled: None,
        solo_exit_without_server: None,
    }
}

/// The limit each starter profile puts on social and video apps and websites.
fn social_video_limit(
    daily_budget_minutes: u32,
    max_opens_per_day: Option<u32>,
    cool_down_minutes: Option<u32>,
    mode: LimitMode,
) -> AppLimit {
    AppLimit {
        id: "social-video-budget".to_owned(),
        apps: vec!["category:social".to_owned(), "category:video".to_owned()],
        daily_budget_minutes: Some(daily_budget_minutes),
        blocked_schedules: Vec::new(),
        max_opens_per_day,
        cool_down_minutes,
        include_websites: true,
        mode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockHealth;
    use crate::policy::{Decision, PolicyEvaluator};

    const STANDARD_TOML: &str = include_str!("../../../data/profiles/standard.toml");
    const STRICT_TOML: &str = include_str!("../../../data/profiles/strict.toml");
    const FOCUS_TOML: &str = include_str!("../../../data/profiles/focus.toml");

    #[test]
    fn catalog_and_starter_policies_round_trip() {
        let catalog = starter_profile_catalog();
        assert_eq!(catalog.len(), 3);

        for kind in StarterProfileKind::all() {
            assert!(catalog.iter().any(|entry| entry.id == kind.as_str()));
            let policy = build_starter_policy(
                kind,
                format!("pol_{}", kind.as_str()),
                "usr_test",
                None,
                1_797_500_000,
                90,
            );
            assert_eq!(policy.schema_version, 1);
            assert_eq!(policy.policy_version, 1);
            assert!(policy.expires_at > policy.issued_at);

            let rendered = toml::to_string_pretty(&policy).expect("serialize toml");
            let reparsed: PolicyBundle = toml::from_str(&rendered).expect("reparse toml");
            assert_eq!(policy, reparsed);
        }
    }

    /// People read the summary before they agree to the rules, so it has to say what those do.
    #[test]
    fn the_summary_of_a_profile_says_what_its_rules_do() {
        let words = |category: &str| match category {
            "adult" => "adult content",
            "explicit-video" => "explicit video",
            "ai-companions" => "AI companions",
            "proxy-bypass" => "ways around the filter",
            "anonymizer" => "VPN services and Tor",
            "search-engines" => "search engines other than Google and DuckDuckGo",
            other => panic!("add the words for {other} here and to the summaries"),
        };
        let time = |secs: u64| match (secs / 3_600, secs / 60) {
            (0, minutes) => format!("{minutes} minutes"),
            (1, _) => "1 hour".to_owned(),
            (hours, _) => format!("{hours} hours"),
        };
        let catalog = starter_profile_catalog();
        let standard = build_starter_policy(StarterProfileKind::Standard, "p", "u", None, 0, 90);
        for (kind, entry) in StarterProfileKind::all().into_iter().zip(&catalog) {
            let policy = build_starter_policy(kind, "p", "u", None, 0, 90);
            let summary = &entry.summary;
            let says = |text: &str| assert!(summary.contains(text), "{kind} does not say: {text}");

            assert_eq!(entry.id, kind.as_str());
            assert_eq!(entry.denied_categories, policy.categories.deny);
            if summary.contains("the same websites and searches as Standard Accountability") {
                assert_eq!(policy.categories, standard.categories);
                assert_eq!(policy.safesearch, standard.safesearch);
                assert_eq!(policy.anti_bypass, standard.anti_bypass);
                assert_eq!(policy.keywords, standard.keywords);
                assert_eq!(catalog[0].name, "Standard Accountability");
            } else {
                for category in &policy.categories.deny {
                    says(words(category));
                }
                assert_eq!(policy.categories.list_bundle_sha256, None);
                says("once the rules name a list of sites");
                says("strict safe search");
                assert_eq!(policy.anti_bypass, AntiBypassConfig::default());
                says("iCloud Private Relay, and the common VPNs and DNS services");
                says(match policy.safesearch.youtube {
                    SafeSearchLevel::Strict => "YouTube in its strictest mode",
                    _ => "YouTube in its moderate mode",
                });
            }

            let EnforcementConfig {
                heartbeat_interval_sec: interval,
                heartbeat_grace_sec: grace,
                ..
            } = policy.enforcement;
            assert_eq!(entry.heartbeat_interval_sec, interval);
            assert_eq!(entry.heartbeat_grace_sec, grace);
            says(&format!("reports every {}", time(interval)));
            says(&format!("silent for more than {}", time(grace)));

            let [limit] = policy.apps.limits.as_slice() else {
                panic!("{kind} has another number of limits");
            };
            let minutes = u64::from(limit.daily_budget_minutes.expect("a budget"));
            // 90 minutes is no whole number of hours.
            let budget = if minutes % 60 == 0 {
                time(minutes * 60)
            } else {
                format!("{minutes} minutes")
            };
            says(&format!("{budget} a day"));
            if let Some(opens) = limit.max_opens_per_day {
                says(&format!("{opens} opens a day"));
            }
            if let Some(wait) = limit.cool_down_minutes {
                says(&format!("a wait of {wait} minutes after each use"));
            }
            says(if limit.mode == LimitMode::Strict {
                "So far only Linux computers close"
            } else {
                "close nothing then"
            });

            assert_eq!(entry.has_curfew, !policy.apps.schedules.is_empty());
            for schedule in &policy.apps.schedules {
                let (start, end) = (&schedule.block_start_local, &schedule.block_end_local);
                says(&format!(
                    "closes social and video apps from {start} to {end}"
                ));
                says("websites stay open in those hours");
            }
            if policy.apps.close_denied {
                says(&names_of_closed_browsers());
            }
        }
    }

    /// Only the extension follows these rules, and only on Linux.
    #[test]
    fn the_summary_of_a_profile_says_what_it_blocks_in_browsers() {
        for (kind, entry) in StarterProfileKind::all()
            .into_iter()
            .zip(starter_profile_catalog())
        {
            let policy = build_starter_policy(kind, "p", "u", None, 0, 90);
            // The rules are compared with those of the other profile in the test above.
            if entry.summary.contains("the same websites and searches as") {
                assert!(!policy.safesearch.block_image_search);
                assert!(!policy.safesearch.block_video_search);
                continue;
            }
            let summary = entry.summary.to_lowercase();
            let sentence = summary
                .split(". ")
                .find(|sentence| {
                    sentence.contains("browsers on linux that have vigil's extension connected")
                })
                .expect("a sentence about browsers");
            let must_say = |text: &str| assert!(sentence.contains(text), "{kind}: {text}");
            for list in &policy.keywords.search_query_deny_lists {
                must_say(match list.as_str() {
                    "cc0-explicit-terms-v1" => "searches for adult content",
                    "cc0-bypass-terms-v1" => "for ways around the filter",
                    other => panic!("add the words for {other} here and to the summaries"),
                });
            }
            // The extension blocks these with the explicit list.
            must_say("pages that label themselves as adult");
            for path in &policy.keywords.url_path_deny {
                must_say(path);
            }
            assert_eq!(
                policy.safesearch.block_image_search && policy.safesearch.block_video_search,
                sentence.contains("turns off image and video search"),
            );
        }
    }

    #[test]
    fn shipped_cc0_profile_tomls_parse_and_enforce() {
        for (raw, kind, want_categories, want_schedules) in [
            (
                STANDARD_TOML,
                StarterProfileKind::Standard,
                4_usize,
                0_usize,
            ),
            (STRICT_TOML, StarterProfileKind::Strict, 6_usize, 0_usize),
            (FOCUS_TOML, StarterProfileKind::Focus, 4_usize, 1_usize),
        ] {
            let bundle: PolicyBundle = toml::from_str(raw).expect("parse shipped starter TOML");
            assert_eq!(bundle.categories.deny.len(), want_categories);
            assert_eq!(bundle.apps.schedules.len(), want_schedules);
            let built = build_starter_policy(kind, "pol", "usr", None, 1_797_500_000, 90);
            assert_eq!(bundle.apps, built.apps, "{kind}");
            assert!(bundle.anti_bypass.block_icloud_private_relay);

            let eval = PolicyEvaluator::new(bundle);
            let res = eval.evaluate_domain(
                "adult.example.test",
                &["adult"],
                ClockHealth::Verified {
                    trusted_now: 1_797_500_100,
                },
            );
            assert!(
                matches!(res, Decision::Deny(_)),
                "expected deny, got {res:?}"
            );
        }
    }

    #[test]
    fn starter_limits_enforce_their_budgets() {
        let after = |kind, minutes: u64| {
            let policy = build_starter_policy(kind, "pol", "usr", None, 1_797_500_000, 90);
            PolicyEvaluator::new(policy).evaluate_app_with_usage(
                "com.example.feed",
                &["social"],
                ClockHealth::Verified {
                    trusted_now: 1_797_500_100,
                },
                Some(crate::policy::LocalTimeContext {
                    weekday: Weekday::Tue,
                    hour: 12,
                    minute: 0,
                }),
                |_| {
                    Some(crate::policy::LimitUsage {
                        foreground_secs_today: minutes * 60,
                        ..Default::default()
                    })
                },
            )
        };
        for (kind, budget, blocks) in [
            (StarterProfileKind::Standard, 120, false),
            (StarterProfileKind::Strict, 60, true),
            (StarterProfileKind::Focus, 90, true),
        ] {
            assert!(after(kind, budget - 1).is_allowed(), "{kind}");
            let reached = after(kind, budget);
            assert!(
                matches!(
                    &reached,
                    Decision::Allow(crate::policy::DecisionReason::LimitReached { .. })
                        | Decision::Deny(crate::policy::DecisionReason::LimitReached { .. })
                ),
                "{kind}: {reached:?}"
            );
            assert_eq!(reached.is_denied(), blocks, "{kind}");
        }
    }
}
