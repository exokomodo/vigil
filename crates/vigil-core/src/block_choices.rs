//! What an ally can choose to block, in plain words. Each choice stands for categories of a policy.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::app_blocks::blocks_app_category;
use crate::list_sources::ListSources;
use crate::policy::{PolicyBundle, SafeSearchConfig};
use crate::usage::AppCategory;

const BUNDLED_BLOCK_CHOICES_TOML: &str = include_str!("../../../data/block-choices.toml");

/// A setting in `safesearch` of a policy, by the name it has there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchSwitch {
    /// Image search.
    BlockImageSearch,
    /// Video search.
    BlockVideoSearch,
}

impl SearchSwitch {
    /// Turn it on in `safesearch`.
    pub const fn turn_on(self, safesearch: &mut SafeSearchConfig) {
        match self {
            Self::BlockImageSearch => safesearch.block_image_search = true,
            Self::BlockVideoSearch => safesearch.block_video_search = true,
        }
    }
}

/// Something to block, and the categories or the setting that stand for it in a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockChoice {
    /// Short name to type.
    pub id: String,
    /// Name to show.
    pub name: String,
    /// The names in `categories.deny` that this choice stands for.
    #[serde(default)]
    pub categories: Vec<String>,
    /// The setting that this choice turns on, if it is not about categories. It needs no list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch: Option<SearchSwitch>,
    /// The kind of app that this choice blocks at every hour, if it is about apps. It needs no list of sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_category: Option<AppCategory>,
    /// What it blocks, if a list has sites for it.
    pub covers: String,
    /// What it does not block.
    pub leaves_open: String,
    /// What the ally and the user should settle before the rules are signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_first: Option<String>,
}

/// The file with the choices.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockChoices {
    /// Version of this file's layout.
    pub schema_version: u32,
    /// Licence of this file.
    pub license: String,
    /// The choices, in the order to show them.
    pub choices: Vec<BlockChoice>,
}

impl BlockChoices {
    /// The choices that Vigil describes.
    ///
    /// # Errors
    ///
    /// Returns [`toml::de::Error`] if the bundled file is invalid, which a test rules out.
    pub fn bundled() -> Result<Self, toml::de::Error> {
        toml::from_str(BUNDLED_BLOCK_CHOICES_TOML)
    }

    /// The choice with this ID.
    #[must_use]
    pub fn choice(&self, id: &str) -> Option<&BlockChoice> {
        self.choices.iter().find(|choice| choice.id == id)
    }

    /// The choices in `policy` with a question to settle before it is signed.
    pub fn to_ask_about<'a>(
        &'a self,
        policy: &'a PolicyBundle,
    ) -> impl Iterator<Item = (&'a BlockChoice, &'a str)> {
        let is_denied = |category: &String| {
            let mut denied = policy.categories.deny.iter();
            denied.any(|denied| denied.trim().eq_ignore_ascii_case(category))
        };
        self.choices.iter().filter_map(move |choice| {
            let question = choice.ask_first.as_deref()?;
            let blocks_apps = choice
                .app_category
                .is_some_and(|category| blocks_app_category(policy, category));
            (blocks_apps || choice.categories.iter().any(is_denied)).then_some((choice, question))
        })
    }

    /// The categories that `name` stands for: those of the choice with this ID, or the category of this
    /// name. `None` if the file has neither.
    #[must_use]
    pub fn categories_for(&self, name: &str) -> Option<Vec<String>> {
        let choice = self.choice(name);
        choice.map(|choice| choice.categories.clone()).or_else(|| {
            let mut categories = self.choices.iter().flat_map(|choice| &choice.categories);
            categories
                .find(|category| *category == name)
                .map(|category| vec![category.clone()])
        })
    }
}

impl BlockChoice {
    /// Whether one of `sources` has sites for every category of this choice.
    #[must_use]
    pub fn has_list(&self, sources: &ListSources) -> bool {
        !self.categories.is_empty()
            && self.categories.iter().all(|category| {
                let category = BTreeSet::from([category.clone()]);
                !sources.for_categories(&category).is_empty()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_blocks::block_app_category;
    use crate::profiles::{StarterProfileKind, build_starter_policy, starter_profile_catalog};

    fn choices() -> BlockChoices {
        BlockChoices::bundled().expect("bundled choices")
    }

    #[test]
    fn every_choice_has_its_own_name_and_categories() {
        let choices = choices().choices;
        let ids: BTreeSet<&str> = choices.iter().map(|choice| choice.id.as_str()).collect();
        assert_eq!(ids.len(), choices.len());
        let all: Vec<&String> = choices.iter().flat_map(|c| &c.categories).collect();
        let distinct: BTreeSet<&String> = all.iter().copied().collect();
        assert_eq!(distinct.len(), all.len());
        for choice in &choices {
            assert_eq!(
                choice.categories.is_empty(),
                choice.switch.is_some() || choice.app_category.is_some(),
                "{}",
                choice.id
            );
            for text in [&choice.name, &choice.covers, &choice.leaves_open] {
                assert!(!text.trim().is_empty(), "{}", choice.id);
            }
        }
    }

    #[test]
    fn a_name_is_a_choice_or_one_of_its_categories() {
        let find = |name| choices().categories_for(name);
        let both = vec!["proxy-bypass".to_owned(), "anonymizer".to_owned()];
        assert_eq!(find("filter-bypass"), Some(both));
        assert_eq!(find("anonymizer"), Some(vec!["anonymizer".to_owned()]));
        assert_eq!(find("gamblng"), None);
    }

    #[test]
    fn starter_profiles_deny_and_describe_only_categories_with_a_choice_and_a_list() {
        let sources = ListSources::bundled().expect("sources");
        for (kind, profile) in StarterProfileKind::all()
            .into_iter()
            .zip(starter_profile_catalog())
        {
            let policy = build_starter_policy(kind, "pol", "usr", None, 0, 1);
            assert_eq!(profile.denied_categories, policy.categories.deny, "{kind}");
            for category in policy.categories.deny {
                assert!(choices().categories_for(&category).is_some(), "{category}");
                let wanted = BTreeSet::from([category]);
                assert!(!sources.for_categories(&wanted).is_empty(), "{wanted:?}");
            }
        }
    }

    #[test]
    fn choices_that_need_a_talk_first_are_offered_and_in_no_starter_profile() {
        for category in [
            "ai-assistants",
            "ai-coding-tools",
            "dating",
            "social-networks",
            "high-risk-trading",
            "alcohol",
        ] {
            assert!(choices().choice(category).is_some(), "{category}");
            for profile in starter_profile_catalog() {
                assert!(!profile.denied_categories.iter().any(|c| c == category));
            }
        }
    }

    #[test]
    fn blocking_social_networks_trading_alcohol_or_coding_tools_asks_first() {
        let choices = choices();
        let asked = |categories: &[&str]| {
            let mut policy =
                build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 1);
            policy.categories.deny = categories.iter().map(|&c| c.to_owned()).collect();
            let asked = choices.to_ask_about(&policy);
            asked
                .map(|(choice, question)| (choice.id.clone(), question.to_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(asked(&["adult", "dating"]), []);
        let social = asked(&["adult", " Social-Networks "]);
        assert_eq!(social.len(), 1);
        assert_eq!(social[0].0, "social-networks");
        assert!(social[0].1.contains("support group"));
        assert_eq!(asked(&["gambling"]), []);
        let trading = asked(&["high-risk-trading"]);
        assert_eq!(trading.len(), 1);
        assert_eq!(trading[0].0, "high-risk-trading");
        assert!(trading[0].1.contains("Take the money out first"));
        let alcohol = asked(&["alcohol"]);
        assert_eq!(alcohol.len(), 1);
        assert_eq!(alcohol[0].0, "alcohol");
        assert!(alcohol[0].1.contains("work with alcohol"));
        let tools = asked(&["ai-coding-tools"]);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].0, "ai-coding-tools");
        assert!(tools[0].1.contains("write programs"));
    }

    #[test]
    fn the_choice_for_coding_tools_says_what_stops_and_who_can_use_an_allowed_name() {
        let choices = choices();
        let choice = choices.choice("ai-coding-tools").expect("choice");
        assert_eq!(choice.name, "AI coding tools and connections for programs");
        for part in [
            "Claude Code",
            "Copilot",
            "Cursor",
            "Codex with an API key",
            "stop working",
            "every other program or script",
            "open for every program on the computer, not only for that tool",
        ] {
            assert!(choice.covers.contains(part), "{part}");
        }
    }

    #[test]
    fn blocking_apps_asks_first_and_is_offered_only_for_what_a_phone_blocks() {
        let choices = choices();
        let about_apps: Vec<(&str, AppCategory)> = choices
            .choices
            .iter()
            .filter_map(|choice| Some((choice.id.as_str(), choice.app_category?)))
            .collect();
        assert_eq!(about_apps, [("gambling-apps", AppCategory::Gambling)]);

        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 1);
        assert_eq!(choices.to_ask_about(&policy).count(), 0);
        block_app_category(&mut policy, AppCategory::Gambling);
        let asked: Vec<_> = choices.to_ask_about(&policy).collect();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].0.id, "gambling-apps");
        assert!(asked[0].1.contains("open bets"));
    }

    #[test]
    fn a_switch_turns_on_its_own_setting_and_has_its_name() {
        for (id, images, videos) in [("image-search", true, false), ("video-search", false, true)] {
            let choices = choices();
            let choice = choices.choice(id).expect("choice");
            let mut safesearch = SafeSearchConfig::default();
            choice.switch.expect("switch").turn_on(&mut safesearch);
            assert_eq!(safesearch.block_image_search, images);
            assert_eq!(safesearch.block_video_search, videos);
            let name = serde_json::to_value(choice.switch).expect("json");
            let written = serde_json::to_value(&safesearch).expect("json");
            assert_eq!(written[name.as_str().expect("text")], true);
        }
    }

    #[test]
    fn every_recommended_list_belongs_to_a_choice() {
        let sources = ListSources::bundled().expect("sources");
        for category in sources.sources.iter().flat_map(|s| &s.categories) {
            assert!(choices().categories_for(category).is_some(), "{category}");
        }
        let with_list: Vec<String> = choices()
            .choices
            .into_iter()
            .filter(|choice| choice.has_list(&sources))
            .map(|choice| choice.id)
            .collect();
        assert_eq!(
            with_list,
            [
                "adult",
                "gambling",
                "filter-bypass",
                "search-engines",
                "ai-companions",
                "ai-assistants",
                "ai-coding-tools",
                "dating",
                "social-networks",
                "high-risk-trading",
                "alcohol"
            ]
        );
    }
}
