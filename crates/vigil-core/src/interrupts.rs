//! Which prompts a blocked page goes through when somebody comes back to it within a short while: the optional section
//! `interrupts` of a policy.
//!
//! A prompt adds to blocking and never replaces it, so nothing in the section opens a page. Only the browser
//! extension follows it, for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as
//! adult where [`Interrupts::adult_pages`] says so. The section also chooses the [words](BlockWords) of that block page.
//! `browser-ext/src/interrupts.ts` reads the section in the same way, and both are tested with
//! `testdata/interrupts_kat.json`.

use serde::{Deserialize, Serialize};

/// Most entries in `interrupts.steps`.
pub const MAX_INTERRUPT_STEPS: usize = 4;

/// Shortest and longest `interrupts.window_minutes`.
pub const INTERRUPT_WINDOW_MINUTES: std::ops::RangeInclusive<u32> = 5..=1_440;

/// Shortest and longest `interrupts.delay_seconds`.
pub const INTERRUPT_DELAY_SECONDS: std::ops::RangeInclusive<u32> = 10..=300;

/// What a blocked page does, from gentle to firm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterruptPrompt {
    /// A few kind words.
    Pause,
    /// The same, with a wait. Waiting opens nothing.
    Delay,
    /// A message to the ally comes first.
    AllyPrompt,
    /// The page is closed.
    Block,
}

impl InterruptPrompt {
    /// Every prompt, from gentle to firm.
    pub const ALL: [Self; 4] = [Self::Pause, Self::Delay, Self::AllyPrompt, Self::Block];

    /// Its name in a policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Delay => "delay",
            Self::AllyPrompt => "ally_prompt",
            Self::Block => "block",
        }
    }
}

/// An entry of `interrupts.steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum InterruptStep {
    /// A prompt that this version knows.
    Known(InterruptPrompt),
    /// The name of a prompt from a later version. It is kept as it was signed, and counts as
    /// [`InterruptPrompt::Block`].
    Unknown(String),
}

impl InterruptStep {
    const fn known(&self) -> Option<InterruptPrompt> {
        match self {
            Self::Known(prompt) => Some(*prompt),
            Self::Unknown(_) => None,
        }
    }

    /// The prompt that a device uses for this entry.
    #[must_use]
    pub fn prompt(&self) -> InterruptPrompt {
        self.known().unwrap_or(InterruptPrompt::Block)
    }
}

impl From<String> for InterruptStep {
    fn from(name: String) -> Self {
        InterruptPrompt::ALL
            .into_iter()
            .find(|prompt| prompt.as_str() == name)
            .map_or(Self::Unknown(name), Self::Known)
    }
}

impl From<InterruptStep> for String {
    fn from(step: InterruptStep) -> Self {
        match step {
            InterruptStep::Known(prompt) => prompt.as_str().to_owned(),
            InterruptStep::Unknown(name) => name,
        }
    }
}

/// The words of the block page for what the prompts are about, from gentle to firm. Neither opens anything, and both are
/// reported alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockWords {
    /// No blame and no counting, and help comes first.
    Kind,
    /// What every other block page says: what was blocked, and why.
    Direct,
}

impl BlockWords {
    /// Both, the default first.
    pub const ALL: [Self; 2] = [Self::Kind, Self::Direct];

    /// Its name in a policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::Direct => "direct",
        }
    }
}

/// The value of `interrupts.words`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum WordsName {
    /// Words that this version knows.
    Known(BlockWords),
    /// The name of words from a later version. It is kept as it was signed, and counts as [`BlockWords::Kind`].
    Unknown(String),
}

impl From<String> for WordsName {
    fn from(name: String) -> Self {
        BlockWords::ALL
            .into_iter()
            .find(|words| words.as_str() == name)
            .map_or(Self::Unknown(name), Self::Known)
    }
}

impl From<WordsName> for String {
    fn from(words: WordsName) -> Self {
        match words {
            WordsName::Known(words) => words.as_str().to_owned(),
            WordsName::Unknown(name) => name,
        }
    }
}

/// The section `interrupts` of a policy. A policy without it means the [default](Self::default), and so does a field
/// that is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Interrupts {
    /// The prompt for the first time, the second time and so on, each at least as firm as the one before. The last one
    /// stays for every time after it. Read them with [`Self::prompts`].
    pub steps: Vec<InterruptStep>,
    /// After this many quiet minutes the first prompt is next again.
    pub window_minutes: u32,
    /// How long [`InterruptPrompt::Delay`] waits.
    pub delay_seconds: u32,
    /// The words of the block page. Read them with [`Self::block_words`]. Left out of the payload when it is not set, so
    /// that a policy from before the field keeps its bytes. `null` counts as not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub words: Option<WordsName>,
    /// Whether a page that labels itself as adult goes through the prompts too, and so counts towards the firmer ones and
    /// offers to ask the ally to get in touch. Without it, such a page always has the first words and no such offer. Read
    /// it with [`Self::counts_adult_pages`]. Left out of the payload when it is not set, like `words`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adult_pages: Option<bool>,
}

impl Default for Interrupts {
    fn default() -> Self {
        Self {
            steps: InterruptPrompt::ALL.map(InterruptStep::Known).into(),
            window_minutes: 30,
            delay_seconds: 60,
            words: None,
            adult_pages: None,
        }
    }
}

impl Interrupts {
    /// The prompts that a device uses for the first, second, third and every later time.
    ///
    /// They never get gentler: after a name that this version does not know, which counts as
    /// [`InterruptPrompt::Block`], everything is.
    #[must_use]
    pub fn prompts(&self) -> [InterruptPrompt; MAX_INTERRUPT_STEPS] {
        std::array::from_fn(|time| {
            let so_far = self.steps.iter().take(time + 1).map(InterruptStep::prompt);
            so_far.max().unwrap_or(InterruptPrompt::Block)
        })
    }

    /// Whether `steps` has a name that this version does not know.
    pub(crate) fn has_unknown_steps(&self) -> bool {
        self.steps.iter().any(|step| step.known().is_none())
    }

    /// The words that a device uses. Without `words`, and for a name that this version does not know, they are
    /// [`BlockWords::Kind`], as before the field.
    #[must_use]
    pub fn block_words(&self) -> BlockWords {
        match &self.words {
            Some(WordsName::Known(words)) => *words,
            Some(WordsName::Unknown(_)) | None => BlockWords::Kind,
        }
    }

    /// Whether a page that labels itself as adult goes through the prompts.
    #[must_use]
    pub fn counts_adult_pages(&self) -> bool {
        self.adult_pages.unwrap_or(false)
    }
}

/// Why the section `interrupts` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InterruptsError {
    /// No prompt, or too many.
    #[error("steps must have 1 to {MAX_INTERRUPT_STEPS} prompts")]
    StepCount,
    /// A prompt is gentler than one before it.
    #[error(
        "each prompt in steps must be at least as firm as the one before: pause, delay, ally_prompt, block"
    )]
    StepOrder,
    /// The name of a prompt is not known. Only the one who signs or publishes is told, never a device.
    #[error(
        "this version does not know prompt {number} in steps. It knows pause, delay, ally_prompt and block"
    )]
    UnknownStep {
        /// Position of the prompt, counted from 1.
        number: usize,
    },
    /// The name of the words is not known. Only the one who signs or publishes is told, never a device.
    #[error("this version does not know these words. It knows kind and direct")]
    UnknownWords,
    /// The quiet time is out of bounds.
    #[error("window_minutes must be {} to {}", INTERRUPT_WINDOW_MINUTES.start(), INTERRUPT_WINDOW_MINUTES.end())]
    Window,
    /// The wait is out of bounds.
    #[error("delay_seconds must be {} to {}", INTERRUPT_DELAY_SECONDS.start(), INTERRUPT_DELAY_SECONDS.end())]
    Delay,
}

/// Check `section`, as a device does when it verifies a signed policy.
///
/// It must never get stricter, because a device would then refuse a policy that it has already applied. It accepts a
/// prompt that it does not know at any place in `steps`, because it cannot tell how firm that one is.
/// [`check_policy_limits`](crate::check_policy_limits) refuses it, for whoever signs or publishes.
///
/// # Errors
///
/// Returns [`InterruptsError`] for the first value outside the bounds.
pub fn check_interrupts(section: &Interrupts) -> Result<(), InterruptsError> {
    if !(1..=MAX_INTERRUPT_STEPS).contains(&section.steps.len()) {
        return Err(InterruptsError::StepCount);
    }
    if !section
        .steps
        .iter()
        .filter_map(InterruptStep::known)
        .is_sorted()
    {
        return Err(InterruptsError::StepOrder);
    }
    if !INTERRUPT_WINDOW_MINUTES.contains(&section.window_minutes) {
        return Err(InterruptsError::Window);
    }
    if !INTERRUPT_DELAY_SECONDS.contains(&section.delay_seconds) {
        return Err(InterruptsError::Delay);
    }
    Ok(())
}

/// Refuse a prompt or words that this version does not know. It may be a typing mistake, which devices would treat as
/// `block` or as `kind`.
pub(crate) fn check_names_are_known(section: &Interrupts) -> Result<(), InterruptsError> {
    if let Some(index) = section.steps.iter().position(|step| step.known().is_none()) {
        return Err(InterruptsError::UnknownStep { number: index + 1 });
    }
    match &section.words {
        Some(WordsName::Unknown(_)) => Err(InterruptsError::UnknownWords),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CryptoError, ModeratorKeypair, sign_policy, verify_policy};
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::{PolicyLimitError, check_policy_limits};
    use InterruptPrompt::{AllyPrompt, Block, Delay, Pause};
    use serde_json::json;

    fn section(steps: &[&str]) -> Interrupts {
        Interrupts {
            steps: steps.iter().map(|&name| name.to_owned().into()).collect(),
            ..Interrupts::default()
        }
    }

    /// What the one who signs is told about `section`, and what a device says to a policy that has it.
    fn judge(section: &Interrupts) -> [Result<(), InterruptsError>; 2] {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, 0, 1);
        policy.interrupts = Some(section.clone());
        let to_signer = check_policy_limits(&policy).map_err(|err| match err {
            PolicyLimitError::Interrupts(err) => err,
            other => panic!("{other}"),
        });
        let key = ModeratorKeypair::generate();
        let envelope = sign_policy(&policy, &key).expect("sign");
        let on_device = match verify_policy(&envelope, key.public_key()) {
            Ok(verified) => {
                assert_eq!(verified.policy, policy);
                Ok(())
            }
            Err(CryptoError::Interrupts(err)) => Err(err),
            Err(other) => panic!("{other}"),
        };
        [to_signer, on_device]
    }

    #[test]
    fn the_section_is_accepted_up_to_its_bounds_and_refused_beyond_them() {
        let with = |window_minutes, delay_seconds| Interrupts {
            window_minutes,
            delay_seconds,
            ..Interrupts::default()
        };
        for good in [
            Interrupts::default(),
            with(5, 10),
            with(1_440, 300),
            section(&["pause"]),
            section(&["block"]),
            section(&["pause", "pause", "ally_prompt", "ally_prompt"]),
        ] {
            assert_eq!(judge(&good), [Ok(()), Ok(())], "{good:?}");
        }
        for (bad, error) in [
            (section(&[]), InterruptsError::StepCount),
            (section(&["pause"; 5]), InterruptsError::StepCount),
            (section(&["delay", "pause"]), InterruptsError::StepOrder),
            (
                section(&["pause", "block", "ally_prompt"]),
                InterruptsError::StepOrder,
            ),
            (with(4, 60), InterruptsError::Window),
            (with(1_441, 60), InterruptsError::Window),
            (with(30, 9), InterruptsError::Delay),
            (with(30, 301), InterruptsError::Delay),
        ] {
            assert_eq!(judge(&bad), [Err(error), Err(error)], "{bad:?}");
        }
    }

    #[test]
    fn a_device_accepts_an_unknown_prompt_anywhere_and_never_gets_gentler_after_it() {
        for (steps, number, prompts) in [
            (&["breathe"][..], 1, [Block; 4]),
            (&["breathe", "pause", "delay"], 1, [Block; 4]),
            (
                &["pause", "breathe", "ally_prompt", "block"],
                2,
                [Pause, Block, Block, Block],
            ),
            (&["pause", "Delay"], 2, [Pause, Block, Block, Block]),
            (&["pause", ""], 2, [Pause, Block, Block, Block]),
        ] {
            let section = section(steps);
            let unknown = InterruptsError::UnknownStep { number };
            assert_eq!(judge(&section), [Err(unknown), Ok(())], "{steps:?}");
            assert_eq!(section.prompts(), prompts, "{steps:?}");
            // It is written as it was read, and not as `block`.
            let written = serde_json::to_value(&section).expect("json");
            assert_eq!(written["steps"], json!(steps));
        }
        // An unknown name hides no mistake in the order of the known ones.
        let order = section(&["delay", "breathe", "pause"]);
        assert_eq!(judge(&order), [Err(InterruptsError::StepOrder); 2]);
    }

    // `browser-ext/tests/interrupts.test.mjs` judges the same examples.
    #[test]
    fn the_shared_examples_are_read_as_written() {
        let examples: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/interrupts_kat.json")).expect("json");
        let read = |section: &serde_json::Value| {
            let section = serde_json::from_value::<Option<Interrupts>>(section.clone()).ok()?;
            let section = section.unwrap_or_default();
            check_interrupts(&section).is_ok().then_some(section)
        };
        let cases = |kind: &str| examples[kind].as_object().expect("cases").clone();
        for (name, example) in cases("accepted") {
            let section = read(&example["section"]).expect(&name);
            let prompts = section.prompts().map(InterruptPrompt::as_str);
            assert_eq!(example["prompts"], json!(prompts), "{name}");
            assert_eq!(example["window_minutes"], section.window_minutes, "{name}");
            assert_eq!(example["delay_seconds"], section.delay_seconds, "{name}");
            assert_eq!(example["words"], section.block_words().as_str(), "{name}");
            assert_eq!(
                example["adult_pages"],
                section.counts_adult_pages(),
                "{name}"
            );
        }
        for (name, section) in cases("refused") {
            assert_eq!(read(&section), None, "{name}");
        }
    }

    #[test]
    fn the_last_prompt_stays() {
        assert_eq!(Interrupts::default().prompts(), InterruptPrompt::ALL);
        assert_eq!(section(&["pause"]).prompts(), [Pause; 4]);
        assert_eq!(
            section(&["delay", "ally_prompt"]).prompts(),
            [Delay, AllyPrompt, AllyPrompt, AllyPrompt]
        );
        assert_eq!(section(&[]).prompts(), [Block; 4]);
    }

    #[test]
    fn a_field_that_is_left_out_has_its_default_and_one_that_is_no_value_is_refused() {
        let read = |value| serde_json::from_value::<Interrupts>(value);
        assert_eq!(read(json!({})).expect("empty"), Interrupts::default());
        let some = read(json!({ "steps": ["block"], "later": true })).expect("some");
        assert_eq!(some, section(&["block"]));
        for bad in [
            json!({ "steps": null }),
            json!({ "steps": "pause" }),
            json!({ "steps": ["pause", 1] }),
            json!({ "steps": [{ "pause": null }] }),
            json!({ "window_minutes": -1 }),
            json!({ "window_minutes": 30.5 }),
            json!({ "delay_seconds": "60" }),
            json!({ "words": 1 }),
            json!({ "words": ["direct"] }),
            json!({ "adult_pages": "true" }),
            json!({ "adult_pages": 1 }),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
        // Like a section that is `null`, the two later fields count as not set.
        let unset = read(json!({ "words": null, "adult_pages": null })).expect("null");
        assert_eq!(unset, Interrupts::default());
    }

    #[test]
    fn the_words_and_adult_pages_are_left_out_unless_they_are_set_so_older_policies_keep_their_bytes()
     {
        let canonical =
            |section: &Interrupts| crate::to_canonical_string(section).expect("canonical");
        let before = r#"{"delay_seconds":60,"steps":["pause","delay","ally_prompt","block"],"window_minutes":30}"#;
        assert_eq!(canonical(&Interrupts::default()), before);
        let set = Interrupts {
            words: Some(WordsName::Known(BlockWords::Direct)),
            adult_pages: Some(false),
            ..Interrupts::default()
        };
        assert_eq!(
            canonical(&set),
            r#"{"adult_pages":false,"delay_seconds":60,"steps":["pause","delay","ally_prompt","block"],"window_minutes":30,"words":"direct"}"#
        );
        assert_eq!(
            serde_json::from_str::<Interrupts>(before).expect("read"),
            Interrupts::default()
        );
    }

    #[test]
    fn words_from_a_later_version_are_kind_on_a_device_and_refused_to_the_one_who_signs() {
        let with = |words: &str, adult_pages| Interrupts {
            words: Some(words.to_owned().into()),
            adult_pages,
            ..Interrupts::default()
        };
        for (section, words, adult) in [
            (Interrupts::default(), BlockWords::Kind, false),
            (with("kind", None), BlockWords::Kind, false),
            (with("direct", Some(true)), BlockWords::Direct, true),
            (with("kind", Some(false)), BlockWords::Kind, false),
        ] {
            assert_eq!(judge(&section), [Ok(()), Ok(())], "{section:?}");
            assert_eq!(
                (section.block_words(), section.counts_adult_pages()),
                (words, adult)
            );
        }
        for name in ["gentle", "Direct", ""] {
            let section = with(name, None);
            assert_eq!(
                judge(&section),
                [Err(InterruptsError::UnknownWords), Ok(())],
                "{name}"
            );
            assert_eq!(section.block_words(), BlockWords::Kind, "{name}");
            // It is written as it was read.
            let written = serde_json::to_value(&section).expect("json");
            assert_eq!(written["words"], json!(name));
        }
    }
}
