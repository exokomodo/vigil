//! Which prompts a blocked page goes through when somebody comes back to it within a short while: the optional section
//! `interrupts` of a policy.
//!
//! A prompt adds to blocking and never replaces it, so nothing in the section opens a page. Only the browser
//! extension follows it, for searches on the explicit, gambling and alcohol lists. `browser-ext/src/interrupts.ts` reads the
//! section in the same way, and both are tested with `testdata/interrupts_kat.json`.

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
}

impl Default for Interrupts {
    fn default() -> Self {
        Self {
            steps: InterruptPrompt::ALL.map(InterruptStep::Known).into(),
            window_minutes: 30,
            delay_seconds: 60,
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

/// Refuse a prompt that this version does not know. It may be a typing mistake, which devices would treat as `block`.
pub(crate) fn check_steps_are_known(section: &Interrupts) -> Result<(), InterruptsError> {
    match section.steps.iter().position(|step| step.known().is_none()) {
        Some(index) => Err(InterruptsError::UnknownStep { number: index + 1 }),
        None => Ok(()),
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
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }
}
