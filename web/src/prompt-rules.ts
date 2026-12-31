// The prompts on the page for blocked searches, its words, and whether a page that labels itself as adult goes through
// them: the section `interrupts` of signed rules. `crates/vigil-core/src/interrupts.rs` says what it may hold, and
// `interrupts_kat.json` there tests both. The words for a prompt, and the names of the words, are those of
// `policy_changes.rs` there, so that a summary and a comparison say the same.

import type { Fields } from "./limit-rules.js";

/** The prompts that this page knows, from gentle to firm, in words. */
const WORDS = new Map([
  ["pause", "pause"],
  ["delay", "delay"],
  ["ally_prompt", "reach your ally"],
  ["block", "block"],
]);

export const PROMPTS: readonly string[] = [...WORDS.keys()];

/** The words of the block page that this page knows, the default first. */
export const BLOCK_WORDS: readonly string[] = ["kind", "direct"];

const WINDOW_MINUTES = { least: 5, most: 1_440, usual: 30 };
const DELAY_SECONDS = { least: 10, most: 300, usual: 60 };

export interface PromptRules {
  /** For the first time, the second time and so on. The last one stays. */
  steps: string[];
  windowMinutes: number;
  delaySeconds: number;
  /** The words of the block page, as signed. A device uses "kind" for words that it does not know. */
  words: string;
  /** Whether a page that labels itself as adult goes through the prompts, with the offer to ask the ally. */
  adultPages: boolean;
}

/** What the form holds. `steps` has the first, second, third and every later time. */
export interface TypedPrompts {
  steps: string[];
  windowMinutes: string;
  delaySeconds: string;
  words: string;
  adultPages: boolean;
}

/** What applies without the section. */
export const USUAL: PromptRules = {
  steps: [...PROMPTS],
  windowMinutes: WINDOW_MINUTES.usual,
  delaySeconds: DELAY_SECONDS.usual,
  words: "kind",
  adultPages: false,
};

export const NOT_VALID =
  "The prompts for blocked searches in these rules are not ones that Vigil accepts, so a device that knows this setting refuses these rules.";

const PROBLEMS = {
  steps: "Choose a prompt for each time, and none that is gentler than the one before.",
  windowMinutes: `The quiet time has to be a whole number of minutes from ${WINDOW_MINUTES.least} to ${WINDOW_MINUTES.most}.`,
  delaySeconds: `The wait has to be a whole number of seconds from ${DELAY_SECONDS.least} to ${DELAY_SECONDS.most}.`,
  words: "Choose kind or direct words.",
  adultPages: "Choose whether pages that label themselves as adult go through the prompts.",
};

function isWithin(value: unknown, { least, most }: { least: number; most: number }): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= least && value <= most;
}

/** Whether no prompt is gentler than one before it. One that this page does not know is left out. */
function getsNoGentler(steps: string[]): boolean {
  const firmness = steps.map((step) => PROMPTS.indexOf(step)).filter((at) => at >= 0);
  return firmness.every((at, index) => index === 0 || at >= firmness[index - 1]);
}

/** What the section says, `null` without one, or `undefined` if a device would refuse the rules because of it. */
export function readPrompts(section: unknown): PromptRules | null | undefined {
  // A device reads `null` as no section.
  if (section === undefined || section === null) return null;
  if (typeof section !== "object" || Array.isArray(section)) return undefined;
  const {
    steps = USUAL.steps,
    window_minutes: windowMinutes = USUAL.windowMinutes,
    delay_seconds: delaySeconds = USUAL.delaySeconds,
    ...later
  } = section as Fields;
  // A device reads `null` in these two as not set, unlike in the others.
  const words = later.words ?? USUAL.words;
  const adultPages = later.adult_pages ?? USUAL.adultPages;
  if (
    !Array.isArray(steps) ||
    steps.length === 0 ||
    steps.length > PROMPTS.length ||
    !steps.every((step): step is string => typeof step === "string") ||
    !getsNoGentler(steps) ||
    !isWithin(windowMinutes, WINDOW_MINUTES) ||
    !isWithin(delaySeconds, DELAY_SECONDS) ||
    typeof words !== "string" ||
    typeof adultPages !== "boolean"
  ) {
    return undefined;
  }
  return { steps, windowMinutes, delaySeconds, words, adultPages };
}

/** The names of prompts that this page does not know. */
export function unknownPrompts({ steps }: PromptRules): string[] {
  return steps.filter((step) => !WORDS.has(step));
}

/** Whether this page does not know the words. */
export function hasUnknownWords({ words }: PromptRules): boolean {
  return !BLOCK_WORDS.includes(words);
}

/** The words, as `words_text` in `policy_changes.rs` names them. */
function wordsText(words: string): string {
  return BLOCK_WORDS.includes(words) ? words : `${JSON.stringify(words)}, which this version of Vigil does not know`;
}

/** The section in words, in one paragraph. */
export function promptText({ steps, windowMinutes, delaySeconds, words, adultPages }: PromptRules): string {
  const names = steps.map((step) => WORDS.get(step) ?? `${JSON.stringify(step)}, which this version of Vigil does not know`);
  const count = (number: number, unit: string): string => `${number} ${unit}${number === 1 ? "" : "s"}`;
  const which = adultPages
    ? "for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as adult"
    : "for searches on the explicit, gambling and alcohol lists";
  return [
    `Prompts on the page for blocked searches: ${names.join(", then ")}.`,
    ...(steps.length < PROMPTS.length ? ["The last one stays for every later time."] : []),
    `After ${count(windowMinutes, "minute")} without such a page, the first one comes again.`,
    ...(steps.includes("delay") ? [`A delay waits ${count(delaySeconds, "second")}.`] : []),
    `Words on the page: ${wordsText(words)}.`,
    adultPages
      ? "Pages that label themselves as adult go through these prompts too, and offer to ask the ally to get in touch."
      : "Pages that label themselves as adult always have the first words, and do not count.",
    `Only Vigil's browser extension follows this, where it is connected to Vigil on Linux, and only ${which}. What is blocked stays blocked.`,
  ].join(" ");
}

/** The form's fields for prompts that this page knows. */
export function typedPrompts({ steps, windowMinutes, delaySeconds, words, adultPages }: PromptRules): TypedPrompts {
  return {
    steps: PROMPTS.map((_, time) => steps[Math.min(time, steps.length - 1)]),
    windowMinutes: String(windowMinutes),
    delaySeconds: String(delaySeconds),
    words,
    adultPages,
  };
}

/** `steps` with every prompt that would be gentler than one before it made as firm as that one. */
export function neverGentler(steps: string[]): string[] {
  let firmest = 0;
  return steps.map((step) => PROMPTS[(firmest = Math.max(firmest, PROMPTS.indexOf(step)))]);
}

/** The prompts that somebody chose, or which field is refused and why. */
export function readTypedPrompts(
  typed: TypedPrompts
): { prompts: PromptRules } | { field: keyof PromptRules; problem: string } {
  const refuse = (field: keyof PromptRules) => ({ field, problem: PROBLEMS[field] });
  const number = (text: string): number => (/^[0-9]+$/.test(text.trim()) ? Number(text) : NaN);
  const windowMinutes = number(typed.windowMinutes);
  const delaySeconds = number(typed.delaySeconds);
  const { steps, words, adultPages } = typed;
  if (steps.length !== PROMPTS.length || !steps.every((step) => WORDS.has(step)) || !getsNoGentler(steps)) {
    return refuse("steps");
  }
  if (!isWithin(windowMinutes, WINDOW_MINUTES)) return refuse("windowMinutes");
  if (!isWithin(delaySeconds, DELAY_SECONDS)) return refuse("delaySeconds");
  if (!BLOCK_WORDS.includes(words)) return refuse("words");
  if (typeof adultPages !== "boolean") return refuse("adultPages");
  return { prompts: { steps, windowMinutes, delaySeconds, words, adultPages } };
}

/** Whether both do the same at every time. */
export function isSame(one: PromptRules, other: PromptRules): boolean {
  return JSON.stringify(typedPrompts(one)) === JSON.stringify(typedPrompts(other));
}

/**
 * The rules with other prompts and everything else as it was. `null` takes the section out. The words and `adult_pages`
 * are written only where they are not what applies without them, so that rules from before them keep their shape.
 */
export function withPrompts(policy: Fields, prompts: PromptRules | null): Fields {
  const { interrupts, ...rest } = policy;
  if (prompts === null) return rest;
  // A setting in the section that this page does not know stays.
  const kept: Fields = typeof interrupts === "object" && interrupts !== null ? { ...interrupts } : {};
  delete kept.words;
  delete kept.adult_pages;
  const { steps, windowMinutes, delaySeconds, words, adultPages } = prompts;
  return {
    ...rest,
    interrupts: {
      ...kept,
      steps,
      window_minutes: windowMinutes,
      delay_seconds: delaySeconds,
      ...(words === USUAL.words ? {} : { words }),
      ...(adultPages === USUAL.adultPages ? {} : { adult_pages: adultPages }),
    },
  };
}
