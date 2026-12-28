// The prompts on the page for blocked searches: the section `interrupts` of signed rules.
// `crates/vigil-core/src/interrupts.rs` says what it may hold, and `interrupts_kat.json` there tests both. The words for a
// prompt are those of `policy_changes.rs` there, so that a summary and a comparison say the same.

import type { Fields } from "./limit-rules.js";

/** The prompts that this page knows, from gentle to firm, in words. */
const WORDS = new Map([
  ["pause", "pause"],
  ["delay", "delay"],
  ["ally_prompt", "reach your ally"],
  ["block", "block"],
]);

export const PROMPTS: readonly string[] = [...WORDS.keys()];

const WINDOW_MINUTES = { least: 5, most: 1_440, usual: 30 };
const DELAY_SECONDS = { least: 10, most: 300, usual: 60 };

export interface PromptRules {
  /** For the first time, the second time and so on. The last one stays. */
  steps: string[];
  windowMinutes: number;
  delaySeconds: number;
}

/** What the form holds. `steps` has the first, second, third and every later time. */
export interface TypedPrompts {
  steps: string[];
  windowMinutes: string;
  delaySeconds: string;
}

/** What applies without the section. */
export const USUAL: PromptRules = {
  steps: [...PROMPTS],
  windowMinutes: WINDOW_MINUTES.usual,
  delaySeconds: DELAY_SECONDS.usual,
};

export const NOT_VALID =
  "The prompts for blocked searches in these rules are not ones that Vigil accepts, so a device that knows this setting refuses these rules.";

const PROBLEMS = {
  steps: "Choose a prompt for each time, and none that is gentler than the one before.",
  windowMinutes: `The quiet time has to be a whole number of minutes from ${WINDOW_MINUTES.least} to ${WINDOW_MINUTES.most}.`,
  delaySeconds: `The wait has to be a whole number of seconds from ${DELAY_SECONDS.least} to ${DELAY_SECONDS.most}.`,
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
  } = section as Fields;
  if (
    !Array.isArray(steps) ||
    steps.length === 0 ||
    steps.length > PROMPTS.length ||
    !steps.every((step): step is string => typeof step === "string") ||
    !getsNoGentler(steps) ||
    !isWithin(windowMinutes, WINDOW_MINUTES) ||
    !isWithin(delaySeconds, DELAY_SECONDS)
  ) {
    return undefined;
  }
  return { steps, windowMinutes, delaySeconds };
}

/** The names of prompts that this page does not know. */
export function unknownPrompts({ steps }: PromptRules): string[] {
  return steps.filter((step) => !WORDS.has(step));
}

/** The section in words, in one paragraph. */
export function promptText({ steps, windowMinutes, delaySeconds }: PromptRules): string {
  const words = steps.map((step) => WORDS.get(step) ?? `${JSON.stringify(step)}, which this version of Vigil does not know`);
  const count = (number: number, unit: string): string => `${number} ${unit}${number === 1 ? "" : "s"}`;
  return [
    `Prompts on the page for blocked searches: ${words.join(", then ")}.`,
    ...(steps.length < PROMPTS.length ? ["The last one stays for every later time."] : []),
    `After ${count(windowMinutes, "minute")} without such a page, the first one comes again.`,
    ...(steps.includes("delay") ? [`A delay waits ${count(delaySeconds, "second")}.`] : []),
    "Only Vigil's browser extension follows this, where it is connected to Vigil on Linux, and only for searches on the explicit, gambling and alcohol lists. What is blocked stays blocked.",
  ].join(" ");
}

/** The form's fields for prompts that this page knows. */
export function typedPrompts({ steps, windowMinutes, delaySeconds }: PromptRules): TypedPrompts {
  return {
    steps: PROMPTS.map((_, time) => steps[Math.min(time, steps.length - 1)]),
    windowMinutes: String(windowMinutes),
    delaySeconds: String(delaySeconds),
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
  const { steps } = typed;
  if (steps.length !== PROMPTS.length || !steps.every((step) => WORDS.has(step)) || !getsNoGentler(steps)) {
    return refuse("steps");
  }
  if (!isWithin(windowMinutes, WINDOW_MINUTES)) return refuse("windowMinutes");
  if (!isWithin(delaySeconds, DELAY_SECONDS)) return refuse("delaySeconds");
  return { prompts: { steps, windowMinutes, delaySeconds } };
}

/** Whether both do the same at every time. */
export function isSame(one: PromptRules, other: PromptRules): boolean {
  return JSON.stringify(typedPrompts(one)) === JSON.stringify(typedPrompts(other));
}

/** The rules with other prompts and everything else as it was. `null` takes the section out. */
export function withPrompts(policy: Fields, prompts: PromptRules | null): Fields {
  const { interrupts, ...rest } = policy;
  if (prompts === null) return rest;
  // A setting in the section that this page does not know stays.
  const kept = typeof interrupts === "object" ? interrupts : {};
  const { steps, windowMinutes, delaySeconds } = prompts;
  return { ...rest, interrupts: { ...kept, steps, window_minutes: windowMinutes, delay_seconds: delaySeconds } };
}
