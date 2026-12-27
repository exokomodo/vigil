// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Which prompt the block page shows when somebody comes back within a short while: the section `interrupts` of the policy
// that the ally signed. This is crates/vigil-core/src/interrupts.rs, and both are tested with
// crates/vigil-core/testdata/interrupts_kat.json. A prompt adds to blocking and never replaces it.

/** From gentle to firm. */
const PROMPTS = ["pause", "delay", "ally_prompt", "block"] as const;

export type Prompt = (typeof PROMPTS)[number];

/** `prompts` are for the first, second, third and every later time. */
export interface Interrupts {
  prompts: readonly [Prompt, Prompt, Prompt, Prompt];
  /** After this many quiet minutes the first prompt is next again. */
  window_minutes: number;
  /** How long "delay" waits. */
  delay_seconds: number;
}

/** What a policy without the section means, and a browser without a policy. */
export const DEFAULT_INTERRUPTS: Interrupts = { prompts: PROMPTS, window_minutes: 30, delay_seconds: 60 };

function isWithin(value: unknown, least: number, most: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= least && value <= most;
}

function isDelay(value: unknown): value is number {
  return isWithin(value, 10, 300);
}

/**
 * What a `section` says, or `null` if a device has to refuse the policy for it. A prompt from a later version is no reason
 * for that. It counts as "block", and the prompts never get gentler after it.
 */
export function readInterrupts(section: unknown): Interrupts | null {
  // Rust reads `null` here as no section.
  if (section === undefined || section === null) return DEFAULT_INTERRUPTS;
  if (typeof section !== "object" || Array.isArray(section)) return null;
  const { steps = PROMPTS, window_minutes = 30, delay_seconds = 60 } = section as Record<string, unknown>;
  if (
    !Array.isArray(steps) ||
    !isWithin(steps.length, 1, PROMPTS.length) ||
    !steps.every((step) => typeof step === "string") ||
    !isWithin(window_minutes, 5, 1_440) ||
    !isDelay(delay_seconds)
  ) {
    return null;
  }
  const firmness = steps.map((step) => PROMPTS.findIndex((prompt) => prompt === step));
  const known = firmness.filter((firm) => firm >= 0);
  if (known.some((firm, index) => firm < (known[index - 1] ?? 0))) return null;
  const at = (time: number): Prompt => {
    const soFar = firmness.slice(0, time).map((firm) => (firm < 0 ? PROMPTS.length - 1 : firm));
    return PROMPTS[Math.max(...soFar)] ?? "block";
  };
  return { prompts: [at(1), at(2), at(3), at(4)], window_minutes, delay_seconds };
}

/** Whether `stored` is what `readInterrupts` returned once. */
export function isInterrupts(stored: unknown): stored is Interrupts {
  const { prompts, ...rest } = (stored ?? {}) as Partial<Interrupts>;
  return (
    Array.isArray(prompts) &&
    prompts.length === PROMPTS.length &&
    prompts.every((prompt) => PROMPTS.includes(prompt)) &&
    readInterrupts({ steps: prompts, window_minutes: rest.window_minutes ?? null, delay_seconds: rest.delay_seconds ?? null }) !==
      null
  );
}

/** The prompt that the address of the block page names, which can hold anything. */
export function promptIn(address: URLSearchParams): { prompt: Prompt; waitSecs: number } {
  const named = address.get("prompt");
  const wait = Number(address.get("wait"));
  return {
    prompt: PROMPTS.find((prompt) => prompt === named) ?? "pause",
    waitSecs: isDelay(wait) ? wait : DEFAULT_INTERRUPTS.delay_seconds,
  };
}
