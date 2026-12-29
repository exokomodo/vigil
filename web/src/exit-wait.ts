// The days that a person waits before they can leave Vigil alone: `exit_wait_days` of signed rules. The limits are those of
// `crates/vigil-core/src/solo_exit.rs`. Only Linux computers follow them, and every text here says so. The page for
// renewing rules uses this too, so nothing here sends or stores anything.

import type { Fields } from "./limit-rules.js";

const LEAST = 14;
const MOST = 30;

/** What applies without the setting. */
export const USUAL_DAYS = LEAST;

export const NOT_VALID = `The days to wait before leaving alone in these rules are not a whole number from ${LEAST} to ${MOST}. Vigil does not sign or publish such rules, and never counts fewer than ${LEAST} days.`;

export const PROBLEM = `The wait has to be a whole number of days from ${LEAST} to ${MOST}.`;

const ONLY_LINUX = "Only Linux computers follow this, because nobody can leave Vigil alone on other devices so far.";

/** The days that the rules set, `null` if they set none, or `undefined` if nobody may sign them. */
export function readExitWait(value: unknown): number | null | undefined {
  // A device reads `null` as not set.
  if (value === undefined || value === null) return null;
  return typeof value === "number" && Number.isInteger(value) && value >= LEAST && value <= MOST ? value : undefined;
}

/** The days that somebody typed, or `undefined` if they are not allowed. */
export function readTypedDays(text: string): number | undefined {
  return /^[0-9]+$/.test(text.trim()) ? (readExitWait(Number(text)) ?? undefined) : undefined;
}

/** What the rules say about it in words, or `null` if they set nothing. */
export function exitWaitText(value: unknown): string | null {
  const days = readExitWait(value);
  if (days === null) return null;
  return days === undefined ? NOT_VALID : `Wait before the person can leave Vigil alone: ${days} days. ${ONLY_LINUX}`;
}

/** The rules with other days and everything else as it was. The usual days take the setting out. */
export function withExitWait(policy: Fields, days: number): Fields {
  const { exit_wait_days: _, ...rest } = policy;
  return days === USUAL_DAYS ? rest : { ...rest, exit_wait_days: days };
}
