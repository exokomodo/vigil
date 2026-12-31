// Solo-exit settings of signed rules: `exit_wait_days`, `solo_exit_enabled` and `solo_exit_without_server`.
// The wait limits are those of `crates/vigil-core/src/solo_exit.rs`. Nobody can leave alone yet, and every text here
// says so. The page for renewing rules uses this too, so nothing here sends or stores anything.

import type { Fields } from "./limit-rules.js";

const LEAST = 14;
const MOST = 365;

/** What applies without the setting. */
export const USUAL_DAYS = LEAST;

export interface SoloExitConfig {
  enabled: boolean;
  days: number;
  withoutServer: boolean;
}

export const DEFAULT_SOLO_EXIT: SoloExitConfig = {
  enabled: true,
  days: USUAL_DAYS,
  withoutServer: false,
};

export const NOT_VALID = `The solo-exit settings in these rules are not valid: the wait must be a whole number from ${LEAST} to ${MOST} days, and leaving without the server cannot be enabled when leaving alone is disabled. Vigil does not sign or publish such rules, and never counts fewer than ${LEAST} days.`;

export const PROBLEM = `The wait has to be a whole number of days from ${LEAST} to ${MOST}.`;

const NO_EFFECT = "This has no effect yet, because nobody can leave Vigil alone so far.";

/** The days that the rules set, `null` if they set none, or `undefined` if nobody may sign them. */
export function readExitWait(value: unknown): number | null | undefined {
  // A device reads `null` as not set.
  if (value === undefined || value === null) return null;
  return typeof value === "number" && Number.isInteger(value) && value >= LEAST && value <= MOST ? value : undefined;
}

function readOptionalBool(value: unknown): boolean | null | undefined {
  if (value === undefined || value === null) return null;
  return typeof value === "boolean" ? value : undefined;
}

/** The solo-exit settings in `policy`, `null` if none are set, or `undefined` if nobody may sign them. */
export function readSoloExit(policy: Record<string, unknown>): SoloExitConfig | null | undefined {
  const days = readExitWait(policy.exit_wait_days);
  const enabled = readOptionalBool(policy.solo_exit_enabled);
  const withoutServer = readOptionalBool(policy.solo_exit_without_server);
  if (days === undefined || enabled === undefined || withoutServer === undefined) return undefined;
  if (enabled === false && withoutServer === true) return undefined;
  if (days === null && enabled === null && withoutServer === null) return null;
  const isEnabled = enabled ?? true;
  return {
    enabled: isEnabled,
    days: days ?? USUAL_DAYS,
    withoutServer: isEnabled && (withoutServer ?? false),
  };
}

/** The days that somebody typed, or `undefined` if they are not allowed. */
export function readTypedDays(text: string): number | undefined {
  return /^[0-9]+$/.test(text.trim()) ? (readExitWait(Number(text)) ?? undefined) : undefined;
}

/** What `exit_wait_days` alone says in words, or `null` if it sets nothing. */
export function exitWaitText(value: unknown): string | null {
  return soloExitText({ exit_wait_days: value });
}

/** What the solo-exit settings in `policy` say in words, or `null` if none are set. */
export function soloExitText(policy: Record<string, unknown>): string | null {
  const config = readSoloExit(policy);
  if (config === null) return null;
  if (config === undefined) return NOT_VALID;
  if (!config.enabled) {
    return `Leaving Vigil alone: disabled (two-key release only). ${NO_EFFECT}`;
  }
  const offline = config.withoutServer
    ? " Leaving without the server after 30 days offline is allowed."
    : "";
  return `Wait before the person can leave Vigil alone: ${config.days} days.${offline} ${NO_EFFECT}`;
}

/** The rules with other days and everything else as it was. The usual days take the setting out. */
export function withExitWait(policy: Fields, days: number): Fields {
  return withSoloExit(policy, { enabled: true, days, withoutServer: false });
}

/** The rules with updated solo-exit settings and everything else as it was. Defaults are omitted. */
export function withSoloExit(policy: Fields, config: SoloExitConfig): Fields {
  const {
    exit_wait_days: _days,
    solo_exit_enabled: _enabled,
    solo_exit_without_server: _offline,
    ...rest
  } = policy;
  if (!config.enabled) {
    return { ...rest, solo_exit_enabled: false };
  }
  return {
    ...rest,
    ...(config.days === USUAL_DAYS ? {} : { exit_wait_days: config.days }),
    ...(config.withoutServer ? { solo_exit_without_server: true } : {}),
  };
}
