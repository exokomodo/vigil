// The time limits for apps in signed rules: reading them, changing one, and leaving every other setting as it was.
// `crates/vigil-core/src/app_limits.rs` says what a limit may hold. `console_types.rs` in the server's tests compares.

import { parseObject } from "./grant-text.js";
import { looksLikeVigilKey } from "./key-text.js";
import type { AppLimit } from "./time-use.js";

export const APP_CATEGORIES = [
  "browsers",
  "social",
  "messaging",
  "dating",
  "video",
  "audio",
  "games",
  "gambling",
  "shopping",
  "news",
  "reading",
  "education",
  "productivity",
  "development",
  "creativity",
  "finance",
  "health",
  "travel",
  "system",
  "uncategorized",
];

/** The categories into which the Linux daemon sorts apps. */
const SORTED_ON_LINUX = ["browsers", "social", "video", "finance", "health", "system", "uncategorized"];

export const WEEK = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

export const BOUNDS = {
  limits: 64,
  apps: 64,
  windows: 16,
  idLength: 64,
  minutesADay: 1440,
  opensADay: 1000,
  breakMinutes: 1440,
};

const APP_ID_LENGTH = 128;
const CATEGORY = "category:";

export type Fields = Record<string, unknown>;
type Problem = keyof typeof PROBLEMS;

/** A field that a limit can be refused for. */
export type LimitField = "id" | "apps" | "minutes" | "opens" | "rest";

// What is wrong with a row of blocked hours, or with several fields at once, is not the fault of one field.
const FIELD_OF: Partial<Record<Problem, LimitField>> = {
  id: "id",
  same_id: "id",
  app_count: "apps",
  app: "apps",
  same_app: "apps",
  minutes: "minutes",
  opens: "opens",
  break: "rest",
};

/** A limit that this page can edit. It can have settings that this page does not know. */
export type Limit = AppLimit & Fields;

/** Blocked hours as somebody typed them. `kept` is what the rules had there. */
export interface TypedHours {
  days: string[];
  from: string;
  to: string;
  kept?: Fields;
}

/** A limit as somebody typed it. An empty field is a rule that the limit does not have. */
export interface TypedLimit {
  id: string;
  categories: string[];
  /** One app ID on each line. */
  apps: string;
  minutesADay: string;
  countsWebsites: boolean;
  hours: TypedHours[];
  opensADay: string;
  breakMinutes: string;
  onlyWarns: boolean;
}

const PROBLEMS = {
  id: `Give the limit a name of at most ${BOUNDS.idLength} letters, digits, - and _, without spaces.`,
  same_id: "Another limit has this name. Choose another one, or edit that limit.",
  app_count: `Choose at least one kind of app or write the ID of an app, and at most ${BOUNDS.apps} together.`,
  app: "An app ID has letters, digits and dots, such as com.example.game or steam, without spaces. Write one on each line.",
  same_app: "An app is in the list twice. Write each one once.",
  no_rule: "Set at least one rule: minutes a day, blocked hours, opens a day or a break between uses.",
  websites: "Websites can only count toward minutes a day, and only for a kind of app. Set both, or do not count websites.",
  minutes: `Minutes a day have to be a whole number from 1 to ${BOUNDS.minutesADay}. To allow no time at all, block the whole day instead.`,
  opens: `Opens a day have to be a whole number from 1 to ${BOUNDS.opensADay}. To allow none, block the whole day instead.`,
  break: `The break has to be a whole number of minutes from 1 to ${BOUNDS.breakMinutes}.`,
  hours_count: `A limit can have at most ${BOUNDS.windows} rows of blocked hours.`,
  days: "Choose at least one day for each row of blocked hours, or take the row out.",
  time: "Give each row of blocked hours a time to start and a time to end.",
  key: "That is a signing key. Take it out of the form. It was not sent, and it never belongs on this page.",
  mode: "Choose what happens when the limit is reached.",
};

export const TOO_MANY = `The rules can hold at most ${BOUNDS.limits} limits. Remove one first.`;

const NOT_EXACT =
  "This page cannot read these rules without changing something in them, so they cannot be edited here. Change them with a text editor and vigilctl.";
const UNKNOWN_LIMITS =
  "This page cannot read the time limits in these rules, so they cannot be edited here. Change them with a text editor and vigilctl.";

function isObject(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** JSON as `crates/vigil-core/src/jcs.rs` writes it: sorted keys and no spaces. */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (!isObject(value)) return JSON.stringify(value);
  const fields = Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`);
  return `{${fields.join(",")}}`;
}

function isAppId(text: string): boolean {
  return text.length <= APP_ID_LENGTH && /^[\w+!-]{1,64}(\.[\w+!-]{1,64})*$/.test(text) && /[A-Za-z0-9]/.test(text);
}

function isTarget(text: unknown): boolean {
  if (typeof text !== "string") return false;
  return text.startsWith(CATEGORY) ? APP_CATEGORIES.includes(text.slice(CATEGORY.length)) : isAppId(text);
}

function hoursProblem(hours: unknown): Problem | null {
  if (!isObject(hours)) return "time";
  const { days, block_start_local, block_end_local } = hours;
  if (!Array.isArray(days) || days.length === 0 || !days.every((day) => WEEK.includes(day))) return "days";
  const isTime = (time: unknown): boolean => typeof time === "string" && /^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(time);
  return isTime(block_start_local) && isTime(block_end_local) ? null : "time";
}

/** What `vigil-core` would refuse about one limit. */
export function limitProblem(limit: unknown): Problem | null {
  if (!isObject(limit)) return "id";
  const { id, apps, daily_budget_minutes: minutes, max_opens_per_day: opens, cool_down_minutes: rest } = limit;
  const { blocked_schedules: hours = [], include_websites: websites = false, mode = "strict" } = limit;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]+$/.test(id) || id.length > BOUNDS.idLength) return "id";
  if (!Array.isArray(apps) || apps.length === 0 || apps.length > BOUNDS.apps) return "app_count";
  if (!apps.every(isTarget)) return "app";
  if (!Array.isArray(hours) || hours.length > BOUNDS.windows) return "hours_count";
  if ([minutes, opens, rest].every((rule) => rule === undefined) && hours.length === 0) return "no_rule";
  const isUpTo = (value: unknown, most: number): boolean =>
    value === undefined || (Number.isInteger(value) && Number(value) >= 1 && Number(value) <= most);
  if (!isUpTo(minutes, BOUNDS.minutesADay)) return "minutes";
  if (!isUpTo(opens, BOUNDS.opensADay)) return "opens";
  if (!isUpTo(rest, BOUNDS.breakMinutes)) return "break";
  const namesCategory = apps.some((app) => String(app).startsWith(CATEGORY));
  if (typeof websites !== "boolean" || (websites && (minutes === undefined || !namesCategory))) return "websites";
  if (mode !== "strict" && mode !== "soft") return "mode";
  return hours.map(hoursProblem).find((problem) => problem !== null) ?? null;
}

function isLimit(value: unknown): value is Limit {
  return limitProblem(value) === null;
}

/** Every setting in the rules, or why they cannot be edited here. */
export function exactPolicy(payload: string): { policy: Fields } | { problem: string } {
  const policy = parseObject(payload);
  // A number that JavaScript rounds or a name that is there twice would be lost without a word.
  if (policy === null || canonical(policy) !== payload || !Number.isSafeInteger(policy.policy_version)) {
    return { problem: NOT_EXACT };
  }
  return { policy };
}

/** The limits in the rules, or why they cannot be edited here. */
export function readLimits({ apps = {} }: Fields): { limits: Limit[] } | { problem: string } {
  if (!isObject(apps)) return { problem: UNKNOWN_LIMITS };
  const { limits = [] } = apps;
  if (!Array.isArray(limits) || limits.length > BOUNDS.limits || !limits.every(isLimit)) {
    return { problem: UNKNOWN_LIMITS };
  }
  if (new Set(limits.map(({ id }) => id)).size !== limits.length) return { problem: UNKNOWN_LIMITS };
  return { limits };
}

/** The rules with other limits and everything else as it was. */
export function withLimits(policy: Fields, limits: Limit[]): Fields {
  const apps: Fields = { ...(isObject(policy.apps) ? policy.apps : {}), limits };
  if (limits.length === 0) delete apps.limits;
  return { ...policy, apps };
}

/** Changed rules with the version and the ID that a new version needs. */
export function nextVersion(policy: Fields): Fields {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const id = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return { ...policy, policy_id: `pol_${id}`, policy_version: Number(policy.policy_version) + 1 };
}

/** The form's fields for a limit, or for a new one. */
export function typedLimit(limit?: Limit): TypedLimit {
  const apps = limit?.apps ?? [];
  const text = (value: number | undefined): string => (value === undefined ? "" : String(value));
  return {
    id: limit?.id ?? "",
    categories: apps.filter((app) => app.startsWith(CATEGORY)).map((app) => app.slice(CATEGORY.length)),
    apps: apps.filter((app) => !app.startsWith(CATEGORY)).join("\n"),
    minutesADay: text(limit?.daily_budget_minutes),
    countsWebsites: limit?.include_websites ?? false,
    hours: (limit?.blocked_schedules ?? []).map((hours) => ({
      days: hours.days,
      from: hours.block_start_local,
      to: hours.block_end_local,
      kept: { ...hours },
    })),
    opensADay: text(limit?.max_opens_per_day),
    breakMinutes: text(limit?.cool_down_minutes),
    onlyWarns: limit?.mode === "soft",
  };
}

// An empty field is no rule. Anything but digits becomes NaN, which `limitProblem` refuses.
function typedNumber(text: string): number | undefined {
  const typed = text.trim();
  if (typed === "") return undefined;
  return /^[0-9]+$/.test(typed) ? Number(typed) : NaN;
}

function setOrDrop(limit: Fields, key: string, value: unknown, isSet = value !== undefined): void {
  if (isSet) limit[key] = value;
  else delete limit[key];
}

export interface RefusedLimit {
  problem: string;
  field?: LimitField;
}

const refuse = (problem: Problem): RefusedLimit => ({ problem: PROBLEMS[problem], field: FIELD_OF[problem] });

/** The limit that somebody typed, or why it is refused. `old` is the one it replaces, whose other settings stay. */
export function readTyped(typed: TypedLimit, others: Limit[], old?: Limit): { limit: Limit } | RefusedLimit {
  const names = typed.apps.split(/[\n,]/).map((app) => app.trim()).filter(Boolean);
  if ([typed.id, ...names].some(looksLikeVigilKey)) return refuse("key");
  const wanted = [...typed.categories.map((name) => CATEGORY + name), ...names];
  // `vigil-core` allows an app twice. It is most likely a mistake. Devices ignore upper and lower case in names of apps.
  if (new Set(wanted.map((app) => app.toLowerCase())).size !== wanted.length) return refuse("same_app");
  const kept = (old?.apps ?? []).filter((app) => wanted.includes(app));
  const limit: Fields = {
    ...old,
    id: typed.id.trim(),
    apps: [...new Set([...kept, ...wanted])],
    mode: typed.onlyWarns ? "soft" : "strict",
  };
  const hours = typed.hours.map(({ days, from, to, kept: before }) => ({
    ...before,
    days: WEEK.filter((day) => days.includes(day)),
    block_start_local: from,
    block_end_local: to,
  }));
  setOrDrop(limit, "daily_budget_minutes", typedNumber(typed.minutesADay));
  setOrDrop(limit, "blocked_schedules", hours, hours.length > 0);
  setOrDrop(limit, "max_opens_per_day", typedNumber(typed.opensADay));
  setOrDrop(limit, "cool_down_minutes", typedNumber(typed.breakMinutes));
  setOrDrop(limit, "include_websites", true, typed.countsWebsites);
  if (!isLimit(limit)) return refuse(limitProblem(limit) ?? "id");
  return others.some(({ id }) => id === limit.id) ? refuse("same_id") : { limit };
}

/** What Vigil on Linux does not measure of a limit, because it does not know which apps are of these kinds. */
export function notMeasured(limit: Limit): string | null {
  const unknown = limit.apps
    .filter((app) => app.startsWith(CATEGORY))
    .map((app) => app.slice(CATEGORY.length))
    .filter((name) => !SORTED_ON_LINUX.includes(name));
  if (unknown.length === 0) return null;
  const websites = limit.include_websites
    ? " It counts websites of these kinds, where Vigil's browser extension is connected."
    : "";
  return `Vigil on Linux does not know yet which apps are of these kinds: ${unknown.join(", ")}. The limit does not measure them unless you also write down the IDs of the apps.${websites}`;
}
