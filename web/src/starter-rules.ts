// Makes the first rules for somebody from a starter profile, and signs them in this browser. Like sign_policy in
// crates/vigil-core/src/crypto.rs, which both are tested against. Nothing here sends or stores anything.

import type { BlockChoice } from "./block-choices.js";
import { KEY_PROBLEMS, KeyTextError, decodeSigningKey, publicHalf, sha256, signWithSeed } from "./key-text.js";

/** A starter profile, as `rules_setup` in crates/vigil-server/src/web.rs puts it in the page. */
export interface StarterRules {
  name: string;
  summary: string;
  /** The policy without its ID and user, issued at 0. */
  policy: Record<string, unknown>;
}

/** Something to block, as `rules_setup` puts it in the page. */
export interface RuleChoice extends BlockChoice {
  /** The curfew that blocks the apps of this choice, if it is about apps. */
  schedule?: Record<string, unknown>;
}

/** One of the public lists that a list of sites was made of. */
export interface SiteListSource {
  categories: string[];
  homepage: string;
  entries: number;
  /** When the publisher last changed it, or null if the publisher does not say. */
  modified_at: number | null;
  fetched_at: number;
}

/** The list of sites that the server fetched, as `rules_setup` puts it in the page. */
export interface SiteList {
  sha256: string;
  /** The number of sites in each category. */
  categories: Record<string, number>;
  sources: SiteListSource[];
}

export interface SignedRules {
  payload_jcs: string;
  moderator_key_id: string;
  signature_ed25519: string;
}

const POLICY_PREFIX = "exokomodo-vigil:policy:v1\n";

/** Canonical JSON (RFC 8785). JavaScript already writes numbers and strings, and sorts keys, as that asks for. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  const fields = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${fields.map(([key, field]) => `${JSON.stringify(key)}:${canonicalJson(field)}`).join(",")}}`;
}

/** The ID of the person in the part of the address after `#`, which the browser does not send. */
export function userInAddress(address: string): string | null {
  const id = new URL(address).hash.slice(1);
  return isUserId(id) ? id : null;
}

export function isUserId(text: string): boolean {
  return /^usr_[A-Za-z0-9_-]{1,64}$/.test(text);
}

/** Whether the rules block apps at certain hours, for which the time zone matters. */
export function hasHours({ policy }: StarterRules): boolean {
  return schedulesOf(policy).length > 0;
}

/** Whether the rules close the apps that they deny by name. */
export function closesDeniedApps({ policy }: StarterRules): boolean {
  return objectOf(policy.apps).close_denied === true;
}

function objectOf(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? Object.fromEntries(Object.entries(value)) : {};
}

function schedulesOf(policy: Record<string, unknown>): unknown[] {
  const { schedules } = objectOf(policy.apps);
  return Array.isArray(schedules) ? schedules : [];
}

function deniedIn(policy: Record<string, unknown>): string[] {
  const { deny } = objectOf(policy.categories);
  return Array.isArray(deny) ? deny.filter((category) => typeof category === "string") : [];
}

/** Whether a profile blocks a choice, or a part of it. */
export function isInProfile({ policy }: StarterRules, choice: RuleChoice): boolean {
  if (choice.switch) return objectOf(policy.safesearch)[choice.switch] === true;
  const denied = deniedIn(policy);
  return choice.categories.some((category) => denied.includes(category));
}

/** The profile that blocks exactly the ticked choices. It keeps its other rules, and a category without a choice. */
export function withChoices(
  profile: StarterRules,
  choices: RuleChoice[],
  isTicked: (choice: RuleChoice) => boolean
): StarterRules {
  const { policy } = profile;
  const ticked = choices.filter(isTicked);
  const open = choices.filter((choice) => !ticked.includes(choice)).flatMap(({ categories }) => categories);
  const deny = new Set(deniedIn(policy).filter((category) => !open.includes(category)));
  for (const category of ticked.flatMap(({ categories }) => categories)) deny.add(category);

  // A setting that is off is left out, as vigil-core does.
  const isOff = (name: string): boolean => choices.some((choice) => choice.switch === name && !ticked.includes(choice));
  const kept = Object.entries(objectOf(policy.safesearch)).filter(([name]) => !isOff(name));
  const switches = ticked.flatMap((choice) => (choice.switch ? [[choice.switch, true]] : []));
  const schedules = ticked.flatMap(({ schedule }) => (schedule ? [schedule] : []));
  return {
    ...profile,
    policy: {
      ...policy,
      categories: { ...objectOf(policy.categories), deny: [...deny] },
      safesearch: Object.fromEntries([...kept, ...switches]),
      apps: { ...objectOf(policy.apps), schedules: [...schedulesOf(policy), ...schedules] },
    },
  };
}

/** The profile with the digest of the list, if the list has sites for something that the profile blocks. */
export function withList(profile: StarterRules, list: SiteList | null): StarterRules {
  const { policy } = profile;
  if (!list || !deniedIn(policy).some((category) => sitesIn(list, category) > 0)) return profile;
  const categories = { ...objectOf(policy.categories), list_bundle_sha256: list.sha256 };
  return { ...profile, policy: { ...policy, categories } };
}

export function sitesIn(list: SiteList, category: string): number {
  return Object.hasOwn(list.categories, category) ? (list.categories[category] ?? 0) : 0;
}

/** What the list has for a choice, or that it has nothing. */
export function listText(choice: RuleChoice, list: SiteList, format: { locale?: string; timeZone?: string } = {}): string {
  const lacking = choice.categories.filter((category) => sitesIn(list, category) === 0);
  if (lacking.length === choice.categories.length) {
    return "The list on this server has no sites for this yet, so nothing blocks it.";
  }
  const { locale, timeZone } = format;
  const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone });
  const sources = list.sources
    .filter(({ categories }) => categories.some((category) => choice.categories.includes(category)))
    .map(({ entries, homepage, modified_at, fetched_at }) => {
      const age =
        modified_at === null
          ? `fetched ${date.format(fetched_at * 1000)}`
          : `last changed ${date.format(modified_at * 1000)}`;
      return `${entries.toLocaleString(locale)} sites from ${homepage.replace(/^https:\/\//, "")}, ${age}`;
    });
  const gap = lacking.length > 0 ? " The list has no sites for a part of this yet." : "";
  return `On the list: ${sources.join("; ")}.${gap} Only Linux computers and Android phones with Vigil block these.`;
}

/** The first rules for all devices of a person, as they are signed. */
export function firstRules(
  profile: StarterRules,
  userId: string,
  nowSecs: number,
  timeZone: string,
  random: string
): string {
  const { policy } = profile;
  const schedules = schedulesOf(policy).map((schedule) => ({ ...objectOf(schedule), timezone: timeZone }));
  return canonicalJson({
    ...policy,
    apps: { ...objectOf(policy.apps), schedules },
    policy_id: `pol_${String(policy.policy_id)}_${nowSecs}_${random}`,
    user_id: userId,
    issued_at: nowSecs,
    not_before: nowSecs,
    // The profile is issued at 0, so this is how long it lasts.
    expires_at: nowSecs + Number(policy.expires_at),
  });
}

/** What the signature of rules covers. */
export async function signedMessage(payload: string): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  return new Uint8Array([...encoder.encode(POLICY_PREFIX), ...(await sha256(encoder.encode(payload)))]);
}

/** Why rules were not signed, without any part of the key. */
export function signingProblem(err: unknown): string {
  return err instanceof KeyTextError
    ? KEY_PROBLEMS[err.problem]
    : "This browser cannot work with signing keys. Update it, or use vigilctl sign-policy.";
}

/** Signs rules with a key in its text form. Throws `KeyTextError` if that is not a key. */
export async function signRules(payload: string, keyText: string): Promise<SignedRules> {
  const seed = await decodeSigningKey(keyText);
  try {
    return {
      payload_jcs: payload,
      moderator_key_id: (await publicHalf(seed)).keyId,
      signature_ed25519: await signWithSeed(seed, await signedMessage(payload)),
    };
  } finally {
    seed.fill(0);
  }
}
