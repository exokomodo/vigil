// Makes the first rules for somebody from a starter profile, and signs them in this browser. Like sign_policy in
// crates/vigil-core/src/crypto.rs, which both are tested against. Nothing here sends or stores anything.

import type { BlockChoice } from "./block-choices.js";
import { decodeSigningKey, publicHalf, sha256, signWithSeed } from "./key-text.js";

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

/** Signs rules with a key in its text form. Throws `KeyTextError` if that is not a key. */
export async function signRules(payload: string, keyText: string): Promise<SignedRules> {
  const seed = await decodeSigningKey(keyText);
  try {
    const encoder = new TextEncoder();
    const message = new Uint8Array([
      ...encoder.encode(POLICY_PREFIX),
      ...(await sha256(encoder.encode(payload))),
    ]);
    return {
      payload_jcs: payload,
      moderator_key_id: (await publicHalf(seed)).keyId,
      signature_ed25519: await signWithSeed(seed, message),
    };
  } finally {
    seed.fill(0);
  }
}
