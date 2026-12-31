// Makes and signs a change of the people who can release a device, or adds a signature to one, and nothing else. Tested
// against vigil-core with the known answers in crates/vigil-server/testdata/holders_sign_kat.json. Nothing here sends or
// stores anything.

import { parseObject } from "./grant-text.js";
import { fromBase64Url, isSignedWith, keyIdOf, toBase64Url } from "./key-text.js";
import { cleanReason } from "./sign-pause.js";
import { type CosignedEnvelope, isValidNow, isWellFormed, newTimes, readCosigned } from "./sign-release.js";
import { KEY_HOLDERS_PREFIX, canonicalJson, signedMessage } from "./signing.js";

/** Who can release a device, by public key, and how many of them have to sign. */
export interface HolderSet {
  threshold: number;
  keys: string[];
}

export interface ChangeMessage extends HolderSet {
  deviceId: string;
  /** Of the new set: one more than that of the present one. */
  version: number;
  reason: string;
  notBefore: number;
  expiresAt: number;
}

export interface ChangeToSign {
  /** Whether nobody has signed it yet. */
  isNew: boolean;
  deviceId: string;
  /** Whose device it is. The signed message names only the device. */
  userId: string;
  /** The key of the moderator who is signed in to the console. */
  keyId: string;
  present: HolderSet & { version: number };
  next: HolderSet;
}

/** `MAX_KEY_HOLDERS` in crates/vigil-core/src/release.rs. */
export const MOST_HOLDERS = 16;
/** `MIN_RELEASE_THRESHOLD` there. */
export const LEAST_SIGNATURES = 2;

const FIELDS = "device_id,expires_at,holders,not_before,reason,threshold,version";

/** Whether a text is written as a public key, and in the only way that vigil-core takes: the last character has two spare bits. */
export function isPublicKey(text: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(text) && toBase64Url(fromBase64Url(text)) === text;
}

/** Whether a device could never be released again once one of its key holders lost their key. */
export function oneLostKeyLocks(holders: number, threshold: number): boolean {
  return holders <= threshold;
}

export type SetProblem = "not_a_key" | "twice" | "too_few" | "too_many" | "bad_threshold";

/** Why a device would not take this set, or null. Like `check_holders` and `KeyHolderChange::check_terms` in vigil-core. */
export function setProblem({ threshold, keys }: HolderSet): SetProblem | null {
  if (!keys.every(isPublicKey)) return "not_a_key";
  if (new Set(keys).size !== keys.length) return "twice";
  if (keys.length < 2) return "too_few";
  if (keys.length > MOST_HOLDERS) return "too_many";
  return Number.isInteger(threshold) && threshold >= LEAST_SIGNATURES && threshold <= keys.length ? null : "bad_threshold";
}

export function compareSets(present: string[], next: string[]): { kept: string[]; added: string[]; removed: string[] } {
  return {
    kept: next.filter((key) => present.includes(key)),
    added: next.filter((key) => !present.includes(key)),
    removed: present.filter((key) => !next.includes(key)),
  };
}

/** How many of the present key holders have to sign. A device with one needs that one. */
export function presentNeeded({ threshold, keys }: HolderSet): number {
  return Math.min(threshold, keys.length);
}

/** Says whose signatures are missing in a file, and leaves out a kind of which none is. */
export function missingText({ present, added }: { present: number; added: string[] }): string {
  const count = present + added.length;
  if (count === 0) return "Without yours, no signature is missing.";
  if (count === 1) {
    return `Without yours, 1 signature is missing, of ${present === 1 ? "a present key holder" : `an added key holder: ${added[0]}`}.`;
  }
  const parts = [
    ...(present > 0 ? [`${present} of present key holders`] : []),
    ...(added.length > 0 ? [`${added.length} of added key holders: ${added.join(", ")}`] : []),
  ];
  return `Without yours, ${count} signatures are missing, ${parts.join(", and ")}.`;
}

/** What a release needs now. */
export function presentSet({ threshold, keys }: HolderSet): string {
  return keys.length === 1
    ? "Now the device has only one key holder, so nobody can release it."
    : `Now it needs ${threshold} signatures of ${keys.length}.`;
}

/** Whose signatures are missing, with every key as its ID: a number of present holders, and each added one. */
export function missingSignatures(
  present: { ids: string[]; needed: number },
  nextIds: string[],
  signerIds: string[]
): { present: number; added: string[] } {
  const have = present.ids.filter((id) => signerIds.includes(id)).length;
  return {
    present: Math.max(present.needed - have, 0),
    added: compareSets(present.ids, nextIds).added.filter((id) => !signerIds.includes(id)),
  };
}

/** The first sentence of the warning that one lost key locks the device for good, and the rest of it. Null if none does. */
export function lockWarning(next: HolderSet): [string, string] | null {
  return oneLostKeyLocks(next.keys.length, next.threshold)
    ? [
        "Warning: every one of these keys is needed.",
        "If one of these people loses their key, nobody can ever release the device. Name one more key holder than has to sign.",
      ]
    : null;
}

/** What the change does besides the names, in the order in which a signer reads it. */
export function changeEffects(present: HolderSet, next: HolderSet): string[] {
  const warning = lockWarning(next);
  return [...(warning ? [warning.join(" ")] : []), ...effectsAtOnce(present, next)];
}

/** The same without the warning, for a page that has it beside the keys. */
export function effectsAtOnce(present: HolderSet, next: HolderSet): string[] {
  return [
    "Once the device has taken over the change, no release that was signed before counts any more.",
    "The key that signs the rules stays the same, also if it is not one of these keys. To stop trusting that key, release the device and set it up again.",
    ...(present.keys.length === 1
      ? [
          "The device has only one key holder now, so no second one confirms this change. That is why it then accepts no release for 14 days.",
        ]
      : []),
    `The change needs the signature${present.keys.length === 1 ? " of the present key holder" : `s of ${presentNeeded(present)} of the ${present.keys.length} present key holders`}, and of everybody who is added. The device checks them itself.`,
  ];
}

const KEYS = "([A-Za-z0-9_-]{43}(?:,[A-Za-z0-9_-]{43}){0,15})";
const ADDRESS = new RegExp(
  `^(new|waiting)/(dev_[A-Za-z0-9_-]{1,124})/([A-Za-z0-9_-]{1,128})/(modkey_[A-Za-z0-9_-]{16})/([1-9][0-9]{0,14})/([2-9]|1[0-6])/${KEYS}/([2-9]|1[0-6])/${KEYS}$`
);

function readAsked(text: string): ChangeToSign | null {
  const [, kind, deviceId, userId, keyId, version, threshold, keys, nextThreshold, nextKeys] = ADDRESS.exec(text) ?? [];
  if (!kind || !deviceId || !userId || !keyId || !version || !keys || !nextKeys) return null;
  const present = { version: Number(version), threshold: Number(threshold), keys: keys.split(",") };
  const next = { threshold: Number(nextThreshold), keys: nextKeys.split(",") };
  if (!present.keys.every(isPublicKey) || new Set(present.keys).size !== present.keys.length) return null;
  return setProblem(next) === null ? { isNew: kind === "new", deviceId, userId, keyId, present, next } : null;
}

/**
 * The page on which this change is signed, or null if it could not be signed there. A browser does not send what is after
 * `#`, but it remembers the address, so there are only IDs, public keys and numbers in it: no name and no reason.
 */
export function changePage({ isNew, deviceId, userId, keyId, present, next }: ChangeToSign): string | null {
  const asked = [
    isNew ? "new" : "waiting",
    deviceId,
    userId,
    keyId,
    present.version,
    present.threshold,
    present.keys.join(","),
    next.threshold,
    next.keys.join(","),
  ].join("/");
  return readAsked(asked) ? `/holders-sign#${asked}` : null;
}

/** The change that the console asked for. Null if anything in the address is missing, unknown or too much. */
export function changeInAddress(address: string): ChangeToSign | null {
  return readAsked(new URL(address).hash.slice(1));
}

export function readChange(envelope: CosignedEnvelope): ChangeMessage | null {
  const { device_id, version, threshold, holders, reason, not_before, expires_at } = parseObject(envelope.payload_jcs) ?? {};
  if (
    typeof device_id !== "string" ||
    typeof version !== "number" ||
    typeof threshold !== "number" ||
    !Array.isArray(holders) ||
    !holders.every((key) => typeof key === "string") ||
    typeof reason !== "string" ||
    typeof not_before !== "number" ||
    typeof expires_at !== "number"
  ) {
    return null;
  }
  return { deviceId: device_id, version, threshold, keys: holders, reason, notBefore: not_before, expiresAt: expires_at };
}

export type WaitingChangeProblem =
  | "not_a_change"
  | "other_device"
  | "other_change"
  | "not_the_next"
  | "bad_signature"
  | "not_valid_now"
  | "signed_already"
  | "not_needed";

/** What to say about a file that cannot be signed. */
export const WAITING_CHANGE_PROBLEMS: Record<WaitingChangeProblem, string> = {
  not_a_change:
    "That file is not a change of the key holders that waits for signatures, or it was changed. In the console, save the message again and choose that file.",
  other_device: "The change in that file is for another device. Do not sign it. Save the message in the console again.",
  other_change:
    "The file names other key holders, or another number of signatures, than this page shows. Do not sign it. Save the message in the console again.",
  not_the_next:
    "The people who can release this device changed after this was signed, so the device would not accept it. A new change has to be asked for.",
  bad_signature:
    "A signature in that file is not genuine, or the text was changed after it was signed. Do not sign it, and tell your allies.",
  not_valid_now: "This change has expired or is not valid now, so your signature would not count. A new one has to be asked for.",
  signed_already: "Your key signed this change already. The same key cannot sign it twice.",
  not_needed: "Your key is neither one of the present key holders nor one of the new ones, so your signature would not count.",
};

export type WaitingChange = { envelope: CosignedEnvelope; message: ChangeMessage; missing: { present: number; added: string[] } };

/** Checks the message that the console saved, with every signature in it, before the page shows it and signs it. */
export async function checkWaitingChange(
  text: string,
  asked: ChangeToSign,
  nowSecs: number
): Promise<WaitingChange | { problem: WaitingChangeProblem }> {
  const envelope = readCosigned(text);
  const message = envelope && readChange(envelope);
  if (!envelope || !message || !isWellFormed(envelope, FIELDS)) return { problem: "not_a_change" };
  if (message.deviceId !== asked.deviceId) return { problem: "other_device" };
  if (message.version !== asked.present.version + 1) return { problem: "not_the_next" };
  if (message.threshold !== asked.next.threshold || message.keys.join(",") !== asked.next.keys.join(",")) {
    return { problem: "other_change" };
  }
  if (!isValidNow(message, nowSecs)) return { problem: "not_valid_now" };

  const keys = new Map<string, string>();
  for (const key of [...asked.present.keys, ...asked.next.keys]) keys.set(await keyIdOf(key), key);
  const signed = await signedMessage(KEY_HOLDERS_PREFIX, envelope.payload_jcs);
  for (const { moderator_key_id, signature_ed25519 } of envelope.signatures) {
    const key = keys.get(moderator_key_id);
    if (key === undefined || !(await isGenuine(key, signed, signature_ed25519))) return { problem: "bad_signature" };
  }
  if (!keys.has(asked.keyId)) return { problem: "not_needed" };
  const signers = envelope.signatures.map((s) => s.moderator_key_id);
  if (signers.includes(asked.keyId)) return { problem: "signed_already" };
  const ids = (set: HolderSet): string[] => [...keys].filter(([, key]) => set.keys.includes(key)).map(([id]) => id);
  const present = { ids: ids(asked.present), needed: presentNeeded(asked.present) };
  return { envelope, message, missing: missingSignatures(present, ids(asked.next), signers) };
}

async function isGenuine(key: string, signed: Uint8Array, signature: string): Promise<boolean> {
  try {
    return await isSignedWith(key, signed, signature);
  } catch {
    // The browser does not take it for a key at all.
    return false;
  }
}

/** A new change as it is signed. */
export function changePayload(asked: ChangeToSign, reason: string, nowSecs: number): string {
  return canonicalJson({
    device_id: asked.deviceId,
    version: asked.present.version + 1,
    threshold: asked.next.threshold,
    holders: asked.next.keys,
    reason: cleanReason(reason),
    ...newTimes(nowSecs),
  });
}
