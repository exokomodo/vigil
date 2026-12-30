// What the console knows about a change of the people who can release a device: who they are, whether the change can be
// signed and handed in, and whose signature is missing. The device checks every signature itself. Nothing here takes a
// private key.

import { textForCommand } from "./grant-text.js";
import { keyIdOf } from "./key-text.js";
import { canModeratorAct } from "./readable.js";
import {
  type CollectedRequest,
  checkPasted,
  keyProblem,
  type PastedProblem,
  type ReleaseFacts,
  signableUntil,
} from "./release-text.js";
import {
  type ChangeMessage,
  type ChangeToSign,
  changeEffects,
  compareSets,
  type HolderSet,
  missingSignatures,
  presentNeeded,
  presentSet,
  readChange,
  type SetProblem,
  setProblem,
} from "./sign-holders.js";
import type { CosignedEnvelope } from "./sign-release.js";

export const CHANGE = "change_key_holders";

export interface ChangeFacts extends ReleaseFacts {
  /** The ID of each public key that is spoken about. `undefined` if this browser cannot work them out. */
  ids: Map<string, string> | undefined;
}

export interface ChangeState {
  badge: string;
  title: string;
  text: string;
  /** The message to sign, if a signature of the reader is one of the missing ones. */
  toSign: { envelope: CosignedEnvelope; message: ChangeMessage } | null;
  isLast: boolean;
  /** Whether it can still take effect, so that nobody has to ask again. */
  isOpen: boolean;
}

export type ChangeProblem =
  | Exclude<PastedProblem, "unreadable">
  | "not_a_change"
  | "other_device"
  | "other_change"
  | "other_set"
  | "not_the_next";

export type ChangeCheck = { envelope: CosignedEnvelope; message: ChangeMessage } | { problem: ChangeProblem };

const NOT_REPORTED =
  "This device has not reported who can release it, so it is not known what would change. It may need a newer version of Vigil, or its first contact.";
const MANAGED =
  "Only a management profile protects this device. Nothing on it can check a signature, so the people who can release it cannot be changed here.";
const NO_IDS =
  "This browser cannot work out whose key is whose, so it is not known who has to sign. Open the console at its https address, in a browser that is up to date.";
const ASK_AGAIN = "Ask for a new change if it is still wanted.";

const SET_PROBLEMS: Record<SetProblem, string> = {
  not_a_key:
    "Each public key has 43 letters, digits, hyphens or underscores. Put every key on a line of its own, and check that you copied all of it.",
  twice: "The same key is there twice. Each has to belong to a different person.",
  too_few: "At least two people have to be able to release the device.",
  too_many: "At most 16 people can be able to release a device.",
  bad_threshold: "The number of signatures has to be at least 2, and not more than the number of keys.",
};

export async function keyIds(keys: string[]): Promise<Map<string, string> | undefined> {
  try {
    return new Map(await Promise.all(keys.map(async (key) => [key, await keyIdOf(key)] as const)));
  } catch {
    // It is said wherever the IDs are needed.
    return undefined;
  }
}

/** The name of the person with this key, as the server says it. */
function nameOf(id: string, { known, ownKeyId }: ReleaseFacts): string {
  if (id === ownKeyId) return "you";
  if (!known) return "somebody whose name is not known";
  return known.holders.find((h) => h.key_id === id)?.display_name ?? "somebody who is not an ally here";
}

/**
 * Whether the person with this key has an account that may hand in a signature. An ally who may only read has a name here
 * too, once one of the devices names their key, so that is `undefined`: not known.
 */
export function canHandIn(id: string, { known, ownKeyId, role }: ReleaseFacts): boolean | undefined {
  if (id === ownKeyId) return role === undefined ? undefined : canModeratorAct(role);
  if (!known) return undefined;
  const holder = known.holders.find((h) => h.key_id === id);
  if (!holder || holder.display_name === null) return false;
  return holder.device_ids.length === 0 ? true : undefined;
}

/** The person and the ID of a key. */
export function personWith(key: string, facts: ChangeFacts): string {
  const id = facts.ids?.get(key);
  return id === undefined ? "somebody whose name is not known" : `${nameOf(id, facts)} (${id})`;
}

/** Why the reader cannot ask for a change on this device, whatever they choose, or null. */
export function askChangeProblem(deviceId: string, facts: ChangeFacts): string | null {
  if (!facts.keys || facts.keys.holders.length === 0) return NOT_REPORTED;
  if (facts.keys.version === 0) return MANAGED;
  return keyProblem(deviceId, facts) ?? (facts.ids ? null : NO_IDS);
}

/** Why this set cannot be asked for, or null. `present` is what the device reported. */
export function newSetProblem(present: HolderSet, next: HolderSet, facts: ChangeFacts): string | null {
  const problem = setProblem(next);
  if (problem !== null) return SET_PROBLEMS[problem];
  const { ids } = facts;
  if (!ids) return NO_IDS;
  const { added, removed } = compareSets(present.keys, next.keys);
  if (added.length === 0 && removed.length === 0 && next.threshold === present.threshold) {
    return "Nothing would change. Add or remove somebody, or choose another number of signatures.";
  }
  if (!facts.known) return "It is not known who can hand in a signature. Press Refresh Dashboard to try again.";
  const cannot = (key: string): boolean => {
    const id = ids.get(key);
    return id === undefined || canHandIn(id, facts) === false;
  };
  const strangers = added.filter(cannot);
  if (strangers.length > 0) {
    const list = strangers.map((key) => ids.get(key) ?? key).join(", ");
    return `Everybody who is added has to sign too, and hands the signature in from their own account. No ally who may act for this person has ${strangers.length === 1 ? "this key" : "these keys"}: ${list}. Add them as an ally first, for example as a release co-signer, with exactly that key. Without such an account nobody can hand in their signature, so the change could never be completed.`;
  }
  const able = present.keys.filter((key) => !cannot(key)).length;
  const needed = presentNeeded(present);
  return able < needed
    ? `This needs the signatures of ${needed} present key holders, and only ${able} of them can have an account here that may hand one in. The others have to become allies of this person again first.`
    : null;
}

/** What is not known about handing in the signatures, or null. */
export function handInNote(added: string[], facts: ChangeFacts): string | null {
  const unsure = added.filter((key) => canHandIn(facts.ids?.get(key) ?? "", facts) === undefined);
  return unsure.length === 0
    ? null
    : `It is not known here whether these may act for this person, or only read: ${unsure.map((key) => personWith(key, facts)).join(", ")}. If they may only read, they cannot hand in their signature, and the change is never completed.`;
}

/** The new set in words, with everybody who is added and removed. */
export function changeLines(present: HolderSet, next: HolderSet, facts: ChangeFacts): string[] {
  const { kept, added, removed } = compareSets(present.keys, next.keys);
  const people = (keys: string[]): string => keys.map((key) => personWith(key, facts)).join(", ") || "nobody";
  return [
    `Added: ${people(added)}.`,
    `Removed: ${people(removed)}.`,
    `Stays: ${people(kept)}.`,
    `After that, a release needs ${next.threshold} signatures of ${next.keys.length} key holders. ${presentSet(present)}`,
  ];
}

export function changeQuestion(
  isNew: boolean,
  device: string,
  person: string,
  message: ChangeMessage,
  present: HolderSet,
  facts: ChangeFacts
): string {
  return [
    `${isNew ? "Ask to change" : "Sign the change of"} who can release ${device} of ${person}?`,
    `Reason: ${message.reason}`,
    changeLines(present, message, facts).join("\n"),
    ...changeEffects(present, message),
  ].join("\n\n");
}

function isSameSet(a: HolderSet, b: HolderSet): boolean {
  const { added, removed } = compareSets(a.keys, b.keys);
  return a.threshold === b.threshold && added.length === 0 && removed.length === 0;
}

/** What became of a change that enough people signed: the device says so with the set that it reports. */
function answeredState(message: ChangeMessage, { keys, now }: ReleaseFacts): [string, string, string, boolean?] {
  if (!keys || keys.holders.length === 0) return ["badge-bad", "Unknown", NOT_REPORTED];
  if (keys.version > message.version) {
    return ["badge-info", "Changed again", "The people who can release this device changed again after this."];
  }
  if (keys.version === message.version) {
    return isSameSet({ threshold: keys.threshold, keys: keys.holders }, message)
      ? ["badge-ok", "In force", "The device reported that it took over this change."]
      : ["badge-info", "Not taken over", `The device took over another change instead. ${ASK_AGAIN}`];
  }
  if (keys.version + 1 !== message.version) {
    return ["badge-bad", "Unknown", "Enough people signed it, but it is not known what became of it."];
  }
  if (message.expiresAt <= now) {
    return [
      "badge-warn",
      "Not taken over",
      `Enough people signed it, but the device has not reported that it took it over, and it would not accept it any more. ${ASK_AGAIN}`,
    ];
  }
  return [
    "badge-warn",
    "Signed by enough people",
    "The device checks the signatures at its next contact, which can take 15 minutes. Until it reports the new set, the old one counts.",
    true,
  ];
}

export function changeState(entry: CollectedRequest, facts: ChangeFacts): ChangeState {
  const { request, approvals, envelope } = entry;
  const only = (badge: string, title: string, text: string, isOpen = false): ChangeState => ({
    badge,
    title,
    text,
    toSign: null,
    isLast: false,
    isOpen,
  });
  const isPending = request.status === "pending";
  if (request.status === "expired" || (isPending && signableUntil(entry) < facts.now)) {
    return only("badge-info", "Expired", `Not enough people signed it in time, so nothing changed. ${ASK_AGAIN}`);
  }
  if (!isPending && request.status !== "approved") {
    return only("badge-bad", "Unknown", "This page does not know what became of it.");
  }
  if (facts.role !== undefined && !canModeratorAct(facts.role)) {
    return only(
      "badge-warn",
      isPending ? "Waiting for signatures" : "Signed by enough people",
      "You can only read this person's record, so you are not shown who would be added or removed, and you cannot sign."
    );
  }
  const message = envelope ? readChange(envelope) : null;
  if (
    !envelope ||
    !message ||
    message.deviceId !== request.device_id ||
    message.reason !== request.reason ||
    setProblem(message) !== null
  ) {
    return only(
      "badge-bad",
      "Unknown",
      "What would be signed is not what this page shows, or cannot be read. Do not sign it. Ask for a new change."
    );
  }
  if (!isPending) return only(...answeredState(message, facts));

  const { keys, ids } = facts;
  if (!keys || keys.holders.length === 0) return only("badge-bad", "Unknown", NOT_REPORTED);
  if (keys.version === 0) return only("badge-bad", "Cannot be completed", MANAGED);
  if (message.version !== keys.version + 1) {
    return only(
      "badge-bad",
      "Cannot be completed",
      `The people who can release this device changed after this was signed, so the device will not accept it any more. ${ASK_AGAIN}`
    );
  }
  const idsOf = (set: string[]): string[] | null => {
    const found = set.map((key) => ids?.get(key));
    return found.every((id) => id !== undefined) ? found : null;
  };
  const [presentIds, nextIds] = [idsOf(keys.holders), idsOf(message.keys)];
  if (!presentIds || !nextIds) return only("badge-bad", "Unknown", NO_IDS);

  const counted = envelope.signatures.map((s) => s.moderator_key_id);
  // Nobody can sign the same request twice, also if their first signature counts no more.
  const lapsed = approvals.map((a) => a.moderator_key_id).filter((id) => !counted.includes(id));
  const missing = missingSignatures(
    { ids: presentIds, needed: presentNeeded({ threshold: keys.threshold, keys: keys.holders }) },
    nextIds,
    counted
  );
  const cannot = (id: string): boolean => lapsed.includes(id) || canHandIn(id, facts) === false;
  const left = presentIds.filter((id) => !counted.includes(id) && !cannot(id));
  const stuck = missing.added.filter(cannot);
  const name = (id: string): string => `${nameOf(id, facts)} (${id})`;
  if (stuck.length > 0 || left.length < missing.present) {
    const why =
      stuck.length > 0
        ? `Everybody who is added has to sign, and these cannot hand in a signature, because they have no account here that may act for the person, or signed before and it no longer counts: ${stuck.map(name).join(", ")}.`
        : "Too few of the present key holders are left who can still hand in a signature.";
    return only("badge-bad", "Cannot be completed", `${why} ${ASK_AGAIN}`);
  }
  const total = missing.present + missing.added.length;
  if (total === 0) {
    return only("badge-bad", "Unknown", `No signature is missing, but the server does not call it complete. ${ASK_AGAIN}`);
  }
  const text = [
    ...(missing.present > 0
      ? [`Missing: ${missing.present} of these present key holders: ${left.map(name).join(", ")}.`]
      : ["Enough of the present key holders signed it."]),
    ...(missing.added.length > 0
      ? [`Missing from those who are added, who all have to sign: ${missing.added.map(name).join(", ")}.`]
      : []),
  ].join(" ");
  const own = facts.ownKeyId;
  if (own === undefined || facts.role === undefined) {
    return only("badge-warn", "Waiting for signatures", `${text} It is not known whether yours is one of them.`, true);
  }
  if (counted.includes(own)) return only("badge-warn", "Waiting for others", `You signed it. ${text}`, true);
  const isMine = missing.added.includes(own) || (missing.present > 0 && left.includes(own));
  const isLast = isMine && total === 1;
  return {
    badge: "badge-warn",
    title: "Waiting for signatures",
    text: `${text}${isLast ? " Yours would be the last signature." : isMine ? "" : " Yours is not needed."}`,
    toSign: isMine ? { envelope, message } : null,
    isLast,
    isOpen: true,
  };
}

export const SAVED_CHANGE_NAME = "vigil-key-holders.json";
export const COSIGN_CHANGE_COMMAND = `vigilctl cosign --envelope="${SAVED_CHANGE_NAME}" --key="PATH-TO-YOUR-KEY-FILE"`;

/** The command that signs a new change, or null if something in it does not belong in a command. */
export function signHoldersCommand({ deviceId, present, next }: ChangeToSign, reason: string): string | null {
  const text = textForCommand(reason);
  if (!/^dev_[A-Za-z0-9_-]+$/.test(deviceId) || text === "") return null;
  if (!Number.isSafeInteger(present.version) || setProblem(next) !== null) return null;
  const holders = next.keys.map((key) => `--holder="${key}"`).join(" ");
  return `vigilctl sign-key-holders --device-id="${deviceId}" --version="${present.version + 1}" --threshold="${next.threshold}" ${holders} --reason="${text}" --key="PATH-TO-YOUR-KEY-FILE"`;
}

function checkChange(text: string, facts: ReleaseFacts): ChangeCheck {
  const checked = checkPasted(text, readChange, facts);
  if (!("problem" in checked)) return checked;
  const { problem } = checked;
  return { problem: problem === "unreadable" ? "not_a_change" : problem };
}

/** Checks a new change before it is sent: it has to be the one that is chosen in the form. */
export function checkNewChange(text: string, asked: ChangeToSign, facts: ReleaseFacts): ChangeCheck {
  const checked = checkChange(text, facts);
  if ("problem" in checked) return checked;
  const { message } = checked;
  if (message.deviceId !== asked.deviceId) return { problem: "other_device" };
  if (message.version !== asked.present.version + 1) return { problem: "not_the_next" };
  if (setProblem(message) !== null || !isSameSet(message, asked.next)) return { problem: "other_set" };
  return checked;
}

export function checkCosignedChange(text: string, waiting: CosignedEnvelope, facts: ReleaseFacts): ChangeCheck {
  const checked = checkChange(text, facts);
  if ("problem" in checked) return checked;
  return checked.envelope.payload_jcs === waiting.payload_jcs ? checked : { problem: "other_change" };
}
