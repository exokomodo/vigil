// What the console knows about the release of a device: whether it can still be signed, by whom, and whether a
// pasted message is the right one. The device checks every signature itself. Nothing here takes a private key.

import { holdsPrivateKey, textForCommand } from "./grant-text.js";
import type { KeyHolders, KeyRequest } from "./key-checks.js";
import { canModeratorAct, localTime } from "./readable.js";
import type { ReleaseKeys } from "./release-keys.js";
import { type CosignedEnvelope, type ReleaseMessage, messageEnd, readCosigned, readRelease } from "./sign-release.js";

/** A request with the signatures collected so far. A `viewer` gets no message. */
export interface CollectedRequest {
  request: {
    id: string;
    device_id: string;
    user_id: string;
    action: string;
    reason: string;
    requested_by: string;
    required_approvals: number;
    status: string;
    created_at: number;
    expires_at: number;
  };
  approvals: { moderator_id: string; moderator_key_id: string; approved_at: number }[];
  envelope?: CosignedEnvelope | null;
}

export interface ReleasableDevice {
  id: string;
  user_id: string;
  name: string;
  deadman_state: string;
}

/** What is known about one device and the reader. `undefined` is unknown, and never shown as fine. */
export interface ReleaseFacts {
  now: number;
  moderatorId: string;
  role: string | undefined;
  ownKeyId: string | undefined;
  /** As the device last reported it. */
  keys: ReleaseKeys | undefined;
  known: KeyHolders | undefined;
}

export interface ReleaseState {
  badge: string;
  title: string;
  text: string;
  /** The message to sign, if a signature of the reader would count. */
  toSign: CosignedEnvelope | null;
  isLast: boolean;
  /** Whether it can still release the device, so that nobody has to ask again. */
  isOpen: boolean;
}

export type ReleaseProblem =
  | "empty"
  | "private_key"
  | "not_a_release"
  | "other_device"
  | "other_release"
  | "holders_changed"
  | "too_few_signatures"
  | "not_signed_by_you"
  | "expired";

export type ReleaseCheck = { envelope: CosignedEnvelope; message: ReleaseMessage } | { problem: ReleaseProblem };

const RELEASE = "unenroll";
const SHOWN_SECS = 30 * 86_400;
const NOT_REPORTED =
  "This device has not reported who can release it, so it is not known whether it would accept a release. It may need a newer version of Vigil, or its first contact.";

/** Whether the reader's key helps to release the device, or `undefined` if that is not known. */
export function holdsKeyFor(deviceId: string, { known, ownKeyId }: ReleaseFacts): boolean | undefined {
  if (!known || ownKeyId === undefined || known.unknown_device_ids.includes(deviceId)) return undefined;
  return known.holders.some((h) => h.key_id === ownKeyId && h.device_ids.includes(deviceId));
}

/** The key holders of a device by name. */
export function holderNames(deviceId: string, { known, ownKeyId }: ReleaseFacts): string[] {
  const holders = known?.holders.filter((h) => h.device_ids.includes(deviceId)) ?? [];
  const names = holders.flatMap((h) =>
    h.key_id === ownKeyId ? ["you"] : h.display_name === null ? [] : [h.display_name]
  );
  const others = holders.filter((h) => h.key_id !== ownKeyId && h.display_name === null).length;
  if (others > 0) names.push(others === 1 ? "one who is not an ally here" : `${others} who are not allies here`);
  return names;
}

/** Why no release of this device can be signed now, whoever asks, or `null`. */
function deviceProblem(keys: ReleaseKeys | undefined, now: number): string | null {
  if (!keys || keys.holders.length === 0) return NOT_REPORTED;
  if (keys.holders.length < keys.threshold) {
    return "This device cannot be released, because it has only one key holder. That person has to add others first.";
  }
  if (keys.release_not_before > now) {
    return `The people who can release this device changed not long ago. It accepts no release before ${localTime(keys.release_not_before)}.`;
  }
  return null;
}

/** Why a signature of the reader would not count or could not be handed in, or `null`. */
export function keyProblem(deviceId: string, facts: ReleaseFacts): string | null {
  if (facts.role === undefined) return "It is not known what you may do for this person, so you cannot sign here.";
  if (!canModeratorAct(facts.role)) {
    return "You can only read this person's record, so you cannot sign. An ally who may act for them, and whose key can release this device, has to.";
  }
  const holds = holdsKeyFor(deviceId, facts);
  if (holds === undefined) {
    return "It is not known whether your key can release this device, so you cannot sign here. Press Refresh Dashboard to try again.";
  }
  if (holds) return null;
  const names = holderNames(deviceId, facts);
  return `Your key is not one of those that can release this device, so your signature would not count.${names.length > 0 ? ` These can: ${names.join(", ")}.` : ""}`;
}

/** Why the reader cannot ask for the release of this device, or `null`. */
export function askProblem(deviceId: string, facts: ReleaseFacts): string | null {
  return deviceProblem(facts.keys, facts.now) ?? keyProblem(deviceId, facts);
}

export function knownRequest(entry: CollectedRequest, known: KeyHolders | undefined): KeyRequest | undefined {
  const { device_id, action, created_at } = entry.request;
  return known?.requests.find((r) => r.device_id === device_id && r.action === action && r.asked_at === created_at);
}

/** Who asked, as the start of a sentence. */
export function askerOf(entry: CollectedRequest, facts: ReleaseFacts): string {
  return entry.request.requested_by === facts.moderatorId
    ? "You"
    : (knownRequest(entry, facts.known)?.asked_by ?? "An ally whose name is not known");
}

/** Who signed so far, and whose signature lost its worth since. */
export function signedBy({ approvals, envelope }: CollectedRequest, { moderatorId, known }: ReleaseFacts): string {
  const counted = envelope?.signatures.map((s) => s.moderator_key_id);
  const names = approvals.map(({ moderator_id, moderator_key_id }) => {
    const name =
      moderator_id === moderatorId
        ? "you"
        : (known?.holders.find((h) => h.key_id === moderator_key_id)?.display_name ?? "an ally whose name is not known");
    return counted && !counted.includes(moderator_key_id) ? `${name} (no longer counts)` : name;
  });
  return names.join(", ") || "nobody";
}

/** Until when others can sign. The signed message can end before the request. */
export function signableUntil(entry: CollectedRequest): number {
  const end = entry.envelope ? messageEnd(entry.envelope) : null;
  return Math.min(entry.request.expires_at, end ?? Number.POSITIVE_INFINITY);
}

function answeredState(
  entry: CollectedRequest,
  known: KeyHolders | undefined
): [badge: string, title: string, text: string, isOpen?: boolean] {
  switch (knownRequest(entry, known)?.state) {
    case "signed":
      return [
        "badge-warn",
        "Signed by enough people",
        "The device checks the signatures at its next contact, which can take 15 minutes. Until it confirms the release, it still counts as protected. A device that is off or has no connection hears of it later. If only a management profile protects the device, an ally still has to have that profile removed.",
        true,
      ];
    case "lapsed":
      return [
        "badge-info",
        "Release lapsed",
        "Enough people signed it, but the device was not released, and it would not accept this release any more. Ask for a new one if it is still wanted.",
      ];
    default:
      return ["badge-bad", "Unknown", "Enough people signed it, but it is not known what became of it."];
  }
}

export function releaseState(entry: CollectedRequest, facts: ReleaseFacts): ReleaseState {
  const { request, approvals, envelope } = entry;
  const only = (badge: string, title: string, text: string, isOpen = false): ReleaseState => ({
    badge,
    title,
    text,
    toSign: null,
    isLast: false,
    isOpen,
  });
  if (request.status === "approved") return only(...answeredState(entry, facts.known));
  if (request.status === "expired" || (request.status === "pending" && signableUntil(entry) < facts.now)) {
    return only(
      "badge-info",
      "Expired",
      "Not enough people signed it in time, so nothing was released. Ask for a new release if it is still wanted."
    );
  }
  if (request.status !== "pending") return only("badge-bad", "Unknown", "This page does not know what became of it.");

  if (facts.role !== undefined && !canModeratorAct(facts.role)) {
    return only("badge-warn", "Waiting for signatures", keyProblem(request.device_id, facts) ?? "");
  }
  const message = envelope ? readRelease(envelope) : null;
  if (!envelope || !message || message.deviceId !== request.device_id || message.reason !== request.reason) {
    return only(
      "badge-bad",
      "Unknown",
      "What would be signed is not what this page shows, or cannot be read. Do not sign it. Ask for a new release."
    );
  }
  const { keys } = facts;
  if (!keys || keys.holders.length === 0) return only("badge-bad", "Unknown", NOT_REPORTED);
  if (message.holdersVersion !== keys.version || message.threshold < keys.threshold) {
    return only(
      "badge-bad",
      "Cannot be completed",
      "The people who can release this device changed after this was signed. The device will not accept it any more, whoever signs it. Ask for a new release if it is still wanted."
    );
  }
  const problem = deviceProblem(keys, facts.now);
  if (problem !== null) return only("badge-warn", "Not possible yet", problem);

  const counted = new Set(envelope.signatures.map((s) => s.moderator_key_id));
  const missing = Math.max(message.threshold - counted.size, 1);
  const people = missing === 1 ? "1 more key holder has" : `${missing} more key holders have`;
  const own = approvals.find((a) => a.moderator_id === facts.moderatorId);
  if (own && !counted.has(own.moderator_key_id)) {
    return only(
      "badge-warn",
      "Waiting for signatures",
      "You signed it, but your signature does not count, and nobody can sign twice. Ask for a new release if it is still wanted."
    );
  }
  const asked = new Set(approvals.map((a) => a.moderator_key_id));
  const left = facts.known?.unknown_device_ids.includes(request.device_id)
    ? undefined
    : facts.known?.holders.filter((h) => h.device_ids.includes(request.device_id) && !asked.has(h.key_id)).length;
  if (left !== undefined && left < missing) {
    return only(
      "badge-bad",
      "Cannot be completed",
      "A signature on it no longer counts, and too few key holders are left who can still sign it. Ask for a new release if it is still wanted."
    );
  }
  if (own) return only("badge-warn", "Waiting for others", `You signed it. ${people} to sign it too.`, true);
  const mine = keyProblem(request.device_id, facts);
  const isLast = missing === 1;
  return {
    badge: "badge-warn",
    title: "Waiting for signatures",
    text: `${people} to sign it.${mine === null ? (isLast ? " Yours would be the last signature." : "") : ` ${mine}`}`,
    toSign: mine === null ? envelope : null,
    isLast: mine === null && isLast,
    isOpen: true,
  };
}

/** How many signatures that count are there and how many are missing, or null if this page cannot know it. */
export function signatureCount(entry: CollectedRequest): string | null {
  const message = entry.envelope ? readRelease(entry.envelope) : null;
  if (!entry.envelope || !message) return null;
  const have = new Set(entry.envelope.signatures.map((s) => s.moderator_key_id)).size;
  const missing = Math.max(message.threshold - have, 0);
  return `Signatures: ${have} of ${message.threshold}, ${missing} missing.`;
}

/** Every release, or other `action`, that still waits for a device that is not known to be released, and for each device the newest answered one of the last 30 days. */
export function releasesToShow(
  entries: CollectedRequest[],
  devices: ReleasableDevice[],
  now: number,
  action = RELEASE
): CollectedRequest[] {
  const released = new Set(devices.filter((d) => d.deadman_state === "unenrolled").map((d) => d.id));
  const releases = entries
    .filter(({ request }) => request.action === action && !released.has(request.device_id))
    .sort((a, b) => b.request.created_at - a.request.created_at);
  const isOpen = (entry: CollectedRequest): boolean =>
    entry.request.status === "pending" && signableUntil(entry) >= now;
  return releases.filter(
    (entry) =>
      isOpen(entry) ||
      (entry.request.created_at >= now - SHOWN_SECS &&
        releases.find((r) => r.request.device_id === entry.request.device_id) === entry)
  );
}

/** The command that signs a new release, or `null` if something in it does not belong in a command. */
export function signReleaseCommand(deviceId: string, keys: ReleaseKeys, reason: string): string | null {
  const text = textForCommand(reason);
  if (!/^dev_[A-Za-z0-9_-]+$/.test(deviceId) || text === "") return null;
  if (!Number.isSafeInteger(keys.version) || !Number.isSafeInteger(keys.threshold)) return null;
  return `vigilctl sign-release --device-id="${deviceId}" --holders-version="${keys.version}" --threshold="${keys.threshold}" --reason="${text}" --key="PATH-TO-YOUR-KEY-FILE"`;
}

export const SAVED_NAME = "vigil-release.json";
export const COSIGN_COMMAND = `vigilctl cosign --envelope="${SAVED_NAME}" --key="PATH-TO-YOUR-KEY-FILE"`;

export type PastedProblem = "empty" | "private_key" | "unreadable" | "not_signed_by_you" | "expired";

/** Reads a message that was signed on another page or with vigilctl. */
export function checkPasted<Message extends { expiresAt: number }>(
  text: string,
  read: (envelope: CosignedEnvelope) => Message | null,
  { ownKeyId, now }: ReleaseFacts
): { envelope: CosignedEnvelope; message: Message } | { problem: PastedProblem } {
  if (text.trim() === "") return { problem: "empty" };
  if (holdsPrivateKey(text)) return { problem: "private_key" };
  const envelope = readCosigned(text);
  const message = envelope && read(envelope);
  if (!envelope || !message) return { problem: "unreadable" };
  if (!envelope.signatures.some((s) => s.moderator_key_id === ownKeyId)) return { problem: "not_signed_by_you" };
  if (message.expiresAt <= now) return { problem: "expired" };
  return { envelope, message };
}

function checkRelease(text: string, facts: ReleaseFacts): ReleaseCheck {
  const checked = checkPasted(text, readRelease, facts);
  if (!("problem" in checked)) return checked;
  const { problem } = checked;
  return { problem: problem === "unreadable" ? "not_a_release" : problem };
}

export function checkNewRelease(text: string, deviceId: string, facts: ReleaseFacts): ReleaseCheck {
  const checked = checkRelease(text, facts);
  if ("problem" in checked) return checked;
  const { message } = checked;
  if (message.deviceId !== deviceId) return { problem: "other_device" };
  if (message.holdersVersion !== facts.keys?.version) return { problem: "holders_changed" };
  if (message.threshold < facts.keys.threshold) return { problem: "too_few_signatures" };
  return checked;
}

export function checkCosigned(text: string, asked: CosignedEnvelope, facts: ReleaseFacts): ReleaseCheck {
  const checked = checkRelease(text, facts);
  if ("problem" in checked) return checked;
  if (checked.envelope.payload_jcs !== asked.payload_jcs) return { problem: "other_release" };
  return checked;
}
