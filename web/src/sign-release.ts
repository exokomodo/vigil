// Makes and signs a release of one device, or adds a signature to one that another key holder signed, and nothing else.
// Tested against vigil-core with the known answers in crates/vigil-server/testdata/release_sign_kat.json. Nothing here
// sends or stores anything.

import { parseObject } from "./grant-text.js";
import { canonicalJson, RELEASE_PREFIX, signPayload } from "./signing.js";
import { cleanReason } from "./sign-pause.js";

export interface CosignedEnvelope {
  payload_jcs: string;
  signatures: { moderator_key_id: string; signature_ed25519: string }[];
}

export interface ReleaseMessage {
  releaseId: string;
  deviceId: string;
  holdersVersion: number;
  threshold: number;
  reason: string;
  notBefore: number;
  expiresAt: number;
}

export interface ReleaseToSign {
  deviceId: string;
  /** Whose device it is. The signed message names only the device. */
  userId: string;
  /** Version 0 is for a device that only Apple's device management protects. */
  holdersVersion: number;
  /** How many signatures the device needs. */
  threshold: number;
  /** The key of the moderator who is signed in to the console. */
  keyId: string;
  /** The release that another key holder signed first, or null for a new one. */
  releaseId: string | null;
}

/** As long as `vigilctl sign-release` makes it. The others have to sign in this time. */
const RELEASE_LIFETIME_SECS = 3 * 86_400;
/** It starts a little in the past, for a server whose clock is behind. The same as in `vigilctl`. */
const CLOCK_ALLOWANCE_SECS = 300;
/** `MAX_COSIGNED_LIFETIME_SECS` in crates/vigil-core/src/release.rs. */
const LONGEST_LIFETIME_SECS = 14 * 86_400;

const FIELDS = "device_id,expires_at,holders_version,not_before,reason,release_id,threshold";

function readAsked(text: string): ReleaseToSign | null {
  const [, deviceId, userId, version, threshold, keyId, releaseId] =
    /^(dev_[A-Za-z0-9_-]{1,124})\/([A-Za-z0-9_-]{1,128})\/(0|[1-9][0-9]{0,14})\/([2-9]|1[0-6])\/(modkey_[A-Za-z0-9_-]{16})(?:\/(rel_[A-Za-z0-9_-]{1,128}))?$/.exec(
      text
    ) ?? [];
  if (!deviceId || !userId || !version || !threshold || !keyId) return null;
  return {
    deviceId,
    userId,
    holdersVersion: Number(version),
    threshold: Number(threshold),
    keyId,
    releaseId: releaseId ?? null,
  };
}

/**
 * The page on which this release is signed, or null if it could not be signed there. A browser does not send what is after
 * `#`, but it remembers the address, so there are only IDs and two numbers in it: no name and no reason.
 */
export function releasePage(asked: ReleaseToSign): string | null {
  const { deviceId, userId, holdersVersion, threshold, keyId, releaseId } = asked;
  const parts = [deviceId, userId, holdersVersion, threshold, keyId, ...(releaseId === null ? [] : [releaseId])];
  return readAsked(parts.join("/")) ? `/release-sign#${parts.join("/")}` : null;
}

/** The release that the console asked for. Null if anything in the address is missing, unknown or too much. */
export function releaseInAddress(address: string): ReleaseToSign | null {
  return readAsked(new URL(address).hash.slice(1));
}

/** What the signature does, in the order in which the page says it. */
export function releaseEffects(holdersVersion: number): string[] {
  if (holdersVersion === 0) {
    return [
      "Only Apple's device management protects this device. Nothing on the device checks your signature: this server counts the signatures, and does not remove the management profile without enough of them.",
      "Your signature alone changes nothing on the device. Once enough people have signed, an ally can have the management profile removed, and that ends the protection.",
      "You cannot take your signature back.",
    ];
  }
  return [
    "Once enough key holders have signed, the device checks every signature itself at its next contact. Then it stops filtering and reporting, for good.",
    "Nobody can take this back, and neither can you. To be protected again, the device has to be set up as a new one. Its record stays.",
  ];
}

/** When the message ends, or null if it cannot be read. */
export function messageEnd(envelope: CosignedEnvelope): number | null {
  const { expires_at } = parseObject(envelope.payload_jcs) ?? {};
  return typeof expires_at === "number" ? expires_at : null;
}

/**
 * Whether the message is written as vigil-core writes it, has exactly these fields and no key twice. It refuses anything
 * else: another way to write it, and a field that nobody would read here.
 */
export function isWellFormed(envelope: CosignedEnvelope, fields: string): boolean {
  const payload = parseObject(envelope.payload_jcs) ?? {};
  const signers = envelope.signatures.map((s) => s.moderator_key_id);
  return (
    canonicalJson(payload) === envelope.payload_jcs &&
    Object.keys(payload).sort().join(",") === fields &&
    new Set(signers).size === signers.length &&
    envelope.signatures.every(
      (s) => /^modkey_[A-Za-z0-9_-]{16}$/.test(s.moderator_key_id) && /^[A-Za-z0-9_-]{86}$/.test(s.signature_ed25519)
    )
  );
}

/** Whether a signature that is added now would still be worth something. */
export function isValidNow({ notBefore, expiresAt }: { notBefore: number; expiresAt: number }, nowSecs: number): boolean {
  return expiresAt > nowSecs && notBefore <= nowSecs + CLOCK_ALLOWANCE_SECS && expiresAt - notBefore <= LONGEST_LIFETIME_SECS;
}

/** The times of a new message. */
export function newTimes(nowSecs: number): { not_before: number; expires_at: number } {
  return { not_before: nowSecs - CLOCK_ALLOWANCE_SECS, expires_at: nowSecs + RELEASE_LIFETIME_SECS };
}

export function readCosigned(text: string): CosignedEnvelope | null {
  // vigilctl also says in words what is signed, so more than the message may have been copied.
  const start = text.search(/^\s*\{/m);
  const { payload_jcs, signatures } = parseObject(start < 0 ? "" : text.slice(start, text.lastIndexOf("}") + 1)) ?? {};
  if (typeof payload_jcs !== "string" || !Array.isArray(signatures)) return null;
  const read: CosignedEnvelope["signatures"] = [];
  for (const entry of signatures as unknown[]) {
    if (typeof entry !== "object" || entry === null) return null;
    const { moderator_key_id, signature_ed25519 } = entry as Record<string, unknown>;
    if (typeof moderator_key_id !== "string" || typeof signature_ed25519 !== "string") return null;
    read.push({ moderator_key_id, signature_ed25519 });
  }
  return { payload_jcs, signatures: read };
}

export function readRelease(envelope: CosignedEnvelope): ReleaseMessage | null {
  const { release_id, device_id, holders_version, threshold, reason, not_before, expires_at } =
    parseObject(envelope.payload_jcs) ?? {};
  if (
    typeof release_id !== "string" ||
    typeof device_id !== "string" ||
    typeof holders_version !== "number" ||
    typeof threshold !== "number" ||
    typeof reason !== "string" ||
    typeof not_before !== "number" ||
    typeof expires_at !== "number"
  ) {
    return null;
  }
  return {
    releaseId: release_id,
    deviceId: device_id,
    holdersVersion: holders_version,
    threshold,
    reason,
    notBefore: not_before,
    expiresAt: expires_at,
  };
}

export type WaitingProblem =
  | "not_a_release"
  | "other_device"
  | "other_release"
  | "holders_changed"
  | "not_valid_now"
  | "signed_already";

/** What to say about a file that cannot be signed. */
export const WAITING_PROBLEMS: Record<WaitingProblem, string> = {
  not_a_release:
    "That file is not a release that waits for signatures, or it was changed. In the console, save the message again and choose that file.",
  other_device: "The release in that file is for another device. Do not sign it. Save the message in the console again.",
  other_release:
    "That is not the release for which you opened this page. In the console, save the message beside the same release and choose that file.",
  holders_changed:
    "The people who can release this device changed, or the release asks for too few signatures, so the device would not accept it. A new release has to be asked for.",
  not_valid_now: "This release has expired or is not valid now, so your signature would not count. A new release has to be asked for.",
  signed_already: "Your key signed this release already. The same key cannot sign it twice. Another key holder has to.",
};

export type WaitingRelease = { envelope: CosignedEnvelope; message: ReleaseMessage };

/** Checks the message that the console saved, before the page shows it and asks for a key. */
export function checkWaiting(text: string, asked: ReleaseToSign, nowSecs: number): WaitingRelease | { problem: WaitingProblem } {
  const envelope = readCosigned(text);
  const message = envelope && readRelease(envelope);
  if (!envelope || !message) return { problem: "not_a_release" };
  if (!isWellFormed(envelope, FIELDS)) return { problem: "not_a_release" };
  if (message.deviceId !== asked.deviceId) return { problem: "other_device" };
  if (message.releaseId !== asked.releaseId) return { problem: "other_release" };
  if (message.holdersVersion !== asked.holdersVersion || message.threshold < asked.threshold) {
    return { problem: "holders_changed" };
  }
  if (!isValidNow(message, nowSecs)) return { problem: "not_valid_now" };
  return envelope.signatures.some((s) => s.moderator_key_id === asked.keyId) ? { problem: "signed_already" } : { envelope, message };
}

/** A new release as it is signed. */
export function releasePayload(asked: ReleaseToSign, reason: string, nowSecs: number, random: string): string {
  return canonicalJson({
    release_id: `rel_${nowSecs}_${random}`,
    device_id: asked.deviceId,
    holders_version: asked.holdersVersion,
    threshold: asked.threshold,
    reason: cleanReason(reason),
    ...newTimes(nowSecs),
  });
}

/**
 * Adds a signature with a key in its text form, after those that are there. Gives null if that is not the key of the
 * moderator who opened the page. Throws `KeyTextError` if it is not a key.
 */
export async function addSignature(
  envelope: CosignedEnvelope,
  asked: { keyId: string },
  keyText: string,
  prefix = RELEASE_PREFIX
): Promise<CosignedEnvelope | null> {
  const { payload_jcs, moderator_key_id, signature_ed25519 } = await signPayload(
    prefix,
    envelope.payload_jcs,
    keyText
  );
  if (moderator_key_id !== asked.keyId) return null;
  return { payload_jcs, signatures: [...envelope.signatures, { moderator_key_id, signature_ed25519 }] };
}
