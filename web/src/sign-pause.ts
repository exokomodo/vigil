// Makes and signs a pause of blocking for one device, and nothing else. Tested against vigil-core with the known answers in
// crates/vigil-server/testdata/pause_kat.json. Nothing here sends or stores anything.

import { type SignedEnvelope, holdsPrivateKey } from "./grant-text.js";
import { looksLikeVigilKey } from "./key-text.js";
import { GRANT_PREFIX, canonicalJson, signPayload } from "./signing.js";

/** The lengths that can be signed, in seconds. The card in the console offers the same ones. */
export const PAUSE_LENGTHS = { 900: "15 minutes", 1800: "30 minutes", 3600: "1 hour" } as const;

export type PauseLength = keyof typeof PAUSE_LENGTHS;

export interface PauseToSign {
  deviceId: string;
  seconds: PauseLength;
  /** The moderator who is signed in to the console, and the ID of their key. */
  moderatorId: string;
  keyId: string;
}

const LONGEST_REASON = 200;

/** The length that `text` names in seconds, or null if it is not offered. */
export function offeredLength(text: string | undefined): PauseLength | null {
  return ([900, 1800, 3600] as const).find((seconds) => String(seconds) === text) ?? null;
}

function readPause(text: string): PauseToSign | null {
  const [, deviceId, length, moderatorId, keyId] =
    /^(dev_[A-Za-z0-9_-]{1,124})\/([0-9]+)\/([A-Za-z0-9_-]{1,128})\/(modkey_[A-Za-z0-9_-]{16})$/.exec(text) ?? [];
  const seconds = offeredLength(length);
  return deviceId && seconds && moderatorId && keyId ? { deviceId, seconds, moderatorId, keyId } : null;
}

/**
 * The page on which this pause is signed, or null if it could not be signed there. A browser does not send what is after
 * `#`, but it remembers the address, so there are only IDs and the length in it: no name and no reason.
 */
export function pausePage({ deviceId, seconds, moderatorId, keyId }: PauseToSign): string | null {
  const asked = `${deviceId}/${seconds}/${moderatorId}/${keyId}`;
  return readPause(asked) ? `/pause-sign#${asked}` : null;
}

/** The pause that the console asked for. Null if anything in the address is missing, unknown or too much. */
export function pauseInAddress(address: string): PauseToSign | null {
  return readPause(new URL(address).hash.slice(1));
}

/** The reason as it is signed. Characters that no line of text has become spaces. */
export function cleanReason(text: string): string {
  return text.replace(/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]+/gu, " ").trim();
}

export type ReasonProblem = "empty" | "holds_key" | "too_long";

/** What to say about a reason that cannot be signed. No sentence repeats any part of it. */
export const REASON_PROBLEMS: Record<ReasonProblem, string> = {
  empty: "Write the reason first.",
  holds_key:
    "The reason looked like it had a key in it, so it was removed. Nothing was signed. Your key belongs in the last field only.",
  too_long: `The reason is too long. It can have ${LONGEST_REASON} characters.`,
};

/** Why a reason cannot be signed, or null. */
export function reasonProblem(text: string): ReasonProblem | null {
  const reason = cleanReason(text);
  if (reason === "") return "empty";
  // The reason is saved and sent with the pause, so a key in the wrong field would leave the page with it.
  if (looksLikeVigilKey(reason) || holdsPrivateKey(`{${reason}}`) || reason.split(" ").some(holdsPrivateKey)) {
    return "holds_key";
  }
  return reason.length > LONGEST_REASON ? "too_long" : null;
}

/** The pause as it is signed. It starts at `nowSecs`. */
export function pausePayload(asked: PauseToSign, reason: string, nowSecs: number, random: string): string {
  return canonicalJson({
    grant_id: `grt_${nowSecs}_${random}`,
    device_id: asked.deviceId,
    issued_by_moderator_id: asked.moderatorId,
    scope: { type: "pause_filtering" },
    reason: cleanReason(reason),
    not_before: nowSecs,
    expires_at: nowSecs + asked.seconds,
    single_use: false,
  });
}

/**
 * Signs a pause with a key in its text form, or gives null if that is not the key of the moderator who asked for it.
 * Throws `KeyTextError` if it is not a key.
 */
export async function signPause(
  asked: PauseToSign,
  reason: string,
  nowSecs: number,
  random: string,
  keyText: string
): Promise<SignedEnvelope | null> {
  const signed = await signPayload(GRANT_PREFIX, pausePayload(asked, reason, nowSecs, random), keyText);
  return signed.moderator_key_id === asked.keyId ? signed : null;
}
