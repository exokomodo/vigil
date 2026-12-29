// Signs a payload in this browser for the pages that take the signing key, with the bytes that vigil-core verifies. Like
// sign_policy and sign_grant in crates/vigil-core/src/crypto.rs, which it is tested against. Nothing here sends or stores
// anything.

import type { SignedEnvelope } from "./grant-text.js";
import { KEY_PROBLEMS, KeyTextError, decodeSigningKey, publicHalf, sha256, signWithSeed } from "./key-text.js";

/** The prefix of each kind of message, so that a signature of one kind is worth nothing for another. */
export const POLICY_PREFIX = "exokomodo-vigil:policy:v1\n";
export const GRANT_PREFIX = "exokomodo-vigil:grant:v1\n";
export const RELEASE_PREFIX = "exokomodo-vigil:release:v1\n";
export const KEY_HOLDERS_PREFIX = "exokomodo-vigil:key-holders:v1\n";

/** Canonical JSON (RFC 8785). JavaScript already writes numbers and strings, and sorts keys, as that asks for. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  const fields = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1));
  return `{${fields.map(([key, field]) => `${JSON.stringify(key)}:${canonicalJson(field)}`).join(",")}}`;
}

/** What the signature of a payload covers. */
export async function signedMessage(prefix: string, payload: string): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  return new Uint8Array([...encoder.encode(prefix), ...(await sha256(encoder.encode(payload)))]);
}

/** Signs a payload with a key in its text form. Throws `KeyTextError` if that is not a key. */
export async function signPayload(prefix: string, payload: string, keyText: string): Promise<SignedEnvelope> {
  const seed = await decodeSigningKey(keyText);
  try {
    return {
      payload_jcs: payload,
      moderator_key_id: (await publicHalf(seed)).keyId,
      signature_ed25519: await signWithSeed(seed, await signedMessage(prefix, payload)),
    };
  } finally {
    seed.fill(0);
  }
}

/** Why nothing was signed, without any part of the key. `command` is the one to use instead. */
export function signingProblem(err: unknown, command: string): string {
  return err instanceof KeyTextError
    ? KEY_PROBLEMS[err.problem]
    : `This browser cannot work with signing keys. Update it, or use ${command}.`;
}

/** The random part of an ID. */
export function randomText(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
