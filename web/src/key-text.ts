// The browser half of crates/vigil-core/src/key_text.rs. Both are tested with the same vectors.

export const SIGNING_KEY_PREFIX = "vigil_mod_v1_";

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECKSUM_PREFIX = "exokomodo-vigil:key-checksum:mod:v1\n";
const SEED_BYTES = 32;
const CHECKSUM_BYTES = 4;
const BODY_CHARS = 58;
const ED25519_PKCS8_HEADER = [
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

export type KeyTextProblem =
  | "empty"
  | "not_a_vigil_key"
  | "wrong_kind"
  | "unsupported_version"
  | "truncated"
  | "too_long"
  | "mistyped";

/** What to say about a text that is not a usable signing key. No sentence repeats any part of it. */
export const KEY_PROBLEMS: Record<KeyTextProblem, string> = {
  empty: "Paste or fill in your key first.",
  not_a_vigil_key: `This is not a Vigil signing key. The key starts with ${SIGNING_KEY_PREFIX}`,
  wrong_kind: `This is another kind of Vigil key. A signing key starts with ${SIGNING_KEY_PREFIX}`,
  unsupported_version: "This key has a format that this page does not know. Reload the page, or ask whoever runs the server to update it.",
  truncated: "The key is cut short. Some characters at the end are missing. Copy it again from where you saved it, to the last character.",
  too_long: "The key is too long. Check that it was pasted once and nothing else was.",
  mistyped: `One or more characters in the key are wrong. Copy it again, or compare it with your sheet. After ${SIGNING_KEY_PREFIX} it never has the letters I, L, O or U.`,
};

export class KeyTextError extends Error {
  readonly problem: KeyTextProblem;

  constructor(problem: KeyTextProblem) {
    super(`key text refused: ${problem}`);
    this.name = "KeyTextError";
    this.problem = problem;
  }
}

export interface SigningKeyPublicHalf {
  publicKey: string;
  keyId: string;
}

function clean(text: string): string {
  return text
    .replace(/[\t\n\f\r -]/g, "")
    .replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

export function looksLikeVigilKey(text: string): boolean {
  // Something else can be in front of a key that was pasted into a field with a password in it.
  return /^vigil_[a-z]+_v[0-9]+|vigil_[a-z]+_v[0-9]+_[0-9a-z]{20}/.test(clean(text));
}

interface Field {
  value: string;
  addEventListener: (type: "change", listener: () => void) => void;
}

/**
 * Empties the sign-in form when it holds a signing key. A new moderator saves their key before they have an account, so a
 * password manager then has nothing else for this site and fills it in.
 */
export function keepKeysOut(username: Field, password: Field, explain: () => void): void {
  const check = (): void => {
    if (!looksLikeVigilKey(password.value)) return;
    password.value = "";
    // The name of the key came with it. An address that somebody typed stays.
    if (!username.value.includes("@")) username.value = "";
    explain();
  };
  // Not at each keystroke: the rest of a key that is typed by hand would stay in the field.
  password.addEventListener("change", check);
  check();
}

export function toBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const joined = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  try {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  } finally {
    joined.fill(0);
  }
}

async function checksum(seed: Uint8Array): Promise<Uint8Array> {
  const digest = await sha256(new TextEncoder().encode(CHECKSUM_PREFIX), seed);
  return digest.slice(0, CHECKSUM_BYTES);
}

function encodeBase32(bytes: Uint8Array): string {
  let text = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      text += ALPHABET.charAt((buffer >> bits) & 31);
    }
  }
  return bits > 0 ? text + ALPHABET.charAt((buffer << (5 - bits)) & 31) : text;
}

function decodeBase32(body: string): Uint8Array | null {
  const bytes = new Uint8Array(SEED_BYTES + CHECKSUM_BYTES);
  let length = 0;
  let buffer = 0;
  let bits = 0;
  for (const character of body) {
    const digit = character
      .replace("o", "0")
      .replace(/[il]/, "1")
      .replace(/[a-z]/, (letter) => letter.toUpperCase());
    const value = ALPHABET.indexOf(digit);
    if (value < 0) return null;
    buffer = ((buffer << 5) | value) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[length] = buffer >> bits;
      length += 1;
    }
  }
  return (buffer & ((1 << bits) - 1)) === 0 ? bytes : null;
}

function signingKeyBody(cleaned: string): string {
  if (cleaned === "") throw new KeyTextError("empty");
  if (!cleaned.startsWith("vigil_")) throw new KeyTextError("not_a_vigil_key");
  if (SIGNING_KEY_PREFIX.startsWith(cleaned)) throw new KeyTextError("truncated");
  if (cleaned.split("_")[1] !== "mod") throw new KeyTextError("wrong_kind");
  if (!cleaned.startsWith(SIGNING_KEY_PREFIX)) throw new KeyTextError("unsupported_version");
  return cleaned.slice(SIGNING_KEY_PREFIX.length);
}

export async function encodeSigningKey(seed: Uint8Array): Promise<string> {
  const payload = new Uint8Array(SEED_BYTES + CHECKSUM_BYTES);
  payload.set(seed);
  payload.set(await checksum(seed), SEED_BYTES);
  const text = SIGNING_KEY_PREFIX + encodeBase32(payload);
  payload.fill(0);
  return text;
}

export async function decodeSigningKey(text: string): Promise<Uint8Array> {
  const body = signingKeyBody(clean(text));
  const found = [...body].length;
  if (found < BODY_CHARS) throw new KeyTextError("truncated");
  if (found > BODY_CHARS) throw new KeyTextError("too_long");

  const payload = decodeBase32(body);
  if (!payload) throw new KeyTextError("mistyped");
  const seed = payload.slice(0, SEED_BYTES);
  const expected = await checksum(seed);
  const matches = expected.every((byte, index) => byte === payload[SEED_BYTES + index]);
  payload.fill(0);
  if (!matches) {
    seed.fill(0);
    throw new KeyTextError("mistyped");
  }
  return seed;
}

async function importSeed(seed: Uint8Array): Promise<CryptoKey> {
  const pkcs8 = new Uint8Array(ED25519_PKCS8_HEADER.length + SEED_BYTES);
  pkcs8.set(ED25519_PKCS8_HEADER);
  pkcs8.set(seed, ED25519_PKCS8_HEADER.length);
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", true, ["sign"]);
  } finally {
    pkcs8.fill(0);
  }
}

/** The signature of the key over `message`, as unpadded base64url. */
export async function signWithSeed(seed: Uint8Array, message: Uint8Array): Promise<string> {
  const key = await importSeed(seed);
  return toBase64Url(new Uint8Array(await crypto.subtle.sign("Ed25519", key, new Uint8Array(message))));
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (character) => character.charCodeAt(0));
}

/** Whether `signature` over `message` was made with the key that belongs to `publicKey`. Both are base64url. */
export async function isSignedWith(publicKey: string, message: Uint8Array, signature: string): Promise<boolean> {
  const key = await crypto.subtle.importKey("raw", fromBase64Url(publicKey), "Ed25519", false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, fromBase64Url(signature), new Uint8Array(message));
}

export async function publicHalf(seed: Uint8Array): Promise<SigningKeyPublicHalf> {
  const publicKey = (await crypto.subtle.exportKey("jwk", await importSeed(seed))).x;
  if (!publicKey) throw new Error("this browser did not return the public key");
  return { publicKey, keyId: await keyIdOf(publicKey) };
}

/** The ID of a public key in base64url, as `key_id` in vigil-core gives it. */
export async function keyIdOf(publicKey: string): Promise<string> {
  return `modkey_${toBase64Url(await sha256(fromBase64Url(publicKey))).slice(0, 16)}`;
}

export async function createSigningKey(): Promise<{ text: string } & SigningKeyPublicHalf> {
  const seed = crypto.getRandomValues(new Uint8Array(SEED_BYTES));
  try {
    return { text: await encodeSigningKey(seed), ...(await publicHalf(seed)) };
  } finally {
    seed.fill(0);
  }
}
