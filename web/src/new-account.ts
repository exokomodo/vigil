// What a moderator enters to create an account of their own, and what is wrong with it. The signing key itself is never part
// of it.

import { looksLikeVigilKey } from "./key-text.js";

// MIN_PASSWORD_CHARS in crates/vigil-server/src/login.rs.
export const SHORTEST_PASSWORD = 15;

export interface NewAccount {
  name: string;
  email: string;
  publicKey: string;
  password: string;
  repeated: string;
}

export const SIGNING_KEY =
  "That is your signing key, which nobody else may have. It was not sent. Enter the public key, and choose a password that is something else.";
const NOT_A_PUBLIC_KEY =
  "Your public key has 43 letters, digits, hyphens or underscores. You find it on the last step of creating your key.";
const BAD_PASSWORD = `The password needs at least ${SHORTEST_PASSWORD} characters, and it cannot be your email address.`;
export const OTHER_PASSWORD = "The two passwords are not the same. Enter both again.";

/** The same account without the spaces that come along with a copied text. The passwords stay as they are. */
export function trimmed(entered: NewAccount): NewAccount {
  const { name, email, publicKey, password, repeated } = entered;
  return { name: name.trim(), email: email.trim(), publicKey: publicKey.trim(), password, repeated };
}

/** What is wrong with the account, and the field to correct first, in the order of the page. */
export function problemWith(account: NewAccount): { message: string; field: keyof NewAccount } | null {
  const { name, email, publicKey, password, repeated } = account;
  for (const field of ["publicKey", "name", "email", "password", "repeated"] as const) {
    if (looksLikeVigilKey(account[field])) return { message: SIGNING_KEY, field };
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(publicKey)) return { message: NOT_A_PUBLIC_KEY, field: "publicKey" };
  if (name === "") return { message: "Enter your name.", field: "name" };
  if ([...password].length < SHORTEST_PASSWORD || password.trim().toLowerCase() === email.toLowerCase()) {
    return { message: BAD_PASSWORD, field: "password" };
  }
  return password === repeated ? null : { message: OTHER_PASSWORD, field: "password" };
}

/** The account as the server takes it. */
export function registration({ name, email, publicKey, password }: NewAccount): Record<string, string> {
  return { email, display_name: name, password, signing_pk_b64: publicKey };
}
