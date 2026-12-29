// Creates the first account of a server, or of an organization on it, with the token from whoever runs the server.

import { reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { type NewAccount, SIGNING_KEY, problemWith, registration, trimmed } from "./new-account.js";

interface FirstAccountConsole {
  request: <T>(path: string, init: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
}

export interface FirstAccount extends NewAccount {
  token: string;
}

// A token that the server made, or MIN_BOOTSTRAP_TOKEN_LEN in crates/vigil-server/src/bootstrap.rs.
const NOT_A_TOKEN =
  "The setup token has at least 32 letters, digits or signs, without spaces. Copy all of it from the message of the person who runs the server.";

function problemWithToken(token: string): string | null {
  if (looksLikeVigilKey(token)) return SIGNING_KEY;
  return /^[\x21-\x7e]{32,}$/.test(token) ? null : NOT_A_TOKEN;
}

/** Creates the account, and returns whether the server did. */
export async function createFirstAccount(entered: FirstAccount, page: FirstAccountConsole): Promise<boolean> {
  const account = trimmed(entered);
  const token = entered.token.trim();
  const problem = problemWithToken(token) ?? problemWith(account);
  if (problem !== null) {
    page.setStatus(problem, true);
    return false;
  }
  try {
    await page.request("/api/v1/mod/register", {
      method: "POST",
      headers: { "X-Bootstrap-Token": token },
      body: JSON.stringify(registration(account)),
    });
  } catch (err) {
    page.setStatus(reportFailure("create_first_account", err), true);
    return false;
  }
  page.setStatus("Your account is ready. Sign in with your new password");
  return true;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupFirstAccount(page: FirstAccountConsole, signInWith: (email: string) => void) {
  const box = find<HTMLDetailsElement>("first-account");
  const form = find<HTMLFormElement>("first-account-form");
  const input = (field: string) => find<HTMLInputElement>(`first-account-${field}`);
  const token = input("token");
  const name = input("name");
  const email = input("email");
  const publicKey = input("key");
  const password = input("password");
  const repeated = input("repeated");

  function showWhenSignedOut(signedIn: boolean): void {
    box.hidden = signedIn;
    if (signedIn) form.reset();
  }

  async function submit(): Promise<void> {
    const address = email.value.trim();
    const created = await createFirstAccount(
      {
        token: token.value,
        name: name.value,
        email: address,
        publicKey: publicKey.value,
        password: password.value,
        repeated: repeated.value,
      },
      page
    );
    for (const field of [token, name, email, publicKey, password, repeated]) {
      if (looksLikeVigilKey(field.value)) field.value = "";
    }
    if (!created) return;
    form.reset();
    box.open = false;
    signInWith(address);
  }

  return { form, submit, showWhenSignedOut };
}
