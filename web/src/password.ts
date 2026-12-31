// Changes the password of a signed-in moderator, and sets a new one for a moderator who forgot theirs.

import { button, textEl } from "./elements.js";
import { type Action, reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";

export interface PasswordConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  // Sends no session.
  publicRequest: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  reload: (notice?: string) => Promise<void>;
}

export type Proof = { kind: "signature" | "code"; text: string } | { kind: "neither" };

const FEWEST_CHARACTERS = 15;

// The server ends them in the same step as it stores the password.
const UNUSED_CODES =
  "Invitations, sign-in codes and codes to set up a device that you made and nobody used no longer work, so make new ones";

// Only a signature or a recovery code is ever sent. Anything else could be the signing key itself.
export function readProof(typed: string): Proof {
  const text = typed.trim();
  if (/^mrc_[A-Za-z0-9_-]+$/.test(text)) return { kind: "code", text };
  if (/^[A-Za-z0-9_-]{86}$/.test(text)) return { kind: "signature", text };
  return { kind: "neither" };
}

// The server checks the length as well. The second field catches a typing mistake, which would lock the
// moderator out.
const NOT_THE_SAME = "The two new passwords are not the same.";

export function newPasswordProblem(password: string, repeated: string): string | null {
  if (looksLikeVigilKey(password)) {
    return "That is a signing key. Choose a password instead. Nothing was sent.";
  }
  if ([...password].length < FEWEST_CHARACTERS) {
    return `The new password needs at least ${FEWEST_CHARACTERS} characters.`;
  }
  return password === repeated ? null : NOT_THE_SAME;
}

/** The name of the field that such a problem is about. */
function fieldOf(problem: string): string {
  return problem === NOT_THE_SAME ? "new_password_again" : "new_password";
}

export function signRecoveryCommand(challenge: string): string | null {
  if (!/^vigil_recovery_v1_[A-Za-z0-9_-]+$/.test(challenge)) return null;
  return `vigilctl sign-recovery --challenge="${challenge}" --key="PATH-TO-YOUR-KEY-FILE"`;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing #${id}`);
  return el as T;
}

export function setupPasswords(page: PasswordConsole) {
  const changeBox = find<HTMLDetailsElement>("password-box");
  const changeForm = find<HTMLFormElement>("password-form");
  const recoverBox = find<HTMLDetailsElement>("recover-box");
  const startForm = find<HTMLFormElement>("recover-start-form");
  const finishForm = find<HTMLFormElement>("recover-form");
  const commandBox = find("recover-command");
  const recoverEmail = find<HTMLInputElement>("recover-email");
  // Read-only, and never sent. They tell a password manager which entry to update.
  const changeAccount = find<HTMLInputElement>("password-account");
  const recoverAccount = find<HTMLInputElement>("recover-account");
  const value = (id: string): string => find<HTMLInputElement>(id).value;

  let challenge: string | null = null;
  let account = "";
  recoverEmail.addEventListener("input", () => {
    recoverAccount.value = recoverEmail.value.trim();
  });

  function clear(): void {
    challenge = null;
    commandBox.replaceChildren();
    for (const form of [changeForm, startForm, finishForm]) form.reset();
    changeAccount.value = account;
    changeBox.open = false;
    recoverBox.open = false;
  }

  function fail(action: Action, err: unknown): void {
    page.setStatus(reportFailure(action, err), true);
  }

  async function change(): Promise<void> {
    const problem = newPasswordProblem(value("password-new"), value("password-repeat"));
    if (problem) {
      page.setStatus(problem, true, fieldOf(problem));
      return;
    }
    try {
      const { sessions_ended: ended } = await page.request<{ sessions_ended: number }>(
        "/api/v1/mod/password",
        {
          method: "POST",
          body: JSON.stringify({
            current_password: value("password-current"),
            new_password: value("password-new"),
          }),
        }
      );
      clear();
      const others = ended === 0 ? "" : ". You were signed out everywhere else";
      await page.reload(`Your password was changed${others}. ${UNUSED_CODES}`);
    } catch (err) {
      fail("change_password", err);
    }
  }

  function showCommand(text: string): void {
    const command = signRecoveryCommand(text);
    if (command === null) {
      page.setStatus("The server sent a challenge that this page cannot show.", true);
      return;
    }
    challenge = text;
    const box = textEl("div", "", "held-secret");
    box.append(
      textEl("code", command),
      button("Copy Command", async () => {
        try {
          await navigator.clipboard.writeText(command);
          page.setStatus("Copied the command. Put the path of your key file in it before you run it");
        } catch {
          page.setStatus("This browser did not allow copying. Select the text instead", true);
        }
      })
    );
    commandBox.replaceChildren(
      textEl(
        "p",
        "On the computer that has your signing key, run this command within 10 minutes. Put the path of your key file in it first, or replace --key with --key-cmd if a password manager holds the key. Then paste the line that it prints below."
      ),
      box
    );
    page.setStatus("Your challenge is ready. Sign it with your key");
  }

  async function start(): Promise<void> {
    try {
      const body = JSON.stringify({ email: recoverEmail.value.trim() });
      const init = { method: "POST", body };
      const path = "/api/v1/mod/recover/challenge";
      showCommand((await page.publicRequest<{ challenge: string }>(path, init)).challenge);
    } catch (err) {
      fail("recovery_challenge", err);
    }
  }

  async function recover(): Promise<void> {
    const typed = find<HTMLInputElement>("recover-proof");
    const proof = readProof(typed.value);
    if (proof.kind === "neither") {
      typed.value = "";
      page.setStatus(
        "That is neither a signature nor a recovery code, so it was not sent. Never paste your signing key here.",
        true,
        "recovery_proof"
      );
      return;
    }
    const newPassword = value("recover-new");
    const problem = newPasswordProblem(newPassword, value("recover-repeat"));
    if (problem) {
      page.setStatus(problem, true, fieldOf(problem));
      return;
    }
    const email = recoverEmail.value.trim();
    if (proof.kind === "code" && email === "") {
      page.setStatus("Enter the email address of your account as well.", true);
      return;
    }
    if (proof.kind === "signature" && challenge === null) {
      page.setStatus("Get a challenge first, and sign that one.", true);
      return;
    }
    const [path, body] =
      proof.kind === "code"
        ? ["code", { email, code: proof.text, new_password: newPassword }]
        : ["key", { challenge, signature_ed25519: proof.text, new_password: newPassword }];
    try {
      await page.publicRequest(`/api/v1/mod/recover/${path}`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      clear();
      page.setStatus(
        `Your new password is set, and every earlier session has ended. ${UNUSED_CODES}. Sign in with your new password`
      );
    } catch (err) {
      fail(proof.kind === "code" ? "recover_with_code" : "recover_with_key", err);
    }
  }

  return {
    change,
    start,
    recover,
    changeForm,
    startForm,
    finishForm,
    // The email address of the signed-in account.
    showAccount(email: string): void {
      account = email;
      changeAccount.value = email;
    },
    // Nothing here outlives a sign-in or a sign-out.
    showFor(signedIn: boolean): void {
      account = "";
      clear();
      recoverBox.hidden = signedIn;
    },
  };
}
