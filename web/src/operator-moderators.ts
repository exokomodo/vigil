// The accounts of moderators for whoever runs the server: turns a sign-in off and on again. It never knows whom a
// moderator helps.

import { reportFailure } from "./failure-messages.js";

export interface ModeratorAccount {
  moderator_id: string;
  display_name: string;
  email: string;
  sign_in_on: boolean;
}

export interface AccountsPage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  /** Loads the accounts again. Returns whether that worked. */
  reload: () => Promise<boolean>;
  /** Shows the sign-in form if the failure means that the session has ended. */
  failed: (err: unknown) => void;
}

/** What the operator is asked first. Two moderators can have the same name, so the email address is there too. */
export function switchQuestion({ display_name, email, sign_in_on }: ModeratorAccount): string {
  const who = `${display_name} (${email})`;
  return sign_in_on
    ? `Turn off the sign-in of ${who}?\n\nThey are signed out, and can neither sign in nor set a new password until you turn it on again. If nobody else helps a person, nobody can approve anything for that person until then. Codes that they made and nobody used stop working. Nothing changes on a device, and they still get alerts.\n\nThey, the people they help and the other moderators of these people are told now. It is in the log.`
    : `Turn on the sign-in of ${who} again?\n\nTheir old password works again. If somebody else may know it, ask them to change it at once.\n\nThey, the people they help and the other moderators of these people are told now. It is in the log.`;
}

export async function switchSignIn(account: ModeratorAccount, page: AccountsPage): Promise<void> {
  if (!page.confirm(switchQuestion(account))) return;
  const turnOn = !account.sign_in_on;
  try {
    await page.request(`/api/v1/operator/moderators/${encodeURIComponent(account.moderator_id)}/sign-in`, {
      method: "PUT",
      body: JSON.stringify({ sign_in_on: turnOn }),
    });
  } catch (err) {
    page.failed(err);
    page.setStatus(reportFailure(turnOn ? "turn_sign_in_on" : "turn_sign_in_off", err), true);
    return;
  }
  // If this fails, it has said so, and the old state is not shown any more.
  if (!(await page.reload())) return;
  page.setStatus(
    turnOn
      ? `${account.display_name} can sign in again. Everybody concerned is told`
      : `${account.display_name} cannot sign in any more. Everybody concerned is told`
  );
}
