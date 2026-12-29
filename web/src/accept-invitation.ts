// The link of an invitation, and creating the account that it is for. The secret is behind the `#`, which a browser sends to
// no server, so the page has to send it itself, in the body of one request.

import { reportFailure } from "./failure-messages.js";
import { type NewAccount, problemWith, registration, trimmed } from "./new-account.js";

const SECRET = "invitation";

/** The link for the invited person. `origin` is where people reach this server. */
export function invitationLink(origin: string, secret: string): string {
  return `${origin}/invitation#${new URLSearchParams({ [SECRET]: secret })}`;
}

/**
 * The secret behind the `#`, or null if there is none. Other parts are left alone and never sent: a later version adds a
 * second secret there, which the server may not see (docs/architecture/server.md, "Inviting a moderator").
 */
export function secretIn(hash: string): string | null {
  const secret = new URLSearchParams(hash.replace(/^#/, "")).get(SECRET)?.trim() ?? "";
  return /^[A-Za-z0-9_-]{43}$/.test(secret) ? secret : null;
}

export interface InvitationPage {
  request: <T>(path: string, init: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
  /** Hears of a refused request, because one refusal means that the link does not work any more. */
  failed: (err: unknown) => void;
}

/** Creates the account and returns the ID of the new moderator, or null if there is none. */
export async function acceptInvitation(
  secret: string,
  entered: NewAccount,
  page: InvitationPage
): Promise<string | null> {
  const account = trimmed(entered);
  const problem = problemWith(account);
  if (problem !== null) {
    page.setStatus(problem, true);
    return null;
  }
  try {
    const { moderator_id } = await page.request<{ moderator_id: string }>("/api/v1/invitations/accept", {
      method: "POST",
      body: JSON.stringify({ secret, ...registration(account) }),
    });
    page.setStatus("Your account is ready");
    return moderator_id;
  } catch (err) {
    page.failed(err);
    page.setStatus(reportFailure("accept_invitation", err), true);
    return null;
  }
}
