// Sends a moderator's answer to an access request.

import { reportFailure } from "./failure-messages.js";
import { type GrantProblem, type RequestedAccess, checkGrant, readScope } from "./grant-text.js";
import { ONE_USE } from "./grant-pickup.js";
import { localTime } from "./readable.js";
import { askedName } from "./request-details.js";

export interface AnswerConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
  // Words a failed answer, for a page on which the advice of the dashboard does not fit.
  explain?: (action: "deny_request" | "approve_request", err: unknown) => string;
}

function resolvePath(id: string): string {
  return `/api/v1/mod/requests/${encodeURIComponent(id)}/resolve`;
}

export function denyQuestion(asked: RequestedAccess): string {
  return `Deny this request for ${askedName(asked.requested_scope)}?\n\n"${asked.user_reason}"\n\nYou cannot undo this. They would have to ask again.`;
}

export async function denyRequest(asked: RequestedAccess, page: AnswerConsole): Promise<void> {
  if (!page.confirm(denyQuestion(asked))) return;
  try {
    await page.request(resolvePath(asked.id), {
      method: "POST",
      body: JSON.stringify({ approve: false }),
    });
  } catch (err) {
    page.setStatus((page.explain ?? reportFailure)("deny_request", err), true);
    return;
  }
  await page.reload(`Denied the request for ${askedName(asked.requested_scope)}`);
}

export const GRANT_PROBLEMS: Record<GrantProblem, string> = {
  empty: "Paste the signed grant first.",
  private_key:
    "That looks like a private key, not a signed grant. It was not sent, and it was removed from this page. Never paste your key here.",
  not_a_grant:
    "That is not a signed grant, so nothing was sent. Copy everything that vigilctl printed, from { to }.",
  other_device:
    "That grant is for another device, so nothing was sent. Sign one with the command shown for this request.",
  other_scope:
    "That grant allows something else than this request asks for, so nothing was sent. Sign one with the command shown for this request.",
  expired: "That grant has already expired, so nothing was sent. Sign a new one and paste it right away.",
};

/** The same for a pause, which can come as a file from the page for signing. */
export const PAUSE_PROBLEMS: Record<GrantProblem, string> = {
  ...GRANT_PROBLEMS,
  empty: "Choose the file with the signed pause first, or paste the signed text.",
  private_key:
    "That looks like a private key, not a signed pause. It was not sent, and it was removed from this page. Never paste your key here.",
  not_a_grant:
    "That is not a signed pause, so nothing was sent. Choose the file that you saved after signing, or copy the whole signed text again, from { to }.",
};

/** What to know about a pasted grant before it is sent, or "" if there is nothing to add. */
export function pastedGrantNote(asked: RequestedAccess, pasted: string, nowSecs: number): string {
  const checked = checkGrant(pasted, asked, nowSecs);
  return "problem" in checked || !checked.oneUse
    ? ""
    : `This grant is for one use. ${ONE_USE} After that the device blocks it again, even if the grant has time left.`;
}

export type ApprovalResult = GrantProblem | "failed" | "approved";

export async function approveRequest(
  asked: RequestedAccess,
  pasted: string,
  page: AnswerConsole
): Promise<ApprovalResult> {
  const checked = checkGrant(pasted, asked, Math.floor(Date.now() / 1000));
  if ("problem" in checked) {
    const isPause = readScope(asked.requested_scope)?.type === "pause_filtering";
    page.setStatus((isPause ? PAUSE_PROBLEMS : GRANT_PROBLEMS)[checked.problem], true);
    return checked.problem;
  }
  try {
    await page.request(resolvePath(asked.id), {
      method: "POST",
      body: JSON.stringify({ approve: true, grant_envelope: checked.envelope }),
    });
  } catch (err) {
    page.setStatus((page.explain ?? reportFailure)("approve_request", err), true);
    return "failed";
  }
  await page.reload(
    `${checked.onlyName === null ? `Approved the request for ${askedName(asked.requested_scope)}` : `Approved only ${checked.onlyName}`}${checked.oneUse ? " for one use," : ""} until ${localTime(checked.expiresAt)}. The device gets it at its next check-in`
  );
  return "approved";
}
