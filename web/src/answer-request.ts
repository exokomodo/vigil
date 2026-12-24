// Sends a moderator's answer to an access request.

import { reportFailure } from "./failure-messages.js";

export interface AccessRequest {
  id: string;
  requested_scope: string;
  user_reason: string;
}

export interface AnswerConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

function resolvePath(id: string): string {
  return `/api/v1/mod/requests/${encodeURIComponent(id)}/resolve`;
}

export function denyQuestion(asked: AccessRequest): string {
  return `Deny this request for ${asked.requested_scope}?\n\n"${asked.user_reason}"\n\nYou cannot undo this. They would have to ask again.`;
}

export async function denyRequest(asked: AccessRequest, page: AnswerConsole): Promise<void> {
  if (!page.confirm(denyQuestion(asked))) return;
  try {
    await page.request(resolvePath(asked.id), {
      method: "POST",
      body: JSON.stringify({ approve: false }),
    });
  } catch (err) {
    page.setStatus(reportFailure("deny_request", err), true);
    return;
  }
  await page.reload(`Denied the request for ${asked.requested_scope}`);
}
