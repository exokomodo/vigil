// Invitations for whoever runs the server: makes one and takes it back. Nothing here says who used one.

import { reportFailure } from "./failure-messages.js";
import { localTime } from "./readable.js";

export interface OpenInvitation {
  id: string;
  created_at: number;
  expires_at: number;
}

export interface InvitationsPage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  /** Loads the invitations again. Returns whether that worked. */
  reload: () => Promise<boolean>;
  /** Shows the sign-in form if the failure means that the session has ended. */
  failed: (err: unknown) => void;
}

const PATH = "/api/v1/operator/invitations";

export interface NewInvitation {
  secret: string;
  /** Where people reach the server, or null if it does not know. */
  public_address: string | null;
  expires_at: number;
}

/** Makes an invitation. Its secret is in no later answer. Returns null if none was made. */
export async function invite(organizationId: string, page: InvitationsPage): Promise<NewInvitation | null> {
  const organization = organizationId.trim();
  try {
    return await page.request<NewInvitation>(PATH, {
      method: "POST",
      body: JSON.stringify(organization === "" ? {} : { organization_id: organization }),
    });
  } catch (err) {
    page.failed(err);
    page.setStatus(reportFailure("invite_moderator", err), true);
    return null;
  }
}

/** Returns whether the invitation was taken back. */
export async function takeBack(invitation: OpenInvitation, page: InvitationsPage): Promise<boolean> {
  const made = localTime(invitation.created_at);
  if (!page.confirm(`Take back the invitation from ${made}?\n\nIts link stops working. You can make a new one at any time.`)) {
    return false;
  }
  try {
    await page.request(`${PATH}/${encodeURIComponent(invitation.id)}`, { method: "DELETE" });
  } catch (err) {
    page.failed(err);
    page.setStatus(reportFailure("take_back_invitation", err), true);
    return false;
  }
  // If this fails, it has said so.
  if (await page.reload()) page.setStatus("Took back the invitation. Its link does not work any more");
  return true;
}
