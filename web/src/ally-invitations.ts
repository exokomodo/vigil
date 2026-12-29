// Invitations from a primary ally: makes the link for somebody who is to help one person, and takes it back.

import { invitationLink } from "./accept-invitation.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import type { NewInvitation } from "./operator-invitations.js";
import type { KnownUser } from "./publish-rules.js";
import { localTime, roleLabel } from "./readable.js";

export interface AllyInvitation {
  id: string;
  invited_name: string;
  role: string;
  /** The name of the ally who made it. */
  invited_by: string;
  created_at: number;
  expires_at: number;
}

export interface AllyInvitationsConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
}

function pathOf(personId: string): string {
  return `/api/v1/mod/users/${encodeURIComponent(personId)}/invitations`;
}

/** Makes an invitation. Its secret is in no later answer. Returns null if none was made. */
export async function inviteAlly(
  person: KnownUser | undefined,
  name: string,
  role: string,
  page: AllyInvitationsConsole
): Promise<NewInvitation | null> {
  const invitedName = name.trim();
  if (!person || invitedName === "") {
    page.setStatus("Choose for whom the invitation is, and enter the name of the one you invite.", true);
    return null;
  }
  try {
    return await page.request<NewInvitation>(pathOf(person.id), {
      method: "POST",
      body: JSON.stringify({ invited_name: invitedName, role }),
    });
  } catch (err) {
    page.setStatus(reportFailure("invite_ally", err), true);
    return null;
  }
}

/** Returns whether the invitation was taken back. */
export async function takeBackAlly(
  personId: string,
  invitation: AllyInvitation,
  page: AllyInvitationsConsole
): Promise<boolean> {
  const question = `Take back the invitation for ${invitation.invited_name}?\n\nThe link stops working. You can make a new one at any time.`;
  if (!page.confirm(question)) return false;
  try {
    await page.request(`${pathOf(personId)}/${encodeURIComponent(invitation.id)}`, { method: "DELETE" });
  } catch (err) {
    page.setStatus(reportFailure("take_back_ally_invitation", err), true);
    return false;
  }
  page.setStatus(`Took back the invitation for ${invitation.invited_name}. The link does not work any more`);
  return true;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupAllyInvitations(page: AllyInvitationsConsole) {
  const inviteForm = find<HTMLFormElement>("invite-ally-form");
  const person = find<HTMLSelectElement>("invite-ally-person");
  const name = find<HTMLInputElement>("invite-ally-name");
  const role = find<HTMLSelectElement>("invite-ally-role");
  const submit = find<HTMLButtonElement>("invite-ally-submit-btn");
  const made = find<HTMLDivElement>("invited-ally");
  const link = find<HTMLElement>("invited-ally-link");
  const list = find<HTMLDivElement>("ally-invitations");
  let users: KnownUser[] = [];
  let moderatorId: string | null = null;
  // Changes with the session, so that an answer to the last one shows nothing in the next.
  let session = 0;
  let latestLoad = 0;

  function forgetLink(): void {
    made.hidden = true;
    link.textContent = "";
  }

  function clear(): void {
    session++;
    latestLoad++;
    moderatorId = null;
    inviteForm.reset();
    forgetLink();
  }

  function say(text: string): void {
    list.replaceChildren(textEl("p", text, "muted"));
  }

  function row(personId: string, invitation: AllyInvitation): HTMLElement {
    const line = textEl("div", "", "card-row held-row");
    const who = document.createElement("div");
    who.append(
      textEl("strong", invitation.invited_name),
      textEl(
        "div",
        `${roleLabel(invitation.role)}. Invited by ${invitation.invited_by}. Works until ${localTime(invitation.expires_at)}`,
        "muted"
      )
    );
    const end = button("Take Back", async () => {
      const startedIn = session;
      const taken = await takeBackAlly(personId, invitation, thisSession());
      if (!taken || startedIn !== session) return;
      // The link on the page may be the one that stopped working.
      forgetLink();
      await load();
    });
    end.setAttribute("aria-label", `Take back the invitation for ${invitation.invited_name}`);
    const actions = textEl("div", "", "actions");
    actions.append(end);
    line.append(who, actions);
    return line;
  }

  async function load(): Promise<void> {
    const thisLoad = ++latestLoad;
    const personId = person.value;
    submit.disabled = personId === "";
    if (personId === "") {
      say("You can invite somebody once you are the primary ally of a person.");
      return;
    }
    say("Loading the open invitations…");
    try {
      const { invitations } = await page.request<{ invitations: AllyInvitation[] }>(pathOf(personId));
      if (thisLoad !== latestLoad) return;
      if (invitations.length === 0) say("There is no open invitation for this person.");
      else list.replaceChildren(...invitations.map((invitation) => row(personId, invitation)));
    } catch (err) {
      const failure = reportFailure("load_ally_invitations", err);
      if (thisLoad === latestLoad) say(failure);
    }
  }

  async function show(signedInId: string, known: KnownUser[]): Promise<void> {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    users = known.filter((user) => user.role === "primary");
    const previous = person.value;
    const options = users.map(({ id, display_name }) => new Option(display_name, id));
    person.replaceChildren(
      ...(options.length > 0 ? options : [new Option("You are nobody's primary ally", "")])
    );
    if (users.some(({ id }) => id === previous)) person.value = previous;
    if (person.value !== previous) forgetLink();
    await load();
  }

  function showUnavailable(): void {
    latestLoad++;
    users = [];
    person.replaceChildren(new Option("Not loaded", ""));
    submit.disabled = true;
    say("Not loaded, so it is not known which invitations are open.");
  }

  /** The page for one action, which says nothing in a later session. */
  function thisSession(): AllyInvitationsConsole {
    const startedIn = session;
    return {
      ...page,
      setStatus: (message, isError) => {
        if (startedIn === session) page.setStatus(message, isError);
      },
    };
  }

  // The link is shown once. The server has only a hash of its secret.
  async function submitInvitation(): Promise<void> {
    const startedIn = session;
    forgetLink();
    submit.disabled = true;
    const chosen = users.find(({ id }) => id === person.value);
    const invitedName = name.value.trim();
    const invited = await inviteAlly(chosen, invitedName, role.value, thisSession());
    if (startedIn !== session) return;
    submit.disabled = person.value === "";
    if (!chosen || invited === null) return;
    link.textContent = invitationLink(invited.public_address ?? location.origin, invited.secret);
    find<HTMLSpanElement>("invited-ally-names").textContent = `${invitedName}, to help ${chosen.display_name}`;
    find<HTMLSpanElement>("invited-ally-until").textContent = localTime(invited.expires_at);
    made.hidden = false;
    name.value = "";
    page.setStatus(`Made an invitation for ${invitedName}. The link is below the form`);
    await load();
  }

  person.addEventListener("change", () => {
    forgetLink();
    void load();
  });
  return { inviteForm, show, showUnavailable, clear, submitInvitation };
}
