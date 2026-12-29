// Shows who is there for a person, and gives them a role.

import { reportFailure } from "./failure-messages.js";
import type { KnownUser } from "./publish-rules.js";
import { canModeratorAct, escapeHtml, localTime, namedHtml, roleBadgeHtml, roleLabel } from "./readable.js";

export interface ModeratorsConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

export interface AssignedModerator {
  moderator_id: string;
  display_name: string;
  role: string;
}

const NO_ID = "Choose a person, and enter the ID of the moderator. It starts with mod_.";

/** Gives a moderator a role for a person. Asks first if they have another one, because that takes something away. */
export async function giveRole(
  person: KnownUser | undefined,
  moderatorId: string,
  role: string,
  assigned: AssignedModerator[],
  page: ModeratorsConsole
): Promise<boolean> {
  const id = moderatorId.trim();
  if (!person || !/^mod_[A-Za-z0-9_-]+$/.test(id)) {
    page.setStatus(NO_ID, true);
    return false;
  }
  const current = assigned.find(({ moderator_id }) => moderator_id === id);
  const name = current?.display_name ?? id;
  if (
    current &&
    current.role !== role &&
    !page.confirm(
      `Change ${name} from ${roleLabel(current.role)} to ${roleLabel(role)} for ${person.display_name}?`
    )
  ) {
    return false;
  }
  try {
    await page.request("/api/v1/mod/assignments", {
      method: "POST",
      body: JSON.stringify({ moderator_id: id, user_id: person.id, role }),
    });
  } catch (err) {
    page.setStatus(reportFailure("give_role", err), true);
    return false;
  }
  await page.reload(`${name} is now ${roleLabel(role)} for ${person.display_name}`);
  return true;
}

export function moderatorsHtml(assigned: AssignedModerator[]): string {
  return assigned
    .map(
      ({ moderator_id, display_name, role }) =>
        `<div class="card-row"><div>${namedHtml(display_name, moderator_id)}</div>${roleBadgeHtml(role)}</div>`
    )
    .join("");
}

/** Someone who helps the person whose page it is. */
export interface OwnAlly {
  display_name: string;
  role: string;
  since_at: number;
}

/** Someone whom a primary ally invited, and who has no account yet. */
export interface InvitedAlly {
  invited_name: string;
  role: string;
  invited_by: string;
  created_at: number;
  expires_at: number;
}

/** Who helps the person now, and who is invited to. */
export function ownAlliesHtml(allies: OwnAlly[] | undefined, invited: InvitedAlly[] | undefined): string {
  if (!allies || !invited) {
    return `<p class="muted">Unknown. Who helps you could not be loaded.</p>`;
  }
  const row = (name: string, role: string, text: string) =>
    `<div class="card-row"><div><strong>${escapeHtml(name)}</strong><div class="muted">${escapeHtml(text)}</div></div>${roleBadgeHtml(role)}</div>`;
  const helping = allies.map((ally) => row(ally.display_name, ally.role, `Since ${localTime(ally.since_at)}`));
  const waiting = invited.map((one) =>
    row(
      one.invited_name,
      one.role,
      `Invited by ${one.invited_by} on ${localTime(one.created_at)}, and has not accepted. The invitation ends on ${localTime(one.expires_at)}. They see nothing before they accept.`
    )
  );
  return (
    (helping.join("") || `<p class="muted">Nobody is assigned to you as an ally.</p>`) +
    (waiting.length > 0 ? `<h3>Invited to Help You</h3>${waiting.join("")}` : "")
  );
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupModerators(page: ModeratorsConsole) {
  const roleForm = find<HTMLFormElement>("role-form");
  const person = find<HTMLSelectElement>("role-person");
  const moderator = find<HTMLInputElement>("role-moderator");
  const role = find<HTMLSelectElement>("role-choice");
  const roleButton = find<HTMLButtonElement>("role-submit-btn");
  const list = find<HTMLDivElement>("role-list");
  let users: KnownUser[] = [];
  let assigned: AssignedModerator[] = [];
  let moderatorId: string | null = null;
  // Changes with the session, so that an answer to the last one shows nothing in the next.
  let session = 0;
  let latestLoad = 0;

  function clear(): void {
    session++;
    moderatorId = null;
    roleForm.reset();
  }

  function say(text: string): void {
    assigned = [];
    roleButton.disabled = true;
    list.innerHTML = `<p class="muted">${escapeHtml(text)}</p>`;
  }

  /** Loads who is there for the chosen person. A role can be given only once that is known. */
  async function load(): Promise<void> {
    const thisLoad = ++latestLoad;
    const chosen = users.find(({ id }) => id === person.value);
    if (!chosen) {
      say("Add a person first.");
      return;
    }
    say("Loading who is there for this person…");
    try {
      const path = `/api/v1/mod/users/${encodeURIComponent(chosen.id)}/moderators`;
      const loaded = await page.request<AssignedModerator[]>(path);
      if (thisLoad !== latestLoad) return;
      assigned = loaded;
      list.innerHTML = moderatorsHtml(loaded);
      roleButton.disabled = !canModeratorAct(chosen.role);
    } catch (err) {
      const failure = reportFailure("load_moderators", err);
      if (thisLoad === latestLoad) say(failure);
    }
  }

  async function show(signedInId: string, known: KnownUser[]): Promise<void> {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    users = known;
    const previous = person.value;
    const options = users.map(({ id, display_name }) => new Option(display_name, id));
    person.replaceChildren(...(options.length > 0 ? options : [new Option("Add a person first", "")]));
    if (users.some(({ id }) => id === previous)) person.value = previous;
    await load();
  }

  function showUnavailable(): void {
    latestLoad++;
    users = [];
    person.replaceChildren(new Option("Not loaded", ""));
    say("Not loaded, so it is not known who is there for this person.");
  }

  /** The page for one action, which says and loads nothing in a later session. */
  function thisSession(): ModeratorsConsole {
    const startedIn = session;
    return {
      ...page,
      setStatus: (message, isError) => {
        if (startedIn === session) page.setStatus(message, isError);
      },
      reload: async (notice) => {
        if (startedIn === session) await page.reload(notice);
      },
    };
  }

  async function submitRole(): Promise<void> {
    const startedIn = session;
    roleButton.disabled = true;
    const chosen = users.find(({ id }) => id === person.value);
    const given = await giveRole(chosen, moderator.value, role.value, assigned, thisSession());
    if (startedIn !== session) return;
    if (given) moderator.value = "";
    else roleButton.disabled = !canModeratorAct(chosen?.role);
  }

  person.addEventListener("change", () => void load());
  return { roleForm, show, showUnavailable, clear, submitRole };
}
