// Shows who is there for a person, and gives them a role.

import { reportFailure } from "./failure-messages.js";
import type { KnownUser } from "./publish-rules.js";
import { canModeratorAct, escapeHtml, localTime, namedHtml, roleBadgeHtml, roleLabel } from "./readable.js";

export interface ModeratorsConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

export interface AssignedModerator {
  moderator_id: string;
  display_name: string;
  role: string;
  /** The person invited them, and no primary ally has approved them yet. */
  awaits_approval: boolean;
}

const NO_ID = "Choose a person, and enter the ID of the moderator. It starts with mod_.";

/** What to ask before the role of somebody changes. Null if nothing does. */
function questionAbout(current: AssignedModerator, role: string, person: KnownUser): string | null {
  const { display_name: name } = current;
  if (current.awaits_approval) {
    return `${person.display_name} invited ${name} themselves. Make ${name} ${roleLabel(role)}?\n\n${
      canModeratorAct(role)
        ? `${name} can then change the rules and sign releases. `
        : `${name} then keeps watching, and is not waiting for you any more. `
    }Vigil cannot tell who ${name} is. Approve them only if you have talked to them and know that they are not ${person.display_name} under another email address.`;
  }
  if (current.role === role) return null;
  return `Change ${name} from ${roleLabel(current.role)} to ${roleLabel(role)} for ${person.display_name}?`;
}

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
    page.setStatus(NO_ID, true, person ? "role_moderator" : "role_person");
    return false;
  }
  const current = assigned.find(({ moderator_id }) => moderator_id === id);
  const name = current?.display_name ?? id;
  const question = current && questionAbout(current, role, person);
  if (question && !page.confirm(question)) return false;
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

const WAITING_BADGE = `<span class="badge badge-warn">Waits for approval</span>`;

/** `canApprove` says whether the reader is a primary ally of the person. */
export function moderatorsHtml(assigned: AssignedModerator[], canApprove = false): string {
  return assigned
    .map(({ moderator_id, display_name, role, awaits_approval }) => {
      const named = namedHtml(display_name, moderator_id);
      if (!awaits_approval) return `<div class="card-row"><div>${named}</div>${roleBadgeHtml(role)}</div>`;
      const next = canApprove
        ? `<button type="button" class="btn" data-approve="${escapeHtml(moderator_id)}" aria-label="${escapeHtml(`Choose a role for ${display_name}`)}">Choose a Role</button>`
        : "";
      return `<div class="card-row"><div>${named}<div class="muted">The person invited them. They see the record and get alerts, and can change nothing until a primary ally approves them.</div>${next}</div>${WAITING_BADGE}</div>`;
    })
    .join("");
}

/** Someone's name, and whether they or somebody else wait for the approval of a primary ally. */
export interface WaitingFor {
  display_name: string;
  role: string;
  awaits_approval: boolean;
  others_await_approval: number;
}

/** What to say at the top of the dashboard about allies whom people invited themselves. Empty if nobody waits. */
export function waitingAlliesHtml(users: WaitingFor[]): string {
  return users
    .flatMap(({ display_name, role, awaits_approval, others_await_approval: others }) => {
      const name = escapeHtml(display_name);
      if (awaits_approval) {
        return [`<strong>You can only watch for ${name} so far.</strong> A primary ally has to approve you before you can change anything. ${name} can ask them to.`];
      }
      if (others === 0) return [];
      const who = others === 1 ? "somebody who waits" : `${others} people who wait`;
      const next =
        role === "primary"
          ? "Talk to them first. Then choose a role under Give Someone a Role."
          : "Only a primary ally can approve them.";
      return [`<strong>${name} invited ${who} for approval.</strong> They already see the record. ${next}`];
    })
    .map((text) => `<p>${text}</p>`)
    .join("");
}

/** Someone who helps the person whose page it is. */
export interface OwnAlly {
  display_name: string;
  role: string;
  since_at: number;
  awaits_approval: boolean;
}

/** Someone who is invited, and has no account yet. */
export interface InvitedAlly {
  id: string;
  invited_name: string;
  role: string;
  /** The name of the ally who did. Null if the person did. */
  invited_by: string | null;
  created_at: number;
  expires_at: number;
}

/** Who helps the person now, and who is invited to. */
export function ownAlliesHtml(allies: OwnAlly[] | undefined, invited: InvitedAlly[] | undefined): string {
  if (!allies || !invited) {
    return `<p class="muted">Unknown. Who helps you could not be loaded.</p>`;
  }
  const row = (name: string, badge: string, text: string, action = "") =>
    `<div class="card-row"><div><strong>${escapeHtml(name)}</strong><div class="muted">${escapeHtml(text)}</div>${action}</div>${badge}</div>`;
  const helping = allies.map((ally) =>
    ally.awaits_approval
      ? row(
          ally.display_name,
          WAITING_BADGE,
          `Since ${localTime(ally.since_at)}. You invited them. They see your record and get alerts, and can change nothing until a primary ally approves them.`
        )
      : row(ally.display_name, roleBadgeHtml(ally.role), `Since ${localTime(ally.since_at)}`)
  );
  const waiting = invited.map((one) =>
    row(
      one.invited_name,
      roleBadgeHtml(one.role),
      `Invited by ${one.invited_by ?? "you"} on ${localTime(one.created_at)}, and has not accepted. The invitation ends on ${localTime(one.expires_at)}. They see nothing before they accept.`,
      one.invited_by === null
        ? `<button type="button" class="btn" data-own-invitation="${escapeHtml(one.id)}" data-invited-name="${escapeHtml(one.invited_name)}" aria-label="${escapeHtml(`Take back the invitation for ${one.invited_name}`)}">Take Back</button>`
        : ""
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
      list.innerHTML = moderatorsHtml(loaded, chosen.role === "primary");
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
      setStatus: (message, isError, field) => {
        if (startedIn === session) page.setStatus(message, isError, field);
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
  list.addEventListener("click", (ev) => {
    const pressed = ev.target instanceof Element ? ev.target.closest<HTMLButtonElement>("[data-approve]") : null;
    if (!pressed) return;
    moderator.value = pressed.dataset.approve ?? "";
    role.focus();
    page.setStatus("Their ID is in the form now. Choose what they may do, then press Give This Role");
  });
  return { roleForm, show, showUnavailable, clear, submitRole };
}
