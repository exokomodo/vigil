// An ally has their own account deleted. The page says what others still need the account for, and asks for the password.
// A deletion that ended has one text for every reason, and what can be kept for longer is said to everybody.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type TimeFormat, localDay, localTime } from "./readable.js";

export interface WaitingAccount {
  asked_at: number;
  asked_by: string;
  due_at: number;
}

export interface InTheWay {
  what: string;
  /** Empty if it is about the whole organization, or about somebody whom the ally does not help. */
  user_ids: string[];
}

export interface AccountDeletion {
  waiting: WaitingAccount | null;
  called_off: boolean;
  in_the_way: InTheWay[];
  note: string;
  lawyer_note: string;
}

export interface LeavingAlly {
  display_name: string;
  asked_at: number;
  due_at: number | null;
  deleted_at: number | null;
}

type Request = <T>(path: string, init?: RequestInit) => Promise<T>;

export interface AccountConsole {
  request: Request;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
}

const PATH = "/api/v1/mod/account/deletion";

const IN_THE_WAY: Record<string, string> = {
  still_acts:
    "You can still act for somebody. Another primary moderator has to take over, and then give you the role of a viewer.",
  key_trusted:
    "A device that is not released still trusts your key, or needs it for its release. That device needs other keys first. One that is silent or missing counts too.",
  keys_unknown: "It is not known which keys a device trusts, so it may be yours. The device has to report it first, or be released.",
  keeps_passcode: "You keep a passcode, or somebody wants to hand one to you. Hand it to another ally first.",
  last_ally: "Nobody else who can sign in is left to help. Somebody else has to become an ally first.",
  only_alerts: "Nobody else gets alerts. Another ally has to switch on an alert channel first.",
  hold: "A hold is on, or ended less than 30 days ago.",
};

const NOTHING_ASKED = "Nobody has asked for a deletion.";
export const CALLED_OFF =
  "The last deletion was called off, and your account stays. You or whoever runs the server cancelled it, or others need the account.";
const UNKNOWN = "Not loaded, so it is unknown whether a deletion waits.";

/** What stands in the way, in words, and whom it is about. */
export function obstacleText({ what, user_ids }: InTheWay, nameOf: (userId: string) => string): string {
  const text = Object.hasOwn(IN_THE_WAY, what) ? IN_THE_WAY[what] : "Something that this page does not know stands in the way.";
  return user_ids.length === 0 ? text : `${text} This is about ${user_ids.map(nameOf).join(", ")}.`;
}

/** What the ally reads while the deletion waits. */
export function waitingText(waiting: WaitingAccount, format: TimeFormat = {}): string[] {
  const who = waiting.asked_by === "operator" ? "Whoever runs the server asked for this" : "This was asked for with your password";
  return [
    `Your account is deleted on ${localTime(waiting.due_at, format)} at the earliest.`,
    `${who} on ${localTime(waiting.asked_at, format)}. The people you help and their other allies can see it. You can cancel until then.`,
    "It is called off by itself if somebody needs the account again, for example because you get a role that can act.",
  ];
}

/** One ally who leaves or left. */
export function leavingText(ally: LeavingAlly, format: TimeFormat = {}): string {
  if (ally.deleted_at !== null) {
    return `The account of an ally was deleted on ${localDay(ally.deleted_at, format)}. What they did stays in the record, under the name ${ally.display_name}.`;
  }
  const when = ally.due_at === null ? "at an unknown time" : `on ${localTime(ally.due_at, format)} at the earliest`;
  return `The account of ${ally.display_name} is deleted ${when}. It was asked for on ${localDay(ally.asked_at, format)}. After that their name is gone from the record, and what they did stays.`;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

/** The box with which an ally deletes their own account. */
export function setupDeleteAccount(page: AccountConsole) {
  const box = find<HTMLDetailsElement>("account-deletion-box");
  const status = find<HTMLDivElement>("account-deletion");
  const form = find<HTMLFormElement>("account-delete-form");
  // Read-only, and never sent. It tells a password manager which entry to use.
  const account = find<HTMLInputElement>("account-delete-account");
  const password = find<HTMLInputElement>("account-delete-password");
  const noCase = find<HTMLInputElement>("account-delete-no-case");
  let latest = 0;
  let isBusy = false;
  let nameOf: (userId: string) => string = String;

  function clearForm(): void {
    password.value = "";
    noCase.checked = false;
    form.hidden = true;
  }

  function render(deletion: AccountDeletion): void {
    clearForm();
    const notes = [deletion.note, deletion.lawyer_note].map((note) => textEl("p", note, "muted"));
    if (deletion.waiting !== null) {
      const [when, ...rest] = waitingText(deletion.waiting);
      const actions = textEl("div", "", "actions");
      actions.append(button("Cancel the Deletion", cancel, true));
      status.replaceChildren(textEl("p", when, "banner banner-error"), ...rest.map((line) => textEl("p", line)), actions, ...notes);
      box.open = true;
      return;
    }
    const state = textEl("p", deletion.called_off ? CALLED_OFF : NOTHING_ASKED);
    if (deletion.in_the_way.length > 0) {
      const list = document.createElement("ul");
      list.append(...deletion.in_the_way.map((found) => textEl("li", obstacleText(found, nameOf))));
      status.replaceChildren(state, textEl("p", "Your account cannot be deleted now, because others need it:"), list, ...notes);
      return;
    }
    status.replaceChildren(state, ...notes);
    form.hidden = false;
  }

  /** Load it again, with the names of the people whom the ally helps and the email address of the ally's own account. */
  async function show(names: (userId: string) => string = nameOf, email: string = account.value): Promise<void> {
    const load = ++latest;
    nameOf = names;
    account.value = email;
    try {
      const deletion = await page.request<AccountDeletion>(PATH);
      if (load === latest) render(deletion);
    } catch (err) {
      if (load !== latest) return;
      clearForm();
      status.replaceChildren(textEl("p", reportFailure("account_deletion", err)));
    }
  }

  async function send(path: string, body: object, done: string, action: "ask_account_deletion" | "cancel_account_deletion"): Promise<void> {
    if (isBusy) return;
    isBusy = true;
    const load = ++latest;
    try {
      const deletion = await page.request<AccountDeletion>(path, { method: "POST", body: JSON.stringify(body) });
      if (load === latest) render(deletion);
      page.setStatus(done);
    } catch (err) {
      page.setStatus(reportFailure(action, err), true);
      if (load === latest) await show();
    } finally {
      isBusy = false;
    }
  }

  async function cancel(): Promise<void> {
    await send(`${PATH}/cancel`, {}, "The deletion was called off. Your account stays", "cancel_account_deletion");
  }

  async function ask(): Promise<void> {
    if (!noCase.checked) {
      page.setStatus("If there is a court case or an investigation, or you are not sure, delete nothing and ask a lawyer.", true, "no_court_case");
      return;
    }
    const current = password.value;
    password.value = "";
    await send(
      PATH,
      { current_password: current, no_court_case: true },
      "Asked. The people you help and their other allies can see it now. You can cancel for 14 days",
      "ask_account_deletion"
    );
  }

  function showUnavailable(): void {
    latest++;
    clearForm();
    account.value = "";
    box.open = false;
    nameOf = String;
    status.replaceChildren(textEl("p", UNKNOWN, "muted"));
  }

  return { form, ask, show, showUnavailable };
}

/** The list of allies who leave or left, for another ally or for a person. */
export function setupLeavingAllies(listId: string, action: "mod_leaving_allies" | "user_leaving_allies", request: Request) {
  const list = find<HTMLDivElement>(listId);
  let latest = 0;

  async function show(path: string): Promise<void> {
    const load = ++latest;
    try {
      const { allies } = await request<{ allies: LeavingAlly[] }>(path);
      if (load !== latest) return;
      list.replaceChildren(
        ...(allies.length === 0
          ? [textEl("p", "None.", "muted")]
          : allies.map((ally) => textEl("p", leavingText(ally), ally.deleted_at === null ? "banner banner-error" : "")))
      );
    } catch (err) {
      if (load === latest) list.replaceChildren(textEl("p", reportFailure(action, err), "muted"));
    }
  }

  function showUnavailable(): void {
    latest++;
    list.replaceChildren(textEl("p", "Not loaded, so it is unknown whether an ally leaves.", "muted"));
  }

  return { show, showUnavailable };
}
