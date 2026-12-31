// Holds, which stop the deletion of one person's record. Everybody concerned sees the same list, and it never says that
// there is no other hold: index.html says why. A hold that the person set is in no list. It opens only with its code,
// because an ally makes the codes that a person signs in with.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type TimeFormat, localTime } from "./readable.js";

export interface Hold {
  id: string;
  kind: string;
  set_by: string;
  moderator_name: string | null;
  set_at: number;
  ends_at: number | null;
  ended_at: number | null;
  /** Because of this hold, nothing is deleted before this time. */
  kept_until: number | null;
  renewals_left: number | null;
  confirmed_at: number;
  needs_an_answer: boolean;
  is_own: boolean;
}

interface HoldList {
  holds: Hold[];
}

interface PrivateHold {
  /** Only in the answer to setting it. */
  code?: string;
  hold: Hold;
}

export interface HoldConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  confirm: (question: string) => boolean;
}

const KINDS: Record<string, string> = { precaution: "As a precaution", case: "For a court case or an investigation" };

const NONE_LISTED = "No hold is listed. That is not a promise that there is none.";
const SELECT_FIRST = "Select a protected user to see the holds on their record.";
const UNKNOWN = "Not loaded, so it is unknown which holds there are.";
const SIGN_IN_FIRST = "Sign in first.";
const CODE_MISSING = "Write the code of the hold first.";

function setter(hold: Hold): string {
  switch (hold.set_by) {
    case "ally":
      return hold.is_own ? "you" : (hold.moderator_name ?? "an ally");
    case "operator":
      return "whoever runs the server";
    case "person":
      return "you";
    default:
      return "somebody that this page does not know";
  }
}

function renewalsText(left: number | null): string {
  if (left === null || left <= 0) return "It cannot be renewed any more.";
  return left === 1 ? "It can be renewed once more." : `It can be renewed ${left} more times.`;
}

/** The heading and the sentences for one hold. */
export function holdText(hold: Hold, format: TimeFormat = {}): { heading: string; lines: string[] } {
  const time = (at: number): string => localTime(at, format);
  const heading = Object.hasOwn(KINDS, hold.kind) ? KINDS[hold.kind] : "For a reason that this page does not know";
  const lines = [`Set by ${setter(hold)} on ${time(hold.set_at)}.`];
  if (hold.ended_at !== null) {
    lines.push(`It ended on ${time(hold.ended_at)}.`);
    lines.push(
      hold.kept_until === null
        ? "Until when it keeps the record is unknown."
        : `Because of it, nothing is deleted before ${time(hold.kept_until)}.`
    );
  } else if (hold.ends_at !== null) {
    lines.push(`It ends on ${time(hold.ends_at)}. ${renewalsText(hold.renewals_left)}`);
  } else {
    lines.push("It has no end date.");
    if (hold.needs_an_answer) {
      lines.push("Nobody said for 90 days that it is still needed. It stays all the same.");
    }
  }
  return { heading, lines };
}

type HoldAction = "renew" | "still_needed" | "end";

/** What somebody can do with a hold of their own. */
export function actionsOf(hold: Hold): HoldAction[] {
  if (!hold.is_own || hold.ended_at !== null) return [];
  if (hold.ends_at === null) return ["still_needed", "end"];
  return (hold.renewals_left ?? 0) > 0 ? ["renew", "end"] : ["end"];
}

const ACTION_LABELS: Record<HoldAction, string> = {
  renew: "Renew for 90 Days",
  still_needed: "It Is Still Needed",
  end: "End This Hold",
};

const DONE: Record<HoldAction, string> = {
  renew: "Hold renewed for 90 days",
  still_needed: "Saved. The hold stays, and the next question comes in 90 days",
  end: "Hold ended. Because of it, nothing is deleted for 30 more days",
};

const END_QUESTION =
  "End this hold? If there is a court case or an investigation, ask a lawyer first. An ended hold cannot be started again.";

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function row(hold: Hold, act?: (action: HoldAction) => Promise<void>): HTMLElement {
  const { heading, lines } = holdText(hold);
  const box = textEl("div", "", "card-row");
  const text = document.createElement("div");
  text.append(textEl("strong", heading), ...lines.map((line) => textEl("div", line)));
  box.append(text);
  const actions = act ? actionsOf(hold) : [];
  if (act && actions.length > 0) {
    const buttons = textEl("div", "", "actions");
    buttons.append(...actions.map((action) => button(ACTION_LABELS[action], () => act(action))));
    box.append(buttons);
  }
  return box;
}

function rows(holds: Hold[], act?: (hold: Hold, action: HoldAction) => Promise<void>): HTMLElement[] {
  if (holds.length === 0) return [textEl("p", NONE_LISTED, "muted")];
  return holds.map((hold) => row(hold, act && ((action) => act(hold, action))));
}

/** The card of a moderator, for the user selected in the console. */
export function setupModeratorHolds(page: HoldConsole) {
  const list = find<HTMLDivElement>("mod-holds");
  const set = find<HTMLButtonElement>("mod-hold-set");
  let latest = 0;
  let userId = "";
  let mayAct = false;

  const pathOf = (user: string): string => `/api/v1/mod/users/${encodeURIComponent(user)}/holds`;

  function say(text: string): void {
    set.disabled = true;
    list.replaceChildren(textEl("p", text, "muted"));
  }

  function render({ holds }: HoldList): void {
    set.disabled = !mayAct;
    list.replaceChildren(...rows(holds, mayAct ? change : undefined));
  }

  async function show(user: string, canAct: boolean): Promise<void> {
    const load = ++latest;
    userId = user;
    mayAct = canAct;
    if (!user) {
      say(SELECT_FIRST);
      return;
    }
    say("Loading the holds…");
    try {
      const loaded = await page.request<HoldList>(pathOf(user));
      if (load === latest) render(loaded);
    } catch (err) {
      if (load === latest) say(reportFailure("mod_holds", err));
    }
  }

  async function send(path: string, done: string): Promise<void> {
    const load = ++latest;
    try {
      const loaded = await page.request<HoldList>(path, { method: "POST" });
      page.setStatus(done);
      if (load === latest) render(loaded);
    } catch (err) {
      page.setStatus(reportFailure("mod_change_hold", err), true);
    }
  }

  async function change(hold: Hold, action: HoldAction): Promise<void> {
    if (action === "end" && !page.confirm(END_QUESTION)) return;
    await send(`${pathOf(userId)}/${encodeURIComponent(hold.id)}/${action}`, DONE[action]);
  }

  set.addEventListener("click", () => {
    if (!userId || set.disabled) return;
    set.disabled = true;
    void send(pathOf(userId), "Hold set for 90 days. The person sees it on their page, and all allies get an alert").finally(() => {
      set.disabled = !mayAct;
    });
  });

  function showUnavailable(why = UNKNOWN): void {
    latest++;
    userId = "";
    say(why);
  }

  return { show, showUnavailable, selectFirst: () => showUnavailable(SELECT_FIRST) };
}

/** The card of the person. */
export function setupOwnHolds(page: HoldConsole) {
  const list = find<HTMLDivElement>("user-holds");
  const setForm = find<HTMLFormElement>("user-hold-form");
  const kind = find<HTMLSelectElement>("user-hold-kind");
  const openForm = find<HTMLFormElement>("user-hold-open-form");
  const typed = find<HTMLInputElement>("user-hold-code");
  const result = find<HTMLDivElement>("user-hold-result");
  let latest = 0;
  let userId = "";
  let isBusy = false;

  const pathOf = (user: string): string => `/api/v1/user/${encodeURIComponent(user)}/holds`;

  function say(text: string): void {
    list.replaceChildren(textEl("p", text, "muted"));
  }

  /** Nothing about a private hold stays on the page for the next person who signs in. */
  function forget(): void {
    typed.value = "";
    result.replaceChildren();
  }

  async function show(user: string): Promise<void> {
    const load = ++latest;
    if (user !== userId) forget();
    userId = user;
    say("Loading the holds…");
    try {
      const { holds } = await page.request<HoldList>(pathOf(user));
      if (load === latest) list.replaceChildren(...rows(holds));
    } catch (err) {
      if (load === latest) say(reportFailure("user_holds", err));
    }
  }

  function showHold({ hold }: PrivateHold, code: string): void {
    result.replaceChildren(row(hold, (action) => change(code, action)));
  }

  async function post(path: string, body: object, then: (answer: PrivateHold) => void, action: "user_set_hold" | "user_private_hold"): Promise<void> {
    if (!userId) {
      page.setStatus(SIGN_IN_FIRST, true);
      return;
    }
    // Two holds from two clicks would each have a code.
    if (isBusy) return;
    isBusy = true;
    const user = userId;
    try {
      const answer = await page.request<PrivateHold>(`${pathOf(user)}${path}`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      if (user === userId) then(answer);
    } catch (err) {
      page.setStatus(reportFailure(action, err), true);
    } finally {
      isBusy = false;
    }
  }

  async function change(code: string, action: HoldAction): Promise<void> {
    if (action === "end" && !page.confirm(END_QUESTION)) return;
    const done = (answer: PrivateHold): void => {
      showHold(answer, code);
      page.setStatus(DONE[action]);
    };
    await post("/private", { code, action }, done, "user_private_hold");
  }

  async function set(): Promise<void> {
    await post("", { kind: kind.value }, (answer) => {
      const code = answer.code ?? "";
      showHold(answer, code);
      const shown = textEl("p", "Code: ", "code-result");
      shown.append(textEl("code", code));
      result.prepend(
        textEl("p", "This is the code of your hold. It is shown only now. Write it down where no ally finds it:"),
        shown,
        textEl("p", "You get no notice before it ends, so write down the day too. Close this page when you are done.")
      );
      page.setStatus("Hold set. Write down its code now");
    }, "user_set_hold");
  }

  async function open(): Promise<void> {
    const code = typed.value.trim();
    if (!code) {
      page.setStatus(CODE_MISSING, true, "hold_code");
      return;
    }
    await post("/private", { code, action: "show" }, (answer) => {
      typed.value = "";
      showHold(answer, code);
      page.setStatus("Hold opened");
    }, "user_private_hold");
  }

  function showUnavailable(): void {
    latest++;
    userId = "";
    forget();
    say(UNKNOWN);
  }

  return { setForm, openForm, set, open, show, showUnavailable };
}
