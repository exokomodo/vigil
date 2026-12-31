// A person has everything about them deleted. The page offers a copy, asks about a court case, and takes a typed word.
// The answer about a court case stays on the page unless it is "no". A deletion that ended has one text for every reason,
// because an ally can be the one who reads this page, and a hold can be one that they may not know of.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type TimeFormat, localDay, localTime } from "./readable.js";

export interface WaitingDeletion {
  asked_at: number;
  asked_by: string;
  due_at: number;
}

export interface Deletion {
  state: string;
  waiting: WaitingDeletion | null;
  deletion_id: string | null;
  /** Null if the server does not know until when copies of the database are kept. */
  copies_until: number | null;
  in_the_way: string[];
  /** From when on the server starts a deletion by itself. Missing from a server that does not do that. */
  ends_by_itself_at?: number | null;
}

export interface DeletedRecord {
  deleted_at: number;
  copies_until: number | null;
}

type Request = <T>(path: string, init?: RequestInit) => Promise<T>;

export interface DeletionConsole {
  /** With the session of the person. */
  request: Request;
  /** Without any session. */
  requestSignedOut: Request;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
}

/** The random ID of a deletion that waits. It is all that is left to ask with once the session is gone. */
const REMEMBERED = "vigil_deletion_id";

/** The random ID of the deletion that was cancelled in this tab. Everybody else sees it as waiting until all were told. */
const CANCELLED = "vigil_cancelled_deletion_id";

const CONFIRM_WORD = "delete";

const IN_THE_WAY: Record<string, string> = {
  device_not_released: "A device is not released. One that is silent or missing counts too. An ally starts its release, and two people sign it.",
  enrollment_open: "A code to set up a new device is still open. It ends by itself.",
  request_waiting: "A request for a release or a change of key holders waits for signatures.",
  hold: "A hold is on, or ended less than 30 days ago. See Holds: Stop Deleting Your Record.",
};

const NOTHING_ASKED = "Nobody has asked for a deletion.";
export const CALLED_OFF =
  "The last deletion was called off. Nothing was deleted, and your record stays. Somebody cancelled it on this page or with a command on the server, or something stood in its way. Vigil never says which, not even here, because somebody else could be reading this page.";
const UNKNOWN = "Not loaded, so it is unknown whether a deletion waits.";
export const JUST_CANCELLED =
  "You cancelled the deletion. Nothing is deleted, and your record stays. Everybody is told soon, usually within minutes. Until then other pages still show it as waiting, and nobody can ask for a new one.";
/** For everybody, because a deletion that was called off is shown as waiting until all were told. */
const SHOWN_UNTIL_TOLD = "If it was called off a moment ago, this page still shows it until everybody was told. That usually takes minutes.";
const WRONG_WORD = `Type the word ${CONFIRM_WORD} first.`;

/** Until when backups can have the data. */
export function copiesText(until: number | null, format: TimeFormat = {}): string {
  return until === null
    ? "Copies of the database can still have your data after that. This server does not know for how long, so ask whoever runs it."
    : `Copies of the database can still have your data until about ${localDay(until, format)}.`;
}

/** What the person reads while a deletion waits. */
export function waitingText({ waiting, copies_until }: Deletion, format: TimeFormat = {}): string[] {
  if (waiting === null) return [UNKNOWN];
  if (waiting.asked_by === "schedule") {
    return [
      `Your record is deleted on ${localTime(waiting.due_at, format)} at the earliest.`,
      `The server started this by itself on ${localTime(waiting.asked_at, format)}, because your last device was released a year ago or more. All your allies can see it when they sign in, and those who have alerts switched on get a message. You need not do anything. If you cancel it, your record stays for another year.`,
      copiesText(copies_until, format),
      SHOWN_UNTIL_TOLD,
    ];
  }
  const who = waiting.asked_by === "operator" ? "Whoever runs the server asked for this" : "This was asked for on this page";
  return [
    `Your record is deleted on ${localTime(waiting.due_at, format)} at the earliest.`,
    `${who} on ${localTime(waiting.asked_at, format)}. All your allies can see it when they sign in, and those who have alerts switched on get a message. Until then you can cancel it here. A new device ends it too, and so does a hold.`,
    copiesText(copies_until, format),
    "If you did not expect this, cancel it. Your allies make your sign-in codes, so one of them could have done it in your name.",
    SHOWN_UNTIL_TOLD,
  ];
}

/** Says that a record ends without anybody asking, or nothing if there is no date. */
export function endsText(at: number | null | undefined, whose: string, format: TimeFormat = {}): string[] {
  if (at === null || at === undefined) return [];
  return [
    `If nobody asks and no device is set up, the server starts the deletion of ${whose} by itself on ${localDay(at, format)} at the earliest. Everybody is told then, and it takes 14 more days. It does not start while something that everybody may see stands in the way, such as a hold of an ally.`,
  ];
}

/** What the page says once the record is gone, and the session with it. */
export function deletedText({ deleted_at, copies_until }: DeletedRecord, format: TimeFormat = {}): string {
  return `Your record was deleted on ${localDay(deleted_at, format)}, and your session ended with it. Nobody can sign in as you any more. ${copiesText(copies_until, format)} Messages that were sent and files that somebody saved are not deleted.`;
}

/** What stands in the way, in words. */
export function obstacleText(name: string): string {
  return Object.hasOwn(IN_THE_WAY, name) ? IN_THE_WAY[name] : "Something that this page does not know stands in the way.";
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

/** Forget the deletion in this browser. For signing out, so that the next person sees nothing of it. */
export function forgetDeletion(): void {
  sessionStorage.removeItem(CANCELLED);
  localStorage.removeItem(REMEMBERED);
}

/** The card of the person. */
export function setupDeleteRecord(page: DeletionConsole) {
  const status = find<HTMLDivElement>("user-deletion");
  const start = find<HTMLButtonElement>("user-delete-btn");
  const flow = find<HTMLDivElement>("user-delete-flow");
  const form = find<HTMLFormElement>("user-delete-form");
  const typed = find<HTMLInputElement>("user-delete-word");
  let latest = 0;
  let userId = "";
  let inTheWay: string[] = [];
  let isBusy = false;

  const pathOf = (user: string): string => `/api/v1/user/${encodeURIComponent(user)}/deletion`;

  function closeFlow(): void {
    form.reset();
    form.hidden = true;
    flow.replaceChildren();
  }

  function say(...lines: string[]): void {
    status.replaceChildren(...lines.map((line) => textEl("p", line)));
  }

  function render(deletion: Deletion): void {
    closeFlow();
    inTheWay = deletion.in_the_way;
    const isWaiting = deletion.waiting !== null;
    if (isWaiting && deletion.deletion_id !== null && deletion.deletion_id === sessionStorage.getItem(CANCELLED)) {
      showCancelled();
      return;
    }
    start.hidden = isWaiting;
    start.disabled = false;
    if (isWaiting) {
      if (deletion.deletion_id !== null) localStorage.setItem(REMEMBERED, deletion.deletion_id);
      const [when, ...rest] = waitingText(deletion);
      const actions = textEl("div", "", "actions");
      actions.append(button(deletion.waiting?.asked_by === "schedule" ? "Keep It for Another Year" : "Cancel the Deletion", cancel, true));
      status.replaceChildren(textEl("p", when, "banner banner-error"), ...rest.map((line) => textEl("p", line)), actions);
      return;
    }
    forgetDeletion();
    say(deletion.state === "called_off" ? CALLED_OFF : NOTHING_ASKED, ...endsText(deletion.ends_by_itself_at, "your record"));
  }

  /** For the tab in which it was cancelled, also after a reload. */
  function showCancelled(): void {
    closeFlow();
    start.hidden = true;
    localStorage.removeItem(REMEMBERED);
    say(JUST_CANCELLED);
  }

  async function show(user: string): Promise<void> {
    const load = ++latest;
    if (user !== userId) closeFlow();
    userId = user;
    start.disabled = true;
    say("Loading…");
    try {
      const deletion = await page.request<Deletion>(pathOf(user));
      if (load === latest) render(deletion);
    } catch (err) {
      if (load === latest && userId !== "") say(reportFailure("user_deletion", err));
    }
  }

  async function send(
    path: string,
    body: object,
    done: string,
    action: "ask_deletion" | "cancel_deletion",
    showAnswer: (deletion: Deletion) => void = render
  ): Promise<void> {
    if (userId === "" || isBusy) return;
    isBusy = true;
    const load = ++latest;
    try {
      const deletion = await page.request<Deletion>(`${pathOf(userId)}${path}`, { method: "POST", body: JSON.stringify(body) });
      if (load === latest) showAnswer(deletion);
      page.setStatus(done);
    } catch (err) {
      page.setStatus(reportFailure(action, err), true);
      // Something may be in the way by now, or the deletion may be over.
      if (userId !== "") await show(userId);
    } finally {
      isBusy = false;
    }
  }

  async function cancel(): Promise<void> {
    const id = localStorage.getItem(REMEMBERED);
    await send(
      "/cancel",
      {},
      "The deletion was called off. Nothing was deleted, and your allies who have alerts switched on get a message soon",
      "cancel_deletion",
      () => {
        if (id !== null) sessionStorage.setItem(CANCELLED, id);
        showCancelled();
      }
    );
  }

  function showStep(...content: HTMLElement[]): void {
    form.hidden = true;
    flow.replaceChildren(...content);
    flow.focus();
  }

  function stopButton(): HTMLButtonElement {
    return button("Do Not Delete", () => {
      closeFlow();
      start.focus();
    });
  }

  function actionRow(...buttons: HTMLButtonElement[]): HTMLElement {
    const row = textEl("div", "", "actions");
    row.append(...buttons);
    return row;
  }

  function offerCopy(): void {
    if (inTheWay.length > 0) {
      const list = document.createElement("ul");
      list.append(...inTheWay.map((name) => textEl("li", obstacleText(name))));
      showStep(textEl("p", "Your record cannot be deleted now:"), list, actionRow(stopButton()));
      return;
    }
    showStep(
      textEl("h3", "1. Save a Copy First"),
      textEl("p", "Nobody can get your record back after this. A copy is the only thing that you can keep."),
      actionRow(
        button("Go to the Copy", () => find<HTMLButtonElement>("user-copy-btn").focus(), true),
        button("Go On", askAboutCase),
        stopButton()
      )
    );
  }

  function askAboutCase(): void {
    showStep(
      textEl("h3", "2. Court Case or Investigation"),
      textEl(
        "p",
        "Is there a court case or an investigation that this record could matter for, or do you expect one? Deleting it could then be an offence, or take away your own proof."
      ),
      textEl("p", "Your answer stays on this page. It is not sent or stored.", "muted"),
      actionRow(button("Yes", offerHold), button("I Am Not Sure", offerHold), button("No", askForWord), stopButton())
    );
  }

  /** "Yes" and "not sure". Nothing is sent. */
  function offerHold(): void {
    showStep(
      textEl("h3", "Do Not Delete Now"),
      textEl(
        "p",
        "Nothing was asked for, sent or stored. Ask a lawyer first. You can set a hold of your own, which keeps everything until you end it. Your allies are not told of it."
      ),
      actionRow(
        button(
          "Go to the Hold",
          () => {
            closeFlow();
            const kind = find<HTMLSelectElement>("user-hold-kind");
            kind.value = "case";
            kind.focus();
          },
          true
        ),
        stopButton()
      )
    );
  }

  function askForWord(): void {
    showStep(
      textEl("h3", "3. Confirm"),
      textEl(
        "p",
        "All your allies can then see this and the date, and those who have alerts switched on get a message at once. Your record is deleted after 14 days in which the server runs, with everything in it: devices, silent periods, check-ins, rules, reviews and your sign-in. You can cancel until then."
      ),
      textEl(
        "p",
        "If a hold is on, also one that you set yourself or one that nobody may tell you about, the deletion is called off, and nobody is told why."
      )
    );
    form.hidden = false;
    typed.focus();
  }

  async function confirm(): Promise<void> {
    if (typed.value.trim().toLowerCase() !== CONFIRM_WORD) {
      page.setStatus(WRONG_WORD, true, "confirm_word");
      return;
    }
    await send(
      "",
      { confirm: CONFIRM_WORD, no_court_case: true },
      "Asked. Your allies can see it now. You can cancel for 14 days",
      "ask_deletion"
    );
  }

  start.addEventListener("click", offerCopy);
  find<HTMLButtonElement>("user-delete-stop").addEventListener("click", () => {
    closeFlow();
    start.focus();
  });

  /** Nobody is signed in, or nothing could be loaded. If the record was deleted meanwhile, say so. */
  async function showUnavailable(): Promise<void> {
    const load = ++latest;
    userId = "";
    closeFlow();
    start.hidden = false;
    start.disabled = true;
    say(UNKNOWN);
    const id = localStorage.getItem(REMEMBERED);
    if (id === null) return;
    try {
      const deleted = await page.requestSignedOut<DeletedRecord>(`/api/v1/deleted-records/${encodeURIComponent(id)}`);
      if (load !== latest) return;
      const text = deletedText(deleted);
      start.hidden = true;
      say(text);
      page.setStatus(text);
      forgetDeletion();
    } catch {
      // It was not deleted, or the server does not answer. The text above is true for both.
    }
  }

  return { form, confirm, show, showUnavailable };
}

const NONE_WAITS = "No deletion waits. You cannot ask for one. Only the person or whoever runs the server can.";
const SELECT_FIRST = "Select a protected user to see whether a deletion waits.";
const MOD_UNKNOWN = "Not loaded, so it is unknown whether a deletion waits.";

/** What an ally reads about a deletion that waits. */
export function allyText(waiting: WaitingDeletion | null, format: TimeFormat = {}): string {
  if (waiting === null) return NONE_WAITS;
  if (waiting.asked_by === "schedule") {
    return `The server started the deletion of this record by itself on ${localTime(waiting.asked_at, format)}, because the last device was released a year ago or more. It is deleted on ${localTime(waiting.due_at, format)} at the earliest. Until then you can read it, and the person can keep it for another year. ${SHOWN_UNTIL_TOLD}`;
  }
  const who = waiting.asked_by === "operator" ? "Whoever runs the server" : "Somebody on this person's page";
  return `${who} asked for the deletion of this record on ${localTime(waiting.asked_at, format)}. It is deleted on ${localTime(waiting.due_at, format)} at the earliest. Until then you can read it. If you did not expect this, talk to the person. ${SHOWN_UNTIL_TOLD}`;
}

/** All that a former ally learns about a record that is gone. */
export function formerText(deletedAt: number, format: TimeFormat = {}): string {
  return `A record that you had access to was deleted on ${localDay(deletedAt, format)}.`;
}

/** The card of a moderator. */
export function setupModeratorDeletions(request: Request) {
  const status = find<HTMLDivElement>("mod-deletion");
  const former = find<HTMLDivElement>("mod-deleted-records");
  let latest = 0;

  function say(text: string, className = "muted", ...more: string[]): void {
    status.replaceChildren(textEl("p", text, className), ...more.map((line) => textEl("p", line, "muted")));
  }

  async function show(user: string): Promise<void> {
    const load = ++latest;
    if (!user) {
      say(SELECT_FIRST);
      return;
    }
    say("Loading…");
    try {
      const { waiting, ends_by_itself_at } = await request<Pick<Deletion, "waiting" | "ends_by_itself_at">>(
        `/api/v1/mod/users/${encodeURIComponent(user)}/deletion`
      );
      if (load === latest) {
        say(allyText(waiting), waiting === null ? "muted" : "banner banner-error", ...endsText(ends_by_itself_at, "this record"));
      }
    } catch (err) {
      if (load === latest) say(reportFailure("mod_deletion", err));
    }
  }

  async function showFormer(): Promise<void> {
    try {
      const { deleted_at } = await request<{ deleted_at: number[] }>("/api/v1/mod/deleted-records");
      former.replaceChildren(
        ...(deleted_at.length === 0
          ? [textEl("p", "None.", "muted")]
          : deleted_at.map((at) => textEl("p", formerText(at))))
      );
    } catch (err) {
      former.replaceChildren(textEl("p", reportFailure("mod_deleted_records", err), "muted"));
    }
  }

  function showUnavailable(): void {
    latest++;
    say(MOD_UNKNOWN);
    former.replaceChildren(textEl("p", "Not loaded, so it is unknown whether there are any.", "muted"));
  }

  return { show, showFormer, showUnavailable, selectFirst: () => void show("") };
}
