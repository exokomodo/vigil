// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Populates `blocked.html` with block metadata via textContent (XSS-safe).

import { readAllyAnswer, wordsForPress, wordsForStatus, type AllyQuestion, type AllyReply, type AllyWords } from "./ask-ally.js";
import {
  isApproved,
  LOOK_AGAIN_MS,
  MAX_REASON_LENGTH,
  mayChange,
  NOT_TOLD,
  readSiteAnswer,
  REASON_MISSING,
  siteInWords,
  siteWordsForPress,
  siteWordsForStatus,
  STILL_BLOCKED,
  usableReason,
  type SiteReply,
} from "./ask-site.js";
import { enginesIn } from "./engines.js";
import { FINDING_OUT, recognisedIn, reportWords } from "./findings.js";
import { ANY_COUNTRY, helpFor } from "./help.js";
import { kindWords, pagePrompt, timeLeft, type KindWords, type PagePrompt } from "./kind-words.js";
import { describeReason, describeRule, isWarning, whatToDo } from "./reason.js";

declare const chrome: { runtime?: { sendMessage(message: { type: string; question?: AllyQuestion; reason?: string }): Promise<unknown> } };

/** Something that moves under the pointer as the button appears is not meant for it. */
const NEW_BUTTON_MS = 500;
/** How soon the page looks what the ally answered after a new request. */
const FIRST_LOOK_MS = 2_000;

/** Whether this stands for a part of a page that stays. */
const isFrame = window !== window.top;
const params = new URLSearchParams(window.location.search);
const helpEl = document.getElementById("blocked-help");
const helpListEl = document.getElementById("blocked-help-places");
const enginesEl = document.getElementById("blocked-engines");
const engineListEl = document.getElementById("blocked-engines-list");

/** Writes `text` in the element, or hides it if there is none. */
function say(id: string, text: string | null): void {
  const place = document.getElementById(id);
  if (!place) return;
  place.textContent = text;
  place.hidden = text === null;
}

const blockReason = params.get("reason");
say("blocked-host", params.get("host") || "unknown");
say("blocked-reason", describeReason(blockReason));
say("blocked-rule", describeRule(blockReason, params.get("detail")) ?? "unknown");
say("blocked-detail", params.get("detail") || "blocked");
say("blocked-exception", whatToDo(blockReason));
document.documentElement.classList.toggle("warning", isWarning(blockReason));

function linkTo({ name, url }: { name: string; url: string }): HTMLAnchorElement {
  const link = document.createElement("a");
  link.href = url;
  link.textContent = name;
  // The block page may be in an embedded frame, where such a site may refuse to open.
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  return link;
}

/** Shows `section` with `items` in its list, if there are any. */
function showList(section: HTMLElement | null, list: HTMLElement | null, items: (string | Node)[][]): void {
  if (!section || !list || items.length === 0) {
    return;
  }
  for (const parts of items) {
    const item = document.createElement("li");
    item.append(...parts);
    list.append(item);
  }
  section.hidden = false;
}

const places = blockReason === "policy_unreadable" ? [ANY_COUNTRY] : helpFor(blockReason, params.get("detail"));
showList(
  helpEl,
  helpListEl,
  places.map((place) => [linkTo(place), `: ${place.about}`]),
);
showList(
  enginesEl,
  engineListEl,
  enginesIn(params.get("engines")).map((engine) => [linkTo(engine)]),
);
// A page can embed such a part without the reader opening it, so the frame says which website it was and why.
const shown = isFrame && blockReason === "adult_label" ? null : pagePrompt(params);
const words = shown && kindWords(params);
if (isFrame) {
  showInFrame(words !== null);
}
if (words) {
  showKindly(words);
}
// A frame without kind words stays as small as other blocked parts of a page.
if (shown && (words || !isFrame)) {
  showPrompt(shown);
}
if (blockReason === "not_listed") {
  void offerSite();
}
void showReport();
document.getElementById("go-back")?.addEventListener("click", () => void goBack());

/**
 * Leaves out "Go back", which would take the whole tab out of the page around the frame. Unless the page has kind words,
 * only which website was blocked and why stays, because a frame can be small.
 */
function showInFrame(isKind: boolean): void {
  document.documentElement.classList.add("frame");
  document.getElementById("blocked-actions")?.setAttribute("hidden", "");
  if (isKind) return;
  document.title = "Vigil blocked this part of the page";
  say("blocked-title", document.title);
  for (const id of ["blocked-help", "blocked-engines", "blocked-exception", "blocked-intro", "blocked-details"]) {
    document.getElementById(id)?.setAttribute("hidden", "");
  }
  const host = document.createElement("p");
  host.textContent = `Website: ${params.get("host") || "unknown"}`;
  document.getElementById("blocked-reason")?.after(host);
}

/**
 * Goes to what the tab showed before the blocked page. The history of the tab often has the blocked page in between,
 * which would lead here again, so the background script opens the page before it.
 */
async function goBack(): Promise<void> {
  try {
    if ((await chrome.runtime?.sendMessage({ type: "vigil:go_back" })) === true) return;
  } catch {
    // The background script did not answer.
  }
  window.history.back();
}

/**
 * Says whether the ally hears about this block. The background script answers, because a website can open this page with
 * any address.
 */
async function showReport(): Promise<void> {
  let isReported: boolean | null = false;
  // Nothing is reported for what a page embeds, or for a block of another kind.
  if (!isFrame && recognisedIn(blockReason, params.get("detail"))) {
    say("blocked-report", FINDING_OUT);
    try {
      const answer = await chrome.runtime?.sendMessage({ type: "vigil:tells_ally" });
      isReported = typeof answer === "boolean" ? answer : null;
    } catch {
      isReported = null;
    }
  }
  say("blocked-report", reportWords(params, isReported));
}

/** The element with `id`, if there is one. */
function part(id: string): HTMLElement[] {
  const element = document.getElementById(id);
  return element ? [element] : [];
}

/** Puts `words` first, and the reason and the rule that matched behind "Details". */
function showKindly({ title, text }: KindWords): void {
  document.title = title;
  document.body.classList.add("kind");
  say("blocked-title", title);
  for (const place of part("kind-text")) {
    place.append(
      ...text.map((sentence) => {
        const paragraph = document.createElement("p");
        paragraph.textContent = sentence;
        return paragraph;
      }),
    );
  }
  const [details] = part("blocked-details");
  details?.removeAttribute("open");
  details?.append(...part("blocked-reason"), ...part("blocked-intro"));
}

/** Does what the prompt says, with kind words or direct ones: a message to copy, maybe first, a wait, and the ally. */
function showPrompt({ messageFirst, waitSecs, what }: PagePrompt): void {
  const [message] = part("blocked-message");
  if (message) message.hidden = false;
  if (messageFirst) {
    document.documentElement.classList.add("message-first");
    message?.after(...part("blocked-actions"));
  }
  if (waitSecs !== null) startWait(waitSecs, what);
  void offerAlly();
  document.getElementById("copy-message")?.addEventListener("click", () => void copyMessage());
}

/** Shows how much of `secs` is left. Everything on the page works meanwhile, and nothing opens afterwards. */
function startWait(secs: number, what: PagePrompt["what"]): void {
  const section = document.getElementById("blocked-wait");
  const left = document.getElementById("wait-left");
  const status = document.getElementById("wait-status");
  if (!section || !left || !status) {
    return;
  }
  // The clock of the computer may be changed meanwhile, and this one not.
  const end = performance.now() + secs * 1_000;
  const show = (): void => {
    const rest = Math.ceil((end - performance.now()) / 1_000);
    left.textContent = `Left to wait: ${timeLeft(Math.max(rest, 0))}`;
    if (rest > 0) return;
    clearInterval(timer);
    left.hidden = true;
    status.textContent = `The wait is over. This ${what} stays closed. What would help now?`;
  };
  const timer = setInterval(show, 1_000);
  show();
  section.hidden = false;
}

/** Asks the daemon through the background script. Only a press of the button may be an `ask`. */
async function tellVigil(question: AllyQuestion): Promise<AllyReply> {
  try {
    const reply = await chrome.runtime?.sendMessage({ type: "vigil:ally", question });
    return reply === null ? null : readAllyAnswer(reply);
  } catch {
    return "unknown";
  }
}

/** The same for the site that was blocked. Only a press of the button may give a `reason`. */
async function tellVigilOfSite(reason?: string): Promise<SiteReply> {
  try {
    const reply = await chrome.runtime?.sendMessage({ type: "vigil:site", reason });
    return reply === null ? null : readSiteAnswer(reply);
  } catch {
    return "unknown";
  }
}

/** A button that asks the ally for something, and what the page says around it. */
interface Offer<Reply> {
  /** IDs of the whole section, the part with the button, the place for what became of it, its two texts, and the button. */
  ids: readonly [section: string, offer: string, status: string, lead: string, text: string, button: string];
  /** What became of the last request. Sends nothing. */
  look: () => Promise<Reply>;
  /** Why a press cannot ask yet, or null. */
  objection?: () => AllyWords | null;
  ask: () => Promise<Reply>;
  /** Null if there is no button. */
  wordsForStatus: (reply: Reply, now: Date) => AllyWords | null;
  wordsForPress: (reply: Reply, now: Date) => AllyWords;
  /** Called with each reply that the page shows, and how to show other words later. */
  follow?: (reply: Reply, show: (words: AllyWords) => void) => void;
}

/** Shows the button, if Vigil on this computer can do that, and what became of the last request. Returns what that was. */
async function showOffer<Reply>(offered: Offer<Reply>): Promise<Reply | null> {
  const { look, ask, objection, wordsForStatus, wordsForPress, follow } = offered;
  const [section, offer, status, lead, text, button] = offered.ids.map((id) => document.getElementById(id));
  // Another page may lie over a frame, so that somebody presses what they do not see.
  if (!section || !offer || !status || !lead || !text || !button || isFrame) {
    return null;
  }
  const show = (words: AllyWords): void => {
    lead.textContent = words.lead;
    text.textContent = words.text;
    // The button that had the focus is gone. What became of it is what to read next.
    if (!words.offersButton && offer.contains(document.activeElement)) status.focus();
    offer.hidden = !words.offersButton;
  };
  const found = await look();
  const last = wordsForStatus(found, new Date());
  if (!last) {
    return null;
  }
  show(last);
  follow?.(found, show);
  section.hidden = false;
  const shownAt = performance.now();
  let isAsking = false;
  const press = async (): Promise<void> => {
    const objected = objection?.();
    if (objected) {
      show(objected);
      return;
    }
    isAsking = true;
    // It keeps the focus, which a button that is disabled loses.
    button.setAttribute("aria-disabled", "true");
    [lead.textContent, text.textContent] = ["", "Asking…"];
    const reply = await ask();
    show(wordsForPress(reply, new Date()));
    follow?.(reply, show);
    button.removeAttribute("aria-disabled");
    isAsking = false;
    if (reply !== "unknown") return;
    // The answer may only be late.
    const found = await look();
    const later = wordsForStatus(found, new Date());
    if (later && !later.offersButton) {
      show(later);
      follow?.(found, show);
    }
  };
  button.addEventListener("click", (event) => {
    if (event.isTrusted && !isAsking && performance.now() - shownAt >= NEW_BUTTON_MS) void press();
  });
  return found;
}

/** Offers to ask the ally to get in touch. */
function offerAlly(): Promise<unknown> {
  return showOffer({
    ids: ["blocked-ask", "ask-offer", "ask-status", "ask-lead", "ask-text", "ask-ally"],
    look: () => tellVigil("status"),
    ask: () => tellVigil("ask"),
    wordsForStatus,
    wordsForPress,
  });
}

/** Offers to ask the ally for the site, if it is blocked because nobody listed it. */
async function offerSite(): Promise<void> {
  const reason = document.getElementById("site-reason");
  if (!(reason instanceof HTMLTextAreaElement)) {
    return;
  }
  reason.maxLength = MAX_REASON_LENGTH;
  const found = await showOffer({
    ids: ["blocked-site", "site-offer", "site-status", "site-lead", "site-text", "ask-site"],
    look: () => tellVigilOfSite(),
    objection: () => {
      if (usableReason(reason.value) !== null) return null;
      reason.focus();
      return REASON_MISSING;
    },
    ask: () => tellVigilOfSite(reason.value),
    wordsForStatus: siteWordsForStatus,
    wordsForPress: siteWordsForPress,
    follow: followSite(),
  });
  if (found === null || found === "unknown") {
    return;
  }
  // As the daemon named it. A website can open this page with any other name in its address.
  const name = document.getElementById("site-name");
  if (name) name.textContent = siteInWords(found);
  // This says how to ask without the button.
  document.getElementById("blocked-exception")?.setAttribute("hidden", "");
}

/**
 * Keeps the page up to date with what the ally answered to a request for the site. It looks again now and then while that
 * may change, which browsers do less often in a tab that is not in view, and on a press of "Check again". Once the daemon
 * says that the ally approved it, it offers to open the site, which the background script does only with a grant that
 * this extension verified.
 */
function followSite(): (reply: SiteReply, show: (words: AllyWords) => void) => void {
  const follow = document.getElementById("site-follow");
  const open = document.getElementById("open-site");
  const check = document.getElementById("check-site");
  let showWords: ((words: AllyWords) => void) | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let isBusy = false;
  let openShownAt = 0;

  const update = (reply: SiteReply, show: (words: AllyWords) => void): void => {
    showWords = show;
    clearTimeout(timer);
    timer = undefined;
    const now = new Date();
    const canOpen = isApproved(reply, now);
    const changes = mayChange(reply);
    if (open && canOpen && open.hidden) openShownAt = performance.now();
    if (open) open.hidden = !canOpen;
    if (check) check.hidden = !changes;
    if (follow) follow.hidden = !canOpen && !changes;
    const isNew = reply !== null && reply !== "unknown" && reply.is_new;
    if (isNew || changes) timer = setTimeout(() => void look(), isNew ? FIRST_LOOK_MS : LOOK_AGAIN_MS);
  };

  // Sends nothing but a question for what became of the request.
  const look = async (): Promise<void> => {
    if (isBusy || !showWords) return;
    isBusy = true;
    check?.setAttribute("aria-disabled", "true");
    const reply = await tellVigilOfSite();
    check?.removeAttribute("aria-disabled");
    isBusy = false;
    const show = showWords;
    show(siteWordsForStatus(reply, new Date()) ?? NOT_TOLD);
    update(reply, show);
  };

  check?.addEventListener("click", (event) => {
    if (event.isTrusted) void look();
  });
  open?.addEventListener("click", (event) => {
    if (!event.isTrusted || isBusy || performance.now() - openShownAt < NEW_BUTTON_MS) return;
    void openSite().then((isOpening) => {
      if (isOpening) return;
      showWords?.(STILL_BLOCKED);
      if (open) open.hidden = true;
      if (check) check.hidden = false;
      if (follow) follow.hidden = false;
      timer = setTimeout(() => void look(), LOOK_AGAIN_MS);
    });
  });
  return update;
}

/** Asks the background script to open the site that was blocked, which it does only once the ally approved it. */
async function openSite(): Promise<boolean> {
  try {
    return (await chrome.runtime?.sendMessage({ type: "vigil:open_site" })) === true;
  } catch {
    return false;
  }
}

/** Puts the message on the clipboard, and nowhere else. */
async function copyMessage(): Promise<void> {
  const message = document.getElementById("message");
  const status = document.getElementById("copy-status");
  if (!(message instanceof HTMLTextAreaElement) || !status) {
    return;
  }
  try {
    await navigator.clipboard.writeText(message.value);
    status.textContent = "Copied. You can paste it into any app.";
  } catch {
    // A frame of another website may not use the clipboard.
    message.focus();
    message.select();
    status.textContent = "This browser did not copy it. The message is selected, so you can copy it yourself.";
  }
}
