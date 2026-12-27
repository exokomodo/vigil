// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Populates `blocked.html` with block metadata via textContent (XSS-safe).

import { enginesIn } from "./engines.js";
import { helpFor } from "./help.js";
import { kindWords, timeLeft, type KindWords } from "./kind-words.js";
import { describeReason } from "./reason.js";

declare const chrome: { runtime?: { sendMessage(message: { type: string }): Promise<unknown> } };

const params = new URLSearchParams(window.location.search);
const hostEl = document.getElementById("blocked-host");
const reasonEl = document.getElementById("blocked-reason");
const detailEl = document.getElementById("blocked-detail");
const helpEl = document.getElementById("blocked-help");
const helpListEl = document.getElementById("blocked-help-places");
const enginesEl = document.getElementById("blocked-engines");
const engineListEl = document.getElementById("blocked-engines-list");
const backBtn = document.getElementById("go-back");

if (hostEl) {
  hostEl.textContent = params.get("host") || "unknown";
}
if (reasonEl) {
  reasonEl.textContent = describeReason(params.get("reason"));
}
if (detailEl) {
  detailEl.textContent = params.get("detail") || "blocked";
}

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

const places = helpFor(params.get("reason"), params.get("detail"));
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
const words = kindWords(params);
if (words) {
  showKindly(words);
}
if (backBtn) {
  backBtn.addEventListener("click", () => void goBack());
}

/**
 * Goes to what the tab showed before the blocked page. The history of the tab often has the blocked page in between,
 * which would lead here again, so the background script opens the page before it.
 */
async function goBack(): Promise<void> {
  try {
    // A sandboxed frame is not part of the extension, and a frame has a history of its own.
    if (window === window.top && (await chrome.runtime?.sendMessage({ type: "vigil:go_back" })) === true) return;
  } catch {
    // The background script did not answer.
  }
  window.history.back();
}

/** Puts `words` first, then what can help, and the rule that matched last. */
function showKindly({ title, text, messageFirst, waitSecs }: KindWords): void {
  const part = (id: string): HTMLElement[] => {
    const element = document.getElementById(id);
    return element ? [element] : [];
  };
  document.title = title;
  document.body.classList.add("kind");
  for (const heading of part("blocked-title")) heading.textContent = title;
  for (const place of part("kind-text")) {
    place.append(
      ...text.map((sentence) => {
        const paragraph = document.createElement("p");
        paragraph.textContent = sentence;
        return paragraph;
      }),
    );
  }
  const [actions, message] = [part("blocked-actions"), part("blocked-message")];
  const [details] = part("blocked-details");
  details?.removeAttribute("open");
  details?.append(...part("blocked-intro"));
  document
    .querySelector("main")
    ?.append(
      ...(messageFirst ? [...message, ...actions] : [...actions, ...message]),
      ...part("blocked-help"),
      ...part("blocked-exception"),
      ...part("blocked-details"),
    );
  for (const section of message) section.hidden = false;
  if (waitSecs !== null) startWait(waitSecs);
  document.getElementById("copy-message")?.addEventListener("click", () => void copyMessage());
}

/** Shows how much of `secs` is left. Everything on the page works meanwhile, and nothing opens afterwards. */
function startWait(secs: number): void {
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
    status.textContent = "The wait is over. This search stays closed. What would help now?";
  };
  const timer = setInterval(show, 1_000);
  show();
  section.hidden = false;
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
