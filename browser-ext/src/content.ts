// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Content script for DOM safe mode and for holding a document back until its address is allowed.
// Privacy invariant: inspects configured safe-mode CSS selectors strictly in local browser
// RAM to hide blocked containers/iframes — NEVER captures, serializes, or uploads page content.
// The words of a search go to background.ts of this extension to be judged, and nowhere else. Nothing keeps them.

declare const chrome: {
  runtime: {
    lastError?: { message?: string };
    sendMessage(
      msg: { type: string; host?: string; searches?: string[] },
      cb: (resp?: { selectors?: string[]; blockedUrl?: string | null; hidePictures?: boolean }) => void,
    ): void;
    onMessage: {
      addListener(cb: (msg: { type?: string; blockedUrl?: string; hidePictures?: boolean }) => void): void;
    };
  };
};

// Only an HTML document has a style to hide it by. The block page replaces any kind.
const root = document.documentElement instanceof HTMLElement ? document.documentElement : null;

function hide(): void {
  root?.style.setProperty("visibility", "hidden", "important");
}

function block(blockedUrl: string): void {
  hide();
  window.stop();
  window.location.replace(blockedUrl);
}

/**
 * Keep the document hidden until the background script has allowed its address, and show the block page
 * in its place otherwise. A document that gets no answer stays hidden.
 *
 * The background script also redirects tabs, but its first read of the managed settings after the browser
 * starts can take seconds.
 */
function guardDocument(): void {
  // For pictures.css.
  const hidePictures = (on: boolean): void => void root?.toggleAttribute("data-vigil-hide-pictures", on);

  hide();
  chrome.runtime.sendMessage({ type: "vigil:check_document" }, (resp) => {
    if (chrome.runtime.lastError || resp?.blockedUrl === undefined) return;
    if (resp.blockedUrl === null) {
      // Before anything is shown.
      hidePictures(resp.hidePictures === true);
      root?.style.removeProperty("visibility");
    } else {
      block(resp.blockedUrl);
    }
  });
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === "vigil:block_frame" && msg.blockedUrl) {
      block(msg.blockedUrl);
    } else if (msg.type === "vigil:hide_pictures") {
      hidePictures(msg.hidePictures === true);
    }
  });
}

function hideMatchingElements(selectors: readonly string[]): void {
  for (const selector of selectors) {
    try {
      const nodes = document.querySelectorAll<HTMLElement>(selector);
      for (const el of nodes) {
        if (el.dataset.vigilHidden === "1") continue;
        el.dataset.vigilHidden = "1";
        el.style.setProperty("display", "none", "important");
      }
    } catch {
      // Ignore malformed custom selectors safely.
    }
  }
}

function initSafeMode(): void {
  const host = window.location.hostname;
  if (!host) return;

  chrome.runtime.sendMessage({ type: "vigil:get_safe_mode_selectors", host }, (resp) => {
    const selectors = resp?.selectors ?? [];
    if (selectors.length === 0) return;

    hideMatchingElements(selectors);
    const observer = new MutationObserver(() => {
      hideMatchingElements(selectors);
    });
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
    }
  });
}

type TextBox = HTMLInputElement | HTMLTextAreaElement;

// Checked before anything else, and the text of such a field is never read.
// cspell:disable-next-line
const SECRET_NAME = /passw|pwd|credit.?card|card.?(?:number|holder|no\b)|cvv|cvc|\biban\b|security.?code/i;
const SECRET_AUTOFILL = /\b(?:cc-|(?:current|new)-password|one-time-code)/i;
// Not "research".
const SEARCH_NAME = /^q$|(?<!re)search|query|keyword/i;
// cspell:disable-next-line
const SEARCH_LABEL = /(?<!re)search|such(?:e|en|begriff)\b|\bbusca|recherch|\bcerca|ricerca|\bzoek|szukaj|поиск|искать/i;
const SEARCH_FORM = "[role=search], search, form[action*=search i]";

/** Whether somebody types a search into `target`. This looks at how the page describes it, not at what is in it. */
function isSearchBox(target: unknown): target is TextBox {
  if (target instanceof HTMLInputElement) {
    if (target.type !== "search" && target.type !== "text") return false;
  } else if (!(target instanceof HTMLTextAreaElement)) {
    return false;
  }
  const attribute = (name: string): string => target.getAttribute(name) ?? "";
  const names = [attribute("name"), attribute("id")];
  const labels = [attribute("aria-label"), attribute("placeholder"), attribute("title")];
  if (SECRET_AUTOFILL.test(attribute("autocomplete")) || [...names, ...labels].some((text) => SECRET_NAME.test(text))) {
    return false;
  }
  return (
    target.type === "search" ||
    attribute("role") === "searchbox" ||
    attribute("enterKeyHint") === "search" ||
    names.some((name) => SEARCH_NAME.test(name)) ||
    labels.some((label) => SEARCH_LABEL.test(label)) ||
    target.closest(SEARCH_FORM) !== null
  );
}

/** Shows the block page if one of `searches` is blocked. Calls `allowed` only after the answer that none is. */
function judgeSearches(searches: string[], allowed?: () => void, answered?: () => void): void {
  chrome.runtime.sendMessage({ type: "vigil:check_search", searches }, (resp) => {
    answered?.();
    if (chrome.runtime.lastError || resp?.blockedUrl === undefined) return;
    if (resp.blockedUrl === null) {
      allowed?.();
    } else {
      block(resp.blockedUrl);
    }
  });
}

/**
 * Judge what somebody searches for in a page, because many pages do not put it in their address. A form waits for the
 * answer. A page that searches with a script of its own does not, and is replaced when the answer comes.
 */
function guardSearches(): void {
  const waiting = new WeakSet<HTMLFormElement>();
  let released: HTMLFormElement | null = null;

  window.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || form === released) return;
      // Not `form.elements`, which is a field of the form if one has that name.
      const fields = Reflect.get(HTMLFormElement.prototype, "elements", form) as HTMLFormControlsCollection;
      const searches = Array.from(fields)
        .filter(isSearchBox)
        .map((box) => box.value)
        .filter((text) => text.trim() !== "");
      if (searches.length === 0) return;

      event.preventDefault();
      event.stopImmediatePropagation();
      if (waiting.has(form)) return;
      waiting.add(form);
      const { submitter } = event;
      const release = (): void => {
        released = form;
        try {
          // The page may have taken the button away since.
          const button = submitter?.isConnected ? submitter : null;
          HTMLFormElement.prototype.requestSubmit.call(form, button);
        } finally {
          released = null;
        }
      };
      judgeSearches(searches, release, () => waiting.delete(form));
    },
    true,
  );

  const judgeBox = (event: Event): void => {
    const [box] = event.composedPath();
    if (isSearchBox(box) && box.value.trim() !== "") {
      judgeSearches([box.value]);
    }
  };
  window.addEventListener(
    "keydown",
    (event) => {
      if (event.key === "Enter" && !event.isComposing) judgeBox(event);
    },
    true,
  );
  // Somebody typed and then went on to something else, such as a button that searches.
  window.addEventListener("change", judgeBox, true);
}

guardDocument();
guardSearches();
if (window === window.top) {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSafeMode);
  } else {
    initSafeMode();
  }
}
