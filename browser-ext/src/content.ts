// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Content script for DOM safe mode and for holding a document back until its address is allowed.
// Privacy invariant: inspects configured safe-mode CSS selectors strictly in local browser
// RAM to hide blocked containers/iframes — NEVER captures, serializes, or uploads page content.
// The words of a search go to background.ts of this extension to be judged, and nowhere else. Nothing keeps them.
// The same holds for the hosts that the pictures of a page come from.

declare const chrome: {
  /** Only in Chromium. */
  dom?: { openOrClosedShadowRoot?(element: Element): ShadowRoot | null };
  runtime: {
    lastError?: { message?: string };
    sendMessage(
      msg: {
        type: string;
        embedded?: boolean;
        host?: string;
        searches?: string[];
        page?: { url: string; searched: boolean; pictures: string[][]; videos: string[][] };
      },
      cb: (resp?: {
        selectors?: string[];
        blockedUrl?: string | null;
        hidePictures?: boolean;
        unknownSite?: PicturesNotice | null;
        hidePlayers?: boolean;
        watchPictures?: boolean;
        judgesTyping?: boolean;
      }) => void,
    ): void;
    onMessage: {
      addListener(cb: (msg: { type?: string; blockedUrl?: string; hidePictures?: boolean }) => void): void;
    };
  };
};

/** `PicturesNotice` in reason.ts. */
interface PicturesNotice {
  title: string;
  text: string;
}

// Only an HTML document has a style to hide it by. The block page replaces any kind.
const root = document.documentElement instanceof HTMLElement ? document.documentElement : null;

function hide(): void {
  root?.style.setProperty("visibility", "hidden", "important");
}

/** For pictures.css. */
function hidePictures(on: boolean): void {
  root?.toggleAttribute("data-vigil-hide-pictures", on);
}

/** Says at the bottom of the page why its pictures are hidden. The styles and scripts of the page do not reach it. */
/**
 * The look of the console, in light and dark. The page may refuse a style element, so these are copies of the roles in
 * `web/dist/styles.css`. A test compares them.
 */
const NOTICE_COLORS = {
  "--color-bg-raised": "light-dark(#fffdf7, #1e1d1b)",
  "--color-text": "light-dark(#111111, #f4f1e8)",
  "--color-rule": "light-dark(#111111, #8f8c84)",
  "--color-focus": "light-dark(#1f4fa3, #f5c400)",
};
/** It shows only while the browser draws an outline, which is while the keyboard is there. */
const NOTICE_FOCUS = { "outline-color": NOTICE_COLORS["--color-focus"], "outline-width": "3px" };

function showNotice({ title, text }: PicturesNotice): void {
  if (!root) return;
  const element = (tag: string, styles: Record<string, string>, content = ""): HTMLElement => {
    const made = document.createElement(tag);
    made.textContent = content;
    for (const [name, value] of Object.entries(styles)) made.style.setProperty(name, value, "important");
    return made;
  };
  const host = element("vigil-notice", {
    all: "initial",
    position: "fixed",
    inset: "auto 0 0 0",
    "z-index": "2147483647",
    display: "block",
    "color-scheme": "light dark",
  });
  const box = element("section", {
    display: "flex",
    // In a narrow window the button goes below the words.
    "flex-wrap": "wrap",
    "align-items": "flex-start",
    gap: "8px 16px",
    padding: "9px 16px",
    "border-top": `3px solid ${NOTICE_COLORS["--color-rule"]}`,
    background: NOTICE_COLORS["--color-bg-raised"],
    color: NOTICE_COLORS["--color-text"],
    font: '15px/1.45 "Futura", "Century Gothic", "Avenir Next", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
  });
  box.setAttribute("aria-label", "Vigil");
  // The browser lets the keyboard reach it if there is more to scroll to.
  const words = element("div", {
    flex: "1 1 300px",
    "min-width": "0",
    "max-height": "40vh",
    overflow: "auto",
    "overscroll-behavior": "contain",
    "overflow-wrap": "anywhere",
    ...NOTICE_FOCUS,
  });
  words.append(element("strong", {}, title), ` ${text}`);
  const close = element(
    "button",
    {
      font: "inherit",
      "font-weight": "600",
      padding: "3px 11px",
      color: NOTICE_COLORS["--color-text"],
      background: NOTICE_COLORS["--color-bg-raised"],
      border: `2px solid ${NOTICE_COLORS["--color-rule"]}`,
      "border-radius": "0",
      "outline-offset": "2px",
      ...NOTICE_FOCUS,
    },
    "Close",
  );
  close.addEventListener("click", () => host.remove());
  box.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    // It is not meant for a dialog of the page.
    event.stopPropagation();
    host.remove();
  });
  box.append(words, close);
  host.attachShadow({ mode: "closed" }).append(box);
  const show = (): void => root.append(host);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", show, { once: true });
  } else {
    show();
  }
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
  hide();
  const showPictures = hideUnknownPictures();
  chrome.runtime.sendMessage({ type: "vigil:check_document", embedded: window !== window.top }, (resp) => {
    if (chrome.runtime.lastError || resp?.blockedUrl === undefined) return;
    if (resp.blockedUrl === null) {
      // Before anything is shown.
      hidePictures(resp.hidePictures === true);
      // An answer that does not say it is no reason to show them.
      if (resp.unknownSite === null) showPictures();
      else if (resp.unknownSite && window === window.top) showNotice(resp.unknownSite);
      root?.style.removeProperty("visibility");
      guardLabel();
      watchPictures();
      if (window === window.top) guardTyping();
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

/**
 * Hides the pictures of a document that has no address of its own on the web, such as a frame that a script of the page
 * writes, until the background script has said that the page around it keeps its pictures. Nothing else in it is judged.
 */
function guardInnerDocument(): void {
  const showPictures = hideUnknownPictures();
  chrome.runtime.sendMessage({ type: "vigil:check_inner_document" }, (resp) => {
    if (chrome.runtime.lastError) return;
    if (resp?.unknownSite === null) showPictures();
    else if (resp?.unknownSite && window === window.top) showNotice(resp.unknownSite);
  });
}

/** How a page says that it is for adults: https://developers.google.com/search/docs/specialty/explicit/guidelines */
const ADULT_LABEL = /^\s*(?:adult|RTA-5042-1996-1400-1577-RTA)\s*$/i;

/** Only the head counts, because what other people write into a page ends up in its body. */
function hasAdultLabel(): boolean {
  const labels = document.head?.querySelectorAll('meta[name="rating" i]') ?? [];
  return Array.from(labels).some((label) => ADULT_LABEL.test(label.getAttribute("content") ?? ""));
}

/**
 * Hide a page once it turns out to label itself as adult, until the background script has said whether it may stay.
 * The label comes before the page itself, so nothing of the page is on the screen yet.
 */
function guardLabel(): void {
  const look = (): void => {
    if (!hasAdultLabel()) return;
    stop();
    hide();
    chrome.runtime.sendMessage({ type: "vigil:check_label" }, (resp) => {
      if (chrome.runtime.lastError || resp?.blockedUrl === undefined) return;
      if (resp.blockedUrl === null) {
        root?.style.removeProperty("visibility");
      } else {
        block(resp.blockedUrl);
      }
    });
  };
  const observer = new MutationObserver(look);
  const stop = (): void => {
    observer.disconnect();
    document.removeEventListener("DOMContentLoaded", finish);
  };
  const finish = (): void => {
    stop();
    look();
  };
  if (document.readyState === "loading") {
    observer.observe(document, { childList: true, subtree: true });
    document.addEventListener("DOMContentLoaded", finish);
  }
  look();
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
function judgeSearches(
  searches: string[],
  allowed?: () => void,
  answered?: () => void,
  type: "vigil:check_search" | "vigil:check_typed" = "vigil:check_search",
): void {
  chrome.runtime.sendMessage({ type, searches }, (resp) => {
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

/** Somebody who types does not stop this long within a word, as a rule. If they do, `finishedParts` leaves it out. */
const PAUSE_MS = 1000;
/** A page puts a chosen suggestion in its search box within this time. */
const CHOICE_MS = 50;
const WORD_BEFORE = /[\p{Alphabetic}\p{N}\p{M}]*$/u;
const WORD_AFTER = /^[\p{Alphabetic}\p{N}\p{M}]*/u;

/**
 * What is before and after the word at the cursor, which may be half typed. Two parts, because the words on both sides
 * of it are not one phrase. What a browser or page has completed is selected, and is left out too.
 */
function finishedParts(text: string, from: number, to: number): string[] {
  return [text.slice(0, from).replace(WORD_BEFORE, ""), text.slice(to).replace(WORD_AFTER, "")];
}

const SECRET_FIELD = 'input[type="password" i], [autocomplete*="cc-" i], [autocomplete*="one-time-code" i]';

/** Whether the page asks for a password, a payment or a code. Nothing is looked at early on such a page. */
function showsSecretField(): boolean {
  return Array.from(document.querySelectorAll(SECRET_FIELD)).some((field) => field.getClientRects().length > 0);
}

/**
 * On a search engine, judge a search before it is sent off: the finished words when somebody pauses, and all of a
 * suggestion that they chose. Also the search that a page was loaded with, which may not be in its address.
 *
 * `guardSearches` does the rest. Nothing here is read unless background.ts says that the page is one to look at.
 */
function guardTyping(): void {
  chrome.runtime.sendMessage({ type: "vigil:judges_typing" }, (resp) => {
    if (chrome.runtime.lastError || resp?.judgesTyping !== true) return;
    const judge = (searches: string[]): void => {
      const words = searches.filter((text) => text.trim() !== "");
      if (words.length > 0) judgeSearches(words, undefined, undefined, "vigil:check_typed");
    };

    let pause: number | undefined;
    const waitForPause = (event: Event): void => {
      window.clearTimeout(pause);
      const [box] = event.composedPath();
      // Several keys can make up one character. `compositionend` comes after the last.
      if ((event as InputEvent).isComposing || !isSearchBox(box)) return;
      pause = window.setTimeout(() => {
        if (!box.isConnected || showsSecretField()) return;
        const { value, selectionStart, selectionEnd } = box;
        judge(finishedParts(value, selectionStart ?? value.length, selectionEnd ?? value.length));
      }, PAUSE_MS);
    };
    window.addEventListener("input", waitForPause, true);
    window.addEventListener("compositionend", waitForPause, true);

    // A script fills the box with a chosen suggestion, and no event says so.
    let pressed: { box: TextBox; before: string } | null = null;
    window.addEventListener(
      "pointerdown",
      (event) => {
        const box = document.activeElement;
        const isElsewhere = event.button === 0 && event.composedPath()[0] !== box;
        pressed = isElsewhere && isSearchBox(box) && !showsSecretField() ? { box, before: box.value } : null;
      },
      true,
    );
    window.addEventListener(
      "pointerup",
      () => {
        const press = pressed;
        pressed = null;
        if (!press) return;
        window.setTimeout(() => {
          if (press.box.value !== press.before) judge([press.box.value]);
        }, CHOICE_MS);
      },
      true,
    );
    window.addEventListener("pointercancel", () => (pressed = null), true);

    const judgeLoaded = (): void => {
      if (showsSecretField()) return;
      const boxes = Array.from(document.querySelectorAll("input, textarea")).filter(isSearchBox);
      // Not `value`: the browser may have put back there what somebody had half typed.
      judge(boxes.map((box) => box.defaultValue));
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", judgeLoaded);
    } else {
      judgeLoaded();
    }
  });
}

const PICTURES = 'img, [style*="url("]';
/** Smaller ones are icons, such as those of the websites beside ordinary results. In CSS pixels. */
const MIN_PICTURE_SIZE = 60;
/** Enough to judge a page by, also a very long one. */
const MAX_PICTURES = 200;
/** How many levels above a picture its caption, with a link to where it comes from, may begin. */
const MAX_TILE_LEVELS = 4;
const MAX_TILE_LINKS = 6;
const MAX_TILE_ELEMENTS = 40;
const LOOK_EVERY_MS = 300;

/** An address inside an address, such as /proxy/https://example.com */
const INNER_ADDRESS = /https?(?::|%(?:25)*3a)(?:\/|%(?:25)*2f){2}([a-z0-9.-]+)/gi;

/** The hosts in `address`: those that it passes on in its path or parameters, and then the one that it leads to. */
function hostsIn(address: string): string[] {
  if (!URL.canParse(address)) return [];
  const { protocol, hostname } = new URL(address);
  if (!/^https?:$/.test(protocol)) return [];
  // Plain or percent-encoded any number of times, and never decoded.
  const inner = address.slice(8).matchAll(INNER_ADDRESS);
  return [...Array.from(inner, ([, host]) => host ?? ""), hostname];
}

const HOST_NAME = /^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})\/?$/;
const FILE_NAME = /\.(?:avif|bmp|gif|heic|html?|jpe?g|js|mov|mp4|pdf|php|png|svg|tiff?|webm|webp|zip)$/;

/** The names of websites that a caption consists of. Nothing else of its text is kept. */
function hostsNamedIn(tile: HTMLElement): string[] {
  return Array.from(tile.querySelectorAll("*"))
    .slice(0, MAX_TILE_ELEMENTS)
    .filter((part) => part.childElementCount === 0)
    .map((part) => HOST_NAME.exec(part.textContent?.trim() ?? "")?.[1] ?? "")
    .filter((host) => host !== "" && !FILE_NAME.test(host));
}

/** The running time of a video, such as 3:05 or 1:02:45. */
const RUNNING_TIME = /^(?:\d{1,2}:)?\d{1,3}:\d{2}$/;

/** Whether a running time is on `picture`. A time beside it may be when something was written. */
function hasRunningTime(picture: HTMLElement, tile: HTMLElement): boolean {
  const { left, right, top, bottom } = picture.getBoundingClientRect();
  return Array.from(tile.querySelectorAll("*"))
    .slice(0, MAX_TILE_ELEMENTS)
    .filter((part) => part.childElementCount === 0 && RUNNING_TIME.test(part.textContent?.trim() ?? ""))
    .some((part) => {
      const box = part.getBoundingClientRect();
      const [x, y] = [box.left + box.width / 2, box.top + box.height / 2];
      return box.width > 0 && left <= x && x <= right && top <= y && y <= bottom;
    });
}

/**
 * The hosts that each larger picture may come from: where it leads, then its caption, then its own address. For a video
 * without the last, because video sites often keep their pictures on a host with another name.
 */
function picturesOfPage(): { pictures: string[][]; videos: string[][] } {
  const pictures = Array.from(document.querySelectorAll<HTMLElement>(PICTURES))
    .slice(0, MAX_PICTURES)
    .filter((picture) => {
      const { width, height } = picture.getBoundingClientRect();
      return width >= MIN_PICTURE_SIZE && height >= MIN_PICTURE_SIZE;
    });
  const found = pictures.map((picture, at) => {
    const neighbours = [pictures[at - 1], pictures[at + 1]].filter((other) => other !== undefined);
    let tile: HTMLElement = picture;
    for (let level = 0; level < MAX_TILE_LEVELS; level++) {
      const parent = tile.parentElement;
      if (!parent || neighbours.some((other) => parent.contains(other))) break;
      tile = parent;
    }
    const link = picture.closest<HTMLAnchorElement>("a[href]");
    const others = Array.from(tile.querySelectorAll<HTMLAnchorElement>("a[href]")).slice(0, MAX_TILE_LINKS);
    const own = picture instanceof HTMLImageElement ? picture.currentSrc || picture.src : "";
    const origin = [
      // The address of a link inside an SVG image is not text.
      ...[link, ...others].flatMap((anchor) => (typeof anchor?.href === "string" ? hostsIn(anchor.href) : [])),
      ...hostsNamedIn(tile),
    ];
    return { origin, own: hostsIn(own), isVideo: hasRunningTime(picture, tile) };
  });
  return {
    pictures: found.map(({ origin, own }) => [...new Set([...origin, ...own])]),
    videos: found.filter(({ isVideo }) => isVideo).map(({ origin }) => [...new Set(origin)]),
  };
}

/**
 * Look at how the page is built while it loads, if image or video search is off, and hide its pictures once they turn
 * out to be the results of such a search. They stay hidden until the page is loaded again, because its next search replaces
 * them in place.
 */
function watchPictures(): void {
  chrome.runtime.sendMessage({ type: "vigil:must_watch_pictures" }, (resp) => {
    if (chrome.runtime.lastError || resp?.watchPictures !== true) return;
    let timer: number | undefined;
    let judged = "";
    const look = (): void => {
      timer = undefined;
      const boxes = document.querySelectorAll<HTMLInputElement>("input, textarea");
      const page = {
        url: window.location.href,
        searched: Array.from(boxes).some((box) => isSearchBox(box) && box.value.trim() !== ""),
        ...picturesOfPage(),
      };
      const key = JSON.stringify(page);
      if (key === judged) return;
      judged = key;
      chrome.runtime.sendMessage({ type: "vigil:check_pictures", page }, (answer) => {
        if (chrome.runtime.lastError || answer?.hidePictures === undefined) {
          // Without an answer, the next change of the page asks again.
          judged = "";
          return;
        }
        if (!answer.hidePictures) return;
        hidePictures(true);
        root?.toggleAttribute("data-vigil-hide-players", answer.hidePlayers === true);
        observer.disconnect();
        document.removeEventListener("load", lookSoon, true);
        window.clearTimeout(timer);
      });
    };
    const lookSoon = (): void => {
      timer ??= window.setTimeout(look, LOOK_EVERY_MS);
    };
    const observer = new MutationObserver(lookSoon);
    observer.observe(document, { childList: true, subtree: true });
    // A picture has no size before it is there.
    document.addEventListener("load", lookSoon, true);
    lookSoon();
  });
}

if (/^https?:$/.test(window.location.protocol)) {
  guardDocument();
  guardSearches();
  if (window === window.top) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initSafeMode);
    } else {
      initSafeMode();
    }
  }
} else {
  guardInnerDocument();
}
