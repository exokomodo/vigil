// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The way to the text of a page, for the page script. It describes the page first, without its text and without what is
// typed in it, and reads nothing unless page-gate.ts allows it. Nothing uses it yet.

import type { Page, PageField, PageFrame } from "./page-exclusions.js";

/** Of the browser, for what a page keeps closed to its own scripts. Chromium and Firefox have it in different places. */
declare const chrome: { dom?: { openOrClosedShadowRoot?(element: Element): ShadowRoot | null } } | undefined;

const FIELDS = new Set(["input", "select", "textarea"]);
const FRAMES = new Set(["iframe", "frame", "object", "embed"]);
const SKIPPED_IN_TEXT = new Set([
  ...FIELDS,
  ...FRAMES,
  "script",
  "style",
  "noscript",
  "template",
]);
const HEADINGS = new Set(["h1", "h2", "h3"]);
const INLINE_ELEMENTS = new Set([
  "a",
  "abbr",
  "b",
  "bdi",
  "bdo",
  "cite",
  "code",
  "data",
  "del",
  "dfn",
  "em",
  "i",
  "ins",
  "kbd",
  "mark",
  "q",
  "rp",
  "rt",
  "ruby",
  "s",
  "samp",
  "small",
  "span",
  "strong",
  "sub",
  "sup",
  "time",
  "u",
  "var",
  "wbr",
]);
const ELEMENT_NODE = 1;
const TEXT_NODE = 3;

/** Visible text extracted from a page for content analysis, excluding form fields, editable elements, and frames. */
export interface PageText {
  title: string;
  headings: string;
  text: string;
}

/** The fields and frames of a page, also those in shadow roots and in frames that can be read. */
export function describePage(document: Document): Page {
  const fields: PageField[] = [];
  const frames: PageFrame[] = [];

  const lookIn = (root: Document | ShadowRoot, isRootShown: boolean | null): void => {
    for (const element of root.querySelectorAll("*")) {
      const name = element.localName;
      const attribute = (key: string): string => element.getAttribute(key) ?? "";
      if (FIELDS.has(name)) {
        fields.push({
          kind: (element as HTMLInputElement).type,
          autocomplete: attribute("autocomplete"),
          name: attribute("name") || attribute("id"),
          shown: isShown(element, isRootShown),
        });
      } else if (FRAMES.has(name)) {
        const frame = element as HTMLIFrameElement & HTMLObjectElement;
        const shown = isShown(element, isRootShown);
        const inside = frame.contentDocument;
        // Where a frame of another site went after its first address is not known here.
        frames.push({ url: inside?.URL ?? (frame.src || frame.data || ""), shown });
        if (inside) lookIn(inside, shown);
      }
      const shadow = shadowOf(element);
      if (shadow) lookIn(shadow, isRootShown);
    }
  };
  lookIn(document, true);
  return { url: document.URL, fields, frames };
}

/**
 * Only what the page leaves out of its layout counts as hidden. `visibility` does not, because content.ts itself hides a
 * whole page with it for a moment.
 */
function isShown(element: Element, isRootShown: boolean | null): boolean | null {
  if (isRootShown === false) return false;
  const isLaidOut = typeof element.checkVisibility === "function" ? element.checkVisibility() : null;
  return isLaidOut === false ? false : isRootShown && isLaidOut;
}

function shadowOf(element: Element): ShadowRoot | null {
  const ofFirefox = (element as { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
  if (ofFirefox !== undefined) return ofFirefox;
  const read = typeof chrome === "undefined" ? undefined : chrome.dom?.openOrClosedShadowRoot;
  // Chromium throws for an element that is not part of HTML.
  return read && element instanceof HTMLElement ? read(element) : element.shadowRoot;
}

/**
 * What `read` finds in the page, or `null` if it was not called, because the page may not be read. `ask` takes the
 * description to the gate. If it fails, so does this, and nothing was read.
 *
 * It has to be called again for every look, because a page can change its address and its fields.
 */
export async function readIfAllowed<T>(
  document: Document,
  ask: (page: Page) => Promise<unknown>,
  read: () => T,
): Promise<T | null> {
  const asked = describePage(document);
  if ((await ask(asked)) !== true) return null;
  // The answer is about the page as it was.
  const isSame = JSON.stringify(describePage(document)) === JSON.stringify(asked);
  return isSame ? read() : null;
}

/**
 * Extracts visible title, headings (`h1`-`h3`), and body text from `document` up to `maxChars` each, explicitly
 * omitting all `<input>`, `<textarea>`, `<select>`, `[contenteditable]`, embedded frame (`<iframe>`, `<frame>`,
 * `<object>`, `<embed>`), script/style/template, and hidden elements so credentials, payment fields, and user-typed
 * text are never read.
 */
export function readPageText(document: Document, maxChars: number): PageText {
  const limit = Math.max(0, maxChars);
  const title = (document.title ?? "").slice(0, limit);
  const text = textCollector(limit);
  const headings = textCollector(limit);

  const walk = (node: Node, inHeading: boolean): void => {
    if (text.isFull() && (!inHeading || headings.isFull())) return;
    if (node.nodeType === TEXT_NODE) {
      const raw = node.nodeValue ?? "";
      text.add(raw);
      if (inHeading) headings.add(raw);
      return;
    }
    if (node.nodeType !== ELEMENT_NODE) return;
    const element = node as Element;
    if (isSkippedForText(element)) return;
    const tag = element.localName.toLowerCase();
    const isBlock = !INLINE_ELEMENTS.has(tag);
    const nowHeading = inHeading || HEADINGS.has(tag);
    if (isBlock) {
      text.breakLine();
      if (nowHeading) headings.breakLine();
    }
    for (const child of element.childNodes) {
      walk(child, nowHeading);
      if (text.isFull() && (!nowHeading || headings.isFull())) break;
    }
    if (isBlock) {
      text.breakLine();
      if (nowHeading) headings.breakLine();
    }
  };

  if (document.body) walk(document.body, false);
  return { title, headings: headings.result(), text: text.result() };
}

function isSkippedForText(element: Element): boolean {
  const tag = element.localName.toLowerCase();
  if (SKIPPED_IN_TEXT.has(tag) || isEditableElement(element)) return true;
  return typeof element.checkVisibility === "function" && !element.checkVisibility();
}

function isEditableElement(element: Element): boolean {
  if ((element as HTMLElement).isContentEditable === true) return true;
  const editable = element.getAttribute("contenteditable");
  return editable !== null && editable.toLowerCase() !== "false";
}

function textCollector(limit: number): {
  isFull(): boolean;
  breakLine(): void;
  add(raw: string): void;
  result(): string;
} {
  const parts: string[] = [];
  let length = 0;
  let needsBreak = false;
  return {
    isFull: () => length >= limit,
    breakLine() {
      if (length > 0) needsBreak = true;
    },
    add(raw: string) {
      if (!raw || length >= limit) return;
      if (needsBreak && !/^\s/.test(raw) && !/\s$/.test(parts.at(-1) ?? "")) {
        parts.push("\n");
        length += 1;
      }
      needsBreak = false;
      const remaining = limit - length;
      if (remaining <= 0) return;
      const slice = raw.length > remaining ? raw.slice(0, remaining) : raw;
      parts.push(slice);
      length += slice.length;
    },
    result: () => parts.join("").trim(),
  };
}
