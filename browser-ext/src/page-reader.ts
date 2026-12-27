// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The way to the text of a page, for the page script. It describes the page first, without its text and without what is
// typed in it, and reads nothing unless page-gate.ts allows it. Nothing uses it yet.

import type { Page, PageField, PageFrame } from "./page-exclusions.js";

/** Of the browser, for what a page keeps closed to its own scripts. Chromium and Firefox have it in different places. */
declare const chrome: { dom?: { openOrClosedShadowRoot?(element: Element): ShadowRoot | null } } | undefined;

const FIELDS = new Set(["input", "select", "textarea"]);
const FRAMES = new Set(["iframe", "frame", "object", "embed"]);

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
