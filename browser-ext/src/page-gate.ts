// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Says for the background script whether a page script may read its page. Only yes or no goes back: the reason says
// something about the person, so do not log or report it. Nothing calls this yet.

import type { SignedRules } from "./grants.js";
import { judgePage, type Page, type PageField, type PageFrame } from "./page-exclusions.js";

/** Who asks, as the browser says it. */
export interface Asker {
  /** The address of the page or frame. */
  url?: string;
  tab?: { url?: string };
}

/**
 * Whether the page that `asker` describes as `described` may be read. Every address counts: the one that the page
 * script sees, the one that the browser knows, and the one of the tab, because a frame can be in a page that is left out.
 *
 * `rules` are those that an ally signed, or `null` if there are none. Without them, no page is read.
 */
export function mayRead(described: unknown, asker: Asker, rules: Pick<SignedRules, "excluded_sites"> | null): boolean {
  if (!isPage(described) || !rules) return false;
  return [described.url, asker.url, asker.tab?.url].every(
    (url) => url !== undefined && judgePage({ ...described, url }, rules.excluded_sites) === "may_analyse",
  );
}

function isPage(value: unknown): value is Page {
  const { url, fields, frames } = partsOf(value);
  return typeof url === "string" && isListOf(fields, isField) && isListOf(frames, isFrame);
}

function isField(value: unknown): value is PageField {
  const { kind, autocomplete, name, shown } = partsOf(value);
  return [kind, autocomplete, name].every((text) => typeof text === "string") && isKnownOrNull(shown);
}

function isFrame(value: unknown): value is PageFrame {
  const { url, shown } = partsOf(value);
  return typeof url === "string" && isKnownOrNull(shown);
}

function isListOf(value: unknown, isItem: (item: unknown) => boolean): boolean {
  return Array.isArray(value) && value.every(isItem);
}

function isKnownOrNull(shown: unknown): boolean {
  return shown === null || typeof shown === "boolean";
}

function partsOf(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? { ...value } : {};
}
