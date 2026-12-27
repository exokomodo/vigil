// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Which page the address of a tab is about. Browsers put the address of a page inside another one for their views of it:
//
//   view-source:https://…                    the source view
//   about:reader?url=https%3A%2F%2F…         the reader view of Firefox
//   chrome-distiller://…/?url=https%3A%2F%2F…  the reading mode of Chromium and Brave, in GetDistillerViewUrlFromUrl of
//                                            components/dom_distiller/core/url_utils.cc
//   read:https://…                           what opens the reader of Edge, as Microsoft's support pages describe it

/** The address of the web page that a tab at `shown` shows, or null if it shows none. */
export function pageAddress(shown: string): string | null {
  let address: string | null = shown;
  while (address !== null && !/^https?:\/\//i.test(address)) {
    address = innerAddress(address);
  }
  return address;
}

/** The address inside `address`, which is shorter, or null if there is none. */
function innerAddress(address: string): string | null {
  const view = /^\s*(?:view-source:|read:|about:reader\?|chrome-distiller:[^?#]*\?)/i.exec(address)?.[0];
  if (!view) {
    return null;
  }
  const rest = address.slice(view.length);
  const inner = view.endsWith("?") ? new URLSearchParams(rest).get("url") : rest;
  return inner?.trim() ?? null;
}
