// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Which page the address of a tab is about. Firefox puts the address of a page inside another one for its source view
// and its reader view.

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
  const view = /^\s*(?:view-source:|about:reader\?)/i.exec(address)?.[0];
  if (!view) {
    return null;
  }
  const rest = address.slice(view.length);
  const inner = view.endsWith("?") ? new URLSearchParams(rest).get("url") : rest;
  return inner?.trim() ?? null;
}
