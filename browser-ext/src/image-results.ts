// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Recognises the results of an image search on a site that `media-search.ts` does not know, by how the page is built:
// somebody searched, and most of its pictures come from many other websites. A shop, a newspaper or a photo library
// shows its own pictures.

import { hasSearch } from "./filter.js";
import { registrableDomain } from "./usage.js";

/** What content.ts says about a page. It holds no text of the page and no whole address of a picture. */
export interface PagePictures {
  /** The address of the page. */
  url: string;
  /** Whether a search box of the page has something in it. */
  searched: boolean;
  /** For each picture that is no icon, the hosts that it may come from, the likeliest first. */
  pictures: readonly (readonly string[])[];
}

/** Below these a page only has some pictures from elsewhere, such as advertisements. */
export const MIN_FOREIGN_PICTURES = 10;
export const MIN_FOREIGN_SITES = 6;

/** The website of `host`. Two hosts of one website must not count as two. */
function siteOf(host: string): string {
  // For names such as `www.example.co.uk`, which have no registrable domain here.
  return registrableDomain(host) ?? host.toLowerCase().split(".").slice(-3).join(".");
}

export function areImageResults({ url, searched, pictures }: PagePictures): boolean {
  if (!searched && !hasSearch(url)) {
    return false;
  }
  const own = siteOf(new URL(url).hostname);
  // One site for each picture, so that a picture beside a long text full of links does not count as many.
  const foreign = pictures
    .map((hosts) => hosts.map(siteOf).find((site) => site !== own))
    .filter((site) => site !== undefined);
  return (
    foreign.length >= MIN_FOREIGN_PICTURES &&
    foreign.length * 2 >= pictures.length &&
    new Set(foreign).size >= MIN_FOREIGN_SITES
  );
}
