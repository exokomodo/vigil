// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Recognises the results of an image or video search on a site that `media-search.ts` does not know, by how the page is
// built. Somebody searched, and most of its pictures come from many other websites, or most of its videos are on other
// websites. A shop, a newspaper, a photo library or a video site shows its own.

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
  /** For each of those with a running time on it, the hosts that it leads to or that its caption names. */
  videos: readonly (readonly string[])[];
}

/** Below these a page only has some pictures from elsewhere, such as advertisements. */
export const MIN_FOREIGN_PICTURES = 10;
export const MIN_FOREIGN_SITES = 6;
/** Below this a page of ordinary results only has some videos among them. One website may have them all. */
export const MIN_FOREIGN_VIDEOS = 5;

/** The website of `host`. Two hosts of one website must not count as two. */
function siteOf(host: string): string {
  // For names such as `www.example.co.uk`, which have no registrable domain here.
  return registrableDomain(host) ?? host.toLowerCase().split(".").slice(-3).join(".");
}

const isSearch = ({ url, searched }: PagePictures): boolean => searched || hasSearch(url);

/** The other website that each of `items` on the page at `url` comes from. Those of the page's own site are left out. */
function foreignSites(url: string, items: readonly (readonly string[])[]): string[] {
  const own = siteOf(new URL(url).hostname);
  // One site for each, so that a picture beside a long text full of links does not count as many.
  return items.flatMap((hosts) => hosts.map(siteOf).find((site) => site !== own) ?? []);
}

export function areImageResults(page: PagePictures): boolean {
  const { url, pictures } = page;
  const foreign = foreignSites(url, pictures);
  return (
    isSearch(page) &&
    foreign.length >= MIN_FOREIGN_PICTURES &&
    foreign.length * 2 >= pictures.length &&
    new Set(foreign).size >= MIN_FOREIGN_SITES
  );
}

export function areVideoResults(page: PagePictures): boolean {
  const { url, videos } = page;
  const foreign = foreignSites(url, videos);
  return isSearch(page) && foreign.length >= MIN_FOREIGN_VIDEOS && foreign.length * 2 >= videos.length;
}
