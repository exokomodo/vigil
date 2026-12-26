// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Which addresses search for images or videos, for each search engine. An engine that changes its addresses needs
// a change to `ENGINES` only.

import type { ParsedUrlComponents } from "./filter.js";

/** An address matches when one of these does. */
interface Addresses {
  /** Whole hosts that search for nothing else. */
  hosts?: RegExp;
  /** Paths, and everything below them. */
  paths?: readonly string[];
  /** Values of a query parameter. */
  params?: Readonly<Record<string, readonly string[]>>;
}

interface Engine {
  name: string;
  hosts: RegExp;
  images: Addresses;
  videos: Addresses;
  /** Pages with ordinary results, which show pictures too. Without it, every page of the hosts. */
  results?: readonly string[];
}

const DUCKDUCKGO_TABS = ["ia", "iax", "iar"];
const tabs = (value: string): Record<string, string[]> =>
  Object.fromEntries(DUCKDUCKGO_TABS.map((key) => [key, [value]]));

export const ENGINES: readonly Engine[] = [
  {
    name: "Google",
    // With country domains, such as google.de, google.co.uk and google.com.br. Not developers.google.com and others,
    // which have a /search of their own.
    hosts: /^(?:(?:www|encrypted|images|video|lens)\.)?google\.(?:com|cat|[a-z]{2}|com?\.[a-z]{2})$/,
    images: {
      hosts: /^(?:images|lens)\./,
      paths: ["/images", "/imghp", "/imgres", "/searchbyimage", "/advanced_image_search"],
      params: { udm: ["2"], tbm: ["isch"] },
    },
    videos: {
      hosts: /^video\./,
      paths: ["/videohp", "/advanced_video_search"],
      // The second pair is the tab for short videos.
      params: { udm: ["7", "vids", "39", "short_vids"], tbm: ["vid"] },
    },
    // Maps and other services are on the same host.
    results: ["/search"],
  },
  {
    name: "DuckDuckGo",
    hosts: /^(?:[a-z0-9-]+\.)*duckduckgo\.com$/,
    images: { paths: ["/i.js"], params: tabs("images") },
    videos: { paths: ["/v.js"], params: tabs("videos") },
  },
  {
    name: "Bing",
    hosts: /^(?:[a-z0-9-]+\.)*bing\.com$/,
    images: { paths: ["/images"] },
    videos: { paths: ["/videos"] },
    results: ["/search"],
  },
  {
    name: "Brave Search",
    hosts: /^search\.brave\.com$/,
    images: { paths: ["/images"] },
    videos: { paths: ["/videos"] },
  },
  {
    name: "Yahoo",
    hosts: /^(?:[a-z0-9-]+\.)*search\.yahoo\.(?:com|co\.jp)$/,
    images: { hosts: /(?:^|\.)images\.search\./, paths: ["/images", "/image"] },
    videos: { hosts: /(?:^|\.)video\.search\./, paths: ["/video"] },
  },
  {
    name: "Yandex",
    hosts: /^(?:[a-z0-9-]+\.)*(?:yandex\.(?:com|com\.[a-z]{2}|[a-z]{2})|ya\.ru)$/,
    images: { hosts: /^images\./, paths: ["/images"] },
    videos: { hosts: /^video\./, paths: ["/video"] },
    results: ["/search"],
  },
  {
    name: "Startpage",
    hosts: /^(?:[a-z0-9-]+\.)*startpage\.com$/,
    images: { params: { cat: ["images", "pics"] } },
    videos: { params: { cat: ["video", "videos"] } },
  },
  {
    name: "Ecosia",
    hosts: /^(?:www\.)?ecosia\.org$/,
    images: { paths: ["/images"] },
    videos: { paths: ["/videos"] },
  },
];

export interface MediaSearchPolicy {
  block_image_search?: boolean;
  block_video_search?: boolean;
}

export interface MediaSearchBlock {
  reason: "image_search_deny" | "video_search_deny";
  /** The name of the search engine. */
  detail: string;
}

const isBelow = (path: string, parents: readonly string[]): boolean =>
  parents.some((parent) => path === parent || path.startsWith(`${parent}/`));

const engineOf = (host: string): Engine | undefined => ENGINES.find(({ hosts }) => hosts.test(host));

/** Whether `host` belongs to one of `ENGINES`. */
export const isSearchEngine = (host: string): boolean => engineOf(host) !== undefined;

function matches(url: ParsedUrlComponents, { hosts, paths = [], params = {} }: Addresses): boolean {
  return (
    hosts?.test(url.host) === true ||
    isBelow(url.normalizedPath, paths) ||
    url.queryParams.some(
      ([key, value]) => Object.hasOwn(params, key) && params[key]?.includes(value.trim().toLowerCase()),
    )
  );
}

/** Why `url` is blocked as a search for images or videos, or null when it is not. */
export function judgeMediaSearch(url: ParsedUrlComponents, policy: MediaSearchPolicy): MediaSearchBlock | null {
  const engine = engineOf(url.host);
  if (engine && policy.block_image_search && matches(url, engine.images)) {
    return { reason: "image_search_deny", detail: engine.name };
  }
  if (engine && policy.block_video_search && matches(url, engine.videos)) {
    return { reason: "video_search_deny", detail: engine.name };
  }
  return null;
}

/** Whether `url` is a page of ordinary results, whose pictures have to be hidden. */
export function hidesPictures(url: ParsedUrlComponents, policy: MediaSearchPolicy): boolean {
  const engine = policy.block_image_search ? engineOf(url.host) : undefined;
  return engine !== undefined && (engine.results === undefined || isBelow(url.normalizedPath, engine.results));
}
