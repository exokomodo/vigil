// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The search engines that `blocked.html` names when it shows in place of another one.

export interface SearchEngine {
  name: string;
  url: string;
}

/** Those whose SafeSearch Vigil can turn on for a whole network. They are in data/safesearch.toml. */
export const SAFE_ENGINES: readonly SearchEngine[] = [
  { name: "DuckDuckGo", url: "https://duckduckgo.com/" },
  { name: "Google", url: "https://www.google.com/" },
  { name: "Bing", url: "https://www.bing.com/" },
];

/** The names of those that `isOpen` lets through, as one text for the address of the block page. */
export function usableEngines(isOpen: (url: string) => boolean): string {
  return SAFE_ENGINES.filter(({ url }) => isOpen(url))
    .map(({ name }) => name)
    .join(",");
}

/** The engines in such a text. It comes from the address of the block page and can be anything. */
export function enginesIn(names: string | null): readonly SearchEngine[] {
  const wanted = new Set(names?.split(","));
  return SAFE_ENGINES.filter(({ name }) => wanted.has(name));
}
