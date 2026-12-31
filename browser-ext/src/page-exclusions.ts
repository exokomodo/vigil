// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Whether content analysis may look at a web page at all. It is asked before anything of the page is read. This is
// crates/vigil-core/src/page_exclusions.rs, and both are tested with
// crates/vigil-core/testdata/page_exclusions_kat.json. background.ts asks it
// which search engines to leave out while somebody types, and from which sites nothing is reported.

import {
  AUTOCOMPLETE,
  FIELD_PARTS,
  FIELD_WORDS,
  HOST_LABELS,
  NETWORK_NAMES,
  PRIVATE_PAGE_HOST_LABELS,
  PRIVATE_PAGE_PATH_SEGMENTS,
  SITES,
} from "./private-sites.js";
import { HELP_SITES, PRIVATE_TOP_LEVELS, SHARED_SECOND_LEVELS } from "./usage.js";

export type PrivateKind = "finance" | "health" | "password_manager" | "messaging" | "help";

/**
 * Only `may_analyse` lets anybody look at the page. The others say something about the person who opened it, so they stay
 * on the device: do not log them, and do not add them to a report.
 */
export type PageVerdict =
  | "may_analyse"
  | "unknown"
  | "browser_page"
  | "home_network"
  | PrivateKind
  | "excluded_by_ally"
  | "private_field";

/** A form field, described without what is typed in it. */
export interface PageField {
  /** Its `type`, such as `password`. */
  kind: string;
  autocomplete: string;
  /** Its `name`, or its `id` if it has none. */
  name: string;
  /** Whether a person can see it. `null` if that is not known. */
  shown: boolean | null;
}

export interface PageFrame {
  url: string;
  shown: boolean | null;
}

/** What the rule needs to know about a page. `null` stands for what is not known, and never for "none". */
export interface Page {
  /** The address that the browser shows, also after a page changed it without loading again. */
  url: string;
  /** Every form field, with those in frames and shadow roots that can be read. */
  fields: readonly PageField[] | null;
  frames: readonly PageFrame[] | null;
}

interface Address {
  host: string;
  path: string[];
}

/** By name, what is left out there: everything, or what begins with the parts of a path. */
const RULES = new Map<string, { path: string[]; kind: PrivateKind }[]>();
for (const [kind, sites] of Object.entries(SITES) as [PrivateKind, string][]) {
  for (const entry of wordsIn(sites)) {
    const [name, ...path] = entry.split("/") as [string, ...string[]];
    RULES.set(name, [...(RULES.get(name) ?? []), { path, kind }]);
  }
}
const NETWORKS: ReadonlySet<string> = new Set(wordsIn(NETWORK_NAMES));
const LABELS: ReadonlyMap<string, PrivateKind> = new Map(Object.entries(HOST_LABELS));
const FILLS: ReadonlySet<string> = new Set(wordsIn(AUTOCOMPLETE));
const PARTS = wordsIn(FIELD_PARTS);
const WORDS: ReadonlySet<string> = new Set(wordsIn(FIELD_WORDS));
const PRIVATE_HOST_LABELS: ReadonlySet<string> = new Set(wordsIn(PRIVATE_PAGE_HOST_LABELS));
const PRIVATE_PATH_SEGMENTS: ReadonlySet<string> = new Set(wordsIn(PRIVATE_PAGE_PATH_SEGMENTS));
const PAGE_EXTENSIONS: ReadonlySet<string> = new Set(["asp", "aspx", "htm", "html", "jsp", "php"]);

function wordsIn(text: string): string[] {
  return text.split(/\s+/).filter(Boolean);
}

/**
 * Whether content analysis may look at `page`. It has to be asked again whenever the page changes its address or its
 * fields.
 *
 * `excludedSites` are those in the signed policy, or `null` if they are not known. A policy cannot open anything that is
 * left out here.
 */
export function judgePage(page: Page, excludedSites: readonly string[] | null): PageVerdict {
  const address = readAddress(page.url);
  if (typeof address === "string") return address;
  const kind = privateKind(address);
  if (kind) return kind;
  // Nobody can say which site a malformed entry was meant to protect.
  if (!excludedSites?.every(isHostName)) return "unknown";
  if (namesAbove(address.host).some((name) => excludedSites.includes(name))) return "excluded_by_ally";
  if (!page.fields || !page.frames) return "unknown";
  if (isPrivatePage(address)) {
    const hasPrivateField = page.fields.some((field) => field.shown !== false && isPrivateField(field));
    if (hasPrivateField || page.frames.some(takesPayment)) return "private_field";
  }
  return "may_analyse";
}

/** Reads an address as the browser writes it. One that is written in another way is not known. */
function readAddress(url: string): Address | "unknown" | "browser_page" | "home_network" {
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(url)?.[1]?.toLowerCase();
  if (!scheme) return "unknown";
  if (scheme !== "http" && scheme !== "https") return "browser_page";
  const [, authority, path] = /^[^:]+:\/\/([^/?#]*)([^?#]*)/.exec(url) ?? [];
  if (authority === undefined || path === undefined) return "unknown";
  if (authority.startsWith("[")) return "home_network";
  const host = /^([a-z0-9_.-]+?)\.?(?::[0-9]*)?$/i.exec(authority)?.[1]?.toLowerCase();
  if (!host) return "unknown";
  const top = host.includes(".") ? host.slice(host.lastIndexOf(".") + 1) : "";
  // The last part of a name is never a number, so this is an IP address.
  if (/^[0-9]*$/.test(top) || PRIVATE_TOP_LEVELS.has(top) || namesAbove(host).some((name) => NETWORKS.has(name))) {
    return "home_network";
  }
  const [name, ...rest] = host.split(".") as [string, ...string[]];
  const isSharedSuffix = rest.length === 1 && top.length === 2 && SHARED_SECOND_LEVELS.has(name);
  return isHostName(host) && !isSharedSuffix ? { host, path: pathParts(path) } : "unknown";
}

/** `is_host_name` in crates/vigil-core/src/content.rs. */
function isHostName(host: string): boolean {
  const labels = host.split(".");
  const top = labels.at(-1) ?? "";
  return (
    host.length <= 253 &&
    labels.length > 1 &&
    labels.every((label) => /^(?!-)[a-z0-9-]{1,63}$/.test(label) && !label.endsWith("-")) &&
    (/^[a-z]{2,}$/.test(top) || top.startsWith("xn--"))
  );
}

/** Why Vigil itself leaves out everything at this address, if it does. */
function privateKind({ host, path }: Address): PrivateKind | null {
  const names = namesAbove(host);
  const rules = names.flatMap((name) => RULES.get(name) ?? []);
  const listed = rules.find((rule) => rule.path.every((part, at) => path[at] === part));
  if (listed) return listed.kind;
  if (names.some((name) => HELP_SITES.has(name))) return "help";
  // `mail.example.com` is the mail of a company, and `mail.ru` a site of that name.
  return names.length > 2 ? (LABELS.get(host.slice(0, host.indexOf("."))) ?? null) : null;
}

/** `host` and every name above it: `a.example.com`, `example.com`, `com`. */
function namesAbove(host: string): string[] {
  const labels = host.split(".");
  return labels.map((_, at) => labels.slice(at).join("."));
}

function pathParts(path: string): string[] {
  return path
    .split("/")
    .filter(Boolean)
    .map(toSmallLetters);
}

/** Changes only the letters of ASCII, as Rust does. */
function toSmallLetters(text: string): string {
  return text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
}

/**
 * Whether this address is a dedicated sign-in, authentication or checkout page.
 *
 * On ordinary content pages, embedded login forms and payment widgets are skipped at the
 * field/frame level instead of excluding the entire page.
 */
function isPrivatePage({ host, path }: Address): boolean {
  const dot = host.indexOf(".");
  if (dot > 0 && host.indexOf(".", dot + 1) > 0 && PRIVATE_HOST_LABELS.has(host.slice(0, dot))) {
    return true;
  }
  return path.some((part) => {
    const ext = part.lastIndexOf(".");
    const stem = ext > 0 && PAGE_EXTENSIONS.has(part.slice(ext + 1)) ? part.slice(0, ext) : part;
    return PRIVATE_PATH_SEGMENTS.has(stem);
  });
}

function takesPayment({ url, shown }: PageFrame): boolean {
  const address = shown === false ? "unknown" : readAddress(url);
  return typeof address !== "string" && privateKind(address) === "finance";
}

function isPrivateField({ kind, autocomplete, name }: PageField): boolean {
  const fills = wordsIn(toSmallLetters(autocomplete));
  // The words of a name such as `card-number`, `card_number` or `cardNumber`.
  const words = toSmallLetters(name.replace(/([a-z0-9])(?=[A-Z])/g, "$1 "))
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const joined = words.join("");
  return (
    toSmallLetters(kind.trim()) === "password" ||
    fills.some((fill) => fill.startsWith("cc-") || FILLS.has(fill)) ||
    PARTS.some((part) => joined.includes(part)) ||
    words.some((word) => WORDS.has(word))
  );
}
