// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Layer 3 URL-path, search-query keyword, UnlockGrant, and DOM safe-mode filter
// matching `crates/vigil-core/src/url_filter.rs` semantics without TLS MITM.

export const SEARCH_QUERY_PARAMS: readonly string[] = [
  "q",
  "query",
  "search_query",
  "p",
  "text",
];

export const BUILTIN_KEYWORD_LISTS: Readonly<Record<string, readonly string[]>> = {
  "cc0-explicit-terms-v1": [
    "porn",
    "pornhub",
    "xvideos",
    "xnxx",
    "xxx",
    "nsfw",
    "hentai",
    "onlyfans",
    "camgirl",
    "camgirls",
    "livecams",
    "adult video",
    "adult videos",
    "explicit video",
    "explicit videos",
    "erotica",
    "stripchat",
    "chaturbate",
    "brazzers",
    "redtube",
    "youporn",
    "xhamster",
    "rule34",
  ],
  "cc0-bypass-terms-v1": [
    "free web proxy",
    "unblock porn",
    "bypass content filter",
    "anonymous proxy site",
  ],
  "cc0-gambling-terms-v1": [
    "online casino",
    "best online casinos",
    "new online casinos",
    "top online casinos",
    "crypto casino",
    "crypto casinos",
    "bitcoin casino",
    "real money casino",
    "casino bonus",
    "casino bonuses",
    "casino free spins",
    "no deposit bonus",
    "no deposit casino",
    "free spins no deposit",
    "play online slots",
    "best online slots",
    "real money slots",
    "slots real money",
    "real money poker",
    "poker real money",
    "online roulette",
    "online blackjack",
    "sportsbook promo",
    "sportsbook promos",
    "sportsbook bonus",
    "best sportsbook",
    "best sportsbooks",
    "online sportsbook",
    "free bet",
    "free bets",
    "best betting site",
    "best betting sites",
    "new betting sites",
    "best betting app",
    "best betting apps",
    "betting promo",
    "betting bonus",
    "betting odds",
    "betting tips",
    "best bets today",
    "parlay picks",
    "accumulator tips",
    "casino not on gamstop",
    "casinos not on gamstop",
    "betting sites not on gamstop",
    "non gamstop",
    "casino ohne oasis",
    "casinos ohne oasis",
    "wettanbieter ohne oasis",
    "casino online",
    "casinos online",
    "casino en línea",
    "casino en linea",
    "bono sin depósito",
    "bono sin deposito",
    "apuestas gratis",
    "mejores casas de apuestas",
    "pronósticos apuestas",
    "pronosticos apuestas",
    "cassino online",
    "cassinos online",
    "bônus sem depósito",
    "bonus sem deposito",
    "aposta grátis",
    "apostas grátis",
    "apostas gratis",
    "melhores casas de apostas",
    "casino en ligne",
    "casinos en ligne",
    "bonus sans dépôt",
    "bonus sans depot",
    "pari gratuit",
    "meilleur site de paris sportifs",
    "meilleurs sites de paris sportifs",
    "bonus ohne einzahlung",
    "casino ohne einzahlung",
    "freispiele ohne einzahlung",
    "gratiswette",
    "gratiswetten",
    "wettbonus",
    "beste wettanbieter",
    "bonus senza deposito",
    "scommesse gratis",
    "migliori siti scommesse",
    "casino non aams",
    "siti non aams",
  ],
};

export const DEFAULT_DOM_SAFE_MODE_SELECTORS: readonly string[] = [
  "[data-nsfw='true']",
  "[data-over18='true']",
  ".nsfw-blur-container",
  "iframe[src*='/adult/']",
  "iframe[src*='/nsfw']",
];

export interface UnlockGrantScope {
  type:
    | "allow_domain"
    | "allow_app"
    | "captive_portal_bypass"
    | "pause_filtering"
    | "travel_window"
    | "unenroll";
  value?: string;
}

export interface UnlockGrant {
  grant_id: string;
  device_id: string;
  scope: UnlockGrantScope;
  not_before: number;
  expires_at: number;
}

export interface ExtensionPolicy {
  device_id?: string;
  user_id?: string;
  ally_public_key?: string;
  server_public_key?: string;
  fail_closed_on_clock_tamper?: boolean;
  domains_allow?: string[];
  domains_deny?: string[];
  url_path_deny?: string[];
  search_query_deny_lists?: string[];
  custom_search_terms?: string[];
  dom_safe_mode_selectors?: string[];
  block_image_search?: boolean;
  block_video_search?: boolean;
}

export interface ClockContext {
  trustedNow: number;
  clockTampered?: boolean;
}

export interface ParsedUrlComponents {
  host: string;
  normalizedPath: string;
  rawQuery: string;
  queryParams: Array<[string, string]>;
}

export interface UrlEvaluationResult {
  allowed: boolean;
  host: string;
  normalizedPath: string;
  reason:
    | "active_grant"
    | "domain_deny"
    | "url_path_deny"
    | "search_query_keyword_deny"
    | "default_allow";
  detail: string;
}

const MAX_PERCENT_DECODE_PASSES = 3;

export function normalizeDomain(domain: string): string {
  return domain.trim().replace(/\.+$/, "").toLowerCase();
}

export function percentDecodeRepeated(input: string, plusAsSpace: boolean): string {
  let current = input;
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES; pass++) {
    const next = percentDecodeOnce(current, plusAsSpace);
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

function percentDecodeOnce(input: string, plusAsSpace: boolean): string {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "+" && plusAsSpace) {
      bytes.push(0x20);
      continue;
    }
    if (ch === "%" && i + 2 < input.length) {
      const hex = input.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    const encoded = new TextEncoder().encode(ch);
    for (const b of encoded) {
      bytes.push(b);
    }
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
}

export function normalizeUrlPath(rawPath: string): string {
  const decoded = percentDecodeRepeated(rawPath, false)
    .toLowerCase()
    .replace(/\\/g, "/");
  const collapsed = decoded.replace(/\/+/g, "/");
  return collapsed.startsWith("/") ? collapsed : `/${collapsed}`;
}

export function normalizeSearchText(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

export function containsWholeTerm(normalizedQuery: string, normalizedTerm: string): boolean {
  if (!normalizedTerm || normalizedQuery.length < normalizedTerm.length) {
    return false;
  }
  let searchFrom = 0;
  while (true) {
    const idx = normalizedQuery.indexOf(normalizedTerm, searchFrom);
    if (idx === -1) {
      return false;
    }
    const end = idx + normalizedTerm.length;
    const leftOk = idx === 0 || normalizedQuery[idx - 1] === " ";
    const rightOk = end === normalizedQuery.length || normalizedQuery[end] === " ";
    if (leftOk && rightOk) {
      return true;
    }
    searchFrom = idx + 1;
  }
}

export function parseUrlComponents(rawUrl: string): ParsedUrlComponents {
  const trimmed = rawUrl.trim();
  const schemeIdx = trimmed.indexOf("://");
  const afterScheme = schemeIdx >= 0 ? trimmed.slice(schemeIdx + 3) : trimmed;
  const beforeHash = afterScheme.split("#")[0] ?? afterScheme;
  const qIdx = beforeHash.indexOf("?");
  const authorityAndPath = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
  const rawQuery = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : "";

  const slashIdx = authorityAndPath.indexOf("/");
  const authority = slashIdx >= 0 ? authorityAndPath.slice(0, slashIdx) : authorityAndPath;
  const rawPath = slashIdx >= 0 ? authorityAndPath.slice(slashIdx) : "/";

  const hostPort = authority.includes("@")
    ? authority.slice(authority.lastIndexOf("@") + 1)
    : authority;
  let hostRaw = hostPort;
  if (hostPort.startsWith("[")) {
    const endBracket = hostPort.indexOf("]");
    hostRaw = endBracket >= 0 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
  } else {
    const colon = hostPort.indexOf(":");
    hostRaw = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
  }

  const queryParams: Array<[string, string]> = [];
  if (rawQuery.length > 0) {
    for (const pair of rawQuery.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const rawKey = eq >= 0 ? pair.slice(0, eq) : pair;
      const rawVal = eq >= 0 ? pair.slice(eq + 1) : "";
      const key = percentDecodeRepeated(rawKey, true).trim().toLowerCase();
      const val = percentDecodeRepeated(rawVal, true);
      if (key) {
        queryParams.push([key, val]);
      }
    }
  }

  return {
    host: normalizeDomain(hostRaw),
    normalizedPath: normalizeUrlPath(rawPath),
    rawQuery,
    queryParams,
  };
}

function domainMatchesPattern(host: string, rawPattern: string): boolean {
  const pattern = normalizeDomain(rawPattern);
  if (!pattern) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2).replace(/^\.+/, "");
    return host === suffix || host.endsWith(`.${suffix}`);
  }
  return host === pattern;
}

function pathMatchesPattern(normalizedPath: string, rawPattern: string): boolean {
  const normPattern = percentDecodeRepeated(rawPattern.trim(), false)
    .toLowerCase()
    .replace(/\/+/g, "/");
  if (!normPattern) return false;

  if (normPattern.endsWith("/")) {
    const trimmed = normPattern.replace(/\/+$/, "");
    return normalizedPath === trimmed || normalizedPath.includes(normPattern);
  }

  let searchStart = 0;
  while (true) {
    const idx = normalizedPath.indexOf(normPattern, searchStart);
    if (idx === -1) return false;
    const end = idx + normPattern.length;
    if (
      end === normalizedPath.length ||
      "/ ?&#.-".includes(normalizedPath[end] ?? "")
    ) {
      return true;
    }
    searchStart = idx + 1;
  }
}

function findActiveGrant(
  policy: ExtensionPolicy,
  grants: readonly UnlockGrant[],
  host: string,
  clock: ClockContext,
): string | null {
  const failClosed = policy.fail_closed_on_clock_tamper ?? true;
  if (clock.clockTampered && failClosed) {
    return null;
  }
  for (const grant of grants) {
    if (policy.device_id && grant.device_id !== policy.device_id) {
      continue;
    }
    if (clock.trustedNow < grant.not_before || clock.trustedNow > grant.expires_at) {
      continue;
    }
    if (
      grant.scope.type === "pause_filtering" ||
      grant.scope.type === "captive_portal_bypass"
    ) {
      return grant.grant_id;
    }
    if (
      grant.scope.type === "allow_domain" &&
      grant.scope.value &&
      domainMatchesPattern(host, grant.scope.value)
    ) {
      return grant.grant_id;
    }
  }
  return null;
}

export function evaluateUrl(
  rawUrl: string,
  policy: ExtensionPolicy,
  grants: readonly UnlockGrant[] = [],
  clock: ClockContext = { trustedNow: Math.floor(Date.now() / 1000), clockTampered: false },
): UrlEvaluationResult {
  const parsed = parseUrlComponents(rawUrl);

  const activeGrantId = findActiveGrant(policy, grants, parsed.host, clock);
  if (activeGrantId) {
    return {
      allowed: true,
      host: parsed.host,
      normalizedPath: parsed.normalizedPath,
      reason: "active_grant",
      detail: activeGrantId,
    };
  }

  for (const deniedDomain of policy.domains_deny ?? []) {
    if (parsed.host && domainMatchesPattern(parsed.host, deniedDomain)) {
      return {
        allowed: false,
        host: parsed.host,
        normalizedPath: parsed.normalizedPath,
        reason: "domain_deny",
        detail: deniedDomain,
      };
    }
  }

  const decodedPathAndQuery = parsed.rawQuery
    ? `${parsed.normalizedPath}?${percentDecodeRepeated(parsed.rawQuery, false).toLowerCase()}`
    : parsed.normalizedPath;

  for (const pathRule of policy.url_path_deny ?? []) {
    const target = pathRule.includes("?") ? decodedPathAndQuery : parsed.normalizedPath;
    if (pathMatchesPattern(target, pathRule)) {
      return {
        allowed: false,
        host: parsed.host,
        normalizedPath: parsed.normalizedPath,
        reason: "url_path_deny",
        detail: pathRule,
      };
    }
  }

  const activeTerms: Array<[string, string]> = [];
  for (const listName of policy.search_query_deny_lists ?? []) {
    const key = listName.trim().toLowerCase();
    const listTerms = BUILTIN_KEYWORD_LISTS[key];
    if (listTerms) {
      for (const term of listTerms) {
        activeTerms.push([key, normalizeSearchText(term)]);
      }
    }
  }
  for (const custom of policy.custom_search_terms ?? []) {
    const norm = normalizeSearchText(custom);
    if (norm) {
      activeTerms.push(["custom", norm]);
    }
  }

  if (activeTerms.length > 0) {
    for (const [paramKey, paramVal] of parsed.queryParams) {
      if (!SEARCH_QUERY_PARAMS.includes(paramKey)) {
        continue;
      }
      const normQuery = normalizeSearchText(paramVal);
      if (!normQuery) continue;
      for (const [listName, term] of activeTerms) {
        if (containsWholeTerm(normQuery, term)) {
          return {
            allowed: false,
            host: parsed.host,
            normalizedPath: parsed.normalizedPath,
            reason: "search_query_keyword_deny",
            detail: `${listName}:${paramKey}:${term}`,
          };
        }
      }
    }
  }

  return {
    allowed: true,
    host: parsed.host,
    normalizedPath: parsed.normalizedPath,
    reason: "default_allow",
    detail: "clean",
  };
}

export function collectSafeModeSelectors(
  policy: ExtensionPolicy,
  grants: readonly UnlockGrant[] = [],
  host = "",
  clock: ClockContext = { trustedNow: Math.floor(Date.now() / 1000), clockTampered: false },
): string[] {
  if (host && findActiveGrant(policy, grants, normalizeDomain(host), clock)) {
    return [];
  }
  const merged = new Set<string>(DEFAULT_DOM_SAFE_MODE_SELECTORS);
  for (const sel of policy.dom_safe_mode_selectors ?? []) {
    const trimmed = sel.trim();
    if (trimmed) {
      merged.add(trimmed);
    }
  }
  return Array.from(merged);
}
