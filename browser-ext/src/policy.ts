// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Reads the extension's policy from what the browser's managed storage returned.

import { isKnownList, type ExtensionPolicy } from "./filter.js";
import type { Keywords, SignedRules } from "./grants.js";

/** What applies when no administrator installed the extension, and to each setting that is not managed. */
export const DEFAULT_POLICY: Readonly<ExtensionPolicy> = {
  fail_closed_on_clock_tamper: true,
  url_path_deny: ["/r/nsfw", "/adult/"],
  search_query_deny_lists: ["cc0-explicit-terms-v1"],
};

/**
 * The policy in `managed`, or null when a setting has the wrong type. Firefox passes such a setting on. Chromium
 * checks each one against `managed_schema.json` and leaves it out, so here it looks like one that is not managed.
 */
export function readPolicy(managed: Readonly<Record<string, unknown>>): ExtensionPolicy | null {
  const policy: ExtensionPolicy = { ...DEFAULT_POLICY };
  for (const key of ["device_id", "user_id", "ally_public_key", "server_public_key"] as const) {
    const value = managed[key];
    if (value === undefined) continue;
    if (typeof value !== "string") return null;
    policy[key] = value;
  }
  for (const key of [
    "fail_closed_on_clock_tamper",
    "block_image_search",
    "block_video_search",
    "block_unlisted_sites",
    "hide_unknown_site_images",
  ] as const) {
    const value = managed[key];
    if (value === undefined) continue;
    if (typeof value !== "boolean") return null;
    policy[key] = value;
  }
  for (const key of [
    "domains_allow",
    "domains_deny",
    "url_path_deny",
    "search_query_deny_lists",
    "custom_search_terms",
    "dom_safe_mode_selectors",
  ] as const) {
    const value = managed[key];
    if (value === undefined) continue;
    if (!isStringArray(value)) return null;
    policy[key] = value;
  }
  return policy;
}

/**
 * `managed` with the search words and addresses that the ally signed as well. Something is blocked if either names it, so
 * neither opens what the other blocks.
 */
export function withSigned(managed: ExtensionPolicy, rules: SignedRules | null | undefined): ExtensionPolicy {
  const both = (field: keyof Keywords): string[] => [
    ...new Set([...(managed[field] ?? []), ...(rules?.keywords?.[field] ?? [])]),
  ];
  return {
    ...managed,
    url_path_deny: both("url_path_deny"),
    search_query_deny_lists: both("search_query_deny_lists"),
  };
}

/** Whether this extension has every list of search words that `rules` name. No search is blocked for another one. */
export function hasListsOf(rules: SignedRules | null): boolean {
  return (rules?.keywords?.search_query_deny_lists ?? []).every(isKnownList);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}
