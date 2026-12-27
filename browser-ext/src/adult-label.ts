// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Which pages that label themselves as adult are blocked. `content.ts` reads the label, and says only that there is one.

import { domainMatchesPattern, type ExtensionPolicy } from "./filter.js";
import { isHelpSite } from "./usage.js";

/** Whoever blocks these searches does not expect the pages to open. */
const ADULT_LIST = "cc0-explicit-terms-v1";

/** Whether `policy` blocks pages that label themselves as adult. This is the one place that decides it. */
export function blocksLabelledPages(policy: ExtensionPolicy): boolean {
  return (policy.search_query_deny_lists ?? []).some((list) => list.trim().toLowerCase() === ADULT_LIST);
}

/** Whether a page of `host` is blocked for its label. The label is from the page, so all it can do is block that page. */
export function isBlockedForLabel(host: string, policy: ExtensionPolicy): boolean {
  const isAllowed = (policy.domains_allow ?? []).some((pattern) => domainMatchesPattern(host, pattern));
  return blocksLabelledPages(policy) && !isAllowed && !isHelpSite(host);
}
