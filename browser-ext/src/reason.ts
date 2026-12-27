// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Why a page was blocked, in the words that `blocked.html` shows.

import type { UrlEvaluationResult } from "./filter.js";
import type { MediaSearchBlock } from "./media-search.js";

/** Why a page is blocked under a policy that blocks every site that nobody listed. */
export type UnlistedReason =
  | "not_listed"
  | "page_part"
  | "page_step"
  | "signed_policy_deny"
  | "list_missing"
  | "daemon_silent";

/** What `background.ts` can give as the reason of a block. */
export type BlockReason =
  | Exclude<UrlEvaluationResult["reason"], "active_grant" | "default_allow">
  | MediaSearchBlock["reason"]
  | "adult_label"
  | UnlistedReason
  | "policy_unreadable";

const SENTENCES: Readonly<Record<BlockReason, string>> = {
  domain_deny: "This website is blocked.",
  url_path_deny: "This part of the website is blocked.",
  search_query_keyword_deny: "The search contains a word or phrase that is blocked.",
  image_search_deny: "Searching for images is blocked.",
  video_search_deny: "Searching for videos is blocked.",
  adult_label: "This page labels itself as adult.",
  not_listed: "Nobody has approved this website yet.",
  page_part: "This address only delivers parts of other websites. It does not open as a page.",
  page_step: "This page opens only as a step of another website, such as signing in. Go to that website and start there.",
  signed_policy_deny: "The rules that your ally signed block this website.",
  list_missing: "Vigil cannot use its list of websites right now. Until it can, it opens only what your ally approved by name.",
  daemon_silent:
    "Vigil on this computer did not say whether this website may open. It may not be running, or it needs an update.",
  policy_unreadable: "The settings of the extension cannot be read. Until they can, it blocks every page.",
};

/** A sentence for `reason`, which comes from the address of the block page and can be anything. */
export function describeReason(reason: string | null): string {
  return reason !== null && Object.hasOwn(SENTENCES, reason) ? SENTENCES[reason as BlockReason] : "Unknown";
}
