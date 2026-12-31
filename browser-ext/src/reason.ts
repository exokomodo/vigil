// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Why a page was blocked, in the words that `blocked.html` shows.

import type { PictureHost } from "./daemon-link.js";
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
  policy_unreadable:
    "Vigil's settings in this browser are missing or damaged, so it opens nothing but places to get help. " +
    "Ask your ally, or whoever manages this device, to repair them.",
};

/** A sentence for `reason`, which comes from the address of the block page and can be anything. */
export function describeReason(reason: string | null): string {
  return reason !== null && Object.hasOwn(SENTENCES, reason) ? SENTENCES[reason as BlockReason] : "Unknown";
}

/** Whether `reason` says that Vigil itself is not working as it should. */
export function isWarning(reason: string | null): boolean {
  return reason === "list_missing" || reason === "daemon_silent" || reason === "policy_unreadable";
}

const ASK_FOR_EXCEPTION =
  "If this page should not be blocked, ask your ally for an exception. If it does not work here after they approve it, " +
  "tell them that this browser may not be connected to Vigil. Whoever set up this computer can then change the settings " +
  "of the extension.";

/** What somebody can do about a block for `reason`, or null if the sentence for the reason says that already. */
export function whatToDo(reason: string | null): string | null {
  switch (reason) {
    case "daemon_silent":
      // No exception arrives without the daemon. Loading the block page again does not open the website.
      return "Open the website again in a minute. If this stays, tell your ally that Vigil on this computer is not answering.";
    case "page_part":
    case "page_step":
    case "policy_unreadable":
      return null;
    default:
      return ASK_FOR_EXCEPTION;
  }
}

/**
 * The rule that matched, in words, or null if there are none for it. `detail` is what `background.ts` gives with
 * `reason`. Both come from the address of the block page and can be anything.
 */
export function describeRule(reason: string | null, detail: string | null): string | null {
  switch (reason) {
    case "domain_deny":
      return detail && `Blocked website: ${detail}`;
    case "url_path_deny":
      return detail && `Blocked part of an address: ${detail}`;
    case "search_query_keyword_deny": {
      // The list, where the search was, and the term.
      const term = detail?.split(":").slice(2).join(":");
      return term ? `Blocked word or phrase: ${term}` : null;
    }
    case "image_search_deny":
      return "Image search is blocked";
    case "video_search_deny":
      return "Video search is blocked";
    case "adult_label":
      return "Pages that label themselves as adult are blocked";
    case "signed_policy_deny":
      return "Websites that your ally's rules block";
    case "not_listed":
    case "page_part":
    case "page_step":
    case "list_missing":
    case "daemon_silent":
      return "Only approved websites open";
    case "policy_unreadable":
      return "Without settings, no other website opens. A setting of the wrong type, such as text in place of a list, counts as missing.";
    default:
      return null;
  }
}

/** Why the pictures of a document are hidden. `daemon_silent` if nobody could say what its website is. */
export type HiddenPicturesReason = Exclude<PictureHost, "known" | "approved"> | "daemon_silent";

/** What a page says about its pictures that are hidden: what, why, and what to do. */
export interface PicturesNotice {
  title: string;
  text: string;
}

/** The notice for a page at `host`. */
export function describeHiddenPictures(host: string, reason: HiddenPicturesReason): PicturesNotice {
  const why: Record<HiddenPicturesReason, string> = {
    unknown: `Your ally has not approved ${host}, and it is not on the list of known websites.`,
    list_missing:
      "Vigil has no list of known websites to look in, so it hides pictures wherever your ally has not approved the website.",
    daemon_silent:
      "Vigil on this computer did not say whether this website is known. It may not be running, or it needs an update.",
  };
  const how =
    reason === "daemon_silent"
      ? "Load the page again in a minute. If this stays, tell your ally."
      : `To see the pictures, ask your ally to approve ${reason === "unknown" ? "it" : host}, then load the page again.`;
  return { title: "Vigil hides the pictures on this website.", text: `${why[reason]} ${how} Text and links still work.` };
}
