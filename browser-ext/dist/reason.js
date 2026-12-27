// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Why a page was blocked, in the words that `blocked.html` shows.
const SENTENCES = {
    domain_deny: "This website is blocked.",
    url_path_deny: "This part of the website is blocked.",
    search_query_keyword_deny: "The search contains a word or phrase that is blocked.",
    image_search_deny: "Searching for images is blocked.",
    video_search_deny: "Searching for videos is blocked.",
    adult_label: "This page labels itself as adult.",
    policy_unreadable: "The settings of the extension cannot be read. Until they can, it blocks every page.",
};
/** A sentence for `reason`, which comes from the address of the block page and can be anything. */
export function describeReason(reason) {
    return reason !== null && Object.hasOwn(SENTENCES, reason) ? SENTENCES[reason] : "Unknown";
}
