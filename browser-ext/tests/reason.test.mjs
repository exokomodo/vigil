// Zero-dependency Node.js unit tests for the reason on the block page (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";

import * as distReason from "../dist/reason.js";
import * as tsReason from "../src/reason.ts";

for (const [label, { describeReason }] of [
  ["dist/reason.js", distReason],
  ["src/reason.ts", tsReason],
]) {
  test(`[${label}] each reason is a sentence of its own, and anything else is unknown`, () => {
    const reasons = [
      "domain_deny",
      "url_path_deny",
      "search_query_keyword_deny",
      "image_search_deny",
      "video_search_deny",
      "adult_label",
      "not_listed",
      "page_part",
      "page_step",
      "signed_policy_deny",
      "list_missing",
      "daemon_silent",
      "policy_unreadable",
    ];
    const sentences = reasons.map(describeReason);
    assert.equal(new Set(sentences).size, reasons.length);
    for (const sentence of sentences) assert.match(sentence, /^[A-Z].*\.$/);
    for (const other of [null, "", "constructor", "default_allow"]) {
      assert.equal(describeReason(other), "Unknown");
    }
  });
}
