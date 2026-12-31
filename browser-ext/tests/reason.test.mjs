// Zero-dependency Node.js unit tests for the reason on the block page (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";

import * as distReason from "../dist/reason.js";
import * as tsReason from "../src/reason.ts";

for (const [label, { describeReason, describeRule, isWarning, whatToDo }] of [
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

  test(`[${label}] the page says what to do, and names no exception where none can help`, () => {
    for (const reason of ["domain_deny", "search_query_keyword_deny", "not_listed", "list_missing", "made_up", null]) {
      assert.match(whatToDo(reason), /ask your ally for an exception/);
    }
    // Loading the block page again would show only the block page.
    assert.match(whatToDo("daemon_silent"), /^Open the website again in a minute\..* tell your ally/);
    assert.doesNotMatch(whatToDo("daemon_silent"), /exception/);
    for (const reason of ["page_part", "page_step", "policy_unreadable"]) assert.equal(whatToDo(reason), null);
    assert.match(describeReason("policy_unreadable"), /Ask your ally, or whoever manages this device, to repair them/);
  });

  test(`[${label}] only a block because Vigil itself does not work is a warning`, () => {
    for (const reason of ["list_missing", "daemon_silent", "policy_unreadable"]) assert.equal(isWarning(reason), true, reason);
    for (const reason of ["domain_deny", "adult_label", "search_query_keyword_deny", "not_listed", "made_up", null]) {
      assert.equal(isWarning(reason), false, String(reason));
    }
  });

  test(`[${label}] the rule is in words, or unknown if nobody can tell`, () => {
    for (const [reason, detail, words] of [
      ["search_query_keyword_deny", "cc0-bypass-terms-v1:q:free vpn", "Blocked word or phrase: free vpn"],
      ["search_query_keyword_deny", "custom:form:a:b", "Blocked word or phrase: a:b"],
      ["domain_deny", "*.casino.example", "Blocked website: *.casino.example"],
      ["url_path_deny", "/adult/", "Blocked part of an address: /adult/"],
      ["not_listed", "unlisted_sites", "Only approved websites open"],
      ["search_query_keyword_deny", "made up", null],
      ["search_query_keyword_deny", null, null],
      ["domain_deny", null, null],
      ["constructor", "unlisted_sites", null],
      [null, null, null],
    ]) {
      assert.equal(describeRule(reason, detail), words);
    }
    // The ally's rules, and not the lack of an approval.
    assert.doesNotMatch(describeRule("signed_policy_deny", "unlisted_sites"), /approved/);
    assert.match(describeRule("policy_unreadable", "managed settings"), /wrong type/);
  });
}
