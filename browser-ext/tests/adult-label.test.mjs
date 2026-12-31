// Zero-dependency Node.js unit tests for pages that label themselves as adult (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { blocksLabelledPages, isBlockedForLabel } from "../dist/adult-label.js";
import { DEFAULT_POLICY } from "../dist/policy.js";

test("labelled pages are blocked wherever the list of explicit words is on, which is the default", () => {
  assert.equal(blocksLabelledPages(DEFAULT_POLICY), true);
  assert.equal(blocksLabelledPages({ search_query_deny_lists: [" CC0-Explicit-Terms-v1 "] }), true);
  for (const lists of [undefined, [], ["cc0-gambling-terms-v1"]]) {
    assert.equal(blocksLabelledPages({ search_query_deny_lists: lists }), false);
  }
});

test("a website that the settings allow stays open, and so does no other", () => {
  const policy = { ...DEFAULT_POLICY, domains_allow: ["*.allowed.test"] };
  assert.equal(isBlockedForLabel("www.allowed.test", policy), false);
  assert.equal(isBlockedForLabel("notallowed.test", policy), true);
});

test("every place to get help stays open", () => {
  const toml = fs.readFileSync(new URL("../../data/list-sources.toml", import.meta.url), "utf8");
  const [, sites] = /^help_sites = \[\n([^\]]*)^\]/m.exec(toml);
  const names = [...sites.matchAll(/^ +"([^"]+)"/gm)].map(([, site]) => site);
  assert.ok(names.length >= 25);
  for (const name of names) {
    for (const host of [name, `www.${name}`, `${name}.`]) assert.equal(isBlockedForLabel(host, DEFAULT_POLICY), false, host);
    assert.equal(isBlockedForLabel(`not${name}`, DEFAULT_POLICY), true, name);
  }
  for (const removed of ["nofap.com", "scarleteen.com", "sexetc.org", "plannedparenthood.org", "nhs.uk", "harmreduction.org"]) {
    assert.equal(isBlockedForLabel(removed, DEFAULT_POLICY), true, removed);
  }
});
