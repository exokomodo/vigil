// Zero-dependency Node.js unit tests for the places to get help on the block page (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distHelp from "../dist/help.js";
import { BUILTIN_KEYWORD_LISTS, evaluateUrl } from "../src/filter.ts";
import * as tsHelp from "../src/help.ts";
import { subjectOf } from "../src/usage.ts";

/** `help_sites` in data/list-sources.toml, which no list of sites can block. */
function helpSites() {
  const toml = fs.readFileSync(new URL("../../data/list-sources.toml", import.meta.url), "utf8");
  const [, sites] = /^help_sites = \[\n([^\]]*)^\]/m.exec(toml);
  return new Set([...sites.matchAll(/^ +"([^"]+)"/gm)].map(([, site]) => site));
}

for (const [label, mod] of [
  ["dist/help.js", distHelp],
  ["src/help.ts", tsHelp],
]) {
  const names = (reason, detail) => mod.helpFor(reason, detail).map(({ name }) => name);

  test(`[${label}] a blocked search for a bet, pornography or alcohol comes with places to get help`, () => {
    for (const [list, search, place] of [
      ["cc0-gambling-terms-v1", "online casino addiction", "Gamblers Anonymous"],
      ["cc0-explicit-terms-v1", "porn addiction", "Sex Addicts Anonymous"],
      ["cc0-alcohol-terms-v1", "vodka delivery", "Alcoholics Anonymous"],
    ]) {
      const { reason, detail } = evaluateUrl(
        `https://www.google.com/search?q=${encodeURIComponent(search)}`,
        { search_query_deny_lists: [list] },
        [],
        { trustedNow: 1_500 },
      );
      assert.ok(names(reason, detail).includes(place), search);
    }
  });

  test(`[${label}] a page that labels itself as adult comes with the places of a search for pornography`, () => {
    assert.deepEqual(
      mod.helpFor("adult_label", "the label of the page"),
      mod.helpFor("search_query_keyword_deny", "cc0-explicit-terms-v1:q:porn"),
    );
    assert.ok(names("adult_label", null).includes("Sex Addicts Anonymous"));
  });

  test(`[${label}] any other block, and an address somebody made up, comes with none`, () => {
    assert.deepEqual(names("search_query_keyword_deny", "cc0-bypass-terms-v1:q:free web proxy"), []);
    assert.deepEqual(names("search_query_keyword_deny", "custom:q:forbidden words"), []);
    assert.deepEqual(names("url_path_deny", "cc0-gambling-terms-v1:q:free bet"), []);
    assert.deepEqual(names("search_query_keyword_deny", "constructor:q:x"), []);
    assert.deepEqual(names("search_query_keyword_deny", null), []);
    assert.deepEqual(names(null, null), []);
  });

  test(`[${label}] each place is one that no list blocks, and usage does not name it`, () => {
    const known = helpSites();
    for (const [list, places] of mod.HELP_BY_LIST) {
      assert.ok(list in BUILTIN_KEYWORD_LISTS, list);
      for (const { url } of places) {
        const { protocol, hostname } = new URL(url);
        assert.equal(protocol, "https:");
        assert.ok(known.has(hostname.replace(/^www\./, "")), url);
        assert.equal(subjectOf(url)["url.registered_domain"], undefined, url);
      }
    }
  });
}
