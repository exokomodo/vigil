// Zero-dependency Node.js unit tests for Vigil WebExtension filter (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distFilter from "../dist/filter.js";
import * as tsFilter from "../src/filter.ts";

const samplePolicy = {
  device_id: "dev_ext_1",
  fail_closed_on_clock_tamper: true,
  domains_allow: ["docs.rs"],
  domains_deny: ["blocked.example.test", "*.explicit-mirror.test"],
  url_path_deny: ["/r/nsfw", "/adult/"],
  search_query_deny_lists: ["cc0-explicit-terms-v1"],
  dom_safe_mode_selectors: [".custom-explicit-banner"],
};

const readJson = (path) => JSON.parse(fs.readFileSync(new URL(path, import.meta.url), "utf8"));

// crates/vigil-core/src/url_filter.rs reads the same cases.
const SEARCHES = ["explicit_searches", "bypass_searches", "gambling_searches", "alcohol_searches"].map((name) =>
  readJson(`../../crates/vigil-core/testdata/${name}.json`),
);
const addresses = readJson("../../crates/vigil-core/testdata/search_addresses.json");
const paths = readJson("../../crates/vigil-core/testdata/url_paths.json").cases;

/** The lists in data/explicit-terms.toml, which holds one term per line. */
function termsInDataFile() {
  const file = new URL("../../data/explicit-terms.toml", import.meta.url);
  const lists = {};
  let terms = null;
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const header = /^\[lists\.([a-z0-9-]+)\]$/.exec(line);
    if (header) {
      terms = lists[header[1]] = [];
    } else if (/^ +"/.test(line)) {
      terms.push(JSON.parse(line.trim().replace(/,$/, "")));
    }
  }
  return lists;
}

for (const [label, mod] of [
  ["dist/filter.js", distFilter],
  ["src/filter.ts", tsFilter],
]) {
  test(`[${label}] has the search terms of data/explicit-terms.toml`, () => {
    assert.deepEqual(mod.BUILTIN_KEYWORD_LISTS, termsInDataFile());
  });

  test(`[${label}] a path rule blocks the same addresses as in vigil-core`, () => {
    assert.ok(paths.length > 20);
    for (const { rule, url, blocked } of paths) {
      assert.equal(mod.evaluateUrl(url, { url_path_deny: [rule] }).allowed, !blocked, `${rule} and ${url}`);
    }
  });

  // `a_word_ends_at_a_space_or_beside_a_character_of_a_language_without_spaces` in crates/vigil-core/src/url_filter.rs.
  test(`[${label}] a word ends at a space or beside a character of a language without spaces`, () => {
    for (const [query, term, found] of [
      ["free porn", "porn", true],
      ["pornography", "porn", false],
      ["nude", "", false],
      ["무료porn", "porn", false],
      ["日本porn", "porn", true],
      ["pornエロ", "porn", true],
      ["ひらporn", "porn", true],
      ["𠮷porn", "porn", true],
      ["ピエロ", "エロ", false],
      ["ピエロのエロ", "エロ", true],
      ["ｴﾛｲ", "ｴﾛ", false],
      ["人々々", "々々", true],
      ["aba ab", "ab", true],
      ["abab", "ab", false],
    ]) {
      assert.equal(mod.containsWholeTerm(query, term), found, `${term} in ${query}`);
    }
  });

  for (const { list, blocked, open } of SEARCHES) test(`[${label}] ${list} leaves health, sports and help open`, () => {
    const policy = { search_query_deny_lists: [list] };
    const clock = { trustedNow: 1_500, clockTampered: false };
    const allowed = (search) => {
      const url = new URL("https://www.google.com/search");
      url.searchParams.set("q", search);
      return mod.evaluateUrl(url.href, policy, [], clock).allowed;
    };
    assert.ok(blocked.length > 0 && open.length > 0);
    assert.deepEqual(blocked.filter(allowed), []);
    assert.deepEqual(open.filter((search) => !allowed(search)), []);
  });

  test(`[${label}] finds searches in the address of any site`, () => {
    const reason = (url) => mod.evaluateUrl(url, samplePolicy, [], { trustedNow: 1_500 }).reason;
    const { blocked, open } = addresses;
    assert.ok(blocked.length > 0 && open.length > 0);
    assert.deepEqual(blocked.filter((url) => reason(url) !== "search_query_keyword_deny"), []);
    assert.deepEqual(open.filter((url) => reason(url) !== "default_allow"), []);
  });

  test(`[${label}] blocks URL paths including percent-encoding and case variants`, () => {
    const clock = { trustedNow: 1_500, clockTampered: false };

    const blocked1 = mod.evaluateUrl("https://www.reddit.com/r/nsfw/hot", samplePolicy, [], clock);
    assert.equal(blocked1.allowed, false);
    assert.equal(blocked1.reason, "url_path_deny");

    // Double-encoded path bypass attempt
    const blocked2 = mod.evaluateUrl(
      "https://www.reddit.com/R%252F%254Esfw/top",
      samplePolicy,
      [],
      clock,
    );
    assert.equal(blocked2.allowed, false);
    assert.equal(blocked2.reason, "url_path_deny");

    const blocked3 = mod.evaluateUrl("https://site.test//ADULT/gallery", samplePolicy, [], clock);
    assert.equal(blocked3.allowed, false);
    assert.equal(blocked3.reason, "url_path_deny");

    const allowed = mod.evaluateUrl("https://www.reddit.com/r/rust/hot", samplePolicy, [], clock);
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.reason, "default_allow");
  });

  test(`[${label}] blocks search query keywords across q, query, search_query, p, and text`, () => {
    const clock = { trustedNow: 1_500, clockTampered: false };
    const urls = [
      "https://www.google.com/search?q=free+adult+video+stream",
      "https://duckduckgo.com/?query=best%20NSFW%20clips",
      "https://www.youtube.com/results?search_query=hentai+episodes",
      "https://search.yahoo.com/search?p=pornhub%20mirror",
      "https://yandex.com/search/?text=explicit%2520videos",
    ];
    for (const url of urls) {
      const res = mod.evaluateUrl(url, samplePolicy, [], clock);
      assert.equal(res.allowed, false, `expected block for ${url}`);
      assert.equal(res.reason, "search_query_keyword_deny");
    }

    const benign = mod.evaluateUrl(
      "https://www.google.com/search?q=adult+literacy+resources",
      samplePolicy,
      [],
      clock,
    );
    assert.equal(benign.allowed, true);
  });

  test(`[${label}] honors active UnlockGrants and fails closed on clock tamper`, () => {
    const allowReddit = {
      grant_id: "grt_allow_reddit",
      device_id: "dev_ext_1",
      scope: { type: "allow_domain", value: "*.reddit.com" },
      not_before: 1_000,
      expires_at: 2_000,
    };

    const allowed = mod.evaluateUrl("https://www.reddit.com/r/nsfw", samplePolicy, [allowReddit], {
      trustedNow: 1_500,
      clockTampered: false,
    });
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.reason, "active_grant");
    assert.equal(allowed.detail, "grt_allow_reddit");

    // Expired grant no longer matches
    const expired = mod.evaluateUrl("https://www.reddit.com/r/nsfw", samplePolicy, [allowReddit], {
      trustedNow: 2_500,
      clockTampered: false,
    });
    assert.equal(expired.allowed, false);

    // Clock tamper fails closed even within grant window
    const tampered = mod.evaluateUrl("https://www.reddit.com/r/nsfw", samplePolicy, [allowReddit], {
      trustedNow: 1_500,
      clockTampered: true,
    });
    assert.equal(tampered.allowed, false);
  });

  test(`[${label}] collects DOM safe-mode selectors and suspends them under active domain grant`, () => {
    const clock = { trustedNow: 1_500, clockTampered: false };
    const selectors = mod.collectSafeModeSelectors(samplePolicy, [], "reddit.com", clock);
    assert.ok(selectors.includes(".custom-explicit-banner"));
    assert.ok(selectors.includes("[data-nsfw='true']"));

    const pauseGrant = {
      grant_id: "grt_pause",
      device_id: "dev_ext_1",
      scope: { type: "pause_filtering" },
      not_before: 1_000,
      expires_at: 2_000,
    };
    const pausedSelectors = mod.collectSafeModeSelectors(
      samplePolicy,
      [pauseGrant],
      "reddit.com",
      clock,
    );
    assert.deepEqual(pausedSelectors, []);
  });
}

test("manifest.json and managed_schema.json are valid MV3 Chromium + Firefox configs", () => {
  const manifest = JSON.parse(fs.readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  // Only what background.ts uses. Moving a tab to the block page needs no "tabs" permission, and the
  // host permission already shows the address of the active tab for usage. Only Firefox uses "webRequest", to find out
  // which page redirected to a step.
  assert.deepEqual(manifest.permissions, ["alarms", "idle", "nativeMessaging", "storage", "webNavigation", "webRequest"]);
  assert.equal(manifest.content_scripts[0].all_frames, true);
  assert.equal(manifest.content_scripts[0].run_at, "document_start");
  assert.equal(manifest.storage.managed_schema, "managed_schema.json");
  assert.equal(manifest.browser_specific_settings.gecko.id, "vigil@exokomodo.org");

  const schema = JSON.parse(
    fs.readFileSync(new URL("../managed_schema.json", import.meta.url), "utf8"),
  );
  assert.equal(schema.type, "object");
  assert.ok(schema.properties.url_path_deny);
  assert.ok(schema.properties.ally_public_key);
  assert.ok(schema.properties.server_public_key);
  assert.ok(schema.properties.search_query_deny_lists);
});
