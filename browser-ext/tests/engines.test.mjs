// Zero-dependency Node.js unit tests for the search engines on the block page (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distEngines from "../dist/engines.js";
import * as tsEngines from "../src/engines.ts";

for (const [label, mod] of [
  ["dist/engines.js", distEngines],
  ["src/engines.ts", tsEngines],
]) {
  const names = (text) => mod.enginesIn(text).map(({ name }) => name);

  test(`[${label}] the block page gets the engines that are open, and nothing else`, () => {
    assert.equal(mod.usableEngines((url) => !url.includes("google")), "DuckDuckGo,Bing");
    assert.deepEqual(names("Bing,DuckDuckGo"), ["DuckDuckGo", "Bing"]);
    for (const text of [null, "", ",", "Elsewhere", "https://elsewhere.test/", "constructor"]) {
      assert.deepEqual(names(text), [], String(text));
    }
  });

  test(`[${label}] SafeSearch can be turned on for each engine`, () => {
    const map = fs.readFileSync(new URL("../../data/safesearch.toml", import.meta.url), "utf8");
    for (const { url } of mod.SAFE_ENGINES) {
      assert.ok(map.includes(`"${new URL(url).hostname}"`), url);
    }
  });
}
