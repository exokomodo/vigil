// Zero-dependency Node.js unit tests for the words of the block page and for when they change (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distWords from "../dist/kind-words.js";
import * as distMoments from "../dist/moments.js";
import * as tsMoments from "../src/moments.ts";

const { kindWords } = distWords;
const DENY = "search_query_keyword_deny";
const EXPLICIT = "cc0-explicit-terms-v1:q:porn";

test("a blocked search that people get help for has kind words, which change with the moment", () => {
  for (const detail of [EXPLICIT, "cc0-gambling-terms-v1:form:free bet"]) {
    const titles = ["1", "2", "3"].map((moment) => kindWords(DENY, detail, moment).title);
    assert.equal(new Set(titles).size, 3);
  }
  assert.equal(kindWords(DENY, EXPLICIT, "3").messageFirst, true);
});

test("a moment that somebody made up gets the first words", () => {
  const first = kindWords(DENY, EXPLICIT, "1");
  for (const moment of [null, "", "0", "4", "constructor", "3 "]) assert.equal(kindWords(DENY, EXPLICIT, moment), first);
});

test("any other block has no such words", () => {
  for (const [reason, detail] of [
    ["domain_deny", EXPLICIT],
    [DENY, "custom:q:forbidden words"],
    [DENY, "cc0-bypass-terms-v1:q:free web proxy"],
    [DENY, null],
    [null, null],
  ]) {
    assert.equal(kindWords(reason, detail, "3"), null);
  }
});

test("the words blame nobody and do not name the search", () => {
  for (const moment of ["1", "2", "3"]) {
    const { title, text } = kindWords(DENY, EXPLICIT, moment);
    assert.doesNotMatch([title, ...text].join(" "), /\b(?:violat|attempt|caught|again|block|porn|gambl|bet\b|time)/i);
  }
});

test("a sandboxed frame may load every script of the block page", () => {
  const read = (path) => fs.readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const allowed = JSON.parse(read("manifest.json")).web_accessible_resources[0].resources;
  const needed = new Set();
  const add = (name) => {
    if (needed.has(name)) return;
    needed.add(name);
    for (const [, next] of read(`dist/${name}`).matchAll(/from "\.\/([^"]+)"/g)) add(next);
  };
  add("blocked.js");
  for (const name of needed) assert.ok(allowed.includes(`dist/${name}`), name);
});

for (const [label, { Moments }] of [
  ["dist/moments.js", distMoments],
  ["src/moments.ts", tsMoments],
]) {
  const MINUTE = 60_000;

  /** A counter that starts at noon, with what it stores. */
  function start(t, { stored, load, save } = {}) {
    t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 0, 1, 12) });
    const state = { stored };
    state.moments = new Moments({
      load: load ?? (async () => state.stored),
      save: save ?? (async (times) => void (state.stored = times)),
    });
    state.after = (ms) => {
      t.mock.timers.setTime(Date.now() + ms);
      return state.moments.count();
    };
    return state;
  }

  test(`[${label}] the words get firmer within 30 minutes, and start over after 30 quiet ones`, async (t) => {
    const { after } = start(t);
    assert.deepEqual([await after(0), await after(MINUTE), await after(29 * MINUTE), await after(MINUTE)], [1, 2, 3, 3]);
    assert.equal(await after(30 * MINUTE), 1);
  });

  test(`[${label}] a tab, its document and its frames count once`, async (t) => {
    const { moments, after } = start(t);
    assert.deepEqual(await Promise.all([moments.count(), moments.count(), moments.count()]), [1, 1, 1]);
    for (let reload = 0; reload < 20; reload++) assert.equal(await after(5_000), 1);
    assert.equal(await after(MINUTE), 2);
  });

  test(`[${label}] only times are stored, at most three, and they are deleted`, async (t) => {
    const state = start(t);
    for (let search = 0; search < 5; search++) await state.after(MINUTE);
    assert.equal(state.stored.length, 3);
    assert.ok(state.stored.every(Number.isFinite));
    await state.moments.forget();
    assert.equal(state.stored.length, 3);
    t.mock.timers.setTime(Date.now() + 30 * MINUTE);
    await state.moments.forget();
    assert.deepEqual(state.stored, []);
  });

  test(`[${label}] times that cannot be read or saved give the first words`, async (t) => {
    t.mock.method(console, "error", () => {});
    const fail = async () => {
      throw new Error("storage is broken");
    };
    for (const broken of [{ load: fail }, { save: fail, stored: [Date.UTC(2026, 0, 1, 11, 59)] }]) {
      assert.equal(await start(t, broken).after(0), 1);
      t.mock.timers.reset();
    }
    for (const stored of ["text", { 0: 1 }, ["1"], [null]]) {
      assert.equal(await start(t, { stored }).after(0), 1);
      t.mock.timers.reset();
    }
  });

  test(`[${label}] a clock that was set back a little changes nothing, and one set back far starts over`, async (t) => {
    const { after } = start(t);
    await after(0);
    assert.equal(await after(-5 * MINUTE), 2);
    assert.equal(await after(-24 * 60 * MINUTE), 1);
  });
}
