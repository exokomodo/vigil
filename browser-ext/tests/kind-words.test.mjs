// Zero-dependency Node.js unit tests for the words of the block page and for when they change (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distWords from "../dist/kind-words.js";
import * as distMoments from "../dist/moments.js";
import * as tsMoments from "../src/moments.ts";

const { kindWords, pagePrompt, timeLeft } = distWords;
const PROMPTS = ["pause", "delay", "ally_prompt", "block"];
const DENY = "search_query_keyword_deny";
const EXPLICIT = "cc0-explicit-terms-v1:q:porn";

const wordsFor = (prompt, { reason = DENY, detail = EXPLICIT, ...more } = {}) =>
  kindWords(new URLSearchParams({ reason, detail, prompt, ...more }));

test("a blocked search that people get help for has kind words, and others for each prompt", () => {
  for (const detail of [EXPLICIT, "cc0-gambling-terms-v1:form:free bet", "cc0-alcohol-terms-v1:q:vodka delivery"]) {
    const titles = PROMPTS.map((prompt) => wordsFor(prompt, { detail }).title);
    assert.equal(new Set(titles).size, 4);
  }
  assert.deepEqual(PROMPTS.map((prompt) => wordsFor(prompt).messageFirst), [false, false, true, false]);
  assert.deepEqual(PROMPTS.map((prompt) => wordsFor(prompt, { wait: "90" }).waitSecs), [null, 90, null, null]);
});

test("a prompt that somebody made up gets the first words", () => {
  for (const prompt of ["", "4", "constructor", "pause "]) assert.deepEqual(wordsFor(prompt), wordsFor("pause"));
  assert.deepEqual(kindWords(new URLSearchParams({ reason: DENY, detail: EXPLICIT })), wordsFor("pause"));
});

const ADULT = { reason: "adult_label", detail: "the label of the page" };

test("a page that labels itself as adult has the first words without a prompt, and words about a page for each", () => {
  const words = kindWords(new URLSearchParams(ADULT));
  assert.deepEqual(words, wordsFor("pause", ADULT));
  assert.deepEqual([words.messageFirst, words.waitSecs, words.what], [false, null, "page"]);
  assert.match(words.text.join(" "), /^This page .* stays closed/);
  const each = PROMPTS.map((prompt) => wordsFor(prompt, { ...ADULT, wait: "90" }));
  assert.equal(new Set(each.map(({ title }) => title)).size, 4);
  assert.deepEqual(each.map(({ messageFirst }) => messageFirst), [false, false, true, false]);
  assert.deepEqual(each.map(({ waitSecs }) => waitSecs), [null, 90, null, null]);
  for (const { text } of each) {
    assert.match(text.join(" "), /says that it is for adults/, "they say why");
    assert.doesNotMatch(text.join(" "), /search/);
  }
});

test("with direct words the prompt does the same, and the page keeps the words of every other block page", () => {
  for (const more of [{}, ADULT]) {
    for (const prompt of PROMPTS) {
      const { title, text, ...kind } = wordsFor(prompt, { ...more, wait: "90" });
      assert.ok(title && text.length > 0);
      assert.equal(wordsFor(prompt, { ...more, wait: "90", words: "direct" }), null);
      const address = new URLSearchParams({ reason: DENY, detail: EXPLICIT, ...more, prompt, wait: "90", words: "direct" });
      assert.deepEqual(pagePrompt(address), kind);
    }
  }
  // Words that somebody made up are the kind ones.
  for (const words of ["", "Direct", "kind", "constructor"]) assert.deepEqual(wordsFor("delay", { words }), wordsFor("delay"));
  assert.equal(pagePrompt(new URLSearchParams({ reason: "domain_deny", detail: EXPLICIT, words: "direct" })), null);
});

test("any other block has no such words", () => {
  for (const [reason, detail] of [
    ["domain_deny", EXPLICIT],
    [DENY, "custom:q:forbidden words"],
    [DENY, "cc0-bypass-terms-v1:q:free web proxy"],
    [DENY, ""],
  ]) {
    assert.equal(wordsFor("block", { reason, detail }), null);
  }
  assert.equal(kindWords(new URLSearchParams("prompt=block")), null);
});

test("the words blame nobody and do not name the search", () => {
  const adultPages = PROMPTS.map((prompt) => wordsFor(prompt, ADULT));
  for (const { title, text } of [...PROMPTS.map((prompt) => wordsFor(prompt)), ...adultPages]) {
    assert.doesNotMatch(
      [title, ...text].join(" "),
      /\b(?:violat|attempt|caught|again|still a|block|porn|gambl|bet\b|time|first|second time|third)/i,
    );
    assert.match([title, ...text].join(" "), /stays closed/);
    assert.doesNotMatch(text.join(" "), /\b(?:told|tell|report|ally)\b/i, "blocked.ts asks whether anybody hears of it");
  }
});

test("the time that is left is easy to read", () => {
  assert.deepEqual([300, 65, 60, 9, 0].map(timeLeft), ["5:00", "1:05", "1:00", "0:09", "0:00"]);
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
    state.after = (ms, quietMinutes = 30) => {
      t.mock.timers.setTime(Date.now() + ms);
      return state.moments.count(quietMinutes);
    };
    return state;
  }

  test(`[${label}] the words get firmer within 30 minutes, and start over after 30 quiet ones`, async (t) => {
    const { after } = start(t);
    assert.deepEqual([await after(0), await after(MINUTE), await after(29 * MINUTE), await after(MINUTE)], [1, 2, 3, 4]);
    assert.equal(await after(MINUTE), 4);
    assert.equal(await after(30 * MINUTE), 1);
  });

  test(`[${label}] the ally can set how long it has to be quiet`, async (t) => {
    const { after } = start(t);
    assert.deepEqual([await after(0, 5), await after(4 * MINUTE, 5), await after(5 * MINUTE, 5)], [1, 2, 1]);
    assert.deepEqual([await after(1_439 * MINUTE, 1_440), await after(1_440 * MINUTE, 1_440)], [2, 1]);
  });

  test(`[${label}] a tab, its document and its frames count once`, async (t) => {
    const { moments, after } = start(t);
    assert.deepEqual(await Promise.all([moments.count(30), moments.count(30), moments.count(30)]), [1, 1, 1]);
    for (let reload = 0; reload < 20; reload++) assert.equal(await after(5_000), 1);
    assert.equal(await after(MINUTE), 2);
  });

  test(`[${label}] only the last time is stored, once for each of up to four, and it is deleted`, async (t) => {
    const state = start(t);
    for (let search = 0; search < 5; search++) await state.after(MINUTE);
    assert.equal(state.stored.length, 4);
    assert.ok(state.stored.every((time) => time === Date.now()), "no earlier time is kept");
    await state.moments.forget(30);
    assert.equal(state.stored.length, 4);
    t.mock.timers.setTime(Date.now() + 30 * MINUTE);
    await state.moments.forget(30);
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
