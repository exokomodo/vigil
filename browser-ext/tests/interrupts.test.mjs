// Zero-dependency Node.js unit tests for the prompts that the signed policy sets (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distInterrupts from "../dist/interrupts.js";
import * as tsInterrupts from "../src/interrupts.ts";

// vigil-core judges the same examples in `interrupts.rs`.
const { accepted, refused } = JSON.parse(
  fs.readFileSync(new URL("../../crates/vigil-core/testdata/interrupts_kat.json", import.meta.url), "utf8"),
);

for (const [label, { DEFAULT_INTERRUPTS, isInterrupts, promptIn, readInterrupts, wordsIn }] of [
  ["dist/interrupts.js", distInterrupts],
  ["src/interrupts.ts", tsInterrupts],
]) {
  test(`[${label}] the shared examples are read as vigil-core reads them`, () => {
    assert.ok(Object.keys(accepted).length > 5 && Object.keys(refused).length > 10);
    for (const [name, { section, ...expected }] of Object.entries(accepted)) {
      const read = readInterrupts(section);
      assert.deepEqual(read, expected, name);
      assert.ok(isInterrupts(JSON.parse(JSON.stringify(read))), name);
    }
    for (const [name, section] of Object.entries(refused)) assert.equal(readInterrupts(section), null, name);
    assert.deepEqual(readInterrupts(undefined), DEFAULT_INTERRUPTS);
  });

  test(`[${label}] nothing else counts as stored prompts`, () => {
    const { prompts, window_minutes, delay_seconds, words, adult_pages } = DEFAULT_INTERRUPTS;
    // What an extension from before `words` and `adult_pages` stored.
    const before = { prompts, window_minutes, delay_seconds };
    assert.equal(isInterrupts(before), false);
    assert.equal(isInterrupts(before, true), true);
    assert.equal(isInterrupts(DEFAULT_INTERRUPTS, true), false, "it has them, so it is not from before them");
    for (const later of [{ words: "gentle" }, { words: null }, { adult_pages: "true" }, { adult_pages: undefined }]) {
      assert.equal(isInterrupts({ ...DEFAULT_INTERRUPTS, ...later }), false, JSON.stringify(later));
    }
    assert.equal(isInterrupts({ ...DEFAULT_INTERRUPTS, words: "direct", adult_pages: true }), true);
    for (const stored of [
      undefined,
      "pause",
      {},
      { prompts },
      { prompts, window_minutes },
      { prompts: prompts.slice(1), window_minutes, delay_seconds },
      { prompts: [...prompts].reverse(), window_minutes, delay_seconds },
      { prompts: ["pause", "delay", "breathe", "block"], window_minutes, delay_seconds },
      { prompts, window_minutes: 1_441, delay_seconds },
      { prompts, window_minutes, delay_seconds: 0 },
    ]) {
      for (const more of [{}, { words, adult_pages }]) {
        const shown = typeof stored === "object" ? { ...stored, ...more } : stored;
        assert.equal(isInterrupts(shown), false, JSON.stringify(shown));
        if (Object.keys(more).length === 0) assert.equal(isInterrupts(shown, true), false, JSON.stringify(shown));
      }
    }
  });

  test(`[${label}] an address that somebody made up gets the kind words`, () => {
    assert.equal(wordsIn(new URLSearchParams("words=direct")), "direct");
    for (const query of ["", "words=", "words=Direct", "words=constructor", "words=kind"]) {
      assert.equal(wordsIn(new URLSearchParams(query)), "kind", query);
    }
  });

  test(`[${label}] an address that somebody made up gets the first prompt and a wait within the bounds`, () => {
    const read = (query) => promptIn(new URLSearchParams(query));
    assert.deepEqual(read("prompt=delay&wait=300"), { prompt: "delay", waitSecs: 300 });
    assert.equal(read("prompt=block").prompt, "block");
    for (const query of ["", "prompt=", "prompt=constructor", "prompt=Block", "moment=3"]) {
      assert.equal(read(query).prompt, "pause");
    }
    for (const wait of ["", "0", "9", "301", "-60", "1e9", "Infinity", "NaN", "60.5", "x"]) {
      assert.equal(read(`prompt=delay&wait=${wait}`).waitSecs, 60);
    }
  });
}
