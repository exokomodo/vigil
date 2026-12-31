// What the block page says about a request to the ally (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as dist from "../dist/ask-ally.js";
import * as source from "../src/ask-ally.ts";

const NOW = new Date(2026, 11, 27, 14, 5);
const at = (minutesAgo) => Math.floor(NOW.getTime() / 1000) - minutesAgo * 60;
const answer = (state, minutesAgo = 0, is_new = false) => ({ state, asked_at: at(minutesAgo), is_new });
const NONE = { state: "none", asked_at: null, is_new: false };
const UNAVAILABLE = { state: "unavailable", asked_at: null, is_new: false };
const all = ({ lead, text }) => `${lead} ${text}`;

for (const [label, { readAllyAnswer, wordsForPress, wordsForStatus }] of [
  ["dist", dist],
  ["src", source],
]) {
  test(`[${label}] only an answer that makes sense counts`, () => {
    assert.deepEqual(readAllyAnswer(answer("sent", 0, true)), answer("sent", 0, true));
    assert.deepEqual(readAllyAnswer({ ...NONE, asked_at: 5, is_new: true }), NONE);
    for (const wrong of [
      undefined,
      null,
      "sent",
      {},
      { ...answer("sent"), state: "read" },
      { ...answer("sent"), state: "constructor" },
      { ...answer("sent"), asked_at: null },
      { ...answer("waiting"), asked_at: "now" },
      { ...answer("sent"), is_new: undefined },
    ]) {
      assert.equal(readAllyAnswer(wrong), "unknown");
    }
  });

  test(`[${label}] a request counts as sent only once the server has it`, () => {
    assert.match(all(wordsForPress(answer("sent", 0, true), NOW)), /^Your request was sent\. /);
    for (const reply of [answer("waiting", 0, true), answer("refused", 0, true), UNAVAILABLE, NONE, "unknown", null]) {
      assert.doesNotMatch(all(wordsForPress(reply, NOW)), /was sent\.|on its way/);
    }
    assert.match(all(wordsForPress(answer("waiting", 0, true), NOW)), /send this later.*does not know yet/);
    assert.match(all(wordsForPress(answer("refused", 0, true), NOW)), /did not reach/);
  });

  test(`[${label}] what is not known is said, and never as if nothing was sent`, () => {
    const words = wordsForPress("unknown", NOW);
    assert.match(all(words), /doesn't know whether that worked/);
    assert.doesNotMatch(all(words), /[Nn]othing/);
    assert.equal(words.offersButton, false);
  });

  test(`[${label}] a press that made no request says so, or when the person asked before`, () => {
    for (const reply of [null, UNAVAILABLE, NONE, answer("sent", 31)]) {
      const words = wordsForPress(reply, NOW);
      assert.match(all(words), /can't ask for you right now.*Nothing was sent or saved/);
      assert.equal(words.offersButton, true);
    }
    for (const state of ["sent", "waiting", "refused"]) {
      assert.match(wordsForPress(answer(state, 5), NOW).lead, /^You asked at .*2:00|14:00/);
    }
  });

  test(`[${label}] the page says when the last request was, and offers another one after half an hour`, () => {
    const button = (reply) => wordsForStatus(reply, NOW)?.offersButton;
    assert.equal(button(null), undefined);
    assert.equal(button(UNAVAILABLE), undefined);
    for (const reply of [NONE, "unknown"]) {
      assert.deepEqual(wordsForStatus(reply, NOW), { lead: "", text: "", offersButton: true });
    }
    assert.deepEqual([button(answer("sent", 29)), button(answer("sent", 30))], [false, true]);
    assert.match(all(wordsForStatus(answer("sent", 30), NOW)), /You last asked at/);
    // However long ago, it is still not there.
    assert.deepEqual([button(answer("waiting", 5_000)), button(answer("refused", 5_000))], [false, false]);
    const [today, earlier] = [5, 5_000].map((ago) => wordsForStatus(answer("waiting", ago), NOW).lead);
    assert.match(today, /^You asked at .*, and it is not sent yet\.$/);
    assert.match(earlier, /^You asked on .*24.*, and it is not sent yet\.$/);
  });
}

test("the page says before the press who sees what, and that nothing is sent without it", () => {
  const html = fs.readFileSync(new URL("../blocked.html", import.meta.url), "utf8");
  const section = html.slice(html.indexOf('id="blocked-ask"'), html.indexOf('id="blocked-help"'));
  const before = section.slice(0, section.indexOf("<button"));
  for (const words of [
    /Your ally will see.*that you want to talk, when you asked, and that it came from one of your devices/,
    /does not tell them.*what you searched for, which page it was, or that it came from a search/,
    /It goes to all your allies in Vigil, and only when you press the button/,
  ]) {
    assert.match(before, words);
  }
});
