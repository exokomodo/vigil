// What the block page says about a request for a site (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as dist from "../dist/ask-site.js";

const NOW = new Date(2026, 11, 27, 14, 5);
const at = Math.floor(NOW.getTime() / 1000) - 300;
const site = "*.shop.test";
const answer = (state, is_new = false) => ({ state, site, asked_at: at, is_new });
const nothing = (state) => ({ state, site, asked_at: null, is_new: false });
const all = ({ lead, text }) => `${lead} ${text}`;
const NOT_MADE = ["none", "too_many", "bad_reason", "not_askable", "unavailable"];

const { readSiteAnswer, siteInWords, siteWordsForPress, siteWordsForStatus, usableReason } = dist;

test("only an answer that makes sense counts", () => {
  assert.deepEqual(readSiteAnswer(answer("sent", true)), answer("sent", true));
  for (const state of NOT_MADE) {
    assert.deepEqual(readSiteAnswer({ ...answer(state, true) }), nothing(state));
  }
  for (const wrong of [
    undefined,
    null,
    "sent",
    {},
    answer("approved"),
    answer("constructor"),
    { ...answer("sent"), asked_at: null },
    { ...answer("waiting"), asked_at: "now" },
    { ...answer("sent"), is_new: undefined },
  ]) {
    assert.equal(readSiteAnswer(wrong), "unknown");
  }
});

test("a request counts as sent only once the server has it", () => {
  assert.match(all(siteWordsForPress(answer("sent", true), NOW)), /^Your request was sent\. .*stays blocked unless/);
  const others = [answer("waiting", true), answer("refused", true), ...NOT_MADE.map(nothing), "unknown", null];
  const said = others.map((reply) => siteWordsForPress(reply, NOW).lead);
  assert.equal(new Set(said).size, 7, "none, unavailable and no daemon are the same to the person");
  for (const reply of others) {
    assert.doesNotMatch(all(siteWordsForPress(reply, NOW)), /was sent\.(?! )|Your request was sent/);
  }
  for (const reply of [...NOT_MADE.map(nothing), null]) {
    assert.match(all(siteWordsForPress(reply, NOW)), /Nothing was sent/);
  }
  assert.doesNotMatch(all(siteWordsForPress("unknown", NOW)), /[Nn]othing/);
  assert.match(all(siteWordsForPress(answer("waiting", true), NOW)), /send this later.*does not know yet/);
  assert.match(all(siteWordsForPress(nothing("too_many"), NOW)), /too many.*in an hour/);
});

test("a second press says when the first one was", () => {
  assert.match(siteWordsForPress(answer("sent"), NOW).lead, /^You asked at .*(2|14):00.*\.$/);
  assert.match(siteWordsForPress(answer("waiting"), NOW).lead, /not sent yet/);
});

test("there is no button without an answer that offers it", () => {
  const button = (reply) => siteWordsForStatus(reply, NOW)?.offersButton;
  for (const reply of [null, "unknown", nothing("unavailable"), nothing("not_askable")]) {
    assert.equal(button(reply), undefined);
  }
  assert.deepEqual([nothing("none"), answer("refused"), answer("waiting"), answer("sent")].map(button), [
    true,
    true,
    false,
    false,
  ]);
});

test("the page names what the daemon asks for", () => {
  assert.equal(siteInWords(nothing("none")), "shop.test and everything under it");
  assert.equal(siteInWords({ ...nothing("none"), site: "github.io" }), "github.io");
});

test("a reason is there, short, and made of whole characters", () => {
  assert.equal(usableReason("For work"), "For work");
  assert.equal(usableReason("\ud83d\ude00 a\ud83d"), "\ud83d\ude00 a\ufffd");
  for (const wrong of ["", " \n", "x".repeat(501), null, undefined, 5, ["For work"]]) {
    assert.equal(usableReason(wrong), null);
  }
});

test("the page says before the press who sees what, and that it opens nothing", () => {
  const html = fs.readFileSync(new URL("../blocked.html", import.meta.url), "utf8");
  const section = html.slice(html.indexOf('id="blocked-site"'), html.indexOf('id="blocked-message"'));
  const before = section.slice(0, section.indexOf("<button"));
  for (const words of [
    /They will see.*the name of the site, your reason, the time and the device/,
    /Whoever runs your Vigil server can read this too/,
    /does not tell them.*the full address or what you searched for/,
    /The site stays blocked unless your ally approves it\. An approval ends after 30 days at the latest/,
    /Nothing is sent until you press the button/,
  ]) {
    assert.match(before, words);
  }
});
