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

const { isApproved, mayChange, NOT_TOLD, STILL_BLOCKED } = dist;
const secs = Math.floor(NOW.getTime() / 1000);
const decided = (decision, changes = {}) => ({ ...answer("sent"), decision, ...changes });
const approved = (changes = {}) => decided("approved", { opens_at: null, open_until: secs + 3600, ...changes });
const UNDECIDED = ["waiting", "approval_missing", "refused", "expired", "over", "unknown"];

test("what the ally answered is read only when it makes sense", () => {
  assert.deepEqual(readSiteAnswer(approved()), approved());
  for (const decision of UNDECIDED) {
    assert.deepEqual(readSiteAnswer(decided(decision, { opens_at: 1, open_until: 2 })), decided(decision));
  }
  // A daemon from before it could say.
  assert.deepEqual(readSiteAnswer(decided(null)), answer("sent"));
  assert.deepEqual(readSiteAnswer({ ...decided("approved"), state: "waiting" }), answer("waiting"));
  for (const wrong of [
    decided("approved"),
    decided("approved", { open_until: "later" }),
    decided("approved", { open_until: -1 }),
    decided("granted", { open_until: secs + 3600 }),
    decided(5),
  ]) {
    assert.equal(readSiteAnswer(wrong).decision, "unknown", JSON.stringify(wrong));
  }
  assert.equal(readSiteAnswer(approved({ opens_at: "soon" })).opens_at, null);
});

test("the site counts as approved only while the daemon says that it has the signed grant", () => {
  assert.equal(isApproved(approved(), NOW), true);
  assert.equal(isApproved(approved({ opens_at: secs - 1 }), NOW), true);
  assert.equal(isApproved(approved({ opens_at: secs + 60 }), NOW), false);
  assert.equal(isApproved(approved({ open_until: secs - 1 }), NOW), false);
  for (const reply of [...UNDECIDED.map((decision) => decided(decision)), answer("sent"), "unknown", null]) {
    assert.equal(isApproved(reply, NOW), false, JSON.stringify(reply));
  }
});

test("each answer of the ally has words, and only an approval says that the site is open", () => {
  const words = [approved(), ...UNDECIDED.map((decision) => decided(decision))].map((reply) => {
    const said = siteWordsForStatus(reply, NOW);
    assert.equal(said.offersButton, false, "a second request waits a day");
    return all(said);
  });
  assert.equal(new Set(words).size, words.length);
  const [open, waiting, missing, refused, expired, over, unknown] = words;
  assert.match(open, /approved it\. .*checked their signature\. The site is open, and the approval ends at/);
  assert.match(waiting, /not answered yet.*stays blocked unless/);
  assert.match(missing, /approved it\. .*not reached this computer yet.*stays blocked/);
  assert.match(refused, /said no\. The site stays blocked/);
  assert.match(expired, /did not answer in time\. The site stays blocked/);
  assert.match(over, /is over\. The site is blocked again/);
  assert.match(unknown, /can't tell right now what your ally answered.*stays blocked unless/);
  for (const said of words.slice(1)) assert.doesNotMatch(said, /is open/);
  assert.match(all(siteWordsForStatus(approved({ opens_at: secs + 3600, open_until: secs + 7200 }), NOW)), /opens at/);
  assert.match(all(siteWordsForStatus(answer("sent"), NOW)), /can't tell what they answered/);
  assert.doesNotMatch(all(NOT_TOLD), /is open|approved/);
  assert.doesNotMatch(all(STILL_BLOCKED), /is open/);
});

test("the page looks again only while the answer may change", () => {
  for (const reply of [decided("waiting"), decided("approval_missing"), decided("unknown"), answer("waiting"), "unknown", null]) {
    assert.equal(mayChange(reply), true, JSON.stringify(reply));
  }
  for (const reply of [approved(), decided("refused"), decided("expired"), decided("over"), answer("sent"), nothing("none")]) {
    assert.equal(mayChange(reply), false, JSON.stringify(reply));
  }
});
