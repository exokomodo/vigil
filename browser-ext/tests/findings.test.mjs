// Zero-dependency Node.js unit tests for what the extension reports, and for what the block page says about it.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { HeldFindings, recognisedIn, reportWords } from "../dist/findings.js";

const DENY = "search_query_keyword_deny";
const MINUTE = 60_000;

test("a search has the category that data/explicit-terms.toml gives its list, or none", () => {
  const toml = fs.readFileSync(new URL("../../data/explicit-terms.toml", import.meta.url), "utf8");
  const lists = toml.split(/^\[lists\./m).slice(1);
  assert.ok(lists.length >= 4);
  for (const list of lists) {
    const name = list.slice(0, list.indexOf("]"));
    const category = /^category = "(.+)"$/m.exec(list)?.[1];
    const expected = category ? { category, surface: "search" } : null;
    assert.deepEqual(recognisedIn(DENY, `${name}:q:a word`), expected, name);
  }
  assert.equal(recognisedIn(DENY, "custom:q:cc0-explicit-terms-v1"), null);
  assert.deepEqual(recognisedIn("adult_label", "anything"), { category: "adult", surface: "page" });
  for (const reason of ["domain_deny", "image_search_deny", null]) {
    assert.equal(recognisedIn(reason, "cc0-explicit-terms-v1:q:porn"), null);
  }
});

test("the block page says who hears of a search, and never that nobody does without knowing it", () => {
  const words = (isReported, detail = "cc0-explicit-terms-v1:q:porn", reason = DENY) =>
    reportWords(new URLSearchParams({ reason, detail }), isReported);
  assert.match(words(true), /Your ally sees that a search for adult content was blocked, when, and on which device\./);
  assert.match(words(true), /do not see what you searched for or on which website/);
  assert.match(words(false), /has not told anybody/);
  assert.match(words(null), /could not find out/);
  assert.match(words(true, "cc0-bypass-terms-v1:q:proxy"), /ways around the filter/);
  assert.match(words(true, "", "adult_label"), /do not see which page or website it was/);
  assert.equal(words(false, "", "adult_label"), null);
  for (const isReported of [true, false, null]) {
    assert.doesNotMatch(words(isReported, "", "adult_label") ?? "", /has not told|search/, "that is about searches");
  }
  // Nothing is reported for these.
  assert.match(words(true, "cc0-gambling-terms-v1:q:free bet"), /has not told anybody/);
  assert.equal(words(true, "x", "domain_deny"), null);
});

function start({ stored, load, save } = {}) {
  const state = { stored, sent: [] };
  state.held = new HeldFindings({
    load: load ?? (async () => structuredClone(state.stored)),
    save: save ?? (async (held) => void (state.stored = structuredClone(held))),
  });
  state.deliver = (takes = true) => state.held.deliver((finding) => takes && state.sent.push(finding) > 0);
  return state;
}
const finding = (at = 0, change = {}) => ({ category: "adult", surface: "search", action: "block", at, ...change });

test("findings are held until the daemon takes them, also after a restart, and then deleted", async () => {
  const first = start();
  await first.held.add({ ...finding(5), url: "https://secret.example/" });
  await first.deliver(false);
  assert.deepEqual(first.stored, { findings: [finding(5)], isLossy: false });

  const second = start({ stored: first.stored });
  await second.deliver();
  await second.deliver();
  assert.deepEqual(second.sent, [finding(5)]);
  assert.deepEqual(second.stored, { findings: [], isLossy: false });
  assert.equal(second.held.isLossy, false);
});

test("the same thing within a minute is held once, and another thing is not the same", async () => {
  const { held, deliver, sent } = start();
  await Promise.all([held.add(finding(0)), held.add(finding(1)), held.add(finding(MINUTE - 1))]);
  await held.add(finding(2, { action: "none" }));
  await held.add(finding(3, { surface: "page" }));
  await held.add(finding(MINUTE));
  await deliver();
  assert.deepEqual(sent.map(({ at }) => at), [0, 2, 3, MINUTE]);
});

test("a finding that could not be held is never forgotten silently", async (t) => {
  const errors = t.mock.method(console, "error", () => {});
  const full = start();
  for (let at = 0; at <= 100; at++) {
    assert.equal(full.held.isLossy, false);
    await full.held.add(finding(at * MINUTE));
  }
  assert.equal(full.held.isLossy, true);
  assert.equal(full.stored.findings.length, 100);
  assert.equal(errors.mock.callCount(), 1);

  const later = start({ stored: full.stored });
  await later.held.ready();
  assert.equal(later.held.isLossy, true, "the daemon may not have heard of it");
  await later.held.noteLossTold();
  assert.equal(later.stored.isLossy, false);
  assert.equal(later.held.isLossy, true, "until the browser ends");

  const fail = async () => {
    throw new Error("storage is broken");
  };
  const damaged = [{ stored: "text" }, { stored: null }, { stored: { findings: [{ at: 1 }], isLossy: false } }, { load: fail }];
  for (const broken of damaged) {
    const { held } = start(broken);
    await held.ready();
    assert.equal(held.isLossy, true);
  }
  const unsaved = start({ save: fail });
  await unsaved.held.add(finding());
  assert.equal(unsaved.held.isLossy, true);
  await unsaved.deliver();
  assert.equal(unsaved.sent.length, 1, "it is still in memory");
});
