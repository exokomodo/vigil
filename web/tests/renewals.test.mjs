import test from "node:test";
import assert from "node:assert/strict";

import { renewalsHtml } from "../dist/renewals.js";

const TS = 1_798_000_000;
const RULES = {
  user_id: "usr_1",
  device_id: null,
  version: 3,
  reason: "newer_list",
  published_at: TS,
  expires_at: TS + 86_400,
  list_made_at: TS - 86_400 * 40,
  newer_list_made_at: TS,
};
const FORMAT = { locale: "en-GB", timeZone: "Europe/London" };
const html = (changes = {}) =>
  renewalsHtml([{ ...RULES, ...changes }], (id) => `Sam <${id}>`, (id) => `Laptop <${id}>`, FORMAT);

test("the ally reads why each set of rules has to be renewed, and where", () => {
  assert.match(html(), /Sam &lt;usr_1&gt;<\/strong>, version 3: .*Newer list<.*not asked about this for a month/);
  assert.match(html(), /href="\/rules-renew"/);
  assert.match(html({ reason: "ended" }), /badge-bad">Ended<.*no new device can join.*list of sites is from/);
  const soon = html({ reason: "ends_soon", list_made_at: null, newer_list_made_at: null, device_id: "dev_1" });
  assert.match(soon, /only for Laptop &lt;dev_1&gt;: .*End soon<.*They end /);
  assert.doesNotMatch(soon, /list of sites/);
});

test("what is not known is said to be unknown, and nothing due is said too", () => {
  for (const reason of ["unreadable", "a reason of the future"]) {
    assert.match(html({ reason, expires_at: null }), /Unknown<.*cannot read when they end/);
  }
  assert.match(renewalsHtml(undefined, String, String), /not known/);
  assert.match(renewalsHtml([], String, String), /No rules have to be renewed now/);
});
