import test from "node:test";
import assert from "node:assert/strict";

import { oneUseText, pickup, runningApprovalsHtml } from "../dist/grant-pickup.js";

const NOW = 1_797_600_000;
const granted = (changes = {}) => ({
  scope: { type: "allow_domain", value: "example.com" },
  expires_at: NOW + 600,
  one_use: false,
  fetched_at: null,
  refused_at: null,
  ...changes,
});

test("nothing recorded is never shown as done", () => {
  const cases = [
    [granted(), NOW - 60, "Not yet", /not fetched it yet.*last checked in on/],
    [granted(), null, "Not yet", /never checked in/],
    [granted(), undefined, "Not yet", /unknown when the device last checked in/],
    [granted({ fetched_at: undefined, refused_at: undefined }), NOW, "Not yet", /not fetched it yet/],
    [granted({ expires_at: NOW }), NOW - 60, "Unknown", /no record that the device ever fetched it/],
  ];
  for (const [grant, lastSeen, label, text] of cases) {
    const shown = pickup(grant, lastSeen, NOW);
    assert.equal(shown.label, label);
    assert.match(shown.text, text);
    assert.notEqual(shown.tone, "badge-ok");
  }
});

test("a refusal counts more than a fetch", () => {
  assert.equal(pickup(granted({ fetched_at: NOW - 5 }), NOW, NOW).label, "Fetched");
  for (const fetched_at of [NOW - 5, null]) {
    const shown = pickup(granted({ fetched_at, refused_at: NOW }), NOW, NOW);
    assert.equal(shown.label, "Refused");
    assert.equal(shown.tone, "badge-bad");
  }
});

test("the console lists what runs, and escapes names and scopes", () => {
  const request = {
    id: "req_1",
    device_id: "dev_1",
    requested_scope: "domain:*.example.com",
    requested_ttl_s: 600,
    user_reason: "",
    resolved_at: NOW - 60,
  };
  const devices = [{ id: "dev_1", name: "<b>laptop</b>", last_heartbeat_at: NOW - 60 }];
  const html = (changes, known = devices) =>
    runningApprovalsHtml([{ request, granted: granted(changes) }], known, NOW);
  assert.match(html({}), /example\.com \(only this name\).*Not yet/s);
  assert.match(html({}), /&lt;b&gt;laptop/);
  assert.doesNotMatch(html({ scope: { type: "allow_domain", value: "<img src=x>" } }), /<img/);
  assert.match(html({ scope: null }), /unknown what was allowed/);
  assert.match(html({ one_use: true }), /<p>For one use\. .*not fetched it yet/);
  assert.doesNotMatch(html({}), /one use/);
  assert.match(html({}, []), /dev_1.*unknown when the device last checked in/s);
  assert.match(runningApprovalsHtml([], devices, NOW), /No approval is running/);
});

test("an approval for one use says so and nothing about whether it was used", () => {
  assert.equal(oneUseText(granted(), NOW), "");
  assert.equal(
    oneUseText(granted({ one_use: true }), NOW),
    "For one use. It begins the first time it is needed and lasts an hour at most."
  );
  assert.equal(oneUseText(granted({ one_use: true, expires_at: NOW }), NOW), "It was for one use.");
  for (const one_use of [null, undefined]) {
    assert.equal(oneUseText(granted({ one_use }), NOW), "It is unknown whether this is for one use.");
  }
});
