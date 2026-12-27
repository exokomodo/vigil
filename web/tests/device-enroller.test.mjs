import assert from "node:assert/strict";
import { test } from "node:test";

import { enrollerHtml, setUpHtml } from "../dist/device-enroller.js";

const by = (display_name, may_act) => [{ device_id: "dev_1", moderator: { display_name, may_act } }];

test("names whoever enrolled the device", () => {
  assert.equal(enrollerHtml("dev_1", by("Pat", true), false), `<div class="muted">Enrolled by Pat.</div>`);
});

test("asks to check the device when that moderator may no longer act", () => {
  const html = enrollerHtml("dev_1", by("Pat", false), false);
  assert.match(html, /Enrolled by Pat\./);
  assert.match(html, /Pat can no longer act as a moderator here\. Check together/);
});

test("asks nothing about a released device", () => {
  assert.doesNotMatch(enrollerHtml("dev_1", by("Pat", false), true), /Check together/);
});

test("says that it is not known when the server does not know or did not say", () => {
  for (const enrollers of [[], [{ device_id: "dev_1", moderator: null }], [{ device_id: "dev_2", moderator: null }]]) {
    assert.match(enrollerHtml("dev_1", enrollers, false), /It is not known who enrolled this device/);
  }
});

test("shows a name as text", () => {
  assert.doesNotMatch(enrollerHtml("dev_1", by("<img src=x>", false), false), /<img/);
});

const DAY = 86_400;
const NOW = 1_797_600_000;
const UTC = { locale: "en-US", timeZone: "UTC" };
const device = (id, age, more = {}) => ({
  id,
  user_id: "usr_1",
  enrolled_at: NOW - age,
  deadman_state: "healthy",
  ...more,
});

test("says for a week that a device is new, and does not alarm about the first one", () => {
  const first = device("dev_1", 2 * DAY);
  const second = device("dev_2", DAY);
  const elsewhere = device("dev_3", 5 * DAY, { user_id: "usr_2" });
  const all = [first, second, elsewhere];
  assert.match(setUpHtml(first, all, NOW, UTC), /Set up .*New device, and the first one here\./);
  assert.match(setUpHtml(second, all, NOW, UTC), /If you did not expect it, ask who set it up\./);
  assert.match(setUpHtml(elsewhere, all, NOW, UTC), /the first one here/);
  const old = setUpHtml(second, all, NOW + 6 * DAY, UTC);
  assert.match(old, /Set up /);
  assert.doesNotMatch(old, /New device/);
});

test("does not call a released device new, but counts it as an earlier one", () => {
  const released = device("dev_1", 2 * DAY, { deadman_state: "unenrolled" });
  const next = device("dev_2", DAY);
  assert.doesNotMatch(setUpHtml(released, [released, next], NOW, UTC), /New device/);
  assert.match(setUpHtml(next, [released, next], NOW, UTC), /If you did not expect it/);
});
