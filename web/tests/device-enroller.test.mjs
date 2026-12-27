import assert from "node:assert/strict";
import { test } from "node:test";

import { enrollerHtml } from "../dist/device-enroller.js";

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
