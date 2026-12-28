import test from "node:test";
import assert from "node:assert/strict";

import { deletedHeartbeatsHtml } from "../dist/end-dates.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const show = (deleted) => deletedHeartbeatsHtml(deleted, format);

test("the page says before which day older heartbeats were deleted", () => {
  assert.match(show({ before: Date.parse("2027-03-03T10:00:00Z") / 1000 }), /deleted on schedule, before 3 March 2027</);
});

test("a date that the server does not know is unknown", () => {
  for (const missing of [null, undefined, {}]) {
    assert.match(show(missing), /unknown/);
  }
});

test("nothing is claimed while no heartbeat was deleted", () => {
  assert.equal(show({ before: null }), "");
});
