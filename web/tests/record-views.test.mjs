import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/record-views.js";
import * as source from "../src/record-views.ts";

const DAY = 86_400;
// Sunday 20 December 2026, 00:00 UTC.
const SUNDAY = 20_807 * DAY;

for (const [name, { recordViewText }] of Object.entries({ dist, source })) {
  const text = (last_viewed_day, days_viewed, now) =>
    recordViewText({ display_name: "Sam", last_viewed_day, days_viewed }, now, "en-GB");

  test(`${name}: recent visits are counted in days`, () => {
    assert.match(text(SUNDAY, 1, SUNDAY + 5), /^Opened your record on 1 day in the last 7\. Latest: Sunday/);
    assert.match(text(SUNDAY, 3, SUNDAY + DAY), /on 3 days in the last 7/);
  });

  test(`${name}: a long time without a visit is said plainly`, () => {
    assert.match(text(SUNDAY, 0, SUNDAY + 16 * DAY + 5), /^Has not opened your record for 16 days\./);
  });

  test(`${name}: no recorded visit is not shown as a date`, () => {
    assert.equal(text(null, 0, SUNDAY), "No visit to your record has been recorded.");
  });
}
