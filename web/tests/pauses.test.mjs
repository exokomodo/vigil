import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/pauses.js";
import * as source from "../src/pauses.ts";

const seconds = (secs) => `${secs}s`;

for (const [name, { pauseTotalText, gapGrantNote }] of Object.entries({ dist, source })) {
  test(`${name}: the total names what there was and what could not be read`, () => {
    const text = (paused_sec, travel_sec, unreadable_count) =>
      pauseTotalText({ paused_sec, travel_sec, unreadable_count }, seconds);
    assert.equal(text(0, 0, 0), "In the same time: no pause of filtering and no travel window.");
    assert.equal(
      text(60, 90, 0),
      "In the same time, all devices together: 60s under a pause of filtering, 90s in a travel window."
    );
    assert.equal(
      text(0, 90, 0),
      "In the same time, all devices together: 90s in a travel window."
    );
    assert.match(text(0, 0, 2), /There may be more: .* 2 of the grants and offline codes\.$/);
  });

  test(`${name}: a gap says which grant covered how much of it`, () => {
    const note = (kind, grant_id, covered_sec) =>
      gapGrantNote({ kind, grant_id, covered_sec }, 100, seconds);
    assert.equal(
      note("travel_window", "grt_1", 100),
      "A travel window was approved for all of it (grant grt_1)."
    );
    assert.equal(
      note("pause", "grt_2", 40),
      "A pause of filtering was approved for 40s of it (grant grt_2)."
    );
    assert.equal(
      note("pause", null, 40),
      "The device reports a pause by offline code during 40s of it."
    );
  });
}
