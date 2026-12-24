import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/tabs.js";
import * as source from "../src/tabs.ts";

for (const [name, { tabForKey }] of Object.entries({ dist, source })) {
  test(`${name}: arrow keys go around the tabs`, () => {
    assert.deepEqual([0, 1, 2].map((tab) => tabForKey("ArrowRight", tab, 3)), [1, 2, 0]);
    assert.deepEqual([0, 1, 2].map((tab) => tabForKey("ArrowLeft", tab, 3)), [2, 0, 1]);
  });

  test(`${name}: Home and End go to the first and last tab`, () => {
    assert.equal(tabForKey("Home", 1, 3), 0);
    assert.equal(tabForKey("End", 1, 3), 2);
  });

  test(`${name}: other keys keep their own meaning`, () => {
    for (const key of ["Tab", "Enter", " ", "ArrowDown", "ArrowUp", "a"]) {
      assert.equal(tabForKey(key, 1, 3), null, key);
    }
  });
}
