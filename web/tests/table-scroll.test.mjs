import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/table-scroll.js";
import * as source from "../src/table-scroll.ts";

for (const [name, { scrollState }] of Object.entries({ dist, source })) {
  const sides = (...sizes) => {
    const { scrolls, moreBefore, moreAfter } = scrollState(...sizes);
    return [scrolls, moreBefore, moreAfter];
  };

  test(`${name}: a table that fits gives no hint`, () => {
    assert.deepEqual(sides(0, 340, 340), [false, false, false]);
    assert.deepEqual(sides(0, 340, 341), [false, false, false]);
    assert.deepEqual(sides(0, 0, 0), [false, false, false]);
  });

  test(`${name}: the hint names the sides that have more columns`, () => {
    assert.deepEqual(sides(0, 340, 900), [true, false, true]);
    assert.deepEqual(sides(200, 340, 900), [true, true, true]);
    assert.deepEqual(sides(559.6, 340, 900), [true, true, false]);
    assert.deepEqual(sides(-560, 340, 900), [true, true, false]);
  });
}
