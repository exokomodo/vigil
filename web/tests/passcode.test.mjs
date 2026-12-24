import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as dist from "../dist/passcode.js";
import * as source from "../src/passcode.ts";

const TOP = 2 ** 32;

function feed(...values) {
  const left = [...values];
  return (words) => {
    assert.ok(left.length > 0, "asked for more random numbers than expected");
    words[0] = left.shift();
  };
}

for (const [name, { createPasscode, randomBelow }] of Object.entries({ dist, source })) {
  test(`${name}: numbers that would favour low values are drawn again`, () => {
    assert.equal(TOP % 10, 6);
    assert.equal(randomBelow(10, feed(TOP - 7)), 9);
    for (let excess = TOP - 6; excess < TOP; excess++) {
      assert.equal(randomBelow(10, feed(excess, 3)), 3);
    }
    assert.equal(randomBelow(1, feed(TOP - 1)), 0);
    assert.equal(randomBelow(TOP, feed(TOP - 1)), TOP - 1);
    for (const limit of [0, -1, 1.5, TOP + 1, Number.NaN]) {
      assert.throws(() => randomBelow(limit, feed()), RangeError);
    }
  });

  test(`${name}: a Screen Time passcode is any 4 digits`, () => {
    assert.equal(createPasscode("screen_time_passcode", feed(0, 0, 0, 7)), "0007");
    assert.equal(createPasscode("screen_time_passcode", feed(9, 18, 27, 36)), "9876");
    const counts = new Array(10).fill(0);
    for (let i = 0; i < 25_000; i++) {
      const passcode = createPasscode("screen_time_passcode");
      assert.match(passcode, /^[0-9]{4}$/);
      for (const digit of passcode) counts[Number(digit)]++;
    }
    for (const count of counts) {
      assert.ok(Math.abs(count - 10_000) < 700, `uneven digits: ${counts}`);
    }
  });

  test(`${name}: an administrator password is long and easy to type`, () => {
    const seen = new Set();
    for (let i = 0; i < 2_000; i++) {
      const password = createPasscode("administrator_password");
      assert.match(password, /^[a-hjkmnp-z2-9]{4}(-[a-hjkmnp-z2-9]{4}){5}$/);
      assert.match(password, /[a-z]/);
      assert.match(password, /[2-9]/);
      seen.add(password);
    }
    assert.equal(seen.size, 2_000);
    const lettersOnly = new Array(24).fill(0);
    const withDigits = new Array(24).fill(30);
    withDigits[0] = 0;
    assert.equal(
      createPasscode("administrator_password", feed(...lettersOnly, ...withDigits)),
      "a999-9999-9999-9999-9999-9999"
    );
  });
}

test("the page code has no way to keep or leak a passcode", () => {
  for (const file of ["passcode", "held-passcodes"]) {
    const code = fs.readFileSync(new URL(`../src/${file}.ts`, import.meta.url), "utf8");
    assert.doesNotMatch(
      code,
      /localStorage|sessionStorage|indexedDB|cookie|console\.|history\.|location|innerHTML|fetch\(|sendBeacon|"input"/
    );
  }
});
