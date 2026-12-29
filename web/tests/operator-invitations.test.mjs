import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { invite, takeBack } from "../dist/operator-invitations.js";

const OPEN = { id: "inv_1", created_at: 1_797_600_000, expires_at: 1_798_204_800 };
const MADE = { secret: "s", public_address: null, expires_at: OPEN.expires_at };

function page({ error, confirm = true, reloads = true } = {}) {
  const seen = { calls: [], said: [], asked: [], failures: [], reloaded: 0 };
  return Object.assign(seen, {
    request: async (path, init) => {
      seen.calls.push([init.method, path, init.body]);
      if (error) throw error;
      return MADE;
    },
    confirm: (question) => {
      seen.asked.push(question);
      return confirm;
    },
    setStatus: (message, isError = false) => seen.said.push([message, isError]),
    reload: async () => {
      seen.reloaded += 1;
      return reloads;
    },
    failed: (err) => seen.failures.push(err),
  });
}

test("an invitation names an organization only if the operator entered one", async () => {
  for (const [entered, body] of [
    [" ", "{}"],
    [" org_1 ", '{"organization_id":"org_1"}'],
  ]) {
    const p = page();
    assert.deepEqual(await invite(entered, p), MADE);
    assert.deepEqual(p.calls, [["POST", "/api/v1/operator/invitations", body]]);
  }
});

test("no invitation is made without the first moderator or for an unknown organization, and it says why", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [status, words] of [
    [409, /first moderator/],
    [404, /no organization has this ID/],
  ]) {
    const error = new HttpError(status, "");
    const p = page({ error });
    assert.equal(await invite("org_1", p), null);
    assert.match(p.said[0][0], words);
    assert.deepEqual(p.failures, [error]);
  }
});

test("taking one back asks first, and a no sends nothing", async () => {
  const p = page({ confirm: false });
  assert.equal(await takeBack(OPEN, p), false);
  assert.match(p.asked[0], /stops working/);
  assert.deepEqual([p.calls, p.said], [[], []]);
});

test("one that was taken back is gone from the list", async () => {
  const p = page();
  assert.equal(await takeBack(OPEN, p), true);
  assert.deepEqual(p.calls, [["DELETE", "/api/v1/operator/invitations/inv_1", undefined]]);
  assert.equal(p.reloaded, 1);
  assert.match(p.said[0][0], /does not work any more/);
});

test("one that is not open any more is not said to be taken back", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page({ error: new HttpError(404, "") });
  assert.equal(await takeBack(OPEN, p), false);
  assert.match(p.said[0][0], /not taken back/);
  assert.ok(p.said[0][1]);
});
