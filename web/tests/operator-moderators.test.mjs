import test from "node:test";
import assert from "node:assert/strict";

import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import { switchQuestion, switchSignIn } from "../dist/operator-moderators.js";

const KIM = { moderator_id: "mod_kim", display_name: "Kim", email: "kim@example.org", sign_in_on: true };

function page({ error, confirm = true, reloads = true } = {}) {
  const seen = { calls: [], said: [], asked: [], failures: [], reloaded: 0 };
  return Object.assign(seen, {
    request: async (path, init) => {
      seen.calls.push([init.method, path, JSON.parse(init.body)]);
      if (error) throw error;
      return {};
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

test("the operator is asked first, and a no sends nothing", async () => {
  const p = page({ confirm: false });
  await switchSignIn(KIM, p);
  assert.equal(p.asked.length, 1);
  assert.deepEqual([p.calls, p.said, p.reloaded], [[], [], 0]);
});

test("the question says who it is, what happens and that everybody is told", () => {
  const off = switchQuestion(KIM);
  for (const words of ["Kim (kim@example.org)", "signed out", "nobody can approve", "still get alerts", "are told now", "log"]) {
    assert.ok(off.includes(words), words);
  }
  const on = switchQuestion({ ...KIM, sign_in_on: false });
  assert.ok(on.includes("old password works again") && on.includes("are told now"));
});

test("the request says the new state, and the list is loaded again before the result is said", async () => {
  for (const isOn of [true, false]) {
    const p = page();
    await switchSignIn({ ...KIM, sign_in_on: isOn }, p);
    assert.deepEqual(p.calls, [["PUT", "/api/v1/operator/moderators/mod_kim/sign-in", { sign_in_on: !isOn }]]);
    assert.equal(p.reloaded, 1);
    assert.match(p.said[0][0], isOn ? /^Kim cannot sign in any more/ : /^Kim can sign in again/);
  }
});

test("a failure is never shown as done", async () => {
  for (const [error, words] of [
    [new HttpError(401, "x"), /session has ended/],
    [new HttpError(404, "x"), /does not exist any more/],
    [new HttpError(429, "x"), /too often/],
    [new NoAnswerError(), /not known whether/],
  ]) {
    const p = page({ error });
    await switchSignIn(KIM, p);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
    assert.deepEqual([p.said.length, p.reloaded, p.failures], [1, 0, [error]]);
  }
  // It worked, but the list could not be loaded. That has said so itself.
  const p = page({ reloads: false });
  await switchSignIn(KIM, p);
  assert.deepEqual(p.said, []);
});
