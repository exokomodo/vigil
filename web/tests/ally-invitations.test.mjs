import test from "node:test";
import assert from "node:assert/strict";

import { inviteAlly, inviteForMyself, takeBackAlly } from "../dist/ally-invitations.js";
import { HttpError } from "../dist/failure-messages.js";

const SAM = { id: "usr_sam", display_name: "Sam", role: "primary" };
const OPEN = { id: "inv_1", invited_name: "Kim", role: "backup", invited_by: "Lee", created_at: 1, expires_at: 2 };
const MADE = { id: "inv_1", secret: "s", public_address: null, expires_at: 2 };

function page({ error, confirm = true } = {}) {
  const seen = { calls: [], said: [], asked: [] };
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
  });
}

test("an invitation is for one person, with a name and a role", async () => {
  const p = page();
  assert.deepEqual(await inviteAlly(SAM, " Kim ", "viewer", p), MADE);
  assert.deepEqual(p.calls, [
    ["POST", "/api/v1/mod/users/usr_sam/invitations", '{"invited_name":"Kim","role":"viewer"}'],
  ]);
});

test("nothing is sent without a person or a name", async () => {
  for (const [person, name] of [
    [undefined, "Kim"],
    [SAM, " "],
  ]) {
    const p = page();
    assert.equal(await inviteAlly(person, name, "backup", p), null);
    assert.deepEqual(p.calls, []);
    assert.ok(p.said[0][1]);
  }
});

test("a refused invitation says why", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [status, words] of [
    [403, /Only a primary ally/],
    [409, /delete the record/],
  ]) {
    const p = page({ error: new HttpError(status, "") });
    assert.equal(await inviteAlly(SAM, "Kim", "backup", p), null);
    assert.match(p.said[0][0], words);
  }
});

test("taking one back asks first, and a no sends nothing", async () => {
  const no = page({ confirm: false });
  assert.equal(await takeBackAlly("usr_sam", OPEN, no), false);
  assert.match(no.asked[0], /invitation for Kim/);
  assert.deepEqual([no.calls, no.said], [[], []]);

  const yes = page();
  assert.equal(await takeBackAlly("usr_sam", OPEN, yes), true);
  assert.deepEqual(yes.calls, [["DELETE", "/api/v1/mod/users/usr_sam/invitations/inv_1", undefined]]);
  assert.match(yes.said[0][0], /does not work any more/);
});

test("one that is not open any more is not said to be taken back", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page({ error: new HttpError(404, "") });
  assert.equal(await takeBackAlly("usr_sam", OPEN, p), false);
  assert.match(p.said[0][0], /not taken back/);
  assert.ok(p.said[0][1]);
});

test("a person invites for themselves, and chooses no role", async () => {
  const p = page();
  assert.deepEqual(await inviteForMyself("usr_sam", " Kim ", p), MADE);
  assert.deepEqual(p.calls, [["POST", "/api/v1/user/usr_sam/invitations", '{"invited_name":"Kim"}']]);
});

test("a person who is not signed in or names nobody sends nothing", async () => {
  for (const [user, name] of [
    [null, "Kim"],
    ["usr_sam", " "],
  ]) {
    const p = page();
    assert.equal(await inviteForMyself(user, name, p), null);
    assert.deepEqual(p.calls, []);
    assert.ok(p.said[0][1]);
  }
});

test("a person whose invitation is refused hears what can be the reason", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page({ error: new HttpError(409, "") });
  assert.equal(await inviteForMyself("usr_sam", "Kim", p), null);
  assert.match(p.said[0][0], /wait for approval already.*no primary ally/s);
});

test("a person takes back their own through their own route", async () => {
  const p = page();
  assert.equal(await takeBackAlly("usr_sam", OPEN, p, true), true);
  assert.deepEqual(p.calls, [["DELETE", "/api/v1/user/usr_sam/invitations/inv_1", undefined]]);
});
