import test from "node:test";
import assert from "node:assert/strict";

import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import { createFirstAccount } from "../dist/first-account.js";

const TOKEN = "t".repeat(43);
const KEY = "k".repeat(43);
const PASSWORD = "a long enough password";
const NEW = {
  token: ` ${TOKEN}\n`,
  name: " Kim ",
  email: " kim@example.org ",
  publicKey: ` ${KEY} `,
  password: PASSWORD,
  repeated: PASSWORD,
};

function page(failure) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    request: async (path, init) => {
      calls.push([path, init]);
      if (failure) throw failure;
      return { moderator: { id: "mod_kim" } };
    },
    setStatus: (message, isError = false) => said.push([message, isError]),
  };
}

test("the first account is created with the token in its header and nowhere else", async () => {
  const p = page();
  assert.equal(await createFirstAccount(NEW, p), true);
  assert.equal(p.calls.length, 1);
  const [path, init] = p.calls[0];
  assert.equal(path, "/api/v1/mod/register");
  assert.equal(init.method, "POST");
  assert.deepEqual(init.headers, { "X-Bootstrap-Token": TOKEN });
  assert.deepEqual(JSON.parse(init.body), {
    email: "kim@example.org",
    display_name: "Kim",
    password: PASSWORD,
    signing_pk_b64: KEY,
  });
  assert.match(p.said[0][0], /Sign in with your new password/);
  assert.equal(p.said[0][1], false);
});

test("a signing key is never sent, whichever field it is in", async () => {
  for (const field of Object.keys(NEW)) {
    const p = page();
    assert.equal(await createFirstAccount({ ...NEW, [field]: `vigil_mod_v1_${"A".repeat(56)}` }, p), false);
    assert.deepEqual(p.calls, [], field);
    assert.match(p.said[0][0], /signing key/);
    assert.ok(p.said[0][1]);
  }
});

test("what cannot work is refused before anything is sent", async () => {
  for (const [change, words] of [
    [{ token: "t".repeat(31) }, /setup token/],
    [{ token: `${TOKEN} ${TOKEN}` }, /without spaces/],
    [{ token: `${TOKEN}é` }, /setup token/],
    [{ name: " " }, /your name/],
    [{ publicKey: "modkey_1234" }, /public key/],
    [{ password: "a".repeat(14), repeated: "a".repeat(14) }, /at least 15/],
    [{ password: "KIM@example.org", repeated: "KIM@example.org" }, /cannot be your email/],
    [{ repeated: `${PASSWORD} ` }, /not the same/],
  ]) {
    const p = page();
    assert.equal(await createFirstAccount({ ...NEW, ...change }, p), false);
    assert.deepEqual(p.calls, []);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
  }
});

test("a refusal says what to do without the server's text", async (t) => {
  const logged = t.mock.method(console, "error", () => {});
  for (const [failure, words] of [
    [new HttpError(401, "secret detail"), /Ask the person who runs the server/],
    [new HttpError(409, "secret detail"), /already has this email address/],
    [new NoAnswerError(), /may exist already.*try to sign in/],
  ]) {
    const p = page(failure);
    assert.equal(await createFirstAccount(NEW, p), false);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
  }
  const all = logged.mock.calls.map((call) => call.arguments.join(" ")).join("\n");
  for (const secret of ["secret detail", TOKEN, PASSWORD]) assert.ok(!all.includes(secret));
});
