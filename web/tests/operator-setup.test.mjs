import test from "node:test";
import assert from "node:assert/strict";

import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import { createOperator } from "../dist/operator-setup.js";

const TOKEN = "t".repeat(43);
const PASSWORD = "a long enough password";
const NEW = { token: ` ${TOKEN}\n`, name: " robin ", password: PASSWORD, repeated: PASSWORD };

function page(failure) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    request: async (path, init) => {
      calls.push([path, init]);
      if (failure) throw failure;
      return { operator_id: "opr_1" };
    },
    setStatus: (message, isError = false, field) => said.push([message, isError, field]),
  };
}

test("the account is created with the token in its header and nowhere else", async () => {
  const p = page();
  assert.equal(await createOperator(NEW, p), "robin");
  assert.equal(p.calls.length, 1);
  const [path, init] = p.calls[0];
  assert.equal(path, "/api/v1/operator/register");
  assert.equal(init.method, "POST");
  assert.deepEqual(init.headers, { "X-Bootstrap-Token": TOKEN });
  assert.deepEqual(JSON.parse(init.body), { name: "robin", password: PASSWORD });
  assert.deepEqual(p.said, []);
});

test("a signing key is never sent, whichever field it is in", async () => {
  for (const field of Object.keys(NEW)) {
    const p = page();
    assert.equal(await createOperator({ ...NEW, [field]: `vigil_mod_v1_${"A".repeat(56)}` }, p), null);
    assert.deepEqual(p.calls, [], field);
    assert.match(p.said[0][0], /signing key/);
    assert.ok(p.said[0][1]);
    assert.equal(p.said[0][2], field);
  }
});

test("what cannot work is refused before anything is sent", async () => {
  for (const [change, words, field] of [
    [{ token: "t".repeat(31) }, /setup token/, "token"],
    [{ token: `${TOKEN} ${TOKEN}` }, /without spaces/, "token"],
    [{ token: `${TOKEN}é` }, /setup token/, "token"],
    [{ name: " " }, /The name has/, "name"],
    [{ name: "robin@example.org" }, /The name has/, "name"],
    [{ name: "n".repeat(65) }, /The name has/, "name"],
    [{ password: "a".repeat(14), repeated: "a".repeat(14) }, /at least 15/, "password"],
    [{ name: "robin-the-operator", password: "Robin-The-Operator", repeated: "Robin-The-Operator" }, /cannot be the name/, "password"],
    [{ repeated: `${PASSWORD} ` }, /not the same/, "password"],
  ]) {
    const p = page();
    assert.equal(await createOperator({ ...NEW, ...change }, p), null);
    assert.deepEqual(p.calls, []);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
    assert.equal(p.said[0][2], field);
  }
});

test("a refusal says what to do without the server's text", async (t) => {
  const logged = t.mock.method(console, "error", () => {});
  for (const [failure, words] of [
    [new HttpError(401, "secret detail"), /was used already.*create-operator/],
    [new NoAnswerError(), /may exist already.*try to sign in/],
  ]) {
    const p = page(failure);
    assert.equal(await createOperator(NEW, p), null);
    assert.match(p.said[0][0], words);
    assert.ok(p.said[0][1]);
  }
  const all = logged.mock.calls.map((call) => call.arguments.join(" ")).join("\n");
  for (const secret of ["secret detail", TOKEN, PASSWORD]) assert.ok(!all.includes(secret));
});
