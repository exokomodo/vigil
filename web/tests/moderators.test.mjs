import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { giveRole, moderatorsHtml, registerModerator } from "../dist/moderators.js";

const KEY = "k".repeat(43);
const NEW = { name: " Kim ", email: " kim@example.org ", publicKey: ` ${KEY} `, password: "a long enough password" };
const SAM = { id: "usr_sam", display_name: "Sam", role: "primary" };
const KIM = { moderator_id: "mod_kim", display_name: "Kim", role: "backup" };

function page({ answer, confirm = true } = {}) {
  const seen = { calls: [], said: [], asked: [], reloads: [] };
  return {
    ...seen,
    request: async (path, init) => {
      seen.calls.push([init.method, path, JSON.parse(init.body)]);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    confirm: (question) => {
      seen.asked.push(question);
      return confirm;
    },
    setStatus: (message, isError = false) => seen.said.push([message, isError]),
    reload: async (notice) => void seen.reloads.push(notice),
  };
}

test("a moderator is registered with the public key, and the ID comes back", async () => {
  const p = page({ answer: { moderator: { id: "mod_kim" } } });
  assert.equal(await registerModerator(NEW, p), "mod_kim");
  assert.deepEqual(p.calls, [
    [
      "POST",
      "/api/v1/mod/register",
      { email: "kim@example.org", display_name: "Kim", password: NEW.password, signing_pk_b64: KEY },
    ],
  ]);
  assert.match(p.said[0][0], /see nobody yet/);
});

test("a signing key is never sent, whichever field it is in", async () => {
  for (const field of ["publicKey", "password"]) {
    const p = page();
    assert.equal(await registerModerator({ ...NEW, [field]: `vigil_mod_v1_${"A".repeat(56)}` }, p), null);
    assert.deepEqual(p.calls, []);
    assert.match(p.said[0][0], /signing key/);
    assert.ok(p.said[0][1]);
  }
});

test("a wrong public key, a short password and the email address as a password are refused", async () => {
  for (const change of [
    { name: " " },
    { publicKey: "modkey_1234" },
    { password: "a".repeat(14) },
    { password: "KIM@example.org" },
  ]) {
    const p = page();
    assert.equal(await registerModerator({ ...NEW, ...change }, p), null);
    assert.deepEqual(p.calls, [], JSON.stringify(change));
  }
});

test("a refused registration says so without the server's text", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page({ answer: new HttpError(409, "secret detail") });
  assert.equal(await registerModerator(NEW, p), null);
  assert.match(p.said[0][0], /already has this email address or public key/);
  assert.ok(!p.said[0][0].includes("secret detail"));
});

test("a new moderator gets a role without a question", async () => {
  const p = page();
  assert.ok(await giveRole(SAM, " mod_kim ", "viewer", [], p));
  assert.deepEqual(p.calls, [
    ["POST", "/api/v1/mod/assignments", { moderator_id: "mod_kim", user_id: "usr_sam", role: "viewer" }],
  ]);
  assert.deepEqual(p.asked, []);
  assert.equal(p.reloads.length, 1);
});

test("changing a role asks first", async () => {
  const p = page({ confirm: false });
  assert.ok(!(await giveRole(SAM, "mod_kim", "viewer", [KIM], p)));
  assert.deepEqual(p.calls, []);
  assert.match(p.asked[0], /Change Kim from Backup ally to .* for Sam/);
});

test("no role is given without a person or with an ID of something else", async () => {
  for (const [person, id] of [
    [undefined, "mod_kim"],
    [SAM, ""],
    [SAM, "usr_sam"],
  ]) {
    const p = page();
    assert.ok(!(await giveRole(person, id, "backup", [], p)));
    assert.deepEqual(p.calls, []);
  }
});

test("a refused role reloads nothing", async (t) => {
  t.mock.method(console, "error", () => {});
  const p = page({ answer: new HttpError(403, "") });
  assert.ok(!(await giveRole(SAM, "mod_kim", "primary", [], p)));
  assert.deepEqual(p.reloads, []);
  assert.match(p.said[0][0], /Only a primary ally/);
});

test("the names of moderators are escaped", () => {
  const html = moderatorsHtml([{ ...KIM, display_name: "<img src=x>" }]);
  assert.ok(!html.includes("<img"));
  assert.ok(html.includes("mod_kim"));
});
