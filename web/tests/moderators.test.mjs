import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { giveRole, moderatorsHtml } from "../dist/moderators.js";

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
