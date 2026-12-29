import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { giveRole, moderatorsHtml, ownAlliesHtml, waitingAlliesHtml } from "../dist/moderators.js";

const SAM = { id: "usr_sam", display_name: "Sam", role: "primary" };
const KIM = { moderator_id: "mod_kim", display_name: "Kim", role: "backup", awaits_approval: false };
const NEW = { moderator_id: "mod_new", display_name: "Robin", role: "viewer", awaits_approval: true };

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

test("a person sees who helps them, and who is invited and by whom", () => {
  const html = ownAlliesHtml(
    [{ display_name: "Kim", role: "primary", since_at: 1_797_600_000 }],
    [{ invited_name: "<b>Lee</b>", role: "viewer", invited_by: "Kim", created_at: 1_797_600_000, expires_at: 1_798_204_800 }]
  );
  assert.match(html, /Kim.*Since.*Primary ally/s);
  assert.match(html, /&lt;b&gt;Lee.*Invited by Kim.*has not accepted.*Read-only viewer/s);
  assert.ok(!html.includes("<b>"));
});

test("a person who has nobody is told so, and an unknown list is not an empty one", () => {
  assert.match(ownAlliesHtml([], []), /Nobody is assigned/);
  assert.match(ownAlliesHtml(undefined, []), /Unknown/);
  assert.match(ownAlliesHtml([], undefined), /Unknown/);
});

test("approving somebody whom the person invited always asks, also for the role that they have", async () => {
  for (const [role, words] of [
    ["backup", /Sam invited Robin themselves.*sign releases.*another email address/s],
    ["viewer", /Sam invited Robin themselves.*keeps watching.*another email address/s],
  ]) {
    const p = page({ confirm: false });
    assert.ok(!(await giveRole(SAM, "mod_new", role, [NEW], p)));
    assert.deepEqual(p.calls, []);
    assert.match(p.asked[0], words);
  }
});

test("only a primary ally gets the button to approve, and nobody is shown as an ally who can act", () => {
  const ally = { ...NEW, display_name: "<i>Robin</i>" };
  const primary = moderatorsHtml([KIM, ally], true);
  assert.match(primary, /data-approve="mod_new"/);
  assert.ok(!primary.includes('data-approve="mod_kim"') && !primary.includes("<i>"));
  const other = moderatorsHtml([ally]);
  assert.match(other, /Waits for approval/);
  assert.ok(!other.includes("data-approve"));
});

test("the dashboard says who waits, and to whom it matters", () => {
  const user = { display_name: "<b>Sam</b>", role: "primary", awaits_approval: false, others_await_approval: 0 };
  assert.equal(waitingAlliesHtml([user]), "");
  assert.match(waitingAlliesHtml([{ ...user, others_await_approval: 1 }]), /&lt;b&gt;Sam.*somebody who waits.*choose a role/s);
  assert.match(waitingAlliesHtml([{ ...user, role: "backup", others_await_approval: 2 }]), /2 people who wait.*Only a primary/s);
  assert.match(waitingAlliesHtml([{ ...user, role: "viewer", awaits_approval: true }]), /only watch.*approve you/s);
});

test("a person takes back only what they made, and sees who waits for approval", () => {
  const invited = { id: "inv_1", invited_name: '"Lee"', role: "viewer", created_at: 1_797_600_000, expires_at: 1_798_204_800 };
  const own = ownAlliesHtml([], [{ ...invited, invited_by: null }]);
  assert.match(own, /Invited by you.*data-own-invitation="inv_1" data-invited-name="&quot;Lee&quot;"/s);
  assert.ok(!ownAlliesHtml([], [{ ...invited, invited_by: "Kim" }]).includes("data-own-invitation"));
  const waiting = ownAlliesHtml([{ display_name: "Robin", role: "viewer", since_at: 1, awaits_approval: true }], []);
  assert.match(waiting, /change nothing until a primary ally approves.*Waits for approval/s);
});
