import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import { approveRequest, denyRequest, pastedGrantNote } from "../dist/answer-request.js";
import { HttpError } from "../dist/failure-messages.js";

const ASKED = {
  id: "req_1/../2",
  device_id: "dev_laptop",
  requested_scope: "allow_domain:forum.example.com",
  requested_ttl_s: 3600,
  user_reason: "Need the parts list",
};

function page({ answer = true, failure } = {}) {
  const calls = [];
  return {
    calls,
    confirm: (question) => {
      calls.push(["confirm", question]);
      return answer;
    },
    request: async (path, init) => {
      calls.push(["request", path, init]);
      if (failure) throw failure;
    },
    setStatus: (message, isError) => calls.push(["status", message, isError]),
    reload: async (notice) => {
      calls.push(["reload", notice]);
    },
  };
}

test("a denial is sent only after the moderator confirms it", async () => {
  const cancelled = page({ answer: false });
  await denyRequest(ASKED, cancelled);
  assert.deepEqual(cancelled.calls.map(([name]) => name), ["confirm"]);
  assert.match(cancelled.calls[0][1], /forum\.example\.com[^]*Need the parts list[^]*cannot undo/);
});

test("the result of a denial goes through the reload, so the reload does not replace it", async () => {
  const confirmed = page();
  await denyRequest(ASKED, confirmed);
  assert.deepEqual(confirmed.calls.slice(1), [
    [
      "request",
      "/api/v1/mod/requests/req_1%2F..%2F2/resolve",
      { method: "POST", body: '{"approve":false}' },
    ],
    ["reload", "Denied the request for allow_domain:forum.example.com"],
  ]);
});

test("a denial that failed is not reported as done", async (t) => {
  t.mock.method(console, "error", () => {});
  const failed = page({ failure: new HttpError(409, "") });
  await denyRequest(ASKED, failed);
  assert.deepEqual(failed.calls.slice(2), [
    [
      "status",
      "This request was already answered. Press Refresh Dashboard to see the current list.",
      true,
    ],
  ]);
});

function signedGrant(device_id = ASKED.device_id, single_use = false) {
  return {
    payload_jcs: JSON.stringify({
      grant_id: "grt_1",
      device_id,
      scope: { type: "allow_domain", value: "forum.example.com" },
      expires_at: Math.floor(Date.now() / 1000) + 600,
      single_use,
    }),
    moderator_key_id: `modkey_${randomBytes(12).toString("base64url")}`,
    signature_ed25519: randomBytes(64).toString("base64url"),
  };
}

test("a fitting grant is sent with the approval, and the result goes through the reload", async () => {
  const envelope = signedGrant();
  const approved = page();
  assert.equal(await approveRequest(ASKED, JSON.stringify(envelope), approved), "approved");
  const [[, path, init], [name, notice]] = approved.calls;
  assert.equal(path, "/api/v1/mod/requests/req_1%2F..%2F2/resolve");
  assert.deepEqual(JSON.parse(init.body), { approve: true, grant_envelope: envelope });
  assert.equal(name, "reload");
  assert.match(notice, /^Approved the request for allow_domain:forum\.example\.com until /);
});

test("the form says that a pasted grant is for one use, and so does the result", async () => {
  const note = (envelope) => pastedGrantNote(ASKED, JSON.stringify(envelope), Date.now() / 1000);
  const once = signedGrant(ASKED.device_id, true);
  assert.match(note(once), /^This grant is for one use\. .*an hour at most\. After that the device blocks it again/);
  assert.equal(note(signedGrant()), "");
  assert.equal(note(signedGrant("dev_other", true)), "");
  assert.equal(pastedGrantNote(ASKED, "", 0), "");
  const approved = page();
  await approveRequest(ASKED, JSON.stringify(once), approved);
  assert.match(approved.calls.at(-1)[1], /^Approved the request for allow_domain:forum\.example\.com for one use, until /);
});

test("a private key or a grant for another device is never sent or repeated", async () => {
  const key = randomBytes(32).toString("base64url");
  for (const [text, result, shown] of [
    [key, "private_key", /private key.*not sent/],
    [JSON.stringify(signedGrant("dev_other")), "other_device", /another device/],
  ]) {
    const refused = page();
    assert.equal(await approveRequest(ASKED, text, refused), result);
    assert.deepEqual(refused.calls.map(([name]) => name), ["status"]);
    assert.match(refused.calls[0][1], shown);
    assert.ok(!refused.calls[0][1].includes(key));
  }
});

test("an approval that the server refused is not reported as done", async (t) => {
  t.mock.method(console, "error", () => {});
  const refused = page({ failure: new HttpError(400, "") });
  assert.equal(await approveRequest(ASKED, JSON.stringify(signedGrant()), refused), "failed");
  assert.match(refused.calls.at(-1)[1], /^The request was not approved\. .*your own key/);
  assert.equal(refused.calls.at(-1)[2], true);
});
