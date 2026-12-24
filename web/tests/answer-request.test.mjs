import test from "node:test";
import assert from "node:assert/strict";

import { denyRequest } from "../dist/answer-request.js";
import { HttpError } from "../dist/failure-messages.js";

const ASKED = {
  id: "req_1/../2",
  requested_scope: "allow_domain:forum.example.com",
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
