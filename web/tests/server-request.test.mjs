import test from "node:test";
import assert from "node:assert/strict";

import { NoAnswerError } from "../dist/failure-messages.js";
import { serverRequest } from "../dist/server-request.js";

const ask = (t, answer) => {
  t.mock.method(globalThis, "fetch", async () => answer);
  return serverRequest("/api/v1/x", { method: "DELETE" }, "token");
};

test("an answer in JSON is returned", async (t) => {
  assert.deepEqual(await ask(t, Response.json({ removed: true })), { removed: true });
});

// Callers read fields of the answer, so every route has to send JSON, also one that has nothing to tell.
test("a success without a readable body is not taken for an answer", async (t) => {
  for (const [body, status] of [["", 200], ["", 201], ["", 202], [null, 204], ["<html>", 200], ['{"removed":', 200]]) {
    await assert.rejects(ask(t, new Response(body, { status })), NoAnswerError, `${status}`);
  }
});
