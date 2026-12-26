import test from "node:test";
import assert from "node:assert/strict";

import { closeSetup, closeSetupButtonHtml } from "../dist/close-setup.js";
import { HttpError } from "../dist/failure-messages.js";
import { deviceStateHtml, isSetupClosed } from "../dist/readable.js";

const LAPTOP = { id: "dev_1/../2", name: 'Sam\'s "laptop" <b>', setup_closable: true };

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

test("only an ally who may act gets the button, and only for a device that was never heard from", () => {
  assert.match(closeSetupButtonHtml(LAPTOP, "backup"), /data-close-setup-id="dev_1\/\.\.\/2"/);
  assert.doesNotMatch(closeSetupButtonHtml(LAPTOP, "backup"), /<b>/);
  assert.equal(closeSetupButtonHtml(LAPTOP, "viewer"), "");
  assert.equal(closeSetupButtonHtml(LAPTOP, undefined), "");
  assert.equal(closeSetupButtonHtml({ ...LAPTOP, setup_closable: false }, "primary"), "");
});

test("nothing is sent before the ally confirms", async () => {
  const cancelled = page({ answer: false });
  await closeSetup(LAPTOP, cancelled);
  assert.deepEqual(cancelled.calls.map(([name]) => name), ["confirm"]);
  assert.match(cancelled.calls[0][1], /not protected[^]*stays in the record[^]*not release[^]*opens again/);
});

test("the result says what was closed, and a refusal is not reported as done", async (t) => {
  const closed = page();
  await closeSetup(LAPTOP, closed);
  assert.deepEqual(closed.calls[1], ["request", "/api/v1/mod/devices/dev_1%2F..%2F2/close-setup", { method: "POST" }]);
  assert.equal(closed.calls[2][0], "reload");

  t.mock.method(console, "error", () => {});
  const refused = page({ failure: new HttpError(409, "") });
  await closeSetup(LAPTOP, refused);
  const [name, message, isError] = refused.calls[2];
  assert.deepEqual([name, isError, refused.calls.length], ["status", true, 3]);
  assert.match(message, /was not closed.*signed release/);
});

test("a closed entry says who closed it, and one that opened again says that too", () => {
  const closure = { closed_at: 1_797_600_000, closed_by_name: "<i>Ally</i>", reopened_at: null };
  const closed = { deadman_state: "missing", setup_unfinished: true, setup_closed: closure };
  assert.ok(isSetupClosed(closed));
  assert.match(deviceStateHtml(closed), /Setup did not finish<\/span>.*closed by &lt;i&gt;Ally&lt;\/i&gt; on <time/);
  assert.doesNotMatch(deviceStateHtml(closed), /badge-ok|badge-info/);

  const again = {
    deadman_state: "missing",
    setup_unfinished: false,
    setup_closed: { ...closure, reopened_at: 1_797_700_000 },
  };
  assert.ok(!isSetupClosed(again));
  assert.match(deviceStateHtml(again), />Missing<\/span>.*closed by.*opened again on <time.*heard from/);

  assert.ok(!isSetupClosed({ ...closed, deadman_state: "unenrolled" }));
  assert.match(deviceStateHtml({ ...closed, deadman_state: "unenrolled" }), />Released<\/span>/);
});
