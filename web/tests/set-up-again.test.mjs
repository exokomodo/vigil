import test from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../dist/failure-messages.js";
import { markSetUpAgain, possibleNewEntries, setUpAgainFormHtml, setUpAgainHtml } from "../dist/set-up-again.js";

const T0 = 1_797_600_000;

function device(id, more = {}) {
  return {
    id,
    user_id: "usr_sam",
    name: `<b>${id}</b>`,
    deadman_state: "healthy",
    setup_unfinished: false,
    setup_closed: null,
    enrolled_at: T0 + 100,
    last_heartbeat_at: T0 + 200,
    set_up_again: null,
    ...more,
  };
}

const OLD = device("dev_old", { deadman_state: "missing", enrolled_at: T0, last_heartbeat_at: T0 + 50 });
const NEW = device("dev_new");
const MARK = { new_device_id: "dev_new", marked_at: T0 + 300, marked_by_name: "<i>Ally</i>", ended_at: null };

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

test("only entries that were set up after the old one went silent can be chosen", () => {
  const closed = { closed_at: T0, closed_by_name: "Ally", reopened_at: null };
  const others = [
    device("dev_before", { enrolled_at: T0 + 50 }),
    device("dev_of_alex", { user_id: "usr_alex" }),
    device("dev_released", { deadman_state: "unenrolled" }),
    device("dev_closed", { setup_closed: closed }),
  ];
  const ids = (d) => possibleNewEntries(d, [d, NEW, ...others]).map(({ id }) => id);
  assert.deepEqual(ids(OLD), ["dev_new"]);
  assert.deepEqual(ids({ ...OLD, last_heartbeat_at: null }), ["dev_before", "dev_new"].reverse());
  for (const deadman_state of ["unenrolled", "healthy", "unknown", "degraded"]) {
    assert.deepEqual(ids({ ...OLD, deadman_state }), []);
  }
  assert.deepEqual(ids({ ...OLD, setup_closed: closed }), []);
  assert.deepEqual(ids({ ...OLD, set_up_again: MARK }), []);
  assert.deepEqual(ids({ ...OLD, set_up_again: { ...MARK, ended_at: T0 + 400 } }), ["dev_new"]);
});

test("only an ally who may act gets the form", () => {
  assert.match(setUpAgainFormHtml(OLD, [OLD, NEW], "backup"), /data-set-up-again-id="dev_old"[^]*<option value="dev_new">&lt;b&gt;/);
  assert.doesNotMatch(setUpAgainFormHtml(OLD, [OLD, NEW], "backup"), /<b>/);
  assert.equal(setUpAgainFormHtml(OLD, [OLD, NEW], "viewer"), "");
  assert.equal(setUpAgainFormHtml(OLD, [OLD, NEW], undefined), "");
  assert.equal(setUpAgainFormHtml(NEW, [OLD, NEW], "primary"), "");
});

test("a mark says who set it, that nobody checked it and that the alerts go on", () => {
  assert.equal(setUpAgainHtml(OLD, [OLD, NEW]), "");
  const marked = setUpAgainHtml({ ...OLD, set_up_again: MARK }, [OLD, NEW]);
  assert.match(marked, /&lt;i&gt;Ally&lt;\/i&gt; marked this as set up again as .*dev_new.*cannot check that.*alerts.*go on/);
  assert.doesNotMatch(marked, /<i>|<b>|badge/);
  const ended = setUpAgainHtml({ ...OLD, set_up_again: { ...MARK, ended_at: T0 + 400 } }, [OLD, NEW]);
  assert.match(ended, /heard from again on <time.*no longer counts/);
  assert.doesNotMatch(ended, /go on/);
});

test("nothing is sent before the ally confirms, and a refusal is not reported as done", async (t) => {
  const cancelled = page({ answer: false });
  await markSetUpAgain(OLD, "dev_new", [OLD, NEW], cancelled);
  assert.deepEqual(cancelled.calls.map(([name]) => name), ["confirm"]);
  assert.match(cancelled.calls[0][1], /cannot check[^]*daily alerts[^]*go on/);

  const done = page();
  await markSetUpAgain(OLD, "dev_new", [OLD, NEW], done);
  assert.deepEqual(done.calls[1], [
    "request",
    "/api/v1/mod/devices/dev_old/set-up-again",
    { method: "POST", body: '{"new_device_id":"dev_new"}' },
  ]);
  assert.match(done.calls[2][1], /alerts about it go on/);

  t.mock.method(console, "error", () => {});
  const refused = page({ failure: new HttpError(409, "") });
  await markSetUpAgain(OLD, "dev_new", [OLD, NEW], refused);
  const [name, message, isError] = refused.calls[2];
  assert.deepEqual([name, isError, refused.calls.length], ["status", true, 3]);
  assert.match(message, /was not marked/);
});
