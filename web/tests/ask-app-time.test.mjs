import test from "node:test";
import assert from "node:assert/strict";

import { appNote, askForApp, whyNoApps } from "../dist/ask-app-time.js";
import { askForAccess } from "../dist/ask-access.js";
import { HttpError } from "../dist/failure-messages.js";

const ASK = { deviceId: "dev_1", app: "org.example.game", seconds: 1800, reason: " Finish the level " };
const KEY = `vigil_mod_v1_${"a".repeat(58)}`;

function page(failure) {
  const calls = [];
  return {
    calls,
    request: async (path, init) => {
      calls.push([path, init.method, JSON.parse(init.body)]);
      if (failure) throw failure;
      return { requested_scope: "app:org.example.game" };
    },
    setStatus: () => {},
    reload: async () => {},
  };
}

test("the app, device, time and reason are sent, and the answer promises no access", async () => {
  const sent = page();
  const result = await askForApp("usr_1", ASK, sent);
  assert.deepEqual(sent.calls, [
    [
      "/api/v1/user/usr_1/access-requests",
      "POST",
      { device_id: "dev_1", app: "org.example.game", requested_ttl_s: 1800, user_reason: "Finish the level" },
    ],
  ]);
  assert.equal(result.sent, true);
  assert.match(result.text, /your ally can answer it: .*org\.example\.game/);
});

test("nothing is sent without an app, a device or a reason, or with a signing key", async () => {
  for (const change of [{ app: "" }, { deviceId: "" }, { reason: " " }, { reason: `see ${KEY}` }]) {
    const sent = page();
    const result = await askForApp("usr_1", { ...ASK, ...change }, sent);
    assert.equal(result.sent, false, JSON.stringify(change));
    assert.match(result.text, /Nothing was sent/);
    assert.deepEqual(sent.calls, []);
  }
  const sent = page();
  const ask = { deviceId: "dev_1", site: "example.com", wholeSite: false, seconds: 60, reason: KEY };
  assert.equal((await askForAccess("usr_1", ask, sent)).sent, false);
  assert.deepEqual(sent.calls, []);
});

test("a refusal of the server says that nothing was sent", async (t) => {
  t.mock.method(console, "error", () => {});
  const result = await askForApp("usr_1", ASK, page(new HttpError(422, "no rule")));
  assert.equal(result.sent, false);
  assert.equal(result.exactOnly, false);
  assert.match(result.text, /was not sent, because your rules do not limit that app/);
});

test("a device without an app to ask for says why, and unknown is not none", () => {
  const known = { device_id: "dev_1", policy_version: 2, apps: [] };
  assert.match(whyNoApps(undefined), /unknown/);
  assert.match(whyNoApps({ ...known, policy_version: null, apps: null }), /no rules/);
  assert.match(whyNoApps({ ...known, apps: null }), /could not be read, so it is unknown/);
  assert.match(whyNoApps(known), /knows of no app/);
  assert.equal(whyNoApps({ ...known, apps: [{ app: "a", restrictions: ["limited"] }] }), null);
});

function note(platform, restrictions, reports = {}, state = "healthy") {
  const device = { id: "dev_1", platform, deadman_state: state };
  const known = { device_id: "dev_1", policy_version: 2, apps: [{ app: "a", restrictions }], closes_denied: reports.closes };
  const status = (report) => (report === undefined ? [] : [{ device_id: "dev_1", reported_at: 1, report }]);
  const summary = {
    user_id: "usr_1",
    devices: [device],
    limit_enforcement: status(reports.limits),
    app_blocks: status(reports.blocks),
  };
  return appNote(summary, known, device, "a");
}

test("the note says that a device enforces a limit only while its report says so", () => {
  const limits = { policy_version: 2 };
  assert.match(note("linux", ["limited"], { limits }), /reported that it can close/);
  assert.match(note("linux", ["limited"], { limits: { ...limits, problem: "no_answer" } }), /only measures/);
  for (const [platform, reports, state] of [
    ["linux", {}],
    ["linux", { limits: null }],
    ["linux", { limits: { policy_version: 1 } }],
    ["linux", { limits }, "missing"],
    ["windows", {}],
    ["android", {}],
  ]) {
    assert.match(note(platform, ["limited"], reports, state), /unknown whether this device enforces/);
  }
  assert.match(note("ios", ["limited", "warned"], {}), /blocks no apps on an iPhone/);
  assert.match(note("linux", ["warned"], { limits }), /only warn/);
});

test("the note says that a device blocks an app only while its report says so", () => {
  const blocks = { policy_version: 2, blocked: ["policy"], not_blocked: [] };
  assert.match(note("android", ["blocked"], { blocks }), /reported that it blocks/);
  assert.match(note("android", ["blocked", "limited"], { blocks }), /reported that it blocks/);
  assert.match(note("android", ["blocked"], { blocks: { ...blocks, not_blocked: ["policy"] } }), /can still be opened/);
  assert.match(note("android", ["blocked"], { blocks: { policy_version: 2 } }), /unknown/);
  assert.match(note("android", ["blocked"], { blocks: { ...blocks, policy_version: 1 } }), /unknown/);
  assert.match(note("android", ["blocked"], { blocks }, "missing"), /unknown/);
  assert.match(note("android", ["blocked"]), /unknown/);
  assert.match(note("macos", ["blocked"]), /unknown/);
  assert.match(note("linux", ["blocked"], { limits: { policy_version: 2 } }), /do not say that a computer closes it/);
  const closes = true;
  const limits = { policy_version: 2 };
  assert.match(note("linux", ["blocked"], { closes }), /unknown whether this device does/);
  assert.match(note("linux", ["blocked"], { closes, limits }), /reported that it can close it/);
  assert.match(note("linux", ["blocked"], { closes, limits }, "missing"), /unknown whether this device does/);
  assert.match(note("linux", ["blocked"], { closes, limits: { ...limits, problem: "refused" } }), /not reliably close/);
  assert.match(note("ios", ["blocked"]), /blocks no apps on an iPhone/);
});
