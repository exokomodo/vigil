import test from "node:test";
import assert from "node:assert/strict";

import { appNote, askForApp, closedApps, setupAskAppTime, whyNoApps } from "../dist/ask-app-time.js";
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

test("the note says what a phone does with a limit, and what not", () => {
  const blocks = { policy_version: 2, blocked: [], not_blocked: [] };
  for (const reports of [{ blocks }, { blocks: { ...blocks, blocked: ["named"] } }]) {
    const shown = note("android", ["limited"], reports);
    assert.match(shown, /only during a curfew, in the blocked hours of a strict limit or once its minutes or its opens a day are used up, and during a break between uses.*does not count websites.*may open/);
    assert.doesNotMatch(shown, /unknown/);
  }
  assert.match(note("android", ["limited"], { blocks: { ...blocks, not_blocked: ["named"] } }), /can still be opened/);
  for (const [reports, state] of [
    [{ blocks: { policy_version: 2 } }],
    [{ blocks: { ...blocks, policy_version: 1 } }],
    [{ blocks }, "missing"],
    // What only a computer reports.
    [{ limits: { policy_version: 2 } }],
  ]) {
    assert.match(note("android", ["limited"], reports, state), /unknown whether this device enforces.*does not count websites/);
  }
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

/** A summary with one device, whose rules in version 2 block one app and limit another. */
function closing(known = {}, { report, ...device } = {}) {
  const apps = [
    { app: "org.example.game", restrictions: ["blocked", "warned"] },
    { app: "org.example.chat", restrictions: ["limited"] },
  ];
  return {
    user_id: "usr_1",
    devices: [{ id: "dev_1", name: "Desk", platform: "linux", deadman_state: "healthy", setup_closed: null, ...device }],
    apps_to_ask_for: [{ device_id: "dev_1", policy_version: 2, apps, closes_denied: true, ...known }],
    limit_enforcement: report ? [{ device_id: "dev_1", reported_at: 1, report }] : [],
  };
}

test("the user sees which blocked apps close, also before the computer reported that it does", () => {
  const report = { policy_version: 2 };
  for (const [summary, expected] of [
    [closing({}, { report }), /^Desk: Vigil closes these apps, as version 2/],
    [closing(), /unknown whether this computer does that already/],
    [closing({}, { report: { policy_version: 1 } }), /unknown whether this computer does that already/],
    [closing({}, { report, deadman_state: "missing" }), /unknown whether this computer does that already/],
    [closing({}, { report: { ...report, problem: "no_answer" } }), /not reliably close apps, but it may still/],
  ]) {
    const [{ text, apps }, ...more] = closedApps(summary);
    assert.match(text, expected);
    assert.match(text, /Work that is not saved can be lost/);
    assert.deepEqual(apps, ["org.example.game"]);
    assert.deepEqual(more, []);
  }
});

test("no app is listed if none closes, and unknown is not none", () => {
  const { apps_to_ask_for: _, ...withoutApps } = closing();
  for (const [summary, expected] of [
    [closing({ closes_denied: false }), /Nothing: .*does not say that a computer closes them/],
    [closing({ apps: [{ app: "a", restrictions: ["limited"] }] }), /Nothing: .*blocks no app by name/],
    [closing({ policy_version: null, apps: null, closes_denied: false }), /no rules/],
    [closing({ apps: null, closes_denied: false }), /cannot read .* unknown/],
    [closing({ closes_denied: undefined }), /unknown/],
    [withoutApps, /unknown/],
    [closing({}, { platform: "android" }), /None of your devices is a Linux computer/],
    [closing({}, { deadman_state: "unenrolled" }), /None of your devices is a Linux computer/],
  ]) {
    const [{ text, apps }, ...more] = closedApps(summary);
    assert.match(text, expected);
    assert.doesNotMatch(text, /Vigil closes these/);
    assert.deepEqual([apps, more], [[], []]);
  }
});

test("the page lists the apps as text, and forgets them when the summary is gone", (t) => {
  const element = () => ({
    textContent: "",
    value: "",
    children: [],
    append(...children) {
      this.children.push(...children);
    },
    replaceChildren(...children) {
      this.children = children;
    },
    addEventListener() {},
    shown() {
      return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
    },
  });
  const elements = {};
  const getElementById = (id) => (elements[id] ??= element());
  globalThis.document = { getElementById, createElement: element };
  t.after(() => delete globalThis.document);

  const view = setupAskAppTime(page());
  const summary = closing({ apps: [{ app: "<b>game</b>", restrictions: ["blocked"] }] });
  view.show(summary);
  const box = elements["user-closed-apps"];
  assert.equal(box.children[1].children[0].textContent, "<b>game</b>");
  view.showUnavailable();
  assert.doesNotMatch(box.shown(), /game/);
  assert.match(box.shown(), /unknown which apps close/);
});
