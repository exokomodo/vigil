import test from "node:test";
import assert from "node:assert/strict";

import { localTime } from "../dist/readable.js";
import { isReady, readinessHtml, setupReadiness } from "../dist/readiness.js";

const READY = {
  device_id: "dev_1",
  heartbeat_received: true,
  policy: "active",
  dns_answering: true,
  deadman_state: "healthy",
  ready: true,
};
const LAPTOP = { id: "dev_1", platform: "linux", deadman_state: "healthy", last_heartbeat_at: 1_797_600_000 };
const NO_PAUSES = { devices: [LAPTOP], running: { pauses: [], unreadable_device_ids: [] } };
const html = (changes = {}, known = NO_PAUSES) =>
  readinessHtml([{ ...READY, ...changes }], (id) => `Laptop <${id}>`, known);

test("a device is ready only if the server says so and every check passed", () => {
  assert.ok(isReady(READY));
  assert.match(html(), /protection is working/);
  for (const change of [
    { ready: false },
    { heartbeat_received: false },
    { policy: "none" },
    { policy: "outdated" },
    { policy: "not_in_force" },
    { policy: "unknown" },
    { policy: "toString" },
    { policy: undefined },
    { dns_answering: false },
    { dns_answering: null },
    { dns_answering: undefined },
    { deadman_state: "degraded" },
    { deadman_state: "unknown" },
  ]) {
    assert.ok(!isReady({ ...READY, ...change }), JSON.stringify(change));
    assert.match(html(change), /not ready yet/);
  }
});

test("what is not known is shown as unknown and not as a failure or a success", () => {
  assert.match(html({ dns_answering: null }), /Unknown<\/span> It is not known whether the DNS filter answers/);
  assert.match(html({ policy: "something new" }), /Unknown<\/span> It is not known which rules/);
});

const UNTIL = 1_797_600_900;
const given = {
  by_name: "Alex",
  issuer_may_act: true,
  answered_request: false,
  fetched_at: 1_797_600_100,
  refused_at: null,
};
const paused = (change = {}, { device = {}, unreadable = [], kind = "pause" } = {}) => ({
  devices: [{ ...LAPTOP, ...device }],
  running: {
    pauses: [{ device_id: "dev_1", kind, until: UNTIL, given: { ...given, ...change } }],
    unreadable_device_ids: unreadable,
  },
});
const heading = (markup) => /<strong>([\s\S]*?)<\/strong>/.exec(markup)[1].replace(/<[^>]+>/g, "");

test("during a pause the answer is that blocking is paused, and until when", () => {
  const shown = html({}, paused());
  assert.ok(heading(shown).endsWith(`blocking is paused until ${localTime(UNTIL)}, and the rest is working`));
  assert.doesNotMatch(shown, /protection is working/);
  assert.match(shown, /Reporting goes on\./);
  assert.match(heading(html({ dns_answering: false }, paused())), /not ready yet, and blocking is paused until/);
});

test("a pause that the device does not have does not change the answer", () => {
  for (const known of [paused({ fetched_at: null }), paused({ refused_at: 1 }), paused({}, { kind: "travel_window" })]) {
    assert.match(heading(html({}, known)), /protection is working$/);
  }
});

test("protection is not said to work if nobody knows whether blocking is paused", () => {
  const noPause = { pauses: [], unreadable_device_ids: ["dev_1"] };
  for (const known of [
    { devices: [LAPTOP], running: undefined },
    { devices: [LAPTOP], running: noPause },
    { devices: [], running: NO_PAUSES.running },
    paused({ fetched_at: null }, { device: { platform: "windows" } }),
  ]) {
    const shown = html({}, known);
    assert.match(heading(shown), /ready, but it is unknown whether blocking is paused$/);
    assert.doesNotMatch(shown, /protection is working/);
    assert.match(shown, /unknown whether/i);
  }
});

test("the name of a device is escaped", () => {
  assert.ok(html().includes("Laptop &lt;dev_1&gt;"));
});

test("without devices nothing is said to work", () => {
  assert.match(readinessHtml([], String, NO_PAUSES), /No device has joined yet/);
});

function consolePage(t, answer) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const list = { innerHTML: "" };
  const note = { textContent: "" };
  const page = { list, note, hidden: false, looks: 0 };
  globalThis.document = {
    getElementById: (id) => (id === "readiness-list" ? list : note),
    get hidden() {
      return page.hidden;
    },
  };
  t.after(() => delete globalThis.document);
  page.readiness = setupReadiness({
    request: async (path) => {
      assert.equal(path, "/api/v1/mod/readiness");
      page.looks++;
      return answer();
    },
  });
  page.wait = async (ms) => {
    t.mock.timers.tick(ms);
    await new Promise(setImmediate);
  };
  return page;
}

test("the page looks again until every device is ready", async (t) => {
  let device = { ...READY, ready: false, heartbeat_received: false };
  const page = consolePage(t, () => [device]);
  page.readiness.show(String, NO_PAUSES);
  await page.wait(0);
  assert.match(page.list.innerHTML, /not ready yet/);
  device = READY;
  await page.wait(15_000);
  assert.equal(page.looks, 2);
  assert.match(page.list.innerHTML, /protection is working/);
  await page.wait(60_000);
  assert.equal(page.looks, 2);
});

test("a page that nobody looks at asks for nothing, and one left open stops", async (t) => {
  const page = consolePage(t, () => []);
  page.readiness.show(String, NO_PAUSES);
  await page.wait(0);
  page.hidden = true;
  await page.wait(15_000);
  assert.equal(page.looks, 1);
  page.hidden = false;
  await page.wait(15_000);
  assert.equal(page.looks, 2);
  for (let i = 0; i < 200; i++) await page.wait(15_000);
  assert.equal(page.looks, 119);
  assert.match(page.note.textContent, /Refresh Dashboard/);
});

test("a failure and the end of the session leave nothing that looks healthy", async (t) => {
  t.mock.method(console, "error", () => {});
  let fails = false;
  const page = consolePage(t, () => {
    if (fails) throw new Error("no");
    return [{ ...READY, ready: false }, READY];
  });
  page.readiness.show(String, NO_PAUSES);
  await page.wait(0);
  fails = true;
  await page.wait(15_000);
  assert.match(page.list.innerHTML, /not known whether protection works/);
  await page.wait(60_000);
  assert.equal(page.looks, 2);

  fails = false;
  page.readiness.show(String, NO_PAUSES);
  page.readiness.showUnavailable();
  await page.wait(60_000);
  assert.match(page.list.innerHTML, /not known whether protection works/);
  assert.equal(page.looks, 3);
});
