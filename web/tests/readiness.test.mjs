import test from "node:test";
import assert from "node:assert/strict";

import { isReady, readinessHtml, setupReadiness } from "../dist/readiness.js";

const READY = {
  device_id: "dev_1",
  heartbeat_received: true,
  policy: "active",
  dns_answering: true,
  deadman_state: "healthy",
  ready: true,
};
const html = (changes = {}) => readinessHtml([{ ...READY, ...changes }], (id) => `Laptop <${id}>`);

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

test("the name of a device is escaped", () => {
  assert.ok(html().includes("Laptop &lt;dev_1&gt;"));
});

test("without devices nothing is said to work", () => {
  assert.match(readinessHtml([], String), /No device has joined yet/);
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
  page.readiness.show(String);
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
  page.readiness.show(String);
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
  page.readiness.show(String);
  await page.wait(0);
  fails = true;
  await page.wait(15_000);
  assert.match(page.list.innerHTML, /not known whether protection works/);
  await page.wait(60_000);
  assert.equal(page.looks, 2);

  fails = false;
  page.readiness.show(String);
  page.readiness.showUnavailable();
  await page.wait(60_000);
  assert.match(page.list.innerHTML, /not known whether protection works/);
  assert.equal(page.looks, 3);
});
