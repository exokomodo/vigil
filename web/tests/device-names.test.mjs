import test from "node:test";
import assert from "node:assert/strict";

import {
  readDeviceName,
  renameDevice,
  renameFormHtml,
  sharedNameHtml,
  suggestDeviceName,
  withDistinctNames,
} from "../dist/device-names.js";
import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import { deviceLabels } from "../dist/readable.js";

const ONE = { id: "dev_1/../2", name: "linux-workstation" };
const TWO = { id: "dev_2222222233", name: "linux-workstation " };
const DESK = { id: "dev_3", name: "Desk" };

function page(failure) {
  const calls = [];
  return {
    calls,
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

test("the suggested name is the first one that no device has", () => {
  assert.equal(suggestDeviceName(" Sam ", []), "Sam's computer 1");
  assert.equal(suggestDeviceName("Sam", ["Sam's computer 1 ", "Sam's computer 3"]), "Sam's computer 2");
  const long = "🙂".repeat(100);
  const first = suggestDeviceName(long, []);
  const second = suggestDeviceName(long, [first]);
  assert.notEqual(first, second);
  for (const name of [first, second]) assert.equal(readDeviceName(name), name);
});

test("a name is one line of at most 100 characters", () => {
  assert.equal(readDeviceName("  Desk "), "Desk");
  assert.equal(readDeviceName("🙂".repeat(100)), "🙂".repeat(100));
  for (const text of ["", "  ", "x".repeat(101), "a\nb", "a\u0000b"]) assert.equal(readDeviceName(text), null);
});

test("devices that share a name are told apart, and the others keep theirs", () => {
  const names = withDistinctNames([ONE, TWO, DESK]).map(({ name }) => name);
  assert.equal(new Set(names).size, 3);
  assert.equal(names[1], "linux-workstation (22222222)");
  assert.equal(names[2], "Desk");
  assert.match(sharedNameHtml(ONE, [ONE, TWO, DESK]), /Another device has the same name/);
  assert.equal(sharedNameHtml(DESK, [ONE, TWO, DESK]), "");
});

test("only an ally who may act can rename, and a name is shown as text", () => {
  const html = renameFormHtml({ id: 'dev_"', name: '"><img src=x>' }, "backup");
  assert.match(html, /data-rename-id="dev_&quot;"/);
  assert.doesNotMatch(html, /<img/);
  assert.equal(renameFormHtml(DESK, "viewer"), "");
  assert.equal(renameFormHtml(DESK, undefined), "");
});

test("the controls of each device have a name of their own", () => {
  const labels = deviceLabels([ONE, TWO]);
  const names = [ONE, TWO].flatMap((device) => {
    const html = renameFormHtml(device, "primary", labels(device.id));
    return Array.from(html.matchAll(/aria-label="([^"]+)"/g), ([, name]) => name);
  });
  assert.equal(names.length, 6);
  assert.equal(new Set(names).size, 6);
  assert.match(renameFormHtml(DESK, "primary"), new RegExp(`aria-label="Save the name of ${DESK.name}">Save the Name<`));
});

test("the new name is sent for that device, and a wrong one is not", async () => {
  const seen = page();
  await renameDevice(ONE, " Desk ", seen);
  assert.deepEqual(seen.calls[0], [
    "request",
    "/api/v1/mod/devices/dev_1%2F..%2F2/name",
    { method: "POST", body: JSON.stringify({ name: "Desk" }) },
  ]);
  assert.deepEqual(seen.calls[1], ["reload", "linux-workstation is now called Desk"]);

  const refused = page();
  await renameDevice(ONE, " ", refused);
  assert.equal(refused.calls.length, 1);
  assert.equal(refused.calls[0][2], true);
});

test("a device that may not have been renamed is not reported as renamed", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [failure, says] of [
    [new HttpError(403, "no"), /not renamed.*only read/],
    [new NoAnswerError(), /not known whether the device was renamed/],
  ]) {
    const seen = page(failure);
    await renameDevice(DESK, "Couch", seen);
    const [kind, message, isError] = seen.calls.at(-1);
    assert.equal(kind, "status");
    assert.match(message, says);
    assert.equal(isError, true);
  }
});
