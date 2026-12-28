import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import { HttpError } from "../dist/failure-messages.js";
import { pauseCommand, pauseQuestion, sendPause } from "../dist/pause-device.js";

const now = () => Math.floor(Date.now() / 1000);

function signedPause(change = {}) {
  return JSON.stringify({
    payload_jcs: JSON.stringify({
      grant_id: "grt_1",
      device_id: "dev_laptop",
      scope: { type: "pause_filtering" },
      reason: "A download",
      not_before: now(),
      expires_at: now() + 1800,
      single_use: false,
      ...change,
    }),
    moderator_key_id: `modkey_${"A".repeat(16)}`,
    signature_ed25519: "A".repeat(86),
  });
}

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

const send = (pasted, to) => sendPause("dev_laptop", "Laptop", "Sam", pasted, to);

test("the command signs a pause for this device and this long", () => {
  assert.equal(
    pauseCommand("dev_laptop", 1800, "A download", "mod_1"),
    'vigilctl sign-grant --device-id="dev_laptop" --scope="pause_all" --ttl-secs="1800" --issued-by="mod_1" --reason="A download" --key="PATH-TO-YOUR-KEY-FILE"'
  );
});

test("there is no command without a reason, and none that a shell could act on", () => {
  for (const reason of ["", "   ", '"$`']) assert.equal(pauseCommand("dev_laptop", 900, reason, "mod_1"), null);
  assert.match(pauseCommand("dev_laptop", 900, 'x"; rm $HOME `id`', "mod_1"), /--reason="x ; rm HOME id" /);
  assert.equal(pauseCommand('dev_"; id', 900, "A download", "mod_1"), null);
});

test("a pause is sent as it was signed, after the moderator confirmed it", async () => {
  const cancelled = page({ answer: false });
  assert.equal(await send(signedPause(), cancelled), "cancelled");
  assert.deepEqual(cancelled.calls.map(([name]) => name), ["confirm"]);
  assert.match(cancelled.calls[0][1], /Laptop of Sam until [^]*Blocking stops until then, and reporting goes on/);

  const confirmed = page();
  const pasted = signedPause();
  assert.equal(await send(pasted, confirmed), "sent");
  const [, request, reload] = confirmed.calls;
  assert.equal(request[1], "/api/v1/mod/devices/dev_laptop/grants");
  assert.equal(request[2].method, "POST");
  assert.deepEqual(JSON.parse(request[2].body), JSON.parse(pasted));
  assert.match(reload[1], /^Gave Laptop a pause until .* once the device gets it/);
});

test("anything but a running pause of this device is refused and not sent", async () => {
  for (const [pasted, problem, words] of [
    ["", "empty", /signed pause first/],
    ["hello", "not_a_grant", /not a signed pause/],
    [signedPause({ device_id: "dev_other" }), "other_device", /another device/],
    [signedPause({ scope: { type: "unenroll" } }), "other_scope", /not a pause/],
    [signedPause({ scope: { type: "travel_window" } }), "other_scope", /not a pause/],
    [signedPause({ scope: { type: "allow_domain", value: "example.com" } }), "other_scope", /not a pause/],
    [signedPause({ expires_at: now() - 5 }), "expired", /over already/],
  ]) {
    const asked = page();
    assert.equal(await send(pasted, asked), problem);
    assert.deepEqual(asked.calls.map(([name]) => name), ["status"]);
    assert.match(asked.calls[0][1], words);
    assert.equal(asked.calls[0][2], true);
  }
});

test("a pasted private key is neither sent nor repeated", async () => {
  const key = randomBytes(32).toString("base64url");
  const asked = page();
  assert.equal(await send(key, asked), "private_key");
  assert.deepEqual(asked.calls.map(([name]) => name), ["status"]);
  assert.ok(!asked.calls[0][1].includes(key));
});

test("the question has the end of the signed pause, and warns if the device may hear of it too late", () => {
  const soon = pauseQuestion("Laptop", "Sam", 1_797_600_900, 1_797_600_000);
  assert.match(soon, /Minutes left: 15\. .*may hear of this too late/);
  assert.match(soon, /cannot end the pause sooner/);
  const later = pauseQuestion("Laptop", "Sam", 1_797_601_800, 1_797_600_000);
  assert.match(later, /Minutes left: 30\./);
  assert.doesNotMatch(later, /too late/);
});

test("a pause that failed is not reported as given", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [status, words] of [
    [400, /own key/],
    [403, /can only read/],
    [409, /another moderator/],
  ]) {
    const failed = page({ failure: new HttpError(status, "") });
    assert.equal(await send(signedPause(), failed), "failed");
    const [, , [name, message, isError]] = failed.calls;
    assert.equal(name, "status");
    assert.match(message, /^The pause was not given\./);
    assert.match(message, words);
    assert.equal(isError, true);
  }
});
