import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { checkGrant } from "../dist/grant-text.js";
import { KeyTextError, createSigningKey } from "../dist/key-text.js";
import {
  PAUSE_LENGTHS,
  cleanReason,
  pauseInAddress,
  pausePage,
  pausePayload,
  reasonProblem,
  signPause,
} from "../dist/sign-pause.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const known = JSON.parse(read("../../crates/vigil-server/testdata/pause_kat.json"));

const asked = (change = {}) => ({
  deviceId: known.device_id,
  seconds: 900,
  moderatorId: known.moderator_id,
  keyId: known.key_id,
  ...change,
});
const at = (page) => pauseInAddress(`https://vigil.test${page}`);

test("a pause has the bytes and the signature that vigil-core gives", async () => {
  assert.equal(known.signed.length, Object.keys(PAUSE_LENGTHS).length);
  for (const { seconds, reason, envelope } of known.signed) {
    const pause = asked({ seconds });
    assert.equal(pausePayload(pause, reason, known.now, known.random), envelope.payload_jcs);
    assert.deepEqual(await signPause(pause, reason, known.now, known.random, known.key_text), envelope);
  }
});

test("the console takes what the page signed, until it is over", async () => {
  const signed = JSON.stringify(await signPause(asked(), "A download", known.now, known.random, known.key_text));
  const request = (device_id) => ({
    id: "pause",
    device_id,
    requested_scope: "pause_filtering",
    requested_ttl_s: 0,
    user_reason: "",
  });
  assert.equal(checkGrant(signed, request(known.device_id), known.now + 1).expiresAt, known.now + 900);
  assert.deepEqual(checkGrant(signed, request(known.device_id), known.now + 901), { problem: "expired" });
  assert.deepEqual(checkGrant(signed, request("dev_other"), known.now), { problem: "other_device" });
});

test("the key of another moderator signs nothing", async () => {
  const { text, keyId } = await createSigningKey();
  assert.equal(await signPause(asked(), "A download", known.now, known.random, text), null);
  assert.equal(await signPause(asked({ keyId }), "A download", known.now, known.random, known.key_text), null);
});

test("a malformed key is refused without repeating it", async () => {
  const last = known.key_text.at(-1) === "0" ? "1" : "0";
  for (const [key, problem] of [
    ["", "empty"],
    ["hello", "not_a_vigil_key"],
    [known.key_text.slice(0, -3), "truncated"],
    [`${known.key_text}0`, "too_long"],
    [known.key_text.slice(0, -1) + last, "mistyped"],
  ]) {
    await assert.rejects(signPause(asked(), "A download", known.now, known.random, key), (err) => {
      assert.ok(err instanceof KeyTextError);
      assert.equal(err.problem, problem);
      assert.ok(key === "" || !err.message.includes(key));
      return true;
    });
  }
});

test("the address has the IDs and the length only, after the part that a browser sends", () => {
  const page = pausePage(asked());
  assert.equal(page, `/pause-sign#dev_laptop/900/mod_ally/${known.key_id}`);
  assert.equal(new URL(page, "https://vigil.test").search, "");
  for (const seconds of [900, 1800, 3600]) {
    assert.deepEqual(at(pausePage(asked({ seconds }))), asked({ seconds }));
  }
});

test("an address that was changed opens no pause", () => {
  const { key_id: key } = known;
  for (const hash of [
    "",
    "#",
    `#dev_laptop/86400/mod_ally/${key}`,
    `#dev_laptop/3601/mod_ally/${key}`,
    `#dev_laptop/0900/mod_ally/${key}`,
    `#dev_laptop/-900/mod_ally/${key}`,
    `#dev_laptop/9e2/mod_ally/${key}`,
    `#dev_laptop//mod_ally/${key}`,
    `#usr_sam/900/mod_ally/${key}`,
    `#dev_/900/mod_ally/${key}`,
    `#dev_a%20b/900/mod_ally/${key}`,
    `#dev_<b>/900/mod_ally/${key}`,
    `#dev_${"a".repeat(125)}/900/mod_ally/${key}`,
    `#dev_laptop/900//${key}`,
    "#dev_laptop/900/mod_ally",
    "#dev_laptop/900/mod_ally/modkey_short",
    `#dev_laptop/900/mod_ally/${key}/unenroll`,
    `#dev_laptop/900/mod_ally/${key}&scope=travel_window`,
    `?dev_laptop/900/mod_ally/${key}`,
  ]) {
    assert.equal(at(`/pause-sign${hash}`), null, hash);
  }
  for (const change of [{ deviceId: "dev_a/b" }, { seconds: 86_400 }, { moderatorId: "" }, { keyId: "none" }]) {
    assert.equal(pausePage(asked(change)), null);
  }
});

test("nothing but the scope of a pause can be signed", () => {
  const payload = JSON.parse(pausePayload({ ...asked(), scope: "unenroll" }, "x", known.now, known.random));
  assert.deepEqual(payload.scope, { type: "pause_filtering" });
  assert.equal(payload.expires_at - payload.not_before, 900);
});

test("a key in the field for the reason is not signed", () => {
  const { key_text: key } = known;
  for (const text of [
    key,
    key.toUpperCase(),
    `my key ${key}`,
    `${key.slice(0, 30)} ${key.slice(30)}`,
    key.slice(0, 40),
    `x ${"Q".repeat(43)}`,
    '{"secret_key": "abc"}',
    "-----BEGIN PRIVATE KEY-----",
  ]) {
    assert.equal(reasonProblem(text), "holds_key");
  }
  for (const text of ["A download", "They need to fetch a large file for their school work today", known.signed[1].reason]) {
    assert.equal(reasonProblem(text), null);
  }
  assert.equal(reasonProblem(" \t"), "empty");
  assert.equal(reasonProblem("a b ".repeat(51)), "too_long");
});

test("a reason is one line that vigil-core can read", () => {
  assert.equal(cleanReason(" a\n\u2028b\ud800 "), "a b");
});

test("the card offers the lengths that can be signed, and opens the page without a way back to the console", () => {
  const console_ = read("../dist/index.html");
  const [, options] = /<select id="pause-length"[^>]*>([^]*?)<\/select>/.exec(console_);
  const offered = [...options.matchAll(/<option value="([0-9]+)"[^>]*>([^<]+)</g)].map(([, value, name]) => [value, name]);
  assert.deepEqual(offered, Object.entries(PAUSE_LENGTHS));
  const [link] = /<a id="pause-sign-link"[^>]*>/.exec(console_);
  assert.match(link, /target="_blank" rel="noopener"/);
});
