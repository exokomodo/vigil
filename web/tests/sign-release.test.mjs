import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { KeyTextError, createSigningKey } from "../dist/key-text.js";
import { checkCosigned, checkNewRelease } from "../dist/release-text.js";
import {
  addSignature,
  checkWaiting,
  releaseEffects,
  releaseInAddress,
  releasePage,
  releasePayload,
} from "../dist/sign-release.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const known = JSON.parse(read("../../crates/vigil-server/testdata/release_sign_kat.json"));
const [first, second] = known.keys;
const [usual] = known.signed;
const waitingId = `rel_${known.now}_${known.random}`;

const asked = (change = {}) => ({
  deviceId: known.device_id,
  userId: known.user_id,
  holdersVersion: 1,
  threshold: 2,
  keyId: first.key_id,
  releaseId: null,
  ...change,
});
const cosigning = (change = {}) => asked({ keyId: second.key_id, releaseId: waitingId, ...change });
const at = (page) => releaseInAddress(`https://vigil.test${page}`);
const sign = (toSign, reason, key) =>
  addSignature({ payload_jcs: releasePayload(toSign, reason, known.now, known.random), signatures: [] }, toSign, key);

/** The waiting release with something in its text changed. */
const changed = (change, signatures = usual.signed_by_one.signatures) => {
  const payload = { ...JSON.parse(usual.signed_by_one.payload_jcs), ...change };
  const sorted = Object.fromEntries(Object.entries(payload).sort(([a], [b]) => (a < b ? -1 : 1)));
  return JSON.stringify({ payload_jcs: JSON.stringify(sorted), signatures });
};
const check = (text, change = {}, now = known.now) =>
  checkWaiting(typeof text === "string" ? text : JSON.stringify(text), cosigning(change), now);

test("a release and a second signature have the bytes that vigil-core gives", async () => {
  assert.equal(known.signed.length, 3);
  for (const { holders_version, threshold, reason, signed_by_one, signed_by_two } of known.signed) {
    const terms = { holdersVersion: holders_version, threshold };
    assert.deepEqual(await sign(asked(terms), reason, first.key_text), signed_by_one);
    const { envelope, message } = check(signed_by_one, terms);
    assert.equal(message.reason, reason);
    assert.deepEqual(await addSignature(envelope, cosigning(terms), second.key_text), signed_by_two);
  }
});

test("a key that the page was not opened for signs nothing", async () => {
  assert.equal(await sign(asked(), "Sold", second.key_text), null);
  const { text } = await createSigningKey();
  assert.equal(await sign(asked(), "Sold", text), null);
  assert.equal(await addSignature(usual.signed_by_one, cosigning(), text), null);
});

test("a malformed key is refused without repeating it", async () => {
  for (const [key, problem] of [
    ["", "empty"],
    ["hello", "not_a_vigil_key"],
    [first.key_text.slice(0, -3), "truncated"],
  ]) {
    await assert.rejects(sign(asked(), "Sold", key), (err) => {
      assert.ok(err instanceof KeyTextError);
      assert.equal(err.problem, problem);
      return key === "" || !err.message.includes(key);
    });
  }
});

test("the same key cannot sign twice", () => {
  assert.equal(check(usual.signed_by_one, { keyId: first.key_id }).problem, "signed_already");
  assert.equal(check(usual.signed_by_two).problem, "signed_already");
  const [one] = usual.signed_by_one.signatures;
  assert.equal(check({ ...usual.signed_by_one, signatures: [one, one] }).problem, "not_a_release");
});

test("only the release that the console showed can be signed", () => {
  assert.equal(check(usual.signed_by_one, { deviceId: "dev_other" }).problem, "other_device");
  assert.equal(check(changed({ device_id: "dev_other" })).problem, "other_device");
  assert.equal(check(usual.signed_by_one, { releaseId: "rel_other" }).problem, "other_release");
  assert.equal(check(changed({ release_id: "rel_other" })).problem, "other_release");
  assert.equal(check(changed({ holders_version: 2 })).problem, "holders_changed");
  assert.equal(check(usual.signed_by_one, { holdersVersion: 0 }).problem, "holders_changed");
  assert.equal(check(changed({ threshold: 1 })).problem, "holders_changed");
  assert.equal(check(usual.signed_by_one, { threshold: 3 }).problem, "holders_changed");
});

test("a release outside its time is refused", () => {
  const { expires_at, not_before } = JSON.parse(usual.signed_by_one.payload_jcs);
  assert.ok(check(usual.signed_by_one, {}, expires_at - 1).message);
  assert.equal(check(usual.signed_by_one, {}, expires_at).problem, "not_valid_now");
  assert.equal(check(changed({ not_before: known.now + 301 })).problem, "not_valid_now");
  assert.ok(check(changed({ expires_at: not_before + 14 * 86_400 })).message);
  assert.equal(check(changed({ expires_at: not_before + 14 * 86_400 + 1 })).problem, "not_valid_now");
});

test("a text that is no release, or that was written in another way, is refused", () => {
  const { payload_jcs, signatures } = usual.signed_by_one;
  const [one] = signatures;
  for (const text of [
    "",
    "hello",
    first.key_text,
    "[]",
    { payload_jcs, signatures: "none" },
    { payload_jcs, signatures: [null] },
    { payload_jcs, signatures: [{ ...one, signature_ed25519: "short" }] },
    { payload_jcs, signatures: [{ ...one, moderator_key_id: "modkey_<b>" }] },
    { payload_jcs: `${payload_jcs} `, signatures },
    { payload_jcs: payload_jcs.replace("{", '{"device_id":"dev_other",'), signatures },
    changed({ note: "also this" }),
    changed({ reason: 5 }),
    changed({ not_before: undefined }),
    // A change of the key holders.
    { payload_jcs: '{"device_id":"dev_laptop","holders":[],"version":2}', signatures },
  ]) {
    assert.equal(check(text).problem, "not_a_release");
  }
});

test("the console refuses a release whose text was changed on the way", () => {
  const facts = { now: known.now, moderatorId: "mod_ally", role: "primary", ownKeyId: second.key_id, keys: undefined, known: undefined };
  const waiting = usual.signed_by_one;
  assert.deepEqual(checkCosigned(JSON.stringify(usual.signed_by_two), waiting, facts).envelope, usual.signed_by_two);
  const other = changed({ reason: "Another reason" }, usual.signed_by_two.signatures);
  assert.equal(checkCosigned(other, waiting, facts).problem, "other_release");
});

test("the console takes a new release from the page, for this device and these key holders only", async () => {
  const signed = JSON.stringify(await sign(asked(), "Sold", first.key_text));
  const keys = { device_id: known.device_id, reported_at: 1, version: 1, threshold: 2, holders: ["a", "b"], release_not_before: 0 };
  const facts = { now: known.now, moderatorId: "mod_ally", role: "primary", ownKeyId: first.key_id, keys, known: undefined };
  const take = (device, change = {}) => checkNewRelease(signed, device, { ...facts, ...change });
  assert.equal(take(known.device_id).message.reason, "Sold");
  assert.equal(take("dev_other").problem, "other_device");
  assert.equal(take(known.device_id, { ownKeyId: second.key_id }).problem, "not_signed_by_you");
  assert.equal(take(known.device_id, { now: known.now + 3 * 86_400 }).problem, "expired");
  assert.equal(take(known.device_id, { keys: { ...keys, version: 2 } }).problem, "holders_changed");
});

test("the address has IDs and two numbers only, after the part that a browser sends", () => {
  const page = releasePage(asked());
  assert.equal(page, `/release-sign#dev_laptop/usr_sam/1/2/${first.key_id}`);
  assert.equal(new URL(page, "https://vigil.test").search, "");
  for (const toSign of [asked(), cosigning(), asked({ holdersVersion: 0 }), asked({ threshold: 16 })]) {
    assert.deepEqual(at(releasePage(toSign)), toSign);
  }
});

test("an address that was changed opens no release", () => {
  const key = first.key_id;
  for (const hash of [
    "",
    "#",
    `#dev_laptop/usr_sam/1/1/${key}`,
    `#dev_laptop/usr_sam/1/17/${key}`,
    `#dev_laptop/usr_sam/01/2/${key}`,
    `#dev_laptop/usr_sam/-1/2/${key}`,
    `#dev_laptop/usr_sam/1e1/2/${key}`,
    `#dev_laptop/usr_sam/9007199254740993/2/${key}`,
    `#dev_laptop//1/2/${key}`,
    `#usr_sam/usr_sam/1/2/${key}`,
    `#dev_<b>/usr_sam/1/2/${key}`,
    "#dev_laptop/usr_sam/1/2/modkey_short",
    `#dev_laptop/usr_sam/1/2/${key}/`,
    `#dev_laptop/usr_sam/1/2/${key}/grt_1`,
    `#dev_laptop/usr_sam/1/2/${key}/rel_1/more`,
    `?dev_laptop/usr_sam/1/2/${key}`,
  ]) {
    assert.equal(at(`/release-sign${hash}`), null, hash);
  }
  for (const change of [{ deviceId: "dev_a/b" }, { holdersVersion: 1.5 }, { threshold: 0 }, { keyId: "none" }, { releaseId: "x y" }]) {
    assert.equal(releasePage(asked(change)), null);
  }
});

test("the page says that it is final, and who checks the signature", () => {
  const usualText = releaseEffects(1).join(" ");
  assert.match(usualText, /device checks every signature itself/);
  assert.match(usualText, /Nobody can take this back/);
  const managed = releaseEffects(0).join(" ");
  assert.match(managed, /Nothing on the device checks your signature/);
  assert.match(managed, /management profile removed/);
  assert.doesNotMatch(managed, /device checks every/);
});

test("the console opens the page without a way back to it", () => {
  const [link] = /<a id="release-sign-link"[^>]*>/.exec(read("../dist/index.html"));
  assert.match(link, /target="_blank" rel="noopener"/);
});
