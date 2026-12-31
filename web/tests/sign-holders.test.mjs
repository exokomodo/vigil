import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { createSigningKey } from "../dist/key-text.js";
import {
  changeEffects,
  changeInAddress,
  changePage,
  changePayload,
  checkWaitingChange,
  effectsAtOnce,
  lockWarning,
  missingText,
  oneLostKeyLocks,
  setProblem,
} from "../dist/sign-holders.js";
import { addSignature } from "../dist/sign-release.js";
import { KEY_HOLDERS_PREFIX, RELEASE_PREFIX } from "../dist/signing.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const known = JSON.parse(read("../../crates/vigil-server/testdata/holders_sign_kat.json"));
const [a, b, c, d] = known.keys;
const [adds, replaces, sole] = known.signed;
const withId = (id) => known.keys.find((key) => key.key_id === id);

/** What the console asks a signer of `signed` for. */
const askedOf = (signed, keyId, isNew = false) => ({
  isNew,
  deviceId: known.device_id,
  userId: known.user_id,
  keyId,
  present: { version: signed.present.version, threshold: signed.present.threshold, keys: signed.present.holders },
  next: { threshold: signed.threshold, keys: signed.holders },
});
const check = (envelope, { signed = adds, keyId = c.key_id, now = known.now, ...change } = {}) =>
  checkWaitingChange(typeof envelope === "string" ? envelope : JSON.stringify(envelope), { ...askedOf(signed, keyId), ...change }, now);
const sign = (asked, reason, key, prefix = KEY_HOLDERS_PREFIX) =>
  addSignature({ payload_jcs: changePayload(asked, reason, known.now), signatures: [] }, asked, key, prefix);

test("a change and every further signature have the bytes that vigil-core gives", async () => {
  assert.equal(known.signed.length, 3);
  for (const signed of known.signed) {
    const [first, ...others] = signed.signers;
    let envelope = await sign(askedOf(signed, first, true), signed.reason, withId(first).key_text);
    assert.deepEqual(envelope, signed.envelopes[0]);
    for (const [i, keyId] of others.entries()) {
      const checked = await check(envelope, { signed, keyId });
      assert.equal(checked.message.reason, signed.reason);
      envelope = await addSignature(checked.envelope, { keyId }, withId(keyId).key_text, KEY_HOLDERS_PREFIX);
      assert.deepEqual(envelope, signed.envelopes[i + 1]);
    }
  }
});

test("the page says whose signature is missing", async () => {
  const missing = async (envelope, signed, keyId) => (await check(envelope, { signed, keyId })).missing;
  assert.deepEqual(await missing(adds.envelopes[0], adds, c.key_id), { present: 1, added: [c.key_id] });
  assert.deepEqual(await missing(adds.envelopes[1], adds, c.key_id), { present: 0, added: [c.key_id] });
  assert.deepEqual(await missing(replaces.envelopes[1], replaces, a.key_id), { present: 1, added: [] });
  assert.deepEqual(await missing(sole.envelopes[0], sole, b.key_id), { present: 0, added: [b.key_id] });
});

/** What the page says for each reason of vigil-core. The last two are not wrong but not finished. */
const EXPECTED = {
  duplicate_signer: ["not_a_change"],
  unknown_signer: ["bad_signature"],
  signature_or_text: ["bad_signature", "not_a_change"],
  other_device: ["other_device"],
  other_version: ["not_the_next"],
  outside_validity: ["not_valid_now"],
  valid_too_long: ["not_valid_now"],
  invalid_holders: ["other_change"],
  added_key_did_not_sign: [undefined],
  not_enough_signatures: ["signed_already"],
};

test("what vigil-core refuses is not signed here either", async () => {
  assert.deepEqual(new Set(known.refused.map((r) => r.refusal)), new Set(Object.keys(EXPECTED)));
  for (const { what, refusal, envelope } of known.refused) {
    const { problem } = await check(envelope);
    assert.ok(EXPECTED[refusal].includes(problem), `${what}: ${problem}`);
  }
});

test("a change that lacks a signature is not taken for complete", async () => {
  const lacking = (refusal) => known.refused.find((r) => r.refusal === refusal).envelope;
  const added = await check(lacking("added_key_did_not_sign"));
  assert.deepEqual(added.missing, { present: 0, added: [c.key_id] });
  const present = await check(lacking("not_enough_signatures"), { keyId: b.key_id });
  assert.deepEqual(present.missing, { present: 1, added: [] });
});

test("a key that the page was not opened for signs nothing", async () => {
  assert.equal(await sign(askedOf(adds, a.key_id, true), "Reason", b.key_text), null);
  const { text } = await createSigningKey();
  assert.equal(await addSignature(adds.envelopes[0], { keyId: b.key_id }, text, KEY_HOLDERS_PREFIX), null);
});

test("the same key cannot sign twice, and one in neither set not at all", async () => {
  assert.equal((await check(adds.envelopes[0], { keyId: a.key_id })).problem, "signed_already");
  assert.equal((await check(adds.envelopes[0], { keyId: d.key_id })).problem, "not_needed");
});

test("a signature on a release is none on a change", async () => {
  const mixed = await sign(askedOf(adds, a.key_id, true), "Reason", a.key_text, RELEASE_PREFIX);
  assert.equal((await check(mixed)).problem, "bad_signature");
});

test("only the set that the console showed can be signed", async () => {
  const { present, next } = askedOf(adds, c.key_id);
  const one = adds.envelopes[0];
  const problem = async (change) => (await check(one, change)).problem;
  assert.equal(await problem({ next: { threshold: 3, keys: next.keys } }), "other_change");
  assert.equal(await problem({ next: { threshold: 2, keys: [a, b, d].map((k) => k.public_key) } }), "other_change");
  assert.equal(await problem({ next: { threshold: 2, keys: next.keys.slice(0, 2) } }), "other_change");
  assert.equal(await problem({ present: { ...present, version: 2 } }), "not_the_next");
  assert.equal(await problem({ deviceId: "dev_phone" }), "other_device");
  assert.equal(await problem({ now: JSON.parse(one.payload_jcs).expires_at }), "not_valid_now");
});

test("a text that is no change is refused", async () => {
  const [one] = adds.envelopes;
  const payload = JSON.parse(one.payload_jcs);
  const release = JSON.parse(read("../../crates/vigil-server/testdata/release_sign_kat.json"));
  for (const text of [
    "",
    "hello",
    a.key_text,
    release.signed[0].signed_by_one,
    { ...one, signatures: "none" },
    { ...one, payload_jcs: JSON.stringify({ ...payload, holders: "all" }) },
    { ...one, payload_jcs: JSON.stringify({ ...payload, holders: [1, 2] }) },
    { ...one, payload_jcs: JSON.stringify({ ...payload, zzz: "also this" }) },
  ]) {
    assert.equal((await check(text)).problem, "not_a_change");
  }
});

test("the address has IDs, public keys and numbers only, after the part that a browser sends", () => {
  const page = changePage(askedOf(adds, a.key_id, true));
  assert.equal(
    page,
    `/holders-sign#new/dev_laptop/usr_sam/${a.key_id}/1/2/${a.public_key},${b.public_key}/2/${a.public_key},${b.public_key},${c.public_key}`
  );
  for (const signed of known.signed) {
    for (const isNew of [true, false]) {
      const asked = askedOf(signed, a.key_id, isNew);
      assert.deepEqual(changeInAddress(`https://vigil.test${changePage(asked)}`), asked);
    }
  }
});

test("an address that was changed opens no change", () => {
  const [one, two] = [a.public_key, b.public_key];
  const good = ["new", "dev_laptop", "usr_sam", a.key_id, "1", "2", one, "2", `${one},${two}`];
  const at = (parts, start = "#") => changeInAddress(`https://vigil.test/holders-sign${start}${parts.join("/")}`);
  assert.ok(at(good));
  assert.equal(at(good, "?"), null);
  for (const [i, part] of [
    [0, "old"],
    [1, "usr_sam"],
    [1, "dev_<b>"],
    [2, ""],
    [3, "modkey_short"],
    [4, "0"],
    [4, "01"],
    [4, "1e1"],
    [5, "1"],
    [6, `${one},${one}`],
    [6, one.slice(1)],
    [6, ""],
    [7, "1"],
    [7, "3"],
    [7, "17"],
    [8, one],
    [8, `${one},${one}`],
    [8, `${one},${two.slice(0, -1)}B`],
    [8, `${one},${two},`],
    [8, `${one},${two}/more`],
  ]) {
    assert.equal(at(good.with(i, part)), null, `part ${i}`);
  }
  assert.equal(changePage({ ...askedOf(adds, a.key_id), deviceId: "dev_a/b" }), null);
});

test("a set that no device takes is named", () => {
  const keys = known.keys.map((k) => k.public_key);
  const many = Array.from({ length: 17 }, (_, i) => `${String(i).padStart(42, "x")}A`);
  assert.equal(setProblem({ threshold: 2, keys }), null);
  assert.equal(setProblem({ threshold: 2, keys: many.slice(1) }), null);
  assert.equal(setProblem({ threshold: 2, keys: many }), "too_many");
  assert.equal(setProblem({ threshold: 2, keys: keys.slice(0, 1) }), "too_few");
  assert.equal(setProblem({ threshold: 2, keys: [...keys, keys[0]] }), "twice");
  assert.equal(setProblem({ threshold: 2, keys: [...keys, "short"] }), "not_a_key");
  for (const threshold of [0, 1, 5, 2.5, Number.NaN]) assert.equal(setProblem({ threshold, keys }), "bad_threshold");
});

test("what is missing in a file is said without the part of which nothing is", () => {
  assert.equal(missingText({ present: 0, added: [] }), "Without yours, no signature is missing.");
  assert.equal(missingText({ present: 1, added: [] }), "Without yours, 1 signature is missing, of a present key holder.");
  assert.equal(missingText({ present: 0, added: ["k1"] }), "Without yours, 1 signature is missing, of an added key holder: k1.");
  assert.equal(missingText({ present: 0, added: ["k1", "k2"] }), "Without yours, 2 signatures are missing, 2 of added key holders: k1, k2.");
  assert.equal(
    missingText({ present: 2, added: ["k1"] }),
    "Without yours, 3 signatures are missing, 2 of present key holders, and 1 of added key holders: k1."
  );
});

test("the effects are said before signing", () => {
  const effects = (signed) => {
    const { present, next } = askedOf(signed, a.key_id);
    return changeEffects(present, next).join(" ");
  };
  for (const signed of known.signed) {
    const text = effects(signed);
    assert.match(text, /no release that was signed before counts/);
    // The page has the warning beside the keys, and the rest further down.
    const { present, next } = askedOf(signed, a.key_id);
    assert.equal([...(lockWarning(next) ?? []), ...effectsAtOnce(present, next)].join(" "), text);
    assert.match(text, /The key that signs the rules stays the same/);
    assert.equal(/nobody can ever release the device/.test(text), oneLostKeyLocks(signed.holders.length, signed.threshold));
    // vigil-core says whether the device waits.
    assert.equal(/accepts no release for 14 days/.test(text), signed.waits);
  }
  assert.match(effects(adds), /signatures of 2 of the 2 present key holders, and of everybody who is added/);
  assert.match(effects(sole), /signature of the present key holder, and of everybody/);
});
