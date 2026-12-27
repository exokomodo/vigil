import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { KeyTextError } from "../dist/key-text.js";
import { readRules } from "../dist/publish-rules.js";
import { canonicalJson, firstRules, hasHours, signRules, userInAddress } from "../dist/starter-rules.js";

const known = JSON.parse(
  fs.readFileSync(new URL("../../crates/vigil-server/testdata/starter_rules_kat.json", import.meta.url), "utf8")
);

test("each starter profile gives the rules and the signature that vigil-core gives", async () => {
  assert.equal(known.signed.length, 3);
  for (const [index, { profile, envelope }] of known.signed.entries()) {
    const rules = firstRules(known.profiles[index], known.user_id, known.now, known.time_zone, known.random);
    assert.equal(rules, envelope.payload_jcs, profile);
    assert.deepEqual(await signRules(rules, known.key_text), envelope, profile);
  }
});

test("the form for publishing takes what was signed", () => {
  for (const { envelope } of known.signed) {
    const read = readRules(JSON.stringify(envelope), known.now);
    assert.ok(!("problem" in read), read.problem);
  }
});

test("only rules with hours need the time zone", () => {
  assert.deepEqual(known.profiles.map(hasHours), [false, false, true]);
});

test("a mistyped key signs nothing", async () => {
  await assert.rejects(signRules("{}", `${known.key_text.slice(0, -1)}X`), KeyTextError);
  await assert.rejects(signRules("{}", ""), KeyTextError);
});

test("canonical JSON sorts keys at every depth and leaves lists in order", () => {
  assert.equal(canonicalJson({ b: [2, { d: null, c: "é\n" }], a: 0.88 }), '{"a":0.88,"b":[2,{"c":"é\\n","d":null}]}');
});

test("only an ID of a person is taken from the address", () => {
  const from = (hash) => userInAddress(`https://vigil.test/rules-setup${hash}`);
  assert.equal(from("#usr_1a-B"), "usr_1a-B");
  for (const hash of ["", "#", "#dev_1", "#usr_", "#usr_<b>", `#usr_${"a".repeat(65)}`]) {
    assert.equal(from(hash), null, hash);
  }
});
