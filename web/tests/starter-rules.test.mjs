import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { KeyTextError } from "../dist/key-text.js";
import { readRules } from "../dist/publish-rules.js";
import {
  closesDeniedApps,
  firstRules,
  hasHours,
  isInProfile,
  listText,
  signRules,
  userInAddress,
  withChoices,
  withList,
} from "../dist/starter-rules.js";
import { canonicalJson } from "../dist/signing.js";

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

const { choices } = known;

test("ticked choices give the rules that vigil-core gives", async () => {
  for (const [signed, isTicked] of [
    [known.signed_with_all_choices, () => true],
    [known.signed_with_no_choice, () => false],
  ]) {
    assert.equal(signed.length, 3);
    for (const [index, { profile, envelope }] of signed.entries()) {
      const chosen = withChoices(known.profiles[index], choices, isTicked);
      const rules = firstRules(chosen, known.user_id, known.now, known.time_zone, known.random);
      assert.equal(rules, envelope.payload_jcs, profile);
      assert.deepEqual(await signRules(rules, known.key_text), envelope, profile);
    }
  }
});

test("rules that name the fetched list are the ones that vigil-core gives", async () => {
  assert.equal(known.signed_with_list.length, 3);
  for (const [index, { profile, envelope }] of known.signed_with_list.entries()) {
    const chosen = withList(withChoices(known.profiles[index], choices, () => true), known.site_list);
    const rules = firstRules(chosen, known.user_id, known.now, known.time_zone, known.random);
    assert.equal(rules, envelope.payload_jcs, profile);
    assert.deepEqual(await signRules(rules, known.key_text), envelope, profile);
  }
});

test("rules name a list only if it has sites for something that they block", () => {
  const named = (ids, list) => {
    const chosen = withChoices(known.profiles[0], choices, ({ id }) => ids.includes(id));
    return withList(chosen, list).policy.categories.list_bundle_sha256 ?? null;
  };
  assert.equal(named(["gambling"], known.site_list), known.site_list.sha256);
  assert.equal(named(["gambling"], null), null);
  assert.equal(named([], known.site_list), null);
  // The list has no sites for these, or says that it has none.
  assert.equal(named(["ai-companions", "social-networks"], known.site_list), null);
});

test("each choice says what the list has for it, and does not hide what it lacks", () => {
  const text = (id) =>
    listText(choices.find((choice) => choice.id === id), known.site_list, { locale: "en-GB", timeZone: "UTC" });
  assert.match(text("adult"), /^On the list: 504,507 sites from aa\.test\/<lists>, last changed 17 Dec 2026\. Only Linux/);
  assert.match(text("gambling"), /73,956 sites from bb\.test\/<lists>, fetched 18 Dec 2026\./);
  const partly = { ...known.site_list, categories: { adult: 504_507 } };
  assert.match(listText(choices[0], partly), /no sites for a part of this yet/);
  assert.match(text("ai-companions"), /has no sites for this yet, so nothing blocks it/);
});

test("a profile starts with its own choices, and ticking one more changes only that", () => {
  const [standard, strict] = known.profiles;
  const idsIn = (profile) => choices.filter((choice) => isInProfile(profile, choice)).map(({ id }) => id);
  assert.deepEqual(idsIn(standard), ["adult", "filter-bypass", "ai-companions"]);
  assert.deepEqual(idsIn(strict), [
    "adult",
    "filter-bypass",
    "search-engines",
    "ai-companions",
    "image-search",
    "video-search",
  ]);

  const before = structuredClone(standard);
  const { policy } = withChoices(standard, choices, (c) => isInProfile(standard, c) || c.id === "gambling");
  assert.deepEqual(standard, before);
  const more = ["gambling", "anonymizer"];
  assert.deepEqual(new Set(policy.categories.deny), new Set([...standard.policy.categories.deny, ...more]));
  assert.deepEqual({ ...policy, categories: null }, { ...standard.policy, categories: null });
});

test("a category without a choice stays in the rules", () => {
  const profile = { ...known.profiles[0], policy: { categories: { deny: ["adult", "own"], list_bundle_sha256: null } } };
  const { policy } = withChoices(profile, choices, () => false);
  assert.deepEqual(policy.categories, { deny: ["own"], list_bundle_sha256: null });
});

test("the form for publishing takes what was signed", () => {
  for (const { envelope } of [...known.signed, ...known.signed_with_all_choices]) {
    const read = readRules(JSON.stringify(envelope), known.now);
    assert.ok(!("problem" in read), read.problem);
  }
});

test("only rules with hours need the time zone", () => {
  assert.deepEqual(known.profiles.map(hasHours), [false, false, true]);
});

test("only the strict profile closes denied apps, whatever is ticked, and names browsers from the start", () => {
  assert.deepEqual(known.profiles.map(closesDeniedApps), [false, true, false]);
  for (const isTicked of [() => true, () => false]) {
    const ticked = known.profiles.map((profile) => withChoices(profile, choices, isTicked));
    assert.deepEqual(ticked.map(closesDeniedApps), [false, true, false]);
    const [standard, strict, focus] = ticked.map(({ policy }) => policy.apps.deny);
    assert.deepEqual([standard, focus], [[], []]);
    assert.deepEqual(strict, known.profiles[1].policy.apps.deny);
    // What the page says about closing depends on these.
    assert.ok(strict.includes("epiphany") && !strict.includes("firefox"));
    assert.match(known.profiles[1].summary, /Closes the browsers that Vigil has no settings for: .*Tor Browser/);
  }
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
