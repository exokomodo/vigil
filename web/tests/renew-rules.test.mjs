import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { KeyTextError, createSigningKey } from "../dist/key-text.js";
import { ageOf, isSignedByKey, readOldRules, renew } from "../dist/renew-rules.js";
import { signRules } from "../dist/starter-rules.js";

const known = JSON.parse(
  fs.readFileSync(new URL("../../crates/vigil-server/testdata/starter_rules_kat.json", import.meta.url), "utf8")
);
const { choices, site_list: newest, renewed_at: now, random } = known;
const OLD_LIST = "aa".repeat(32);

function read(envelope) {
  const old = readOldRules(JSON.stringify(envelope));
  assert.ok(!("problem" in old), old.problem);
  return old;
}

/** Old rules that deny `deny` and name `list`. */
function rules(deny, list = OLD_LIST, more = {}) {
  const envelope = known.renewed[0].old;
  const policy = { ...JSON.parse(envelope.payload_jcs), categories: { deny, list_bundle_sha256: list }, ...more };
  return { ...read(envelope), policy, denied: deny, list, startsAt: policy.not_before };
}

const change = (before, added, removed) => ({
  before,
  added,
  removed,
  examples_added: added > 0 ? ["*.new.test"] : [],
  examples_removed: removed > 0 ? ["gone.test"] : [],
});
const renewWith = (old, older = {}, list = newest) => renew(old, list, older, choices, now, random, "en-GB");

test("renewed rules are the ones that vigil-core gives, with the signature", async () => {
  assert.equal(known.renewed.length, 3);
  for (const { old, envelope } of known.renewed) {
    const { payload } = renewWith(read(old));
    assert.equal(payload, envelope.payload_jcs);
    assert.deepEqual(await signRules(payload, known.key_text), envelope);
  }
});

test("only the version, the ID, the dates and the list change", () => {
  const { old } = known.renewed[1];
  const before = JSON.parse(old.payload_jcs);
  const after = JSON.parse(renewWith(read(old)).payload);
  const changed = Object.keys(after).filter((key) => JSON.stringify(after[key]) !== JSON.stringify(before[key]));
  assert.deepEqual(changed.sort(), ["categories", "expires_at", "issued_at", "not_before", "policy_id", "policy_version"]);
  assert.deepEqual({ ...after.categories, list_bundle_sha256: OLD_LIST }, before.categories);
  assert.deepEqual(Object.keys(after), Object.keys(before));
});

test("only the key that signed the old rules can renew them, and only if nobody changed them", async () => {
  const old = read(known.renewed[0].old);
  assert.equal(await isSignedByKey(old, known.key_text), true);
  assert.equal(await isSignedByKey(old, (await createSigningKey()).text), false);
  const { envelope } = old;
  const changed = envelope.payload_jcs.replace('"adult",', "");
  assert.notEqual(changed, envelope.payload_jcs);
  assert.equal(await isSignedByKey(read({ ...envelope, payload_jcs: changed }), known.key_text), false);
  const other = known.renewed[1].old.signature_ed25519;
  assert.equal(await isSignedByKey(read({ ...envelope, signature_ed25519: other }), known.key_text), false);
  await assert.rejects(isSignedByKey(old, "vigil_mod_v1_"), KeyTextError);
});

test("a file that is no signed policy, or that cannot be written again exactly, is refused", () => {
  const problem = (text) => readOldRules(text).problem;
  assert.match(problem(known.key_text), /private key/);
  assert.match(problem("{}"), /does not hold signed rules/);
  const envelope = known.renewed[0].old;
  const withPayload = (payload_jcs) => problem(JSON.stringify({ ...envelope, payload_jcs }));
  assert.match(withPayload("[]"), /does not hold signed rules/);
  assert.match(withPayload('{"user_id":"usr_sam"}'), /does not hold signed rules/);
  // JavaScript would round the first number, and drop one of the two versions.
  const { payload_jcs } = envelope;
  assert.match(withPayload(payload_jcs.replace('"policy_version":1', '"policy_version":9007199254740993')), /exactly/);
  assert.match(withPayload(payload_jcs.replace('"policy_version":1', '"policy_version":3,"policy_version":1')), /exactly/);
});

test("renewing keeps the wait before leaving alone, and refuses settings that nobody may sign", () => {
  const envelope = known.renewed[0].old;
  const withField = (before, fragment) =>
    readOldRules(
      JSON.stringify({
        ...envelope,
        payload_jcs: envelope.payload_jcs.replace(before, `${fragment},${before}`),
      })
    );
  const withDays = (days) => withField('"expires_at"', `"exit_wait_days":${days}`);
  const old = withDays(90);
  assert.equal(JSON.parse(renewWith(old).payload).exit_wait_days, 90);
  const disabled = withField('"user_id"', `"solo_exit_enabled":false`);
  assert.equal(JSON.parse(renewWith(disabled).payload).solo_exit_enabled, false);
  for (const days of [0, 13, 366, -1, 14.5, '"never"']) assert.match(withDays(days).problem, /from 14 to 365 days/);
  assert.match(
    withField('"user_id"', `"solo_exit_enabled":false,"solo_exit_without_server":true`).problem,
    /cannot be enabled when leaving alone is disabled/
  );
});

test("the page says for each choice what is different, and shows examples apart", () => {
  const older = { [OLD_LIST]: { gambling: change(73_000, 1_200, 300), adult: change(9, 0, 0), "explicit-video": change(9, 0, 0) } };
  const renewal = renewWith(rules(["gambling", "adult", "explicit-video"]), older);
  assert.deepEqual(renewal.changes, [
    "Gambling and sports betting: 1,200 sites added, 300 removed.",
    "Adult content: 0 sites added, 0 removed.",
  ]);
  assert.deepEqual([renewal.added, renewal.removed], [["new.test"], ["gone.test"]]);
  assert.deepEqual(renewal.losses, []);
  assert.doesNotMatch([renewal.about, ...renewal.changes].join(), /gone\.test|new\.test/);
});

test("a loss of more than a tenth, a category without sites and an unknown old list need a separate yes", () => {
  const losses = (bets) => renewWith(rules(["gambling"]), { [OLD_LIST]: { gambling: bets } }).losses;
  assert.deepEqual(losses(change(1_000, 500, 100)), []);
  assert.deepEqual(losses(change(1_000, 500, 101)), [
    "Gambling and sports betting: 101 of 1,000 sites are no longer blocked.",
  ]);

  // The new list has nothing for dating.
  const gone = renewWith(rules(["gambling", "dating"]), {
    [OLD_LIST]: { gambling: change(5, 0, 0), dating: change(50, 0, 50) },
  });
  assert.match(gone.changes.join(), /has no sites, so nothing blocks it/);
  assert.equal(gone.losses.length, 1);
  assert.match(gone.losses[0], /50 of 50/);

  for (const older of [{}, { ["bb".repeat(32)]: { gambling: change(1, 0, 0) } }]) {
    const unknown = renewWith(rules(["gambling"]), older);
    assert.match(unknown.losses.join(), /cannot compare the old list with the new one/);
    assert.match(unknown.changes.join(), /73,956 sites on the new list/);
  }
});

test("rules keep their list if the server has none that helps", () => {
  const digest = ({ payload }) => JSON.parse(payload).categories.list_bundle_sha256;
  for (const [old, list, about] of [
    [rules(["gambling"]), null, /has not fetched.*keep the list/],
    [rules(["dating"]), newest, /no sites for what these rules block.*keep the list/],
    [rules([]), newest, /need no list/],
  ]) {
    const renewal = renewWith(old, {}, list);
    assert.equal(digest(renewal), OLD_LIST);
    assert.match(renewal.about, about);
    assert.deepEqual([renewal.changes, renewal.losses], [[], []]);
  }
  const same = renewWith(rules(["gambling"], newest.sha256));
  assert.equal(digest(same), newest.sha256);
  assert.match(same.about, /already name the newest list/);
  assert.deepEqual(same.losses, []);
  const first = renewWith(rules(["gambling"], null));
  assert.equal(digest(first), newest.sha256);
  assert.match(first.about, /blocked from now on/);
});

test("rules that begin later do not begin earlier", () => {
  const later = now + 86_400;
  const { startsAt, expiresAt, payload } = renewWith(rules(["gambling"], OLD_LIST, { not_before: later }));
  assert.deepEqual([startsAt, expiresAt], [later, later + 90 * 86_400]);
  assert.equal(JSON.parse(payload).not_before, later);
});

test("the page says from when the rules are, and warns about a file that could be an old copy", () => {
  const DAY = 86_400;
  const old = read(known.renewed[0].old);
  assert.equal(old.issuedAt, JSON.parse(old.envelope.payload_jcs).issued_at);
  const age = (issuedAt, expiresAt) => ageOf({ ...old, version: 4, issuedAt, expiresAt }, now, (secs) => `day ${(secs - now) / DAY}`);
  assert.deepEqual(age(now - 90 * DAY, now + 1), { from: "These rules are version 4, from day -90.", warning: null });
  assert.match(age(now - 91 * DAY, now + DAY).warning, /these rules are more than 90 days old\./);
  assert.match(age(now - 30 * DAY, now).warning, /these rules ended day 0\./);
  assert.match(age(now - 91 * DAY, now - DAY).warning, /are more than 90 days old and ended day -1\./);
  const unknown = age(null, now + DAY);
  assert.match(unknown.from, /from an unknown date/);
  assert.match(unknown.warning, /do not say when they were made/);
});
