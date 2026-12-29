import test from "node:test";
import assert from "node:assert/strict";

import { askQuestion, sendRelease, signQuestion } from "../dist/release-device.js";
import {
  askProblem,
  checkCosigned,
  checkNewRelease,
  releasesToShow,
  releaseState,
  signatureCount,
  signReleaseCommand,
} from "../dist/release-text.js";
import { HttpError } from "../dist/failure-messages.js";

const T0 = 1_797_600_000;
const HOUR = 3600;
const KEYS = {
  device_id: "dev_1",
  reported_at: T0,
  version: 3,
  threshold: 2,
  holders: ["a", "b", "c"],
  release_not_before: 0,
};
const holder = (key_id, display_name) => ({ key_id, display_name, device_ids: ["dev_1"] });
const KNOWN = {
  holders: [holder("key_me", "Me"), holder("key_kim", "Kim"), holder("key_lee", "Lee")],
  unknown_device_ids: [],
  requests: [],
};
const FACTS = { now: T0, moderatorId: "mod_me", role: "primary", ownKeyId: "key_me", keys: KEYS, known: KNOWN };

const payload = (change = {}) =>
  JSON.stringify({
    release_id: "rel_1",
    device_id: "dev_1",
    holders_version: 3,
    threshold: 2,
    reason: "New laptop",
    not_before: T0,
    expires_at: T0 + 72 * HOUR,
    ...change,
  });
const envelope = (signers, change) => ({
  payload_jcs: payload(change),
  signatures: signers.map((moderator_key_id) => ({ moderator_key_id, signature_ed25519: "A".repeat(86) })),
});
const entry = (change = {}, signers = ["key_kim"], signed = undefined) => ({
  request: {
    id: "q_1",
    device_id: "dev_1",
    user_id: "user_1",
    action: "unenroll",
    reason: "New laptop",
    requested_by: "mod_kim",
    required_approvals: 2,
    status: "pending",
    created_at: T0 - HOUR,
    expires_at: T0 + 23 * HOUR,
    ...change,
  },
  approvals: signers.map((key) => ({
    moderator_id: key.replace("key_", "mod_"),
    moderator_key_id: key,
    approved_at: T0 - HOUR,
  })),
  envelope: signed === undefined ? envelope(signers) : signed,
});

test("a key holder who has not signed can sign, and hears that theirs is the last", () => {
  const state = releaseState(entry(), FACTS);
  assert.ok(state.toSign && state.isLast && state.isOpen);
  assert.match(state.text, /1 more key holder has to sign it. Yours would be the last/);

  const three = { ...FACTS, keys: { ...KEYS, threshold: 3 } };
  const early = releaseState(entry({}, ["key_kim"], envelope(["key_kim"], { threshold: 3 })), three);
  assert.ok(early.toSign && !early.isLast);
  assert.match(early.text, /2 more key holders have/);
});

test("nobody is offered a signature that would not count, or that this page cannot judge", () => {
  const outsider = { ...KNOWN, holders: KNOWN.holders.slice(1) };
  const cases = [
    [entry(), { role: "viewer" }, /only read/],
    [entry({}, ["key_kim"], null), { role: "viewer" }, /only read/],
    [entry(), { role: undefined }, /not known what you may do/],
    [entry(), { ownKeyId: undefined }, /not known whether your key/],
    [entry(), { known: undefined }, /not known whether your key/],
    [entry(), { known: { ...KNOWN, unknown_device_ids: ["dev_1"] } }, /not known whether your key/],
    [entry(), { known: outsider }, /would not count. These can: Kim, Lee/],
    [entry(), { keys: undefined }, /not reported who can release/],
    [entry(), { keys: { ...KEYS, holders: [] } }, /not reported who can release/],
    [entry(), { keys: { ...KEYS, version: 4 } }, /changed after this was signed/],
    [entry(), { keys: { ...KEYS, threshold: 3 } }, /changed after this was signed/],
    [entry(), { keys: { ...KEYS, release_not_before: T0 + 60 } }, /accepts no release before/],
    [entry({}, ["key_me"]), {}, /You signed it. 1 more key holder/],
    [entry({}, ["key_me"], envelope([])), {}, /does not count, and nobody can sign twice/],
    [entry({ expires_at: T0 - 1 }), {}, /nothing was released/],
    [entry({}, ["key_kim"], envelope(["key_kim"], { expires_at: T0 - 1 })), {}, /nothing was released/],
    [entry({ status: "expired" }), {}, /nothing was released/],
    [entry({ status: "something new" }), {}, /does not know what became/],
    [entry({}, ["key_kim"], null), {}, /Do not sign it/],
    [entry({}, ["key_kim"], { payload_jcs: "{}", signatures: [] }), {}, /Do not sign it/],
    [entry({}, ["key_kim"], envelope(["key_kim"], { device_id: "dev_2" })), {}, /Do not sign it/],
    [entry({}, ["key_kim"], envelope(["key_kim"], { reason: "Another" })), {}, /Do not sign it/],
  ];
  for (const [asked, facts, text] of cases) {
    const state = releaseState(asked, { ...FACTS, ...facts });
    assert.equal(state.toSign, null, String(text));
    assert.match(state.text, text);
    assert.notEqual(state.badge, "badge-ok");
  }
});

test("a release that too few can still sign is not offered", () => {
  const two = { ...KNOWN, holders: KNOWN.holders.slice(0, 2) };
  const lapsed = entry({}, ["key_kim"], envelope([]));
  const state = releaseState(lapsed, { ...FACTS, known: two });
  assert.equal(state.toSign, null);
  assert.ok(!state.isOpen);
  assert.match(state.text, /too few key holders are left/);
  assert.ok(releaseState(lapsed, FACTS).toSign, "two others are left");
});

test("a release that enough people signed is not called done before the device confirms it", () => {
  const done = entry({ status: "approved" });
  const known = (state) => ({
    ...KNOWN,
    requests: [{ device_id: "dev_1", action: "unenroll", asked_by: "Kim", asked_at: T0 - HOUR, expires_at: T0, state }],
  });
  const signed = releaseState(done, { ...FACTS, known: known("signed") });
  assert.match(signed.text, /still counts as protected/);
  assert.ok(signed.isOpen, "nobody has to ask again");
  assert.match(releaseState(done, { ...FACTS, known: known("lapsed") }).text, /was not released/);
  assert.equal(releaseState(done, { ...FACTS, known: known("something new") }).title, "Unknown");
  assert.equal(releaseState(done, { ...FACTS, known: undefined }).title, "Unknown");
  assert.equal(releaseState(done, FACTS).title, "Unknown");
});

test("the list has what waits and the newest answer for each device", () => {
  const devices = [
    { id: "dev_1", user_id: "user_1", name: "Laptop", deadman_state: "healthy" },
    { id: "dev_2", user_id: "user_1", name: "Old", deadman_state: "unenrolled" },
  ];
  const ids = (...entries) => releasesToShow(entries, devices, T0).map((e) => e.request.id);
  const expired = (id, created_at) => entry({ id, status: "expired", created_at });
  assert.deepEqual(ids(expired("old", T0 - 9 * HOUR), entry({ id: "open" }), expired("new", T0 - 60)), ["new", "open"]);
  assert.deepEqual(ids(expired("ancient", T0 - 31 * 86_400)), []);
  assert.deepEqual(ids(entry({ device_id: "dev_2" })), [], "released");
  assert.deepEqual(ids(entry({ action: "change_key_holders" })), []);
  assert.deepEqual(ids(entry({ id: "stray", device_id: "dev_9" })), ["stray"], "a device that is not listed");
});

test("asking is refused with the reason, and unknown is not taken for yes", () => {
  assert.equal(askProblem("dev_1", FACTS), null);
  const why = (change) => askProblem("dev_1", { ...FACTS, ...change }) ?? "";
  assert.match(why({ keys: undefined }), /not reported/);
  assert.match(why({ keys: { ...KEYS, holders: ["a"] } }), /only one key holder/);
  assert.match(why({ keys: { ...KEYS, release_not_before: T0 + 60 } }), /no release before/);
  assert.match(why({ role: "viewer" }), /only read/);
  assert.match(why({ role: undefined }), /not known/);
  assert.match(why({ known: undefined }), /not known/);
  assert.match(why({ ownKeyId: undefined }), /not known/);
  assert.match(why({ ownKeyId: "key_other" }), /would not count/);
});

test("the command holds nothing that a terminal would act on", () => {
  assert.equal(
    signReleaseCommand("dev_1", KEYS, " New laptop "),
    'vigilctl sign-release --device-id="dev_1" --holders-version="3" --threshold="2" --reason="New laptop" --key="PATH-TO-YOUR-KEY-FILE"'
  );
  const command = signReleaseCommand("dev_1", KEYS, 'a" ; $(rm x) `y` %z% \\ !1\nnext');
  assert.match(command, /--reason="[^"$`\\!%\n]+" --key=/);
  assert.equal(signReleaseCommand("dev_1", KEYS, ' "$ '), null);
  assert.equal(signReleaseCommand('dev_1" ; x', KEYS, "Reason"), null);
  assert.equal(signReleaseCommand("dev_1", { ...KEYS, version: 1.5 }, "Reason"), null);
  assert.equal(signReleaseCommand("dev_1", { ...KEYS, threshold: "2; x" }, "Reason"), null);
});

test("a pasted new release has to be for this device and signed with the own key", () => {
  const check = (signed, facts = {}) =>
    checkNewRelease(typeof signed === "string" ? signed : JSON.stringify(signed, null, 2), "dev_1", { ...FACTS, ...facts });
  const good = envelope(["key_me"]);
  assert.deepEqual(check(good).envelope, good);
  assert.deepEqual(check(`Signing: release dev_1\n${JSON.stringify(good, null, 2)}\nDone`).envelope, good);
  const problem = (...args) => check(...args).problem;
  assert.equal(problem("  "), "empty");
  assert.equal(problem("vigil_mod_v1_abc"), "private_key");
  assert.equal(problem('{"secret_key":"abc"}'), "private_key");
  assert.equal(problem("{ nonsense }"), "not_a_release");
  assert.equal(problem({ payload_jcs: payload(), signatures: [null] }), "not_a_release");
  assert.equal(problem({ payload_jcs: '{"grant_id":"g"}', signatures: [] }), "not_a_release");
  assert.equal(problem(envelope(["key_kim"])), "not_signed_by_you");
  assert.equal(problem(good, { ownKeyId: undefined }), "not_signed_by_you");
  assert.equal(problem(envelope(["key_me"], { device_id: "dev_2" })), "other_device");
  assert.equal(problem(envelope(["key_me"], { holders_version: 2 })), "holders_changed");
  assert.equal(problem(good, { keys: undefined }), "holders_changed");
  assert.equal(problem(envelope(["key_me"], { threshold: 1 })), "too_few_signatures");
  assert.equal(problem(envelope(["key_me"], { expires_at: T0 })), "expired");
});

test("a second signature has to be over exactly the release that waits", () => {
  const asked = envelope(["key_kim"]);
  const check = (signed) => checkCosigned(JSON.stringify(signed), asked, FACTS);
  const both = envelope(["key_kim", "key_me"]);
  assert.deepEqual(check(both).envelope, both);
  assert.equal(check(asked).problem, "not_signed_by_you", "the file as it was saved");
  assert.equal(check(envelope(["key_kim", "key_me"], { reason: "Other" })).problem, "other_release");
});

function page({ confirm = true, answer = {} } = {}) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    confirm: (question) => {
      calls.push(["confirm", question]);
      return confirm;
    },
    request: async (path, init) => {
      calls.push([path, JSON.parse(init.body)]);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message, isError = false) => said.push([message, isError]),
    reload: async (notice) => said.push([notice, false]),
  };
}

test("nothing is sent before it was confirmed, and never a private key", async () => {
  const signed = envelope(["key_me"]);
  const send = (checked, on) => sendRelease(checked, "/ask", "Sure?", "ask_release", on);

  const refused = page({ confirm: false });
  assert.equal(await send({ envelope: signed }, refused), "cancelled");
  assert.deepEqual(refused.calls, [["confirm", "Sure?"]]);

  const key = page();
  assert.equal(await send({ problem: "private_key" }, key), "private_key");
  assert.deepEqual(key.calls, []);
  assert.match(key.said[0][0], /not sent/);

  const ok = page({ answer: { quorum: { status: "pending" } } });
  assert.equal(await send({ envelope: signed }, ok), "sent");
  assert.deepEqual(ok.calls, [["confirm", "Sure?"], ["/ask", { envelope: signed }]]);
  assert.match(ok.said[0][0], /Nothing changes on the device until/);

  const last = page({ answer: { quorum: { status: "approved" } } });
  await sendRelease({ envelope: signed }, "/sign", "Sure?", "sign_release", last);
  assert.match(last.said[0][0], /still counts as protected until/);

  const late = page({ answer: new HttpError(409, "conflict") });
  assert.equal(await sendRelease({ envelope: signed }, "/sign", "Sure?", "sign_release", late), "failed");
  assert.match(late.said[0][0], /Your signature was not added. The release has expired/);
  assert.equal(late.said[0][1], true);
});

test("both questions say that it is final, for which device, and why", () => {
  for (const question of [
    askQuestion("Laptop", "Sam", "New laptop", 2),
    signQuestion("Laptop", "Sam", "New laptop", true),
    signQuestion("Laptop", "Sam", "New laptop", false),
  ]) {
    assert.match(question, /Laptop of Sam\?/);
    assert.match(question, /Reason: New laptop/);
    assert.match(question, /This is final/);
  }
  assert.match(signQuestion("Laptop", "Sam", "x", true), /last signature/);
  assert.match(signQuestion("Laptop", "Sam", "x", false), /More key holders have to sign/);
});

test("a device that only a management profile protects is not said to check anything", () => {
  for (const question of [
    askQuestion("Tablet", "Sam", "Sold", 2, true),
    signQuestion("Tablet", "Sam", "Sold", true, true),
    signQuestion("Tablet", "Sam", "Sold", false, true),
  ]) {
    assert.match(question, /checks no signature itself/);
    assert.doesNotMatch(question, /at its next contact|stops filtering/);
  }
});

test("the list says how many signatures are there and missing, or that it is not known", () => {
  assert.equal(signatureCount(entry()), "Signatures: 1 of 2, 1 missing.");
  assert.equal(signatureCount(entry({}, ["key_kim"], envelope([]))), "Signatures: 0 of 2, 2 missing.");
  assert.equal(signatureCount(entry({}, ["key_kim"], null)), null);
  assert.equal(signatureCount(entry({}, ["key_kim"], { payload_jcs: "{}", signatures: [] })), null);
});
