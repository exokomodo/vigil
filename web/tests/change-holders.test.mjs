import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { sendChange } from "../dist/change-holders.js";
import { HttpError } from "../dist/failure-messages.js";
import {
  askChangeProblem,
  canHandIn,
  changeLines,
  changeQuestion,
  changeState,
  checkCosignedChange,
  checkNewChange,
  handInNote,
  keyIds,
  newSetProblem,
  signHoldersCommand,
} from "../dist/holders-text.js";
import { releasesToShow, signedBy } from "../dist/release-text.js";
import { readChange } from "../dist/sign-holders.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const kat = JSON.parse(read("../../crates/vigil-server/testdata/holders_sign_kat.json"));
const [a, b, c, d] = kat.keys;
const [adds, , sole] = kat.signed;
const T0 = kat.now;
const DAY = 86_400;
const DEVICE = kat.device_id;

const keysOf = (signed) => ({ device_id: DEVICE, reported_at: T0, ...signed.present });
const holder = (key, display_name, device_ids = [DEVICE]) => ({ key_id: key.key_id, display_name, device_ids });
const KNOWN = { holders: [holder(a, "Ann"), holder(b, "Ben"), holder(c, "Cleo", [])], unknown_device_ids: [], requests: [] };
const IDS = new Map(kat.keys.map((k) => [k.public_key, k.key_id]));
const FACTS = { now: T0, moderatorId: "mod_a", role: "primary", ownKeyId: a.key_id, keys: keysOf(adds), known: KNOWN, ids: IDS };
const PRESENT = { threshold: 2, keys: adds.present.holders };
const NEXT = { threshold: 2, keys: adds.holders };
const as = (key, moderatorId) => ({ ...FACTS, ownKeyId: key.key_id, moderatorId });
const ASKED = { isNew: true, deviceId: DEVICE, userId: "usr_sam", keyId: a.key_id, present: { ...PRESENT, version: 1 }, next: NEXT };

const entry = (envelope = adds.envelopes[0], change = {}, approvers = undefined) => ({
  request: {
    id: "q_1",
    device_id: DEVICE,
    user_id: "usr_sam",
    action: "change_key_holders",
    reason: adds.reason,
    requested_by: "mod_a",
    required_approvals: 3,
    status: "pending",
    created_at: T0 - 60,
    expires_at: T0 + DAY,
    ...change,
  },
  approvals: (approvers ?? envelope?.signatures.map((s) => s.moderator_key_id) ?? []).map((moderator_key_id) => ({
    moderator_id: moderator_key_id === a.key_id ? "mod_a" : "mod_other",
    moderator_key_id,
    approved_at: T0 - 60,
  })),
  envelope,
});
/** The same request with something else in the signed text. The console does not check the signatures. */
const worded = (change) => {
  const payload = { ...JSON.parse(adds.envelopes[0].payload_jcs), ...change };
  return { ...adds.envelopes[0], payload_jcs: JSON.stringify(payload) };
};

test("the console works out the IDs that vigil-core gives", async () => {
  assert.deepEqual(await keyIds(kat.keys.map((k) => k.public_key)), IDS);
  assert.equal(await keyIds(["%"]), undefined);
});

test("whoever is missing is named, and only they are asked to sign", () => {
  const first = changeState(entry(), FACTS);
  assert.equal(first.toSign, null);
  assert.ok(first.isOpen);
  assert.match(first.text, /You signed it. Missing: 1 of these present key holders: Ben/);
  assert.match(first.text, /added, who all have to sign: Cleo/);

  const ben = changeState(entry(), as(b, "mod_b"));
  assert.ok(ben.toSign && !ben.isLast);
  const last = changeState(entry(adds.envelopes[1]), as(c, "mod_c"));
  assert.ok(last.toSign && last.isLast, "somebody who is added signs too");
  assert.match(last.text, /Enough of the present key holders signed it.*Yours would be the last/);
});

test("a present key holder is not asked once enough of them signed", () => {
  const three = { ...keysOf(adds), holders: [a, b, d].map((k) => k.public_key) };
  const known = { ...KNOWN, holders: [...KNOWN.holders, holder(d, "Dan")] };
  const state = changeState(entry(adds.envelopes[1]), { ...as(d, "mod_d"), keys: three, known });
  assert.equal(state.toSign, null);
  assert.match(state.text, /Yours is not needed/);
});

test("nobody is offered a signature that would not count, or that this page cannot judge", () => {
  const ben = as(b, "mod_b");
  const cases = [
    [entry(), { role: "viewer" }, /can only read/],
    [entry(), { role: undefined }, /not known whether yours/],
    [entry(), { ownKeyId: undefined }, /not known whether yours/],
    [entry(), { ids: undefined }, /whose key is whose/],
    [entry(), { ids: new Map() }, /whose key is whose/],
    [entry(), { keys: undefined }, /not reported who can release/],
    [entry(), { keys: { ...FACTS.keys, holders: [] } }, /not reported who can release/],
    [entry(), { keys: { ...FACTS.keys, version: 0 } }, /Only a management profile/],
    [entry(), { keys: { ...FACTS.keys, version: 2 } }, /changed after this was signed/],
    [entry(null), {}, /Do not sign it/],
    [entry(worded({ device_id: "dev_phone" })), {}, /Do not sign it/],
    [entry(worded({ reason: "Another" })), {}, /Do not sign it/],
    [entry(worded({ threshold: 1 })), {}, /Do not sign it/],
    [entry(worded({ holders: [a.public_key, a.public_key] })), {}, /Do not sign it/],
    [entry(adds.envelopes[0], { expires_at: T0 - 1 }), {}, /nothing changed/],
    [entry(worded({ expires_at: T0 - 1 })), {}, /nothing changed/],
    [entry(adds.envelopes[0], { status: "expired" }), {}, /nothing changed/],
    [entry(adds.envelopes[0], { status: "something new" }), {}, /does not know what became/],
  ];
  for (const [asked, facts, text] of cases) {
    const state = changeState(asked, { ...ben, ...facts });
    assert.equal(state.toSign, null, String(text));
    assert.match(state.text, text);
    assert.notEqual(state.badge, "badge-ok");
  }
});

test("a change that somebody can no longer complete says so", () => {
  const without = (key, change) => ({ ...KNOWN, holders: KNOWN.holders.flatMap((h) => (h.key_id === key.key_id ? change : [h])) });
  const ben = as(b, "mod_b");
  const gone = changeState(entry(), { ...ben, known: without(c, []) });
  assert.equal(gone.title, "Cannot be completed");
  assert.match(gone.text, /no account here that may act.*somebody who is not an ally here \(modkey_/);
  assert.ok(!gone.isOpen && !gone.toSign);

  const noBen = changeState(entry(), { ...as(c, "mod_c"), known: without(b, [holder(b, null)]) });
  assert.match(noBen.text, /Too few of the present key holders/);

  const lapsed = changeState(entry(adds.envelopes[0], {}, [a.key_id, c.key_id]), ben);
  assert.match(lapsed.text, /signed before and it no longer counts: Cleo/);
  const own = entry({ ...adds.envelopes[0], signatures: [] }, {}, [a.key_id]);
  assert.equal(changeState(own, FACTS).title, "Cannot be completed", "nobody can sign twice");
  assert.equal(signedBy(own, FACTS), "you (no longer counts)");
});

test("a signed change is in force only once the device reports exactly that set", () => {
  const done = entry(adds.envelopes[2], { status: "approved" });
  const state = (keys, now = T0) => changeState(done, { ...FACTS, now, keys });
  const after = { ...FACTS.keys, version: 2, threshold: 2, holders: adds.holders };
  const waits = state(FACTS.keys);
  assert.equal(waits.title, "Signed by enough people");
  assert.ok(waits.isOpen, "nobody has to ask again");
  assert.equal(state(after).title, "In force");
  assert.equal(state(after).badge, "badge-ok");
  for (const [keys, title, now] of [
    [{ ...after, threshold: 3 }, "Not taken over"],
    [{ ...after, holders: PRESENT.keys }, "Not taken over"],
    [{ ...after, version: 3 }, "Changed again"],
    [FACTS.keys, "Not taken over", T0 + 4 * DAY],
    [{ ...after, version: 0 }, "Unknown"],
    [undefined, "Unknown"],
  ]) {
    assert.equal(state(keys, now).title, title);
    assert.ok(!state(keys, now).isOpen);
  }
  assert.equal(changeState(entry(null, { status: "approved" }), FACTS).title, "Unknown");
});

test("the list has changes only, and the one for releases has none", () => {
  const devices = [{ id: DEVICE, user_id: "usr_sam", name: "Laptop", deadman_state: "healthy" }];
  const asked = [entry(), entry(null, { id: "q_2", action: "unenroll" })];
  assert.deepEqual(releasesToShow(asked, devices, T0, "change_key_holders").map((e) => e.request.id), ["q_1"]);
  assert.deepEqual(releasesToShow(asked, devices, T0).map((e) => e.request.id), ["q_2"]);
});

test("asking is refused with the reason, and unknown is not taken for yes", () => {
  assert.equal(askChangeProblem(DEVICE, FACTS), null);
  assert.equal(askChangeProblem(DEVICE, { ...FACTS, keys: keysOf(sole) }), null, "a single key holder can add another");
  const why = (change) => askChangeProblem(DEVICE, { ...FACTS, ...change }) ?? "";
  assert.match(why({ keys: undefined }), /not reported/);
  assert.match(why({ keys: { ...FACTS.keys, version: 0 } }), /Only a management profile/);
  assert.match(why({ role: "viewer" }), /only read/);
  assert.match(why({ role: undefined }), /not known/);
  assert.match(why({ known: undefined }), /not known/);
  assert.match(why({ known: { ...KNOWN, unknown_device_ids: [DEVICE] } }), /not known/);
  assert.match(why({ ownKeyId: c.key_id }), /would not count/);
  assert.match(why({ ids: undefined }), /whose key is whose/);
});

test("a new set is refused if a device or an account stands in the way", () => {
  const why = (next, change = {}) => newSetProblem(PRESENT, next, { ...FACTS, ...change });
  assert.equal(why(NEXT), null);
  assert.match(why(PRESENT), /Nothing would change/);
  assert.match(why({ threshold: 2, keys: [a.public_key] }), /At least two people/);
  assert.match(why({ threshold: 4, keys: NEXT.keys }), /not more than the number of keys/);
  assert.match(why({ threshold: 1, keys: NEXT.keys }), /at least 2/);
  assert.match(why({ threshold: 2, keys: [...NEXT.keys, c.public_key] }), /there twice/);
  assert.match(why({ threshold: 2, keys: [...PRESENT.keys, "hello"] }), /43 letters/);
  assert.match(why(NEXT, { ids: undefined }), /whose key is whose/);
  assert.match(why(NEXT, { known: undefined }), /not known who can hand in/);

  const stranger = why({ threshold: 2, keys: [...PRESENT.keys, d.public_key] });
  assert.match(stranger, /could never be completed/);
  assert.ok(stranger.includes(d.key_id));
  const alone = { ...KNOWN, holders: [KNOWN.holders[0], holder(b, null), KNOWN.holders[2]] };
  assert.match(why(NEXT, { known: alone }), /signatures of 2 present key holders, and only 1/);
});

test("whether an ally may act is not guessed", () => {
  assert.equal(canHandIn(a.key_id, FACTS), true);
  assert.equal(canHandIn(a.key_id, { ...FACTS, role: "viewer" }), false);
  assert.equal(canHandIn(c.key_id, FACTS), true, "the server lists a key without a device only for those who may act");
  assert.equal(canHandIn(b.key_id, FACTS), undefined, "a viewer whose key a device names has a name too");
  assert.equal(canHandIn(d.key_id, FACTS), false);
  assert.equal(canHandIn(b.key_id, { ...FACTS, known: undefined }), undefined);
  assert.equal(handInNote([c.public_key], FACTS), null);
  const elsewhere = { ...KNOWN, holders: [...KNOWN.holders.slice(0, 2), holder(c, "Cleo", ["dev_phone"])] };
  assert.match(handInNote([c.public_key], { ...FACTS, known: elsewhere }), /not known here whether.*Cleo/);
});

test("both questions say who is added and removed, and what else it does", () => {
  const message = { ...readChange(adds.envelopes[0]), keys: [a.public_key, c.public_key] };
  for (const isNew of [true, false]) {
    const question = changeQuestion(isNew, "Laptop", "Sam", message, PRESENT, FACTS);
    assert.match(question, /who can release Laptop of Sam\?/);
    assert.ok(question.includes(`Reason: ${adds.reason}`));
    assert.match(question, /Added: Cleo \(modkey_/);
    assert.match(question, /Removed: Ben \(modkey_/);
    assert.match(question, /Stays: you \(modkey_/);
    assert.match(question, /needs 2 signatures of 2 key holders/);
    assert.match(question, /nobody can ever release the device/);
    assert.match(question, /no release that was signed before counts/);
    assert.match(question, /The key that signs the rules stays the same/);
  }
  assert.match(changeLines(PRESENT, PRESENT, FACTS).join(" "), /Added: nobody\. Removed: nobody/);
  assert.match(changeLines(PRESENT, NEXT, { ...FACTS, ids: undefined })[0], /name is not known/);
});

test("the command names every key of the new set and nothing that a terminal would act on", () => {
  const command = signHoldersCommand(ASKED, 'Kim" ; $(rm x) `y`');
  assert.ok(
    command.startsWith(
      `vigilctl sign-key-holders --device-id="${DEVICE}" --version="2" --threshold="2" --holder="${a.public_key}" --holder="${b.public_key}" --holder="${c.public_key}" --reason="Kim`
    )
  );
  assert.match(command, /--reason="[^"$`\\!%\n]+" --key="PATH-TO-YOUR-KEY-FILE"$/);
  assert.equal(signHoldersCommand(ASKED, " "), null);
  assert.equal(signHoldersCommand({ ...ASKED, deviceId: 'dev_1" ; x' }, "Reason"), null);
  assert.equal(signHoldersCommand({ ...ASKED, next: { threshold: 2, keys: ['x" ; y'] } }, "Reason"), null);
});

test("a pasted change has to be the chosen one, signed with the own key", () => {
  const check = (signed, asked = {}, facts = {}) =>
    checkNewChange(typeof signed === "string" ? signed : JSON.stringify(signed), { ...ASKED, ...asked }, { ...FACTS, ...facts });
  const [one] = adds.envelopes;
  assert.deepEqual(check(one).envelope, one);
  const problem = (...args) => check(...args).problem;
  assert.equal(problem(" "), "empty");
  assert.equal(problem(a.key_text), "private_key");
  assert.equal(problem("{ nonsense }"), "not_a_change");
  assert.equal(problem(one, {}, { ownKeyId: b.key_id }), "not_signed_by_you");
  assert.equal(problem(one, {}, { now: T0 + 3 * DAY }), "expired");
  assert.equal(problem(one, { deviceId: "dev_phone" }), "other_device");
  assert.equal(problem(one, { present: { ...PRESENT, version: 2 } }), "not_the_next");
  assert.equal(problem(worded({ version: 3 })), "not_the_next");
  assert.equal(problem(one, { next: PRESENT }), "other_set");
  assert.equal(problem(one, { next: { ...NEXT, threshold: 3 } }), "other_set");
  assert.equal(problem(worded({ holders: [...NEXT.keys, a.public_key] })), "other_set");
});

test("a further signature has to be over exactly the change that waits", () => {
  const [one, two] = adds.envelopes;
  const check = (signed) => checkCosignedChange(JSON.stringify(signed), one, as(b, "mod_b"));
  assert.deepEqual(check(two).envelope, two);
  assert.equal(check(one).problem, "not_signed_by_you", "the file as it was saved");
  const other = worded({ reason: "Another" });
  assert.equal(check({ ...two, payload_jcs: other.payload_jcs }).problem, "other_change");
});

function page({ confirm = true, answer = {} } = {}) {
  const calls = [];
  const said = [];
  return {
    calls,
    said,
    confirm: () => confirm,
    request: async (path, init) => {
      calls.push([path, JSON.parse(init.body)]);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message) => said.push(message),
    reload: async (notice) => said.push(notice),
  };
}

test("nothing is sent before it was confirmed, and never a private key", async () => {
  const [envelope] = adds.envelopes;
  const send = (checked, action, on) => sendChange(checked, "/path", "Sure?", action, on);

  const refused = page({ confirm: false });
  assert.equal(await send({ envelope }, "ask_holders", refused), "cancelled");
  const key = page();
  assert.equal(await send({ problem: "private_key" }, "ask_holders", key), "private_key");
  assert.match(key.said[0], /not sent/);
  assert.deepEqual([...refused.calls, ...key.calls], []);

  const asked = page({ answer: { quorum: { status: "pending" } } });
  assert.equal(await send({ envelope }, "ask_holders", asked), "sent");
  assert.deepEqual(asked.calls, [["/path", { envelope }]]);
  assert.match(asked.said[0], /Asked for the change. Nothing changes/);
  const last = page({ answer: { quorum: { status: "approved" } } });
  await send({ envelope }, "sign_holders", last);
  assert.match(last.said[0], /old key holders count until the device reports/);
  const late = page({ answer: new HttpError(409, "conflict") });
  assert.equal(await send({ envelope }, "sign_holders", late), "failed");
  assert.match(late.said[0], /Your signature was not added. The change has expired/);
});

test("the console opens the page without a way back to it", () => {
  const [link] = /<a id="holders-sign-link"[^>]*>/.exec(read("../dist/index.html"));
  assert.match(link, /target="_blank" rel="noopener"/);
});
