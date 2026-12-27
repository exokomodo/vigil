import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import {
  audienceProblem,
  changeSections,
  compareRules,
  listDigest,
  listProblem,
  publishRules,
  readRules,
  signingPage,
  summaryLines,
} from "../dist/publish-rules.js";

const NOW = 1_797_600_000;
const DIGEST = "ab".repeat(32);
const USERS = [
  { id: "usr_sam", display_name: "Sam", role: "primary" },
  { id: "usr_kim", display_name: "Kim", role: "viewer" },
];
const DEVICES = [
  { id: "dev_sam", user_id: "usr_sam", name: "Sam's laptop" },
  { id: "dev_kim", user_id: "usr_kim", name: "Kim's laptop" },
];

function signed(changes = {}) {
  const policy = {
    policy_id: "pol_1",
    policy_version: 7,
    user_id: "usr_sam",
    not_before: NOW,
    expires_at: NOW + 86_400,
    categories: { deny: ["adult", "gambling"], list_bundle_sha256: DIGEST.toUpperCase() },
    domains: { allow: ["bank.test"], deny: [] },
    enforcement: { block_private_windows: true },
    ...changes,
  };
  return JSON.stringify({
    payload_jcs: JSON.stringify(policy),
    moderator_key_id: `modkey_${"a".repeat(16)}`,
    signature_ed25519: "b".repeat(86),
  });
}

function rules(changes) {
  const read = readRules(signed(changes), NOW);
  assert.ok(!("problem" in read), read.problem);
  return read;
}

function listFile(digest = DIGEST, magic = "VBLK0001") {
  const header = Buffer.alloc(64);
  header.write(magic);
  Buffer.from(digest, "hex").copy(header, 32);
  return new Blob([header, "sites"]);
}

function page(failures = {}) {
  const calls = [];
  return {
    calls,
    request: async (path, init) => {
      calls.push(["request", path, init]);
      const failure = Object.entries(failures).find(([end]) => path.endsWith(end));
      if (failure) throw failure[1];
    },
    setStatus: (message, isError = false) => calls.push(["status", message, isError]),
    reload: async (notice) => calls.push(["reload", notice]),
  };
}

test("the page says in words what is about to be published", () => {
  const lines = summaryLines(rules(), USERS, DEVICES).join("\n");
  assert.match(lines, /Version 7, for every device of Sam\./);
  assert.match(lines, /Blocked: adult, gambling\. The rules name a list/);
  assert.match(lines, /1 allowed, 0 blocked/);
  const oneDevice = rules({ device_id: "dev_sam", categories: { deny: ["gambling"] } });
  const others = summaryLines(oneDevice, USERS, DEVICES).join("\n");
  assert.match(others, /for Sam's laptop, a device of Sam\./);
  assert.match(others, /nothing blocks these yet/);
  assert.match(lines, /Image and video search stay on/);
  const searches = rules({ safesearch: { block_image_search: true, block_video_search: true } });
  assert.match(summaryLines(searches, USERS, DEVICES).join(), /Turned off: image and video search, in browsers/);
  assert.match(summaryLines(rules({ categories: {} }), USERS, DEVICES).join(), /No category of sites is blocked/);
});

test("what the rules loosen comes first, and an unknown is not called no change", () => {
  const comparison = {
    device_ids: ["dev_sam", "dev_new"],
    not_in_use_device_ids: [],
    version: 6,
    is_outdated: false,
    changes: [],
    not_compared: [],
  };
  const sections = (changes) => changeSections({ ...comparison, ...changes }, DEVICES);
  const changes = [
    { effect: "tightens", text: "T" },
    { effect: "loosens", text: "L" },
    { effect: "unclear", text: "U" },
  ];
  const all = sections({ changes, not_compared: ["later"] });
  assert.deepEqual(all.map(({ lines }) => lines), [[], ["later"], ["L"], ["U"], ["T"]]);
  assert.equal(all[0].heading, "Compared with version 6, the latest rules on Sam's laptop, Device new.");
  assert.match(all[1].heading, /^Not compared/);
  assert.match(sections()[0].heading, /Nothing changes that Vigil can compare/);
  assert.doesNotMatch(sections({ not_compared: ["later"] })[0].heading, /Nothing changes/);
  assert.match(sections({ is_outdated: true })[0].heading, /need a higher version/);
  assert.match(sections({ not_in_use_device_ids: ["dev_sam"] })[0].heading, /latest rules: Sam's laptop\. More/);
  const first = sections({ version: null, device_ids: [], not_compared: ["denny"] });
  assert.match(first[0].heading, /^There are no earlier rules to compare with\.$/);
  assert.deepEqual(first[1].lines, ["denny"]);
});

test("rules are compared without their signature", async () => {
  const seen = page();
  const answer = { comparisons: [], other_key_device_ids: [] };
  const request = async (path, init) => {
    await seen.request(path, init);
    return answer;
  };
  assert.deepEqual(await compareRules(rules(), { ...seen, request }), answer);
  const [[, path, { body }]] = seen.calls;
  assert.equal(path, "/api/v1/mod/policies/compare");
  assert.deepEqual(JSON.parse(body), { policy: JSON.parse(rules().envelope.payload_jcs) });
});

test("a file that is no signed policy is refused, and a key is named as one", () => {
  const secret = randomBytes(32).toString("base64url");
  for (const [text, says] of [
    ["", /does not hold signed rules/],
    ['{"policy_version": 1}', /does not hold signed rules/],
    [signed({ policy_id: undefined }), /does not hold signed rules/],
    [signed({ policy_version: "7" }), /does not hold signed rules/],
    [signed({ expires_at: NOW }), /already expired/],
    [JSON.stringify({ secret_key: secret }), /looks like a private key/],
    [secret, /looks like a private key/],
  ]) {
    const { problem } = readRules(text, NOW);
    assert.match(problem, says);
    assert.ok(!problem.includes(secret));
  }
});

test("rules are only for people and devices that the moderator may act for", () => {
  const problem = (changes) => audienceProblem(rules(changes), USERS, DEVICES);
  assert.equal(problem(), null);
  assert.equal(problem({ device_id: "dev_sam" }), null);
  assert.match(problem({ user_id: "usr_other" }), /not an ally of/);
  assert.match(problem({ user_id: "usr_kim" }), /only read/);
  assert.match(problem({ device_id: "dev_kim" }), /does not have/);
});

test("only the list that the rules name goes with them", async () => {
  assert.equal(await listProblem(rules(), listFile()), null);
  assert.match(await listProblem(rules(), null), /Choose that file too/);
  assert.match(await listProblem(rules(), listFile("cd".repeat(32))), /not the list that these rules name/);
  assert.match(await listProblem(rules(), listFile(DIGEST, "PNG")), /not a list of sites/);
  assert.match(await listProblem(rules(), new Blob(["bets.test"])), /not a list of sites/);
  const unnamed = rules({ categories: { deny: ["adult"] } });
  assert.equal(await listProblem(unnamed, null), null);
  assert.match(await listProblem(unnamed, listFile()), /name no list/);
  assert.equal(listDigest(new Uint8Array(63)), null);
});

test("the list is uploaded before the rules are published", async () => {
  const seen = page();
  const list = listFile();
  assert.equal(await publishRules(rules(), list, seen), true);
  const requests = seen.calls.filter(([name]) => name === "request");
  assert.deepEqual(requests, [
    ["request", "/api/v1/mod/users/usr_sam/category-lists", { method: "POST", body: list }],
    ["request", "/api/v1/mod/policies", { method: "POST", body: signed() }],
  ]);
  assert.match(seen.calls.at(-1)[1], /^Published version 7/);
});

test("nothing is published after a failed upload, and no failure is reported as done", async (t) => {
  t.mock.method(console, "error", () => {});
  const upload = page({ "category-lists": new HttpError(413, "") });
  assert.equal(await publishRules(rules(), listFile(), upload), false);
  assert.ok(!upload.calls.some(([, path]) => path === "/api/v1/mod/policies"));
  assert.match(upload.calls.at(-1)[1], /larger than this server takes/);

  for (const [failure, says] of [
    [new HttpError(409, ""), /version has to be higher/],
    [new NoAnswerError(), /not known whether the rules were published/],
  ]) {
    const publish = page({ policies: failure });
    assert.equal(await publishRules(rules(), null, publish), false);
    const [name, message, isError] = publish.calls.at(-1);
    assert.deepEqual([name, isError], ["status", true]);
    assert.match(message, says);
  }
});

test("the page for signing gets the person in the part of the address that is not sent", () => {
  assert.equal(signingPage("usr_sam"), "/rules-setup#usr_sam");
  assert.equal(signingPage(""), "/rules-setup");
});
