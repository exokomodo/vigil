import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import { HttpError, NoAnswerError } from "../dist/failure-messages.js";
import {
  audienceProblem,
  changeSections,
  compareRules,
  knownSitesProblem,
  listDigest,
  listProblem,
  publishRules,
  readRules,
  signingPage,
  summaryLines,
  unlistedLines,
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
  assert.doesNotMatch(summaryLines(searches, USERS, DEVICES).join(), /Content analysis/);
  const excluded = rules({ local_ai: { excluded_sites: ["example.com", "example.org"] } });
  assert.match(summaryLines(excluded, USERS, DEVICES).join(), /never looks at these sites: example\.com, example\.org\. Nothing is reported from them/);
  assert.match(lines, /Allies do not hear about blocked searches or pages/);
  const reporting = summaryLines(rules({ local_ai: { enabled: true } }), USERS, DEVICES).join();
  assert.match(reporting, /Reported to allies: blocked searches for adult content.*never the words or the website/);
  assert.doesNotMatch(lines, /Prompts/);
  const prompts = (interrupts) => summaryLines(rules({ interrupts }), USERS, DEVICES).at(-1);
  assert.match(prompts({ steps: ["pause", "ally_prompt"] }), /^Prompts .*: pause, then reach your ally\. .*What is blocked stays blocked\.$/);
  assert.match(prompts({ steps: ["breathe"] }), /"breathe", which this version of Vigil does not know/);
  assert.match(prompts({ steps: ["block", "pause"] }), /not ones that Vigil accepts/);
  assert.doesNotMatch(lines, /leave Vigil alone/);
  const wait = (fields) => summaryLines(rules(fields), USERS, DEVICES).at(-1);
  assert.match(wait({ exit_wait_days: 30 }), /leave Vigil alone: 30 days\. This has no effect yet/);
  assert.match(wait({ exit_wait_days: 365 }), /leave Vigil alone: 365 days\. This has no effect yet/);
  assert.match(wait({ exit_wait_days: 366 }), /from 14 to 365 days/);
  assert.match(wait({ solo_exit_enabled: false }), /disabled \(two-key release only\)/);
  assert.match(wait({ solo_exit_without_server: true }), /Leaving without the server after 30 days offline is allowed/);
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
  // The server has it already. A wrong one is still refused.
  assert.equal(await listProblem(rules(), null, true), null);
  assert.match(await listProblem(rules(), listFile("cd".repeat(32)), true), /not the list/);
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
    [new HttpError(409, ""), /need a higher version/],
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

const KNOWN = "cd".repeat(32);
const UNLISTED = { mode: "known_sites", list_sha256: KNOWN, starts_at: NOW + 86_400, step_hosts: ["login.test"] };

test("rules that hide pictures say so, and need the list of known sites that they name", async () => {
  const digest = "a".repeat(64);
  const hiding = (more) => rules({ safesearch: { hide_unknown_site_images: true, ...more } });
  const text = (of) => summaryLines(of, USERS, DEVICES).join("\n");
  assert.doesNotMatch(text(rules()), /pictures/);
  assert.match(text(hiding({ known_sites_sha256: digest })), /neither on the list of known sites nor approved by you/);
  assert.match(text(hiding()), /nearly the whole web/);
  assert.match(text(hiding()), /Only Vigil's browser extension hides these pictures/);
  assert.match(await knownSitesProblem(hiding({ known_sites_sha256: digest }), null), /Choose that file too/);
  assert.equal(await knownSitesProblem(hiding(), null), null);
  // A list for something that is off is not one that a device needs.
  assert.equal(rules({ safesearch: { known_sites_sha256: digest } }).knownSites, null);
  // The list of the section about unlisted sites counts first.
  const both = rules({ unlisted_sites: UNLISTED, safesearch: { hide_unknown_site_images: true } });
  assert.equal(both.knownSites, UNLISTED.list_sha256);
});

test("rules that close denied apps name them, and say which devices close them", () => {
  const text = (apps) => summaryLines(rules({ apps }), USERS, DEVICES).join("\n");
  assert.doesNotMatch(text({ deny: ["steam"] }), /close/);
  assert.doesNotMatch(text({ deny: ["steam"], close_denied: "yes" }), /close/);
  const closing = text({ deny: ["steam", "supertux"], close_denied: true });
  assert.match(closing, /also if they run already: steam, supertux\./);
  assert.match(closing, /closes with everything in it/);
  assert.match(closing, /Only the Linux client closes apps for this so far/);
  assert.match(text({ close_denied: true }), /deny no app/);
});

test("rules that block unlisted sites say what opens, when it starts, and who can read the approved sites", () => {
  const statuses = [{ device_id: "dev_sam", enforces: false, rules: null }];
  const text = (section, known = statuses) =>
    unlistedLines(rules({ unlisted_sites: section }), DEVICES, known).join("\n");
  assert.equal(text(undefined), "");
  const lines = text(UNLISTED);
  assert.match(lines, /Only known sites and those that the ally approved open/);
  assert.match(lines, /Until then other sites open/);
  assert.match(lines, /step of other sites: 1,/);
  assert.match(lines, /Whoever runs the server can read which sites you approved/);
  assert.match(lines, /Not known to be able to block unlisted sites: Sam's laptop\./);
  const now = text({ ...UNLISTED, mode: "approved_only", starts_at: undefined }, [{ ...statuses[0], enforces: true }]);
  assert.match(now, /^Only sites that the ally approved open/);
  assert.match(now, /without a learning week/);
  assert.doesNotMatch(now, /Not known/);
  for (const section of [null, {}, { ...UNLISTED, mode: "later" }, { ...UNLISTED, starts_at: "soon" }]) {
    assert.match(readRules(signed({ unlisted_sites: section }), NOW).problem, /does not hold signed rules/);
  }
});

test("both lists that the rules name are uploaded before the rules are published", async () => {
  const both = rules({ unlisted_sites: UNLISTED });
  const [list, known] = [listFile(), listFile(KNOWN)];
  assert.equal(await knownSitesProblem(both, known), null);
  assert.match(await knownSitesProblem(both, null), /Choose that file too/);
  assert.match(await knownSitesProblem(both, list), /not the list that these rules name/);
  assert.match(await knownSitesProblem(rules(), known), /Take it out/);
  assert.equal(await knownSitesProblem(rules(), null), null);

  const seen = page();
  assert.equal(await publishRules(both, list, seen, known), true);
  const requests = seen.calls.filter(([name]) => name === "request").map(([, path, { body }]) => [path, body]);
  const upload = "/api/v1/mod/users/usr_sam/category-lists";
  assert.deepEqual(requests, [
    [upload, list],
    [upload, known],
    ["/api/v1/mod/policies", signed({ unlisted_sites: UNLISTED })],
  ]);
});
