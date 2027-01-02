import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { listElements, revokeQuestion, rotateQuestion, secretAddress, setupDnsProfiles } from "../dist/dns-profiles.js";
import { HttpError, LateAnswerError } from "../dist/failure-messages.js";

const T0 = 1_797_600_000;
const ORIGIN = "https://vigil.example.test";
const SECRET = `dgw_${"s".repeat(43)}`;
const IN_USE = { id: "gwp_new", device_id: "dev_laptop", created_at: T0, revoked_at: null };
const REVOKED = { id: "gwp_old", device_id: "dev_laptop", created_at: T0 - 86_400, revoked_at: T0 - 60 };
const LIST = { profiles: [REVOKED, IN_USE], witness_checked: true, witness_grace_sec: 3600, last_dns_query_at: T0 + 30 };
const NONE = { profiles: [], witness_checked: false, witness_grace_sec: null, last_dns_query_at: null };
const ISSUED = { profile: IN_USE, doh_path: `/dns-query/${SECRET}`, doh_url: null, witness_grace_sec: null };

const PEOPLE = [
  { id: "usr_sam", display_name: "Sam", role: "primary" },
  { id: "usr_lee", display_name: "Lee", role: "viewer" },
];
const DEVICES = [
  { id: "dev_laptop", user_id: "usr_sam", name: "Laptop", deadman_state: "armed" },
  { id: "dev_phone", user_id: "usr_lee", name: "Phone", deadman_state: "armed" },
  { id: "dev_old", user_id: "usr_sam", name: "Old", deadman_state: "unenrolled" },
  { id: "dev_other", user_id: "usr_nobody", name: "Not assigned", deadman_state: "armed" },
];

/** As much of an element as the card uses. */
class StandIn {
  textContent = "";
  className = "";
  value = "";
  title = "";
  hidden = false;
  disabled = false;
  children = [];
  listeners = {};
  attributes = {};
  append(...children) {
    this.children.push(...children.map((child) => (typeof child === "string" ? text(child) : child)));
  }
  replaceChildren(...children) {
    this.children = [];
    this.append(...children);
  }
  get options() {
    return this.children;
  }
  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }
  fire(type) {
    for (const listener of this.listeners[type] ?? []) listener();
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  reset() {
    this.resets = (this.resets ?? 0) + 1;
  }
  shown() {
    if (this.hidden) return "";
    return this.textContent + this.children.map((child) => child.shown()).join("");
  }
  all(className) {
    return [
      ...(this.className.split(" ").includes(className) ? [this] : []),
      ...this.children.flatMap((child) => (child instanceof StandIn ? child.all(className) : [])),
    ];
  }
  find(words) {
    if (this.textContent === words) return this;
    return this.children.map((child) => (child instanceof StandIn ? child.find(words) : undefined)).find(Boolean);
  }
}

const text = (words) => ({ textContent: words, shown: () => words });

const settle = () => new Promise((resolve) => setImmediate(resolve));

function replaceGlobal(t, name, value) {
  const before = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  t.after(() => (before ? Object.defineProperty(globalThis, name, before) : delete globalThis[name]));
}

/** A page with stand-in elements and a server that answers with `answers` in turn. */
function page(t, answers = [], { agrees = true, clipboard = [] } = {}) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandIn());
    return elements.get(id);
  };
  replaceGlobal(t, "document", { getElementById: byId, createElement: () => new StandIn() });
  replaceGlobal(t, "Option", function Option(words, value) {
    const option = new StandIn();
    option.textContent = words;
    option.value = value;
    return option;
  });
  replaceGlobal(t, "window", { location: { origin: ORIGIN } });
  replaceGlobal(t, "navigator", { clipboard: { writeText: async (words) => void clipboard.push(words) } });
  replaceGlobal(t, "getSelection", () => ({ selectAllChildren: () => {} }));
  t.mock.method(console, "error", () => {});
  const asked = [];
  const said = [];
  const questions = [];
  const host = {
    request: async (path, init) => {
      asked.push([init?.method ?? "GET", path, init?.body === undefined ? undefined : JSON.parse(init.body)]);
      const answer = answers.shift();
      if (answer instanceof Error) throw answer;
      return answer;
    },
    setStatus: (message, isError = false, field) => said.push([message, isError, field]),
    confirm: (question) => {
      questions.push(question);
      return agrees;
    },
  };
  const card = setupDnsProfiles(host);
  return { card, byId, asked, said, questions, clipboard };
}

async function choose(seen, deviceId) {
  seen.byId("dns-device").value = deviceId;
  seen.byId("dns-device").fire("change");
  await settle();
}

const secretShown = (seen) => seen.byId("dns-secret").shown().includes(SECRET);

test("the address is the whole one of the server, or this page's origin and the path", () => {
  assert.equal(secretAddress(ISSUED, ORIGIN), `${ORIGIN}/dns-query/${SECRET}`);
  const publicUrl = `https://dns.example.test/dns-query/${SECRET}`;
  assert.equal(secretAddress({ ...ISSUED, doh_url: publicUrl }, ORIGIN), publicUrl);
  // A whole address that is not for this path, or no web address, is not used.
  for (const doh_url of ["https://dns.example.test/other", `javascript:/dns-query/${SECRET}`]) {
    assert.equal(secretAddress({ ...ISSUED, doh_url }, ORIGIN), `${ORIGIN}/dns-query/${SECRET}`);
  }
  for (const doh_path of ["", "/dns-query/", "/other", null]) assert.equal(secretAddress({ ...ISSUED, doh_path }, ORIGIN), null);
});

test("the end of a moderator's session takes the address off the page", () => {
  const app = readFileSync(new URL("../src/app.ts", import.meta.url), "utf8");
  const ending = app.match(/\nfunction forgetModeratorSession\(.*?\n}\n/s)[0];
  assert.ok(ending.includes("dnsProfiles.clear()"));
});

test("the questions name the device and the person, and say that it stops at once", () => {
  assert.match(rotateQuestion("Laptop", "Sam"), /^Replace the secret DNS address of Laptop of Sam\?[^]*stops answering at once[^]*shown only once/);
  assert.match(revokeQuestion("Laptop", "Sam"), /^Revoke the secret DNS address of Laptop of Sam\?[^]*stops answering at once/);
});

test("a list shows the address in use first, the revoked ones, the check and the last query, and no secret", (t) => {
  replaceGlobal(t, "document", { createElement: () => new StandIn() });
  const shown = listElements(LIST).map((el) => el.shown());
  assert.match(shown[0], /^In use since .*\. gwp_newRevoked Made .*, revoked .*\. gwp_old$/);
  assert.equal(shown[1], "You are told when this device sends heartbeats but no DNS queries for 1h.");
  assert.match(shown[2], /^The gateway last answered a query of this device on .*\.$/);
  assert.ok(!shown.join("").includes("dgw_"));

  const off = listElements({ ...LIST, witness_checked: false, last_dns_query_at: null }).map((el) => el.shown());
  assert.equal(off[1], "You are not told when this device sends heartbeats but no DNS queries.");
  assert.equal(off[2], "No query of this device is recorded on the gateway.");
  const none = listElements(NONE).map((el) => el.shown());
  assert.deepEqual(none, [
    "This device has no secret DNS address yet.",
    "You are not told when this device sends heartbeats but no DNS queries.",
  ]);
});

test("a device is listed only for people assigned to the moderator, and its list loads when it is chosen", async (t) => {
  const seen = page(t, [LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await settle();
  const options = seen.byId("dns-device").children.map((o) => [o.value, o.textContent]);
  assert.deepEqual(options, [
    ["", "Choose a device…"],
    ["dev_laptop", "Laptop of Sam"],
    ["dev_phone", "Phone of Lee"],
    ["dev_old", "Old of Sam (released)"],
  ]);
  assert.deepEqual(seen.asked, [], "nothing is read before a device is chosen");
  assert.equal(seen.byId("dns-actions").hidden, true);

  await choose(seen, "dev_laptop");
  assert.deepEqual(seen.asked, [["GET", "/api/v1/mod/devices/dev_laptop/dns-profiles", undefined]]);
  assert.match(seen.byId("dns-state").shown(), /In use since/);
  assert.equal(seen.byId("dns-actions").hidden, false);
  assert.equal(seen.byId("dns-create-btn").hidden, true);
  assert.equal(seen.byId("dns-rotate-btn").hidden, false);
  assert.equal(seen.byId("dns-revoke-btn").hidden, false);
  // Replacing the address keeps the check that is on.
  assert.equal(seen.byId("dns-grace").value, "3600");
});

test("a viewer sees the list and no button", async (t) => {
  const seen = page(t, [LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_phone");
  assert.match(seen.byId("dns-state").shown(), /In use since/);
  assert.equal(seen.byId("dns-actions").hidden, true);
  assert.equal(seen.byId("dns-role-note").hidden, false);
  assert.match(seen.byId("dns-role-note").textContent, /can only read/);

  await seen.card.submit();
  seen.byId("dns-revoke-btn").fire("click");
  await settle();
  assert.equal(seen.asked.length, 1, "a viewer sends nothing");
  assert.match(seen.said.at(-1)[0], /can only read/);
});

test("a new address is shown once with a copy button and a warning, and the list loads again", async (t) => {
  const seen = page(t, [NONE, ISSUED, { ...LIST, profiles: [IN_USE] }]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  assert.equal(seen.byId("dns-create-btn").hidden, false);
  assert.equal(seen.byId("dns-rotate-btn").hidden, true);
  seen.byId("dns-grace").value = "86400";

  await seen.card.submit();
  assert.deepEqual(seen.asked.slice(1), [
    ["POST", "/api/v1/mod/devices/dev_laptop/dns-profiles", { witness_grace_sec: 86400 }],
    ["GET", "/api/v1/mod/devices/dev_laptop/dns-profiles", undefined],
  ]);
  const box = seen.byId("dns-secret");
  assert.equal(box.hidden, false);
  assert.ok(box.find(`${ORIGIN}/dns-query/${SECRET}`), "the whole address is shown");
  assert.match(box.shown(), /Copy it now\. It will not be shown again/);
  assert.match(seen.said.at(-1)[0], /^Made a secret DNS address for Laptop\. Copy it now/);
  assert.ok(!JSON.stringify(seen.said).includes(SECRET), "no status repeats the secret");

  await box.find("Copy the Address").fire("click");
  await settle();
  assert.deepEqual(seen.clipboard, [`${ORIGIN}/dns-query/${SECRET}`]);
  assert.match(seen.said.at(-1)[0], /^Copied the address/);

  box.find("Hide the Address").fire("click");
  await settle();
  assert.equal(box.hidden, true);
  assert.ok(!secretShown(seen));
});

test("without a check, nothing is sent in the body", async (t) => {
  const seen = page(t, [NONE, ISSUED, LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  await seen.card.submit();
  assert.deepEqual(seen.asked[1], ["POST", "/api/v1/mod/devices/dev_laptop/dns-profiles", undefined]);
});

test("replacing asks first, and shows the new address once", async (t) => {
  const refused = page(t, [LIST], { agrees: false });
  refused.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(refused, "dev_laptop");
  refused.byId("dns-rotate-btn").fire("click");
  await settle();
  assert.equal(refused.asked.length, 1, "nothing is sent without a yes");
  assert.match(refused.questions[0], /^Replace the secret DNS address of Laptop of Sam\?/);

  const seen = page(t, [LIST, ISSUED, LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  seen.byId("dns-rotate-btn").fire("click");
  await settle();
  await settle();
  assert.deepEqual(seen.asked[1], ["POST", "/api/v1/mod/devices/dev_laptop/dns-profiles/rotate", { witness_grace_sec: 3600 }]);
  assert.ok(secretShown(seen));
  assert.match(seen.said.at(-1)[0], /^Replaced the secret DNS address of Laptop\. The old one no longer answers/);
});

test("revoking asks first, sends a DELETE and loads the list again", async (t) => {
  const seen = page(t, [LIST, IN_USE, { ...LIST, profiles: [{ ...IN_USE, revoked_at: T0 + 60 }] }]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  seen.byId("dns-revoke-btn").fire("click");
  await settle();
  await settle();
  assert.match(seen.questions[0], /^Revoke the secret DNS address of Laptop of Sam\?/);
  assert.deepEqual(seen.asked.slice(1).map(([method, path]) => [method, path]), [
    ["DELETE", "/api/v1/mod/devices/dev_laptop/dns-profiles"],
    ["GET", "/api/v1/mod/devices/dev_laptop/dns-profiles"],
  ]);
  assert.match(seen.said.at(-1)[0], /^Revoked the secret DNS address of Laptop/);
  assert.equal(seen.byId("dns-create-btn").hidden, false);
  assert.equal(seen.byId("dns-revoke-btn").hidden, true);
});

test("a failure is said in plain words, and shows no address", async (t) => {
  const seen = page(t, [NONE, new HttpError(409, "the device has a DNS profile in use; rotate or revoke it")]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  await seen.card.submit();
  assert.deepEqual(seen.said.at(-1), [
    "No DNS address was made. The device has one in use already, or it was released. Choose the device again to see how it stands.",
    true,
    undefined,
  ]);
  assert.ok(!secretShown(seen));
  assert.equal(seen.byId("dns-device").disabled, false, "the card can be used again");

  const late = page(t, [NONE, new LateAnswerError()]);
  late.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(late, "dev_laptop");
  await late.card.submit();
  assert.match(late.said.at(-1)[0], /session has ended/);
  assert.ok(!secretShown(late));

  const broken = page(t, [NONE, { ...ISSUED, doh_path: "/elsewhere" }, NONE]);
  broken.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(broken, "dev_laptop");
  await broken.card.submit();
  assert.match(broken.said.at(-1)[0], /could not be read/);
  assert.equal(broken.said.at(-1)[1], true);
});

test("a list that did not load says it is not known, and offers no button", async (t) => {
  const seen = page(t, [new HttpError(500, "boom"), { profiles: "no" }]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  assert.match(seen.byId("dns-state").shown(), /could not be loaded, so it is not known whether one is in use/);
  assert.equal(seen.byId("dns-actions").hidden, true);
  await choose(seen, "dev_laptop");
  assert.match(seen.byId("dns-state").shown(), /not known whether one is in use/);
});

test("a released device gets no new address, but one in use can still be revoked", async (t) => {
  const seen = page(t, [NONE, LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_old");
  assert.match(seen.byId("dns-state").shown(), /was released, so it gets no new DNS address/);
  assert.equal(seen.byId("dns-actions").hidden, true);
  await choose(seen, "dev_old");
  assert.equal(seen.byId("dns-actions").hidden, false);
  assert.equal(seen.byId("dns-create-btn").hidden, true);
  assert.equal(seen.byId("dns-rotate-btn").hidden, true);
  assert.equal(seen.byId("dns-revoke-btn").hidden, false);
});

test("the address goes when another device is chosen, when the session ends, and for another moderator", async (t) => {
  const seen = page(t, [NONE, ISSUED, LIST, LIST]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await choose(seen, "dev_laptop");
  await seen.card.submit();
  assert.ok(secretShown(seen));
  // A refresh of the dashboard keeps it, while the same device stays chosen.
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  await settle();
  assert.ok(secretShown(seen));
  await choose(seen, "dev_phone");
  assert.ok(!secretShown(seen));

  for (const end of [
    (card) => card.clear(),
    (card) => card.show("mod_lee", PEOPLE, DEVICES),
  ]) {
    const again = page(t, [NONE, ISSUED, LIST, LIST]);
    again.card.show("mod_kim", PEOPLE, DEVICES);
    await choose(again, "dev_laptop");
    await again.card.submit();
    assert.ok(secretShown(again));
    end(again.card);
    await settle();
    assert.ok(!secretShown(again));
    assert.equal(again.byId("dns-secret").hidden, true);
    assert.deepEqual(again.byId("dns-secret").children, []);
  }
});

test("a list that comes after the session ended is not shown", async (t) => {
  let answer;
  const held = new Promise((resolve) => (answer = resolve));
  const seen = page(t, [held]);
  seen.card.show("mod_kim", PEOPLE, DEVICES);
  seen.byId("dns-device").value = "dev_laptop";
  seen.byId("dns-device").fire("change");
  seen.card.clear();
  answer(LIST);
  await settle();
  assert.match(seen.byId("dns-state").shown(), /^Choose a device/);
  assert.equal(seen.byId("dns-device").children[0].textContent, "Sign in to load devices…");
  assert.equal(seen.byId("dns-form").resets, 1);
  assert.equal(seen.byId("dns-actions").hidden, true);
});
