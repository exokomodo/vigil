import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import fs from "node:fs";

import { actionsOf, holdText, setupModeratorHolds, setupOwnHolds } from "../dist/holds.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const DAY = 86_400;
const T0 = 1_797_600_000;
const PRECAUTION = {
  id: "hld_1",
  kind: "precaution",
  set_by: "ally",
  moderator_name: "Kim",
  set_at: T0,
  ends_at: T0 + 90 * DAY,
  ended_at: null,
  kept_until: T0 + 120 * DAY,
  renewals_left: 2,
  confirmed_at: T0,
  needs_an_answer: false,
  is_own: false,
};
const CASE = { ...PRECAUTION, kind: "case", set_by: "person", moderator_name: null, ends_at: null, kept_until: null, renewals_left: null, is_own: true };

/** As much of an element as the two cards use. */
class StandInElement {
  textContent = "";
  className = "";
  value = "";
  disabled = false;
  children = [];
  listeners = {};
  attributes = {};
  append(...children) {
    this.children.push(...children);
  }
  prepend(...children) {
    this.children.unshift(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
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
  shown() {
    return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
  find(text) {
    return this.textContent === text ? this : this.children.map((child) => child.find(text)).find(Boolean);
  }
}

/** A page with stand-in elements, a server that answers with `answers` in turn, and what it was asked. */
function page(t, answers, agrees = true) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandInElement());
    return elements.get(id);
  };
  globalThis.document = { getElementById: byId, createElement: () => new StandInElement() };
  t.mock.method(console, "error", () => {});
  t.after(() => delete globalThis.document);
  const asked = [];
  const said = [];
  const request = async (path, init) => {
    asked.push([init?.method ?? "GET", path, init?.body ? JSON.parse(init.body) : null]);
    const answer = answers.shift();
    if (answer instanceof Error) throw answer;
    return answer;
  };
  return { byId, asked, said, host: { request, setStatus: (text) => said.push(text), confirm: () => agrees } };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

test("a hold says who set it and when it ends", () => {
  const { heading, lines } = holdText(PRECAUTION, format);
  assert.equal(heading, "As a precaution");
  assert.match(lines[0], /^Set by Kim on 18 Dec 2026/);
  assert.match(lines[1], /^It ends on 18 Mar 2027.*It can be renewed 2 more times\.$/);
  assert.match(holdText({ ...PRECAUTION, renewals_left: 0 }, format).lines[1], /cannot be renewed any more/);
  assert.match(holdText({ ...PRECAUTION, is_own: true }, format).lines[0], /^Set by you/);
});

test("a hold that ended says until when nothing is deleted", () => {
  const { lines } = holdText({ ...PRECAUTION, ended_at: T0 + DAY, kept_until: T0 + 31 * DAY }, format);
  assert.match(lines[2], /nothing is deleted before 18 Jan 2027/);
});

test("a case that nobody confirmed stays", () => {
  const { lines } = holdText({ ...CASE, needs_an_answer: true }, format);
  assert.equal(lines[1], "It has no end date.");
  assert.match(lines[2], /It stays all the same/);
});

test("a kind and a setter from a later server are unknown", () => {
  const { heading, lines } = holdText({ ...PRECAUTION, kind: "toString", set_by: "later" }, format);
  assert.match(heading, /does not know/);
  assert.match(lines[0], /does not know/);
});

test("only whoever set a hold gets buttons, and only while it is on", () => {
  assert.deepEqual(actionsOf(PRECAUTION), []);
  assert.deepEqual(actionsOf({ ...PRECAUTION, is_own: true }), ["renew", "end"]);
  assert.deepEqual(actionsOf({ ...PRECAUTION, is_own: true, renewals_left: 0 }), ["end"]);
  assert.deepEqual(actionsOf({ ...PRECAUTION, is_own: true, ended_at: T0 }), []);
  assert.deepEqual(actionsOf(CASE), ["still_needed", "end"]);
});

test("an empty list never says that there is no hold", async (t) => {
  const { byId, host } = page(t, [{ holds: [] }, { holds: [] }]);
  await setupModeratorHolds(host).show("usr_1", true);
  await setupOwnHolds(host).show("usr_1");
  for (const id of ["mod-holds", "user-holds"]) {
    assert.match(byId(id).shown(), /not a promise that there is none/);
  }
});

test("a list that could not be loaded is unknown, and nothing can be set", async (t) => {
  const { byId, host } = page(t, [new Error("x"), new Error("x")]);
  await setupModeratorHolds(host).show("usr_1", true);
  await setupOwnHolds(host).show("usr_1");
  for (const id of ["mod-holds", "user-holds"]) assert.match(byId(id).shown(), /unknown/);
  assert.equal(byId("mod-hold-set").disabled, true);
});

test("an ally who can only read cannot set or change a hold", async (t) => {
  const { byId, host } = page(t, [{ holds: [{ ...PRECAUTION, is_own: true }] }]);
  await setupModeratorHolds(host).show("usr_1", false);
  assert.equal(byId("mod-hold-set").disabled, true);
  assert.equal(byId("mod-holds").find("End This Hold"), undefined);
});

test("an ally sets, renews and ends a hold", async (t) => {
  const own = { ...PRECAUTION, is_own: true };
  const { byId, asked, said, host } = page(t, [{ holds: [] }, { holds: [own] }, { holds: [own] }, { holds: [] }]);
  await setupModeratorHolds(host).show("usr_1", true);
  byId("mod-hold-set").listeners.click();
  await settle();
  byId("mod-holds").find("Renew for 90 Days").listeners.click();
  await settle();
  byId("mod-holds").find("End This Hold").listeners.click();
  await settle();
  const base = "/api/v1/mod/users/usr_1/holds";
  assert.deepEqual(asked.slice(1), [
    ["POST", base, null],
    ["POST", `${base}/hld_1/renew`, null],
    ["POST", `${base}/hld_1/end`, null],
  ]);
  assert.equal(said.length, 3);
});

test("a hold is not ended without a yes", async (t) => {
  const { byId, asked, host } = page(t, [{ holds: [{ ...PRECAUTION, is_own: true }] }], false);
  await setupModeratorHolds(host).show("usr_1", true);
  byId("mod-holds").find("End This Hold").listeners.click();
  await settle();
  assert.equal(asked.length, 1);
});

test("the code of a private hold is shown once and goes with the session", async (t) => {
  const code = `hold_${randomBytes(8).toString("hex")}`;
  const { byId, asked, said, host } = page(t, [{ holds: [] }, { code, hold: CASE }, { hold: CASE }]);
  const holds = setupOwnHolds(host);
  await holds.show("usr_1");
  byId("user-hold-kind").value = "case";
  await holds.set();
  assert.deepEqual(asked[1], ["POST", "/api/v1/user/usr_1/holds", { kind: "case" }]);
  assert.ok(byId("user-hold-result").shown().includes(code));
  // The list that allies could see stays as it was, and no message has the code.
  assert.match(byId("user-holds").shown(), /not a promise/);
  assert.ok(said.every((text) => !text.includes(code)));

  byId("user-hold-result").find("It Is Still Needed").listeners.click();
  await settle();
  assert.deepEqual(asked[2], ["POST", "/api/v1/user/usr_1/holds/private", { code, action: "still_needed" }]);
  assert.ok(!byId("user-hold-result").shown().includes(code));

  byId("user-hold-code").value = code;
  holds.showUnavailable();
  assert.equal(byId("user-hold-code").value, "");
  assert.deepEqual(byId("user-hold-result").children, []);
});

test("a private hold opens with its code only", async (t) => {
  const { byId, asked, host } = page(t, [{ holds: [] }, { hold: CASE }]);
  const holds = setupOwnHolds(host);
  await holds.show("usr_1");
  await holds.open();
  assert.equal(asked.length, 1);
  byId("user-hold-code").value = " hold_x ";
  await holds.open();
  assert.deepEqual(asked[1][2], { code: "hold_x", action: "show" });
  assert.match(byId("user-hold-result").shown(), /court case/);
});

test("both cards say what must always be said", () => {
  const html = fs.readFileSync(new URL("../dist/index.html", import.meta.url), "utf8");
  for (const heading of ["Holds: Stop Deleting a Record", "Holds: Stop Deleting Your Record"]) {
    const card = html.split(`<h2>${heading}</h2>`)[1].split("<h2>")[0];
    assert.match(card, /delete nothing and ask a lawyer/);
    assert.match(card, /A law can stop a deletion, and we may not be allowed to tell you/);
    assert.match(card, /Whoever runs the server can see every hold.*can be one of the allies/);
  }
});
