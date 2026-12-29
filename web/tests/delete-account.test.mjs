import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import {
  CALLED_OFF,
  leavingText,
  obstacleText,
  setupDeleteAccount,
  setupLeavingAllies,
  waitingText,
} from "../dist/delete-account.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const DAY = 86_400;
/** 2026-12-20 08:00 UTC. */
const T0 = 1_797_753_600;
const PATH = "/api/v1/mod/account/deletion";
const NONE = { waiting: null, called_off: false, in_the_way: [], note: "kept for longer", lawyer_note: "ask a lawyer" };
const WAITING = { ...NONE, waiting: { asked_at: T0, asked_by: "ally", due_at: T0 + 14 * DAY } };

/** As much of an element as the module uses. */
class StandInElement {
  textContent = "";
  className = "";
  value = "";
  hidden = false;
  checked = false;
  open = false;
  children = [];
  listeners = {};
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  setAttribute() {}
  getAttribute() {
    return null;
  }
  removeAttribute() {}
  shown() {
    return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
  find(text) {
    return this.textContent === text ? this : this.children.map((child) => child.find(text)).find(Boolean);
  }
}

/** A page with stand-in elements, and a server that answers with `answers` in turn. */
function page(t, answers) {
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
  return { byId, asked, said, request, setStatus: (text, isError = false) => said.push([text, isError]) };
}

test("a deletion that waits says when, and who asked", () => {
  const text = waitingText(WAITING.waiting, format).join("\n");
  assert.match(text, /deleted on 3 Jan 2027.* at the earliest/);
  assert.match(text, /asked for with your password on 20 Dec 2026/);
  assert.match(waitingText({ ...WAITING.waiting, asked_by: "operator" }, format)[1], /^Whoever runs the server/);
});

test("what stands in the way names the people, and something unknown is not passed over", () => {
  const nameOf = (id) => (id === "usr_1" ? "Sam" : id);
  const text = obstacleText({ what: "key_trusted", user_ids: ["usr_1", "usr_2"] }, nameOf);
  assert.match(text, /still trusts your key/);
  assert.match(text, /about Sam, usr_2\.$/);
  assert.doesNotMatch(obstacleText({ what: "last_ally", user_ids: [] }, nameOf), /This is about/);
  for (const what of ["invented", "constructor"]) {
    assert.match(obstacleText({ what, user_ids: [] }, nameOf), /does not know/);
  }
});

test("the text about the end gives no reason and speaks of no hold", () => {
  assert.doesNotMatch(CALLED_OFF, /hold/i);
});

test("an ally who leaves has a name until the account is gone", () => {
  const ally = { display_name: "Kim", asked_at: T0, due_at: T0 + 14 * DAY, deleted_at: null };
  assert.match(leavingText(ally, format), /account of Kim is deleted on 3 Jan 2027/);
  assert.match(leavingText({ ...ally, due_at: null }, format), /at an unknown time/);
  const gone = { ...ally, display_name: "Former ally", due_at: null, deleted_at: T0 + 15 * DAY };
  assert.match(leavingText(gone, format), /deleted on 4 Jan 2027.*under the name Former ally/);
});

test("the form is only there when nothing stands in the way", async (t) => {
  const blocked = { ...NONE, in_the_way: [{ what: "still_acts", user_ids: ["usr_1"] }] };
  const p = page(t, [blocked, NONE, new Error("offline")]);
  const card = setupDeleteAccount(p);
  await card.show(() => "Sam");
  assert.equal(card.form.hidden, true);
  assert.match(p.byId("account-deletion").shown(), /can still act.*Sam/);
  assert.match(p.byId("account-deletion").shown(), /kept for longer\n[^]*ask a lawyer/);
  await card.show();
  assert.equal(card.form.hidden, false);
  await card.show();
  assert.equal(card.form.hidden, true);
  assert.match(p.byId("account-deletion").shown(), /unknown/);
});

test("asking needs the statement about a case, and the password leaves the page's field", async (t) => {
  const secret = randomUUID();
  const p = page(t, [WAITING, NONE]);
  const card = setupDeleteAccount(p);
  p.byId("account-delete-password").value = secret;
  await card.ask();
  assert.equal(p.asked.length, 0);
  assert.equal(p.said[0][1], true);

  p.byId("account-delete-no-case").checked = true;
  await card.ask();
  assert.equal(p.asked[0][0], "POST");
  assert.equal(p.asked[0][1], PATH);
  assert.ok(p.asked[0][2].current_password === secret && p.asked[0][2].no_court_case === true);
  assert.equal(p.byId("account-delete-password").value, "");
  assert.equal(p.byId("account-delete-no-case").checked, false);
  assert.equal(p.byId("account-deletion-box").open, true);
  assert.equal(card.form.hidden, true);

  p.byId("account-deletion").find("Cancel the Deletion").listeners.click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(p.asked[1], ["POST", `${PATH}/cancel`, {}]);
  assert.match(p.said.at(-1)[0], /called off/);
});

test("a refused request says so and loads again what stands in the way", async (t) => {
  const p = page(t, [new Error("refused"), { ...NONE, in_the_way: [{ what: "last_ally", user_ids: [] }] }]);
  const card = setupDeleteAccount(p);
  p.byId("account-delete-no-case").checked = true;
  await card.ask();
  assert.equal(p.said[0][1], true);
  assert.equal(p.asked[1][0], "GET");
  assert.match(p.byId("account-deletion").shown(), /Nobody else who can sign in is left/);
});

test("signing out leaves nothing of the account on the page", async (t) => {
  const p = page(t, [WAITING]);
  const card = setupDeleteAccount(p);
  await card.show();
  card.showUnavailable();
  assert.equal(p.byId("account-deletion-box").open, false);
  assert.match(p.byId("account-deletion").shown(), /unknown/);
});

test("the form names the account for password managers, never sends it, and forgets it at sign-out", async (t) => {
  const p = page(t, [NONE, NONE, WAITING]);
  const card = setupDeleteAccount(p);
  const account = p.byId("account-delete-account");
  await card.show(String, "ally@example.org");
  assert.equal(account.value, "ally@example.org");
  await card.show();
  assert.equal(account.value, "ally@example.org");
  p.byId("account-delete-no-case").checked = true;
  await card.ask();
  assert.deepEqual(Object.keys(p.asked.at(-1)[2]).sort(), ["current_password", "no_court_case"]);
  card.showUnavailable();
  assert.equal(account.value, "");
});

test("the list of allies tells none from not loaded", async (t) => {
  const p = page(t, [{ allies: [] }, new Error("offline")]);
  const list = setupLeavingAllies("user-leaving-allies", "user_leaving_allies", p.request);
  await list.show("/list");
  assert.match(p.byId("user-leaving-allies").shown(), /None\./);
  await list.show("/list");
  assert.match(p.byId("user-leaving-allies").shown(), /unknown/);
});
