import test from "node:test";
import assert from "node:assert/strict";

import {
  CALLED_OFF,
  JUST_CANCELLED,
  allyText,
  copiesText,
  deletedText,
  endsText,
  forgetDeletion,
  formerText,
  obstacleText,
  setupDeleteRecord,
  setupModeratorDeletions,
  waitingText,
} from "../dist/delete-record.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const DAY = 86_400;
/** 2026-12-20 08:00 UTC. */
const T0 = 1_797_753_600;
const NONE = { state: "none", waiting: null, deletion_id: null, copies_until: null, in_the_way: [] };
const WAITING = {
  ...NONE,
  state: "waiting",
  waiting: { asked_at: T0, asked_by: "person", due_at: T0 + 14 * DAY },
  deletion_id: "del_1",
  copies_until: T0 + 46 * DAY,
};

/** As much of an element as the cards use. */
class StandInElement {
  textContent = "";
  className = "";
  value = "";
  hidden = false;
  disabled = false;
  isFocused = false;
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
  focus() {
    this.isFocused = true;
  }
  shown() {
    return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
  find(text) {
    return this.textContent === text ? this : this.children.map((child) => child.find(text)).find(Boolean);
  }
}

/** A page with stand-in elements, a server that answers with `answers` in turn, and what it was asked. */
function page(t, answers) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandInElement());
    return elements.get(id);
  };
  const stored = new Map();
  const ofTab = new Map();
  globalThis.document = { getElementById: byId, createElement: () => new StandInElement() };
  const storages = [["localStorage", stored], ["sessionStorage", ofTab]].map(([name, map]) => {
    const before = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, {
      configurable: true,
      value: {
        getItem: (key) => map.get(key) ?? null,
        setItem: (key, value) => map.set(key, value),
        removeItem: (key) => map.delete(key),
      },
    });
    return [name, before];
  });
  t.mock.method(console, "error", () => {});
  t.after(() => {
    delete globalThis.document;
    for (const [name, before] of storages) {
      if (before) Object.defineProperty(globalThis, name, before);
      else delete globalThis[name];
    }
  });
  byId("user-delete-form").reset = () => (byId("user-delete-word").value = "");
  const asked = [];
  const said = [];
  const answerWith = (session) => async (path, init) => {
    asked.push([session, init?.method ?? "GET", path, init?.body ? JSON.parse(init.body) : null]);
    const answer = answers.shift();
    if (answer instanceof Error) throw answer;
    return answer;
  };
  const card = {
    request: answerWith("person"),
    requestSignedOut: answerWith("nobody"),
    setStatus: (text, isError = false) => said.push([text, isError]),
  };
  const press = async (text) => {
    const pressed = byId("user-delete-flow").find(text) ?? byId("user-deletion").find(text);
    pressed.listeners.click();
    await new Promise((resolve) => setImmediate(resolve));
  };
  const start = () => byId("user-delete-btn").listeners.click();
  return { byId, asked, said, stored, ofTab, card, press, start };
}

test("a deletion that waits says when, by whom and what stays", () => {
  const text = waitingText(WAITING, format).join("\n");
  assert.match(text, /deleted on 3 Jan 2027.* at the earliest/);
  assert.match(text, /asked for on this page on 20 Dec 2026/);
  assert.match(text, /your data until about 4 Feb 2027/);
  assert.match(waitingText({ ...WAITING, waiting: { ...WAITING.waiting, asked_by: "operator" } }, format)[1], /^Whoever runs the server/);
  assert.match(copiesText(null, format), /does not know for how long/);
});

test("the texts about the end give no reason and no name", () => {
  assert.doesNotMatch(CALLED_OFF, /hold/i);
  assert.equal(formerText(T0, format), "A record that you had access to was deleted on 20 Dec 2026.");
  assert.match(deletedText({ deleted_at: T0, copies_until: null }, format), /^Your record was deleted on 20 Dec 2026/);
  assert.match(allyText(null), /You cannot ask for one/);
  assert.match(allyText(WAITING.waiting, format), /Somebody on this person's page/);
  assert.match(obstacleText("toString"), /does not know/);
});

test("the copy comes first, then the question, then the word, and only then something is sent", async (t) => {
  const { byId, asked, card, press, start, stored, said } = page(t, [NONE, WAITING]);
  const deletion = setupDeleteRecord(card);
  await deletion.show("usr 1");
  start();
  assert.match(byId("user-delete-flow").shown(), /Save a Copy First/);
  await press("Go On");
  assert.match(byId("user-delete-flow").shown(), /court case or an investigation/);
  assert.equal(byId("user-delete-form").hidden, true);
  await press("No");
  assert.equal(byId("user-delete-form").hidden, false);
  byId("user-delete-word").value = "yes";
  await deletion.confirm();
  assert.equal(said.at(-1)[1], true);
  assert.equal(asked.length, 1);
  byId("user-delete-word").value = " Delete ";
  await deletion.confirm();
  assert.deepEqual(asked[1], ["person", "POST", "/api/v1/user/usr%201/deletion", { confirm: "delete", no_court_case: true }]);
  assert.match(byId("user-deletion").shown(), /at the earliest/);
  assert.equal(byId("user-delete-btn").hidden, true);
  assert.equal(stored.get("vigil_deletion_id"), "del_1");
});

for (const answer of ["Yes", "I Am Not Sure"]) {
  test(`"${answer}" leads to a hold, and nothing is sent or stored`, async (t) => {
    const { byId, asked, card, press, start, stored } = page(t, [NONE]);
    await setupDeleteRecord(card).show("usr_1");
    start();
    await press("Go On");
    await press(answer);
    assert.match(byId("user-delete-flow").shown(), /Do Not Delete Now/);
    assert.equal(byId("user-delete-form").hidden, true);
    await press("Go to the Hold");
    assert.equal(byId("user-hold-kind").value, "case");
    assert.equal(asked.length, 1);
    assert.equal(stored.size, 0);
  });
}

test("what stands in the way is shown only after the button, and stops there", async (t) => {
  const { byId, card, start } = page(t, [{ ...NONE, state: "called_off", in_the_way: ["device_not_released"] }]);
  await setupDeleteRecord(card).show("usr_1");
  assert.equal(byId("user-deletion").shown().trim(), CALLED_OFF);
  start();
  assert.match(byId("user-delete-flow").shown(), /A device is not released/);
  assert.equal(byId("user-delete-flow").find("Go On"), undefined);
});

test("a deletion can be cancelled", async (t) => {
  const CANCELLED = { ...NONE, state: "called_off" };
  const { byId, asked, card, press, stored, ofTab } = page(t, [WAITING, CANCELLED, WAITING, CANCELLED]);
  await setupDeleteRecord(card).show("usr_1");
  await press("Cancel the Deletion");
  assert.deepEqual(asked[1], ["person", "POST", "/api/v1/user/usr_1/deletion/cancel", {}]);
  assert.equal(byId("user-deletion").shown().trim(), JUST_CANCELLED);
  assert.equal(stored.size, 0);
  // After a reload the server still shows it as waiting. This tab knows better, and offers nothing that would be refused.
  await setupDeleteRecord(card).show("usr_1");
  assert.equal(byId("user-deletion").shown().trim(), JUST_CANCELLED);
  assert.equal(byId("user-delete-btn").hidden, true);
  // Once everybody was told, it is as everywhere else.
  await setupDeleteRecord(card).show("usr_1");
  assert.equal(byId("user-deletion").shown().trim(), CALLED_OFF);
  assert.equal(byId("user-delete-btn").hidden, false);
  assert.equal(ofTab.size, 0);
});

test("what a tab knows of a cancelled deletion is not said of another one, and ends with the session", async (t) => {
  const { byId, card, press, ofTab } = page(t, [WAITING, NONE, { ...WAITING, deletion_id: "del_2" }]);
  const deletion = setupDeleteRecord(card);
  await deletion.show("usr_1");
  await press("Cancel the Deletion");
  assert.equal(ofTab.size, 1);
  await deletion.show("usr_1");
  assert.match(byId("user-deletion").shown(), /Cancel the Deletion/);
  forgetDeletion();
  assert.equal(ofTab.size, 0);
});

test("both pages say that a deletion is shown until everybody was told of its end", () => {
  for (const asked_by of ["person", "operator", "schedule"]) {
    const waiting = { ...WAITING.waiting, asked_by };
    assert.match(waitingText({ ...WAITING, waiting }, format).join(" "), /until everybody was told/);
    assert.match(allyText(waiting, format), /until everybody was told/);
  }
});

test("once the session is gone, the page says that the record was deleted", async (t) => {
  const { byId, asked, card, stored } = page(t, [WAITING, { deleted_at: T0 + 14 * DAY, copies_until: null }]);
  const deletion = setupDeleteRecord(card);
  await deletion.show("usr_1");
  await deletion.showUnavailable();
  assert.deepEqual(asked[1], ["nobody", "GET", "/api/v1/deleted-records/del_1", null]);
  assert.match(byId("user-deletion").shown(), /Your record was deleted on/);
  assert.equal(stored.size, 0);
});

test("a session that ended for another reason leaves it unknown", async (t) => {
  const { byId, card, stored } = page(t, [WAITING, new Error("x")]);
  const deletion = setupDeleteRecord(card);
  await deletion.show("usr_1");
  await deletion.showUnavailable();
  assert.match(byId("user-deletion").shown(), /unknown/);
  assert.equal(stored.get("vigil_deletion_id"), "del_1");
});

test("a failure never reads as if no deletion waits", async (t) => {
  const { byId, card } = page(t, [new Error("x"), new Error("x"), new Error("x")]);
  await setupDeleteRecord(card).show("usr_1");
  const ally = setupModeratorDeletions(card.request);
  await ally.show("usr_1");
  await ally.showFormer();
  for (const id of ["user-deletion", "mod-deletion", "mod-deleted-records"]) {
    assert.doesNotMatch(byId(id).shown(), /No deletion waits|Nobody has asked|None\./);
  }
  assert.equal(byId("user-delete-btn").disabled, true);
});

test("an ally sees a deletion that waits, and dates of records that are gone", async (t) => {
  const { byId, card } = page(t, [{ waiting: WAITING.waiting }, { deleted_at: [T0] }]);
  const ally = setupModeratorDeletions(card.request);
  await ally.show("usr_1");
  await ally.showFormer();
  assert.match(byId("mod-deletion").shown(), /asked for the deletion of this record/);
  assert.match(byId("mod-deleted-records").shown(), /A record that you had access to was deleted on/);
});

test("a deletion that the server started says so and offers to keep the record", async (t) => {
  const scheduled = { ...WAITING, waiting: { ...WAITING.waiting, asked_by: "schedule" } };
  const text = waitingText(scheduled, format).join("\n");
  assert.match(text, /started this by itself on 20 Dec 2026/);
  assert.match(text, /stays for another year/);
  assert.doesNotMatch(text, /asked for on this page/);
  assert.match(allyText(scheduled.waiting, format), /by itself.*the person can keep it for another year/);
  const { byId, asked, card, press } = page(t, [scheduled, NONE, { ...NONE, state: "called_off", ends_by_itself_at: T0 }]);
  await setupDeleteRecord(card).show("usr_1");
  await press("Keep It for Another Year");
  assert.equal(asked[1][2], "/api/v1/user/usr_1/deletion/cancel");
  await setupDeleteRecord(card).show("usr_1");
  assert.match(byId("user-deletion").shown(), /starts the deletion of your record by itself/);
});

test("both pages say when a record ends by itself, and nothing without a date", async (t) => {
  assert.deepEqual(endsText(null, "your record"), []);
  assert.deepEqual(endsText(undefined, "your record"), []);
  assert.match(endsText(T0, "your record", format)[0], /your record by itself on 20 Dec 2026 at the earliest/);
  const { byId, card } = page(t, [{ waiting: null, ends_by_itself_at: T0 }]);
  await setupModeratorDeletions(card.request).show("usr_1");
  assert.match(byId("mod-deletion").shown(), /No deletion waits[^]*this record by itself/);
});
