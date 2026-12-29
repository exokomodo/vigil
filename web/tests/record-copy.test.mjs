import test from "node:test";
import assert from "node:assert/strict";

import { copyFile, copyPage } from "../dist/copy-page.js";
import { HttpError } from "../dist/failure-messages.js";
import { fetchCopy, resultText, setupRecordCopy } from "../dist/record-copy.js";

const FORMAT = { locale: "en-GB", timeZone: "UTC" };
/** 2026-12-20 08:00 UTC. */
const T0 = 1_797_753_600;

function part(name, rows = [], is_complete = true) {
  return { name, rows, is_complete };
}

function copyOf(parts, more = {}) {
  return { started_at: T0, parts, left_out: [], private_notes: [], ...more };
}

const NOTHING_DELETED = part("deleted_on_schedule", []);

test("a copy has every page of every part, in order", async () => {
  const asked = [];
  const copy = await fetchCopy(
    async (path, init) => {
      asked.push(`${init?.method ?? "GET"} ${path}`);
      if (init) return { started_at: T0, parts: ["person", "events"], left_out: [], private_notes: [] };
      if (path.endsWith("/person")) return { rows: [{ id: "a" }], next: null };
      return path.includes("?") ? { rows: [{ id: 2 }], next: null } : { rows: [{ id: 1 }], next: '[1,"é&"]' };
    },
    "usr sam",
    () => {}
  );
  assert.deepEqual(asked, [
    "POST /api/v1/user/usr%20sam/copy",
    "GET /api/v1/user/usr%20sam/copy/person",
    "GET /api/v1/user/usr%20sam/copy/events",
    `GET /api/v1/user/usr%20sam/copy/events?after=${encodeURIComponent('[1,"é&"]')}`,
  ]);
  assert.deepEqual(copy.parts, [part("person", [{ id: "a" }]), part("events", [{ id: 1 }, { id: 2 }])]);
  assert.deepEqual(resultText(copy), { text: "Your copy is ready. Save both files.", isError: false });
});

test("a part that fails is named in the message and in both files", async (t) => {
  t.mock.method(console, "error", () => {});
  const copy = await fetchCopy(
    async (path, init) => {
      if (init) return { started_at: T0, parts: ["events", "check_ins"], left_out: [], private_notes: [] };
      if (path.endsWith("events")) return { rows: [{ id: "evt_1" }], next: "[1]" };
      if (path.endsWith("check_ins")) return { rows: [], next: null };
      throw new HttpError(500, "");
    },
    "usr_sam",
    () => {}
  );
  assert.deepEqual(copy.parts[0], part("events", [{ id: "evt_1" }], false));
  const { text, isError } = resultText(copy);
  assert.ok(isError);
  assert.match(text, /not complete.*Events\./);
  assert.match(copyPage(copy, FORMAT), /What could not be read.*Events: not complete/s);
  assert.match(copyPage(copy, FORMAT), /What was deleted could not be loaded/);
  assert.equal(JSON.parse(copyFile(copy)).is_complete, false);
});

test("a session that ends stops the copy", async () => {
  const request = async (_path, init) => {
    if (init) return { started_at: T0, parts: ["events"], left_out: [], private_notes: [] };
    throw new HttpError(401, "");
  };
  await assert.rejects(fetchCopy(request, "usr_sam", () => {}), HttpError);
});

test("nothing that somebody wrote becomes part of the page", () => {
  const bad = `<img src=x onerror="alert(1)">`;
  const row = { id: bad, name: bad, device_id: bad, details: { [bad]: [bad, { [bad]: bad }] }, asked_for: bad, kind: bad, action: bad, [bad]: bad, day: bad };
  const parts = ["person", "devices", "events", "log", "access_requests", "time_in_apps", "limits_and_blocks", bad];
  const page = copyPage(
    copyOf([...parts.map((name) => part(name, [row, row])), part("deleted_on_schedule", [{ what: bad }, { what: "heartbeats", device_id: bad }])], {
      left_out: [{ what: bad, why: bad }],
      private_notes: [{ ally: bad, notes: 1 }],
    }),
    FORMAT
  );
  assert.doesNotMatch(page, /<img|<script/i);
  assert.match(page, /default-src 'none'/);
});

test("the page has readable names, times and durations", () => {
  const page = copyPage(
    copyOf([
      part("devices", [{ id: "dev_1", name: "Laptop" }]),
      part("silent_periods", [{ device_id: "dev_1", started_at: T0, ended_at: null, server_not_running_sec: 7200 }]),
      part("log", [
        { at: T0, day_only: true, action: "RECORD_VIEWED" },
        { at: T0, day_only: false, action: "USER_LOGIN" },
      ]),
      part("rules", [{ rules: { issued_at: T0, domains: { deny: ["a.example", "b.example"], allow: [] } } }]),
      NOTHING_DELETED,
    ]),
    FORMAT
  );
  assert.match(page, /<td>Laptop<\/td><td>20 Dec 2026, 08:00:00<\/td><td>2h<\/td>/);
  assert.match(page, /Nothing is stored here for: Ended\./);
  assert.match(page, /<td>2026-12-20<\/td><td>Record viewed<\/td>/);
  assert.match(page, /<td>20 Dec 2026, 08:00:00<\/td><td>User login<\/td>/);
  assert.match(page, /<dt>Deny<\/dt><dd>a\.example, b\.example<\/dd><dt>Allow<\/dt><dd>none<\/dd>/);
});

test("time in apps is added up by day, and what could not be read is said", () => {
  const hour = (used_sec, more = {}) => ({ device_id: "dev_1", day: "2026-12-20", app: "game", website: null, category: "games", used_sec, ...more });
  const rows = [hour(600), hour(1200), hour(60, { day: "2026-12-19" })];
  const page = copyPage(copyOf([part("time_in_apps", rows), NOTHING_DELETED]), FORMAT);
  assert.match(page, /2026-12-19.*>1m<.*2026-12-20.*>30m</s);
  const broken = [...rows, hour(null, { could_not_be_read: ["used_sec"] })];
  const other = copyPage(copyOf([part("time_in_apps", broken), NOTHING_DELETED]), FORMAT);
  assert.doesNotMatch(other, />30m</);
  assert.match(other, /Time in apps: 1 with something that could not be read/);
  assert.match(other, /<strong>Could not be read<\/strong>/);
});

test("deleted times have their dates, and an unknown one is unknown", () => {
  const deleted = part("deleted_on_schedule", [
    { what: "heartbeats", device_id: "dev_1", is_known: true, before_at: T0 },
    { what: "heartbeats", device_id: "dev_2", is_known: false, before_at: null },
    { what: "heartbeats", device_id: "dev_3", is_known: true, before_at: null },
    { what: "time_in_apps", is_known: true, before_day: "2026-09-21" },
    { what: "events", is_known: true, before_at: T0 },
    { what: "check_ins", is_known: false, before_at: null },
    { what: "log_entries", is_known: true, before_at: null },
    { what: "sign_ins", before_at: T0 },
    { what: "use_times", before_at: T0 },
  ]);
  const page = copyPage(copyOf([deleted]), FORMAT);
  assert.match(page, /Heartbeats of Device 1 from before 20 Dec 2026, 08:00:00 are not in this copy.*unless a hold or a law keeps them/);
  assert.match(page, /Heartbeats of Device 2: it is unknown whether/);
  assert.match(page, /Heartbeats of Device 3: none were deleted/);
  assert.match(page, /days before 2026-09-21/);
  assert.match(page, /Events from before 20 Dec 2026, 08:00:00 are not in this copy/);
  assert.match(page, /Check-ins: it is unknown whether/);
  assert.match(page, /Entries of the log: none were deleted/);
  const unknown = part("deleted_on_schedule", [{ what: "time_in_apps", is_known: false, before_day: null }]);
  assert.match(copyPage(copyOf([unknown]), FORMAT), /Time in apps: it is unknown whether/);
  assert.match(page, /exact times.*before 20 Dec 2026, 08:00:00, were deleted.*The day is still in this copy/);
  assert.doesNotMatch(page, /Something else was deleted/);
});

test("private notes are counted by ally", () => {
  const notes = [{ ally: "Pat", notes: 1 }, { ally: "Kim", notes: 3 }];
  const page = copyPage(copyOf([NOTHING_DELETED], { private_notes: notes }), FORMAT);
  assert.match(page, /Pat: 1 private note<.*Kim: 3 private notes</);
  assert.match(copyPage(copyOf([NOTHING_DELETED]), FORMAT), /no ally had written a private note/);
});

test("the page only counts heartbeats, and the file for programs has every one", () => {
  const copy = copyOf([part("heartbeats", [{ number: 71 }, { number: 72 }]), NOTHING_DELETED]);
  assert.match(copyPage(copy, FORMAT), /2 entries\. They are not on this page/);
  assert.deepEqual(JSON.parse(copyFile(copy)).parts, copy.parts);
});

// The parts of the page that the card uses.
class FakeElement {
  constructor() {
    this.children = [];
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(name, listener) {
    this.listeners[name] = listener;
  }
  focus() {}
}

function card(t, request) {
  const elements = {};
  for (const id of ["btn", "ask", "confirm", "cancel", "result"]) elements[id] = new FakeElement();
  elements.ask.hidden = true;
  globalThis.document = {
    getElementById: (id) => elements[id.replace("user-copy-", "")] ?? null,
    createElement: () => new FakeElement(),
  };
  t.after(() => delete globalThis.document);
  t.mock.method(URL, "createObjectURL", () => "blob:file");
  const revoked = t.mock.method(URL, "revokeObjectURL", () => {});
  const copy = setupRecordCopy({ request, setStatus: () => {} });
  const press = async (id) => {
    elements[id].listeners.click();
    await new Promise((done) => setImmediate(done));
  };
  return { copy, elements, press, revoked };
}

const answer = async (_path, init) =>
  init ? { started_at: T0, parts: ["person"], left_out: [], private_notes: [] } : { rows: [], next: null };

test("nothing is asked for before the person says yes to the warning", async (t) => {
  const request = t.mock.fn(answer);
  const { copy, elements, press } = card(t, request);
  copy.show("usr_sam");
  await press("btn");
  assert.equal(elements.ask.hidden, false);
  await press("cancel");
  assert.equal(elements.ask.hidden, true);
  assert.equal(request.mock.callCount(), 0);
  await press("confirm");
  assert.equal(request.mock.callCount(), 2);
  const links = elements.result.children[1].children;
  assert.deepEqual(links.map((link) => link.download), ["vigil-record-2026-12-20.html", "vigil-record-2026-12-20.json"]);
});

test("the files go when the session ends, and one that is being made is dropped", async (t) => {
  const { copy, elements, press, revoked } = card(t, answer);
  copy.show("usr_sam");
  await press("confirm");
  copy.show("usr_sam");
  assert.equal(elements.result.children.length, 2, "a refresh keeps the files");
  copy.showUnavailable();
  assert.equal(revoked.mock.callCount(), 2);
  assert.deepEqual(elements.result.children, []);
  assert.equal(elements.btn.disabled, true);

  copy.show("usr_sam");
  elements.confirm.listeners.click();
  copy.showUnavailable();
  await new Promise((done) => setImmediate(done));
  assert.deepEqual(elements.result.children, []);
});
