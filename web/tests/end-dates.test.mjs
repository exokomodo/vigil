import test from "node:test";
import assert from "node:assert/strict";

import {
  deletedEntriesHtml,
  deletedHeartbeatsHtml,
  deletedOfAllHtml,
  emptyListText,
  keptTimesHtml,
  shorterTimesHtml,
} from "../dist/end-dates.js";

const format = { locale: "en-GB", timeZone: "UTC" };
const show = (deleted) => deletedHeartbeatsHtml(deleted, format);

test("the page says from which day on heartbeats are shown, and that older ones may be kept", () => {
  const shown = show({ before: Date.parse("2027-03-03T10:00:00Z") / 1000 });
  assert.match(shown, /before 3 March 2027 are no longer shown/);
  assert.match(shown, /unless a hold or a law keeps them/);
});

test("a date that the server does not know is unknown", () => {
  for (const missing of [null, undefined, {}]) {
    assert.match(show(missing), /unknown/);
  }
});

test("nothing is claimed while no heartbeat was deleted", () => {
  assert.equal(show({ before: null }), "");
});

const T = Date.parse("2027-03-03T10:00:00Z") / 1000;

test("each list says from which day on it is complete", () => {
  const deleted = { user_id: "usr_sam", check_ins: { before: T }, events: { before: null } };
  assert.match(deletedEntriesHtml("check_ins", deleted, format), /Check-ins from before 3 March 2027 are no longer shown/);
  assert.equal(deletedEntriesHtml("events", deleted, format), "");
  assert.match(deletedEntriesHtml("suggestions", deleted, format), /older suggestions were deleted: unknown/);
  assert.match(deletedEntriesHtml("events", undefined, format), /unknown/);
});

test("an empty list says that there never was anything only if that is known", () => {
  assert.equal(emptyListText("None.", [{ before: null }]), "None.");
  for (const other of [{ before: T }, null, undefined]) {
    assert.notEqual(emptyListText("None.", [{ before: null }, other]), "None.");
  }
});

test("a list about several people names them only where they differ", () => {
  const users = [
    { id: "usr_sam", display_name: "Sam <b>" },
    { id: "usr_alex", display_name: "Alex" },
  ];
  const both = users.map(({ id }) => ({ user_id: id, events: { before: T } }));
  const same = deletedOfAllHtml("events", users, both, format);
  assert.equal(same.match(/Events from before/g).length, 1);
  assert.doesNotMatch(same, /Sam|Alex/);
  const differ = deletedOfAllHtml("events", users, both.slice(0, 1), format);
  assert.match(differ, /Sam &lt;b&gt;: Events from before 3 March 2027/);
  assert.match(differ, /Alex: .*unknown/);
  assert.equal(deletedOfAllHtml("events", [], [], format), "");
});

test("a shorter time is announced with its day, and is not said to apply already", () => {
  const kept = [
    { data: "heartbeats", days: 90, next: null },
    { data: "entries", days: null, next: { days: 365, from: T } },
  ];
  assert.match(shorterTimesHtml(kept, format), /Events, check-ins.*: 365 days, from 3 March 2027 at the earliest/);
  assert.doesNotMatch(shorterTimesHtml(kept, format), /Heartbeats/);
  assert.match(keptTimesHtml(kept), /most log entries: <strong>no end</);
  assert.match(keptTimesHtml(kept), /<strong>90 days</);
  assert.equal(shorterTimesHtml(kept.slice(0, 1)), "");
  assert.match(keptTimesHtml(undefined), /unknown/);
});
