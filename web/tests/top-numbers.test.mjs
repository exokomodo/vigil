import test from "node:test";
import assert from "node:assert/strict";

import { healthyDevices, lowestLabel, lowestOf } from "../dist/top-numbers.js";

const person = (user_id, clean_streak_days, protection_score) => ({ user_id, clean_streak_days, protection_score });
const days = (n) => `${n}d`;
const streak = (ids, people) => lowestOf(ids, people, "clean_streak_days", days);
const score = (ids, people) => lowestOf(ids, people, "protection_score", (n) => `${n} / 100`);

const device = (id, change = {}) => ({ id, platform: "linux", deadman_state: "healthy", last_heartbeat_at: 1_797_600_000, ...change });
const pause = (device_id, given = null) => ({ device_id, kind: "pause", until: 1_797_600_900, given });
const running = (...pauses) => ({ pauses, unreadable_device_ids: [] });

test("one person in trouble among several is not hidden by the others", () => {
  const people = [person("a", 90, 100), person("b", 0, 20), person("c", 40, 85)];
  assert.deepEqual(streak(["a", "b", "c"], people), { value: "0d", notes: [] });
  assert.deepEqual(score(["a", "b", "c"], people), { value: "20 / 100", notes: [] });
});

test("the lowest is not known if one person has no number", () => {
  const people = [person("a", 90, 100), person("b", null, null), person("c", 40, 85)];
  assert.deepEqual(streak(["a", "b", "c"], people), {
    value: "Unknown",
    notes: ["Not known for 1 of 3 people", "Lowest of the others: 40d"],
  });
  assert.equal(score(["a", "b", "c"], people).value, "Unknown");
});

test("a person for whom the server sent nothing is not left out", () => {
  assert.equal(streak(["a", "b"], [person("a", 90, 100)]).value, "Unknown");
  assert.deepEqual(streak(["a", "b"], []), { value: "Unknown", notes: [] });
  assert.deepEqual(streak([], []), { value: "Unknown", notes: [] });
});

test("a number says that it is the lowest only where there are several people", () => {
  assert.equal(lowestLabel("Clean Streak", 1), "Clean Streak");
  assert.equal(lowestLabel("Clean Streak", 2), "Lowest Clean Streak");
});

test("a released device is out of the total, and that is said", () => {
  const released = device("b", { deadman_state: "unenrolled" });
  const left = device("c", { deadman_state: "unenrolled", left_alone: { way: "after_the_wait", refused_at: null } });
  assert.deepEqual(healthyDevices([device("a"), released, left], running()), {
    value: "1 / 1",
    notes: ["1 released, not counted", "1 left alone, not counted"],
  });
});

test("a device whose release was not confirmed still counts", () => {
  const open = device("a", { deadman_state: "missing", left_alone: { way: "after_the_wait", refused_at: null } });
  assert.deepEqual(healthyDevices([open], running()), { value: "0 / 1", notes: [] });
});

test("a healthy device that is paused is counted, and said to be paused", () => {
  const devices = [device("a"), device("b"), device("c", { deadman_state: "missing" })];
  // Two pauses on one device are one paused device, and a pause on a silent one is not one of the healthy.
  assert.deepEqual(healthyDevices(devices, running(pause("a"), pause("a"), pause("c"))), { value: "2 / 3", notes: ["1 paused"] });
  assert.deepEqual(healthyDevices(devices, running()), { value: "2 / 3", notes: [] });
});

test("a pause that is not known is never taken for none", () => {
  assert.deepEqual(healthyDevices([device("a"), device("b")], undefined).notes, ["2 not known whether paused"]);
  const signed = { by_name: "Alex", issuer_may_act: true, answered_request: false, fetched_at: null, refused_at: null };
  assert.deepEqual(healthyDevices([device("a", { platform: "macos" })], running(pause("a", signed))).notes, ["1 not known whether paused"]);
  assert.deepEqual(healthyDevices([device("a")], { pauses: [], unreadable_device_ids: ["a"] }).notes, ["1 not known whether paused"]);
});
