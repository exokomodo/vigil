import test from "node:test";
import assert from "node:assert/strict";

import {
  categoriesOf, cellText, changeText, columnsOfWeek, columnsOfWeeks, gapsText, goalCell, goalCounts, goalLines,
  noChangeText, setupTrends, silentText, together, totalText,
} from "../dist/trends.js";
import { serverRequest } from "../dist/server-request.js";

const DATES = ["2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24", "2026-12-25", "2026-12-26", "2026-12-27"];
const day = (n, state, categories) => ({ date: DATES[n], state, categories, hours_measured: null });
const WEEK = {
  from: DATES[0],
  to: DATES[6],
  days: [
    day(0, "full", { social: 5400, video: 60 }),
    day(1, "partial", { social: 1800 }),
    day(2, "unknown", null),
    day(3, "today", { video: 600 }),
    ...[4, 5, 6].map((n) => day(n, "future", null)),
  ],
  change: { days: 2, incomplete: true, categories: { social: -7200, video: 30 } },
};
const GOAL = {
  id: "goal_1", app_category: "social", daily_minutes: 60, set_at: 1_797_811_200,
  days: [["met", 0], ["over", 1], ["unknown", 2], ["today", 3]].map(([outcome, n]) => ({ date: DATES[n], outcome })),
};
const TRENDS = { user_id: "usr_sam", kept_from: "2026-09-25", weeks: [WEEK], devices_without_reports: [], goals: [GOAL] };

test("a day that was not measured in full says so, and an unknown one is not none", () => {
  const cells = columnsOfWeek(WEEK, "en-GB").map((column) => cellText(column, "social"));
  assert.deepEqual(cells, [
    ["1h 30m", ""], ["30m", "in part"], ["not known", ""], ["none", "so far"], ["to come", ""], ["to come", ""], ["to come", ""],
  ]);
  assert.deepEqual(cellText(together("x", [day(0, "today", null)]), "social"), ["not known", "so far"]);
  assert.deepEqual(cellText(together("x", [day(0, "not_kept", null)]), "social"), ["deleted", ""]);
  assert.deepEqual(cellText(together("x", [day(0, "a later state", {})]), "social"), ["none", "in part"]);
  assert.deepEqual(categoriesOf(columnsOfWeek(WEEK)), ["social", "video"]);
});

test("a total is at least what was measured, unless every day was measured in full", () => {
  assert.equal(totalText(columnsOfWeek(WEEK), "social"), "at least 2h");
  const full = columnsOfWeek({ ...WEEK, days: [WEEK.days[0], WEEK.days[3], WEEK.days[4]] });
  assert.equal(totalText(full, "social"), "1h 30m");
  // A week that is not over says so, and still counts its days that were not measured in full.
  assert.equal(totalText(columnsOfWeeks([WEEK]), "social"), "at least 2h");
  assert.match(gapsText(columnsOfWeeks([WEEK], "en-GB"), "week"), /^Not measured in full: 21 Dec\. .* in that week\./);
});

test("weeks beside each other are added up, oldest first, at most seven", () => {
  const whole = { ...WEEK, from: "2026-12-14", days: DATES.map((_, n) => day(n, "full", { social: 60 })) };
  const columns = columnsOfWeeks([WEEK, ...Array(9).fill(whole)], "en-GB");
  assert.equal(columns.length, 7);
  assert.deepEqual([columns[0].label, columns[6].label], ["14 Dec", "21 Dec"]);
  assert.deepEqual(cellText(columns[0], "social"), ["7m", ""]);
  assert.deepEqual(cellText(columns[6], "social"), ["2h", "so far"]);
  assert.equal(together("x", [WEEK.days[0], WEEK.days[2]]).state, "partial");
  assert.equal(together("x", [WEEK.days[2], WEEK.days[2]]).categories, null);
});

test("a change is said in plain words, and says when it is incomplete", () => {
  const change = { days: 7, incomplete: false, categories: { video: -7200, social: 900, news: 59 } };
  assert.equal(changeText(change, "video"), "2h less video than the week before.");
  assert.equal(changeText(change, "social"), "15m more social than the week before.");
  assert.equal(changeText(change, "news"), "About as much news as the week before.");
  assert.match(changeText(WEEK.change, "social"), /^2h less social than on the same 2 days of the week before\. This is incomplete/);
  assert.match(changeText({ ...WEEK.change, days: 1 }, "video"), /as on the same day of the week before/);
});

test("a missing comparison has its reason", () => {
  const none = { ...WEEK, change: null };
  const monday = { ...none, days: [day(0, "today", {}), day(1, "future", null)] };
  assert.equal(noChangeText(TRENDS, 0), "");
  assert.match(noChangeText({ ...TRENDS, weeks: [none] }, 0), /no earlier week/);
  assert.match(noChangeText({ ...TRENDS, weeks: [monday, none] }, 0), /nothing to compare yet/);
  assert.match(noChangeText({ ...TRENDS, weeks: [none, none] }, 0), /cannot be compared/);
});

test("a goal counts days and keeps the unknown ones apart", () => {
  assert.equal(
    goalCounts(GOAL.days),
    "met on 1 day; more time on 1 day; not known for 1 day, because no time in apps was reported; today is not over."
  );
  assert.equal(goalCounts([]), "met on 0 days.");
  const inPart = ["within", "unknown", "within"].map((outcome, n) => ({ date: DATES[n], outcome }));
  assert.equal(
    goalCounts(inPart),
    "met on 0 days; at or under your goal in the time that was measured, on 2 days, but part of those days was not measured; not known for 1 day, because no time in apps was reported."
  );
  const slept = { ...GOAL, days: inPart };
  assert.deepEqual(columnsOfWeek(WEEK).slice(0, 2).map((column) => goalCell(slept, column)), ["under, in part", "not known"]);
  assert.equal(goalCell(slept, columnsOfWeeks([WEEK])[0]), "met on 0; under, in part, on 2");
  assert.deepEqual(goalLines(GOAL, DATES[0], "en-GB").length, 1);
  const lines = goalLines(GOAL, DATES[2], "en-GB");
  assert.match(lines[0], /^This week: met on 0 days; not known for 1 day/);
  assert.match(lines[1], /^Since 21 December 2026: met on 1 day/);
  const cells = columnsOfWeek(WEEK).map((column) => goalCell(GOAL, column));
  assert.deepEqual(cells, ["met", "more", "not known", "not over", "–", "–", "–"]);
  assert.equal(goalCell(GOAL, columnsOfWeeks([WEEK])[0]), "met on 1");
});

test("the days that were not measured in full are named with the reason", () => {
  assert.match(gapsText(columnsOfWeek(WEEK, "en-GB"), "day"), /^Not measured in full: .*22.*, .*23.*\. More time may have been spent on those days/);
  assert.equal(gapsText(columnsOfWeek({ ...WEEK, days: [WEEK.days[0]] }), "day"), "");
  const named = (hours_measured) => gapsText(columnsOfWeek({ ...WEEK, days: [{ ...WEEK.days[1], hours_measured }] }), "day");
  assert.match(named(14), /22[^,]* \(measured 14 of 24 hours\)\. /);
  assert.match(named(0), /measured 0 of 24 hours/);
  // Another device is missing, or no device said it.
  assert.doesNotMatch(named(24), /24 hours/);
  assert.doesNotMatch(named(null), /24 hours/);
});

test("devices that never reported time are named together", () => {
  assert.equal(silentText([]), "");
  assert.match(silentText(["Phone"]), /^Never reported time in apps: Phone\. While it is enrolled/);
  assert.match(silentText(["Phone", "Tablet"]), /: Phone, Tablet\. While they are enrolled/);
});

/** As much of an element as the two cards use. */
class StandInElement {
  textContent = "";
  className = "";
  value = "";
  style = {};
  children = [];
  listeners = {};
  attributes = {};
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(type, listener) { this.listeners[type] = listener; }
  setAttribute(name, value) { this.attributes[name] = value; }
  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }
  shown() { return [this.textContent, ...this.children.map((child) => child.shown())].join("\n"); }
  find(text) { return this.textContent === text ? this : this.children.map((child) => child.find(text)).find(Boolean); }
}

function page(t, answers, send) {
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
  return { byId, asked, said, trends: setupTrends({ request: send ?? request, setStatus: (text) => said.push(text) }) };
}

test("the cards show the time and the goals, and a goal can be saved and removed", async (t) => {
  const { byId, asked, said, trends } = page(t, [TRENDS, undefined, TRENDS, undefined, { ...TRENDS, goals: [] }]);
  await trends.show("usr_sam", (id) => id);
  assert.match(byId("user-trends-charts").shown(), /social: at least 2h/);
  assert.match(byId("user-goals-list").shown(), /At most 1h of social a day/);

  byId("user-goal-category").value = "video";
  for (const wrong of ["", "0", "1.5", "1441"]) {
    byId("user-goal-minutes").value = wrong;
    await trends.submit();
  }
  assert.equal(asked.length, 1);
  byId("user-goal-minutes").value = "30";
  await trends.submit();
  assert.deepEqual(asked[1], ["POST", "/api/v1/user/usr_sam/goals", { app_category: "video", daily_minutes: 30 }]);
  assert.equal(said.at(-1), "Goal saved: at most 30m of video a day");

  byId("user-goals-list").find("Remove").listeners.click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(asked[3], ["DELETE", "/api/v1/user/usr_sam/goals/goal_1", null]);
  assert.match(byId("user-goals-list").shown(), /You have no goal/);
});

test("a goal that the server removed is said to be removed, and the goals are loaded again", async (t) => {
  // The answer of `remove_goal` in crates/vigil-server/src/trends.rs, which its own test checks.
  const answers = [Response.json(TRENDS), Response.json({ removed: true }), Response.json({ ...TRENDS, goals: [] })];
  t.mock.method(globalThis, "fetch", async () => answers.shift());
  const { byId, said, trends } = page(t, [], (path, init) => serverRequest(path, init ?? {}, "token"));
  await trends.show("usr_sam", (id) => id);
  byId("user-goals-list").find("Remove").listeners.click();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.deepEqual(said, ["Goal removed"]);
  assert.match(byId("user-goals-list").shown(), /You have no goal/);
});

test("if nothing could be loaded, time and goals are unknown and not none", async (t) => {
  const { byId, trends } = page(t, [new Error("no")]);
  await trends.show("usr_sam", (id) => id);
  assert.match(byId("user-trends-charts").shown(), /unknown/);
  assert.match(byId("user-goals-list").shown(), /unknown which goals/);
});
