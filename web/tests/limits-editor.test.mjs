import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import {
  BOUNDS,
  canonical,
  exactPolicy,
  limitProblem,
  nextVersion,
  notMeasured,
  readLimits,
  readTyped,
  typedLimit,
  withLimits,
} from "../dist/limit-rules.js";
import { fileNames, refusal, signCommand } from "../dist/rules-file.js";

const EVENING = {
  id: "social-evening",
  apps: ["com.example.chat", "category:social"],
  daily_budget_minutes: 60,
  blocked_schedules: [
    { days: ["fri", "sat"], block_start_local: "22:30", block_end_local: "06:30", later_hours: true },
  ],
  max_opens_per_day: 20,
  cool_down_minutes: 15,
  include_websites: true,
  mode: "strict",
  max_minutes_a_week: 5,
};
const GAMES = { id: "games", apps: ["steam"], daily_budget_minutes: 30, mode: "soft" };

const POLICY = {
  policy_id: "pol_old",
  policy_version: 7,
  user_id: "usr_sam",
  expires_at: 1_797_686_400,
  apps: {
    deny: ["bet365"],
    schedules: [{ id: "night", apps: ["steam"], days: ["mon"] }],
    limits: [EVENING, GAMES],
    later_apps: [1, null],
  },
  later: { "ключ": "\u20ac \n \"x\"", nested: [{ b: 1.5, a: false }] },
};

function editable(policy = POLICY) {
  const exact = exactPolicy(canonical(policy));
  assert.ok(!("problem" in exact), exact.problem);
  const read = readLimits(exact.policy);
  assert.ok(!("problem" in read), read.problem);
  return { ...exact, ...read };
}

function typed(changes = {}) {
  return { ...typedLimit(), id: "new", categories: ["games"], minutesADay: "30", ...changes };
}

function limitOf(changes, others = [], old) {
  const read = readTyped(typed(changes), others, old);
  assert.ok(!("problem" in read), read.problem);
  return read.limit;
}

function problemOf(changes, others = []) {
  const read = readTyped(typed(changes), others);
  assert.ok("problem" in read, "it was not refused");
  return read.problem;
}

const hours = (changes) => ({ days: ["mon"], from: "09:00", to: "17:00", ...changes });

test("a new limit holds only the rules that were typed", () => {
  assert.deepEqual(limitOf({}), {
    id: "new",
    apps: ["category:games"],
    daily_budget_minutes: 30,
    mode: "strict",
  });
  assert.deepEqual(
    limitOf({
      categories: ["social", "video"],
      apps: " com.example.chat \n\nsteam, vlc",
      minutesADay: "",
      hours: [hours({ days: ["sun", "mon"] })],
      opensADay: "1000",
      breakMinutes: "1440",
      onlyWarns: true,
    }),
    {
      id: "new",
      apps: ["category:social", "category:video", "com.example.chat", "steam", "vlc"],
      blocked_schedules: [{ days: ["mon", "sun"], block_start_local: "09:00", block_end_local: "17:00" }],
      max_opens_per_day: 1000,
      cool_down_minutes: 1440,
      mode: "soft",
    }
  );
});

test("blocked hours may go past midnight or cover the whole day", () => {
  for (const [from, to] of [["22:30", "06:30"], ["00:00", "00:00"], ["23:59", "00:00"]]) {
    const { blocked_schedules } = limitOf({ minutesADay: "", hours: [hours({ from, to })] });
    assert.deepEqual(blocked_schedules, [{ days: ["mon"], block_start_local: from, block_end_local: to }]);
  }
});

test("a value that Vigil refuses is refused in words", () => {
  for (const [changes, says] of [
    [{ minutesADay: "0" }, /from 1 to 1440/],
    [{ minutesADay: "1441" }, /from 1 to 1440/],
    [{ minutesADay: "-5" }, /from 1 to 1440/],
    [{ minutesADay: "1.5" }, /from 1 to 1440/],
    [{ minutesADay: "an hour" }, /from 1 to 1440/],
    [{ opensADay: "0" }, /from 1 to 1000/],
    [{ opensADay: "1001" }, /from 1 to 1000/],
    [{ breakMinutes: "0" }, /The break .* 1 to 1440/],
    [{ breakMinutes: "1441" }, /The break .* 1 to 1440/],
    [{ minutesADay: "" }, /at least one rule/],
    [{ hours: [hours({ days: [] })] }, /at least one day/],
    [{ hours: [hours(), hours({ from: "" })] }, /a time to start and a time to end/],
    [{ hours: [hours({ to: "24:00" })] }, /a time to start and a time to end/],
    [{ hours: Array(BOUNDS.windows + 1).fill(hours()) }, /at most 16 rows/],
    [{ categories: [] }, /at least one kind of app/],
    [{ apps: Array.from({ length: BOUNDS.apps }, (_, at) => `app${at}`).join("\n") }, /at most 64 together/],
    [{ apps: "My Game" }, /An app ID has/],
    [{ apps: "com..example" }, /An app ID has/],
    [{ apps: "category:casino" }, /An app ID has/],
    [{ apps: "steam\nsteam" }, /in the list twice/],
    [{ apps: "steam\nSteam" }, /in the list twice/],
    [{ apps: "category:games" }, /in the list twice/],
    [{ countsWebsites: true, minutesADay: "", opensADay: "3" }, /Websites can only count/],
    [{ countsWebsites: true, categories: [], apps: "steam" }, /Websites can only count/],
    [{ id: "" }, /Give the limit a name/],
    [{ id: "my limit" }, /Give the limit a name/],
    [{ id: "a".repeat(65) }, /Give the limit a name/],
    [{ id: "games" }, /Another limit has this name/],
  ]) {
    assert.match(problemOf(changes, [GAMES]), says, JSON.stringify(changes));
  }
});

test("a signing key in the form is refused and not repeated", () => {
  const key = `vigil_mod_v1_${randomBytes(32).toString("base64url")}`;
  assert.match(problemOf({ apps: key }), /signing key/);
  assert.ok(!problemOf({ apps: key }).includes(key));
});

test("editing one rule keeps the others, and settings that this page does not know", () => {
  const { limits } = editable();
  assert.deepEqual(readTyped(typedLimit(limits[0]), [limits[1]], limits[0]), { limit: EVENING });
  const fewer = readTyped({ ...typedLimit(limits[0]), minutesADay: "45" }, [limits[1]], limits[0]);
  assert.deepEqual(fewer, { limit: { ...EVENING, daily_budget_minutes: 45 } });
  const { limit } = readTyped(
    { ...typedLimit(limits[0]), opensADay: "", countsWebsites: false, hours: [] },
    [limits[1]],
    limits[0]
  );
  const { max_opens_per_day, include_websites, blocked_schedules, ...rest } = EVENING;
  assert.deepEqual(limit, rest);
});

test("the new rules differ only in the limits, the version and the ID", () => {
  const rules = editable();
  const changed = { ...GAMES, daily_budget_minutes: 20 };
  const next = nextVersion(withLimits(rules.policy, [EVENING, changed]));
  assert.match(next.policy_id, /^pol_[0-9a-f]{32}$/);
  assert.deepEqual(next, {
    ...POLICY,
    policy_id: next.policy_id,
    policy_version: 8,
    apps: { ...POLICY.apps, limits: [EVENING, changed] },
  });
  const { limits, ...others } = POLICY.apps;
  assert.deepEqual(withLimits(rules.policy, []).apps, others);
  assert.equal(canonical(rules.policy), canonical(POLICY));
  assert.deepEqual(editable({ ...POLICY, apps: others }).limits, []);
});

test("rules that this page would change by reading them are not edited", () => {
  for (const payload of [
    "",
    "[]",
    canonical({ ...POLICY, policy_version: "7" }),
    canonical(POLICY).replace("1797686400", "17976864000000000001"),
    canonical(POLICY).replace('"later":', '"later":1,"later":'),
    JSON.stringify(POLICY, null, 1),
  ]) {
    assert.match(exactPolicy(payload).problem, /without changing something/, payload);
  }
});

test("limits that this page cannot read are never replaced by none", () => {
  const withApps = (apps) => readLimits({ ...POLICY, apps });
  for (const apps of [
    null,
    [],
    { limits: {} },
    { limits: null },
    { limits: [GAMES, "games"] },
    { limits: [GAMES, GAMES] },
    { limits: [{ ...GAMES, mode: "weekly" }] },
    { limits: [{ ...GAMES, daily_budget_minutes: "30" }] },
    { limits: [{ ...GAMES, daily_budget_minutes: null }] },
    { limits: [{ ...GAMES, apps: ["category:casino"] }] },
    { limits: [{ ...GAMES, blocked_schedules: [{ days: ["mon"] }] }] },
    { limits: Array.from({ length: BOUNDS.limits + 1 }, (_, at) => ({ ...GAMES, id: `limit-${at}` })) },
  ]) {
    assert.match(withApps(apps).problem, /cannot read the time limits/, JSON.stringify(apps)?.slice(0, 80));
  }
  // Core allows this, so it does not stop somebody from editing another limit.
  assert.equal(limitProblem({ ...GAMES, apps: ["steam", "steam"] }), null);
});

test("a limit on kinds of apps that Linux does not know says so", () => {
  assert.equal(notMeasured(GAMES), null);
  assert.equal(notMeasured({ ...GAMES, apps: ["category:browsers", "category:finance"] }), null);
  assert.equal(notMeasured({ ...GAMES, apps: ["category:social", "category:video"] }), null);
  assert.match(notMeasured({ ...GAMES, apps: ["category:games", "category:video"] }), /of these kinds: games\./);
  assert.match(notMeasured({ ...EVENING, apps: ["category:messaging"] }), /messaging\..*It counts websites/);
});

test("there is no file to sign for rules that are not the latest or reach no device", () => {
  const comparisons = (...outdated) => ({ comparisons: outdated.map((is_outdated) => ({ is_outdated })) });
  assert.equal(refusal(comparisons(false)), null);
  assert.equal(refusal(comparisons(true, false)), null);
  assert.match(refusal(comparisons(true, true)), /Newer rules/);
  assert.match(refusal(comparisons()), /None of this person's devices/);
});

test("the command to sign names both files and holds nothing from a strange file name", () => {
  assert.deepEqual(fileNames(8), { unsigned: "rules-v8.json", signed: "rules-v8.signed.json" });
  assert.equal(
    signCommand(8, "rules-v7.signed.json", true),
    'vigilctl sign-policy --policy rules-v8.json --replaces "rules-v7.signed.json" --category-list lists.blk --key="PATH-TO-YOUR-KEY-FILE" --out rules-v8.signed.json'
  );
  assert.doesNotMatch(signCommand(8, "a.json", false), /category-list/);
  for (const name of ['a"; rm -r x', "$(x).json", "--out", "my rules.json"]) {
    assert.ok(signCommand(8, name, false).includes('--replaces "PATH-TO-YOUR-LATEST-SIGNED-RULES"'));
  }
});
