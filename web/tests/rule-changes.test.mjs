import test from "node:test";
import assert from "node:assert/strict";

import { changeBadges, comparisonSections, newestVersions, versionNotes, versionTitle } from "../dist/rule-changes.js";

const label = (id) => ({ dev_laptop: "Laptop", dev_phone: "Phone" })[id] ?? id;
const LOOSER = { effect: "loosens", text: "No longer blocks a" };
const UNCLEAR = { effect: "unclear", text: "Uses another list" };
const TIGHTER = { effect: "tightens", text: "Also blocks b" };

function compared(changes, not_compared = []) {
  return { device_ids: ["dev_laptop"], previous_version: 1, outcome: "compared", changes, not_compared };
}

function outcome(name, previous_version = 1) {
  return { device_ids: [], previous_version, outcome: name };
}

function version(...comparisons) {
  return {
    policy_id: "pol_2",
    version: 2,
    device_id: null,
    published_at: 1_797_600_000,
    published_by: "Pat",
    not_before: 1_797_600_000,
    expires_at: 1_797_700_000,
    comparisons,
    other_key_device_ids: [],
  };
}

const badges = (...comparisons) => changeBadges(version(...comparisons)).map(([text]) => text);
const headings = (comparison) => comparisonSections(comparison, label).map(({ heading }) => heading);

test("what was loosened comes first, before what is unknown and what was tightened", () => {
  const sections = comparisonSections(compared([LOOSER, UNCLEAR, TIGHTER], ["domains.denny"]), label);
  assert.equal(sections[0].heading, "Laptop: Compared with version 1, the one before.");
  assert.deepEqual(
    sections.slice(1).map(({ lines }) => lines),
    [[LOOSER.text], ["domains.denny"], [UNCLEAR.text], [TIGHTER.text]]
  );
  assert.match(sections[1].heading, /^Loosens/);
  assert.match(sections[2].heading, /^Not compared/);
  assert.deepEqual(badges(compared([LOOSER, UNCLEAR, TIGHTER])), ["Loosened", "Partly unknown", "Tightened"]);
});

test("the prompts of a version are named also if there are no earlier rules", () => {
  const notes = (interrupts) => versionNotes({ ...version(outcome("no_earlier_policy")), interrupts }, label).join(" ");
  assert.doesNotMatch(notes(undefined), /[Pp]rompts/);
  assert.match(notes({ steps: ["delay", "block"], delay_seconds: 90 }), /: delay, then block\..* A delay waits 90 seconds\./);
  assert.match(notes({ steps: [] }), /not ones that Vigil accepts/);
});

test("the wait before leaving alone is named, and that it has no effect yet", () => {
  const notes = (more) => versionNotes({ ...version(outcome("no_earlier_policy")), ...more }, label).join(" ");
  assert.doesNotMatch(notes({}), /leave|leaving/);
  assert.match(notes({ exit_wait_days: 21 }), /leave Vigil alone: 21 days\. This has no effect yet/);
  assert.match(notes({ exit_wait_days: 13 }), /never counts fewer than 14 days/);
  assert.match(notes({ solo_exit_enabled: false }), /disabled \(two-key release only\)/);
  assert.match(notes({ solo_exit_without_server: true }), /Leaving without the server after 30 days offline is allowed/);
});

test("a comparison that could not be made is unknown and never no change", () => {
  const cases = ["no_earlier_policy", "unreadable", "too_long", "a_later_outcome", "constructor"].map((name) => outcome(name));
  cases.push({ ...compared([]), changes: undefined }, { ...compared([]), not_compared: undefined });
  for (const one of cases) {
    assert.match(headings(one).join(" "), /unknown/);
    assert.deepEqual(badges(one), ["Unknown"]);
  }
  assert.deepEqual(badges(), ["Unknown"]);
  const unknownSetting = compared([], ["domains.denny"]);
  assert.doesNotMatch(headings(unknownSetting).join(" "), /no difference/);
  assert.deepEqual(badges(unknownSetting), ["Unknown"]);
  assert.deepEqual(badges(compared([]), outcome("unreadable")), ["Unknown"]);
  assert.deepEqual(badges(compared([TIGHTER]), outcome("unreadable")), ["Partly unknown", "Tightened"]);
});

test("a version without differences and one that is not used say so", () => {
  assert.match(headings(compared([])).join(" "), /found no difference/);
  assert.deepEqual(badges(compared([])), ["No difference found"]);
  assert.match(headings(outcome("not_used", 9)).join(" "), /not used, because version 9/);
  assert.deepEqual(badges(outcome("not_used", 9)), ["Not used"]);
  assert.deepEqual(badges(outcome("not_used", 9), compared([LOOSER])), ["Loosened"]);
});

test("the title and the notes name the ally, the devices and what is unknown", () => {
  assert.match(versionTitle(version()), /^Version 2, published .+, signed by Pat$/);
  assert.match(versionTitle({ ...version(), published_by: null }), /a key that this server does not know$/);
  assert.match(versionNotes(version(), label).join(" "), /^For all devices\. It begins .+ and ends /);
  const partly = { ...version(), device_id: "dev_phone", expires_at: null, other_key_device_ids: ["dev_laptop"] };
  assert.equal(
    versionNotes(partly, label).join(" "),
    "Only for Phone. When it begins and ends is unknown. It does not reach these devices, which take rules from another ally: Laptop."
  );
});

test("only the newest version for the same devices and signer is offered as a file", () => {
  const isNewest = newestVersions();
  const offered = (device_id, published_by) => isNewest({ ...version(), device_id, published_by });
  assert.equal(offered(null, "Pat"), true);
  assert.equal(offered(null, "Pat"), false);
  assert.equal(offered("dev_phone", "Pat"), true);
  assert.equal(offered(null, "Robin"), true);
  assert.equal(offered(null, null), true);
  assert.equal(offered("dev_phone", "Pat"), false);
});
